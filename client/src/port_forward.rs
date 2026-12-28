//! The controller's side of port forwarding and RDP: listens on local ports, and gives every program
//! that connects there a connection of its own to the device, with a login of its own.
//!
//! What must hold:
//! - A session logs in only with the password it was opened with, saved for its device or typed for
//!   it; the ports share one `LoginConfigHandler`, so each puts its own details back before a login
//!   (`Own`).
//! - A password is typed once and tried by one port. The others use it only after the device took it
//!   (`qrd_tunnel_state::Logins`), or a typing error would count several times and lock the device.
//! - One local port belongs to one session of this program (`PORTS`).
//! - What the local program sends during the login is kept and goes into the tunnel afterwards, never
//!   before.
//!
//! Once logged in, `qrd_tunnel_pump` carries the bytes and `qrd_tunnel_beats` notices a device that
//! is gone.
//!
//! 端口转发和 RDP 的控制端：监听本地端口，给每个连进来的程序各建一条到设备的连接，各自登录。
//!
//! 必须成立：
//! - 会话只用打开时给的、为这台设备保存的，或为它输入的密码登录；各端口共用一个 `LoginConfigHandler`，
//!   所以每次登录前都要把自己的内容放回去（`Own`）。
//! - 密码只输一次，由一个端口去试；设备接受之后其他端口才用（`qrd_tunnel_state::Logins`），否则输错一次
//!   会被计好几次，把设备锁住。
//! - 一个本地端口在本程序里只属于一个会话（`PORTS`）。
//! - 登录期间本地程序发来的数据先留着，登录之后才送进隧道，绝不提前。
//!
//! 登录之后由 `qrd_tunnel_pump` 传送数据，由 `qrd_tunnel_beats` 发现已经失联的设备。

use std::{
    collections::HashSet,
    future::Future,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use crate::{
    client::*,
    kcp_stream::KcpStream,
    qrd_rdp,
    qrd_tunnel_beats::SILENCE,
    qrd_tunnel_pump::{resets_when_closed, LastPart, Pump, Step, CAP_TUNNEL_END},
    qrd_tunnel_state::{Claim, Live, TunnelState, Turn, Verdict},
};
use hbb_common::{
    allow_err, bail,
    config::{PeerConfig, READ_TIMEOUT},
    futures::StreamExt,
    log,
    message_proto::*,
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    tcp, timeout,
    tokio::{
        self,
        net::{TcpListener, TcpStream},
        sync::mpsc,
        time::{sleep_until, Instant},
    },
    tokio_util::codec::{BytesCodec, Framed},
    ResultType, Stream,
};

/// How the way from a local connection to a tunnel ended.
///
/// 从本地连接到隧道建立这一段的结果。
enum Login {
    /// With what the local program has sent so far.
    Tunnel(Tunnel, Vec<u8>),
    /// This connection comes to nothing; the port stays open.
    GaveUp,
    /// The user did not accept the device or the missing encryption.
    Refused,
    /// The user closed the session or removed this port.
    Closed,
}

/// What one connection logs in with. All ports of a session share one
/// `LoginConfigHandler`, and another port may have connected since, so this is
/// put back right before each login.
///
/// 一条连接登录时要用的内容。同一会话的各个端口共用一个 `LoginConfigHandler`，期间别的端口
/// 可能也连接过，所以每次登录前都要放回去。
struct Own {
    target: (String, i32),
    lan: Option<crate::qrd_lan::LanSession>,
    identity: qrd_identity::Identity,
    /// `None` until the device has sent it: no login can be answered before.
    ///
    /// 对方发来之前是 `None`，此时还不能登录。
    hash: Option<Hash>,
}

impl Own {
    /// Right before a login; between this and the login nothing may wait, or another port's details
    /// could take their place.
    ///
    /// 紧挨着登录之前调用；两者之间不能有等待，否则可能又被别的端口换掉。
    fn put_back(&self, lc: &RwLock<LoginConfigHandler>) {
        let mut lc = lc.write().unwrap();
        lc.port_forward = self.target.clone();
        lc.qrd_lan = self.lan.clone();
        lc.qrd_identity = self.identity.clone();
        if let Some(hash) = &self.hash {
            lc.qrd_set_hash(hash.clone());
        }
    }
}

/// A login typed in the window, with the number all ports know it by.
struct Typed {
    id: u64,
    login: (String, String, String, bool),
}

impl Typed {
    /// `Err`: something else, handed back.
    fn of(d: Data, state: &TunnelState) -> Result<Self, Data> {
        match d {
            Data::TunnelLogin(id, login) => Ok(Self { id, login }),
            // A session with one port has nobody to share it with.
            Data::Login(login) => Ok(Self {
                id: state.logins().next_id(),
                login,
            }),
            d => Err(d),
        }
    }
}

/// How long a typed password that was not sent waits for the next connection of the port. It is
/// kept in memory only and used once.
///
/// 输入后还没发出去的密码，留给这个端口的下一条连接多久。只在内存里，只用一次。
const KEEP_LOGIN: Duration = Duration::from_secs(120);

/// A typed password not sent yet, and until when.
type Kept = Option<(Typed, Instant)>;

/// See [`KEEP_LOGIN`].
fn keep(t: Typed) -> Kept {
    Some((t, Instant::now() + KEEP_LOGIN))
}

/// Local ports this program forwards. The system would let two sessions listen on one port, and
/// which device a program then reaches is chance.
///
/// 本程序正在转发的本地端口。系统允许两个会话监听同一个端口，那时程序会连到哪台设备全凭运气。
static PORTS: Mutex<Option<HashSet<u16>>> = Mutex::new(None);

/// A place in [`PORTS`], given back when dropped.
///
/// 在 [`PORTS`] 里占的位置，释放时归还。
struct PortHeld(u16);

impl PortHeld {
    /// `None`: another session of this program has the port.
    fn try_new(port: u16) -> Option<Self> {
        let mut ports = PORTS.lock().unwrap();
        ports
            .get_or_insert_with(Default::default)
            .insert(port)
            // Not `then_some`: one made for nothing would give the port of another free again.
            // 不能用 `then_some`：白白构造的那一个释放时，会把别人占着的端口放掉。
            .then(|| Self(port))
    }

    /// Waits a little: the port of a forward just removed or replaced is released by its own
    /// task, a moment later.
    ///
    /// 稍等一会儿：刚删除或替换的转发由它自己的任务释放端口，会晚一点。
    async fn new(port: u16) -> Option<Self> {
        for _ in 0..40 {
            if let Some(held) = Self::try_new(port) {
                return Some(held);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    }
}

impl Drop for PortHeld {
    fn drop(&mut self) {
        if let Some(ports) = PORTS.lock().unwrap().as_mut() {
            ports.remove(&self.0);
        }
    }
}

/// The login saved for this session's device, read from the session itself.
///
/// 从本会话读取它那台设备保存的 RDP 登录信息。
fn rdp_login(config: &PeerConfig) -> qrd_rdp::Login {
    let get = |k: &str| config.options.get(k).cloned().unwrap_or_default();
    qrd_rdp::Login {
        username: get("rdp_username"),
        password: get("rdp_password"),
    }
}

/// None for a device that may be another one (doc 72 §2): the program asks the user then.
fn rdp_login_now(lc: &LoginConfigHandler) -> qrd_rdp::Login {
    if lc.qrd_identity.untrusted() {
        rdp_login(&PeerConfig::default())
    } else {
        rdp_login(lc)
    }
}

/// Runs `work`, but gives up as soon as the user closes the session: `None`
/// then. A dropped sender counts as closing. What the login needs is kept in
/// `held` for it.
///
/// 执行 `work`，用户一关闭会话就放弃并返回 `None`；发送端被释放也算关闭。登录要用的命令留在
/// `held` 里，随后处理。
async fn unless_closed<T>(
    ui_receiver: &mut mpsc::UnboundedReceiver<Data>,
    held: &mut Vec<Data>,
    work: impl Future<Output = T>,
) -> Option<T> {
    tokio::pin!(work);
    loop {
        tokio::select! {
            res = &mut work => return Some(res),
            d = ui_receiver.recv() => match d {
                None | Some(Data::Close) => return None,
                Some(d @ (Data::Login(_) | Data::TunnelLogin(..) | Data::Message(_))) => {
                    held.push(d)
                }
                _ => {}
            },
        }
    }
}

/// Where the RDP program of a session connects to.
struct Rdp {
    host: qrd_rdp::RdpHost,
    listener: TcpListener,
    port: u16,
    /// The program started here is for the device as it was after this change of its key
    /// ([`LoginConfigHandler::qrd_key_change`]); it may hold a login the user typed into it.
    ///
    /// 在这里启动的程序是给换过这一次公钥之后的设备的，它手里可能有用户在它窗口里输入的账号。
    started_for: Option<String>,
    /// It was given the saved login.
    given: bool,
}

impl Rdp {
    /// `None`: no address is left.
    async fn new() -> ResultType<Option<Self>> {
        let Some(host) = qrd_rdp::RdpHost::new() else {
            return Ok(None);
        };
        let listener = tcp::new_listener(format!("{}:0", host.addr()), true).await?;
        let port = listener.local_addr()?.port();
        log::info!("listening for rdp on port {port}");
        Ok(Some(Self {
            host,
            listener,
            port,
            started_for: None,
            given: false,
        }))
    }

    /// Only for a device whose key has been checked (doc 72 §2), see [`rdp_login_now`].
    fn launch(&mut self, lc: &RwLock<LoginConfigHandler>) {
        // Starting programs takes a while: the session must not wait for its config.
        // 启动程序要花些时间，期间不能让会话的其他部分等着用配置。
        let (login, change) = {
            let lc = lc.read().unwrap();
            (rdp_login_now(&lc), lc.qrd_key_change().to_owned())
        };
        self.given |= !login.is_empty();
        self.started_for = Some(change);
        self.host.launch(self.port, login);
    }

    /// Whether the program may hold a login that is not for the device just connected to.
    ///
    /// 程序手里的登录信息是否可能不是给刚连上的这台设备的。
    fn is_stale(&self, lc: &LoginConfigHandler) -> bool {
        self.started_for.as_ref().is_some_and(|change| {
            change != lc.qrd_key_change() || (self.given && lc.qrd_identity.untrusted())
        })
    }
}

/// How long a tunnel waits for the RDP program just started. After that the program's connection
/// makes one of its own.
///
/// 隧道等刚启动的 RDP 程序多久；过后程序连进来时再另建一条。
const WAIT_FOR_RDP: Duration = Duration::from_secs(60);

/// A tunnel's connection. `kcp` is there if it goes over UDP: it has to live as long as the stream,
/// which closes without it (up to b81 nobody kept it, and such a tunnel closed after the login).
///
/// 一条隧道的连接。走 UDP 时带有 `kcp`：它必须和流活得一样久，否则流随即关闭（b81 及以前没人保存它，这样
/// 的隧道一登录就断）。
struct Tunnel {
    // Dropped first.
    stream: Stream,
    kcp: Option<KcpStream>,
    /// The device says when it ends properly, and knows when we do (`Stream::queue_end`).
    says_end: bool,
    /// See `Pump::set_direct`.
    direct: bool,
}

/// A program that has sent something and closed before the login was over: how long the login may
/// still take. The next program waits meanwhile, and the user need not be asked for a password for
/// ever because of one that is gone.
///
/// 程序发完就关、而登录还没完成时，登录最多还能花多久。这期间下一个程序在排队；也不必为已经离开的程序一直
/// 等用户输密码。
const LOGIN_AFTER_END: Duration = Duration::from_secs(30);

/// How much of what a program sends before the login is over is kept. The rest stays in its
/// connection until the tunnel is there: the login may wait for a password for as long as the user
/// likes, and up to b81 the memory grew all that time.
///
/// 登录完成前，程序发来的内容最多保留多少；其余留在它的连接里，等隧道建好再读。登录可能一直等用户输密码，
/// b81 及以前这段时间内存会一直增长。
const LOGIN_KEEPS: usize = 8 * 1024 * 1024;

/// Hands a tunnel over to a local program.
fn carry(
    tunnel: Tunnel,
    sent: Vec<u8>,
    forward: Framed<TcpStream, BytesCodec>,
    live: Live,
    interface: impl Interface,
) {
    let Tunnel {
        stream,
        kcp,
        says_end,
        direct,
    } = tunnel;
    // The task may never run, if the session is closed now.
    resets_when_closed(&forward);
    tokio::spawn(async move {
        let mut rest = None;
        let res = run_forward(forward, stream, sent, says_end, direct).await;
        #[cfg(test)]
        crate::kcp_stream::diag::note(format!(
            "the tunnel loop is over: {:?}",
            res.as_ref().map(|s| s.is_some())
        ));
        match res {
            Err(err) => {
                live.lost();
                interface.msgbox("error", "Error", &err.to_string(), "");
            }
            Ok(stream) => {
                drop(live);
                rest = stream;
            }
        }
        // The last of what the program sent may still be on its way.
        // 程序最后发出的内容可能还在路上。
        if let Some((last, stream)) = rest {
            last.finish(stream).await;
        }
        if let Some(kcp) = kcp {
            kcp.finish().await;
            #[cfg(test)]
            crate::kcp_stream::diag::note("finish() is over".to_owned());
        }
        log::info!("a forwarded connection closed");
    });
}

/// For RDP (`port` 0) the device is connected to first, and the program is started once that has
/// logged in: the program may use the saved login at any time, so the device's key has to be
/// checked before.
///
/// RDP（`port` 为 0）先连设备，登录成功后才启动程序：程序随时可能用掉保存的登录信息，所以必须先核对设备公钥。
pub async fn listen(
    id: String,
    password: String,
    port: i32,
    interface: impl Interface,
    ui_receiver: mpsc::UnboundedReceiver<Data>,
    key: &str,
    token: &str,
    lc: Arc<RwLock<LoginConfigHandler>>,
    remote_host: String,
    remote_port: i32,
    state: TunnelState,
) -> ResultType<()> {
    let is_rdp = port == 0;
    // Removes the saved login when this function ends, however it ends.
    // 本函数无论怎样结束，都会删除存入的登录信息。
    let mut rdp = None;
    if is_rdp {
        rdp = Rdp::new().await?;
        if rdp.is_none() {
            state.listener_lost(port);
            interface.on_error(qrd_rdp::NO_ADDRESS);
            return Ok(());
        }
    }
    let mut ui_receiver = ui_receiver;
    let mut kept: Kept = None;
    let _held = if is_rdp {
        None
    } else {
        let mut early = Vec::new();
        let wait = PortHeld::new(port as u16);
        let Some(held) = unless_closed(&mut ui_receiver, &mut early, wait).await else {
            return Ok(());
        };
        if held.is_none() {
            state.listener_lost(port);
            interface.on_error(&format!("qrd_port_already_forwarded {{{port}}}"));
            return Ok(());
        }
        for d in early {
            if let Ok(t) = Typed::of(d, &state) {
                kept = keep(t);
            }
        }
        held
    };
    let listener = if is_rdp {
        None
    } else {
        let l =
            tcp::new_listener(format!("{}:{port}", std::net::Ipv4Addr::LOCALHOST), true).await?;
        log::info!("listening on port {:?}", l.local_addr()?);
        Some(l)
    };
    // The tunnel made before the RDP program was started, for the program's first connection.
    // 启动 RDP 程序之前建好的隧道，留给程序的第一条连接。
    let mut ready: Option<(Tunnel, Live, Instant)> = None;
    let mut start_rdp = is_rdp;
    loop {
        let mut forward = None;
        if !std::mem::take(&mut start_rdp) {
            let expires = kept.as_ref().map(|k| k.1);
            let unused = ready.as_ref().map(|r| r.2);
            let Some(listener) = rdp.as_ref().map(|r| &r.listener).or(listener.as_ref()) else {
                break;
            };
            tokio::select! {
                Ok((s, addr)) = listener.accept() => {
                    log::info!("new connection from {:?}", addr);
                    let s = Framed::new(s, BytesCodec::new());
                    if let Some((tunnel, live, _)) = ready.take() {
                        carry(tunnel, Vec::new(), s, live, interface.clone());
                        continue;
                    }
                    forward = Some(s);
                }
                d = ui_receiver.recv() => {
                    match d {
                        // `None`: the port was removed or replaced. Nothing can close
                        // it any more, and `recv` would return at once forever.
                        // `None`：这个端口已被删除或替换，再没有谁能关闭它，而且 `recv`
                        // 会一直立即返回。
                        None | Some(Data::Close) => {
                            break;
                        }
                        Some(Data::NewRDP) => {
                            ready = None;
                            start_rdp = is_rdp;
                        }
                        Some(d) => {
                            if let Ok(t) = Typed::of(d, &state) {
                                kept = keep(t);
                            }
                        }
                    }
                    continue;
                }
                _ = sleep_until(expires.unwrap_or_else(Instant::now)), if expires.is_some() => {
                    kept = None;
                    continue;
                }
                _ = sleep_until(unused.unwrap_or_else(Instant::now)), if unused.is_some() => {
                    ready = None;
                    continue;
                }
            }
        }
        lc.write().unwrap().port_forward = (remote_host.clone(), remote_port);
        let attempt = state.attempt();
        kept = kept.filter(|k| Instant::now() < k.1);
        match connect_and_login(
            &id,
            &password,
            &mut ui_receiver,
            interface.clone(),
            forward.as_mut(),
            key,
            token,
            is_rdp,
            &state,
            &mut kept,
        )
        .await
        {
            Ok(Login::Tunnel(tunnel, sent)) => {
                let live = attempt.live();
                let stale = match &rdp {
                    Some(r) => r.is_stale(&lc.read().unwrap()),
                    None => false,
                };
                if stale {
                    // The program holds a login for the device as it was, and `mstsc` cannot be told
                    // to drop it. It loses this connection, and by listening at another address no
                    // later one of its own gets through either; the user gets a new program.
                    // 程序手里有给原来那台设备的登录信息，又没法让 `mstsc` 丢掉。所以断开它这条连接，并改到
                    // 另一个地址上监听，使它以后也连不进来，再为用户启动新的程序。
                    log::warn!("the key of {id} has changed: starting the rdp program anew");
                    forward = None;
                    // Before the old one goes, so that its address is not taken again.
                    let new = Rdp::new().await?;
                    if new.is_none() {
                        state.listener_lost(port);
                        interface.on_error(qrd_rdp::NO_ADDRESS);
                        break;
                    }
                    rdp = new;
                }
                match (forward, rdp.as_mut()) {
                    (Some(forward), _) => carry(tunnel, sent, forward, live, interface.clone()),
                    (None, Some(rdp)) => {
                        rdp.launch(&lc);
                        ready = Some((tunnel, live, Instant::now() + WAIT_FOR_RDP));
                    }
                    (None, None) => {}
                }
            }
            Ok(Login::Closed) => {
                attempt.cancel();
                break;
            }
            Ok(Login::Refused) => {
                state.listener_lost(port);
                break;
            }
            Err(err) => {
                drop(attempt);
                interface.on_establish_connection_error(err.to_string());
            }
            Ok(Login::GaveUp) => {}
        }
    }
    Ok(())
}

async fn connect_and_login(
    id: &str,
    password: &str,
    ui_receiver: &mut mpsc::UnboundedReceiver<Data>,
    interface: impl Interface,
    // `None`: the program is started afterwards.
    mut forward: Option<&mut Framed<TcpStream, BytesCodec>>,
    key: &str,
    token: &str,
    is_rdp: bool,
    state: &TunnelState,
    // A login the user typed and this port has not sent yet; the last one counts. It stays here if
    // the connection comes to nothing before it could be sent.
    // 用户输入了、本端口还没发出的登录，以最后一次为准。还没发出连接就失败时，它留在这里。
    kept: &mut Kept,
) -> ResultType<Login> {
    let conn_type = if is_rdp {
        ConnType::RDP
    } else {
        ConnType::PORT_FORWARD
    };
    let lc = interface.get_lch();
    let target = lc.read().unwrap().port_forward.clone();
    let mut held = Vec::new();
    let start = Client::start(id, key, token, conn_type, interface.clone());
    let Some(started) = unless_closed(ui_receiver, &mut held, start).await else {
        return Ok(Login::Closed);
    };
    let mut early = Vec::new();
    for d in held {
        match Typed::of(d, state) {
            Ok(t) => *kept = keep(t),
            Err(d) => early.push(d),
        }
    }
    let ((mut stream, direct, pk, kcp, stream_type, _first_addr), (feedback, rendezvous_server)) =
        started?;
    log::info!("tunnel to {id} over {stream_type}");
    let mut own = Own {
        target,
        lan: lc.read().unwrap().qrd_lan.clone(),
        identity: Default::default(),
        hash: None,
    };
    interface.update_direct(Some(direct));
    // Doc 72 §2: before anything goes to a device whose key has changed.
    let secured = stream.is_secured();
    let Some(identity) =
        qrd_identity::check(&interface, ui_receiver, key, pk.as_deref(), secured).await
    else {
        return Ok(refused(ui_receiver));
    };
    let untrusted = identity.untrusted();
    own.identity = identity;
    if untrusted {
        // Typed for the device as it was.
        // 这些是为原来那台设备输入的。
        *kept = None;
        early.clear();
    }
    match crate::client::QrdInsecure::of(
        stream.is_secured(),
        crate::common::is_direct_ip_access(id),
    ) {
        None => {}
        // QRD (doc 29c C-1): not asked here (as before); logged so that a
        // plaintext forward can at least be found afterwards.
        Some(crate::client::QrdInsecure::DirectIp) => {
            log::warn!("qrd-insecure: port forward to {id} over direct IP is not encrypted")
        }
        Some(kind) => {
            if !confirm_insecure_connection(&interface, ui_receiver, kind).await {
                return Ok(refused(ui_receiver));
            }
        }
    }
    // Doc 30 (b50): a LAN device seen for the first time.
    if !crate::client::confirm_lan_device(&interface, ui_receiver).await {
        return Ok(refused(ui_receiver));
    }
    let mut buffer = Vec::new();
    // The program has closed, or at least sends nothing more; until then what it sent can still go.
    // 程序已经关闭，或至少不再发送；在这个时刻之前，它发过的内容还可以送出去。
    let mut ended: Option<Instant> = None;
    let mut received = false;

    let _keep_it = hc_connection(feedback, rendezvous_server, token).await;

    let logins = state.logins();
    let mut others = logins.watch();
    // The device's challenge, as long as nothing has answered it.
    let mut greeting: Option<Hash> = None;
    // Another port was trying a password, and this one waited to hear about it.
    let mut waited = false;
    let mut turn: Option<Turn> = None;
    let mut asked_2fa = false;
    for d in early {
        send_message(d, &mut stream).await;
    }
    loop {
        // Each wrong password counts at the device. So a typed one goes instead of the saved one, not
        // after it, and neither goes while another port waits to hear about one.
        // 每个错误密码都会被对方计数。所以手工输入的密码是代替保存的密码，而不是接在它后面；别的端口正在
        // 等结果时，两者都先不发。
        others.borrow_and_update();
        if own.hash.is_some() {
            if let Some(id) = kept.as_ref().map(|k| k.0.id) {
                match logins.claim(id) {
                    Claim::Wait => waited = true,
                    Claim::Drop => *kept = None,
                    Claim::Later => {
                        *kept = None;
                        if waited || greeting.is_none() {
                            return Ok(Login::GaveUp);
                        }
                    }
                    Claim::Send(mine) => {
                        if greeting.take().is_some() {
                            lc.write().unwrap().qrd_forget_given_passwords();
                        }
                        turn = mine;
                        if let Some((t, _)) = kept.take() {
                            let (os_username, os_password, password, remember) = t.login;
                            own.identity.set_typed(!password.is_empty());
                            own.put_back(&lc);
                            interface
                                .handle_login_from_ui(
                                    os_username,
                                    os_password,
                                    password,
                                    remember,
                                    &mut stream,
                                )
                                .await;
                        }
                    }
                }
            }
            if untrusted && kept.is_none() && greeting.take().is_some() {
                own.put_back(&lc);
                qrd_login_to_be_asked(lc.clone(), &mut stream).await;
            }
            if kept.is_none() && greeting.is_some() {
                let given = lc.read().unwrap().qrd_password_given();
                match logins.claim_saved(waited, given) {
                    Claim::Wait => waited = true,
                    Claim::Later => return Ok(Login::GaveUp),
                    Claim::Drop => {
                        greeting = None;
                        // The window asks already if this one was waiting.
                        if !waited {
                            own.put_back(&lc);
                            qrd_login_to_be_asked(lc.clone(), &mut stream).await;
                        }
                    }
                    Claim::Send(mine) => {
                        if let Some(hash) = greeting.take() {
                            own.put_back(&lc);
                            interface.handle_hash(password, hash, &mut stream).await;
                        }
                        // Without a password there is nothing to wait for.
                        turn = mine.filter(|_| lc.read().unwrap().qrd_sent_password());
                    }
                }
            }
        }
        tokio::select! {
            res = timeout(READ_TIMEOUT, stream.next()) => match res {
                Err(_) => {
                    bail!("Timeout");
                }
                Ok(Some(Ok(bytes))) => {
                    if !received {
                        received = true;
                        interface.update_received(true);
                    }
                    let msg_in = Message::parse_from_bytes(&bytes)?;
                    match msg_in.union {
                        Some(message::Union::Hash(hash)) => {
                            own.hash = Some(hash.clone());
                            greeting = Some(hash);
                        }
                        Some(message::Union::LoginResponse(lr)) => match lr.union {
                            Some(login_response::Union::Error(err)) => {
                                let two_step = err == REQUIRE_2FA || err == LOGIN_MSG_2FA_WRONG;
                                asked_2fa |= two_step;
                                if !qrd_identity::password_stands(&err) {
                                    own.identity.set_typed(false);
                                }
                                let again = interface.handle_login_error(&err);
                                // Only what the device says about the password is a verdict. If the
                                // target is out of reach, say, the next port tries the same one.
                                // While the two-step code is due the others wait.
                                // 只有对方针对密码说的话才算结论；例如目标连不上时，由下一个端口接着试
                                // 同一个密码。等两步验证码期间，其余端口继续等。
                                let over = if two_step { None } else { turn.take() };
                                if let Some(turn) = over {
                                    turn.settle(match err.as_str() {
                                        LOGIN_MSG_PASSWORD_WRONG | LOGIN_MSG_PASSWORD_EMPTY => {
                                            Verdict::Wrong
                                        }
                                        e if qrd_says_later(e) => Verdict::Later,
                                        _ => Verdict::Open,
                                    });
                                }
                                if !again {
                                    return Ok(Login::GaveUp);
                                }
                            }
                            Some(login_response::Union::PeerInfo(pi)) => {
                                if let Some(turn) = turn.take() {
                                    turn.settle(Verdict::Good);
                                }
                                own.put_back(&lc);
                                interface.handle_peer_info(pi);
                                break;
                            }
                            _ => {}
                        }
                        Some(message::Union::TestDelay(t)) => {
                            interface.handle_test_delay(t, &mut stream).await;
                        }
                        _ => {}
                    }
                }
                Ok(Some(Err(err))) => {
                    bail!("Connection closed: {}", err);
                }
                _ => {
                    bail!("Reset by the peer");
                }
            },
            Ok(_) = others.changed() => {}
            d = ui_receiver.recv() => {
                let Some(d) = d else {
                    return Ok(Login::Closed);
                };
                match Typed::of(d, state) {
                    Ok(t) => *kept = keep(t),
                    Err(Data::Close) => return Ok(Login::Closed),
                    // Meant for the connection that was asked for it.
                    Err(Data::Message(m)) if m.has_auth_2fa() && !asked_2fa => {}
                    Err(d) => send_message(d, &mut stream).await,
                }
            },
            res = async {
                match forward.as_mut() {
                    Some(f) => f.next().await,
                    None => std::future::pending().await,
                }
            }, if ended.is_none() && buffer.len() < LOGIN_KEEPS => match res {
                Some(Ok(bytes)) => buffer.extend(bytes),
                None if !buffer.is_empty() => ended = Some(Instant::now() + LOGIN_AFTER_END),
                _ => return Ok(Login::GaveUp),
            },
            _ = sleep_until(ended.unwrap_or_else(Instant::now)), if ended.is_some() => {
                log::warn!(
                    "a program sent {} bytes and closed; no login to {id} in time to pass them on",
                    buffer.len()
                );
                return Ok(Login::GaveUp);
            }
        }
    }
    let encrypted = stream.start_tunnel();
    interface.qrd_encryption(if encrypted { "new" } else { "none" });
    if !encrypted {
        log::warn!("the tunnel to {id} is not encrypted");
    }
    let caps = own.hash.as_ref().map_or(0, |h| h.qrd_caps);
    let says_end = caps & CAP_TUNNEL_END != 0 && stream.can_say_end();
    let tunnel = Tunnel {
        stream,
        kcp,
        says_end,
        direct: direct && hbb_common::config::Config::get_socks().is_none(),
    };
    Ok(Login::Tunnel(tunnel, buffer))
}

/// A prompt that ends with "no" does not say why. A removed port has no sender
/// any more.
///
/// 询问以“否”结束时不说明原因；端口已被删除时，发送端已不存在。
fn refused(ui_receiver: &mpsc::UnboundedReceiver<Data>) -> Login {
    if ui_receiver.is_closed() {
        Login::Closed
    } else {
        Login::Refused
    }
}

/// What the user does in the window during the login, besides the login itself.
async fn send_message(d: Data, stream: &mut Stream) {
    if let Data::Message(msg) = d {
        allow_err!(stream.send(&msg).await);
    }
}

/// Shown when a tunnel's device does not answer any more.
const NO_ANSWER: &str = "qrd_tunnel_no_answer";

/// `sent`: what the program has sent already. If anything is returned, one of the two sides may not have
/// read everything yet, and [`LastPart::finish`] must follow.
async fn run_forward(
    forward: Framed<TcpStream, BytesCodec>,
    stream: Stream,
    sent: Vec<u8>,
    says_end: bool,
    direct: bool,
) -> ResultType<Rest> {
    run_forward_with(forward, stream, sent, says_end, direct, SILENCE).await
}

type Rest = Option<(LastPart, Stream)>;

/// Carries the bytes of one tunnel until it ends. `silence`: [`SILENCE`], shorter in tests.
///
/// Signs of life are only asked for on an encrypted v2 tunnel, and the device only counts as gone
/// after it has sent one: older versions never do, and their silence means nothing.
///
/// 传送一条隧道的数据，直到它结束。`silence` 即 [`SILENCE`]，测试里用较短的值。只有 v2 加密的隧道才要求
/// 存活信号；设备发过信号之后又没了动静，才算失联：旧版本从不发，安静不说明什么。
async fn run_forward_with(
    forward: Framed<TcpStream, BytesCodec>,
    stream: Stream,
    sent: Vec<u8>,
    says_end: bool,
    direct: bool,
    silence: Duration,
) -> ResultType<Rest> {
    log::info!("new port forwarding connection started");
    let mut stream = stream;
    let mut pump = Pump::new(forward, None, says_end);
    pump.set_direct(direct);
    if stream.enc_version() >= 2 {
        pump.beat(&mut stream)?;
    }
    pump.send_first(&mut stream, sent.into())?;
    // Known once the device has sent a sign of life.
    let mut dead_at: Option<Instant> = None;
    let mut late = false;
    loop {
        let expected = dead_at.filter(|_| pump.reads_tunnel());
        let step = tokio::select! {
            step = pump.step(&mut stream) => step,
            _ = sleep_until(expected.unwrap_or_else(Instant::now)), if expected.is_some() => {
                // This computer may have been asleep: what came meanwhile is read first.
                // 本机刚才可能睡着了：先读完期间收到的内容。
                if !late {
                    late = true;
                    dead_at = Some(Instant::now() + silence / 5);
                    continue;
                }
                // It may have been held up again, and then both were possible at once.
                // 期间可能又停顿过，那么计时到点与收到内容会同时出现。
                match pump.last_look(&mut stream).await {
                    Some(step) => step,
                    None => bail!(NO_ANSWER),
                }
            }
        };
        let heard = match step {
            Step::Beat => true,
            // Nothing was read while the local program was slow.
            Step::FromTunnel | Step::LocalWritten => dead_at.is_some(),
            Step::FromLocal => false,
            Step::WriteFailed(e) => {
                log::warn!("tunnel: {e}");
                false
            }
            Step::End(e) if pump.is_whole() => {
                #[cfg(test)]
                crate::kcp_stream::diag::note(format!("whole, ended by: {e}"));
                log::info!("the tunnel ended: {e}");
                break;
            }
            Step::End(e) => {
                #[cfg(test)]
                crate::kcp_stream::diag::note(format!("broken off by: {e}"));
                log::warn!("the tunnel broke off: {e}");
                break;
            }
        };
        if heard {
            late = false;
            dead_at = Some(Instant::now() + silence);
        }
    }
    Ok(pump.close(&mut stream).map(|last| (last, stream)))
}

#[cfg(test)]
mod qrd_tunnel_tests {
    use super::*;
    use crate::qrd_tunnel_beats::send_beat;
    use hbb_common::{
        sodiumoxide::crypto::secretbox,
        tcp::Encrypt,
        tokio::io::{AsyncReadExt, AsyncWriteExt},
    };

    const MARK: &[u8] = b"PLAINTEXT-MARKER";

    /// client <-> run_forward <-> a wire that keeps a copy <-> the controlled
    /// side's loop, which echoes. Returns what went over the wire.
    /// The program sends the first `before` bytes before there is a tunnel.
    async fn run(v2: bool, data: Vec<u8>, before: usize) -> Vec<u8> {
        let first = data[..before].to_vec();
        let wire = Arc::new(Mutex::new(Vec::new()));
        let far = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let far_addr = far.local_addr().unwrap();
        let tap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap_addr = tap.local_addr().unwrap();
        let w = wire.clone();
        tokio::spawn(async move {
            let (a, _) = tap.accept().await.unwrap();
            let b = TcpStream::connect(far_addr).await.unwrap();
            let (ar, aw) = a.into_split();
            let (br, bw) = b.into_split();
            for (mut r, mut out) in [(ar, bw), (br, aw)] {
                let w = w.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n @ 1..) = r.read(&mut buf).await {
                        w.lock().unwrap().extend_from_slice(&buf[..n]);
                        out.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });
        let key = secretbox::gen_key();
        let enc = |controller| {
            if v2 {
                Encrypt::new_v2(key.clone(), &[b"t"], controller).unwrap()
            } else {
                Encrypt::new(key.clone())
            }
        };
        let (near_enc, far_enc) = (enc(true), enc(false));
        tokio::spawn(async move {
            let (s, a) = far.accept().await.unwrap();
            let mut s = Stream::from(s, a);
            s.set_encrypt(far_enc);
            assert_eq!(s.start_tunnel(), v2);
            while let Some(Ok(b)) = s.next().await {
                s.send_tunnel(b.into()).await.unwrap();
            }
        });
        let s = TcpStream::connect(tap_addr).await.unwrap();
        let mut s = Stream::from(s, tap_addr);
        s.set_encrypt(near_enc);
        assert_eq!(s.start_tunnel(), v2);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (fwd, _) = l.accept().await.unwrap();
        let done = tokio::spawn(run_forward(
            Framed::new(fwd, BytesCodec::new()),
            s,
            first,
            false,
            false,
        ));
        let (mut ur, mut uw) = user.into_split();
        let sent = data.clone();
        let writer = tokio::spawn(async move {
            uw.write_all(&sent[before..]).await.unwrap();
            uw
        });
        let mut back = vec![0u8; data.len()];
        timeout(60_000, ur.read_exact(&mut back))
            .await
            .expect("everything came back")
            .unwrap();
        assert!(back == data, "the same bytes came back");
        // The user's program closes: the tunnel ends.
        let writer = timeout(5_000, writer).await.expect("everything was sent");
        drop(writer.unwrap());
        drop(ur);
        let done = timeout(5_000, done).await.expect("the tunnel ended");
        done.unwrap().unwrap();
        let w = wire.lock().unwrap().clone();
        w
    }

    fn data() -> Vec<u8> {
        let mut d: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        d[1000..1000 + MARK.len()].copy_from_slice(MARK);
        d
    }

    fn seen(wire: &[u8]) -> bool {
        wire.windows(MARK.len()).any(|w| w == MARK)
    }

    #[tokio::test]
    async fn qrd_tunnel_v2_is_encrypted() {
        assert!(!seen(&run(true, data(), 0).await));
    }

    type Running = tokio::task::JoinHandle<ResultType<Rest>>;

    /// A tunnel to a device that `far` stands for; returns its end and a local program.
    async fn tunnel(v2: bool) -> (Stream, TcpStream, Running) {
        tunnel_with_silence(v2, Duration::from_millis(500)).await
    }

    async fn tunnel_with_silence(v2: bool, silence: Duration) -> (Stream, TcpStream, Running) {
        let key = secretbox::gen_key();
        let enc = |controller| match v2 {
            true => Encrypt::new_v2(key.clone(), &[b"t"], controller).unwrap(),
            false => Encrypt::new(key.clone()),
        };
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let mut near = Stream::from(TcpStream::connect(addr).await.unwrap(), addr);
        near.set_encrypt(enc(true));
        near.start_tunnel();
        let (s, a) = l.accept().await.unwrap();
        let mut far = Stream::from(s, a);
        far.set_encrypt(enc(false));
        far.start_tunnel();
        let user = TcpStream::connect(addr).await.unwrap();
        let (fwd, _) = l.accept().await.unwrap();
        let fwd = Framed::new(fwd, BytesCodec::new());
        let run = tokio::spawn(run_forward_with(
            fwd,
            near,
            Vec::new(),
            false,
            false,
            silence,
        ));
        (far, user, run)
    }

    /// Much that was sent before the login: the device answers each part before it reads the next, so
    /// the answers have to be read meanwhile.
    #[tokio::test]
    async fn qrd_tunnel_reads_while_it_sends_what_came_before() {
        let data = data().repeat(6);
        for v2 in [true, false] {
            run(v2, data.clone(), data.len()).await;
            run(v2, data.clone(), data.len() / 2).await;
        }
    }

    #[tokio::test]
    async fn qrd_tunnel_notices_that_the_device_is_gone() {
        let (mut far, mut user, run) = tunnel(true).await;
        // The question comes first, and reaches no program as data.
        assert!(timeout(5_000, far.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .is_empty());
        for _ in 0..8 {
            send_beat(&mut far).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(!run.is_finished());
        far.send_tunnel(b"abc"[..].into()).await.unwrap();
        let mut got = [0; 3];
        user.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"abc");
        // No more power: the connection stays open and says nothing.
        let err = timeout(5_000, run).await.unwrap().unwrap().err().unwrap();
        assert_eq!(err.to_string(), NO_ANSWER);
        drop(far);
    }

    /// The line stands still for longer than the limit while the device sends its signs of life. They
    /// count, whatever else becomes possible at the same moment.
    #[tokio::test]
    async fn qrd_tunnel_reads_what_came_before_it_gives_up() {
        const LIMIT: Duration = Duration::from_secs(3);
        let all = (0..10).map(|_| async {
            let (mut far, user, run) = tunnel_with_silence(true, LIMIT).await;
            send_beat(&mut far).await;
            let (mut from, mut to) = user.into_split();
            let upload = tokio::spawn(async move {
                let block = vec![7u8; 1 << 20];
                while to.write_all(&block).await.is_ok() {}
            });
            // At first nobody reads at the device, so the sender is stuck. Then some goes on, and it is
            // stuck again. The signs of life go on all the time, however busy this machine is.
            let start = Instant::now();
            let device = async {
                let mut beat = tokio::time::interval(LIMIT / 5);
                let mut read = 0;
                loop {
                    let reads = read < 20 && start.elapsed() > LIMIT * 8 / 5;
                    tokio::select! {
                        biased;
                        _ = beat.tick() => send_beat(&mut far).await,
                        frame = far.next(), if reads => {
                            frame.expect("closed").unwrap();
                            read += 1;
                            if read == 20 {
                                far.send_tunnel(b"abc"[..].into()).await.unwrap();
                            }
                        }
                    }
                }
            };
            let mut got = [0; 3];
            let read = async {
                tokio::select! {
                    r = from.read_exact(&mut got) => { r.unwrap(); }
                    _ = device => {}
                }
            };
            timeout(120_000, read).await.unwrap();
            assert!(!run.is_finished());
            upload.abort();
        });
        hbb_common::futures::future::join_all(all).await;
    }

    /// The program is held up while a sign of life comes, until the time for it is over: it counts.
    #[tokio::test]
    async fn qrd_tunnel_reads_what_came_while_it_was_held_up() {
        const LIMIT: Duration = Duration::from_secs(5);
        // The time is over after the limit and again a fifth later. In between it must be held up.
        for _ in 0..5 {
            let mut all = Vec::new();
            for _ in 0..20 {
                all.push(tunnel_with_silence(true, LIMIT).await);
            }
            let start = Instant::now();
            for (far, ..) in &mut all {
                send_beat(far).await;
            }
            let sent = start.elapsed();
            tokio::time::sleep(LIMIT * 11 / 10).await;
            for (far, ..) in &mut all {
                send_beat(far).await;
            }
            let late = start.elapsed() > LIMIT * 23 / 20 || sent > LIMIT / 20;
            std::thread::sleep(LIMIT / 5);
            if late {
                // This machine is too busy to tell.
                continue;
            }
            tokio::time::sleep(LIMIT / 5).await;
            let gone = all.iter().filter(|(.., run)| run.is_finished()).count();
            assert_eq!(gone, 0, "of {} given up", all.len());
            return;
        }
        panic!("this machine is too busy");
    }

    /// A device up to b76 never sends a sign of life; its silence is not a failure.
    #[tokio::test]
    async fn qrd_tunnel_does_not_expect_what_an_old_device_cannot_do() {
        for v2 in [true, false] {
            let (mut far, user, run) = tunnel(v2).await;
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            assert!(!run.is_finished());
            far.send_tunnel(b"abc"[..].into()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            assert!(!run.is_finished());
            drop(user);
            timeout(5_000, run).await.unwrap().unwrap().unwrap();
        }
    }

    /// The device's end stands for one up to b76: it reads nothing while it writes. One end that
    /// does is enough.
    #[tokio::test]
    async fn qrd_tunnel_does_not_stand_still_with_an_old_device() {
        let data: Vec<u8> = (0..40_000_000u32).map(|i| (i % 251) as u8).collect();
        run(false, data, 0).await;
    }

    /// Old peers: bare, as before (and the check above can see it).
    #[tokio::test]
    async fn qrd_tunnel_v1_is_bare() {
        assert!(seen(&run(false, data(), 0).await));
    }
}

#[cfg(test)]
mod qrd_port_tests {
    use super::*;

    #[tokio::test]
    async fn qrd_forward_port_belongs_to_one_session() {
        // Never listened on, so any number does; the other tests' are above 22000.
        let held = PortHeld::new(7).await.unwrap();
        assert!(PortHeld::try_new(7).is_none());
        assert!(PortHeld::new(7).await.is_none());
        // Removed and added again: the new one gets it as soon as the old one is gone.
        let again = tokio::spawn(PortHeld::new(7));
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(held);
        let again = again.await.unwrap();
        assert!(again.is_some() && PortHeld::try_new(7).is_none());
        drop(again);
        assert!(PortHeld::try_new(7).is_some());
    }
}

/// Only so that a broken test ends: nothing a test checks depends on it.
#[cfg(test)]
const PATIENCE: u64 = 60_000;

/// Until `listen` listens on `port`: it does so in one step with taking the port, and the tests run
/// on one thread.
#[cfg(test)]
async fn until_listening(port: u16) {
    let taken = async {
        while !matches!(&*PORTS.lock().unwrap(), Some(p) if p.contains(&port)) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(PATIENCE, taken).await.expect("does not listen");
}

#[cfg(test)]
mod qrd_close_tests {
    use super::*;
    use async_trait::async_trait;
    use hbb_common::tokio::sync::Notify;

    #[derive(Clone)]
    struct Ui {
        lc: Arc<RwLock<LoginConfigHandler>>,
        asked: Arc<Notify>,
        id: String,
    }

    #[async_trait]
    impl Interface for Ui {
        fn send(&self, _: Data) {}
        fn msgbox(&self, _: &str, _: &str, _: &str, _: &str) {}
        fn handle_login_error(&self, _: &str) -> bool {
            true
        }
        fn handle_peer_info(&self, _: PeerInfo) {}
        fn set_multiple_windows_session(&self, _: Vec<WindowsSession>) {}
        // Where the real one asks for the password.
        async fn handle_hash(&self, _: &str, _: Hash, _: &mut Stream) {
            self.asked.notify_one();
        }
        async fn handle_login_from_ui(
            &self,
            _: String,
            _: String,
            _: String,
            _: bool,
            _: &mut Stream,
        ) {
        }
        async fn handle_test_delay(&self, _: TestDelay, _: &mut Stream) {}
        fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
            self.lc.clone()
        }
        fn get_id(&self) -> String {
            self.id.clone()
        }
    }

    enum Phase {
        /// No local program yet.
        Idle,
        /// The device accepts the connection and says nothing.
        Connecting,
        /// The device waits for the password.
        Password,
    }

    /// `listen` up to `phase`; then the session is closed, by a command or by
    /// dropping the sender. It has to end and free the port at once.
    async fn closes(phase: Phase, by_command: bool) {
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id = peer.local_addr().unwrap().to_string();
        let asks = matches!(phase, Phase::Password);
        let accepted = Arc::new(Notify::new());
        let a = accepted.clone();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Some((s, addr)) = crate::qrd_test_accept::accepted(&peer).await {
                let mut s = Stream::from(s, addr);
                if asks {
                    let mut m = Message::new();
                    m.set_hash(Hash::default());
                    s.send(&m).await.ok();
                }
                open.push(s);
                a.notify_one();
            }
        });
        let ui = Ui {
            lc: Default::default(),
            asked: Default::default(),
            id: id.clone(),
        };
        let port = crate::common::qrd_unused_port();
        let (tx, rx) = mpsc::unbounded_channel();
        let state = TunnelState::default();
        let (ui2, state2) = (ui.clone(), state.clone());
        let done = tokio::spawn(async move {
            let lc = ui2.lc.clone();
            let host = "localhost".to_owned();
            listen(
                id,
                "".to_owned(),
                port as _,
                ui2,
                rx,
                "",
                "",
                lc,
                host,
                1,
                state2,
            )
            .await
        });
        let mut local = None;
        // Not a connection for `Idle`: that would be an attempt.
        // `Idle` 不能连进去，否则就成了一次连接尝试。
        if matches!(phase, Phase::Idle) {
            until_listening(port).await;
            assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
        } else {
            until_listening(port).await;
            local = Some(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        match phase {
            Phase::Idle => {}
            Phase::Connecting => timeout(PATIENCE, accepted.notified()).await.unwrap(),
            Phase::Password => timeout(PATIENCE, ui.asked.notified()).await.unwrap(),
        }
        if !matches!(phase, Phase::Idle) {
            assert!(local.is_some());
            assert_eq!(state.name(false), "connecting");
        }
        // A program that outlives the session, as `mstsc` may. It must not
        // inherit the port; `spawn` returns once it runs.
        // 一个比会话活得更久的程序（`mstsc` 就可能这样），它不能继承这个端口；`spawn` 返回时
        // 它已经在运行。
        #[cfg(unix)]
        let mut program = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let _keep = if by_command {
            tx.send(Data::Close).ok();
            Some(tx)
        } else {
            drop(tx);
            None
        };
        // At once, not when the device or the program gives up; no such wait is as short.
        timeout(10_000, done)
            .await
            .expect("ends at once")
            .unwrap()
            .unwrap();
        // Nobody listens there any more. Not at once: a process that another test
        // is just starting holds a copy of every socket until its `exec`.
        // 不再有人监听。不要求立刻：别的测试正在启动的子进程，在 `exec` 之前持有所有套接字的
        // 副本。
        let mut freed = false;
        for _ in 0..1_500 {
            freed = TcpStream::connect(("127.0.0.1", port)).await.is_err();
            if freed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        #[cfg(unix)]
        {
            let running = matches!(program.try_wait(), Ok(None));
            program.kill().ok();
            program.wait().ok();
            assert!(running);
        }
        assert!(freed, "the port is still open");
        // Closing is the user's wish, not a failed connection.
        assert_eq!(state.name(false), "connected");
    }

    #[tokio::test]
    async fn qrd_forward_closes_while_waiting_for_a_program() {
        closes(Phase::Idle, true).await;
        closes(Phase::Idle, false).await;
    }

    #[tokio::test]
    async fn qrd_forward_closes_while_connecting() {
        closes(Phase::Connecting, true).await;
        closes(Phase::Connecting, false).await;
    }

    #[tokio::test]
    async fn qrd_forward_closes_while_asking_for_the_password() {
        closes(Phase::Password, true).await;
        closes(Phase::Password, false).await;
    }

    #[test]
    fn qrd_rdp_login_is_the_sessions_own() {
        let of = |user: &str, pass: &str| {
            let mut c = PeerConfig::default();
            for (k, v) in [("rdp_username", user), ("rdp_password", pass)] {
                c.options.insert(k.to_owned(), v.to_owned());
            }
            c
        };
        let (a, b) = (of("user-a", "pass-a"), of("user-b", "pass-b"));
        let none = PeerConfig::default();
        // B was read last; A still gets its own.
        rdp_login(&b);
        let l = rdp_login(&a);
        assert!(l.username == "user-a" && l.password == "pass-a");
        let l = rdp_login(&none);
        assert!(l.username.is_empty() && l.password.is_empty());
    }
}

#[cfg(test)]
mod qrd_login_tests {
    use super::*;
    use crate::client::qrd_fake_net::{self, Answer, FakeNet, Leg, Setup};
    use async_trait::async_trait;
    use hbb_common::{
        sha2::{Digest, Sha256},
        sodiumoxide::crypto::sign,
        tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            sync::{mpsc::unbounded_channel, watch, Semaphore},
        },
    };

    thread_local! {
        // Each test has a thread of its own.
        static LATER: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
    }

    /// Logs in like the real session; shows nothing.
    #[derive(Clone)]
    struct Ui {
        lc: Arc<RwLock<LoginConfigHandler>>,
        id: String,
    }

    #[async_trait]
    impl Interface for Ui {
        fn send(&self, _: Data) {}
        fn msgbox(&self, _: &str, _: &str, _: &str, _: &str) {}
        fn handle_login_error(&self, err: &str) -> bool {
            handle_login_error(self.lc.clone(), err, self)
        }
        fn handle_peer_info(&self, pi: PeerInfo) {
            let mut lc = self.lc.write().unwrap();
            if !lc.get_id().is_empty() {
                lc.handle_peer_info(&pi);
            }
        }
        fn set_multiple_windows_session(&self, _: Vec<WindowsSession>) {}
        async fn handle_hash(&self, pass: &str, hash: Hash, peer: &mut Stream) {
            handle_hash(self.lc.clone(), pass, hash, self, peer).await;
        }
        async fn handle_login_from_ui(
            &self,
            os_username: String,
            os_password: String,
            password: String,
            remember: bool,
            peer: &mut Stream,
        ) {
            handle_login_from_ui(
                self.lc.clone(),
                os_username,
                os_password,
                password,
                remember,
                peer,
            )
            .await;
        }
        /// Echoes, as the real one does: see `Seen::Ready`.
        async fn handle_test_delay(&self, t: TestDelay, peer: &mut Stream) {
            peer.send(&delay_test(t.from_client)).await.ok();
        }
        fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
            self.lc.clone()
        }
        fn get_id(&self) -> String {
            self.id.clone()
        }
    }

    const SALT: &str = "salt";

    fn proof(password: &str, challenge: &str) -> Vec<u8> {
        let h1 = Sha256::digest([password, SALT].concat().as_bytes());
        Sha256::digest([&h1[..], challenge.as_bytes()].concat())[..].to_vec()
    }

    fn delay_test(from_client: bool) -> Message {
        let mut m = Message::new();
        m.set_test_delay(TestDelay {
            from_client,
            ..Default::default()
        });
        m
    }

    /// What the device saw of a connection. The tests wait for these and never for a quiet moment:
    /// how long nothing happens says nothing on a busy machine.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Seen {
        Accepted(usize),
        Login(usize),
        /// The port has read the challenge and done what it does with it: it answered a message the
        /// device sent after the challenge.
        Ready(usize),
        /// A message the test gave to the port, see [`Device::caught_up`].
        Mark(usize),
        /// The connection is over, and everything the port sent has been read.
        Over(usize),
    }

    /// Accepts connections, counted from 0, and sends each its own challenge `c<n>`. The first one
    /// of every tunnel is only the probe for a LAN port, so the login of the first tunnel comes on
    /// number 1, that of the second on 3.
    struct Device {
        id: String,
        rx: mpsc::UnboundedReceiver<(Seen, Option<LoginRequest>)>,
        seen: Vec<Seen>,
        logins: Vec<(usize, LoginRequest)>,
        /// Only the connections below this number get their challenge.
        greet: watch::Sender<usize>,
        /// Closed at first: the answers to the logins that have a password.
        answer: Arc<Semaphore>,
    }

    /// May answer a login that has a password with an error and end the connection. It is told
    /// whether the password was right.
    type Instead = fn(&LoginRequest, bool) -> Option<&'static str>;

    impl Device {
        /// `password`: without one it never answers a login.
        async fn new(password: Option<&'static str>) -> Self {
            Self::with(0, usize::MAX, password, |_, _| None).await
        }

        async fn with(
            port: u16,
            greet: usize,
            password: Option<&'static str>,
            instead: Instead,
        ) -> Self {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .unwrap();
            let id = l.local_addr().unwrap().to_string();
            let (tx, rx) = unbounded_channel();
            let (greet, greeted) = watch::channel(greet);
            let answer = Arc::new(Semaphore::new(0));
            let answers = answer.clone();
            tokio::spawn(async move {
                let mut n = 0;
                while let Some((s, addr)) = crate::qrd_test_accept::accepted(&l).await {
                    let mut s = Stream::from(s, addr);
                    let (mut greeted, answers) = (greeted.clone(), answers.clone());
                    let tx = tx.clone();
                    tx.send((Seen::Accepted(n), None)).ok();
                    tokio::spawn(async move {
                        while *greeted.borrow_and_update() <= n {
                            tokio::select! {
                                Ok(_) = greeted.changed() => {}
                                // Nothing but marks can come before the challenge.
                                Some(Ok(_)) = s.next() => {
                                    tx.send((Seen::Mark(n), None)).ok();
                                }
                                else => break,
                            }
                        }
                        Self::talk(n, s, &tx, password, instead, &answers).await;
                        tx.send((Seen::Over(n), None)).ok();
                    });
                    n += 1;
                }
            });
            Self {
                id,
                rx,
                seen: Vec::new(),
                logins: Vec::new(),
                greet,
                answer,
            }
        }

        async fn talk(
            n: usize,
            mut s: Stream,
            tx: &mpsc::UnboundedSender<(Seen, Option<LoginRequest>)>,
            password: Option<&'static str>,
            instead: Instead,
            answer: &Semaphore,
        ) {
            let mut m = Message::new();
            m.set_hash(Hash {
                salt: SALT.to_owned(),
                challenge: format!("c{n}"),
                ..Default::default()
            });
            s.send(&m).await.ok();
            s.send(&delay_test(false)).await.ok();
            // The answer to the last login, and whether it ends the connection.
            let mut due = None;
            loop {
                let b = tokio::select! {
                    Ok(_) = answer.acquire(), if due.is_some() => {
                        let Some((r, last)) = due.take() else {
                            continue;
                        };
                        let mut m = Message::new();
                        m.set_login_response(r);
                        s.send(&m).await.ok();
                        if last {
                            break;
                        }
                        continue;
                    }
                    Some(Ok(b)) = s.next() => b,
                    else => break,
                };
                let lr = match Message::parse_from_bytes(&b).unwrap().union {
                    Some(message::Union::LoginRequest(lr)) => lr,
                    Some(message::Union::TestDelay(t)) => {
                        let seen = if t.from_client {
                            Seen::Mark(n)
                        } else {
                            Seen::Ready(n)
                        };
                        tx.send((seen, None)).ok();
                        continue;
                    }
                    _ => continue,
                };
                let good = password
                    .filter(|_| !lr.password.is_empty())
                    .map(|p| lr.password[..] == proof(p, &format!("c{n}"))[..]);
                let other = good.and_then(|g| instead(&lr, g));
                tx.send((Seen::Login(n), Some(lr))).ok();
                let Some(good) = good else {
                    continue;
                };
                let mut r = LoginResponse::new();
                match (other, good) {
                    (Some(e), _) => r.set_error(e.to_owned()),
                    (None, true) => r.set_peer_info(Default::default()),
                    (None, false) => r.set_error(LOGIN_MSG_PASSWORD_WRONG.to_owned()),
                }
                due = Some((r, other.is_some()));
            }
        }

        /// Until it has seen what `done` looks for.
        async fn until(&mut self, done: impl Fn(&Self) -> bool) {
            while !done(self) {
                match timeout(PATIENCE, self.rx.recv()).await {
                    Ok(Some((seen, lr))) => {
                        if let (Seen::Login(n), Some(lr)) = (seen, lr) {
                            self.logins.push((n, lr));
                        }
                        self.seen.push(seen);
                    }
                    _ => panic!("still waiting after {:?}", self.seen),
                }
            }
        }

        async fn sees(&mut self, what: Seen) {
            self.until(|d| d.seen.contains(&what)).await;
        }

        fn how_many(&self, what: fn(&Seen) -> bool) -> usize {
            self.seen.iter().filter(|x| what(x)).count()
        }

        /// Until `n` ports in all have dealt with their challenge.
        async fn ready(&mut self, n: usize) {
            self.until(|d| d.how_many(|x| matches!(x, Seen::Ready(_))) >= n)
                .await;
        }

        async fn logins(&mut self, n: usize) {
            self.until(|d| d.logins.len() >= n).await;
        }

        /// Until the port behind `tx`, whose login is not over, has done all it does about what
        /// happened before. It passes the marks on in its order, and looks at the state of the
        /// logins before each; the first may already be under way. Its logins would be here by then.
        async fn caught_up(&mut self, tx: &mpsc::UnboundedSender<Data>) {
            let marks = |d: &Self| d.how_many(|x| matches!(x, Seen::Mark(_)));
            let all = marks(self) + 2;
            for _ in 0..2 {
                tx.send(Data::Message(delay_test(true))).ok();
            }
            self.until(|d| marks(d) >= all).await;
        }
    }

    /// Until the window would say `name`.
    async fn until_name(state: &TunnelState, name: &str) {
        let there = async {
            while state.name(false) != name {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(PATIENCE, there).await.expect(name);
    }

    /// Until the device's answer to the password being tried is known.
    async fn until_verdict(state: &TunnelState) {
        let mut verdicts = state.logins().watch();
        while state.logins().verdict() == Verdict::Trying {
            timeout(PATIENCE, verdicts.changed())
                .await
                .unwrap()
                .unwrap();
        }
    }

    /// Listens for `ui` and connects a local program.
    async fn tunnel(
        ui: &Ui,
        preset: &str,
        remote_port: i32,
    ) -> (mpsc::UnboundedSender<Data>, TcpStream) {
        let (tx, s, _) = tunnel_with(ui, preset, remote_port, Default::default()).await;
        (tx, s)
    }

    async fn tunnel_with(
        ui: &Ui,
        preset: &str,
        remote_port: i32,
        state: TunnelState,
    ) -> (mpsc::UnboundedSender<Data>, TcpStream, u16) {
        let port = crate::common::qrd_unused_port();
        let (tx, rx) = unbounded_channel();
        let (ui, preset) = (ui.clone(), preset.to_owned());
        tokio::spawn(async move {
            let (id, lc) = (ui.id.clone(), ui.lc.clone());
            listen(
                id,
                preset,
                port as _,
                ui,
                rx,
                "",
                "",
                lc,
                "localhost".to_owned(),
                remote_port,
                state,
            )
            .await
        });
        until_listening(port).await;
        let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        (tx, s, port)
    }

    fn typed(password: &str) -> Data {
        Data::Login(("".to_owned(), "".to_owned(), password.to_owned(), false))
    }

    /// The same login for every port, as the window sends it.
    fn type_in(state: &TunnelState, ports: &[mpsc::UnboundedSender<Data>], password: &str) {
        let id = state.logins().next_id();
        for tx in ports {
            let login = ("".to_owned(), "".to_owned(), password.to_owned(), false);
            tx.send(Data::TunnelLogin(id, login)).ok();
        }
    }

    /// The password comes while connection `at` waits for its `Hash`: once,
    /// with this connection's challenge, and the saved one is not tried.
    async fn early_login(at: usize) {
        let mut device = Device::with(0, at, None, |_, _| None).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let (tx, _local) = tunnel(&ui, "old", 1).await;
        device.sees(Seen::Accepted(at)).await;
        tx.send(typed("typo")).ok();
        tx.send(typed("new")).ok();
        // The port has taken both before it can hear the challenge of this connection.
        device.greet.send_replace(1);
        device.caught_up(&tx).await;
        assert!(device.logins.is_empty());
        device.greet.send_replace(2);
        device.sees(Seen::Ready(1)).await;
        device.caught_up(&tx).await;
        let got = &device.logins;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, 1);
        assert!(got[0].1.password[..] == proof("new", "c1")[..]);
    }

    /// Doc 72 §2: nothing before the user agrees, then a login without any password; the typed one
    /// goes, but not one that was typed for the device as it was.
    #[tokio::test]
    async fn qrd_forward_a_changed_device_gets_only_what_is_typed_for_it() {
        qrd_identity::FOUND.with(|f| {
            *f.borrow_mut() = Some(qrd_identity::Identity::changed_for_test(Some((
                "server".into(),
                "new-key".into(),
            ))))
        });
        let mut device = Device::new(Some("new")).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let mut lc = ui.lc.write().unwrap();
        lc.initialize(
            ui.id.clone(),
            Default::default(),
            None,
            false,
            None,
            None,
            None,
        );
        lc.qrd_set_password(b"saved");
        drop(lc);
        let state = TunnelState::default();
        let (tx, _local, _) = tunnel_with(&ui, "preset", 1, state.clone()).await;
        tx.send(typed("before")).ok();
        device.sees(Seen::Accepted(1)).await;
        for _ in 0..10 {
            tx.send(typed("before")).ok();
            tx.send(Data::ContinueInsecureConnection).ok();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(device.logins.is_empty() && !device.seen.contains(&Seen::Ready(1)));
        // Not before the question is asked: until then an answer means nothing.
        let yes = tx.clone();
        let answers = tokio::spawn(async move {
            while yes
                .send(Data::QrdIdentityAnswer(qrd_identity::Answer::GoOn))
                .is_ok()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        device.logins(1).await;
        answers.abort();
        device.caught_up(&tx).await;
        assert_eq!(device.logins.len(), 1);
        assert!(device.logins[0].1.password.is_empty());
        tx.send(typed("new")).ok();
        device.logins(2).await;
        assert!(device.logins[1].1.password[..] == proof("new", "c1")[..]);
        device.answer.add_permits(1);
        assert_eq!(PeerConfig::qrd_known_key(&ui.id, "server").unwrap(), None);
        until_name(&state, "connected").await;
        // Known now: the port keeps what it sent, whatever the others did to the shared state.
        let known = PeerConfig::qrd_known_key(&ui.id, "server").unwrap();
        assert_eq!(known.as_deref(), Some("new-key"));
        PeerConfig::remove(&ui.id);

        // "Disconnect" ends the forward; the device has heard nothing.
        let mut device = Device::new(Some("new")).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let mut lc = ui.lc.write().unwrap();
        lc.initialize(
            ui.id.clone(),
            Default::default(),
            None,
            false,
            None,
            None,
            None,
        );
        lc.qrd_set_password(b"saved");
        drop(lc);
        let state = TunnelState::default();
        let (tx, _local, _) = tunnel_with(&ui, "", 1, state.clone()).await;
        device.sees(Seen::Accepted(1)).await;
        while tx
            .send(Data::QrdIdentityAnswer(qrd_identity::Answer::Disconnect))
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        device.sees(Seen::Over(1)).await;
        assert!(device.logins.is_empty());
        until_name(&state, "disconnected").await;
        PeerConfig::remove(&ui.id);
    }

    /// `mstsc` is started only once the device is logged in to, and gets the saved login only for a
    /// device with the known key. One that holds a login never reaches a device with another key.
    #[tokio::test]
    async fn qrd_rdp_program_starts_after_the_key_is_checked() {
        let launched = || qrd_rdp::LAUNCHED.with(|l| l.borrow().clone());
        let wait_launched = |n: usize| async move {
            let there = async {
                while qrd_rdp::LAUNCHED.with(|l| l.borrow().len()) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(PATIENCE, there).await.expect("not started");
        };
        let changed = |key: Option<&str>| {
            let found = key.map(|k| {
                let note = Some(("server".to_owned(), k.to_owned()));
                qrd_identity::Identity::changed_for_test(note)
            });
            qrd_identity::FOUND.with(|f| *f.borrow_mut() = found);
        };
        changed(None);
        let mut device = Device::new(Some("right")).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let mut lc = ui.lc.write().unwrap();
        lc.initialize(ui.id.clone(), ConnType::RDP, None, false, None, None, None);
        lc.set_option("rdp_username".into(), "user".into());
        lc.set_option("rdp_password".into(), "secret".into());
        drop(lc);
        let state = TunnelState::default();
        let (tx, rx) = unbounded_channel();
        let (ui2, state2) = (ui.clone(), state.clone());
        let done = tokio::spawn(async move {
            let (id, lc, to) = (ui2.id.clone(), ui2.lc.clone(), "".to_owned());
            let pass = "right".to_owned();
            listen(id, pass, 0, ui2, rx, "", "", lc, to, 3389, state2).await
        });
        // Sent, not answered yet.
        device.logins(1).await;
        device.caught_up(&tx).await;
        assert!(launched().is_empty());
        device.answer.add_permits(1);
        wait_launched(1).await;
        let (first, given) = launched()[0];
        assert!(given);
        // The tunnel is there already: no second login.
        let one = TcpStream::connect(first).await.unwrap();
        drop(one);
        until_name(&state, "connected").await;

        // The program connects again, to a device with another key by now.
        changed(Some("new-key"));
        let yes = tx.clone();
        let answers = tokio::spawn(async move {
            let yes_ = || Data::QrdIdentityAnswer(qrd_identity::Answer::GoOn);
            while yes.send(yes_()).is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let mut two = TcpStream::connect(first).await.unwrap();
        device.logins(2).await;
        answers.abort();
        assert!(device.logins[1].1.password.is_empty());
        assert_eq!(launched().len(), 1);
        device.answer.add_permits(1);
        tx.send(typed("right")).ok();
        wait_launched(2).await;
        let (second, given) = launched()[1];
        assert!(!given && second != first);
        // The old one is cut off, and has nowhere to come back to.
        let end = timeout(PATIENCE, two.read(&mut [0; 1])).await.unwrap();
        assert!(matches!(end, Ok(0) | Err(_)));
        // Not at once: a process that another test is just starting holds a copy of the listening
        // socket until its `exec`. Nobody accepts what connects to that.
        // 不要求立刻：别的测试正在启动的子进程，在 `exec` 之前持有监听套接字的副本；连到那上面的没有人接收。
        let gone = async {
            while TcpStream::connect(first).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(PATIENCE, gone).await.expect("still listening");
        drop(TcpStream::connect(second).await.unwrap());
        until_name(&state, "connected").await;

        // This one has no saved login, but the user may have typed one into it: the same.
        changed(Some("newer-key"));
        let yes = tx.clone();
        let answers = tokio::spawn(async move {
            let yes_ = || Data::QrdIdentityAnswer(qrd_identity::Answer::GoOn);
            while yes.send(yes_()).is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let mut three = TcpStream::connect(second).await.unwrap();
        device.logins(4).await;
        answers.abort();
        tx.send(typed("right")).ok();
        wait_launched(3).await;
        let (third, given) = launched()[2];
        assert!(!given && third != second);
        let end = timeout(PATIENCE, three.read(&mut [0; 1])).await.unwrap();
        assert!(matches!(end, Ok(0) | Err(_)));
        // With the same key as when it was started it may come back as often as it likes, also
        // while the key is in doubt.
        drop(TcpStream::connect(third).await.unwrap());
        until_name(&state, "connected").await;
        let _four = TcpStream::connect(third).await.unwrap();
        device.logins(6).await;
        tx.send(typed("right")).ok();
        device.logins(7).await;
        until_name(&state, "connected").await;
        assert_eq!(launched().len(), 3);

        // Started from the window, for the key known by now: the saved login was wiped.
        changed(None);
        tx.send(Data::Close).ok();
        timeout(PATIENCE, done).await.unwrap().unwrap().unwrap();
        assert!(rdp_login_now(&ui.lc.read().unwrap()).is_empty());
        PeerConfig::remove(&ui.id);
    }

    #[tokio::test]
    async fn qrd_forward_login_waits_for_the_challenge() {
        // Connected, not greeted yet.
        early_login(1).await;
        // Still connecting.
        early_login(0).await;
    }

    #[tokio::test]
    async fn qrd_forward_saved_password_logs_in_once() {
        let mut device = Device::new(None).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let (tx, _local) = tunnel(&ui, "old", 1).await;
        device.ready(1).await;
        device.caught_up(&tx).await;
        let got = &device.logins;
        assert_eq!(got.len(), 1);
        assert!(got[0].1.password[..] == proof("old", "c1")[..]);
    }

    /// Two ports of one session wait for the password; the first one answers
    /// its own challenge and asks for its own target.
    #[tokio::test]
    async fn qrd_forward_ports_do_not_mix_their_logins() {
        let mut device = Device::new(None).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        ui.lc.write().unwrap().conn_type = ConnType::PORT_FORWARD;
        let (a, _la) = tunnel(&ui, "", 11).await;
        device.ready(1).await;
        let (b, _lb) = tunnel(&ui, "", 22).await;
        device.ready(2).await;
        device.logins.clear();
        a.send(typed("new")).ok();
        device.caught_up(&a).await;
        device.caught_up(&b).await;
        let got = &device.logins;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, 1);
        assert!(got[0].1.password[..] == proof("new", "c1")[..]);
        assert_eq!(got[0].1.port_forward().port, 11);
    }

    /// Counts of logins with a password by whether it was `good`.
    fn count(all: &[(usize, LoginRequest)], good: &str) -> (usize, usize) {
        let with: Vec<_> = all.iter().filter(|x| !x.1.password.is_empty()).collect();
        let good = with
            .iter()
            .filter(|(n, lr)| lr.password[..] == proof(good, &format!("c{n}"))[..])
            .count();
        (good, with.len() - good)
    }

    /// Three ports of one session, one after the other, that wait for the password. The device
    /// holds its answers back.
    async fn three_waiting(
        instead: Instead,
    ) -> (
        Device,
        TunnelState,
        Vec<mpsc::UnboundedSender<Data>>,
        Vec<TcpStream>,
    ) {
        let mut device = Device::with(0, usize::MAX, Some("right"), instead).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        ui.lc.write().unwrap().conn_type = ConnType::PORT_FORWARD;
        let state = TunnelState::default();
        let (mut ports, mut locals) = (Vec::new(), Vec::new());
        for i in 1..=3 {
            let (tx, local, _) = tunnel_with(&ui, "", i, state.clone()).await;
            device.ready(i as _).await;
            ports.push(tx);
            locals.push(local);
        }
        assert_eq!(
            (device.logins.len(), count(&device.logins, "")),
            (3, (0, 0))
        );
        device.logins.clear();
        (device, state, ports, locals)
    }

    /// Three ports wait for the password. A wrong one reaches the device once; the right one is
    /// tried by one port and then used by the others.
    #[tokio::test]
    async fn qrd_forward_ports_try_a_password_once() {
        let (mut device, state, ports, _locals) = three_waiting(|_, _| None).await;
        type_in(&state, &ports, "typo");
        device.logins(1).await;
        device.answer.add_permits(1);
        until_verdict(&state).await;
        for tx in &ports {
            device.caught_up(tx).await;
        }
        assert_eq!(count(&device.logins, "right"), (0, 1));
        assert_eq!(state.name(false), "connecting");
        type_in(&state, &ports, "right");
        // No port logs in after it is connected.
        until_name(&state, "connected").await;
        device.logins(4).await;
        assert_eq!(count(&device.logins, "right"), (3, 1));
    }

    /// Three ports wait for the password, then it is typed. The first one tries it, the others wait
    /// to hear about it, and then the device answers.
    async fn three_ports(
        instead: Instead,
    ) -> (
        Device,
        TunnelState,
        Vec<mpsc::UnboundedSender<Data>>,
        Vec<TcpStream>,
    ) {
        let (mut device, state, ports, locals) = three_waiting(instead).await;
        type_in(&state, &ports, "right");
        device.logins(1).await;
        let first = device.logins[0].1.port_forward().port;
        for (_, tx) in (1..).zip(&ports).filter(|x| x.0 != first) {
            device.caught_up(tx).await;
        }
        assert_eq!(count(&device.logins, "right"), (1, 0));
        device.answer.add_permits(1);
        (device, state, ports, locals)
    }

    /// The password is right, and what the first port wants to reach is not there.
    #[tokio::test]
    async fn qrd_forward_a_target_out_of_reach_is_no_wrong_password() {
        let (mut device, state, _ports, _locals) = three_ports(|lr, good| {
            (good && lr.port_forward().port == 1).then_some(
                "Failed to access remote localhost:1. Please make sure it is reachable/open.",
            )
        })
        .await;
        until_name(&state, "connected").await;
        device.logins(3).await;
        assert_eq!(device.logins[0].1.port_forward().port, 1);
        assert_eq!(count(&device.logins, "right"), (3, 0));
    }

    /// The device takes no more logins for now: nobody waits for ever, and nobody else asks.
    #[tokio::test]
    async fn qrd_forward_a_device_that_says_later_ends_all_who_wait() {
        for text in [
            "Please try 1 minute later",
            "Too many wrong attempts. Please try again in {5} min.",
        ] {
            LATER.with(|l| l.set(text));
            let (mut device, state, _ports, locals) =
                three_ports(|_, _| Some(LATER.with(|l| l.get()))).await;
            for mut s in locals {
                let end = timeout(PATIENCE, s.read(&mut [0; 1])).await.unwrap();
                assert!(matches!(end, Ok(0) | Err(_)));
            }
            until_name(&state, "disconnected").await;
            for n in [1, 3, 5] {
                device.sees(Seen::Over(n)).await;
            }
            assert_eq!(count(&device.logins, "right"), (1, 0));
        }
    }

    /// Another port connects while a password is being tried: it hears the answer first.
    #[tokio::test]
    async fn qrd_forward_new_port_does_not_repeat_an_open_try() {
        let mut device = Device::new(Some("right")).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let state = TunnelState::default();
        let (_a, _la, _) = tunnel_with(&ui, "", 1, state.clone()).await;
        device.ready(1).await;
        device.logins.clear();
        // What a port does that has sent the password typed last, without the device's answer.
        ui.lc
            .write()
            .unwrap()
            .qrd_set_password(b"not known to be right");
        let Claim::Send(Some(turn)) = state.logins().claim(state.logins().next_id()) else {
            panic!();
        };
        let (b, _lb, _) = tunnel_with(&ui, "", 2, state.clone()).await;
        device.ready(2).await;
        assert!(device.logins.is_empty());
        // Refused. The window asks already, so this port only waits for the next one.
        turn.settle(Verdict::Wrong);
        device.caught_up(&b).await;
        assert!(device.logins.is_empty());
    }

    /// The program gave up before the password was typed: its next connection uses it, once.
    #[tokio::test]
    async fn qrd_forward_password_is_kept_for_the_next_connection() {
        let mut device = Device::new(None).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let state = TunnelState::default();
        let (tx, local, port) = tunnel_with(&ui, "", 1, state.clone()).await;
        device.ready(1).await;
        device.logins.clear();
        drop(local);
        until_name(&state, "disconnected").await;
        tx.send(typed("new")).ok();
        let _local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        device.ready(2).await;
        device.caught_up(&tx).await;
        let got = &device.logins;
        assert_eq!(got.len(), 1, "one login, not an empty one before it");
        assert_eq!(count(got, "new"), (1, 0));
    }

    /// The saved password is not right any more, and three programs connect: it is tried once. One
    /// that connects later is asked for the password.
    #[tokio::test]
    async fn qrd_forward_ports_try_a_saved_password_once() {
        saved_password_once(false).await;
        // The third port is greeted when the answer is known.
        saved_password_once(true).await;
    }

    async fn saved_password_once(late: bool) {
        // The third tunnel's connection, when they come one after the other.
        let greet = if late { 5 } else { usize::MAX };
        let mut device = Device::with(0, greet, Some("right"), |_, _| None).await;
        let ui = Ui {
            lc: Default::default(),
            id: device.id.clone(),
        };
        let state = TunnelState::default();
        let (mut ports, mut locals) = (Vec::new(), Vec::new());
        let new = |i| tunnel_with(&ui, "old", i, state.clone());
        let mut add = |t: (_, _, u16)| {
            ports.push(t.0);
            locals.push(t.1);
        };
        if late {
            for i in 1..=2 {
                add(new(i).await);
                device.ready(i as _).await;
            }
            add(new(3).await);
            device.sees(Seen::Accepted(5)).await;
        } else {
            let three = hbb_common::futures::future::join_all((1..=3).map(new)).await;
            three.into_iter().for_each(&mut add);
            device.ready(3).await;
        }
        assert_eq!(count(&device.logins, "right"), (0, 1));
        assert_eq!(device.logins.len(), 1);
        device.answer.add_permits(1);
        until_verdict(&state).await;
        device.greet.send_replace(usize::MAX);
        device.ready(3).await;
        // One that comes late sends an empty login, to be asked; no device counts that.
        let mut all = 1 + late as usize;
        add(new(4).await);
        device.ready(4).await;
        all += 1;
        for tx in &ports {
            device.caught_up(tx).await;
        }
        assert_eq!(device.logins.len(), all);
        assert_eq!(count(&device.logins, "right"), (0, 1));
        type_in(&state, &ports, "right");
        until_name(&state, "connected").await;
        device.logins(all + 4).await;
        assert_eq!(count(&device.logins, "right"), (4, 1));
    }

    /// The connection fails before the typed password could be sent: the next one uses it.
    #[tokio::test]
    async fn qrd_forward_a_password_not_sent_is_not_lost() {
        let at = crate::common::qrd_unused_port();
        let ui = Ui {
            lc: Default::default(),
            id: format!("127.0.0.1:{at}"),
        };
        let state = TunnelState::default();
        let (tx, mut local, port) = tunnel_with(&ui, "", 1, state.clone()).await;
        tx.send(typed("new")).ok();
        // The device is not there, so the program is let go.
        let end = timeout(PATIENCE, local.read(&mut [0; 1])).await.unwrap();
        assert!(matches!(end, Ok(0) | Err(_)));
        let mut device = Device::with(at, usize::MAX, None, |_, _| None).await;
        let _local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        device.ready(1).await;
        device.caught_up(&tx).await;
        let got = &device.logins;
        assert_eq!((got.len(), count(got, "new")), (1, (1, 0)));
    }

    /// Two sessions, one local port: the second is refused, the first goes on.
    #[tokio::test]
    async fn qrd_forward_port_in_use_is_an_error() {
        let ui = Ui {
            lc: Default::default(),
            id: "127.0.0.1:1".to_owned(),
        };
        let port = crate::common::qrd_unused_port();
        let mut done = Vec::new();
        let mut keep = Vec::new();
        for state in [TunnelState::default(), TunnelState::default()] {
            let (tx, rx) = unbounded_channel();
            let (ui, st) = (ui.clone(), state.clone());
            done.push(tokio::spawn(async move {
                let (id, lc, to) = (ui.id.clone(), ui.lc.clone(), "localhost".to_owned());
                listen(id, "".to_owned(), port as _, ui, rx, "", "", lc, to, 1, st).await
            }));
            keep.push((tx, state));
            until_listening(port).await;
        }
        timeout(PATIENCE, done.pop().unwrap())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(keep[1].1.name(false), "disconnected");
        assert_eq!(keep[0].1.name(false), "connected");
        assert!(!done[0].is_finished());
    }

    /// The device behind a fake relay that is reached over KCP. It lets everybody in and sends back
    /// what comes through the tunnels. Tells of each tunnel when it ends, and what came.
    struct FarDevice {
        net: FakeNet,
        ui: Ui,
        over: mpsc::UnboundedReceiver<Vec<u8>>,
        /// Taken for as long as no login is to be answered.
        logins: Arc<hbb_common::tokio::sync::Mutex<()>>,
        /// The device has broken a tunnel off.
        gave_up: Arc<hbb_common::tokio::sync::Notify>,
    }

    impl FarDevice {
        async fn new() -> Self {
            Self::over(true).await
        }

        async fn over(udp: bool) -> Self {
            Self::with(udp, true).await
        }

        /// `says_end`: not one up to b82.
        async fn with(udp: bool, says_end: bool) -> Self {
            let mut net = FakeNet::new(Setup {
                answer: Answer::Local,
                relay_udp: udp,
                signed: true,
                ..Default::default()
            })
            .await;
            let (tx, over) = unbounded_channel();
            let (_, no_more) = unbounded_channel();
            let mut legs = std::mem::replace(&mut net.legs, no_more);
            let sk = net.device.1.clone();
            let logins = Arc::new(hbb_common::tokio::sync::Mutex::new(()));
            let open = logins.clone();
            let gave_up: Arc<hbb_common::tokio::sync::Notify> = Default::default();
            let gone = gave_up.clone();
            tokio::spawn(async move {
                while let Some(leg) = legs.recv().await {
                    assert_eq!(leg.kcp.is_some(), udp, "over KCP?");
                    let (sk, tx, open) = (sk.clone(), tx.clone(), open.clone());
                    let gone = gone.clone();
                    tokio::spawn(async move {
                        tx.send(Self::echo(leg, &sk, &open, &gone, says_end).await)
                            .ok();
                    });
                }
            });
            let ui = Ui {
                lc: Default::default(),
                id: qrd_fake_net::ID.to_owned(),
            };
            net.aim(&ui.lc);
            ui.lc.write().unwrap().qrd_relay_wish.ask();
            ui.lc.write().unwrap().conn_type = ConnType::PORT_FORWARD;
            Self {
                net,
                ui,
                over,
                logins,
                gave_up,
            }
        }

        async fn echo(
            leg: Leg,
            sk: &sign::SecretKey,
            open: &hbb_common::tokio::sync::Mutex<()>,
            gave_up: &hbb_common::tokio::sync::Notify,
            says_end: bool,
        ) -> Vec<u8> {
            let Leg { mut stream, kcp } = leg;
            qrd_fake_net::secure(&mut stream, sk).await;
            let mut m = Message::new();
            m.set_hash(Hash {
                salt: SALT.to_owned(),
                challenge: "c".to_owned(),
                qrd_caps: if says_end { CAP_TUNNEL_END } else { 0 },
                ..Default::default()
            });
            stream.send(&m).await.unwrap();
            while let Some(Ok(b)) = stream.next().await {
                let m = Message::parse_from_bytes(&b).unwrap();
                if m.has_login_request() {
                    assert_ne!(m.login_request().qrd_caps & QRD_CAP_TUNNEL_END, 0);
                    break;
                }
            }
            drop(open.lock().await);
            let mut r = LoginResponse::new();
            r.set_peer_info(Default::default());
            let mut m = Message::new();
            m.set_login_response(r);
            stream.send(&m).await.unwrap();
            assert!(stream.start_tunnel());
            let mut came = Vec::new();
            while let Some(Ok(b)) = stream.next().await {
                if b.is_empty() && stream.is_end() {
                    assert!(says_end);
                    break;
                }
                came.extend_from_slice(&b);
                // Killed: the system closes the socket, and over KCP nothing comes any more.
                if &b[..] == b"killed" {
                    let much = hbb_common::bytes::Bytes::from(vec![1; 100_000]);
                    stream.send_tunnel(much).await.unwrap();
                    gave_up.notify_one();
                    drop(stream);
                    if let Some(kcp) = kcp {
                        kcp.finish().await;
                    }
                    return came;
                }
                // The device ends the tunnel, as when sharing is stopped, or while it sends much.
                if [&b"stop"[..], b"stuck"].contains(&&b[..]) {
                    let much = hbb_common::bytes::Bytes::from(vec![1; 1_000_000]);
                    let mut parts = 0;
                    while b[..] == b"stuck"[..]
                        && timeout(500, stream.send_tunnel(much.clone())).await.is_ok()
                    {
                        parts += 1;
                    }
                    let tell = stream.break_off();
                    let what = "the device gave up";
                    crate::kcp_stream::diag::note(format!("{what}: {parts} parts, tell {tell}"));
                    gave_up.notify_one();
                    stream
                        .close_and_wait(Duration::from_secs(120), &|| {})
                        .await;
                    if let Some(kcp) = kcp {
                        kcp.finish().await;
                    }
                    return came;
                }
                stream.send_tunnel(b.into()).await.ok();
            }
            drop(stream);
            drop(kcp);
            came
        }

        /// What came through a tunnel, once the device has seen its end.
        async fn gone(&mut self) -> Vec<u8> {
            let mut waited = 0;
            loop {
                match timeout(5_000, self.over.recv()).await {
                    Ok(came) => return came.unwrap(),
                    Err(_) => {
                        waited += 5_000;
                        eprintln!("DIAG no end at the device for {waited} ms\n{}", report());
                        assert!(waited < PATIENCE, "still there");
                    }
                }
            }
        }

        /// Starts to listen; port 0 is RDP.
        fn listen(&self, port: u16) -> mpsc::UnboundedSender<Data> {
            let (tx, rx) = unbounded_channel();
            let (ui, key) = (self.ui.clone(), self.net.key.clone());
            tokio::spawn(async move {
                let (id, lc, to) = (ui.id.clone(), ui.lc.clone(), "localhost".to_owned());
                let (pass, st) = ("right".to_owned(), TunnelState::default());
                listen(id, pass, port as _, ui, rx, &key, "", lc, to, 3389, st).await
            });
            tx
        }
    }

    use crate::kcp_stream::diag::report;

    /// Several MB there and back at the same time, for a program at `to`.
    async fn there_and_back(to: std::net::SocketAddr, seed: u32) {
        let data: Vec<u8> = (0..3_000_000u32)
            .map(|i| (i.wrapping_mul(seed) >> 8) as u8)
            .collect();
        let (mut r, mut w) = TcpStream::connect(to).await.unwrap().into_split();
        let sent = data.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&sent).await.ok();
            w
        });
        let mut back = Vec::with_capacity(data.len());
        // On a busy machine it may take long, but it goes on.
        while back.len() < data.len() {
            let mut waited = 0;
            let n = loop {
                match timeout(5_000, r.read_buf(&mut back)).await {
                    Ok(Ok(n)) => break n,
                    Ok(Err(e)) => {
                        eprintln!("DIAG {} bytes back, then {e:?}\n{}", back.len(), report());
                        panic!("{e}");
                    }
                    Err(_) => {
                        waited += 5_000;
                        eprintln!(
                            "DIAG {} bytes back, nothing for {waited} ms\n{}",
                            back.len(),
                            report()
                        );
                        assert!(waited < PATIENCE, "nothing comes any more");
                    }
                }
            };
            assert!(n > 0, "the tunnel closed after {} bytes", back.len());
        }
        assert!(back == data, "not the same bytes");
        drop(writer.await.unwrap());
    }

    /// Up to b81 nobody kept the KCP session of a tunnel: it closed right after the login.
    #[tokio::test]
    async fn qrd_forward_works_over_kcp() {
        let mut device = FarDevice::new().await;
        let port = crate::common::qrd_unused_port();
        let _tx = device.listen(port);
        until_listening(port).await;
        let to = (std::net::Ipv4Addr::LOCALHOST, port).into();
        there_and_back(to, 257).await;
        // It ends with the program, and is gone for the device too.
        device.gone().await;
        // Several at the same time.
        let all = (1..5).map(|i| there_and_back(to, 1000 + i));
        hbb_common::futures::future::join_all(all).await;
        for _ in 0..4 {
            device.gone().await;
        }
    }

    /// A program that sends something and closes at once, before the tunnel is there: the device gets
    /// all of it. Up to b81 it got nothing, and nobody was told.
    #[tokio::test]
    async fn qrd_forward_what_a_program_sends_before_it_closes_arrives() {
        for (udp, says_end) in [(true, true), (false, true), (true, false), (false, false)] {
            let mut device = FarDevice::with(udp, says_end).await;
            let port = crate::common::qrd_unused_port();
            let _tx = device.listen(port);
            until_listening(port).await;
            for size in [1, 20_000, 3_000_000] {
                let data: Vec<u8> = (0..size as u32).map(|i| (i % 253) as u8).collect();
                let program = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let (mut answers, mut program) = program.into_split();
                // The device answers, and stops reading if nobody takes that.
                tokio::spawn(async move {
                    tokio::io::copy(&mut answers, &mut tokio::io::sink())
                        .await
                        .ok();
                });
                program.write_all(&data).await.unwrap();
                program.shutdown().await.unwrap();
                let came = device.gone().await;
                assert_eq!(came.len(), size, "udp {udp}");
                assert!(came == data);
            }
            // One that closes without a word is no reason to go on with the login.
            drop(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
            there_and_back((std::net::Ipv4Addr::LOCALHOST, port).into(), 257).await;
            device.gone().await;
        }
    }

    /// A tunnel that the device ends by itself: the program here sees an error, not the end of the
    /// data.
    #[tokio::test]
    async fn qrd_forward_that_the_device_breaks_off_is_an_error_here() {
        for (udp, how, says_end) in [true, false].into_iter().flat_map(|u| {
            [
                (u, "stop", true),
                (u, "stop", false),
                (u, "stuck", true),
                (u, "stuck", false),
                (u, "killed", true),
            ]
        }) {
            let mut device = FarDevice::with(udp, says_end).await;
            let port = crate::common::qrd_unused_port();
            let _tx = device.listen(port);
            until_listening(port).await;
            let mut program = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            program.write_all(how.as_bytes()).await.unwrap();
            // It reads nothing until the device has given up.
            let gave_up = timeout(20_000, device.gave_up.notified()).await;
            assert!(gave_up.is_ok(), "udp {udp}, {how}: goes on\n{}", report());
            let (mut got, mut buf) = (0, vec![0; 1 << 16]);
            let end = loop {
                match timeout(20_000, program.read(&mut buf)).await {
                    Ok(Ok(n @ 1..)) => got += n,
                    Ok(end) => break end,
                    Err(_) => panic!("udp {udp}, {how}: {got} bytes, no end\n{}", report()),
                }
            };
            let all = format!("udp {udp}, {how}: {got} bytes, {end:?}\n{}", report());
            assert!(end.is_err(), "{all}");
            device.gone().await;
        }
    }

    /// A program that goes on sending while the login waits is held up, and nothing is lost. Up to
    /// b81 all of it was taken into memory.
    #[tokio::test]
    async fn qrd_forward_takes_only_so_much_before_the_login() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const ALL: usize = 32 * 1024 * 1024;
        let mut device = FarDevice::over(false).await;
        let port = crate::common::qrd_unused_port();
        let _tx = device.listen(port);
        until_listening(port).await;
        let logins = device.logins.clone();
        let shut = logins.lock().await;
        let program = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut answers, mut program) = program.into_split();
        tokio::spawn(async move {
            tokio::io::copy(&mut answers, &mut tokio::io::sink())
                .await
                .ok();
        });
        let data: Arc<Vec<u8>> = Arc::new((0..ALL as u32).map(|i| (i % 253) as u8).collect());
        let written = Arc::new(AtomicUsize::new(0));
        let (d, w) = (data.clone(), written.clone());
        let writer = tokio::spawn(async move {
            for part in d.chunks(64 * 1024) {
                program.write_all(part).await.unwrap();
                w.fetch_add(part.len(), Ordering::SeqCst);
            }
            program.shutdown().await.unwrap();
        });
        // Until it stands still. What is above the limit is in the system's buffers.
        let mut before = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(1_000)).await;
            let now = written.load(Ordering::SeqCst);
            if now == before && now > 0 {
                break;
            }
            before = now;
        }
        assert!(before >= LOGIN_KEEPS, "{before}");
        assert!(before < ALL, "all of it was taken");
        drop(shut);
        let came = device.gone().await;
        writer.await.unwrap();
        assert_eq!(came.len(), ALL);
        assert!(came == *data);
    }

    /// The tunnel made before the RDP program is started waits for it.
    #[tokio::test]
    async fn qrd_rdp_works_over_kcp() {
        let mut device = FarDevice::new().await;
        let _tx = device.listen(0);
        let started = async {
            while qrd_rdp::LAUNCHED.with(|l| l.borrow().is_empty()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(PATIENCE, started).await.expect("not started");
        let to = qrd_rdp::LAUNCHED.with(|l| l.borrow()[0].0);
        tokio::time::sleep(Duration::from_millis(300)).await;
        there_and_back(to.into(), 263).await;
        device.gone().await;
        // The program comes again.
        there_and_back(to.into(), 269).await;
        assert_eq!(device.net.seen.lock().unwrap().punches.len(), 2);
    }
}
