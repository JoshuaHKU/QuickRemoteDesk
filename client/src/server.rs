use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock, Weak},
    time::Duration,
};

use bytes::Bytes;

pub use connection::*;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use hbb_common::config::Config2;
use hbb_common::tcp::{self, new_listener};
use hbb_common::{
    allow_err,
    anyhow::Context,
    bail,
    config::{Config, CONNECT_TIMEOUT, RELAY_PORT},
    log,
    message_proto::*,
    protobuf::{Enum, Message as _},
    rendezvous_proto::*,
    socket_client,
    sodiumoxide::crypto::{box_, sign},
    timeout, tokio, ResultType, Stream,
};
use scrap::camera;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use service::ServiceTmpl;
use service::{EmptyExtraFieldService, GenericService, Service, Subscriber};
use video_service::VideoSource;

use crate::ipc::Data;

pub mod audio_service;
#[cfg(target_os = "windows")]
pub mod terminal_helper;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod terminal_service;
cfg_if::cfg_if! {
if #[cfg(not(target_os = "ios"))] {
mod clipboard_service;
#[cfg(target_os = "android")]
pub use clipboard_service::is_clipboard_service_ok;
#[cfg(target_os = "linux")]
pub(crate) mod wayland;
#[cfg(all(target_os = "linux", feature = "drm"))]
pub(crate) mod drm_capturer;
#[cfg(target_os = "linux")]
pub mod uinput;
#[cfg(target_os = "linux")]
pub mod rdp_input;
#[cfg(target_os = "linux")]
pub mod dbus;
#[cfg(not(target_os = "android"))]
pub mod input_service;
} else {
mod clipboard_service {
pub const NAME: &'static str = "";
}
}
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub mod input_service {
    pub const NAME_CURSOR: &'static str = "";
    pub const NAME_POS: &'static str = "";
    pub const NAME_WINDOW_FOCUS: &'static str = "";
}

/// What the viewers of a Mac that may not record its screen are told. The text is the translation
/// key, so that a controller without the translation shows a sentence.
#[cfg(any(target_os = "macos", test))]
pub const NO_SCREEN_PERMISSION: &str = "The screen of the remote Mac cannot be shown. Check that QRDesk may record the screen on that Mac.";
/// While its capture is started again and again.
#[cfg(any(target_os = "macos", test))]
pub const SCREEN_PAUSED: &str =
    "The picture of the remote Mac has stopped for the moment. Trying again.";

mod connection;
pub mod display_service;
mod login_failure_check;
#[cfg(windows)]
pub mod portable_service;
#[cfg(target_os = "macos")]
mod qrd_capture_health;
mod qrd_capture_rate;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_display_restore;
#[cfg(any(windows, test))]
mod qrd_encode_speed;
#[cfg(any(windows, target_os = "macos", test))]
mod qrd_encode_target;
#[cfg(any(windows, test))]
mod qrd_encoded_size;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_file_audit;
mod qrd_file_queue;
#[cfg(target_os = "macos")]
mod qrd_h264_size;
mod qrd_keyframe;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) mod qrd_lock_state;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_os_password;
#[cfg(any(target_os = "linux", test))]
mod qrd_paused_session;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_static_refine;
#[cfg(target_os = "macos")]
mod qrd_stop_guard;
mod qrd_valve;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_web_gate;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_web_link;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_web_lock;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_web_requests;
mod qrd_yield;
mod service;
mod video_qos;
pub mod video_service;

#[cfg(all(target_os = "windows", feature = "flutter"))]
pub mod printer_service;

pub type Childs = Arc<Mutex<Vec<std::process::Child>>>;
type ConnMap = HashMap<i32, ConnInner>;

#[derive(Clone, Default)]
pub struct ConnectionMeta {
    pub control_permissions: Option<ControlPermissions>,
    pub controlled_context: Option<ControlledContext>,
    /// LOCAL FORK: the server found that the requester and this device are bound to the same
    /// account.
    ///
    /// Only the server can set it, and the signalling connection to it is checked with its
    /// public key (`-k _`), so the flag is as trustworthy as the server itself. It arrives with
    /// PunchHole / FetchLocalAddr / RequestRelay, the same way as `controlled_context`. On its
    /// own it does not skip the password: the login must also be signed by `qrd_requester`.
    ///
    /// 服务端判定发起方与本机绑定同一个账号。
    ///
    /// 只有服务端能置位，而与服务端的信令连接用其公钥校验过（`-k _`），所以这个标志的可信度等同
    /// 于服务器本身。它随 PunchHole / FetchLocalAddr / RequestRelay 到达，和
    /// `controlled_context` 走同一条路。仅有它不能免密：登录还必须由 `qrd_requester` 签名。
    pub same_account: bool,
    /// 1.0 b35: with `same_account`, the requesting device and the key the server registered
    /// for it. The password is skipped only if the controller signs the login challenge with
    /// that key (`LoginRequest.qrd_same_sig`). `None` (an older server or requester) means no
    /// password-free login.
    ///
    /// 与 `same_account` 一起给出：发起设备及服务端登记的公钥。控制端用对应私钥对登录挑战签名
    /// （`LoginRequest.qrd_same_sig`）才免密。为 `None`（旧服务端或旧控制端）时不免密。
    pub qrd_requester: Option<(String, Vec<u8>)>,
    /// 1.9 routed-path fallback: the session came in over a routed private path (VPN) from
    /// this public address; see `qrd_candidates::on_capture_downscale`.
    pub qrd_routed_peer: Option<std::net::IpAddr>,
    /// Doc 30 (b50): came in on the encrypted LAN port; H(handshake), to
    /// which the login proof must be bound (`Hash.qrd_lan_bind`).
    ///
    /// 来自局域网加密端口时的握手散列；登录证明必须与它绑定（`Hash.qrd_lan_bind`），中间人转发
    /// 的证明因此无效。
    pub qrd_lan_bind: Option<[u8; 32]>,
    /// Doc 53: the session broker moved this session here from another GUI
    /// session, where the controller had logged in; the replayed login is
    /// let in without asking again.
    ///
    /// 会话由代理从另一个图形会话移来，控制端在那边已登录，重放的登录不再询问。只能由代理置位。
    pub qrd_broker_resume: bool,
    /// Doc 63 §3.6: the controller is a browser, and the server's ticket for it. Then nothing
    /// above but `controlled_context` counts.
    ///
    /// 控制端是浏览器，以及服务器为它签的票据。此时上面各项除 `controlled_context` 外都不算数。
    pub qrd_web: Option<crate::qrd_web_host::WebOrigin>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const CONFIG_SYNC_INTERVAL_SECS: f32 = 0.3;
#[cfg(any(target_os = "macos", target_os = "linux"))]
// 3s is enough for at least one initial sync attempt:
// 0.3s backoff + up to 1s connect timeout + up to 1s response timeout.
const CONFIG_SYNC_INITIAL_WAIT_SECS: u64 = 3;

lazy_static::lazy_static! {
    pub static ref CHILD_PROCESS: Childs = Default::default();
    // A client server used to provide local services(audio, video, clipboard, etc.)
    // for all initiative connections.
    //
    // [Note]
    // ugly
    // Now we use this [`CLIENT_SERVER`] to do following operations:
    // - record local audio, and send to remote
    pub static ref CLIENT_SERVER: ServerPtr = new();
}

pub struct Server {
    connections: ConnMap,
    services: HashMap<String, Box<dyn Service>>,
    id_count: i32,
}

pub type ServerPtr = Arc<RwLock<Server>>;
pub type ServerPtrWeak = Weak<RwLock<Server>>;

pub use crate::common::QRD_CLOSE_HOST_RESTARTING;

/// Set once this host process has told its connections it is restarting: from then on it
/// takes no new connection (doc 36 A.17).
static QRD_RESTARTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this host process is on its way out to be restarted.
pub fn qrd_is_restarting() -> bool {
    QRD_RESTARTING.load(std::sync::atomic::Ordering::SeqCst)
}

/// In a test this process goes on afterwards, and takes connections again once this is dropped.
#[cfg(test)]
pub(crate) struct QrdRestartOver;

#[cfg(test)]
impl Drop for QrdRestartOver {
    fn drop(&mut self) {
        QRD_RESTARTING.store(false, std::sync::atomic::Ordering::SeqCst);
        #[cfg(target_os = "macos")]
        connection::qrd_agent_stays();
    }
}

/// How long this process waits for its controllers to read that it is restarted. The Windows service
/// gives it half a second in all.
///
/// 本进程被重启前，最多等控制端多久来读取通知。Windows 服务总共只给半秒。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const QRD_RESTART_LIMIT: std::time::Duration = std::time::Duration::from_millis(300);

/// This host process is going away to be restarted: ends every session, whatever its kind, and tells the
/// controllers to come back at once. Waits until they have got that, at most `limit`. From then on no
/// connection is taken.
///
/// 本进程即将被重启：结束所有类型的会话，并通知控制端立即重连。等它们收到，最多等 `limit`。此后不再接受新连接。
///
/// Not with the session broker (doc 53): it holds the connections, and a session that has not ended goes
/// on with the next process, without a new login. So nothing is said, and only tunnels in use end, see
/// `qrd_agent_leaves`.
///
/// 启用会话代理（文档 53）时不这样做：连接由代理持有，没有结束的会话会转给下一个进程继续，不用重新登录。所以这里
/// 什么都不通知，只结束正在使用的隧道，见 `qrd_agent_leaves`。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn qrd_end_sessions_for_restart(limit: std::time::Duration) {
    #[cfg(target_os = "macos")]
    if crate::qrd_broker::is_agent() {
        return connection::qrd_agent_leaves(limit).await;
    }
    // First, so that a connection that begins only now finds it.
    QRD_RESTARTING.store(true, std::sync::atomic::Ordering::SeqCst);
    connection::qrd_end_for_restart();
    connection::qrd_all_told(limit).await;
}

/// The device takes no sessions now. `stopped`: the service was turned off, and this process goes on, as
/// a program that was not installed does. Then every kind of session ends, as with "stop sharing", and
/// the controllers are told why. (Where it is installed, `qrd_stop_service` does that.) Otherwise an
/// installation is under way, and only those with a picture end, as ever.
///
/// 本机此刻不接受会话。`stopped`：服务被关闭，而本进程继续运行（例如没有安装、直接运行的程序）。这时与“停止
/// 共享”一样，断开所有类型的会话，并告诉控制端原因；已安装时由 `qrd_stop_service` 负责。否则是正在安装，仍
/// 只断开带画面的会话。
pub fn qrd_service_is_off(server: &ServerPtr, stopped: bool) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if stopped {
        qrd_close_stopped_locally();
        return;
    }
    let _ = stopped;
    server.write().unwrap().close_connections();
}

/// Doc 53: the session broker's server object: no local services (it never
/// captures or injects; its sessions are served by the agents).
pub fn new_empty() -> ServerPtr {
    Arc::new(RwLock::new(Server {
        connections: HashMap::new(),
        services: HashMap::new(),
        id_count: hbb_common::rand::random::<i32>() % 1000 + 1000,
    }))
}

pub fn new() -> ServerPtr {
    #[cfg(target_os = "macos")]
    qrd_stop_guard::init();
    let mut server = Server {
        connections: HashMap::new(),
        services: HashMap::new(),
        id_count: hbb_common::rand::random::<i32>() % 1000 + 1000, // ensure positive
    };
    server.add_service(Box::new(audio_service::new()));
    #[cfg(not(target_os = "ios"))]
    {
        server.add_service(Box::new(display_service::new()));
        server.add_service(Box::new(clipboard_service::new(
            clipboard_service::NAME.to_owned(),
        )));
        #[cfg(feature = "unix-file-copy-paste")]
        server.add_service(Box::new(clipboard_service::new(
            clipboard_service::FILE_NAME.to_owned(),
        )));
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        if !display_service::capture_cursor_embedded() {
            server.add_service(Box::new(input_service::new_cursor()));
            server.add_service(Box::new(input_service::new_pos()));
            #[cfg(target_os = "linux")]
            if scrap::is_x11() {
                // wayland does not support multiple displays currently
                server.add_service(Box::new(input_service::new_window_focus()));
            }
            #[cfg(not(target_os = "linux"))]
            server.add_service(Box::new(input_service::new_window_focus()));
        }
    }
    #[cfg(all(target_os = "windows", feature = "flutter"))]
    {
        // The driver's library may ask the print service, which may hang.
        match crate::platform::windows::qrd_spooler::init_service() {
            Ok(()) => {
                log::info!("printer service initialized");
                server.add_service(Box::new(printer_service::new(
                    printer_service::NAME.to_owned(),
                )));
            }
            Err(e) => {
                log::error!("printer service init failed: {}", e);
            }
        }
    }
    // Terminal service is created per connection, not globally
    Arc::new(RwLock::new(server))
}

async fn accept_connection_(
    server: ServerPtr,
    socket: Stream,
    secure: bool,
    meta: ConnectionMeta,
) -> ResultType<()> {
    let local_addr = socket.local_addr();
    drop(socket);
    // even we drop socket, below still may fail if not use reuse_addr,
    // there is TIME_WAIT before socket really released, so sometimes we
    // see "Only one usage of each socket address is normally permitted" on windows sometimes,
    let listener = new_listener(local_addr, true).await?;
    log::info!("Server listening on: {}", &listener.local_addr()?);
    if let Ok((stream, addr)) = timeout(CONNECT_TIMEOUT, listener.accept()).await? {
        stream.set_nodelay(true).ok();
        let stream_addr = stream.local_addr()?;
        create_tcp_connection(
            server,
            Stream::from(stream, stream_addr),
            addr,
            secure,
            meta,
        )
        .await?;
    }
    Ok(())
}

/// QRD (doc 29c C-2): the largest frame accepted from a peer that has not
/// logged in yet. Every pre-login message is a few KB at most.
///
/// 未登录的对端能发来的最大一帧。登录前的消息最多几 KB；不设限时，一个声称约 1 GiB 的包头就能让
/// 本进程为它备好缓冲区。
pub const PRE_AUTH_MAX_FRAME: usize = 1 << 20;

/// Handshake and session for one incoming stream. With `secure`, we sign a one-time key with
/// the device key, and the controller answers with a session key sealed to it. The controller
/// may also answer with an empty key, and the session then stays unencrypted; the encrypted LAN
/// port ([`create_lan_connection`]) refuses that. Under the session broker the stream goes to
/// an agent instead.
///
/// 一条入站连接的握手与会话。`secure` 为真时，我方用设备密钥给一次性公钥签名，控制端回以密封给
/// 它的会话密钥。控制端也可以回一个空密钥，此时会话不加密；局域网加密端口
/// （[`create_lan_connection`]）不接受这种回应。启用会话代理时，连接改交给代理进程处理。
pub async fn create_tcp_connection(
    server: ServerPtr,
    stream: Stream,
    addr: SocketAddr,
    secure: bool,
    meta: ConnectionMeta,
) -> ResultType<()> {
    let mut stream = stream;
    let (mut addr, mut meta) = (addr, meta);
    // QRD (doc 29c C-2): until the peer has logged in it may only send small
    // frames (handshake, login, hash, test delay: a few KB). Without a limit a
    // single header announcing ~1 GiB made this process buffer it. Connection
    // lifts the limit once the login is accepted.
    stream.set_max_packet_length(PRE_AUTH_MAX_FRAME);
    let id = server.write().unwrap().get_new_id();
    let (sk, pk) = Config::get_key_pair();
    if secure && pk.len() == sign::PUBLICKEYBYTES && sk.len() == sign::SECRETKEYBYTES {
        let mut sk_ = [0u8; sign::SECRETKEYBYTES];
        sk_[..].copy_from_slice(&sk);
        let sk = sign::SecretKey(sk_);
        let mut msg_out = Message::new();
        let (our_pk_b, our_sk_b) = box_::gen_keypair();
        let signed_id = sign::sign(
            &IdPk {
                id: Config::get_id(),
                pk: Bytes::from(our_pk_b.0.to_vec()),
                qrd_enc: tcp::QRD_ENC_VERSION,
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap_or_default(),
            &sk,
        );
        msg_out.set_signed_id(SignedId {
            id: signed_id.clone().into(),
            ..Default::default()
        });
        timeout(CONNECT_TIMEOUT, stream.send(&msg_out)).await??;
        match timeout(CONNECT_TIMEOUT, stream.next()).await? {
            Some(res) => {
                let bytes = res?;
                if let Ok(msg_in) = Message::parse_from_bytes(&bytes) {
                    if let Some(message::Union::PublicKey(pk)) = msg_in.union {
                        if pk.asymmetric_value.len() == box_::PUBLICKEYBYTES {
                            let enc =
                                crate::common::qrd_accept_session_key(&signed_id, &pk, &our_sk_b)?;
                            if let Some(web) = meta.qrd_web.as_mut() {
                                web.transcript = enc.fingerprint();
                            }
                            stream.set_encrypt(enc);
                        } else if pk.asymmetric_value.is_empty() {
                            Config::set_key_confirmed(false);
                            log::info!("Force to update pk");
                        } else {
                            bail!("Handshake failed: invalid public sign key length from peer");
                        }
                    } else {
                        log::error!("Handshake failed: invalid message type");
                    }
                } else {
                    bail!("Handshake failed: invalid message format");
                }
            }
            None => {
                bail!("Failed to receive public key");
            }
        }
    }

    // Doc 63 §3.6: a browser's login is tied to T, which only encryption v2 has. All the ways
    // above to go on with v1 or without encryption end here for it.
    // 浏览器的登录绑定在 T 上，只有加密 v2 才有。上面能以 v1 或不加密继续的各种情况，对它都到此
    // 为止。
    if let Some(web) = meta.qrd_web.as_ref() {
        if web.transcript.is_none() || stream.enc_version() < tcp::QRD_ENC_VERSION {
            bail!("Handshake failed: a browser session needs encryption v2");
        }
        addr = web.addr();
    }

    wake_macos();
    #[cfg(target_os = "macos")]
    if crate::qrd_broker::is_broker() {
        crate::qrd_broker::adopt(addr, stream, meta).await;
        return Ok(());
    }
    Connection::start(addr, stream, id, Arc::downgrade(&server), meta).await;
    Ok(())
}

fn wake_macos() {
    #[cfg(target_os = "macos")]
    if !cfg!(test) {
        use std::process::Command;
        if let Ok(task) = Command::new("/usr/bin/caffeinate")
            .arg("-u")
            .arg("-t 5")
            .spawn()
        {
            super::CHILD_PROCESS.lock().unwrap().push(task);
        }
        log::info!("wake up macos");
    }
}

/// QRDesk doc 30 (b50): a connection on the encrypted LAN port. Like
/// [`create_tcp_connection`] with `secure`, but the device key goes along
/// in `SignedId`, a plaintext answer is refused, and the login proof is
/// bound to the handshake (`ConnectionMeta::qrd_lan_bind`). `handshake_done`
/// runs once the handshake has ended either way.
///
/// 局域网加密端口上的连接。与带 `secure` 的 [`create_tcp_connection`] 相似，但设备公钥随
/// `SignedId` 一起发出，拒绝不加密的应答，并把登录证明绑定到这次握手
/// （`ConnectionMeta::qrd_lan_bind`）。`handshake_done` 在握手结束时必定执行，不论成败；握手失
/// 败则连接终止。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn create_lan_connection(
    server: ServerPtr,
    stream: Stream,
    addr: SocketAddr,
    handshake_done: impl FnOnce(),
) -> ResultType<()> {
    let mut stream = stream;
    stream.set_max_packet_length(PRE_AUTH_MAX_FRAME);
    let (sk, pk) = Config::get_key_pair();
    let r = crate::qrd_lan::server_handshake(&mut stream, &sk, &pk, Config::get_id()).await;
    handshake_done();
    let bind = r?;
    let id = server.write().unwrap().get_new_id();
    wake_macos();
    let meta = ConnectionMeta {
        qrd_lan_bind: Some(bind),
        ..Default::default()
    };
    #[cfg(target_os = "macos")]
    if crate::qrd_broker::is_broker() {
        crate::qrd_broker::adopt(addr, stream, meta).await;
        return Ok(());
    }
    Connection::start(addr, stream, id, Arc::downgrade(&server), meta).await;
    Ok(())
}

pub async fn accept_connection(
    server: ServerPtr,
    socket: Stream,
    peer_addr: SocketAddr,
    secure: bool,
    meta: ConnectionMeta,
) {
    if let Err(err) = accept_connection_(server, socket, secure, meta).await {
        log::warn!("Failed to accept connection from {}: {}", peer_addr, err);
    }
}

pub async fn create_relay_connection(
    server: ServerPtr,
    relay_server: String,
    uuid: String,
    peer_addr: SocketAddr,
    secure: bool,
    ipv4: bool,
    meta: ConnectionMeta,
) {
    if let Err(err) = create_relay_connection_(
        server,
        relay_server,
        uuid.clone(),
        peer_addr,
        secure,
        ipv4,
        meta,
    )
    .await
    {
        log::error!(
            "Failed to create relay connection for {} with uuid {}: {}",
            peer_addr,
            uuid,
            err
        );
    }
}

async fn create_relay_connection_(
    server: ServerPtr,
    relay_server: String,
    uuid: String,
    peer_addr: SocketAddr,
    secure: bool,
    ipv4: bool,
    meta: ConnectionMeta,
) -> ResultType<()> {
    let target = socket_client::ipv4_to_ipv6(crate::check_port(relay_server, RELAY_PORT), ipv4);
    // LOCAL FORK (fast.6): optional smaller TCP segments on the relay data
    // connection only. See connect_relay_with_mss. Inside the future so that
    // it runs concurrently with the KCP attempt (1.9 KCP relay legs).
    let tcp_target = target.clone();
    let tcp = async move {
        #[cfg(unix)]
        if let Some(mss) = relay_mss() {
            if !hbb_common::config::use_ws() && !Config::is_proxy() {
                match connect_relay_with_mss(&tcp_target, mss).await {
                    Ok(s) => return Ok(s),
                    Err(e) => log::warn!(
                        "relay connect with mss {} failed ({}), falling back",
                        mss,
                        e
                    ),
                }
            }
        }
        socket_client::connect_tcp(tcp_target, CONNECT_TIMEOUT).await
    };
    // 1.9: the relay leg over KCP when the relay answers over UDP.
    // `kcp` keeps that endpoint alive until the session ends below.
    let (mut stream, kcp, typ) = crate::qrd_relay::connect_best(&target, tcp).await?;
    log::info!("relay leg: {}", typ);
    let mut msg_out = RendezvousMessage::new();
    let licence_key = crate::get_key(true).await;
    msg_out.set_request_relay(RequestRelay {
        licence_key,
        uuid,
        ..Default::default()
    });
    stream.send(&msg_out).await?;
    let _waiting = kcp.as_ref().map(|_| Waiting::new());
    let res = create_tcp_connection(server, stream, peer_addr, secure, meta).await;
    if let Some(kcp) = kcp {
        kcp.finish().await;
    }
    res
}

/// LOCAL FORK (fast.6): host option `qrd-relay-mss` (536..=1460, unset = off).
///
/// On a long, lossy path large packets can be lost markedly more often than
/// small ones (we measured ~20% vs ~9%), and the path MTU is often not ours to
/// change. Clamping the MSS on our own relay socket shrinks only our packets
/// -- the host -> relay direction, which is the one carrying video -- without
/// touching anything else on the machine or the network.
fn relay_mss() -> Option<u32> {
    Config::get_option("qrd-relay-mss")
        .parse::<u32>()
        .ok()
        .filter(|v| (536..=1460).contains(v))
}

/// Connect to the relay with `TCP_MAXSEG = mss` on the socket. A kernel that
/// refuses the option only costs a warning; the connection is kept.
#[cfg(unix)]
async fn connect_relay_with_mss(target: &str, mss: u32) -> ResultType<Stream> {
    let mut last_err = None;
    for addr in tokio::net::lookup_host(target).await? {
        let socket = if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        // Linux: before connect, it takes the value at the handshake only.
        #[cfg(target_os = "linux")]
        let set = crate::qrd_candidates::set_mss(&socket, mss);
        match timeout(CONNECT_TIMEOUT, socket.connect(addr)).await {
            Ok(Ok(stream)) => {
                stream.set_nodelay(true).ok();
                // After connect, not before: XNU bounds TCP_MAXSEG by the
                // current t_maxseg, which on an unconnected socket is the
                // 512-byte default, so any useful value fails with EINVAL.
                // Once connected it is the negotiated MSS (~1448) and a
                // smaller value is accepted for what we send from here on.
                #[cfg(not(target_os = "linux"))]
                let set = crate::qrd_candidates::set_mss(&stream, mss);
                match set {
                    Err(e) => log::warn!(
                        "relay connection to {}: TCP_MAXSEG {} refused ({}), using default",
                        addr,
                        mss,
                        e
                    ),
                    Ok(()) => log::debug!("relay connection to {} with mss {}", addr, mss),
                }
                let local = stream.local_addr()?;
                return Ok(Stream::Tcp(tcp::FramedStream::from(stream, local)));
            }
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(e) => last_err = Some(e.to_string()),
        }
    }
    hbb_common::bail!("connect {}: {:?}", target, last_err)
}

impl Server {
    fn is_video_service_name(name: &str) -> bool {
        name.starts_with(VideoSource::Monitor.service_name_prefix())
            || name.starts_with(VideoSource::Camera.service_name_prefix())
    }

    pub fn try_add_primary_camera_service(&mut self) {
        if !camera::primary_camera_exists() {
            return;
        }
        let primary_camera_name =
            video_service::get_service_name(VideoSource::Camera, camera::PRIMARY_CAMERA_IDX);
        if !self.contains(&primary_camera_name) {
            self.add_service(Box::new(video_service::new(
                VideoSource::Camera,
                camera::PRIMARY_CAMERA_IDX,
            )));
        }
    }

    pub fn try_add_monitor_service(&mut self, display_idx: usize) {
        let monitor_service_name =
            video_service::get_service_name(VideoSource::Monitor, display_idx);
        if !self.contains(&monitor_service_name) {
            self.add_service(Box::new(video_service::new(
                VideoSource::Monitor,
                display_idx,
            )));
        }
    }

    /// Not for a connection that "stop sharing" has ended. Asked afterwards, because that may
    /// happen at any moment.
    ///
    /// 被“停止共享”断开的连接不能再订阅。它随时可能发生，所以订阅之后再查。
    fn qrd_subscribe(s: &dyn Service, conn: &ConnInner) {
        s.on_subscribe(conn.clone());
        if qrd_ended_here(conn.id()) {
            s.on_unsubscribe(conn.id());
        }
    }

    pub fn add_camera_connection(&mut self, conn: ConnInner) {
        if camera::primary_camera_exists() {
            let primary_camera_name =
                video_service::get_service_name(VideoSource::Camera, camera::PRIMARY_CAMERA_IDX);
            if let Some(s) = self.services.get(&primary_camera_name) {
                Self::qrd_subscribe(s.as_ref(), &conn);
            }
        }
        self.connections.insert(conn.id(), conn);
    }

    pub fn add_monitor_connection(
        &mut self,
        conn: ConnInner,
        noperms: &Vec<&'static str>,
        display_idx: usize,
    ) {
        let monitor_service_name =
            video_service::get_service_name(VideoSource::Monitor, display_idx);
        for s in self.services.values() {
            let name = s.name();
            if Self::is_video_service_name(&name) && name != monitor_service_name {
                continue;
            }
            if !noperms.contains(&(&name as _)) {
                Self::qrd_subscribe(s.as_ref(), &conn);
            }
        }
        #[cfg(target_os = "macos")]
        self.update_enable_retina();
        self.connections.insert(conn.id(), conn);
    }

    pub fn remove_connection(&mut self, conn: &ConnInner) {
        for s in self.services.values() {
            s.on_unsubscribe(conn.id());
        }
        self.connections.remove(&conn.id());
        #[cfg(target_os = "macos")]
        self.update_enable_retina();
    }

    pub fn close_connections(&mut self) {
        let conn_inners: Vec<_> = self.connections.values_mut().collect();
        for c in conn_inners {
            let mut misc = Misc::new();
            misc.set_stop_service(true);
            let mut msg = Message::new();
            msg.set_misc(misc);
            qrd_ends(QrdEnd::Service, |id| id == c.id());
            c.send(Arc::new(msg));
        }
    }

    fn add_service(&mut self, service: Box<dyn Service>) {
        let name = service.name();
        self.services.insert(name, service);
    }

    pub fn contains(&self, name: &str) -> bool {
        self.services.contains_key(name)
    }

    pub fn subscribe(&mut self, name: &str, conn: ConnInner, sub: bool) {
        if let Some(s) = self.services.get(name) {
            if s.is_subed(conn.id()) == sub {
                return;
            }
            if sub {
                Self::qrd_subscribe(s.as_ref(), &conn);
            } else {
                s.on_unsubscribe(conn.id());
            }
            #[cfg(target_os = "macos")]
            self.update_enable_retina();
        }
    }

    // get a new unique id
    pub fn get_new_id(&mut self) -> i32 {
        self.id_count = qrd_next_conn_id(self.id_count);
        self.id_count
    }

    pub fn set_video_service_opt(
        &self,
        display: Option<(VideoSource, usize)>,
        opt: &str,
        value: &str,
    ) {
        for (k, v) in self.services.iter() {
            if let Some((source, display)) = display {
                if k != &video_service::get_service_name(source, display) {
                    continue;
                }
            }

            if Self::is_video_service_name(k) {
                v.set_option(opt, value);
            }
        }
    }

    fn get_subbed_displays_count(&self, conn_id: i32) -> usize {
        self.services
            .keys()
            .filter(|k| {
                Self::is_video_service_name(k)
                    && self
                        .services
                        .get(*k)
                        .map(|s| s.is_subed(conn_id))
                        .unwrap_or(false)
            })
            .count()
    }

    fn capture_displays(
        &mut self,
        conn: ConnInner,
        source: VideoSource,
        displays: &[usize],
        include: bool,
        exclude: bool,
    ) {
        let displays = displays
            .iter()
            .map(|d| video_service::get_service_name(source, *d))
            .collect::<Vec<_>>();
        let keys = self.services.keys().cloned().collect::<Vec<_>>();
        for name in keys.iter() {
            if Self::is_video_service_name(&name) {
                if displays.contains(&name) {
                    if include {
                        self.subscribe(&name, conn.clone(), true);
                    }
                } else {
                    if exclude {
                        self.subscribe(&name, conn.clone(), false);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn update_enable_retina(&self) {
        let mut video_service_count = 0;
        for (name, service) in self.services.iter() {
            if Self::is_video_service_name(&name) && service.ok() {
                video_service_count += 1;
            }
        }
        *scrap::quartz::ENABLE_RETINA.lock().unwrap() = video_service_count < 2;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for s in self.services.values() {
            s.join();
        }
        #[cfg(target_os = "linux")]
        wayland::clear();
    }
}

pub fn check_zombie() {
    std::thread::spawn(|| loop {
        let mut lock = CHILD_PROCESS.lock().unwrap();
        let mut i = 0;
        while i != lock.len() {
            let c = &mut (*lock)[i];
            if let Ok(Some(_)) = c.try_wait() {
                lock.remove(i);
            } else {
                i += 1;
            }
        }
        drop(lock);
        std::thread::sleep(Duration::from_millis(100));
    });
}

/// Start the host server that allows the remote peer to control the current machine.
///
/// # Arguments
///
/// * `is_server` - Whether the current client is definitely the server.
/// If true, the server will be started.
/// Otherwise, client will check if there's already a server and start one if not.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[tokio::main]
pub async fn start_server(_is_server: bool) {
    crate::RendezvousMediator::start_all().await;
}

/// Start the host server that allows the remote peer to control the current machine.
///
/// # Arguments
///
/// * `is_server` - Whether the current client is definitely the server.
/// If true, the server will be started.
/// Otherwise, client will check if there's already a server and start one if not.
/// * `no_server` - If `is_server` is false, whether to start a server if not found.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main]
pub async fn start_server(is_server: bool, no_server: bool) {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        #[cfg(target_os = "linux")]
        {
            log::info!("DISPLAY={:?}", std::env::var("DISPLAY"));
            log::info!("XAUTHORITY={:?}", std::env::var("XAUTHORITY"));
        }
        #[cfg(windows)]
        hbb_common::platform::windows::start_cpu_performance_monitor();
    });

    if is_server {
        crate::common::set_server_running(true);
        #[cfg(target_os = "macos")]
        crate::qrd_host_exits::agent_started();
        // Before a connection can be accepted.
        qrd_display_restore::start();
        std::thread::spawn(move || {
            if let Err(err) = crate::ipc::start("") {
                log::error!("Failed to start ipc: {}", err);
                if crate::is_server() {
                    log::error!("ipc is occupied by another process, try kill it");
                    std::thread::spawn(stop_main_window_process).join().ok();
                }
                std::process::exit(crate::qrd_host_exits::EXIT_GAVE_UP);
            }
        });
        // Warm the DRM availability cache before any client connects, so the first connection does
        // not race a cold `_drm` probe and ship an empty display list ("No displays" + retry).
        // X11 is skipped -- probing there makes the root service open DRM readers for a path this
        // session can never take -- but that decision belongs to `warm_availability`, which already
        // makes it, and NOT to this call site. Deciding it here is the same one-shot-at-startup
        // mistake the pre-warm had: `is_x11()` answers "x11" whenever loginctl cannot yet name the
        // seat0 session, which during a boot is exactly when this runs, and nothing revisits it --
        // so a Wayland host that came up slowly skipped the warm for the life of the process and
        // got back the cold-probe "No displays" symptom the warm exists to remove.
        #[cfg(all(target_os = "linux", feature = "drm"))]
        if let Err(err) = std::thread::Builder::new()
            .name("drm-warm".into())
            .spawn(drm_capturer::warm_availability)
        {
            // Same reason as the root service's startup threads: `thread::spawn` panics on EAGAIN
            // and that would abort `start_server`. Skipping the warm costs the first session the
            // cold probe, which is what happened before the warm existed.
            log::warn!("drm: could not spawn the availability warm ({err}); skipping it");
        }
        input_service::fix_key_down_timeout_loop();
        crate::qrd_stay_awake::start_without_service();
        #[cfg(target_os = "macos")]
        crate::platform::macos::hand_over_at_login();
        #[cfg(target_os = "linux")]
        {
            crate::platform::linux::exit_cleanly_on_sigterm();
            std::thread::spawn(crate::platform::linux::adopt_relock_session);
        }
        #[cfg(target_os = "linux")]
        if input_service::wayland_use_uinput() {
            allow_err!(input_service::setup_uinput(0, 1920, 0, 1080).await);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        wait_initial_config_sync().await;
        #[cfg(target_os = "windows")]
        crate::platform::try_kill_broker();
        #[cfg(feature = "hwcodec")]
        scrap::hwcodec::start_check_process();
        #[cfg(all(target_os = "macos", feature = "hwcodec"))]
        scrap::vtenc::h264::warm_up();
        // Doc 53: with the session broker, the root service owns the network;
        // this process serves the sessions it hands over.
        #[cfg(target_os = "macos")]
        if crate::qrd_broker::enabled() {
            crate::qrd_broker::run_agent_side(new()).await;
            return;
        }
        crate::RendezvousMediator::start_all().await;
    } else {
        match crate::ipc::connect(1000, "").await {
            Ok(mut conn) => {
                if conn.send(&Data::SyncConfig(None)).await.is_ok() {
                    if let Ok(Some(data)) = conn.next_timeout(1000).await {
                        match data {
                            Data::SyncConfig(Some(configs)) => {
                                let (config, config2) = *configs;
                                if Config::set(config) {
                                    log::info!("config synced");
                                }
                                if Config2::set(config2) {
                                    log::info!("config2 synced");
                                }
                            }
                            _ => {}
                        }
                    }
                }
                #[cfg(feature = "hwcodec")]
                #[cfg(any(target_os = "windows", target_os = "linux"))]
                crate::ipc::client_get_hwcodec_config_thread(0);
            }
            Err(err) => {
                log::info!("server not started: {err:?}, no_server: {no_server}");
                if no_server {
                    hbb_common::sleep(1.0).await;
                    std::thread::spawn(|| start_server(false, true));
                } else {
                    log::info!("try start server");
                    std::thread::spawn(|| start_server(true, false));
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::main(flavor = "current_thread")]
pub async fn start_ipc_url_server() {
    log::debug!("Start an ipc server for listening to url schemes");
    // 1.0 b60: a main window that starts while the previous one is still
    // quitting finds `_url` taken. Without a retry it never listens, and
    // `QRDesk --connect` (which hands the ID to `_url`) then opens its own
    // window in a separate process, one the main window -- and so the AI
    // assistant (MCP) -- does not see. Keep trying until the old owner is gone.
    let mut tries = 0u32;
    let listener = loop {
        match crate::ipc::new_listener("_url").await {
            Ok(l) => {
                if tries > 0 {
                    log::info!("ipc_url server started after {tries} retries");
                }
                break Ok(l);
            }
            Err(err) => {
                if tries == 0 {
                    log::warn!("ipc_url server not started ({err}); retrying every 2 s");
                }
                tries += 1;
                if tries > 900 {
                    break Err(err);
                }
                hbb_common::sleep(2.0).await;
            }
        }
    };
    match listener {
        Ok(mut incoming) => {
            while let Some(Ok(conn)) = incoming.next().await {
                let mut conn = crate::ipc::Connection::new(conn);
                match conn.next_timeout(1000).await {
                    Ok(Some(data)) => match data {
                        #[cfg(feature = "flutter")]
                        Data::UrlLink(url) => {
                            let mut m = HashMap::new();
                            m.insert("name", "on_url_scheme_received");
                            m.insert("url", url.as_str());
                            let event = serde_json::to_string(&m).unwrap_or("".to_owned());
                            match crate::flutter::push_global_event(
                                crate::flutter::APP_TYPE_MAIN,
                                event,
                            ) {
                                None => log::warn!("No main window app found!"),
                                Some(..) => {}
                            }
                        }
                        _ => {
                            log::warn!("An unexpected data was sent to the ipc url server.")
                        }
                    },
                    Err(err) => {
                        log::error!("{}", err);
                    }
                    _ => {}
                }
            }
        }
        Err(err) => {
            log::error!("{}", err);
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn wait_initial_config_sync() {
    if crate::platform::is_root() {
        return;
    }

    // Non-server process should not block startup, but still keeps background sync/watch alive.
    if !crate::is_server() {
        tokio::spawn(async move {
            sync_and_watch_config_dir(None).await;
        });
        return;
    }

    let (sync_done_tx, mut sync_done_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        sync_and_watch_config_dir(Some(sync_done_tx)).await;
    });

    // Server process waits up to N seconds for initial root->local sync to reduce stale-start window.
    tokio::select! {
        _ = &mut sync_done_rx => {
        }
        _ = tokio::time::sleep(Duration::from_secs(CONFIG_SYNC_INITIAL_WAIT_SECS)) => {
            log::warn!(
                "timed out waiting {}s for initial config sync, continue startup and keep syncing in background",
                CONFIG_SYNC_INITIAL_WAIT_SECS
            );
        }
    }
}

/// Keeps this user process's config the same as the root service's: first root's values are
/// taken over, then local changes are sent to root. It includes the device key and passwords,
/// so it only runs over the authorized `_service` socket.
///
/// 让本用户进程的配置与 root 服务保持一致：先接收 root 的值，之后把本地改动发给 root。内容包括
/// 设备密钥和密码，因此只走核对过对端的 `_service` 套接字。
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn sync_and_watch_config_dir(sync_done_tx: Option<tokio::sync::oneshot::Sender<()>>) {
    let mut cfg0 = (Config::get(), Config2::get());
    let mut synced = false;
    let mut is_root_config_empty = false;
    let mut sync_done_tx = sync_done_tx;
    let tries = if crate::is_server() { 30 } else { 3 };
    log::debug!("#tries of ipc service connection: {}", tries);
    use hbb_common::sleep;
    for i in 1..=tries {
        sleep(i as f32 * CONFIG_SYNC_INTERVAL_SECS).await;
        match crate::ipc::connect_service(1000).await {
            Ok(mut conn) => {
                if !synced {
                    if conn.send(&Data::SyncConfig(None)).await.is_ok() {
                        if let Ok(Some(data)) = conn.next_timeout(1000).await {
                            match data {
                                Data::SyncConfig(Some(configs)) => {
                                    let (config, config2) = *configs;
                                    let _chk = crate::ipc::CheckIfRestart::new();
                                    #[cfg(target_os = "macos")]
                                    let _chk_pk = crate::CheckIfResendPk::new();
                                    if !config.is_empty() {
                                        if cfg0.0 != config {
                                            cfg0.0 = config.clone();
                                            Config::set(config);
                                            log::info!("sync config from root");
                                        }
                                        if cfg0.1 != config2 {
                                            cfg0.1 = config2.clone();
                                            Config2::set(config2);
                                            log::info!("sync config2 from root");
                                        }
                                    } else {
                                        // only on macos, because this issue was only reproduced on macos
                                        #[cfg(target_os = "macos")]
                                        {
                                            // root config is empty, mark for sync in watch loop
                                            // to prevent root from generating a new config on login screen
                                            is_root_config_empty = true;
                                        }
                                    }
                                    synced = true;
                                    // Notify startup waiter once initial sync phase finishes successfully.
                                    if let Some(tx) = sync_done_tx.take() {
                                        let _ = tx.send(());
                                    }
                                }
                                _ => {}
                            };
                        };
                    }
                    if !synced {
                        log::warn!(
                            "initial config sync from root failed, reconnecting to ipc_service"
                        );
                        continue;
                    }
                }

                loop {
                    sleep(CONFIG_SYNC_INTERVAL_SECS).await;
                    let cfg = (Config::get(), Config2::get());
                    let should_sync = cfg != cfg0 || (is_root_config_empty && !cfg.0.is_empty());
                    if should_sync {
                        if is_root_config_empty {
                            log::info!("root config is empty, sync our config to root");
                        } else {
                            log::info!("config updated, sync to root");
                        }
                        match conn.send(&Data::SyncConfig(Some(cfg.clone().into()))).await {
                            Err(e) => {
                                log::error!("sync config to root failed: {}", e);
                                match crate::ipc::connect_service(1000).await {
                                    Ok(mut _conn) => {
                                        conn = _conn;
                                        log::info!("reconnected to ipc_service");
                                    }
                                    _ => {}
                                }
                            }
                            _ => {
                                cfg0 = cfg;
                                conn.next_timeout(1000).await.ok();
                                is_root_config_empty = false;
                            }
                        }
                    }
                }
            }
            Err(_) => {
                log::info!("#{} try: failed to connect to ipc_service", i);
            }
        }
    }
    // Notify startup waiter even when initial sync is skipped/failed, to avoid unnecessary waiting.
    if let Some(tx) = sync_done_tx.take() {
        let _ = tx.send(());
    }
    log::warn!("skipped config sync");
}

#[tokio::main(flavor = "current_thread")]
pub async fn stop_main_window_process() {
    // this may also kill another --server process,
    // but --server usually can be auto restarted by --service, so it is ok
    if let Ok(mut conn) = crate::ipc::connect(1000, "").await {
        conn.send(&crate::ipc::Data::Close).await.ok();
    }
    #[cfg(windows)]
    {
        // in case above failure, e.g. zombie process
        if let Err(e) = crate::platform::try_kill_rustdesk_main_window_process() {
            log::error!("kill failed: {}", e);
        }
    }
}
