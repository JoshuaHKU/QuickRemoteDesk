//! QRDesk doc 53: the session broker (macOS).
//!
//! The root `service` process owns the network side of every remote session:
//! registration with the ID server, hole punching, relay, LAN, the secure
//! handshake, encryption and path migration. Each GUI session's `--server`
//! (an *agent*: the login window's runs as root, a user desktop's as that
//! user) checks in over the local `_broker` socket and serves the sessions the
//! broker hands it, over a [`Stream::Local`] link carrying clear protocol
//! messages. Because the network session lives in a process that outlives
//! GUI sessions, a login can move a session to the desktop's agent instead of
//! ending it (phase P2).
//!
//! Turned on by the hidden option `qrd-broker` = `Y` (phase P1); off by default.
//!
//! Local protocol, all on the `_broker` IPC socket (`ipc::Data::QrdBroker`):
//! * control: agent → `CheckIn`; broker → `Attach`; agent → `Closed`.
//! * data: a second connection per session: agent → `Link{token}`, broker →
//!   `LinkOk`; agent sends one empty frame; from then on both ends exchange
//!   length-prefixed protocol messages (`Stream::Local`).
//!
//! 会话代理（macOS）。
//!
//! root 的 `service` 进程持有每个远程会话的网络一侧：向 ID 服务器登记、打洞、中继、局域网、安全
//! 握手、加密和路径迁移。每个图形会话里的 `--server`（*agent*：登录界面的以 root 运行，用户桌面
//! 的以该用户运行）经本机 `_broker` 套接字登记，再经本机链路处理代理交给它的会话。网络会话所在
//! 的进程不随图形会话结束，因此用户登录时会话可以转到桌面的 agent，而不必断开。
//!
//! 由隐藏选项 `qrd-broker` = `Y` 打开，默认关闭。
//!
//! 安全边界：本机链路传输的是明文协议消息，所以只认套接字凭据（uid 由内核给出）和同一个可执行文
//! 件，每个会话另用一次性随机令牌配对。`qrd_broker_resume`（免再次登录）只由代理在会话确实登录
//! 过之后设置，绝不取自控制端发来的内容。
//!
//! 失败时：等不到 agent 就结束会话；已登录的会话转移失败时，发一张交接票据再断开，控制端可以不
//! 输密码重连。

use crate::ipc::{self, Data};
use hbb_common::{
    allow_err, bail, log,
    message_proto::*,
    protobuf::Message as _,
    rendezvous_proto::*,
    tokio::{
        self,
        sync::{mpsc, oneshot},
        time::{timeout, Duration, Instant},
    },
    ResultType, Stream,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
};

/// The broker's local socket, in the root-owned service IPC directory.
pub const IPC_POSTFIX: &str = "_broker";
/// Local protocol version (agents and broker come from the same build, but
/// an update replaces them at different moments).
const PROTO: u32 = 1;
/// How long a new session waits for an agent to serve it.
const WAIT_AGENT: Duration = Duration::from_secs(15);
/// How long the broker waits for the agent's data link after `Attach`.
const WAIT_LINK: Duration = Duration::from_secs(10);
/// After a data link ends, how long to wait for the agent to say whether it
/// closed the session on purpose (`Closed`) or went away.
const WAIT_CLOSED: Duration = Duration::from_millis(400);

/// Field keys of `Message.union` as the first byte of an encoded message
/// (field number << 3 | wire type 2).
const KEY_LOGIN_REQUEST: u8 = (7 << 3) | 2;
const KEY_LOGIN_RESPONSE: u8 = (8 << 3) | 2;

/// Messages between the broker and the agents (JSON over the checked local socket).
///
/// 代理与会话端之间的消息，走已核对身份的本机套接字。
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum BrokerMsg {
    /// Agent → broker, first message on the control connection.
    CheckIn {
        proto: u32,
        uid: u32,
        /// "LoginWindow" or "Aqua".
        session: String,
        pid: u32,
    },
    /// Broker → agent: serve a session. The agent opens a data link with
    /// `token`.
    Attach {
        token: String,
        addr: String,
        meta: MetaWire,
        enc_version: u32,
    },
    /// Agent → broker on the data link, first frame.
    Link { token: String },
    /// Broker → agent on the data link.
    LinkOk,
    /// Agent → broker: the session ended on purpose (the controller left or
    /// was refused); the network side can go too.
    Closed { token: String },
    /// Broker → agent: the ID server latency (0 = not online), for the
    /// agent's main window, which asks its `--server` (`Data::OnlineStatus`).
    Online { latency: i64 },
    /// Broker → the console's agent: the update hint / push of a heartbeat
    /// (JSON), handled there as before the broker (`qrd_update::on_heartbeat`).
    Update {
        hint: Option<String>,
        push: Option<String>,
    },
}

/// The heartbeat's update fields: handled here, or in the broker handed to the
/// agent serving the console, where the updater and its banner live.
///
/// 心跳里的更新字段：一般在本进程处理；在代理进程里则转给控制台的 agent，更新程序和横幅都在那
/// 里。
pub fn on_heartbeat_update(hint: Option<serde_json::Value>, push: Option<serde_json::Value>) {
    #[cfg(target_os = "macos")]
    if is_broker() {
        // Every heartbeat: it also tells a freshly updated build it is healthy.
        match pick_agent(None) {
            Some((_, tx)) => {
                tx.send(BrokerMsg::Update {
                    hint: hint.map(|v| v.to_string()),
                    push: push.map(|v| v.to_string()),
                })
                .ok();
            }
            None => log::info!("session broker: no agent for an update hint"),
        }
        return;
    }
    crate::qrd_update::on_heartbeat(hint, push);
}

/// [`crate::server::ConnectionMeta`] for the local socket.
///
/// [`crate::server::ConnectionMeta`] 在本机套接字上的形式。只在已核对身份的通道上传递，接收方照
/// 单全收，绝不能从网络数据构造。
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct MetaWire {
    pub control_permissions: Vec<u8>,
    pub controlled_context: Vec<u8>,
    pub same_account: bool,
    pub qrd_requester: Option<(String, Vec<u8>)>,
    pub qrd_routed_peer: Option<String>,
    pub qrd_lan_bind: Option<Vec<u8>>,
    /// The session is moving here from another GUI session's agent: the
    /// controller logged in there; let the replayed login in.
    #[serde(default)]
    pub qrd_broker_resume: bool,
}

impl MetaWire {
    fn from_meta(m: &crate::server::ConnectionMeta) -> Self {
        Self {
            control_permissions: m
                .control_permissions
                .as_ref()
                .and_then(|p| p.write_to_bytes().ok())
                .unwrap_or_default(),
            controlled_context: m
                .controlled_context
                .as_ref()
                .and_then(|p| p.write_to_bytes().ok())
                .unwrap_or_default(),
            same_account: m.same_account,
            qrd_requester: m.qrd_requester.clone(),
            qrd_routed_peer: m.qrd_routed_peer.map(|a| a.to_string()),
            qrd_lan_bind: m.qrd_lan_bind.map(|b| b.to_vec()),
            qrd_broker_resume: m.qrd_broker_resume,
        }
    }

    fn into_meta(self) -> crate::server::ConnectionMeta {
        crate::server::ConnectionMeta {
            control_permissions: (!self.control_permissions.is_empty())
                .then(|| ControlPermissions::parse_from_bytes(&self.control_permissions).ok())
                .flatten(),
            controlled_context: (!self.controlled_context.is_empty())
                .then(|| ControlledContext::parse_from_bytes(&self.controlled_context).ok())
                .flatten(),
            same_account: self.same_account,
            qrd_requester: self.qrd_requester,
            qrd_routed_peer: self.qrd_routed_peer.and_then(|a| a.parse().ok()),
            qrd_lan_bind: self
                .qrd_lan_bind
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()),
            qrd_broker_resume: self.qrd_broker_resume,
        }
    }
}

/// Whether the broker design is on (macOS, hidden option `qrd-broker`).
///
/// Off unless set to `Y` (doc 53 §8, user decision). Not `option2bool`: for a
/// name without an `enable-`/`allow-` prefix that treats an unset option as
/// on, which turned the broker on for every Mac from b65 to b69 (doc 55).
///
/// 是否启用会话代理（macOS，隐藏选项 `qrd-broker`）。只有设为 `Y` 才启用。不能用
/// `option2bool`：名称没有 `enable-` / `allow-` 前缀时，它把未设置当作打开。
pub fn enabled() -> bool {
    cfg!(target_os = "macos") && hbb_common::config::Config::get_option("qrd-broker") == "Y"
}

static IS_BROKER: AtomicBool = AtomicBool::new(false);

/// Whether this process is the broker (the root service with the option on).
pub fn is_broker() -> bool {
    IS_BROKER.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Broker side (root service)
// ---------------------------------------------------------------------------

/// An agent that checked in: one GUI session's `--server`.
///
/// 已报到的会话端：某个图形会话的 `--server`。
struct Agent {
    id: u64,
    uid: u32,
    login_window: bool,
    tx: mpsc::UnboundedSender<BrokerMsg>,
}

lazy_static::lazy_static! {
    static ref AGENTS: Mutex<Vec<Agent>> = Default::default();
    static ref LINKS: Mutex<HashMap<String, oneshot::Sender<ipc::Connection>>> = Default::default();
    /// token → (agent id, sender of the agent's `Closed`).
    static ref SESSIONS: Mutex<HashMap<String, (u64, Option<oneshot::Sender<()>>)>> = Default::default();
}
static NEXT_AGENT: AtomicU64 = AtomicU64::new(1);

/// Starts the broker in the root service: the local socket and the network
/// side (registration and listeners). Returns at once.
#[cfg(target_os = "macos")]
pub fn start() {
    IS_BROKER.store(true, Ordering::Relaxed);
    log::info!("session broker: starting (doc 53)");
    std::thread::Builder::new()
        .name("qrd-broker".into())
        .spawn(|| {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("qrd-broker-rt")
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    log::error!("session broker: no runtime: {e}");
                    return;
                }
            };
            rt.block_on(async {
                tokio::spawn(listen());
                tokio::spawn(push_online());
                crate::RendezvousMediator::start_all().await;
            });
        })
        .ok();
}

/// Accepts agents. Each peer's executable and uid are checked before anything is read from it.
///
/// 接受 agent 的连接；读取任何数据之前先核对对方的可执行文件和 uid。
#[cfg(target_os = "macos")]
async fn listen() {
    let mut incoming = match ipc::new_listener(IPC_POSTFIX).await {
        Ok(i) => i,
        Err(e) => {
            log::error!("session broker: cannot listen: {e}");
            return;
        }
    };
    while let Some(r) = incoming.next().await {
        let Ok(s) = r else { continue };
        let conn = ipc::Connection::new(s);
        let Some(uid) = crate::ipc::qrd_authorize_broker_peer(&conn) else {
            continue;
        };
        tokio::spawn(serve_local(conn, uid));
    }
}

/// Keeps the agents' view of "online" current.
#[cfg(target_os = "macos")]
async fn push_online() {
    let mut last = -1;
    let mut sent_at = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = hbb_common::config::get_online_state();
        if now != last || sent_at.elapsed() > Duration::from_secs(10) {
            last = now;
            sent_at = Instant::now();
            for a in AGENTS.lock().unwrap().iter() {
                a.tx.send(BrokerMsg::Online { latency: now }).ok();
            }
        }
    }
}

/// One local connection: an agent's control connection or a data link.
#[cfg(target_os = "macos")]
async fn serve_local(mut conn: ipc::Connection, peer_uid: u32) {
    let first = match timeout(Duration::from_secs(5), conn.next()).await {
        Ok(Ok(Some(Data::QrdBroker(m)))) => *m,
        _ => return,
    };
    match first {
        BrokerMsg::CheckIn {
            proto,
            uid,
            session,
            pid,
        } => {
            // Doc 53 §3.3: the check-in is the agent's word; the socket's
            // credentials are not. A uid other than the one the kernel reports
            // for this socket, or a login-window agent that is not root (or a
            // root one claiming a desktop), is refused, so no process can pose
            // as another session's agent and be handed its sessions.
            // 登记内容是 agent 自己说的，套接字凭据不是。uid 与内核报告的不一致，或登录界面
            // agent 不是 root（或 root 自称桌面 agent），都拒绝，这样没有进程能冒充别的会话的
            // agent 来骗取会话。
            if uid != peer_uid || proto != PROTO {
                log::warn!(
                    "session broker: check-in refused (uid {uid} on a socket of uid {peer_uid}, proto {proto})"
                );
                return;
            }
            let login_window = session == "LoginWindow";
            if login_window != (uid == 0) {
                log::warn!("session broker: check-in refused ({session} as uid {uid})");
                return;
            }
            run_agent(conn, uid, login_window, pid).await;
        }
        BrokerMsg::Link { token } => {
            // A data link carries a session in the clear, so it is matched by
            // the random one-time token sent only to the chosen agent in its
            // `Attach` (doc 53 §3.3); an unknown token gets nothing.
            // 数据链路明文承载会话，因此用只发给选定 agent 的一次性随机令牌配对；令牌不认识就什
            // 么也不给。
            let tx = LINKS.lock().unwrap().remove(&token);
            match tx {
                Some(tx) => {
                    if conn
                        .send(&Data::QrdBroker(Box::new(BrokerMsg::LinkOk)))
                        .await
                        .is_ok()
                    {
                        tx.send(conn).ok();
                    }
                }
                None => log::warn!("session broker: data link with an unknown token"),
            }
        }
        _ => {}
    }
}

#[cfg(target_os = "macos")]
async fn run_agent(mut conn: ipc::Connection, uid: u32, login_window: bool, pid: u32) {
    let id = NEXT_AGENT.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel();
    AGENTS.lock().unwrap().push(Agent {
        id,
        uid,
        login_window,
        tx,
    });
    log::info!(
        "session broker: agent #{id} checked in ({}, uid {uid}, pid {pid})",
        if login_window {
            "login window"
        } else {
            "desktop"
        }
    );
    loop {
        tokio::select! {
            m = rx.recv() => match m {
                Some(m) => {
                    if conn.send(&Data::QrdBroker(Box::new(m))).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            r = conn.next() => match r {
                Ok(Some(Data::QrdBroker(m))) => {
                    if let BrokerMsg::Closed { token } = *m {
                        if let Some((_, tx)) = SESSIONS.lock().unwrap().get_mut(&token) {
                            if let Some(tx) = tx.take() {
                                tx.send(()).ok();
                            }
                        }
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            },
        }
    }
    AGENTS.lock().unwrap().retain(|a| a.id != id);
    log::info!("session broker: agent #{id} gone");
}

/// The agent that should serve sessions now: the console user's desktop, or
/// the login window when nobody is logged in.
///
/// 现在应由哪个 agent 处理会话：控制台用户的桌面，没有人登录时是登录界面。绝不交给后台用户的
/// agent。
#[cfg(target_os = "macos")]
fn pick_agent(not: Option<u64>) -> Option<(u64, mpsc::UnboundedSender<BrokerMsg>)> {
    let console = crate::platform::macos::qrd_console_uid();
    let agents = AGENTS.lock().unwrap();
    let mut usable = agents.iter().rev().filter(|a| Some(a.id) != not);
    let a = match console {
        Some(uid) => usable.find(|a| !a.login_window && a.uid == uid),
        None => usable.find(|a| a.login_window),
    };
    a.map(|a| (a.id, a.tx.clone()))
}

fn new_token() -> String {
    hex::encode(hbb_common::rand::random::<[u8; 16]>())
}

/// Takes over a session whose handshake has finished (the sink of
/// `create_tcp_connection` / `create_lan_connection` in the broker): hands it
/// to an agent and relays between the network and the agent until it ends.
/// When the agent's GUI session ends (a login, a logout, a user switch) and
/// the controller can follow (`qrd_caps` bit 0), the session moves to the
/// agent of the new console session instead of ending (phase P2).
///
/// 接手一个已完成握手的会话：交给一个 agent，并在网络与 agent 之间转发，直到会话结束。agent 所
/// 在的图形会话结束（登录、注销、切换用户）时，若控制端能跟随，会话会转到新的控制台会话的
/// agent，而不是断开。
#[cfg(target_os = "macos")]
pub async fn adopt(addr: SocketAddr, mut net: Stream, meta: crate::server::ConnectionMeta) {
    let enc_version = net.enc_version();
    let mut st = SessionState {
        meta: MetaWire::from_meta(&meta),
        ..Default::default()
    };
    let mut old_agent: Option<u64> = None;
    loop {
        let moving = old_agent.is_some();
        let agent = if moving {
            wait_new_agent(&mut net, &mut st, old_agent).await
        } else {
            wait_first_agent(addr).await
        };
        let Some((agent_id, agent_tx)) = agent else {
            if moving {
                end_switch(&mut net, &st, "no desktop came up").await;
            }
            return;
        };
        let token = new_token();
        let mut wire = st.meta.clone();
        // Doc 53 §7 (security): the only place a login is let in without
        // asking again. Set by the broker for a session it already saw
        // logged in, never taken from anything the controller sends.
        // 唯一免再次登录的地方：由代理为它已看到登录成功的会话设置，绝不取自控制端发来的任何内
        // 容。
        wire.qrd_broker_resume = moving;
        let Some((local, closed_rx)) =
            attach(addr, &token, agent_id, &agent_tx, wire, enc_version).await
        else {
            if moving {
                end_switch(&mut net, &st, "the desktop did not take the session").await;
            }
            return;
        };
        let mut local = local;
        if moving {
            if let Err(e) = resume_on(&mut local, &st).await {
                SESSIONS.lock().unwrap().remove(&token);
                end_switch(&mut net, &st, &e.to_string()).await;
                return;
            }
            st.resuming = true;
            log::info!("session broker: session from {addr} moved to agent #{agent_id}");
        } else {
            log::info!("session broker: session from {addr} served by agent #{agent_id}");
        }
        let end = relay(&mut net, &mut local, &mut st).await;
        drop(local);
        match end {
            End::Network => {
                SESSIONS.lock().unwrap().remove(&token);
                log::info!("session broker: session from {addr} closed by the network side");
                return;
            }
            End::Agent => {
                // On purpose (the agent closed the session), or the agent went
                // away (its GUI session ended)?
                let on_purpose = timeout(WAIT_CLOSED, closed_rx)
                    .await
                    .map_or(false, |r| r.is_ok());
                SESSIONS.lock().unwrap().remove(&token);
                if on_purpose {
                    net.flush(1000).await;
                    log::info!("session broker: session from {addr} closed by the agent");
                    return;
                }
                if !st.logged_in || !st.can_follow() {
                    log::info!(
                        "session broker: the agent of the session from {addr} went away; ending it"
                    );
                    end_with_ticket(&mut net, &st).await;
                    return;
                }
                log::info!(
                    "session broker: the agent of the session from {addr} went away; moving the session"
                );
                send_switch(&mut net, PHASE_LEAVING).await;
                old_agent = Some(agent_id);
            }
        }
    }
}

const PHASE_LEAVING: u32 = 1;
const PHASE_WAITING: u32 = 2;
const PHASE_FAILED: u32 = 3;
/// How long a session waits for the next GUI session's agent.
const WAIT_SWITCH: Duration = Duration::from_secs(60);
/// Keep-alive while switching: the controller gives up after 8 s of silence.
const SWITCH_KEEPALIVE: Duration = Duration::from_secs(2);
/// Controller → host settings replayed to the next agent (latest of each).
/// Bounded: a controller sending options in a loop must not grow it.
const MAX_REPLAY: usize = 32;

/// What a moved session needs, replayed to the next agent.
///
/// 会话转移所需的内容，重放给下一个会话端。
#[derive(Default)]
struct SessionState {
    meta: MetaWire,
    /// The controller's login, as sent (replayed to the next agent).
    login_request: Option<Vec<u8>>,
    caps: u32,
    my_id: String,
    /// The first agent accepted the login (path migration is on).
    logged_in: bool,
    /// The next `LoginResponse` is a moved session's: send it as
    /// `qrd_session_resumed`, then replay the settings.
    resuming: bool,
    /// Controller → host settings, to replay after a move.
    replay: Vec<(u32, Vec<u8>)>,
}

impl SessionState {
    fn can_follow(&self) -> bool {
        self.caps & 1 != 0 && self.login_request.is_some()
    }

    /// The ID a hand-over ticket may name: only once the agent accepted the
    /// login (doc 55 H-1).
    ///
    /// 交接票据可以写明的 ID：只有 agent 接受登录之后才有。否则从未通过验证的控制端也能拿到免密
    /// 票据。
    fn ticket_id(&self) -> Option<&str> {
        self.logged_in.then_some(self.my_id.as_str())
    }

    /// Notes what the controller sends that a next agent needs.
    fn note_from_controller(&mut self, bytes: &[u8]) {
        match bytes.first() {
            Some(&KEY_LOGIN_REQUEST) => {
                // Doc 55 M-1: the login replayed to the next agent (without a
                // password) is the one the first agent accepted. A request
                // sent after that is ignored by the agent, and must not be
                // kept: it could ask for another session type or ID.
                // 重放给下一个 agent 的登录（不含再次验证）必须是第一个 agent 接受过的那一份。
                // 之后再发来的登录请求 agent 不理会，这里也绝不能保存：它可能要求另一种会话类型
                // 或 ID。
                if self.logged_in {
                    return;
                }
                if let Ok(m) = Message::parse_from_bytes(bytes) {
                    if let Some(message::Union::LoginRequest(lr)) = m.union {
                        self.caps = lr.qrd_caps;
                        self.my_id = lr.my_id.clone();
                        self.login_request = Some(bytes.to_vec());
                    }
                }
            }
            Some(&KEY_MISC_0) if bytes.get(1) == Some(&KEY_MISC_1) => {
                let Ok(m) = Message::parse_from_bytes(bytes) else {
                    return;
                };
                let Some(message::Union::Misc(misc)) = m.union else {
                    return;
                };
                let kind = match misc.union {
                    Some(misc::Union::Option(_)) => 7,
                    Some(misc::Union::SwitchDisplay(_)) => 5,
                    Some(misc::Union::CaptureDisplays(_)) => 30,
                    Some(misc::Union::TogglePrivacyMode(_)) => 33,
                    Some(misc::Union::AutoAdjustFps(_)) => 24,
                    Some(misc::Union::ClientRecordStatus(_)) => 25,
                    Some(misc::Union::AudioFormat(_)) => 26,
                    _ => return,
                };
                // Options accumulate; the others: the latest wins.
                if kind != 7 {
                    self.replay.retain(|(k, _)| *k != kind);
                }
                if self.replay.len() >= MAX_REPLAY {
                    if let Some(i) = self.replay.iter().position(|(k, _)| *k == 7) {
                        self.replay.remove(i);
                    }
                }
                self.replay.push((kind, bytes.to_vec()));
            }
            _ => {}
        }
    }
}

/// `Message.misc` (field 19) encodes its key in two bytes.
const KEY_MISC_0: u8 = 0x9a;
const KEY_MISC_1: u8 = 0x01;

#[cfg(target_os = "macos")]
async fn wait_first_agent(addr: SocketAddr) -> Option<(u64, mpsc::UnboundedSender<BrokerMsg>)> {
    // An agent may be on its way (login in progress, agent restarting).
    let started = Instant::now();
    loop {
        if let Some(a) = pick_agent(None) {
            return Some(a);
        }
        if started.elapsed() > WAIT_AGENT {
            log::warn!("session broker: no agent for the session from {addr}");
            return None;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// While a session moves: keeps the controller informed (and the session
/// alive) until the next GUI session's agent checks in.
///
/// 会话转移期间，持续告知控制端并保持会话存活，直到下一个图形会话的 agent 登记。
#[cfg(target_os = "macos")]
async fn wait_new_agent(
    net: &mut Stream,
    st: &mut SessionState,
    old: Option<u64>,
) -> Option<(u64, mpsc::UnboundedSender<BrokerMsg>)> {
    let started = Instant::now();
    let mut keepalive = Instant::now();
    loop {
        if let Some(a) = pick_agent(old) {
            return Some(a);
        }
        if started.elapsed() > WAIT_SWITCH {
            return None;
        }
        if keepalive.elapsed() >= SWITCH_KEEPALIVE {
            keepalive = Instant::now();
            send_switch(net, PHASE_WAITING).await;
        }
        // Read (and mostly drop: there is nobody to take input) what the
        // controller sends, so its path and our view of it stay alive.
        match timeout(Duration::from_millis(200), net.next()).await {
            Ok(Some(Ok(bytes))) => st.note_from_controller(&bytes),
            Ok(_) => return None,
            Err(_) => {}
        }
    }
}

/// Hands a session to an agent and waits for its data link.
///
/// 把会话交给一个 agent 并等它的数据链路。没等到时令牌立即作废。
#[cfg(target_os = "macos")]
async fn attach(
    addr: SocketAddr,
    token: &str,
    agent_id: u64,
    agent_tx: &mpsc::UnboundedSender<BrokerMsg>,
    wire: MetaWire,
    enc_version: u32,
) -> Option<(Stream, oneshot::Receiver<()>)> {
    let (link_tx, link_rx) = oneshot::channel();
    LINKS.lock().unwrap().insert(token.to_owned(), link_tx);
    let (closed_tx, closed_rx) = oneshot::channel();
    SESSIONS
        .lock()
        .unwrap()
        .insert(token.to_owned(), (agent_id, Some(closed_tx)));
    let sent = agent_tx.send(BrokerMsg::Attach {
        token: token.to_owned(),
        addr: addr.to_string(),
        meta: wire,
        enc_version,
    });
    let link = if sent.is_ok() {
        timeout(WAIT_LINK, link_rx).await.ok().and_then(|r| r.ok())
    } else {
        None
    };
    LINKS.lock().unwrap().remove(token);
    let ok = async {
        let mut link = link?;
        // The agent sends one empty frame once it has switched to raw frames.
        match timeout(WAIT_LINK, link.next_raw()).await {
            Ok(Ok(b)) if b.is_empty() => Some(link),
            _ => None,
        }
    }
    .await;
    match ok {
        Some(link) => {
            let (io, buffered) = link.into_parts();
            Some((
                Stream::local_with_buffered(io, addr, enc_version, buffered),
                closed_rx,
            ))
        }
        None => {
            SESSIONS.lock().unwrap().remove(token);
            log::warn!("session broker: agent #{agent_id} did not take the session from {addr}");
            None
        }
    }
}

/// A moved session's start on the new agent: drop the agent's login
/// challenge (the controller logged in long ago) and replay the login; the
/// agent lets it in on `qrd_broker_resume`.
///
/// 转移后的会话在新 agent 上的开始：丢弃它的登录挑战（控制端早已登录），重放原来的登录；agent
/// 凭 `qrd_broker_resume` 放行。
#[cfg(target_os = "macos")]
async fn resume_on(local: &mut Stream, st: &SessionState) -> ResultType<()> {
    let Some(lr) = st.login_request.clone() else {
        bail!("no login to replay");
    };
    match timeout(WAIT_LINK, local.next()).await {
        Ok(Some(Ok(b))) => {
            let is_hash = Message::parse_from_bytes(&b)
                .ok()
                .map_or(false, |m| matches!(m.union, Some(message::Union::Hash(_))));
            if !is_hash {
                bail!("the new agent did not start with a login challenge");
            }
        }
        _ => bail!("the new agent said nothing"),
    }
    local.send_raw(lr).await?;
    Ok(())
}

enum End {
    Network,
    Agent,
}

/// Moves frames between the network session and an agent's local link.
///
/// 在网络会话与 agent 的本机链路之间转发数据帧，并记下转移时需要的内容。返回哪一侧先结束。
#[cfg(target_os = "macos")]
async fn relay(net: &mut Stream, local: &mut Stream, st: &mut SessionState) -> End {
    loop {
        tokio::select! {
            r = net.next() => match r {
                Some(Ok(bytes)) => {
                    st.note_from_controller(&bytes);
                    if local.send_raw(bytes.to_vec()).await.is_err() {
                        return End::Agent;
                    }
                }
                _ => return End::Network,
            },
            r = local.next() => match r {
                Some(Ok(bytes)) => {
                    if bytes.first() == Some(&KEY_LOGIN_RESPONSE) {
                        if let Some(pi) = login_peer_info(&bytes) {
                            if st.resuming {
                                st.resuming = false;
                                let mut r = QrdSessionResumed::new();
                                r.peer_info = Some(pi).into();
                                let mut misc = Misc::new();
                                misc.set_qrd_session_resumed(r);
                                let mut msg = Message::new();
                                msg.set_misc(misc);
                                if net.send(&msg).await.is_err() {
                                    return End::Network;
                                }
                                // The controller's settings, for the new session.
                                for (_, b) in st.replay.clone() {
                                    if local.send_raw(b).await.is_err() {
                                        return End::Agent;
                                    }
                                }
                                continue;
                            }
                            if net.send_raw(bytes.to_vec()).await.is_err() {
                                return End::Network;
                            }
                            if !st.logged_in {
                                st.logged_in = true;
                                after_login(net, pi.qrd_path_v);
                            }
                            continue;
                        }
                    }
                    if net.send_raw(bytes.to_vec()).await.is_err() {
                        return End::Network;
                    }
                }
                _ => return End::Agent,
            },
        }
    }
}

#[cfg(target_os = "macos")]
async fn send_switch(net: &mut Stream, phase: u32) {
    let mut s = QrdSessionSwitch::new();
    s.wait_secs = WAIT_SWITCH.as_secs() as u32;
    s.phase = phase;
    let mut misc = Misc::new();
    misc.set_qrd_session_switch(s);
    let mut msg = Message::new();
    msg.set_misc(misc);
    allow_err!(net.send(&msg).await);
}

/// A move failed: say so, then end as for a controller that cannot follow.
#[cfg(target_os = "macos")]
async fn end_switch(net: &mut Stream, st: &SessionState, why: &str) {
    log::warn!("session broker: moving the session failed: {why}");
    send_switch(net, PHASE_FAILED).await;
    end_with_ticket(net, st).await;
}

/// Ends the session the b63 way: a hand-over ticket (doc 52) and "host
/// restarting", so the controller reconnects at once without a password.
#[cfg(target_os = "macos")]
async fn end_with_ticket(net: &mut Stream, st: &SessionState) {
    let mut s = QrdSessionSwitch::new();
    s.wait_secs = 10;
    // Doc 55 H-1: a hand-over ticket lets the controller back in without the
    // password, so only a session the agent logged in gets one. A controller
    // that connected but never authenticated, and is still connected when the
    // agent goes away, is just disconnected.
    // 交接票据可以免密回来，因此只发给 agent 已放行的会话。连上但从未通过验证的控制端，只会被断
    // 开。
    if let Some(t) = st
        .ticket_id()
        .and_then(|id| crate::qrd_handover::make_here(id))
    {
        s.handover = t.into();
    }
    let mut misc = Misc::new();
    misc.set_qrd_session_switch(s);
    let mut msg = Message::new();
    msg.set_misc(misc);
    allow_err!(net.send(&msg).await);
    let mut misc = Misc::new();
    misc.set_close_reason(crate::common::QRD_CLOSE_HOST_RESTARTING.to_owned());
    let mut msg = Message::new();
    msg.set_misc(misc);
    allow_err!(net.send(&msg).await);
    net.flush(1000).await;
}

/// The `PeerInfo` of a successful `LoginResponse`.
fn login_peer_info(bytes: &[u8]) -> Option<PeerInfo> {
    let m = Message::parse_from_bytes(bytes).ok()?;
    match m.union? {
        message::Union::LoginResponse(lr) => match lr.union? {
            login_response::Union::PeerInfo(pi) => Some(pi),
            _ => None,
        },
        _ => None,
    }
}

/// What the connection did on the session stream once the login was
/// accepted (connection.rs, `send_logon_response_and_keep_alive`): lift the
/// pre-login frame limit and start path migration.
///
/// 登录被接受后要对会话流做的事：放开登录前的帧长限制，启动路径迁移。绝不能提前调用。
#[cfg(target_os = "macos")]
fn after_login(net: &mut Stream, path_v: u32) {
    net.set_max_packet_length(usize::MAX);
    if path_v >= 1 {
        if let Some(ctl) = net.qrd_wrap("session", false) {
            let auth = ctl.set_version(path_v);
            log::info!(
                "session broker: path migration on{}",
                if auth {
                    " (control frames authenticated)"
                } else {
                    ""
                }
            );
            crate::qrd_pathfinder::spawn_controlled(ctl);
        }
    }
}

// ---------------------------------------------------------------------------
// Agent side (`--server` in a GUI session)
// ---------------------------------------------------------------------------

/// The agent's part (replaces the rendezvous mediator in `--server` when the
/// broker design is on): check in with the broker and serve what it hands
/// over. Runs forever, reconnecting when the broker restarts.
///
/// agent 一侧（启用代理时取代 `--server` 里的登记循环）：向代理登记，处理它交来的会话。一直运
/// 行，代理重启后自动重连。
#[cfg(target_os = "macos")]
pub async fn run_agent_side(server: crate::server::ServerPtr) {
    // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
    let uid = unsafe { hbb_common::libc::geteuid() };
    let session = if uid == 0 { "LoginWindow" } else { "Aqua" };
    let mut retry = Duration::from_millis(500);
    loop {
        match ipc::connect(1000, IPC_POSTFIX).await {
            Ok(mut conn) => {
                let hello = BrokerMsg::CheckIn {
                    proto: PROTO,
                    uid,
                    session: session.to_owned(),
                    pid: std::process::id(),
                };
                if conn.send(&Data::QrdBroker(Box::new(hello))).await.is_ok() {
                    log::info!("session agent: checked in with the broker ({session})");
                    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<String>();
                    loop {
                        tokio::select! {
                            r = conn.next() => match r {
                                Ok(Some(Data::QrdBroker(m))) => match *m {
                                BrokerMsg::Online { latency } => {
                                    // Accepted: a later loss is retried promptly.
                                    retry = Duration::from_millis(500);
                                    hbb_common::config::Config::reset_online();
                                    if latency > 0 {
                                        hbb_common::config::Config::update_latency("broker", latency);
                                    }
                                }
                                BrokerMsg::Update { hint, push } => {
                                    let parse = |s: Option<String>| s.and_then(|s| serde_json::from_str(&s).ok());
                                    let (hint, push) = (parse(hint), parse(push));
                                    std::thread::spawn(move || crate::qrd_update::on_heartbeat(hint, push));
                                }
                                BrokerMsg::Attach { token, addr, meta, enc_version } => {
                                    let server = server.clone();
                                    let closed_tx = closed_tx.clone();
                                    tokio::spawn(async move {
                                        if let Err(e) = serve(server, &token, &addr, meta, enc_version).await {
                                            log::warn!("session agent: session from {addr}: {e}");
                                        }
                                        closed_tx.send(token).ok();
                                    });
                                }
                                _ => {}
                                },
                                Ok(Some(_)) => {}
                                _ => break,
                            },
                            Some(token) = closed_rx.recv() => {
                                allow_err!(conn.send(&Data::QrdBroker(Box::new(BrokerMsg::Closed { token }))).await);
                            }
                        }
                    }
                    log::info!("session agent: lost the broker");
                }
            }
            Err(_) => {}
        }
        // A broker that refuses us (a background user session: the broker
        // serves the console's) is asked again less and less often.
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(Duration::from_secs(5));
    }
}

#[cfg(target_os = "macos")]
async fn serve(
    server: crate::server::ServerPtr,
    token: &str,
    addr: &str,
    meta: MetaWire,
    enc_version: u32,
) -> ResultType<()> {
    let addr: SocketAddr = addr.parse()?;
    let mut link = ipc::connect(1000, IPC_POSTFIX).await?;
    link.send(&Data::QrdBroker(Box::new(BrokerMsg::Link {
        token: token.to_owned(),
    })))
    .await?;
    match timeout(WAIT_LINK, link.next()).await {
        Ok(Ok(Some(Data::QrdBroker(m)))) if matches!(*m, BrokerMsg::LinkOk) => {}
        _ => bail!("no link"),
    }
    // The broker sends nothing until our empty frame: nothing is buffered.
    link.send_raw(hbb_common::bytes::Bytes::new()).await?;
    let (io, buffered) = link.into_parts();
    let stream = Stream::local_with_buffered(io, addr, enc_version, buffered);
    let id = server.write().unwrap().get_new_id();
    log::info!("session agent: serving the session from {addr} as #{id}");
    crate::server::Connection::start(
        addr,
        stream,
        id,
        std::sync::Arc::downgrade(&server),
        meta.into_meta(),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(id: &str, file_transfer: bool) -> Vec<u8> {
        let mut lr = LoginRequest::new();
        lr.my_id = id.into();
        lr.qrd_caps = 1;
        if file_transfer {
            lr.set_file_transfer(FileTransfer::new());
        }
        let mut m = Message::new();
        m.set_login_request(lr);
        m.write_to_bytes().unwrap()
    }

    #[test]
    fn only_the_accepted_login_is_kept_and_ticketed() {
        let mut st = SessionState::default();
        st.note_from_controller(&login("A", true));
        // Doc 55 H-1: no ticket before the agent accepted the login.
        assert_eq!(st.ticket_id(), None);
        st.logged_in = true;
        // Doc 55 M-1: a later request cannot change what is replayed.
        st.note_from_controller(&login("B", false));
        assert_eq!(st.ticket_id(), Some("A"));
        assert_eq!(st.login_request.as_deref(), Some(&login("A", true)[..]));
    }

    #[test]
    fn message_keys_match_the_encoding() {
        let mut m = Message::new();
        m.set_login_request(LoginRequest::new());
        assert_eq!(
            m.write_to_bytes().unwrap().first(),
            Some(&KEY_LOGIN_REQUEST)
        );
        let mut m = Message::new();
        let mut lr = LoginResponse::new();
        let mut pi = PeerInfo::new();
        pi.qrd_path_v = 2;
        lr.set_peer_info(pi);
        m.set_login_response(lr);
        let b = m.write_to_bytes().unwrap();
        assert_eq!(b.first(), Some(&KEY_LOGIN_RESPONSE));
        assert_eq!(login_peer_info(&b).map(|p| p.qrd_path_v), Some(2));
    }

    #[cfg(target_os = "macos")]
    fn pair() -> (Stream, Stream) {
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        (Stream::local(a, addr, 2), Stream::local(b, addr, 2))
    }

    #[cfg(target_os = "macos")]
    async fn recv(s: &mut Stream) -> Message {
        let b = timeout(Duration::from_secs(2), s.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        Message::parse_from_bytes(&b).unwrap()
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_session_moves_to_the_next_agent() {
        let (mut ctl, mut net) = pair();
        let (mut agent_a, mut local_a) = pair();
        let mut st = SessionState::default();
        let relay_a = tokio::spawn(async move {
            let end = relay(&mut net, &mut local_a, &mut st).await;
            (end, net, st)
        });
        // The controller logs in through agent A.
        let mut m = Message::new();
        let mut lr = LoginRequest::new();
        lr.my_id = "c1".into();
        lr.qrd_caps = 1;
        m.set_login_request(lr);
        ctl.send(&m).await.unwrap();
        let got = recv(&mut agent_a).await;
        assert!(matches!(got.union, Some(message::Union::LoginRequest(_))));
        let mut m = Message::new();
        let mut lr = LoginResponse::new();
        lr.set_peer_info(PeerInfo::new());
        m.set_login_response(lr);
        agent_a.send(&m).await.unwrap();
        assert!(matches!(
            recv(&mut ctl).await.union,
            Some(message::Union::LoginResponse(_))
        ));
        // A setting the next agent needs.
        let mut m = Message::new();
        let mut misc = Misc::new();
        let mut o = OptionMessage::new();
        o.image_quality = ImageQuality::Best.into();
        misc.set_option(o);
        m.set_misc(misc);
        ctl.send(&m).await.unwrap();
        assert!(matches!(
            recv(&mut agent_a).await.union,
            Some(message::Union::Misc(_))
        ));
        // Agent A's GUI session ends.
        drop(agent_a);
        let (end, mut net, mut st) = relay_a.await.unwrap();
        assert!(matches!(end, End::Agent));
        assert!(st.logged_in && st.can_follow());
        assert_eq!(st.replay.len(), 1);
        // Agent B takes over: its challenge is dropped, the login replayed.
        let (mut agent_b, mut local_b) = pair();
        let mut m = Message::new();
        m.set_hash(Hash::new());
        agent_b.send(&m).await.unwrap();
        resume_on(&mut local_b, &st).await.unwrap();
        st.resuming = true;
        let got = recv(&mut agent_b).await;
        match got.union {
            Some(message::Union::LoginRequest(lr)) => assert_eq!(lr.my_id, "c1"),
            u => panic!("expected the replayed login, got {u:?}"),
        }
        let relay_b = tokio::spawn(async move { relay(&mut net, &mut local_b, &mut st).await });
        let mut m = Message::new();
        let mut lr = LoginResponse::new();
        let mut pi = PeerInfo::new();
        pi.username = "alice".into();
        lr.set_peer_info(pi);
        m.set_login_response(lr);
        agent_b.send(&m).await.unwrap();
        // The controller sees the session resume, not a second login.
        match recv(&mut ctl).await.union {
            Some(message::Union::Misc(misc)) => match misc.union {
                Some(misc::Union::QrdSessionResumed(r)) => {
                    assert_eq!(r.peer_info.username, "alice")
                }
                u => panic!("expected qrd_session_resumed, got {u:?}"),
            },
            u => panic!("expected misc, got {u:?}"),
        }
        // And agent B gets the controller's settings.
        match recv(&mut agent_b).await.union {
            Some(message::Union::Misc(misc)) => {
                assert!(matches!(misc.union, Some(misc::Union::Option(_))))
            }
            u => panic!("expected the replayed option, got {u:?}"),
        }
        // Traffic flows both ways again.
        let mut m = Message::new();
        m.set_test_delay(TestDelay::new());
        agent_b.send(&m).await.unwrap();
        assert!(matches!(
            recv(&mut ctl).await.union,
            Some(message::Union::TestDelay(_))
        ));
        drop(ctl);
        assert!(matches!(relay_b.await.unwrap(), End::Network));
    }

    /// b66: the agent writes its empty "switched" frame and, right behind it,
    /// the session's first message (the login challenge). When one read takes
    /// both, the second must survive the change of framing.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_frame_behind_the_switch_is_not_lost() {
        let (a, mut b) = tokio::net::UnixStream::pair().unwrap();
        let mut hash = Message::new();
        hash.set_hash(Hash::new());
        let body = hash.write_to_bytes().unwrap();
        // Both frames in one write, as a slow reader would find them.
        let mut codec = hbb_common::bytes_codec::BytesCodec::new();
        let mut wire = hbb_common::bytes::BytesMut::new();
        use hbb_common::tokio_util::codec::Encoder;
        codec
            .encode(hbb_common::bytes::Bytes::new(), &mut wire)
            .unwrap();
        codec
            .encode(hbb_common::bytes::Bytes::from(body), &mut wire)
            .unwrap();
        use tokio::io::AsyncWriteExt;
        b.write_all(&wire).await.unwrap();
        let mut link = ipc::ConnectionTmpl::new(a);
        assert!(link.next_raw().await.unwrap().is_empty());
        let (io, buffered) = link.into_parts();
        assert!(!buffered.is_empty(), "the test must cover a buffered frame");
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut local = Stream::local_with_buffered(io, addr, 2, buffered);
        assert!(matches!(
            recv(&mut local).await.union,
            Some(message::Union::Hash(_))
        ));
    }

    #[test]
    fn meta_survives_the_local_socket() {
        let mut m = crate::server::ConnectionMeta::default();
        m.same_account = true;
        m.qrd_requester = Some(("123".into(), vec![1, 2, 3]));
        m.qrd_routed_peer = "203.0.113.5".parse().ok();
        m.qrd_lan_bind = Some([7u8; 32]);
        let mut cp = ControlPermissions::new();
        cp.permissions = 5;
        m.control_permissions = Some(cp);
        let w: MetaWire =
            serde_json::from_str(&serde_json::to_string(&MetaWire::from_meta(&m)).unwrap())
                .unwrap();
        let back = w.into_meta();
        assert!(back.same_account);
        assert_eq!(back.qrd_requester, m.qrd_requester);
        assert_eq!(back.qrd_routed_peer, m.qrd_routed_peer);
        assert_eq!(back.qrd_lan_bind, m.qrd_lan_bind);
        assert_eq!(back.control_permissions.map(|p| p.permissions), Some(5));
        assert!(back.controlled_context.is_none());
    }
}
