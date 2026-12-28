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
        sync::{mpsc, oneshot, watch},
        time::{timeout, Duration, Instant},
    },
    ResultType, Stream,
};
#[cfg(target_os = "macos")]
use hbb_common::{stream::Sign, tokio::time::timeout_at};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex,
    },
};
#[cfg(target_os = "macos")]
use std::{
    future::poll_fn,
    io::ErrorKind,
    task::{Context, Poll},
};

/// The broker's local socket, in the root-owned service IPC directory.
pub const IPC_POSTFIX: &str = "_broker";
/// Local protocol version (agents and broker come from the same build, but
/// an update replaces them at different moments). 2: `MetaWire::qrd_web`. An agent of version 1
/// does not know it and would serve a browser like any other controller, without its limits.
///
/// 本机协议版本。agent 与代理来自同一个 build，但升级时先后替换。2：新增 `MetaWire::qrd_web`；版本
/// 1 的 agent 不认识它，会把浏览器当成普通控制端，各项限制都不生效。
const PROTO: u32 = 2;
/// How long a new session waits for an agent to serve it.
const WAIT_AGENT: Duration = Duration::from_secs(15);
/// How long the broker waits for the agent's data link after `Attach`.
const WAIT_LINK: Duration = Duration::from_secs(10);
/// After a data link ends, how long to wait for the agent to say whether it
/// closed the session on purpose (`Closed`) or went away.
const WAIT_CLOSED: Duration = Duration::from_millis(400);

/// Field keys of `Message.union` as the first byte of an encoded message
/// (field number << 3 | wire type 2).
#[cfg(target_os = "macos")]
const KEY_TEST_DELAY: u8 = (5 << 3) | 2;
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
    Closed {
        token: String,
        /// Why, if the controller is to be told: it may not have got that from the agent. Before b84
        /// nobody sends it, and a broker of that time passes over it.
        ///
        /// 需要告诉控制端的原因：控制端可能还没从 agent 那里收到。b84 以前没有这一项，那时的代理会忽略它。
        #[serde(default)]
        reason: Option<String>,
    },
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
    #[serde(default)]
    pub qrd_web: Option<crate::qrd_web_host::WebOrigin>,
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
            qrd_web: m.qrd_web.clone(),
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
            qrd_web: self.qrd_web,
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

#[cfg(target_os = "macos")]
static IS_AGENT: AtomicBool = AtomicBool::new(false);

/// Whether the broker holds the connections of this process, a `--server`. When it exits, the broker
/// moves its sessions to the next one, but only if they have not ended.
///
/// 本进程（`--server`）的连接是否由代理持有。进程退出后，代理会把会话转给下一个，前提是会话没有结束。
#[cfg(target_os = "macos")]
pub fn is_agent() -> bool {
    IS_AGENT.load(Ordering::Relaxed)
}

/// Makes this process an agent until it is dropped.
#[cfg(all(test, target_os = "macos"))]
pub(crate) struct AsAgent;

#[cfg(all(test, target_os = "macos"))]
impl AsAgent {
    pub(crate) fn new() -> Self {
        IS_AGENT.store(true, Ordering::Relaxed);
        Self
    }
}

#[cfg(all(test, target_os = "macos"))]
impl Drop for AsAgent {
    fn drop(&mut self) {
        IS_AGENT.store(false, Ordering::Relaxed);
    }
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
    static ref SESSIONS: Mutex<HashMap<String, (u64, Option<oneshot::Sender<Option<String>>>)>> = Default::default();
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
                tokio::spawn(end_on_sigterm());
                crate::RendezvousMediator::start_all().await;
            });
        })
        .ok();
}

#[cfg(target_os = "macos")]
lazy_static::lazy_static! {
    /// Every session listens to this, until it has done what is left to do.
    static ref LEAVES: watch::Sender<Leaves> = watch::channel(Leaves::No).0;
}

/// Why this process ends. Either way a tunnel in use is broken off at both ends, so that neither the
/// program nor the service takes what it has for everything.
///
/// 本进程为什么要结束。无论哪一种，正在使用的隧道都在两侧中断，让两边的程序都不会把已收到的部分当成全部。
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Leaves {
    No,
    /// "Stop service". Other sessions say so to their controllers, which do not come back.
    Stopped,
    /// An update, a shutdown. Other sessions just end, and their controllers come back.
    Replaced,
}

/// How long a tunnel has to be broken off when this process is replaced. What it takes is written at
/// once; it is only that the update waits for this process.
#[cfg(target_os = "macos")]
const REPLACED_WAIT: Duration = Duration::from_millis(500);

/// Tells the sessions, and waits until each has done what is left to do, also one that moves and has no
/// agent; for a limited time.
///
/// 通知所有会话，并等它们各自收尾（正在转移、没有 agent 的也算在内），有时限。
#[cfg(target_os = "macos")]
pub(crate) async fn leave(leaves: &watch::Sender<Leaves>, why: Leaves) {
    let limit = match why {
        Leaves::Stopped => crate::qrd_stop_service::WAIT,
        _ => REPLACED_WAIT,
    };
    leaves.send_replace(why);
    let start = Instant::now();
    while start.elapsed() < limit && leaves.receiver_count() > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// launchd ends this process. "Stop service" removes the agent's file first (`uninstall.scpt`),
/// after the person authorised it; then the controllers are told, as with "stop sharing", and do
/// not come back. Otherwise (update, shutdown) nobody is told; only the tunnels are broken off.
///
/// launchd 要结束本进程。“停止服务”在用户授权后先删除 agent 的文件（`uninstall.scpt`），这时像“停止
/// 共享”一样告诉控制端，控制端不会重连。其他情况（升级、关机）不通知，只中断隧道。
#[cfg(target_os = "macos")]
async fn end_on_sigterm() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(term) => term,
        Err(e) => {
            log::error!("session broker: cannot handle SIGTERM: {e}");
            return;
        }
    };
    term.recv().await;
    let agent = format!(
        "/Library/LaunchAgents/{}_server.plist",
        crate::get_full_name()
    );
    let why = match std::path::Path::new(&agent).exists() {
        true => Leaves::Replaced,
        false => Leaves::Stopped,
    };
    log::info!("session broker: this process ends: {why:?}");
    leave(&LEAVES, why).await;
    std::process::exit(0);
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

lazy_static::lazy_static! {
    /// By user: how often it was tried, `RESTARTS` once it worked.
    static ref RESTARTED: Mutex<HashMap<u32, u32>> = Default::default();
}

const RESTARTS: u32 = 3;

/// Whether to restart the agent of `uid`, which speaks `proto`: only an older one, of a desktop,
/// and once, or `RESTARTS` times if that fails. If the program on disk is the old one too, restarting it again changes nothing. (An
/// older broker is restarted by the update itself; until then a newer agent asks every 5 s.)
///
/// 是否重启 `uid` 的 agent（它的协议版本是 `proto`）：只限较旧的、桌面的，而且只重启一次（没成
/// 功的话最多试 `RESTARTS` 次）；磁盘上的程序若也是旧的，再重启也没有用。（较旧的代理由升级程序重启，在那之前新的 agent 每 5 秒问一次。）
fn outdated(restarted: &mut HashMap<u32, u32>, uid: u32, proto: u32) -> bool {
    if proto >= PROTO || uid == 0 {
        return false;
    }
    let tries = restarted.entry(uid).or_default();
    *tries += 1;
    *tries <= RESTARTS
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
                #[cfg(target_os = "macos")]
                if uid == peer_uid && outdated(&mut RESTARTED.lock().unwrap(), uid, proto) {
                    // An update has replaced its program; it must not go on asking for ever.
                    std::thread::spawn(move || {
                        if crate::platform::macos::qrd_restart_desktop_agent(uid) {
                            RESTARTED.lock().unwrap().insert(uid, RESTARTS);
                        }
                    });
                }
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
                    if let BrokerMsg::Closed { token, reason } = *m {
                        agent_closed(&token, reason);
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

/// An agent says that it ended a session on purpose. `reason`: see [`BrokerMsg::Closed`].
#[cfg(target_os = "macos")]
pub(crate) fn agent_closed(token: &str, reason: Option<String>) {
    if let Some((_, tx)) = SESSIONS.lock().unwrap().get_mut(token) {
        if let Some(tx) = tx.take() {
            tx.send(reason).ok();
        }
    }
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
///
/// "Stop service" ends it at any point, also while it waits for the next agent.
///
/// “停止服务”随时可以结束它，等待下一个 agent 时也一样。
///
/// A tunnel in use is never moved: the program at the controller talks to a service that the old agent
/// had connected to, and the stream has no room for a message about it. If its agent goes away, or the
/// service stops, it is broken off, so that the program sees an error.
///
/// 正在使用的隧道绝不转移：控制端的程序对应的是旧 agent 连上的那个服务，流里也没有地方放通知消息。它的 agent
/// 消失或服务停止时，直接中断它，让程序看到出错。
#[cfg(target_os = "macos")]
pub async fn adopt(addr: SocketAddr, net: Stream, meta: crate::server::ConnectionMeta) {
    adopt_until(LEAVES.subscribe(), addr, net, meta).await
}

#[cfg(target_os = "macos")]
async fn adopt_until(
    mut leaves: watch::Receiver<Leaves>,
    addr: SocketAddr,
    mut net: Stream,
    meta: crate::server::ConnectionMeta,
) {
    let mut st = SessionState {
        meta: MetaWire::from_meta(&meta),
        ..Default::default()
    };
    let mut link = None;
    let why = async { leaves.wait_for(|l| *l != Leaves::No).await.map(|l| *l) };
    let rest = tokio::select! {
        rest = carry(addr, &mut net, &mut st, &mut link) => {
            link = None;
            rest
        }
        Ok(why) = why => {
            log::info!("session broker: session from {addr} ends, as this process does: {why:?}");
            // The agent may be ahead: it has let the login in, and the answer has not come here yet. So
            // for the agent it counts what was asked for.
            // agent 可能走在前面：它已接受登录，回应还没到这里。所以对 agent 这一侧，看的是请求了什么。
            if !st.forwards {
                link = None;
            }
            match why {
                _ if st.raw => Rest::Tunnel { whole: false },
                Leaves::Stopped => Rest::Say(crate::common::QRD_CLOSE_STOPPED_LOCALLY.to_owned()),
                _ => Rest::Nothing,
            }
        }
    };
    // Only left if this process ends. At the same time as the network side and before this returns: the
    // process waits for that and for nothing else.
    // 只有本进程要结束时才还在。与网络一侧同时做，而且做完才返回：进程只等到这里返回为止。
    let agent = async {
        if let Some(mut link) = link {
            break_link(&mut link);
            crate::qrd_tunnel_pump::LastPart::Close.finish(link).await;
        }
    };
    tokio::join!(end_net(net, rest, st.logged_in), agent);
}

/// Does what is left to do on the network side, and closes it.
#[cfg(target_os = "macos")]
async fn end_net(net: Stream, rest: Rest, logged_in: bool) {
    match rest {
        Rest::Nothing => {}
        Rest::Say(why) => {
            // As `LastWords` does.
            let limit = match logged_in {
                true => crate::qrd_stop_service::WAIT,
                false => Duration::from_secs(1),
            };
            say_why(net, why, limit).await
        }
        Rest::Tunnel { whole } => end_tunnel(net, whole).await,
    }
}

/// As `Stream::break_off` for the link to an agent. That has frames also for a tunnel that is not
/// encrypted. `LastPart::Close` has to follow.
///
/// 对到 agent 的本机链路做 `Stream::break_off` 的事；不加密的隧道在本机链路上也分帧。之后必须做 `LastPart::Close`。
#[cfg(target_os = "macos")]
fn break_link(link: &mut Stream) {
    if let Stream::Local(s, _) = link {
        hbb_common::bytes_codec::cut_mid_frame(s.write_buffer_mut());
    }
}

/// What is left to do for a session that has ended.
#[cfg(target_os = "macos")]
enum Rest {
    Nothing,
    /// The controller may not have been told yet why.
    Say(String),
    /// A tunnel in use, see [`end_tunnel`].
    Tunnel {
        whole: bool,
    },
}

/// Ends a tunnel in use, whose stream carries the forwarded bytes only: no message may go into it.
/// Unless it is `whole`, the controller must not take the end for the end of the data: it finds a frame
/// that breaks off, or over WebSocket, which only has whole ones, one that cannot be opened. Neither
/// reaches the program. A stream without encryption version 2 has no way to say it.
///
/// 结束正在使用的隧道。它的流里只有转发的数据，绝不能写入任何消息。不是 `whole` 时，不能让控制端当成数据的结尾：
/// 它会读到一个中断的帧；WebSocket 只有整帧，就读到一个解不开的帧。两者都不会交给程序。没有第 2 版加密的流无法
/// 表示。
#[cfg(target_os = "macos")]
async fn end_tunnel(mut net: Stream, whole: bool) {
    if !whole && !net.break_off() && net.enc_version() >= 2 {
        // Not one byte: that would be a sign of life, see `Sign::Byte`.
        allow_err!(net.queue_bytes(vec![0; 2].into()));
    }
    crate::qrd_tunnel_pump::LastPart::Close.finish(net).await;
}

/// [`adopt`] as long as this process runs. `link`: the one to the agent, for as long as there is one.
///
/// 在本进程存活期内维持 [`adopt`] 的会话转移循环；`link` 是当前到桌面 agent 的本机连接（无 agent 期间为 `None`）。
/// 返回 `Rest` 后本函数只结束会话循环：调用者必须把 `Rest` 交给 `end_net` 与 agent 侧一起执行完，不能只退出
/// 循环而让网络对端悬着，或把未传完的隧道当成正常结束。
#[cfg(target_os = "macos")]
async fn carry(
    addr: SocketAddr,
    net: &mut Stream,
    st: &mut SessionState,
    link: &mut Option<Stream>,
) -> Rest {
    let enc_version = net.enc_version();
    let mut old_agent: Option<u64> = None;
    loop {
        let moving = old_agent.is_some();
        let agent = if moving {
            wait_new_agent(net, st, old_agent).await
        } else {
            wait_first_agent(addr).await
        };
        let Some((agent_id, agent_tx)) = agent else {
            if moving {
                end_switch(net, st, "no desktop came up").await;
            }
            return Rest::Nothing;
        };
        let token = new_token();
        let mut wire = st.meta.clone();
        // Doc 53 §7 (security): the only place a login is let in without
        // asking again. Set by the broker for a session it already saw
        // logged in, never taken from anything the controller sends.
        // 唯一免再次登录的地方：由代理为它已看到登录成功的会话设置，绝不取自控制端发来的任何内
        // 容。
        wire.qrd_broker_resume = moving;
        let Some((local, mut closed_rx)) =
            attach(addr, &token, agent_id, &agent_tx, wire, enc_version).await
        else {
            if moving {
                end_switch(net, st, "the desktop did not take the session").await;
            }
            return Rest::Nothing;
        };
        let local = link.insert(local);
        if moving {
            if let Err(e) = resume_on(local, st).await {
                SESSIONS.lock().unwrap().remove(&token);
                end_switch(net, st, &e.to_string()).await;
                return Rest::Nothing;
            }
            st.resuming = true;
            log::info!("session broker: session from {addr} moved to agent #{agent_id}");
        } else {
            log::info!("session broker: session from {addr} served by agent #{agent_id}");
        }
        let (end, closed) = pass_until_closed(net, local, st, &mut closed_rx).await;
        // The agent broke a tunnel off: `Stream::break_off`.
        let broken_off = local.is_mid_frame();
        if let End::Tunnel { whole } = end {
            SESSIONS.lock().unwrap().remove(&token);
            log::info!(
                "session broker: tunnel from {addr} closed by the network side{}",
                if whole { "" } else { "; it broke off" }
            );
            if let Some(mut local) = link.take() {
                if !whole {
                    break_link(&mut local);
                }
                // On its own: the controller waits for the end of its connection.
                // 单独进行：控制端在等它的连接结束。
                tokio::spawn(crate::qrd_tunnel_pump::LastPart::Close.finish(local));
            }
            // The controller may be there and only take nothing.
            return match whole {
                true => Rest::Nothing,
                false => Rest::Tunnel { whole },
            };
        }
        *link = None;
        match end {
            // Dealt with above.
            End::Raw | End::Tunnel { .. } => return Rest::Nothing,
            End::Network => {
                SESSIONS.lock().unwrap().remove(&token);
                log::info!("session broker: session from {addr} closed by the network side");
                return Rest::Nothing;
            }
            End::Agent => {
                // On purpose (the agent closed the session), or the agent went
                // away (its GUI session ended)?
                let closed = match closed {
                    Some(closed) => closed,
                    None => timeout(WAIT_CLOSED, closed_rx)
                        .await
                        .ok()
                        .and_then(Result::ok),
                };
                SESSIONS.lock().unwrap().remove(&token);
                if st.raw {
                    let whole = matches!(closed, Some(None)) && !broken_off;
                    log::info!(
                        "session broker: the agent ended the tunnel from {addr}{}",
                        if whole { "" } else { "; it is broken off" }
                    );
                    return Rest::Tunnel { whole };
                }
                if let Some(reason) = closed {
                    log::info!("session broker: session from {addr} closed by the agent");
                    if let Some(why) = reason {
                        return Rest::Say(why);
                    }
                    net.flush(1000).await;
                    return Rest::Nothing;
                }
                if !st.logged_in || !st.can_follow() {
                    log::info!(
                        "session broker: the agent of the session from {addr} went away; ending it"
                    );
                    end_with_ticket(net, st).await;
                    return Rest::Nothing;
                }
                log::info!(
                    "session broker: the agent of the session from {addr} went away; moving the session"
                );
                send_switch(net, PHASE_LEAVING).await;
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
    /// The login asks for a tunnel.
    forwards: bool,
    /// It was accepted, so the stream carries the forwarded bytes only: nothing in them is a message,
    /// whatever it looks like, and none may be added.
    ///
    /// 登录已被接受，此后流里只有转发的数据：无论看上去像什么，都不是消息，也不能往里加消息。
    raw: bool,
    /// The next `LoginResponse` is a moved session's: send it as
    /// `qrd_session_resumed`, then replay the settings.
    resuming: bool,
    /// Controller → host settings, to replay after a move.
    replay: Vec<(u32, Vec<u8>)>,
}

impl SessionState {
    /// Never a browser session (doc 63 §3.6): it would be let in elsewhere without its ticket
    /// being looked at again. It ends, and the page asks the server for a new ticket.
    ///
    /// 浏览器会话绝不转移：否则另一处不再核对票据就放行。它就此结束，由网页向服务器要新票据。
    fn can_follow(&self) -> bool {
        self.meta.qrd_web.is_none() && self.caps & 1 != 0 && self.login_request.is_some()
    }

    /// The ID a hand-over ticket may name: only once the agent accepted the
    /// login (doc 55 H-1).
    ///
    /// 交接票据可以写明的 ID：只有 agent 接受登录之后才有。否则从未通过验证的控制端也能拿到免密
    /// 票据。
    /// Nor a browser: with it, the page could come back as a native controller, without limits.
    ///
    /// 浏览器会话也没有：拿到它就能换成一条不受限制的原生连接。
    fn ticket_id(&self) -> Option<&str> {
        (self.logged_in && self.meta.qrd_web.is_none()).then_some(self.my_id.as_str())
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
                        self.forwards =
                            matches!(lr.union, Some(login_request::Union::PortForward(_)));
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
) -> Option<(Stream, oneshot::Receiver<Option<String>>)> {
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

/// A session that was ended goes on for so long at most, for what is on its way: as long as a send that
/// is stuck has without the broker (`qrd_hurry::LEFT`).
#[cfg(target_os = "macos")]
const LEFT: Duration = Duration::from_secs(3);

/// Passes everything on until one side ends. If the agent says meanwhile that it has ended the session,
/// and why, there is a limit: a controller that takes nothing would hold the reason up for good. What is
/// still at the agent then is given up; `net` has whole frames only, so the reason can follow them. Also
/// returns what the agent said: the outer `None` is nothing yet, the inner one that it is gone.
///
/// 转发一切，直到一侧结束。期间 agent 如果说明它已结束会话以及原因，就有时限：不接收数据的控制端会让原因永远送不出去。
/// 到时放弃还在 agent 那边的内容；`net` 里排队的都是整帧，原因可以接在后面。同时返回 agent 的说明：外层 `None`
/// 表示还没有，内层表示它已不在。
#[cfg(target_os = "macos")]
async fn pass_until_closed(
    net: &mut Stream,
    local: &mut Stream,
    st: &mut SessionState,
    closed_rx: &mut oneshot::Receiver<Option<String>>,
) -> (End, Option<Option<Option<String>>>) {
    let mut closed = None;
    let mut until = None;
    let pass = async {
        match relay(net, local, st).await {
            End::Raw => pass_tunnel(net, local, TUNNEL_WRITE).await,
            end => end,
        }
    };
    tokio::pin!(pass);
    loop {
        tokio::select! {
            end = &mut pass => return (end, closed),
            r = &mut *closed_rx, if closed.is_none() => {
                let said = r.ok();
                if matches!(said, Some(Some(_))) {
                    until = Some(Instant::now() + LEFT);
                }
                closed = Some(said);
            }
            _ = tokio::time::sleep_until(until.unwrap_or_else(Instant::now)), if until.is_some() => {
                return (End::Agent, closed);
            }
        }
    }
}

enum End {
    Network,
    Agent,
    /// Not an end: from here on the stream carries a tunnel's bytes, see [`pass_tunnel`].
    Raw,
    /// The network side of a tunnel ended. `whole`: nothing is known to be missing.
    Tunnel {
        whole: bool,
    },
}

/// Ends a session and tells the controller why, after what is queued already. Without that it takes the
/// end for a lost connection, and comes back. One that has been told before does not read it again.
///
/// 结束会话，并在已排队的内容之后告诉控制端原因。没有原因时它会当成断线，又连回来。已经知道原因的不会再读第二遍。
#[cfg(target_os = "macos")]
async fn say_why(mut net: Stream, why: String, limit: Duration) {
    let mut misc = Misc::new();
    misc.set_close_reason(why);
    let mut msg = Message::new();
    msg.set_misc(misc);
    allow_err!(net.say_last(&msg));
    net.last_words(limit).await;
}

/// Moves frames between the network session and an agent's local link.
///
/// 在网络会话与 agent 的本机链路之间转发数据帧，并记下转移时需要的内容。返回哪一侧先结束。
#[cfg(target_os = "macos")]
async fn relay(net: &mut Stream, local: &mut Stream, st: &mut SessionState) -> End {
    // The agent has asked how long the way is, and the answer has not come yet.
    let mut asked = false;
    loop {
        tokio::select! {
            r = net.next() => match r {
                Some(Ok(bytes)) => {
                    st.note_from_controller(&bytes);
                    if local.send_raw(bytes.to_vec()).await.is_err() {
                        return End::Agent;
                    }
                    if is_delay_test(&bytes) {
                        asked = false;
                        if st.raw {
                            net.start_tunnel();
                            return End::Raw;
                        }
                    }
                }
                _ if st.raw => return End::Tunnel { whole: false },
                _ => return End::Network,
            },
            r = local.next() => match r {
                Some(Ok(bytes)) => {
                    asked |= is_delay_test(&bytes);
                    if !st.raw && bytes.first() == Some(&KEY_LOGIN_RESPONSE) {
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
                            // Before it is sent: "stop service" may come at any moment, and the
                            // controller may have it then.
                            // 先于发送：“停止服务”随时可能到来，那时控制端可能已经收到。
                            st.raw = st.forwards;
                            if net.send_raw(bytes.to_vec()).await.is_err() {
                                return End::Network;
                            }
                            if !st.logged_in {
                                st.logged_in = true;
                                if st.meta.qrd_web.is_none() {
                                    after_login(net, pi.qrd_path_v);
                                }
                            }
                            // The answer still comes as a message, before the first of the tunnel's
                            // bytes, and the agent waits for it. Without encryption those have no
                            // frames any more, so it must be read before that changes.
                            //
                            // 回应仍是一条消息，在隧道的数据之前到达，agent 也在等它。不加密时，隧道的数据
                            // 不再分帧，所以必须先读到回应，再切换。
                            if st.raw && !asked {
                                net.start_tunnel();
                                return End::Raw;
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

/// The agent's question how long the way to the controller is, and the answer to it.
#[cfg(target_os = "macos")]
fn is_delay_test(bytes: &[u8]) -> bool {
    bytes.first() == Some(&KEY_TEST_DELAY)
        && Message::parse_from_bytes(bytes)
            .is_ok_and(|m| m.has_test_delay() && !m.test_delay().from_client)
}

/// As long as an unused tunnel lasts, see `Limits::tunnel` at the agent.
#[cfg(target_os = "macos")]
const TUNNEL_WRITE: Duration = Duration::from_secs(3600);

/// One direction of a tunnel through the broker. One frame at most is held: the next is read when this
/// one is written.
///
/// 隧道经过代理的一个方向。最多只留一帧：写完这一帧才读下一帧。
#[cfg(target_os = "macos")]
#[derive(Default)]
struct Way {
    /// Since when a frame is being written.
    writing: Option<Instant>,
    /// Nothing more can be written. What still comes is thrown away.
    shut: bool,
    /// And that was because the other end had reset the connection.
    reset: bool,
}

#[cfg(target_os = "macos")]
impl Way {
    /// Passes on as much as is possible now. Ready when nothing more comes from `from`: with the error,
    /// if there was one. A write that takes longer than allowed is dealt with by [`pass_tunnel`].
    fn poll(
        &mut self,
        from: &mut Stream,
        to: &mut Stream,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::io::Error>> {
        // Now and then the other direction has its turn.
        for _ in 0..16 {
            if self.writing.is_some() {
                let Poll::Ready(r) = to.poll_flush(cx) else {
                    return Poll::Pending;
                };
                self.writing = None;
                self.note(r);
            }
            let bytes = match from.poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(bytes))) => bytes,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(e)),
                Poll::Ready(None) => return Poll::Ready(None),
            };
            if self.shut {
                continue;
            }
            // An empty one is a sign of life. It stays one.
            let queued = match bytes.is_empty() {
                true => to.queue_sign(Sign::Sealed),
                false => to.queue_tunnel(bytes.into()),
            };
            self.writing = queued.is_ok().then(Instant::now);
            self.note(queued);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn note(&mut self, r: ResultType<()>) {
        if let Err(e) = r {
            self.shut = true;
            self.reset = e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::ConnectionReset);
        }
    }
}

/// Passes on a tunnel's bytes until one side ends. The two directions do not wait for each other: with
/// much going both ways the tunnel would stand still for good, see `qrd_tunnel_pump`.
///
/// Whether the controller's end was a proper one is seen as in `qrd_tunnel_pump::Pump` for a controller
/// that does not say so: behind the broker none does. An error of WebSocket tells nothing, as a relay
/// closes such a connection without a word after a proper end, too.
///
/// 转发隧道的数据，直到一侧结束。两个方向互不等待：否则双向都有大量数据时，隧道会永远停住，见
/// `qrd_tunnel_pump`。
///
/// 控制端是否正常结束，判断方法与 `qrd_tunnel_pump::Pump` 对“不会说明正常结束的控制端”相同：经过代理时都不会
/// 说明。WebSocket 的错误说明不了什么：正常结束之后，中继同样会不打招呼就关闭这种连接。
#[cfg(target_os = "macos")]
async fn pass_tunnel(net: &mut Stream, local: &mut Stream, limit: Duration) -> End {
    let (mut down, mut up) = (Way::default(), Way::default());
    loop {
        let since = down.writing.into_iter().chain(up.writing).min();
        let step = poll_fn(|cx| {
            // The agent first: when both end, what it says counts.
            // 先看 agent：两侧同时结束时，以它说的为准。
            if up.poll(local, net, cx).is_ready() {
                return Poll::Ready(Some(End::Agent));
            }
            if let Poll::Ready(e) = down.poll(net, local, cx) {
                let broken = e.is_some_and(|e| e.kind() != ErrorKind::Other)
                    || up.reset
                    || net.is_mid_frame();
                return Poll::Ready(Some(End::Tunnel { whole: !broken }));
            }
            // What is being written has changed, and so has the limit.
            match down.writing.into_iter().chain(up.writing).min() == since {
                true => Poll::Pending,
                false => Poll::Ready(None),
            }
        });
        let step = match since {
            Some(t) => timeout_at(t + limit, step).await.unwrap_or_else(|_| {
                Some(match up.writing == Some(t) {
                    true => End::Tunnel { whole: false },
                    false => End::Agent,
                })
            }),
            None => step.await,
        };
        if let Some(end) = step {
            return end;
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
    IS_AGENT.store(true, Ordering::Relaxed);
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
                    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel();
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
                                        if let Err(e) = serve(server, &token, &addr, meta, enc_version, &closed_tx).await {
                                            log::warn!("session agent: session from {addr}: {e}");
                                            closed_tx.send((token, None, None)).ok();
                                        }
                                    });
                                }
                                _ => {}
                                },
                                Ok(Some(_)) => {}
                                _ => break,
                            },
                            Some((token, reason, _served)) = closed_rx.recv() => {
                                allow_err!(conn.send(&Data::QrdBroker(Box::new(BrokerMsg::Closed { token, reason }))).await);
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
    closed_tx: &ClosedTx,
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
    let server = std::sync::Arc::downgrade(&server);
    let session = crate::server::Connection::run(addr, stream, id, server, meta.into_meta());
    hold(id, session, token.to_owned(), closed_tx).await;
    Ok(())
}

/// Serves connection `id` to its end, and has the broker told of that.
#[cfg(target_os = "macos")]
pub(crate) async fn hold(
    id: i32,
    session: impl std::future::Future<Output = Option<crate::server::LastWords>>,
    token: String,
    closed_tx: &ClosedTx,
) {
    let served = Served::new(id, token.clone(), closed_tx.clone());
    let rest = session.await;
    // Before the last words: if this process goes away while the controller has not closed yet, the
    // broker must not take the session for one to move to the next desktop.
    // 先于收尾：对方还没关闭时本进程若退出，代理绝不能把这个已结束的会话当成要转到下一个桌面的会话。
    //
    // A tunnel is never moved, and its last words are how it ended. If they do not get out, the broker
    // must take the end for a break, so there it is told afterwards.
    // 隧道不会被转移，而它的收尾内容正是结束的方式。没有送出去时，代理必须当作中断，所以隧道在收尾之后才告诉代理。
    match rest {
        Some(rest) if rest.is_tunnel() => {
            rest.finish().await;
            closed_tx.send((token, None, Some(served))).ok();
        }
        rest => {
            // It may not get out of this process any more.
            let reason = rest.as_ref().and_then(|r| r.reason());
            closed_tx.send((token, reason, Some(served))).ok();
            if let Some(rest) = rest {
                rest.finish().await;
            }
        }
    }
}

/// Tokens of sessions that have ended, and why, to tell the broker.
#[cfg(target_os = "macos")]
pub(crate) type ClosedTx = mpsc::UnboundedSender<(String, Option<String>, Option<Served>)>;

/// The connections this agent serves, each until the broker has been told that it ended.
#[cfg(target_os = "macos")]
static SERVED: Mutex<Vec<Serving>> = Mutex::new(Vec::new());

#[cfg(target_os = "macos")]
struct Serving {
    id: i32,
    token: String,
    closed_tx: ClosedTx,
    /// Nothing to do any more for [`tell_of_ends`].
    told: bool,
}

#[cfg(target_os = "macos")]
pub(crate) struct Served(i32);

#[cfg(target_os = "macos")]
impl Served {
    fn new(id: i32, token: String, closed_tx: ClosedTx) -> Self {
        SERVED.lock().unwrap().push(Serving {
            id,
            token,
            closed_tx,
            told: false,
        });
        Self(id)
    }
}

#[cfg(target_os = "macos")]
impl Drop for Served {
    fn drop(&mut self) {
        SERVED.lock().unwrap().retain(|s| s.id != self.0);
    }
}

/// Whether a session of this agent is ending or has ended, and the broker does not know yet. If the
/// process went away now, the broker would move it to the next desktop.
///
/// 本 agent 是否有正在结束或已经结束、而代理还不知道的会话。进程如果此刻退出，代理会把它转给下一个桌面。
#[cfg(target_os = "macos")]
pub(crate) fn has_untold_end() -> bool {
    let served = SERVED.lock().unwrap();
    served.iter().any(|s| !crate::server::qrd_goes_on(s.id))
}

/// The connection carries a tunnel now. The broker hears of its end only when it is over, see [`hold`].
#[cfg(target_os = "macos")]
pub(crate) fn tunnel_begins(id: i32) {
    let mut served = SERVED.lock().unwrap();
    for s in served.iter_mut().filter(|s| s.id == id) {
        s.told = true;
    }
}

/// This process goes away soon: tells the broker of the sessions that something has ended, before they
/// are over. One that is stuck in sending to a slow controller may take longer than there is time.
///
/// 本进程即将退出：已有结束原因的会话，不等它们收尾就先告诉代理。卡在向很慢的控制端发送的会话，收尾可能来不及。
#[cfg(target_os = "macos")]
pub(crate) fn tell_of_ends() {
    let mut served = SERVED.lock().unwrap();
    for s in served.iter_mut().filter(|s| !s.told) {
        if let Some(why) = crate::server::qrd_end_reason(s.id) {
            s.told = true;
            let reason = Some(why.to_owned());
            s.closed_tx.send((s.token.clone(), reason, None)).ok();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A session from `net` that the broker has given to the agent of this desktop, which is the
    /// caller: its end of the link, before the first frame. That agent takes no other one. For one test
    /// at a time. Also the session's token, for [`agent_closed`].
    #[cfg(target_os = "macos")]
    pub(crate) async fn carried(
        postfix: &str,
        leaves: watch::Receiver<Leaves>,
        addr: SocketAddr,
        net: Stream,
    ) -> (ipc::Connection, tokio::task::JoinHandle<()>, String) {
        let console = crate::platform::macos::qrd_console_uid();
        let (tx, mut attached) = mpsc::unbounded_channel();
        AGENTS.lock().unwrap().push(Agent {
            id: u64::MAX,
            uid: console.unwrap_or_default(),
            login_window: console.is_none(),
            tx,
        });
        let session = tokio::spawn(adopt_until(leaves, addr, net, Default::default()));
        let Some(BrokerMsg::Attach { token, .. }) = attached.recv().await else {
            panic!("no session");
        };
        AGENTS.lock().unwrap().retain(|a| a.id != u64::MAX);
        let mut incoming = ipc::new_listener(postfix).await.unwrap();
        let (agent, broker) = tokio::join!(ipc::connect(1000, postfix), incoming.next());
        let link = LINKS.lock().unwrap().remove(&token).unwrap();
        let broker = ipc::Connection::new(broker.unwrap().unwrap());
        assert!(link.send(broker).is_ok());
        (agent.unwrap(), session, token)
    }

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

    /// "Stop service" reaches the controller of a session the broker carries.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn qrd_a_stopped_session_says_so() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        let mut controller = Stream::from(c.unwrap(), addr);
        let said = tokio::spawn(say_why(
            Stream::from(s.unwrap().0, addr),
            crate::common::QRD_CLOSE_STOPPED_LOCALLY.to_owned(),
            crate::qrd_stop_service::WAIT,
        ));
        let b = controller.next().await.unwrap().unwrap();
        let msg = Message::parse_from_bytes(&b).unwrap();
        assert_eq!(
            msg.misc().close_reason(),
            crate::common::QRD_CLOSE_STOPPED_LOCALLY
        );
        drop(controller);
        said.await.unwrap();
    }

    /// "Stop service" while the session has left one desktop and no other has taken it yet.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_a_session_between_two_desktops_hears_of_the_stop() {
        let _one = crate::qrd_web_host::tests::SESSIONS.write().await;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        let mut controller = Stream::from(c.unwrap(), addr);
        let net = Stream::from(s.unwrap().0, addr);

        let (stop, stopped) = watch::channel(Leaves::No);
        let (mut agent, session, _) = carried("_qrd_test_move", stopped, addr, net).await;
        agent.send_raw(Default::default()).await.unwrap();

        // The controller logs in, then the desktop goes.
        controller.send_raw(login("A", false)).await.unwrap();
        agent.next_raw().await.unwrap();
        let mut lr = LoginResponse::new();
        lr.set_peer_info(PeerInfo::new());
        let mut m = Message::new();
        m.set_login_response(lr);
        let accepted = m.write_to_bytes().unwrap();
        agent.send_raw(accepted.into()).await.unwrap();
        let said = |m: Message| -> Option<String> {
            m.misc()
                .has_close_reason()
                .then(|| m.misc().close_reason().to_owned())
        };
        let mut next = async || {
            let b = timeout(Duration::from_secs(5), controller.next()).await;
            Message::parse_from_bytes(&b.unwrap().unwrap().unwrap()).unwrap()
        };
        assert!(next().await.has_login_response());
        drop(agent);
        assert_eq!(
            next().await.misc().qrd_session_switch().phase,
            PHASE_LEAVING
        );

        stop.send_replace(Leaves::Stopped);
        let why = loop {
            if let Some(why) = said(next().await) {
                break why;
            }
        };
        assert_eq!(why, crate::common::QRD_CLOSE_STOPPED_LOCALLY);
        // The process waits for this before it ends.
        assert_eq!(stop.receiver_count(), 1);
        drop(controller);
        session.await.unwrap();
        assert_eq!(stop.receiver_count(), 0);
    }

    /// A session of the broker whose login has come to the agent: the controller, the agent, the
    /// broker's side.
    #[cfg(target_os = "macos")]
    async fn asked_for(
        postfix: &str,
        leaves: watch::Receiver<Leaves>,
        kind: login_request::Union,
    ) -> (Stream, Stream, tokio::task::JoinHandle<()>) {
        let (mut controller, net) = pair();
        let addr: SocketAddr = "192.0.2.7:1000".parse().unwrap();
        let (mut agent, session, _) = carried(postfix, leaves, addr, net).await;
        agent.send_raw(Default::default()).await.unwrap();
        let (io, buffered) = agent.into_parts();
        let mut agent = Stream::local_with_buffered(io, addr, 2, buffered);

        let mut m = Message::new();
        m.set_login_request(LoginRequest {
            union: Some(kind),
            ..Default::default()
        });
        controller.send(&m).await.unwrap();
        assert!(recv(&mut agent).await.has_login_request());
        (controller, agent, session)
    }

    /// The same, up to the accepted login.
    #[cfg(target_os = "macos")]
    async fn logged_in(
        postfix: &str,
        leaves: watch::Receiver<Leaves>,
        kind: login_request::Union,
    ) -> (Stream, Stream, tokio::task::JoinHandle<()>) {
        let (mut controller, mut agent, session) = asked_for(postfix, leaves, kind).await;
        let mut lr = LoginResponse::new();
        lr.set_peer_info(PeerInfo::new());
        let mut m = Message::new();
        m.set_login_response(lr);
        agent.send(&m).await.unwrap();
        assert!(recv(&mut controller).await.has_login_response());
        (controller, agent, session)
    }

    /// Doc 89a T7: this process ends while a tunnel is in use. Both ends of it hear that it broke off, and
    /// that is before the session is over, which is all that the process waits for.
    ///
    /// 文档 89a T7：隧道正在使用时本进程结束。两侧都得知它被中断，而且是在会话结束之前：进程只等会话结束。
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_a_tunnel_is_broken_off_at_both_ends_before_the_process_ends() {
        let _one = crate::qrd_web_host::tests::SESSIONS.write().await;
        for why in [Leaves::Stopped, Leaves::Replaced] {
            let (leaves, listens) = watch::channel(Leaves::No);
            let kind = login_request::Union::PortForward(Default::default());
            let (mut controller, mut agent, session) =
                logged_in("_qrd_test_tunnel", listens, kind).await;
            controller.send_raw(vec![1; 9]).await.unwrap();
            assert_eq!(agent.next().await.unwrap().unwrap()[..], [1; 9]);
            agent.send_raw(vec![2; 9]).await.unwrap();
            assert_eq!(controller.next().await.unwrap().unwrap()[..], [2; 9]);

            leaves.send_replace(why);
            for (end, name) in [(&mut agent, "agent"), (&mut controller, "controller")] {
                let next = timeout(Duration::from_secs(5), end.next()).await;
                assert!(!matches!(next.expect("no end"), Some(Ok(_))), "{name}");
                assert!(end.is_mid_frame(), "{why:?}: whole for the {name}");
            }
            assert!(!session.is_finished(), "{why:?}");
            assert_eq!(leaves.receiver_count(), 1);
            drop((controller, agent));
            session.await.unwrap();
            assert_eq!(leaves.receiver_count(), 0);
        }
    }

    /// The agent has let a tunnel in and reached the service, and this process ends before the answer has
    /// come here: the agent hears of a break all the same, the controller what it would hear before a login.
    ///
    /// agent 已接受隧道并连上本地服务，回应还没到这里，本进程就要结束：agent 同样得知中断；控制端得到的与登录之前相同。
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_a_tunnel_that_the_broker_has_not_seen_let_in_is_broken_off() {
        let _one = crate::qrd_web_host::tests::SESSIONS.write().await;
        let mut whole = vec![];
        for why in [Leaves::Stopped, Leaves::Replaced] {
            let (leaves, listens) = watch::channel(Leaves::No);
            let kind = login_request::Union::PortForward(Default::default());
            let (mut controller, mut agent, session) =
                asked_for("_qrd_test_early", listens, kind).await;
            leaves.send_replace(why);
            let next = timeout(Duration::from_secs(5), agent.next()).await;
            assert!(!matches!(next.expect("no end"), Some(Ok(_))));
            if !agent.is_mid_frame() {
                whole.push(why);
            }
            if why == Leaves::Stopped {
                let said = recv(&mut controller).await;
                assert_eq!(
                    said.misc().close_reason(),
                    crate::common::QRD_CLOSE_STOPPED_LOCALLY
                );
            }
            let next = timeout(Duration::from_secs(5), controller.next()).await;
            assert!(!matches!(next.expect("no end"), Some(Ok(_))));
            assert!(!controller.is_mid_frame());
            drop((controller, agent));
            session.await.unwrap();
        }
        assert!(whole.is_empty(), "whole for the agent: {whole:?}");
    }

    /// An update: a session that is no tunnel is over at once, and nobody hears that sharing was stopped.
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_a_session_of_a_replaced_broker_just_ends() {
        let _one = crate::qrd_web_host::tests::SESSIONS.write().await;
        let (leaves, listens) = watch::channel(Leaves::No);
        let kind = login_request::Union::FileTransfer(Default::default());
        let (mut controller, _agent, session) = logged_in("_qrd_test_files", listens, kind).await;
        leaves.send_replace(Leaves::Replaced);
        // Though both ends are still open.
        let over = timeout(Duration::from_secs(5), session).await;
        over.expect("it waits for something").unwrap();
        assert!(!matches!(controller.next().await, Some(Ok(_))));
    }

    /// The process waits for the sessions, but not for long, and for none not at all.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn qrd_the_process_waits_for_its_sessions_but_not_for_long() {
        for (why, limit) in [
            (Leaves::Stopped, crate::qrd_stop_service::WAIT),
            (Leaves::Replaced, REPLACED_WAIT),
        ] {
            let (leaves, listens) = watch::channel(Leaves::No);
            let start = Instant::now();
            leave(&leaves, why).await;
            assert_eq!(*listens.borrow(), why);
            let took = start.elapsed();
            assert!(
                took >= limit && took < 2 * limit + Duration::from_secs(2),
                "{took:?}"
            );
            drop(listens);
            let start = Instant::now();
            leave(&leaves, why).await;
            assert!(start.elapsed() < limit);
        }
    }

    /// A controller that takes nothing for too long, though it is there: neither side takes the end of
    /// the tunnel for a proper one.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn qrd_a_tunnel_that_nobody_reads_is_broken_off() {
        let (mut controller, mut net) = pair();
        let (mut agent, mut local) = pair();
        let full = vec![7; 200_000];
        let fills = tokio::spawn(async move {
            for _ in 0..20 {
                agent.send_raw(full.clone()).await.ok();
            }
        });
        let end = pass_tunnel(&mut net, &mut local, Duration::from_secs(1)).await;
        assert!(matches!(end, End::Tunnel { whole: false }));
        drop(local);
        fills.await.unwrap();
        let ends = tokio::spawn(end_tunnel(net, false));
        while let Some(Ok(_)) = controller.next().await {}
        assert!(controller.is_mid_frame());
        drop(controller);
        ends.await.unwrap();
    }

    /// An agent or a broker up to b83 may be at the other end for a moment.
    #[test]
    fn qrd_the_reason_is_optional_between_versions() {
        #[derive(Serialize, Deserialize)]
        #[serde(tag = "t", content = "c")]
        enum Old {
            Closed { token: String },
        }
        let old = serde_json::to_string(&Old::Closed { token: "a".into() }).unwrap();
        let read: BrokerMsg = serde_json::from_str(&old).unwrap();
        assert!(matches!(read, BrokerMsg::Closed { token, reason: None } if token == "a"));
        let new = BrokerMsg::Closed {
            token: "b".into(),
            reason: Some("why".into()),
        };
        let Old::Closed { token } =
            serde_json::from_str(&serde_json::to_string(&new).unwrap()).unwrap();
        assert_eq!(token, "b");
    }

    #[test]
    fn qrd_an_older_agent_is_restarted_once() {
        let mut done = Default::default();
        assert!(outdated(&mut done, 501, PROTO - 1));
        // It worked; if the agent is still old, so is the program on disk.
        done.insert(501, RESTARTS);
        assert!(!outdated(&mut done, 501, PROTO - 1));
        // It never works.
        let tries = (0..100).filter(|_| outdated(&mut done, 502, PROTO - 1));
        assert_eq!(tries.count(), RESTARTS as usize);
        // Newer than this broker, or the login window.
        assert!(!outdated(&mut done, 503, PROTO + 1));
        assert!(!outdated(&mut done, 0, PROTO - 1));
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
    /// Doc 63 §3.6: a browser session keeps what makes it one on the way to the agent, and is
    /// neither moved nor given a hand-over ticket, whatever the page says it can do.
    #[test]
    fn qrd_browser_session_is_never_moved() {
        let web = crate::qrd_web_host::WebOrigin {
            ticket: hbb_common::qrd_web_ticket::WebTicket {
                target: "111".to_owned(),
                session: "s-1".to_owned(),
                account: "alice".to_owned(),
                page_pk: [1; 32],
                nonce: [2; 16],
                ip: "2001:db8::1".parse().unwrap(),
                exp: 5,
            },
            transcript: Some([3; 32]),
        };
        let meta = crate::server::ConnectionMeta {
            qrd_web: Some(web.clone()),
            ..Default::default()
        };
        let wire: MetaWire =
            serde_json::from_str(&serde_json::to_string(&MetaWire::from_meta(&meta)).unwrap())
                .unwrap();
        assert_eq!(wire.clone().into_meta().qrd_web, Some(web));
        let mut st = SessionState {
            meta: wire,
            login_request: Some(vec![1]),
            caps: u32::MAX,
            my_id: "123456789".to_owned(),
            logged_in: true,
            ..Default::default()
        };
        assert!(!st.can_follow() && st.ticket_id().is_none());
        st.meta.qrd_web = None;
        assert!(st.can_follow() && st.ticket_id().is_some());
    }
}
