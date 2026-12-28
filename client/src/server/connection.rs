//! One incoming session on the controlled computer: login, permissions, message dispatch.
//!
//! Entry: `server.rs` accepts a stream (direct, hole-punched, relayed, encrypted LAN port, or
//! handed over by the session broker), runs the key handshake and calls [`Connection::start`],
//! which loops until the session ends. Every message from the controller goes through
//! `on_message`.
//!
//! Order of the checks:
//! 1. The handshake in `server.rs` (session encryption). Before login only small frames are
//!    read.
//! 2. `on_open`: IP whitelist, IP blacklist, "main window must be open"; then `Hash` (salt and
//!    a fresh challenge) goes out.
//! 3. `LoginRequest`: verify the same-account signature, note a trusted 2FA device, ID
//!    whitelist and blacklist, the permission for the kind of session, the kind the prompt
//!    already shows, no shell or files when this process is root.
//! 4. How it gets in, first match wins: broker hand-over, "click to accept" gate, same
//!    account / recent session / hand-over ticket, empty password (ask here), password
//!    (rate-limited).
//! 5. `send_logon_response_and_keep_alive`: 2FA if set up; only then `authorized` becomes true.
//!
//! The ways in without a password, and what each one requires:
//! - Same account: the ID server vouched for it, and the named device signed our challenge.
//! - Recent session: same ID, name and session id within `SESSION_TIMEOUT`, and still a proof
//!   of the temporary password that session logged in with.
//! - Hand-over ticket: signed by this device for that controller, valid 90 s, used once.
//! - Session broker: set only by the root broker over its authorized local socket.
//! - Switch sides: answers a request of ours with its one-time UUID within 10 s.
//! - "Accept" here: a person at this computer; it also stands in for 2FA.
//! - Files of a browser: a one-time token from the browser session it belongs to, which has been
//!   through all of this itself, 2FA included; see `qrd_web_transfer.rs`.
//!
//! All but the last three still need 2FA. "Click to accept" comes before same account, recent
//! session and tickets, but after the broker.
//!
//! Ownership: one tokio task owns the [`Connection`]. Services (video, audio, clipboard) run on
//! their own threads and only reach it through the channels in [`ConnInner`]; input is injected
//! on a separate thread; `start_ipc` is the bridge to the connection manager. What outlives a
//! connection (failure counters, recent sessions, authorized connections) is in this file's
//! statics, keyed by address or session.
//!
//! 被控端的一条入站会话：登录、权限、消息分发。
//!
//! 入口：`server.rs` 接收连接（直连、打洞、中继、局域网加密端口，或由会话代理交来），完成密钥握
//! 手后调用 [`Connection::start`]，循环到会话结束。控制端发来的每条消息都经过 `on_message`。
//!
//! 检查顺序：
//! 1. `server.rs` 里的握手（会话加密）。登录之前只读取小帧。
//! 2. `on_open`：IP 白名单、IP 黑名单、“主窗口必须打开”；然后发出 `Hash`（盐和新的挑战）。
//! 3. `LoginRequest`：核对同账号签名、记下受信任的 2FA 设备、ID 白名单和黑名单、该会话类型的权
//!    限、提示窗已显示的类型；本进程是 root 时不给终端和文件。
//! 4. 放行方式，先符合者生效：会话代理交接、“点击接受”、同账号 / 最近会话 / 交接票据、空密码
//!    （在本机询问）、密码（有限速）。
//! 5. `send_logon_response_and_keep_alive`：设了 2FA 就要求 2FA；通过后 `authorized` 才为真。
//!
//! 不要密码的出口，以及各自的前提：
//! - 同账号：ID 服务器作证，并且它点名的设备对我方挑战签了名。
//! - 最近会话：ID、名称、会话号相同，在 `SESSION_TIMEOUT` 之内，而且仍要给出那次登录所用临时密
//!   码的证明。
//! - 交接票据：由本机为该控制端签发，90 秒内有效，只能用一次。
//! - 会话代理：只由 root 代理经已核对身份的本机套接字置位。
//! - 切换控制方向：在 10 秒内带着一次性 UUID 回应我方的请求。
//! - 在本机点“接受”：由坐在电脑前的人决定，同时代替 2FA。
//! - 浏览器传文件：凭它所属的浏览器会话给的一次性令牌；那个会话自己已通过上面各项，包括 2FA。见
//!   `qrd_web_transfer.rs`。
//!
//! 除最后三种外，设了 2FA 的仍要 2FA。“点击接受”排在同账号、最近会话和票据之前，但在会话代理之
//! 后。
//!
//! 所有权：每个 [`Connection`] 由一个 tokio 任务独占。各服务（视频、音频、剪贴板）在自己的线程
//! 上运行，只能通过 [`ConnInner`] 里的通道送数据；输入在单独的线程上注入；`start_ipc` 负责与连
//! 接管理进程通信。比连接活得更久的状态（失败计数、最近会话、已授权连接）放在本文件的静态变量
//! 里，以地址或会话为键。

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[path = "qrd_power_login.rs"]
mod qrd_power_login;
#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
#[path = "qrd_tunnel_login_tests.rs"]
mod qrd_tunnel_login_tests;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[path = "qrd_web_transfer.rs"]
mod qrd_web_transfer;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod qrd_power_login {
    pub struct Power;

    pub async fn event(_: &mut Option<Power>) {
        std::future::pending().await
    }
}
/// A phone does not take files from browsers.
#[cfg(any(target_os = "android", target_os = "ios"))]
mod qrd_web_transfer {
    pub(super) enum Files {}
    pub(super) async fn event(_files: &mut Option<Files>) {
        std::future::pending().await
    }
}

#[cfg(target_os = "windows")]
use super::login_failure_check::try_acquire_os_credential_login_gate;
use super::login_failure_check::{
    check_login_failures, count_failure, evaluate_os_credential_policy,
    record_os_credential_failure, FailureEntry, FailureScope, LoginLimit,
};
use super::{input_service::*, *};
#[cfg(feature = "unix-file-copy-paste")]
use crate::clipboard::try_empty_clipboard_files;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::clipboard::{update_clipboard, ClipboardSide};
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use crate::clipboard_file::*;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::input::{MOUSE_TYPE_DOWN, MOUSE_TYPE_MASK, MOUSE_TYPE_UP};
#[cfg(target_os = "android")]
use crate::keyboard::client::map_key_to_control_key;
#[cfg(target_os = "linux")]
use crate::platform::linux_desktop_manager;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use crate::platform::WallPaperRemover;
#[cfg(windows)]
use crate::portable_service::client as portable_client;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::qrd_held::HeldInput;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::qrd_paste::{PasteFilter, Verdict};
use crate::{
    client::{
        new_voice_call_request, new_voice_call_response, start_audio_thread, MediaData, MediaSender,
    },
    display_service, ipc, privacy_mode,
    qrd_tunnel_pump::{LastPart, CAP_TUNNEL_END},
    video_service, VERSION,
};
#[cfg(any(target_os = "android", target_os = "ios"))]
use crate::{common::DEVICE_NAME, flutter::connection_manager::start_channel};
use cidr_utils::cidr::IpCidr;
#[cfg(target_os = "android")]
use hbb_common::protobuf::EnumOrUnknown;
use hbb_common::{
    config::{
        self, decode_permanent_password_h1_from_storage, decode_preset_password_h1_from_storage,
        keys, local_permanent_password_storage_is_usable_for_auth,
        preset_permanent_password_storage_is_usable_for_auth, Config, TrustedDevice,
    },
    fs::{self, can_enable_overwrite_detection, JobType},
    get_time, get_version_number,
    message_proto::{option_message::BoolOption, permission_info::Permission},
    password_security::{self as password, ApproveMode},
    qrd_hurry::Hurry,
    sha2::{Digest, Sha256},
    sleep, timeout,
    tokio::{
        net::TcpStream,
        sync::mpsc,
        time::{self, Duration, Instant},
    },
    tokio_util::codec::{BytesCodec, Framed},
};
#[cfg(any(target_os = "android", target_os = "ios"))]
use scrap::android::{call_main_service_key_event, call_main_service_pointer_input};
use scrap::camera;
use serde_derive::Serialize;
use serde_json::{json, value::Value};
use std::sync::atomic::Ordering;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroI64,
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicI32, AtomicI64},
        mpsc as std_mpsc,
    },
};
#[cfg(any(target_os = "windows", target_os = "macos"))]
use system_shutdown;
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{CloseHandle, HANDLE};

#[cfg(windows)]
use crate::virtual_display_manager;
pub type Sender = mpsc::UnboundedSender<(Instant, Arc<Message>)>;

const FAILURE_IDX_ID_WHITELIST: usize = 2;
// How long a rejection counts, so also how long a blocked address stays blocked. Longer
// throttles enumeration harder; shorter limits collateral on whitelisted neighbours.
const ID_WHITELIST_FAILURE_DECAY_MINUTES: i32 = 10;

#[cfg(target_os = "linux")]
lazy_static::lazy_static! {
    /// Read once per `--server` (lsblk), not on every login.
    static ref QRD_LINUX_LUKS: bool = crate::qrd_reboot_linux::linux_luks();
}

lazy_static::lazy_static! {
    // [0] password, [1] 2FA, [2] ID whitelist.
    // Bucket 2 is separate so its rejections do not touch the password / 2FA budgets. It is
    // decayed in `check_id_whitelist` and cleared on auth, never on a bare id match.
    // [0] 密码，[1] 2FA，[2] ID 白名单。白名单单独计数，不占用密码和 2FA 的次数；它在
    // `check_id_whitelist` 里随时间清零，登录成功时清除，仅仅 ID 相符不清。
    static ref LOGIN_FAILURES: [Arc::<Mutex<HashMap<String, FailureEntry>>>; 3] = Default::default();
    static ref SESSIONS: Arc::<Mutex<HashMap<SessionKey, Session>>> = Default::default();
    static ref ALIVE_CONNS: Arc::<Mutex<Vec<i32>>> = Default::default();
    pub static ref AUTHED_CONNS: Arc::<Mutex<Vec<AuthedConn>>> = Default::default();
    pub static ref CONTROL_PERMISSIONS_ARRAY: Arc::<Mutex<Vec<(i32, ControlPermissions)>>> = Default::default();
    static ref WAKELOCK_SENDER: Arc::<Mutex<std::sync::mpsc::Sender<(usize, usize)>>> = Arc::new(Mutex::new(start_wakelock_thread()));
    static ref WAKELOCK_KEEP_AWAKE_OPTION: Arc::<Mutex<Option<bool>>> = Default::default();
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
lazy_static::lazy_static! {
    static ref SWITCH_SIDES_UUID: Arc::<Mutex<HashMap<String, (Instant, uuid::Uuid)>>> = Default::default();
    static ref PENDING_SWITCH_SIDES_UUID: Arc::<Mutex<HashMap<String, (Instant, uuid::Uuid)>>> = Default::default();
}

#[cfg(target_os = "windows")]
const TERMINAL_OS_LOGIN_FAILED_MSG: &str = "Incorrect username or password.";

/// Compares proofs without stopping at the first difference, so the time taken does not tell
/// how much of a guess was right. The length is not a secret.
///
/// 比较证明时不在第一处不同就停下，以免耗时透露猜对了多少；长度本身不是秘密。
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // Avoid data-dependent early exits.
    let mut x: u8 = 0;
    for i in 0..a.len() {
        x |= a[i] ^ b[i];
    }
    x == 0
}

#[cfg(target_os = "linux")]
fn should_check_linux_headless_os_auth_before_desktop_start(
    is_headless_allowed: bool,
    username: &str,
) -> bool {
    is_headless_allowed
        && !username.trim().is_empty()
        && linux_desktop_manager::get_username().is_empty()
}

#[cfg(target_os = "linux")]
fn should_record_linux_headless_os_auth_failure(
    is_headless_allowed: bool,
    username: &str,
    err_msg: &str,
) -> bool {
    is_headless_allowed
        && !username.trim().is_empty()
        && err_msg == crate::client::LOGIN_MSG_PASSWORD_WRONG
}

/// The folder a file transfer session starts with, or asks for before it may see any.
#[derive(Debug, Clone, Default, PartialEq)]
struct ReadDirRequest {
    dir: String,
    include_hidden: bool,
    /// Doc 89e §2.2: the user's Downloads folder instead of `dir`.
    downloads: bool,
}

impl From<FileTransfer> for ReadDirRequest {
    fn from(ft: FileTransfer) -> Self {
        Self {
            dir: ft.dir,
            include_hidden: ft.show_hidden,
            downloads: ft.qrd_downloads,
        }
    }
}

/// Ordinary `ReadDir` requests never set `downloads`: only the login's `FileTransfer.qrd_downloads`
/// may ask for the Downloads folder, so a path given by a client cannot be turned into Downloads.
///
/// 普通 `ReadDir` 一律固定 `downloads: false`：只有登录时的 `FileTransfer.qrd_downloads` 能指定下载目录，
/// 防止普通目录请求借路径参数被解释成下载目录。
impl From<ReadDir> for ReadDirRequest {
    fn from(rd: ReadDir) -> Self {
        Self {
            dir: rd.path,
            include_hidden: rd.include_hidden,
            downloads: false,
        }
    }
}

impl From<ReadDirRequest> for ipc::FS {
    fn from(r: ReadDirRequest) -> Self {
        ipc::FS::ReadDir {
            dir: r.dir,
            include_hidden: r.include_hidden,
            qrd_downloads: r.downloads,
        }
    }
}

/// Doc 89e §2.2: tells the parts of a dropped file from those of anybody else, also after a lost
/// connection. Empty: an ordinary transfer, which asks before it replaces a file.
///
/// The controller counts its jobs from 1 again after a restart, but its session number is new then.
///
/// 用来区分拖放文件没有传完的部分是谁的，断线重连后不变。空的表示普通传文件，它会先问再替换。
/// 控制端重新启动后任务号又从 1 数起，但那时会话号也是新的。
fn drop_owner(request: Option<&ReadDirRequest>, id: &str, session: u64, job: i32) -> String {
    if !request.map_or(false, |r| r.downloads) {
        return String::new();
    }
    let hash = Sha256::digest(format!("{id}\n{session}\n{job}").as_bytes());
    hash[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Terminal and file transfer run with this process's own rights on Linux and
/// macOS: refused when that is root (doc 43, CP-01).
///
/// Linux 和 macOS 上，终端和文件传输以本进程的权限运行；本进程是 root 时一律拒绝（文档 43，
/// CP-01），否则设备密码就等于 root 权限。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qrd_refuse_as_root(terminal: bool, file_transfer: bool, root: bool) -> bool {
    root && (terminal || file_transfer)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn should_use_terminal_os_login_scope(is_terminal: bool, os_login_username: &str) -> bool {
    cfg!(target_os = "windows") && is_terminal && !os_login_username.trim().is_empty()
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
lazy_static::lazy_static! {
    static ref WALLPAPER_REMOVER: Arc<Mutex<Option<WallPaperRemover>>> = Default::default();
}
pub static CLICK_TIME: AtomicI64 = AtomicI64::new(0);

lazy_static::lazy_static! {
    /// Ends every connection, of whatever kind, and says why: `Here` or `Restarting`. See
    /// `qrd_close_stopped_locally` (doc 45) and `qrd_end_for_restart`.
    static ref QRD_END_ALL: tokio::sync::broadcast::Sender<QrdEnd> =
        tokio::sync::broadcast::channel(4).0;
    /// True once this agent of the session broker goes away. Only tunnels in use listen.
    static ref QRD_AGENT_LEAVES: tokio::sync::watch::Sender<bool> =
        tokio::sync::watch::channel(false).0;
}

/// Which connections "stop sharing" ended. Their numbers only go up, so everything up to the last
/// one given out is meant. Such a connection may take a while to close: it can be stuck sending to
/// a viewer whose network is gone. Until then it gets nothing more, and it is in nobody's way.
///
/// 被“停止共享”断开的连接。连接号只增不减，所以停止时已经发出的号都算。这样的连接可能要过一会儿才关得掉
/// （对方断网时会卡在发送上），在那之前不再给它任何画面和声音，它也不妨碍别人。
struct QrdStops {
    last: AtomicI32,
    up_to: AtomicI32,
}

impl QrdStops {
    const fn new() -> Self {
        Self {
            last: AtomicI32::new(0),
            up_to: AtomicI32::new(0),
        }
    }

    /// A number above `count` and every number given out in this process.
    fn next(&self, count: i32) -> i32 {
        let above = |last: i32| last.max(count) + 1;
        let old = self
            .last
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |l| Some(above(l)));
        above(old.unwrap_or_else(|l| l))
    }

    /// Ends every connection whose number was given out so far; one that comes later is not meant.
    ///
    /// 断开到目前为止发过号的所有连接；之后来的不算。
    #[cfg(not(target_os = "ios"))]
    fn stop(&self) {
        self.up_to
            .fetch_max(self.last.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// Whether [`QrdStops::stop`] meant this one.
    fn ended(&self, id: i32) -> bool {
        id <= self.up_to.load(Ordering::SeqCst)
    }
}

static QRD_STOPS: QrdStops = QrdStops::new();

/// See [`QrdStops`].
pub fn qrd_next_conn_id(count: i32) -> i32 {
    QRD_STOPS.next(count)
}

/// Whether "stop sharing" ended this connection. It gets no picture and no sound any more.
///
/// 这条连接是否已被“停止共享”断开；是则不再给它画面和声音。
pub fn qrd_ended_here(id: i32) -> bool {
    QRD_STOPS.ended(id)
}

/// Takes the connections that "stop sharing" ended off a service. False if nothing was stopped in
/// this process (in a call from this computer the sound just ends).
///
/// 把被“停止共享”断开的连接从服务里移除。本进程没有停止过时返回假（从本机打出的语音通话只是没了声音）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn qrd_drop_ended(sp: &GenericService) -> bool {
    for id in sp.subscriber_ids() {
        if qrd_ended_here(id) {
            sp.on_unsubscribe(id);
        }
    }
    QRD_STOPS.up_to.load(Ordering::SeqCst) > 0
}

/// The local user pressed the desktop's "stop sharing" button (on a Mac: in the menu bar, for the
/// picture or for the sound): end every connection, those of browsers too, and tell the
/// controllers, which do not retry (a tunnel just ends). Returns how many there were.
///
/// 本机用户按了桌面上的“停止共享”（Mac 上是菜单栏里的，画面和声音都算）：断开所有连接，包括
/// 浏览器会话，并告诉控制端，控制端不会重连（隧道则直接结束）。返回断开的数量。
///
/// On Android the same happens when screen sharing is stopped from the system, or the system
/// withdraws it (doc 86 M1): sessions that go on without a picture but with remote input would let
/// the person at the device believe they had ended.
/// 安卓上，从系统界面停止共享或系统收回录屏授权时也这样做（文档 86 M1）：没有画面却仍能远程操作的
/// 会话，会让设备前的人以为已经断开。
#[cfg(not(target_os = "ios"))]
pub fn qrd_close_stopped_locally() -> usize {
    // First, so that whoever misses the message finds this.
    QRD_STOPS.stop();
    #[cfg(not(target_os = "android"))]
    {
        let why = crate::qrd_power::jobs::By::Stopped;
        crate::qrd_power::jobs::JOBS.cancel_all(why);
        video_service::VIDEO_QOS
            .lock()
            .unwrap()
            .close_where(qrd_ended_here);
    }
    qrd_ends(QrdEnd::Here, |_| true);
    QRD_END_ALL.send(QrdEnd::Here).unwrap_or(0)
}

/// This process goes away and another one takes over (session change, upgrade): every session ends,
/// whatever its kind, and the controllers are told to come back at once. Only a tunnel that is in use
/// is broken off without a word, as its stream carries nothing but the forwarded bytes; the program
/// there sees an error. `crate::server::qrd_is_restarting` must be true before, so that a connection
/// that begins only now finds it.
///
/// 本进程即将退出，由另一个进程接替（会话切换、升级）：所有类型的会话都结束，并通知控制端立即重连。只有正在使用的
/// 隧道不发消息，直接中断：它的流里只有转发的数据，对方的程序会看到出错。调用之前
/// `crate::server::qrd_is_restarting` 必须已为真，这样此刻才开始的连接也能查到。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn qrd_end_for_restart() {
    // The countdown ends with this process. So it is cancelled, and the device that asked is told.
    // 倒计时随本进程结束，所以取消它，并告诉发起的设备。
    crate::qrd_power::jobs::JOBS.leave();
    qrd_ends(QrdEnd::Restarting, |_| true);
    QRD_END_ALL.send(QrdEnd::Restarting).ok();
}

/// Who ends a connection from this side.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum QrdEnd {
    /// "Stop sharing" on this computer.
    Here,
    /// The connection window.
    Window,
    /// The server's page.
    Console,
    /// The service stops.
    Service,
    /// This process is about to be replaced by another one.
    Restarting,
}

impl QrdEnd {
    /// What the controller is told. Empty: only that somebody here ended it. It must agree with
    /// `check_if_retry`.
    fn reason(self) -> &'static str {
        match self {
            QrdEnd::Here => crate::common::QRD_CLOSE_STOPPED_LOCALLY,
            QrdEnd::Console => "Closed manually by web console",
            QrdEnd::Window | QrdEnd::Service => "",
            QrdEnd::Restarting => crate::common::QRD_CLOSE_HOST_RESTARTING,
        }
    }
}

/// What [`Connection::send_last_reason`] says.
fn close_reason(reason: &str) -> &str {
    match reason {
        "" => "Closed manually by the peer",
        reason => reason,
    }
}

/// What has ended every connection there was, if this is one of them. For one that begins while that
/// happens: the message may have gone out before it listened.
///
/// 如果所有连接已被一起结束、而这条也在其中，返回原因。用于恰好在此时开始的连接：它开始监听之前，消息可能已经发出。
fn qrd_ended_with_all(id: i32) -> Option<QrdEnd> {
    if qrd_ended_here(id) {
        return Some(QrdEnd::Here);
    }
    super::qrd_is_restarting().then_some(QrdEnd::Restarting)
}

/// The connections there are, and what ended them.
static QRD_ENDS: std::sync::Mutex<Vec<(i32, Hurry, Option<QrdEnd>)>> =
    std::sync::Mutex::new(Vec::new());

/// Before a connection is told to end: it may be stuck in sending to a controller that takes nothing,
/// and up to b82 it heard of it only after the send timeout, two minutes for files. From now on it is
/// stuck for a few seconds at most, and then finds the reason here.
///
/// 在通知连接结束之前调用：它可能正卡在向不接收数据的控制端发送，b82 及以前要等发送超时（传文件是两分钟）才
/// 知道。从此刻起最多再卡几秒，随后在这里查到结束的原因。
pub(crate) fn qrd_ends(end: QrdEnd, which: impl Fn(i32) -> bool) {
    let mut ends = QRD_ENDS.lock().unwrap_or_else(|e| e.into_inner());
    for (_, hurry, why) in ends.iter_mut().filter(|e| which(e.0)) {
        why.get_or_insert(end);
        hurry.now();
    }
}

fn qrd_end_of(conn: i32) -> Option<QrdEnd> {
    let ends = QRD_ENDS.lock().unwrap_or_else(|e| e.into_inner());
    ends.iter().find(|e| e.0 == conn).and_then(|e| e.2)
}

/// What has ended the connection from this side, whatever the way. Asked before anything of the
/// controller is carried out: the loop may find its messages and the end at the same time, for instance
/// when it has been stuck in sending, and takes either.
///
/// 本端是否已结束这个连接，不论用哪种方式。执行控制端的任何操作之前都要查：循环可能同时遇到它的消息和结束的通知（例如刚才
/// 卡在发送上），先取哪一个是随机的。
fn qrd_over(conn: i32) -> Option<QrdEnd> {
    qrd_end_of(conn).or_else(|| qrd_ended_with_all(conn))
}

/// Whether the connection is there and nothing has ended it.
#[cfg(target_os = "macos")]
pub(crate) fn qrd_goes_on(conn: i32) -> bool {
    let ends = QRD_ENDS.lock().unwrap_or_else(|e| e.into_inner());
    ends.iter().any(|e| e.0 == conn && e.2.is_none())
}

/// What the controller is to be told, if something on this side has ended the connection. That may not
/// be over yet.
#[cfg(target_os = "macos")]
pub(crate) fn qrd_end_reason(conn: i32) -> Option<&'static str> {
    qrd_end_of(conn).map(|end| close_reason(end.reason()))
}

/// This process, an agent of the session broker (doc 53), goes away. The broker moves its sessions, but
/// not a tunnel in use, which is broken off here already: a broker up to b83 would move that too, and
/// write messages into it. It also waits for sessions that were ended a moment ago, until the broker
/// knows, or it would move them. A countdown to a restart ends with this process, so it is cancelled and
/// the device that asked is told. At most `limit`; at once if there is nothing of that.
///
/// 本进程是会话代理（文档 53）的 agent，即将退出。会话由代理转移，但正在使用的隧道在这里就先中断：b83 及以前的
/// 代理会连它也转移，并往里面写消息。刚刚被结束的会话也要等到代理知道为止，否则会被转走。重启倒计时随本进程结束，
/// 所以取消它，并告诉发起的设备。最多等 `limit`；都没有时立即返回。
#[cfg(target_os = "macos")]
pub(super) async fn qrd_agent_leaves(limit: Duration) {
    crate::qrd_power::jobs::JOBS.leave();
    QRD_AGENT_LEAVES.send_replace(true);
    let start = Instant::now();
    crate::qrd_broker::tell_of_ends();
    while start.elapsed() < limit
        && (QRD_AGENT_LEAVES.receiver_count() > 0
            || crate::qrd_broker::has_untold_end()
            || crate::qrd_power::jobs::JOBS.untold() > 0
            || Waiting::count() > 0)
    {
        time::sleep(Duration::from_millis(10)).await;
        crate::qrd_broker::tell_of_ends();
    }
}

/// In a test the process goes on.
#[cfg(all(test, target_os = "macos"))]
pub(super) fn qrd_agent_stays() {
    QRD_AGENT_LEAVES.send_replace(false);
}

/// [`qrd_close_stopped_locally`] for a process that ends next: waits until the controllers have
/// read why, at most `limit`.
///
/// 用于随后就要结束的进程：再等控制端读到原因，最多等 `limit`。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn qrd_stop_sharing(limit: Duration) -> usize {
    let n = qrd_close_stopped_locally();
    qrd_all_told(limit).await;
    n
}

/// Waits until every connection has ended and its controller has got the last of it, at most `limit`.
///
/// 等所有连接结束、并且控制端收到最后的内容，最多等 `limit`。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) async fn qrd_all_told(limit: Duration) {
    let start = Instant::now();
    // Each connection listens until its last words, if any, are waiting.
    while start.elapsed() < limit && (QRD_END_ALL.receiver_count() > 0 || Waiting::count() > 0) {
        time::sleep(Duration::from_millis(10)).await;
    }
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub static MOUSE_MOVE_TIME: AtomicI64 = AtomicI64::new(0);

#[derive(Clone, Default)]
pub struct ConnInner {
    id: i32,
    tx: Option<Sender>,
    tx_video: Option<Sender>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct WakeStep {
    events: Vec<MouseEvent>,
    conn_id: i32,
    username: String,
    argb: u32,
    show_cursor: bool,
}

struct InputMouse {
    msg: MouseEvent,
    conn_id: i32,
    username: String,
    argb: u32,
    simulate: bool,
    show_cursor: bool,
    received: Instant,
    /// The last clipboard write that had begun before it (doc 63 item 3).
    clipboard: u64,
}

/// A key event on its way to the input thread, with what was known when it came: a paste must wait
/// for the clipboard writes before it, not for later ones.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct InputKey {
    msg: KeyEvent,
    /// Pressed and released by this one event.
    press: bool,
    received: Instant,
    clipboard: u64,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl InputKey {
    /// That has just arrived.
    fn new(msg: KeyEvent, press: bool) -> Self {
        Self {
            msg,
            press,
            received: Instant::now(),
            clipboard: crate::clipboard::WRITE_GATE.newest(),
        }
    }
}

enum MessageInput {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Mouse(InputMouse),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Key(InputKey),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Pointer((PointerDeviceEvent, i32)),
    /// Let go of a held key or button (doc 63 item 2).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Release(HeldInput),
    /// Answered once everything before it is done.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Flush(tokio::sync::oneshot::Sender<()>),
    /// An OS password, and when the screen was looked at for it (doc 70 item 1).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    OsPassword(qrd_os_password::Typing, Instant),
    /// A step of waking the lock screen for it, and when it was seen to be locked.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    OsWake(WakeStep, Instant),
    BlockOn,
    BlockOff,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl MessageInput {
    /// Whether it is still done after the session was ended here: only what lets go of something, or
    /// waits for that.
    ///
    /// 本端结束会话之后是否仍要执行：只有松开按键、解除锁定和等待这些做完的才执行。
    fn may_follow_the_end(&self) -> bool {
        match self {
            Self::Mouse(m) => qrd_lets_go_of_button(&m.msg),
            Self::Key(k) => !k.press && qrd_lets_go_of_key(&k.msg),
            Self::Release(_) | Self::Flush(_) | Self::BlockOff => true,
            Self::Pointer(_) | Self::OsPassword(..) | Self::OsWake(..) | Self::BlockOn => false,
        }
    }
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct SessionKey {
    peer_id: String,
    name: String,
    session_id: u64,
}

/// What a controller needs to come back shortly after its connection broke; see
/// `is_recent_session`. Keyed by [`SessionKey`], which the controller reports itself, so having
/// an entry is never enough on its own.
///
/// 控制端断线后短时间内回来所需的记录，见 `is_recent_session`。键 [`SessionKey`] 是控制端自报
/// 的，所以仅有记录不足以放行。
#[derive(Clone, Debug)]
struct Session {
    last_recv_time: Arc<Mutex<Instant>>,
    random_password: String,
    tfa: bool,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct StartCmIpcPara {
    rx_to_cm: mpsc::UnboundedReceiver<ipc::Data>,
    tx_from_cm: mpsc::UnboundedSender<ipc::Data>,
    rx_desktop_ready: mpsc::Receiver<()>,
    tx_cm_stream_ready: mpsc::Sender<()>,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum AuthConnType {
    Remote,
    FileTransfer,
    PortForward,
    ViewCamera,
    Terminal,
    /// Remote control from a browser (doc 63 §3.6): only the messages, settings and permissions
    /// `qrd_web_host` lists.
    ///
    /// 来自浏览器的远程控制（文档 63 §3.6）：只收 `qrd_web_host` 列出的消息、设置和权限。
    Web,
    /// Files between a browser and two fixed folders (doc 71 §6.5): only `Misc.qrd_web_file`.
    ///
    /// 浏览器与两个固定文件夹之间传文件（文档 71 §6.5）：只收 `Misc.qrd_web_file`。
    WebFiles,
}

impl AuthConnType {
    /// Shows the screen and takes input, whatever else it may do.
    pub fn controls_screen(self) -> bool {
        matches!(self, AuthConnType::Remote | AuthConnType::Web)
    }

    fn as_str(self) -> &'static str {
        match self {
            AuthConnType::Remote => "remote",
            AuthConnType::FileTransfer => "file_transfer",
            AuthConnType::PortForward => "port_forward",
            AuthConnType::ViewCamera => "view_camera",
            AuthConnType::Terminal => "terminal",
            AuthConnType::Web => "web",
            AuthConnType::WebFiles => "web_files",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
enum ConnAuditPrimaryAuth {
    None = 0,
    Click = 1,
    TemporaryPassword = 2,
    PermanentPassword = 3,
    SwitchSides = 4,
}

impl ConnAuditPrimaryAuth {
    fn as_i64(self) -> i64 {
        self as i64
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
enum ConnAuditTwoFactor {
    None = 0,
    Totp = 1,
    TrustedDevice = 2,
}

impl ConnAuditTwoFactor {
    fn as_i64(self) -> i64 {
        self as i64
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Clone, Debug)]
enum TerminalUserToken {
    SelfUser,
    #[cfg(target_os = "windows")]
    CurrentLogonUser(crate::terminal_service::UserToken),
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl TerminalUserToken {
    fn to_terminal_service_token(&self) -> Option<crate::terminal_service::UserToken> {
        match self {
            TerminalUserToken::SelfUser => None,
            #[cfg(target_os = "windows")]
            TerminalUserToken::CurrentLogonUser(token) => Some(*token),
        }
    }
}
pub struct Connection {
    inner: ConnInner,
    display_idx: usize,
    stream: super::Stream,
    server: super::ServerPtrWeak,
    hash: Hash,
    /// Doc 30 (b50): H(handshake) of an encrypted-LAN-port connection.
    ///
    /// 局域网加密端口连接的握手散列；登录证明必须与它绑定。
    qrd_lan_bind: Option<[u8; 32]>,
    read_jobs: Vec<fs::TransferJob>,
    timer: crate::RustDeskInterval,
    file_timer: crate::RustDeskInterval,
    file_transfer: Option<ReadDirRequest>,
    view_camera: bool,
    terminal: bool,
    port_forward_socket: Option<Framed<TcpStream, BytesCodec>>,
    port_forward_address: String,
    tx_to_cm: mpsc::UnboundedSender<ipc::Data>,
    authorized: bool,
    require_2fa: Option<totp_rs::TOTP>,
    awaiting_2fa: bool,
    keyboard: bool,
    clipboard: bool,
    audio: bool,
    file: bool,
    restart: bool,
    recording: bool,
    block_input: bool,
    privacy_mode: bool,
    control_permissions: Option<ControlPermissions>,
    last_test_delay: Option<Instant>,
    network_delay: u32,
    lock_after_session_end: bool,
    show_remote_cursor: bool,
    // by peer
    ip: String,
    // by peer
    disable_keyboard: bool,
    // by peer
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    show_my_cursor: bool,
    // by peer
    disable_clipboard: bool,
    // by peer
    disable_audio: bool,
    // by peer
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    enable_file_transfer: bool,
    // by peer
    audio_sender: Option<MediaSender>,
    // audio by the remote peer/client
    tx_input: std_mpsc::Sender<MessageInput>,
    // handle input messages
    video_ack_required: bool,
    server_audit_conn: String,
    server_audit_file: String,
    controlled_context: Option<ControlledContext>,
    /// LOCAL FORK: the server found that the requester and this device are bound to the same
    /// account; see `server::ConnectionMeta::same_account`. The password check is skipped only
    /// while this is still true after `qrd_check_same_account`.
    ///
    /// 服务端判定发起方与本机绑定同一个账号，见 `server::ConnectionMeta::same_account`。只有经
    /// `qrd_check_same_account` 核对后仍为真，才跳过密码校验。
    same_account: bool,
    /// The device the server vouched for as same-account and its
    /// registered key; see `qrd_check_same_account`.
    ///
    /// 服务端作证为同账号的设备及其登记的公钥，见 `qrd_check_same_account`。
    qrd_requester: Option<(String, Vec<u8>)>,
    /// Doc 53: see `server::ConnectionMeta::qrd_broker_resume`.
    ///
    /// 会话由代理从另一个图形会话移来，见 `server::ConnectionMeta::qrd_broker_resume`。
    qrd_broker_resume: bool,
    /// Doc 63 §3.6: set when the controller is a browser. Closes every other way to log in, and
    /// limits the session; see `qrd_web_host`.
    ///
    /// 控制端是浏览器时有值。它关闭其他所有登录途径，并限制会话，见 `qrd_web_host`。
    qrd_web: Option<crate::qrd_web_host::WebOrigin>,
    /// The page has signed, and the ticket is used up. Only `qrd_web_login` sets it.
    ///
    /// 网页已签名，票据已用掉。只有 `qrd_web_login` 能置位。
    qrd_web_ok: bool,
    /// Of a browser: logins so far, and messages refused before it was let in.
    qrd_web_logins: u32,
    qrd_web_refused: u32,
    /// Somebody here has been asked to accept it.
    qrd_web_asked: bool,
    /// Of a browser: "disconnect and lock" (doc 71 §3.2).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_web_lock: qrd_web_lock::WebLock,
    /// How often a browser may ask for something, and what is written down about it.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_lock_requests: qrd_web_requests::Requests,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_files_requests: qrd_web_requests::Requests,
    /// This login includes files (doc 71 §6.3), as whoever accepts it is told.
    qrd_files_offered: bool,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_screen: Option<qrd_web_transfer::Screen>,
    /// Makes this a file connection of a browser and nothing else.
    qrd_files: Option<qrd_web_transfer::Files>,
    /// Doc 72 §7: set by the first power request; such a connection never becomes a session.
    qrd_power: Option<qrd_power_login::Power>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_audit: qrd_power_login::Audit,
    /// When this connection began, and with it the server's word about the controller.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_opened: Instant,
    lr: LoginRequest,
    peer_argb: u32,
    session_last_recv_time: Option<Arc<Mutex<Instant>>>,
    chat_unanswered: bool,
    file_transferred: bool,
    #[cfg(windows)]
    portable: PortableState,
    from_switch: bool,
    /// The session kind the "Accept" prompt on this machine shows (doc 43, CC-03).
    ///
    /// 本机“接受”提示上显示的会话类型。之后的登录请求不得换成别的类型（文档 43，CC-03）。
    qrd_prompted_kind: Option<String>,
    voice_call_request_timestamp: Option<NonZeroI64>,
    voice_calling: bool,
    options_in_login: Option<OptionMessage>,
    #[cfg(target_os = "android")]
    pressed_modifiers: HashSet<rdev::Key>,
    /// Keys and buttons this controller holds down (doc 63 item 2).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_held: crate::qrd_held::HeldGuard,
    /// Doc 70 item 1: the OS password this controller wants typed.
    ///
    /// 文档 70 第 1 项：控制端请求输入的系统密码。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_os_password: qrd_os_password::OsPassword,
    #[cfg(target_os = "linux")]
    linux_headless_handle: LinuxHeadlessHandle,
    closed: bool,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    start_cm_ipc_para: Option<StartCmIpcPara>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_show_cm_at: Option<Instant>,
    auto_disconnect_timer: Option<(Instant, u64)>,
    authed_conn_id: Option<self::raii::AuthedConnID>,
    file_remove_log_control: FileRemoveLogControl,
    last_supported_encoding: Option<SupportedEncoding>,
    services_subed: bool,
    delayed_read_dir: Option<ReadDirRequest>,
    #[cfg(target_os = "macos")]
    retina: Retina,
    follow_remote_cursor: bool,
    follow_remote_window: bool,
    multi_ui_session: bool,
    /// It asked for the pictures of no display.
    qrd_paused: bool,
    qrd_option_updates: u32,
    tx_from_authed: mpsc::UnboundedSender<ipc::Data>,
    printer_data: Vec<(Instant, String, Vec<u8>)>,
    // For post requests that need to be sent sequentially.
    // eg. post_conn_audit
    tx_post_seq: mpsc::UnboundedSender<(String, Value)>,
    conn_audit_primary_auth: ConnAuditPrimaryAuth,
    conn_audit_two_factor: ConnAuditTwoFactor,
    /// Doc 38 B.7: an AI assistant of the controller operates this connection.
    ///
    /// 控制端的 AI 助手正在操作这个连接。
    qrd_agent: bool,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_buttons: i32,
    /// What the controller was told last.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_agent_host: Option<crate::qrd_mcp::host::Host>,
    /// Merges the "in use" activity; at most one message a second goes to the CM.
    ///
    /// 合并“正在使用”活动，每秒最多给 CM 发一次。
    qrd_activity: crate::qrd_cm::ActivityThrottle,
    /// The last thing sent says why it ends here, so the controller gets time to read it.
    last_words: bool,
    /// Why, for the session broker.
    #[cfg(target_os = "macos")]
    last_reason: Option<String>,
    /// The same for a tunnel, see `DeviceEnd::close`.
    tunnel_rest: Option<LastPart>,
    // Tracks read job IDs delegated to CM process.
    // When a read job is delegated to CM (via FS::ReadFile), the job id is added here.
    // Used to filter stale responses (FileBlockFromCM, FileReadDone, etc.) for
    // cancelled or unknown jobs.
    cm_read_job_ids: HashSet<i32>,
    /// What the connection manager has read and may not be sent yet.
    qrd_file_queue: super::qrd_file_queue::FileQueue,
    /// While there are files to send: whether they have to make way for the picture.
    qrd_file_pass: Option<super::qrd_yield::Pass>,
    terminal_service_id: String,
    terminal_persistent: bool,
    // Used to avoid too many repeated scope violation warnings.
    scope_violation_messages: HashSet<&'static str>,
    // The same for what a browser sends before it logged in. Not the set above, or it could use up
    // the warnings and alarms of the session that follows.
    // 浏览器登录前的同类记录。不能并入上面那个集合，否则登录前先发一遍就能让会话里的告警不再出现。
    qrd_early_messages: HashSet<&'static str>,
    // The user token must be set when terminal is enabled.
    // 0 indicates SYSTEM user
    // other values indicate current user
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    terminal_user_token: Option<TerminalUserToken>,
    terminal_generic_service: Option<Box<GenericService>>,
}

impl ConnInner {
    pub fn new(id: i32, tx: Option<Sender>, tx_video: Option<Sender>) -> Self {
        Self { id, tx, tx_video }
    }
}

impl Subscriber for ConnInner {
    #[inline]
    fn id(&self) -> i32 {
        self.id
    }

    #[inline]
    fn send(&mut self, msg: Arc<Message>) {
        // Send SwitchDisplay on the same channel as VideoFrame to avoid send order problems.
        let tx_by_video = match &msg.union {
            Some(message::Union::VideoFrame(_)) => true,
            Some(message::Union::Misc(misc)) => match &misc.union {
                Some(misc::Union::SwitchDisplay(_)) => true,
                _ => false,
            },
            _ => false,
        };
        let tx = if tx_by_video {
            self.tx_video.as_mut()
        } else {
            self.tx.as_mut()
        };
        tx.map(|tx| {
            allow_err!(tx.send((Instant::now(), msg)));
        });
    }
}

const TEST_DELAY_TIMEOUT: Duration = Duration::from_secs(1);
const SEC30: Duration = Duration::from_secs(30);
/// How long the input thread waits for input, and the lock screen for the input thread.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const HALF_SECOND: Duration = Duration::from_millis(500);
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const LOCK_WAITS: Duration = Duration::from_secs(1);
const H1: Duration = Duration::from_secs(3600);

/// QRDesk (doc 36 A.20): whether a Wayland login screen is up that this process cannot serve.
///
/// When a desktop session ends, its `--server` (or the first one at the greeter) goes on answering
/// for some seconds until the service has the greeter's `--server` up. So this waits before it says
/// so: the service then ends this process, and the controller connects again by itself.
#[cfg(target_os = "linux")]
async fn login_screen_unsupported() -> bool {
    /// Longer than `mutter::is_available` keeps a negative answer.
    const WAIT: Duration = Duration::from_secs(12);
    let start = Instant::now();
    let mut waiting = false;
    while crate::platform::linux::is_login_screen_wayland()
        && (crate::platform::is_root() || !scrap::wayland::mutter::is_available())
    {
        if start.elapsed() >= WAIT {
            return true;
        }
        if !waiting {
            waiting = true;
            log::info!("login screen: not served by this process, waiting for the one that does");
        }
        time::sleep(Duration::from_millis(500)).await;
    }
    false
}
const MILLI1: Duration = Duration::from_millis(1);
const SEND_TIMEOUT_VIDEO: u64 = 12_000;
const SEND_TIMEOUT_OTHER: u64 = SEND_TIMEOUT_VIDEO * 10;
/// Before the login, when it is not known yet what the connection will be for.
const SEND_TIMEOUT_LOGIN: u64 = SEND_TIMEOUT_VIDEO;

/// See `Connection::qrd_set_send_timeout`. `patient`: files, a tunnel or a terminal.
fn qrd_send_timeout(authorized: bool, patient: bool) -> u64 {
    match authorized {
        false => SEND_TIMEOUT_LOGIN,
        true if patient => SEND_TIMEOUT_OTHER,
        true => SEND_TIMEOUT_VIDEO,
    }
}
const SESSION_TIMEOUT: Duration = Duration::from_secs(30);
/// Whether a controller may stop the pictures for a while (`qrd_pause`, doc 70 item 5). Not while this
/// device records incoming sessions: the recording is made of the same pictures and would have gaps.
/// Turned on during a session, see `qrd_keeps_pictures`.
///
/// 控制端能否暂停画面（`qrd_pause`，文档 70 第 5 项）。本机在录制传入会话时不能：录像用的是同一份画面，
/// 暂停会造成缺口。会话中途才打开录制的情况见 `qrd_keeps_pictures`。
fn qrd_may_pause(record_incoming: &str) -> bool {
    !config::option2bool(keys::OPTION_ALLOW_AUTO_RECORD_INCOMING, record_incoming)
}

/// Whether to go on sending although the controller asks for no picture at all: it was told that it may
/// pause, and this device has begun to record since. A browser was never told; its pause stays as it
/// was (doc 63).
///
/// 控制端要求一个画面都不传时，是否照常传：它登录时被告知可以暂停，而本机后来开始录制。浏览器没有被告知过，
/// 它的暂停照旧（文档 63）。
fn qrd_keeps_pictures(browser: bool, asked: usize, record_incoming: &str) -> bool {
    asked == 0 && !browser && !qrd_may_pause(record_incoming)
}

/// The entry in `LOGIN_FAILURES` for all browsers together, and how many failures are free.
const ALL_BROWSERS: &str = "browsers";
const ALL_BROWSERS_LIMIT: i32 = 100;

/// For [`Connection::qrd_send`].
enum Outgoing<'a> {
    Message(&'a Message),
    /// A message that is encoded already.
    Raw(Vec<u8>),
}

impl Outgoing<'_> {
    async fn send(self, stream: &mut super::Stream) -> ResultType<()> {
        match self {
            Outgoing::Message(msg) => stream.send(msg).await,
            Outgoing::Raw(bytes) => stream.send_raw(bytes).await,
        }
    }
}

/// How long the target of a port forward gets to answer.
const PORT_FORWARD_DIAL: Duration = Duration::from_secs(3);

/// Why the target of a port forward was not reached.
#[derive(Debug)]
enum DialError {
    Os(std::io::Error),
    TimedOut,
}

/// ... and after how long. For the log of this device only.
#[derive(Debug)]
struct DialFailed {
    why: DialError,
    took: Duration,
    /// What became of an attempt that was given up, for the tests.
    #[cfg(test)]
    later: Option<tokio::task::JoinHandle<String>>,
}

impl std::fmt::Display for DialFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ms = self.took.as_millis();
        let e = match &self.why {
            DialError::TimedOut => return write!(f, "no answer within {ms} ms"),
            DialError::Os(e) => e,
        };
        match e.kind() {
            std::io::ErrorKind::ConnectionRefused => write!(f, "refused")?,
            kind => write!(f, "{kind}")?,
        }
        match e.raw_os_error() {
            Some(n) => write!(f, ", os error {n}, after {ms} ms"),
            // Such as a name that cannot be looked up.
            None => write!(f, ", {e}, after {ms} ms"),
        }
    }
}

/// Waits for `connect` up to `limit`. A test does not throw away an attempt that took longer: only that
/// one can tell whether it would have come through, and when.
///
/// 最多等 `connect` `limit` 时间：成功立即返回流；失败或超时返回带 `took`（实际耗时）与原因（OS 错误或
/// `TimedOut`）的 `DialFailed`。函数返回时超时的 `connect` future 随之析构取消，不在后台留着继续连。
async fn dial_forward(
    connect: impl std::future::Future<Output = std::io::Result<TcpStream>> + Send + 'static,
    limit: Duration,
) -> Result<TcpStream, DialFailed> {
    let start = time::Instant::now();
    let mut connect = Box::pin(connect);
    let why = match time::timeout(limit, &mut connect).await {
        Ok(Ok(sock)) => return Ok(sock),
        Ok(Err(e)) => DialError::Os(e),
        Err(_) => DialError::TimedOut,
    };
    Err(DialFailed {
        took: start.elapsed(),
        #[cfg(test)]
        later: matches!(why, DialError::TimedOut).then(|| {
            tokio::spawn(async move {
                let end = time::timeout(Duration::from_secs(10), connect).await;
                let ms = start.elapsed().as_millis();
                match end {
                    Ok(Ok(sock)) => match sock.local_addr() {
                        Ok(a) => {
                            format!("connected {ms} ms after it began, from port {}", a.port())
                        }
                        Err(e) => {
                            format!("connected {ms} ms after it began, from a port unknown: {e}")
                        }
                    },
                    Ok(Err(e)) => format!("failed {ms} ms after it began: {e}"),
                    Err(_) => format!("still no answer {ms} ms after it began"),
                }
            })
        }),
        why,
    })
}

/// The stream of a connection that is over, while the controller reads why. It has no part in the
/// session any more: what still arrives is thrown away.
///
/// 已结束的连接留下的流，等控制端读到原因。它与会话再无关系，还收到的内容一律丢弃。
#[must_use]
pub(crate) struct LastWords {
    stream: super::Stream,
    tunnel_rest: Option<LastPart>,
    #[cfg(target_os = "macos")]
    reason: Option<String>,
    authorized: bool,
    ip: IpAddr,
    _waiting: Waiting,
}

/// Counts what a controller still has to get: the [`LastWords`] there are, and the sessions over KCP
/// from the beginning until their endpoint has delivered everything, which comes after those.
///
/// 控制端还没收完的数量：现有的 [`LastWords`]，以及 KCP 上的会话（从开始一直计到端点送达全部内容，这在
/// [`LastWords`] 之后）。
pub(crate) struct Waiting;

static WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Waiting {
    pub(crate) fn new() -> Self {
        WAITING.fetch_add(1, Ordering::SeqCst);
        Self
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn count() -> usize {
        WAITING.load(Ordering::SeqCst)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.fetch_sub(1, Ordering::SeqCst);
    }
}

impl LastWords {
    /// What is left is the end of a tunnel, and no message.
    #[cfg(target_os = "macos")]
    pub(crate) fn is_tunnel(&self) -> bool {
        self.tunnel_rest.is_some()
    }

    /// Why the session ended, if the controller is being told.
    #[cfg(target_os = "macos")]
    pub(crate) fn reason(&self) -> Option<String> {
        self.reason.clone()
    }

    const LIMIT: Duration = Duration::from_secs(4);
    const LIMIT_UNAUTHORIZED: Duration = Duration::from_secs(1);
    /// So many connections that never logged in may wait at a time; the others just close.
    const MAX_UNAUTHORIZED: usize = 32;
    /// And so many of them from one address, so that one source cannot keep the reason from others.
    const MAX_UNAUTHORIZED_PER_IP: usize = 4;

    /// At most a second longer than the limit, see `Stream::last_words`.
    ///
    /// Connections that never logged in get less time, and their number is limited, in all and for
    /// each address; they cannot fill this device up.
    ///
    /// 最多比时限多一秒，见 `Stream::last_words`。未登录的连接时限短，同时等待的总数和每个地址的数量
    /// 都有上限，不能用来占满本机。
    ///
    /// A tunnel may take longer, see `LastPart`.
    pub(crate) async fn finish(self) {
        let limit = Self::limit(self.authorized);
        self.finish_within(limit).await;
    }

    fn limit(authorized: bool) -> Duration {
        if authorized {
            Self::LIMIT
        } else {
            Self::LIMIT_UNAUTHORIZED
        }
    }

    /// Sends the last words of the stream within `limit` before dropping it.
    ///
    /// 在 `limit` 内把流的收尾数据发完再关闭。有 `tunnel_rest`（转交后的隧道尾段）时交 `LastPart::finish`
    /// 按隧道收尾规则处理（占用 `qrd_kept` 名额而非下面的 `UNAUTHORIZED`）；否则未授权连接受 `UNAUTHORIZED`
    /// 全局名额与单 IP（IPv6 按 /64 归并）名额限制，拿不到名额时直接返回、不再等收尾写入，防未授权连接
    /// 用慢读拖住关闭流程耗尽任务。
    async fn finish_within(self, limit: Duration) {
        if let Some(last) = self.tunnel_rest {
            return last.finish(self.stream).await;
        }
        static UNAUTHORIZED: Slots = Slots::new(
            LastWords::MAX_UNAUTHORIZED,
            LastWords::MAX_UNAUTHORIZED_PER_IP,
        );
        let _slot = if self.authorized {
            None
        } else {
            let Some(slot) = UNAUTHORIZED.take(self.ip) else {
                return;
            };
            Some(slot)
        };
        self.stream.last_words(limit).await;
    }
}

/// A fixed number of places, and fewer for any one address. A place is free again when its
/// [`Slot`] is dropped, which also happens when the waiting task is cancelled or panics.
///
/// 固定数量的名额，单个地址能占的更少。[`Slot`] 被丢弃时名额即释放，等待的任务被取消或崩溃时也一样。
struct Slots {
    max: usize,
    max_per_ip: usize,
    /// One entry for each place taken.
    taken: std::sync::Mutex<Vec<IpAddr>>,
}

struct Slot<'a> {
    slots: &'a Slots,
    source: IpAddr,
}

impl Slots {
    const fn new(max: usize, max_per_ip: usize) -> Self {
        Self {
            max,
            max_per_ip,
            taken: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Who an address stands for. One host has a whole IPv6 /64 to choose from.
    ///
    /// 地址代表的来源。一台主机可以任意使用整个 IPv6 /64。
    fn source(ip: IpAddr) -> IpAddr {
        match ip.to_canonical() {
            IpAddr::V6(ip) => Ipv6Addr::from(u128::from(ip) >> 64 << 64).into(),
            v4 => v4,
        }
    }

    fn taken(&self) -> std::sync::MutexGuard<'_, Vec<IpAddr>> {
        // The list is whole between any two statements, so a panic elsewhere does not matter.
        self.taken.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take(&self, ip: IpAddr) -> Option<Slot<'_>> {
        let source = Self::source(ip);
        let mut taken = self.taken();
        let same = taken.iter().filter(|s| **s == source).count();
        if taken.len() >= self.max || same >= self.max_per_ip {
            return None;
        }
        taken.push(source);
        Some(Slot {
            slots: self,
            source,
        })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut taken = self.slots.taken();
        if let Some(i) = taken.iter().position(|s| *s == self.source) {
            taken.swap_remove(i);
        }
    }
}

impl Connection {
    /// Runs one session from its first byte to its end. The caller has finished the key
    /// handshake and set the frame limit; `meta` carries what only the server, the LAN
    /// handshake or the broker may claim, never anything the controller said.
    ///
    /// 一条会话从头到尾都在这里。调用者已完成密钥握手并设好帧长上限；`meta` 只装服务端、局域网
    /// 握手或会话代理给出的结论，绝不能放入控制端自报的内容。
    pub async fn start(
        addr: SocketAddr,
        stream: super::Stream,
        id: i32,
        server: super::ServerPtrWeak,
        meta: super::ConnectionMeta,
    ) {
        if let Some(rest) = Self::run(addr, stream, id, server, meta).await {
            rest.finish().await;
        }
    }

    /// [`Self::start`] up to the end of the session: when this returns, its permissions, input,
    /// screen, wake lock and entry in the list are gone. What is left is the stream, if the
    /// controller still has to read why it ended; the caller must call [`LastWords::finish`], and
    /// keep what the stream lives on (a KCP endpoint) until then.
    ///
    /// [`Self::start`] 中到会话结束为止的部分：返回时，权限、输入、画面、唤醒和连接列表里的条目都已
    /// 释放。若控制端还要读到结束原因，剩下的只有流；调用者必须再调用 [`LastWords::finish`]，在那之
    /// 前保留流所依赖的对象（KCP 端点）。
    pub(crate) async fn run(
        addr: SocketAddr,
        stream: super::Stream,
        id: i32,
        server: super::ServerPtrWeak,
        meta: super::ConnectionMeta,
    ) -> Option<LastWords> {
        let hurry = Hurry::default();
        let ends = || QRD_ENDS.lock().unwrap_or_else(|e| e.into_inner());
        ends().push((id, hurry.clone(), None));
        let _gone = crate::SimpleCallOnReturn {
            b: true,
            f: Box::new(move || ends().retain(|e| e.0 != id)),
        };
        hurry
            .scope(Self::run_session(addr, stream, id, server, meta))
            .await
    }

    async fn run_session(
        addr: SocketAddr,
        stream: super::Stream,
        id: i32,
        server: super::ServerPtrWeak,
        meta: super::ConnectionMeta,
    ) -> Option<LastWords> {
        let super::ConnectionMeta {
            control_permissions,
            controlled_context,
            same_account,
            qrd_requester,
            qrd_routed_peer,
            qrd_lan_bind,
            qrd_broker_resume,
            qrd_web,
        } = meta;
        if let Some(p) = qrd_routed_peer {
            crate::qrd_candidates::track_routed(id, p);
        }
        // Android is not supported yet, so we always set control_permissions to None.
        #[cfg(target_os = "android")]
        let control_permissions = None;
        // Asks for the version now, so that it is there after the login.
        #[cfg(target_os = "linux")]
        scrap::wayland::mutter_cursor::desktop_version();
        let _raii_id = raii::ConnectionID::new(id);
        let _raii_control_permissions_id =
            raii::ControlPermissionsID::new(id, &control_permissions);
        let salt = Config::get_effective_permanent_password_salt();
        let mut stream = stream;
        let tunnel_end = match stream.can_say_end() {
            true => CAP_TUNNEL_END,
            false => 0,
        };
        let hash = Hash {
            salt,
            challenge: Config::get_auto_password(6),
            // Doc 30 (b50): the encrypted LAN port binds the login proof.
            qrd_lan_bind: qrd_lan_bind.is_some(),
            // Doc 72 §7.4: a controller asks for a restart only where it sees this.
            // 控制端看到这一位才会发重启请求。
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_caps: crate::qrd_power::CAP_POWER | tunnel_end,
            #[cfg(any(target_os = "android", target_os = "ios"))]
            qrd_caps: tunnel_end,
            ..Default::default()
        };
        let (tx_from_cm_holder, mut rx_from_cm) = mpsc::unbounded_channel::<ipc::Data>();
        // holding tx_from_cm_holder to avoid cpu burning of rx_from_cm.recv when all sender closed
        let tx_from_cm = tx_from_cm_holder.clone();
        #[cfg(test)]
        qrd_tunnel_login_tests::note_window(id, &tx_from_cm);
        let (tx_to_cm, rx_to_cm) = mpsc::unbounded_channel::<ipc::Data>();
        let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Arc<Message>)>();
        let (tx_video, mut rx_video) = mpsc::unbounded_channel::<(Instant, Arc<Message>)>();
        let (tx_input, _rx_input) = std_mpsc::channel();
        let (tx_from_authed, mut rx_from_authed) = mpsc::unbounded_channel::<ipc::Data>();
        let mut hbbs_rx = crate::hbbs_http::sync::signal_receiver();
        let mut end_all = QRD_END_ALL.subscribe();
        // The message may have gone out before this line.
        let mut ended = qrd_ended_with_all(id);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let (tx_cm_stream_ready, _rx_cm_stream_ready) = mpsc::channel(1);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let (_tx_desktop_ready, rx_desktop_ready) = mpsc::channel(1);
        #[cfg(target_os = "linux")]
        let linux_headless_handle =
            LinuxHeadlessHandle::new(_rx_cm_stream_ready, _tx_desktop_ready);

        let (tx_post_seq, rx_post_seq) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            Self::post_seq_loop(rx_post_seq).await;
        });

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let tx_cloned = tx.clone();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let (qrd_os_password, mut rx_os_password) = qrd_os_password::OsPassword::new();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let (_tx_os_password, mut rx_os_password) = mpsc::unbounded_channel::<()>();
        let mut conn = Self {
            inner: ConnInner {
                id,
                tx: Some(tx),
                tx_video: Some(tx_video),
            },
            require_2fa: crate::auth_2fa::get_2fa(None),
            awaiting_2fa: false,
            // Defer display enumeration until login succeeds. Monitor login replaces this
            // with the primary index returned with the refreshed display snapshot.
            display_idx: 0,
            stream,
            server,
            hash,
            qrd_lan_bind,
            read_jobs: Vec::new(),
            timer: crate::rustdesk_interval(time::interval(SEC30)),
            file_timer: crate::rustdesk_interval(time::interval(SEC30)),
            file_transfer: None,
            view_camera: false,
            terminal: false,
            port_forward_socket: None,
            port_forward_address: "".to_owned(),
            tx_to_cm,
            authorized: false,
            keyboard: Self::permission(keys::OPTION_ENABLE_KEYBOARD, &control_permissions),
            clipboard: Self::permission(keys::OPTION_ENABLE_CLIPBOARD, &control_permissions),
            audio: Self::permission(keys::OPTION_ENABLE_AUDIO, &control_permissions),
            // to-do: make sure is the option correct here
            file: Self::permission(keys::OPTION_ENABLE_FILE_TRANSFER, &control_permissions),
            restart: Self::permission(keys::OPTION_ENABLE_REMOTE_RESTART, &control_permissions),
            recording: Self::permission(keys::OPTION_ENABLE_RECORD_SESSION, &control_permissions),
            block_input: Self::permission(keys::OPTION_ENABLE_BLOCK_INPUT, &control_permissions),
            privacy_mode: Self::permission(keys::OPTION_ENABLE_PRIVACY_MODE, &control_permissions),
            control_permissions,
            last_test_delay: None,
            network_delay: 0,
            lock_after_session_end: false,
            show_remote_cursor: false,
            follow_remote_cursor: false,
            follow_remote_window: false,
            multi_ui_session: false,
            qrd_paused: false,
            qrd_option_updates: 0,
            ip: "".to_owned(),
            disable_audio: false,
            #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
            enable_file_transfer: false,
            disable_clipboard: false,
            disable_keyboard: false,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            show_my_cursor: false,
            tx_input,
            video_ack_required: false,
            server_audit_conn: "".to_owned(),
            server_audit_file: "".to_owned(),
            controlled_context,
            same_account,
            qrd_requester,
            qrd_broker_resume,
            qrd_web,
            qrd_web_ok: false,
            qrd_web_logins: 0,
            qrd_web_refused: 0,
            qrd_web_asked: false,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_web_lock: Default::default(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_lock_requests: Default::default(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_files_requests: Default::default(),
            qrd_files_offered: false,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_screen: None,
            qrd_files: None,
            qrd_power: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_audit: Default::default(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_opened: Instant::now(),
            lr: Default::default(),
            peer_argb: 0u32,
            session_last_recv_time: None,
            chat_unanswered: false,
            file_transferred: false,
            #[cfg(windows)]
            portable: Default::default(),
            from_switch: false,
            qrd_prompted_kind: None,
            audio_sender: None,
            voice_call_request_timestamp: None,
            voice_calling: false,
            options_in_login: None,
            #[cfg(target_os = "android")]
            pressed_modifiers: Default::default(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_held: crate::qrd_held::HeldGuard::new(
                id,
                Config::get_option(crate::qrd_held::OPT_HELD_GUARD) != "N",
            ),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_os_password,
            #[cfg(target_os = "linux")]
            linux_headless_handle,
            closed: false,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_show_cm_at: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            start_cm_ipc_para: Some(StartCmIpcPara {
                rx_to_cm,
                tx_from_cm,
                rx_desktop_ready,
                tx_cm_stream_ready,
            }),
            auto_disconnect_timer: None,
            authed_conn_id: None,
            file_remove_log_control: FileRemoveLogControl::new(id),
            last_supported_encoding: None,
            services_subed: false,
            delayed_read_dir: None,
            #[cfg(target_os = "macos")]
            retina: Retina::default(),
            tx_from_authed,
            printer_data: Vec::new(),
            tx_post_seq,
            cm_read_job_ids: HashSet::new(),
            qrd_file_queue: Default::default(),
            qrd_file_pass: None,
            terminal_service_id: "".to_owned(),
            terminal_persistent: false,
            scope_violation_messages: HashSet::new(),
            qrd_early_messages: HashSet::new(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            terminal_user_token: None,
            terminal_generic_service: None,
            conn_audit_primary_auth: ConnAuditPrimaryAuth::None,
            conn_audit_two_factor: ConnAuditTwoFactor::None,
            qrd_agent: false,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_buttons: 0,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_agent_host: None,
            last_words: false,
            #[cfg(target_os = "macos")]
            last_reason: None,
            tunnel_rest: None,
            qrd_activity: Default::default(),
        };
        // A real login opens a window and captures the screen, not for a test.
        #[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
        if qrd_last_words_tests::is_logged_in(id) {
            conn.authorized = true;
        }
        conn.qrd_limit_web();
        let addr = hbb_common::try_into_v4(addr);
        if !conn.on_open(addr).await {
            conn.closed = true;
            // QRD (doc 29 P3-E): the routed-session mark set above would
            // otherwise stay behind for this connection id.
            crate::qrd_candidates::untrack_routed(id);
            return conn.take_last_words(addr.ip());
        }
        #[cfg(target_os = "android")]
        start_channel(rx_to_cm, tx_from_cm);
        #[cfg(target_os = "android")]
        conn.send_permission(Permission::Keyboard, conn.keyboard)
            .await;
        #[cfg(not(target_os = "android"))]
        if !conn.keyboard {
            conn.send_permission(Permission::Keyboard, false).await;
        }
        if !conn.clipboard {
            conn.send_permission(Permission::Clipboard, false).await;
        }
        if !conn.audio {
            conn.send_permission(Permission::Audio, false).await;
        }
        if !conn.file {
            conn.send_permission(Permission::File, false).await;
        }
        if !conn.restart {
            conn.send_permission(Permission::Restart, false).await;
        }
        if !conn.recording {
            conn.send_permission(Permission::Recording, false).await;
        }
        if !conn.block_input {
            conn.send_permission(Permission::BlockInput, false).await;
        }
        if !conn.privacy_mode {
            conn.send_permission(Permission::PrivacyMode, false).await;
        }
        let mut test_delay_timer =
            crate::rustdesk_interval(time::interval_at(Instant::now(), TEST_DELAY_TIMEOUT));
        let started = Instant::now();
        let mut last_recv_time = started;
        let mut heard = crate::qrd_heard::Heard::default();

        conn.qrd_set_send_timeout();

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let over = Hurry::current().unwrap_or_default();
            std::thread::spawn(move || Self::handle_input(_rx_input, tx_cloned, id, over));
        }
        let mut second_timer = crate::rustdesk_interval(time::interval(Duration::from_secs(1)));
        let mut held_timer = crate::rustdesk_interval(time::interval(crate::qrd_held::TICK));

        #[cfg(feature = "unix-file-copy-paste")]
        let rx_clip_holder;
        let mut rx_clip;
        let _tx_clip: mpsc::UnboundedSender<i32>;
        #[cfg(feature = "unix-file-copy-paste")]
        {
            rx_clip_holder = (
                clipboard::get_rx_cliprdr_server(id),
                crate::SimpleCallOnReturn {
                    b: true,
                    f: Box::new(move || {
                        clipboard::remove_channel_by_conn_id(id);
                    }),
                },
            );
            rx_clip = rx_clip_holder.0.lock().await;
        }
        #[cfg(not(feature = "unix-file-copy-paste"))]
        {
            (_tx_clip, rx_clip) = mpsc::unbounded_channel::<i32>();
        }

        loop {
            tokio::select! {
                // biased; // video has higher priority // causing test_delay_timer failed while transferring big file

                Some(data) = rx_from_cm.recv() => {
                    let Some(data) = conn.qrd_queue_file_data(data) else {
                        continue;
                    };
                    match data {
                        // "Accept" was clicked at this computer. The person here vouches for
                        // the controller, so 2FA is dropped too.
                        // 有人在本机点了“接受”。由他为控制端担保，因此也不再要 2FA。
                        ipc::Data::Authorize => {
                            // Doc 72 §7.4: nobody was asked, and it must never become a session.
                            // 没有询问过任何人，也绝不能变成会话。
                            if conn.qrd_power.is_some() {
                                continue;
                            }
                            // There is no prompt before the page has signed; see `qrd_web_login`.
                            // 网页签名之前不会有提示，见 `qrd_web_login`。
                            if conn.qrd_web.is_some() && !conn.qrd_web_ok {
                                log::warn!("#{id} accepted before the browser logged in; ignored");
                                continue;
                            }
                            conn.set_conn_audit_primary_auth(ConnAuditPrimaryAuth::Click);
                            conn.require_2fa.take();
                            if !conn.send_logon_response_and_keep_alive().await {
                                break;
                            }
                            if conn.port_forward_socket.is_some() {
                                break;
                            }
                        }
                        ipc::Data::Close => {
                            conn.chat_unanswered = false; // seen
                            conn.file_transferred = false; //seen
                            #[cfg(not(any(target_os = "android", target_os = "ios")))]
                            conn.qrd_files_revoke();
                            conn.send_close_reason_no_retry("").await;
                            conn.on_close("connection manager", true).await;
                            break;
                        }
                        ipc::Data::CmErr(e) => {
                            if e != "expected" {
                                // cm closed before connection
                                conn.on_close(&format!("connection manager error: {}", e), false).await;
                                break;
                            }
                        }
                        ipc::Data::ChatMessage{text} => {
                            let mut misc = Misc::new();
                            misc.set_chat_message(ChatMessage {
                                text,
                                ..Default::default()
                            });
                            let mut msg_out = Message::new();
                            msg_out.set_misc(misc);
                            conn.send(msg_out).await;
                            conn.chat_unanswered = false;
                        }
                        // The host turns the privacy
                        // screen on or off itself, from the prompt window. Not
                        // a permission: the controller is told the new state
                        // the same way as when it toggled privacy itself.
                        ipc::Data::SwitchPermission{name, enabled} if name == "qrd_privacy" => {
                            log::info!("privacy screen from the host prompt window: {}", enabled);
                            let key = privacy_mode::DEFAULT_PRIVACY_MODE_IMPL.to_owned();
                            if enabled {
                                let allowed = conn.privacy_mode;
                                conn.privacy_mode = true;
                                conn.turn_on_privacy(key).await;
                                conn.privacy_mode = allowed;
                            } else {
                                conn.turn_off_privacy(key).await;
                            }
                        }
                        // The window may take from a browser session and give back, not add.
                        // 连接窗口对浏览器会话只能收回和还回权限，不能增加。
                        ipc::Data::SwitchPermission{name, enabled}
                            if enabled && conn.qrd_web.is_some() && !conn.qrd_web_may_give(&name) =>
                        {
                            log::info!("permission {name} not given to a browser session");
                            conn.send_to_cm(ipc::Data::SwitchPermission { name, enabled: false });
                        }
                        ipc::Data::SwitchPermission{name, enabled} => {
                            log::info!("Change permission {} -> {}", name, enabled);
                            conn.qrd_post_perm_change(&name, enabled);
                            if &name == "keyboard" {
                                conn.keyboard = enabled;
                                conn.send_permission(Permission::Keyboard, enabled).await;
                                if let Some(s) = conn.server.upgrade() {
                                    s.write().unwrap().subscribe(
                                        super::clipboard_service::NAME,
                                        conn.inner.clone(), conn.can_sub_clipboard_service());
                                    #[cfg(feature = "unix-file-copy-paste")]
                                    s.write().unwrap().subscribe(
                                        super::clipboard_service::FILE_NAME,
                                        conn.inner.clone(),
                                        conn.can_sub_file_clipboard_service(),
                                    );
                                    s.write().unwrap().subscribe(
                                        NAME_CURSOR,
                                        conn.inner.clone(), enabled || conn.show_remote_cursor);
                                }
                            } else if &name == "clipboard" {
                                conn.clipboard = enabled;
                                conn.send_permission(Permission::Clipboard, enabled).await;
                                if let Some(s) = conn.server.upgrade() {
                                    s.write().unwrap().subscribe(
                                        super::clipboard_service::NAME,
                                        conn.inner.clone(), conn.can_sub_clipboard_service());
                                }
                            } else if &name == "audio" {
                                conn.audio = enabled;
                                conn.send_permission(Permission::Audio, enabled).await;
                                if conn.authorized {
                                    if let Some(s) = conn.server.upgrade() {
                                        if conn.is_authed_view_camera_conn() {
                                            if conn.voice_calling || !conn.audio_enabled() {
                                                s.write().unwrap().subscribe(
                                                    super::audio_service::NAME,
                                                    conn.inner.clone(), conn.audio_enabled());
                                            }
                                        } else {
                                            s.write().unwrap().subscribe(
                                                super::audio_service::NAME,
                                                conn.inner.clone(), conn.audio_enabled());
                                        }
                                    }
                                }
                            } else if &name == "file" {
                                conn.file = enabled;
                                conn.send_permission(Permission::File, enabled).await;
                                #[cfg(feature = "unix-file-copy-paste")]
                                if !enabled {
                                    conn.try_empty_file_clipboard();
                                }
                                #[cfg(feature = "unix-file-copy-paste")]
                                if let Some(s) = conn.server.upgrade() {
                                    s.write().unwrap().subscribe(
                                        super::clipboard_service::FILE_NAME,
                                        conn.inner.clone(),
                                        conn.can_sub_file_clipboard_service(),
                                    );
                                }
                            } else if &name == "restart" {
                                conn.restart = enabled;
                                conn.send_permission(Permission::Restart, enabled).await;
                            } else if &name == "recording" {
                                conn.recording = enabled;
                                conn.send_permission(Permission::Recording, enabled).await;
                            } else if &name == "block_input" {
                                conn.block_input = enabled;
                                conn.send_permission(Permission::BlockInput, enabled).await;
                            } else if &name == "privacy_mode" {
                                // Keep permission state and runtime state consistent:
                                // when revoking the permission, try to leave privacy mode first.
                                // Otherwise we could end up in an inconsistent state where
                                // permission looks disabled while privacy mode is still active.
                                if !enabled && privacy_mode::is_in_privacy_mode() {
                                    if let Some(conn_id) = privacy_mode::get_privacy_mode_conn_id() {
                                        if conn_id == conn.inner.id() {
                                            let impl_key =
                                                privacy_mode::get_cur_impl_key().unwrap_or_default();
                                            let turn_off_res =
                                                privacy_mode::turn_off_privacy(conn_id, None);
                                            match turn_off_res {
                                                Some(Ok(_)) => {
                                                    let msg_out = crate::common::make_privacy_mode_msg(
                                                        back_notification::PrivacyModeState::PrvOffByPeer,
                                                        impl_key.clone(),
                                                    );
                                                    conn.send(msg_out).await;
                                                }
                                                _ => {
                                                    let msg_out = Self::turn_off_privacy_result_to_msg(
                                                        turn_off_res,
                                                        impl_key,
                                                    );
                                                    conn.send(msg_out).await;
                                                    // Turn-off failed, so revert CM's optimistic toggle
                                                    // and keep the previous permission value.
                                                    conn.send_to_cm(ipc::Data::SwitchPermission {
                                                        name: "privacy_mode".to_owned(),
                                                        enabled: conn.privacy_mode,
                                                    });
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                                conn.privacy_mode = enabled;
                                conn.send_permission(Permission::PrivacyMode, enabled).await;
                            }
                            #[cfg(not(any(target_os = "android", target_os = "ios")))]
                            if name == qrd_web_transfer::PERMISSION {
                                conn.qrd_files_permit(enabled);
                            } else {
                                if name == "keyboard" && !enabled {
                                    conn.qrd_files_keyboard_taken();
                                }
                                conn.qrd_files_sync();
                            }
                        }
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        ipc::Data::QrdWebFs { head, data, .. } => {
                            let m = crate::qrd_web_files::from_ipc(&head, data);
                            if !conn.qrd_files_from_manager(m).await {
                                break;
                            }
                        }
                        ipc::Data::RawMessage(bytes) => {
                            allow_err!(conn.qrd_send(Outgoing::Raw(bytes)).await);
                        }
                        #[cfg(target_os = "windows")]
                        ipc::Data::ClipboardFile(clip) => {
                            if !conn.is_remote() {
                                continue;
                            }
                            match clip {
                                clipboard::ClipboardFile::Files { files } => {
                                    let files = files.into_iter().map(|(f, s)| {
                                        (f, s as i64)
                                    }).collect::<Vec<_>>();
                                    conn.post_file_audit(
                                        FileAuditType::RemoteSend,
                                        "",
                                        files,
                                        json!({}),
                                    );
                                }
                                _ => {
                                    if let clipboard::ClipboardFile::FormatList { .. } = &clip {
                                        crate::clipboard::WRITE_GATE.copied_here();
                                    }
                                    conn.send(clip_2_msg(clip)).await;
                                }
                            }
                        }
                        ipc::Data::PrivacyModeState((_, state, impl_key)) => {
                            let msg_out = match state {
                                privacy_mode::PrivacyModeState::OffSucceeded => {
                                    crate::common::make_privacy_mode_msg(
                                        back_notification::PrivacyModeState::PrvOffSucceeded,
                                        impl_key,
                                    )
                                }
                                privacy_mode::PrivacyModeState::OffByPeer => {
                                    crate::common::make_privacy_mode_msg(
                                        back_notification::PrivacyModeState::PrvOffByPeer,
                                        impl_key,
                                    )
                                }
                                privacy_mode::PrivacyModeState::OffUnknown => {
                                     crate::common::make_privacy_mode_msg(
                                        back_notification::PrivacyModeState::PrvOffUnknown,
                                        impl_key,
                                    )
                                }
                            };
                            conn.send(msg_out).await;
                        }
                        #[cfg(windows)]
                        ipc::Data::DataPortableService(ipc::DataPortableService::RequestStart) => {
                            if let Err(e) = portable_client::start_portable_service(portable_client::StartPara::Direct) {
                                log::error!("Failed to start portable service from cm: {:?}", e);
                            }
                        }
                        #[cfg(feature = "flutter")]
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        ipc::Data::SwitchSidesBack => {
                            let mut misc = Misc::new();
                            misc.set_switch_back(SwitchBack::default());
                            let mut msg = Message::new();
                            msg.set_misc(misc);
                            conn.send(msg).await;
                        }
                        ipc::Data::VoiceCallResponse(accepted) => {
                            conn.handle_voice_call(accepted).await;
                        }
                        ipc::Data::CloseVoiceCall(_reason) => {
                            log::debug!("Close the voice call from the ipc.");
                            conn.close_voice_call().await;
                            // Notify the peer that we closed the voice call.
                            let msg = new_voice_call_request(false);
                            conn.send(msg).await;
                        }
                        ipc::Data::AllFilesResult { id, conn_id, path, result } => {
                            if conn_id == conn.inner.id() {
                                conn.handle_all_files_result(id, path, result).await;
                            }
                        }
                        _ => {}
                    }
                },
                res = heard.next(&mut conn.stream) => {
                    if let Some(res) = res {
                        match res {
                            Err(err) => {
                                conn.on_lost(&err.to_string(), true).await;
                                break;
                            },
                            Ok(bytes) => {
                                if let Some(end) = qrd_over(id) {
                                    conn.qrd_ended_from_here(end).await;
                                    break;
                                }
                                #[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
                                qrd_tunnel_login_tests::note_message(id);
                                last_recv_time = Instant::now();
                                // It goes on after a login error.
                                conn.last_words = false;
                                conn.session_last_recv_time.as_mut().map(|t| *t.lock().unwrap() = Instant::now());
                                if let Ok(msg_in) = Message::parse_from_bytes(&bytes) {
                                    if !conn.on_message(msg_in).await {
                                        break;
                                    }
                                    if conn.port_forward_socket.is_some() && conn.authorized {
                                        log::info!("Port forward, last_test_delay is none: {}", conn.last_test_delay.is_none());
                                        // Avoid TestDelay reply injection into rdp data stream
                                        if conn.last_test_delay.is_none() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        conn.on_lost("Reset by the peer", true).await;
                        break;
                    }
                },
                _ = conn.file_timer.tick() => {
                    conn.qrd_file_queue.go();
                    if !conn.qrd_file_queue.is_empty() {
                        // The branch below sends it. A job of the other kind (a printout) goes on after it.
                        if conn.read_jobs.is_empty() {
                            conn.file_timer = crate::rustdesk_interval(time::interval_at(Instant::now() + SEC30, SEC30));
                        }
                    } else if !conn.read_jobs.is_empty() {
                        let Some(most) = conn.qrd_file_turn() else {
                            continue;
                        };
                        conn.send_to_cm(ipc::Data::FileTransferLog(("transfer".to_string(), fs::serialize_transfer_jobs(&conn.read_jobs))));
                        match fs::handle_read_jobs_at_most(&mut conn.read_jobs, &mut conn.stream, most).await {
                            Ok((log, sent, waited)) => {
                                conn.qrd_file_sent(sent);
                                conn.qrd_file_waited(waited);
                                if !log.is_empty() {
                                    conn.send_to_cm(ipc::Data::FileTransferLog(("transfer".to_string(), log)));
                                }
                            }
                            Err(err) =>  {
                                conn.on_lost(&err.to_string(), false).await;
                                break;
                            }
                        }
                    } else {
                        // The next file may follow at once; what is known of the network still holds.
                        let keep = conn.qrd_file_pass.as_ref().and_then(|p| p.keep_for());
                        if keep.is_none() {
                            conn.qrd_file_pass = None;
                        }
                        conn.file_timer = crate::rustdesk_interval(time::interval_at(Instant::now() + keep.unwrap_or(SEC30), SEC30));
                    }
                }
                _ = std::future::ready(()), if conn.qrd_file_queue.ready(!rx_from_cm.is_empty()) => {
                    conn.qrd_send_queued_file_data().await;
                }
                Ok(end) = async {
                    match ended.take() {
                        Some(end) => Ok(end),
                        None => end_all.recv().await,
                    }
                } => {
                    // Somebody may have ended this one a moment before: that must not make its
                    // controller come back.
                    // 可能刚有人断开了这一个连接：不能因此让它的控制端又连回来。
                    conn.qrd_ended_from_here(qrd_end_of(id).unwrap_or(end)).await;
                    break;
                }
                Ok(conns) = hbbs_rx.recv() => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_files_console(&conns);
                    if conns.contains(&id) {
                        // legacy 1.6.0: also the "Disconnect" button of the access records page
                        // (QRDeskServer /api/qrd/disconnect).
                        conn.post_alarm_audit_raw(QRD_ALARM_REMOTE_DISCONNECT, json!({ "ip": conn.ip.clone() }));
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        conn.qrd_files_revoke();
                        conn.send_close_reason_no_retry("Closed manually by web console").await;
                        conn.on_close("web console", true).await;
                        break;
                    }
                }
                Some((instant, value)) = rx_video.recv() => {
                    if !conn.video_ack_required {
                        if let Some(message::Union::VideoFrame(vf)) = &value.union {
                            video_service::notify_video_frame_fetched(vf.display as usize, id, Some(instant.into()));
                        }
                    }
                    if let Err(err) = conn.qrd_send(Outgoing::Message(&value)).await {
                        conn.on_lost(&err.to_string(), false).await;
                        break;
                    }
                },
                Some((instant, value)) = rx.recv() => {
                    let latency = instant.elapsed().as_millis() as i64;
                    #[allow(unused_mut)]
                    let mut msg = value;

                    if latency > 1000 {
                        match &msg.union {
                            Some(message::Union::AudioFrame(_)) => {
                                // log::info!("audio frame latency {}", instant.elapsed().as_secs_f32());
                                continue;
                            }
                            _ => {}
                        }
                    }
                    match &msg.union {
                        Some(message::Union::Misc(m)) => {
                            match &m.union {
                                Some(misc::Union::StopService(_)) => {
                                    conn.send_close_reason_no_retry("").await;
                                    conn.on_close("stop service", false).await;
                                    break;
                                }
                                _ => {},
                            }
                        }
                        Some(message::Union::PeerInfo(pi)) => {
                            conn.refresh_video_display(None);
                            #[cfg(target_os = "macos")]
                            conn.retina.set_displays(&pi.displays);
                            if conn.qrd_web.is_some() {
                                let mut pi = pi.clone();
                                crate::qrd_web_host::trim_peer_info(&mut pi);
                                let mut trimmed = Message::new();
                                trimmed.set_peer_info(pi);
                                msg = Arc::new(trimmed);
                            }
                        }
                        Some(message::Union::CursorPosition(pos)) => {
                            #[cfg(not(any(target_os = "android", target_os = "ios")))]
                            {
                                if conn.follow_remote_cursor {
                                    conn.handle_cursor_switch_display(pos.clone()).await;
                                }
                            }
                            #[cfg(target_os = "macos")]
                            if let Some(new_msg) = conn.retina.on_cursor_pos(&pos, conn.display_idx) {
                                msg = Arc::new(new_msg);
                            }
                        }
                        Some(message::Union::MultiClipboards(all)) if conn.qrd_web.is_some() => {
                            let Some(text) = crate::qrd_web_host::text_only(all) else {
                                continue;
                            };
                            msg = Arc::new(text);
                        }
                        Some(message::Union::MultiClipboards(_multi_clipboards)) => {
                            #[cfg(not(target_os = "ios"))]
                            if let Some(msg_out) = crate::clipboard::get_msg_if_not_support_multi_clip(&conn.lr.version, &conn.lr.my_platform, _multi_clipboards) {
                                if let Err(err) = conn.qrd_send(Outgoing::Message(&msg_out)).await {
                                    conn.on_lost(&err.to_string(), false).await;
                                    break;
                                }
                                continue;
                            }
                        }
                        _ => {}
                    }

                    let msg: &Message = &msg;
                    if let Err(err) = conn.qrd_send(Outgoing::Message(msg)).await {
                        conn.on_lost(&err.to_string(), false).await;
                        break;
                    }
                },
                Some(data) = rx_from_authed.recv() => {
                    match data {
                        #[cfg(all(target_os = "windows", feature = "flutter"))]
                        ipc::Data::PrinterData(data) => {
                            if Self::permission(keys::OPTION_ENABLE_REMOTE_PRINTER, &conn.control_permissions) {
                                conn.send_printer_request(data).await;
                            } else {
                                conn.send_remote_printing_disallowed().await;
                            }
                        }
                        _ => {}
                    }
                }
                _event = qrd_web_transfer::event(&mut conn.qrd_files) => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if !conn.qrd_files_event(_event).await {
                        break;
                    }
                }
                _state = qrd_power_login::event(&mut conn.qrd_power), if conn.qrd_power.is_some() => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_power_event(_state).await;
                }
                Some(_seen) = rx_os_password.recv() => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_os_password_seen(_seen).await;
                }
                _ = held_timer.tick() => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_held_tick(last_recv_time);
                }
                _ = second_timer.tick() => {
                    #[cfg(windows)]
                    conn.portable_check();
                    if conn.qrd_web.is_some() && !crate::qrd_web_host::allowed() {
                        conn.send_close_reason_no_retry(crate::qrd_web_host::ERR_OFF).await;
                        conn.on_close("browser control was turned off", true).await;
                        break;
                    }
                    if conn.qrd_web.is_some()
                        && !conn.qrd_web_ok
                        && started.elapsed() >= crate::qrd_web_host::SIGN_WITHIN
                    {
                        conn.on_close("the browser did not sign in", true).await;
                        break;
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_audit_tick();
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if conn.qrd_power_too_old() {
                        conn.on_close("a power connection only lasts so long", true).await;
                        break;
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_files_sync();
                    raii::AuthedConnID::check_wake_lock_on_setting_changed();
                    if let Some((instant, minute)) = conn.auto_disconnect_timer.as_ref() {
                        if instant.elapsed().as_secs() > minute * 60 {
                            conn.send_close_reason_no_retry("Connection failed due to inactivity").await;
                            conn.on_close("auto disconnect", true).await;
                            break;
                        }
                    }
                    conn.file_remove_log_control.on_timer().drain(..).map(|x| conn.send_to_cm(x)).count();
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    conn.qrd_agent_tick().await;
                    #[cfg(target_os = "macos")]
                    if let Some(impl_key) = privacy_mode::qrd_take_lost(conn.inner.id()) {
                        log::warn!("privacy mode ended: a display cannot be blacked out");
                        conn.send(crate::common::make_privacy_mode_msg(
                            back_notification::PrivacyModeState::PrvOffUnknown,
                            impl_key,
                        ))
                        .await;
                    }
                    if let Some(kinds) = conn.qrd_activity.flush(std::time::Instant::now()) {
                        let id = conn.inner.id();
                        conn.send_to_cm(ipc::Data::QrdInputActivity { id, kinds });
                    }
                    #[cfg(feature = "hwcodec")]
                    conn.update_supported_encoding();
                }
                _ = test_delay_timer.tick() => {
                    // Who has not logged in gets no more than the time itself.
                    // 未登录的一律按实际经过的时间算。
                    let silent = match conn.authorized {
                        true => heard.is_silent(SEC30, &mut conn.stream).await,
                        false => last_recv_time.elapsed() >= SEC30,
                    };
                    if silent {
                        conn.on_close("Timeout", true).await;
                        break;
                    }
                    // The control end will jump out of the loop after receiving LoginResponse and will not reply to the TestDelay
                    if conn.last_test_delay.is_none() && !(conn.port_forward_socket.is_some() && conn.authorized) {
                        conn.last_test_delay = Some(Instant::now());
                        let mut msg_out = Message::new();
                        msg_out.set_test_delay(TestDelay{
                            last_delay: conn.network_delay,
                            target_bitrate: video_service::VIDEO_QOS.lock().unwrap().bitrate(),
                            ..Default::default()
                        });
                        conn.send(msg_out.into()).await;
                    }
                    if conn.is_authed_remote_conn() || conn.view_camera {
                        if let Some(last_test_delay) = conn.last_test_delay {
                            video_service::VIDEO_QOS.lock().unwrap().user_delay_response_elapsed(id, last_test_delay.elapsed().as_millis());
                        }
                    }
                }
                clip_file = rx_clip.recv() => match clip_file {
                    Some(_clip) => {
                        #[cfg(feature = "unix-file-copy-paste")]
                        if crate::is_support_file_copy_paste(&conn.lr.version)
                        {
                            conn.handle_file_clip(_clip).await;
                        }
                    }
                    None => {
                        //
                    }
                },
            }
        }

        #[cfg(feature = "unix-file-copy-paste")]
        {
            conn.try_empty_file_clipboard();
        }

        if let Some(video_privacy_conn_id) = privacy_mode::get_privacy_mode_conn_id() {
            if video_privacy_conn_id == id {
                // legacy 1.6.0: session over -> lock before uncovering.
                #[cfg(target_os = "macos")]
                privacy_mode::macos::mark_session_ending();
                let _ = Self::turn_off_privacy_to_msg(id, String::new());
            }
        }
        video_service::notify_video_frame_fetched_by_conn_id(id, None);
        video_service::set_conn_video_ack(id, false);
        // Ending any authorized session renews the temporary password, so one that was read out
        // to somebody does not stay good. The controller can still reconnect for a short time,
        // see `is_recent_session`.
        // 任何已授权的会话结束都会更换临时密码，告诉过别人的密码不会一直有效；之后短时间内控制
        // 端仍可重连，见 `is_recent_session`。
        // The file connection of a browser came in without one, and its session goes on.
        // 浏览器的文件连接不是凭密码进来的，而且它的画面会话还在继续。
        if conn.authorized && !conn.qrd_is_files() {
            password::update_temporary_password();
        }
        if let Err(err) = conn.try_port_forward_loop(&mut rx_from_cm).await {
            conn.on_close(&err.to_string(), false).await;
            raii::AuthedConnID::check_remove_session(conn.inner.id(), conn.session_key());
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        conn.qrd_audit_closed();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        conn.post_conn_audit(json!({
            "action": "close",
        }));
        if let Some(s) = conn.server.upgrade() {
            let mut s = s.write().unwrap();
            s.remove_connection(&conn.inner);
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            try_stop_record_cursor_pos();
        }
        conn.on_close("End", true).await;
        crate::qrd_candidates::untrack_routed(id);
        log::info!("#{} connection loop exited", id);
        conn.take_last_words(addr.ip())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn send_paste_skipped(tx: &Sender, why: &str) {
        let mut msg = Message::new();
        msg.set_message_box(MessageBox {
            msgtype: "custom-nook-nocancel-hasclose".to_owned(),
            title: "Paste".to_owned(),
            text: why.to_owned(),
            ..Default::default()
        });
        tx.send((Instant::now(), Arc::new(msg))).ok();
    }

    /// The input thread of one connection. Everything pressed, typed and let go of passes here, in the
    /// order it came, so that a release never overtakes its press and a paste never overtakes the
    /// clipboard sent before it (doc 63 items 2 and 3).
    ///
    /// `over`: once somebody here has ended the session, what still waits is dropped, and only what is
    /// held goes up.
    ///
    /// `over`：本端结束会话之后，还在排队的输入一律丢弃，只松开按住的键。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn handle_input(
        receiver: std_mpsc::Receiver<MessageInput>,
        tx: Sender,
        conn: i32,
        over: Hurry,
    ) {
        #[cfg(target_os = "macos")]
        super::input_service::qrd_input_thread_of(over.clone());
        let releases = crate::qrd_held::Releases::new(conn);
        let mut block_input_mode = false;
        let gate: &crate::clipboard::WriteGate = &crate::clipboard::WRITE_GATE;
        let mut paste = PasteFilter::new(conn);
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            rdev::set_mouse_extra_info(enigo::ENIGO_INPUT_EXTRA_VALUE);
            rdev::set_keyboard_extra_info(enigo::ENIGO_INPUT_EXTRA_VALUE);
        }
        #[cfg(target_os = "macos")]
        reset_input_ondisconn();
        // What the system refused to let go of, while it was changing to the lock screen, say.
        let retry = || {
            for input in releases.take_due(Instant::now()) {
                release_held(input, conn, &releases);
            }
            releases.next_in(Instant::now())
        };
        loop {
            let wait = retry().map_or(HALF_SECOND, |t| t.min(HALF_SECOND));
            match receiver.recv_timeout(wait) {
                Ok(v) if over.is_now() && !v.may_follow_the_end() => {}
                Ok(v) => match v {
                    MessageInput::Mouse(mouse_input) => {
                        if mouse_input.msg.mask & MOUSE_TYPE_MASK == MOUSE_TYPE_DOWN {
                            paste.on_mouse_down(
                                gate,
                                mouse_input.clipboard,
                                mouse_input.received,
                                crate::qrd_paste::wait_limit(),
                            );
                            // That may have taken a while.
                            if over.is_now() {
                                continue;
                            }
                        }
                        let echo = (mouse_input.msg.qrd_seq != 0).then(|| QrdEcho {
                            seq: mouse_input.msg.qrd_seq,
                            received: mouse_input.received.into(),
                            tx: tx.clone(),
                        });
                        handle_mouse(
                            &mouse_input.msg,
                            mouse_input.conn_id,
                            mouse_input.username,
                            mouse_input.argb,
                            mouse_input.simulate,
                            mouse_input.show_cursor,
                            echo,
                        );
                    }
                    MessageInput::Key(InputKey {
                        mut msg,
                        press,
                        received,
                        clipboard,
                    }) => {
                        let limit = crate::qrd_paste::wait_limit();
                        match paste.on_key(gate, &msg, press, clipboard, received, limit) {
                            Verdict::Go => {}
                            Verdict::Skip(why) => {
                                log::warn!("{why}");
                                Self::send_paste_skipped(&tx, why);
                                continue;
                            }
                            Verdict::Swallow => continue,
                        }
                        // That may have taken a while.
                        if over.is_now() && (press || !qrd_lets_go_of_key(&msg)) {
                            continue;
                        }
                        // Set the press state to false, use `down` only in `handle_key()`.
                        msg.press = false;
                        if press {
                            msg.down = true;
                        }
                        handle_key(&msg);
                        if press {
                            msg.down = false;
                            handle_key(&msg);
                        }
                    }
                    MessageInput::Pointer((msg, id)) => {
                        handle_pointer(&msg, id);
                    }
                    MessageInput::Release(input) => {
                        if let HeldInput::Key(e) = &input {
                            // A release never waits. This one may belong to a skipped paste.
                            let now = Instant::now();
                            let v = paste.on_key(gate, e, false, 0, now, Duration::ZERO);
                            if v != Verdict::Go {
                                releases.done(&input, true);
                                continue;
                            }
                        }
                        release_held(input, conn, &releases);
                    }
                    MessageInput::Flush(done) => {
                        done.send(()).ok();
                    }
                    MessageInput::OsPassword(typing, seen) => {
                        let (tx, by_hand) = (tx.clone(), typing.by_hand);
                        qrd_type_os_password(typing.password, seen, move |result| {
                            log::info!("#{conn} OS password: {result:?}");
                            let reply = qrd_os_password::Reply(result, by_hand);
                            let msg = qrd_os_password::answer(reply);
                            tx.send((Instant::now(), Arc::new(msg))).ok();
                        });
                    }
                    MessageInput::OsWake(w, seen) => {
                        qrd_wake_click(
                            w.events,
                            seen,
                            w.conn_id,
                            w.username,
                            w.argb,
                            w.show_cursor,
                        );
                    }
                    MessageInput::BlockOn => {
                        let (ok, msg) = crate::platform::block_input(true);
                        if ok {
                            block_input_mode = true;
                        } else {
                            Self::send_block_input_error(
                                &tx,
                                back_notification::BlockInputState::BlkOnFailed,
                                msg,
                            );
                        }
                    }
                    MessageInput::BlockOff => {
                        let (ok, msg) = crate::platform::block_input(false);
                        if ok {
                            block_input_mode = false;
                        } else {
                            Self::send_block_input_error(
                                &tx,
                                back_notification::BlockInputState::BlkOffFailed,
                                msg,
                            );
                        }
                    }
                },
                Err(err) => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if block_input_mode {
                        let _ = crate::platform::block_input(true);
                    }
                    if std_mpsc::RecvTimeoutError::Disconnected == err {
                        break;
                    }
                }
            }
        }
        // The connection is over; what it held still has to go up.
        while let Some(wait) = retry() {
            std::thread::sleep(wait.clamp(Duration::from_millis(10), HALF_SECOND));
        }
        releases.forget();
        #[cfg(target_os = "linux")]
        clear_remapped_keycode();
        log::debug!("Input thread exited");
    }

    async fn post_seq_loop(mut rx: mpsc::UnboundedReceiver<(String, Value)>) {
        while let Some((url, v)) = rx.recv().await {
            allow_err!(Self::post_audit_async(url, v).await);
        }
        log::debug!("post_seq_loop exited");
    }

    async fn try_port_forward_loop(
        &mut self,
        rx_from_cm: &mut mpsc::UnboundedReceiver<Data>,
    ) -> ResultType<()> {
        let mut last_recv_time = Instant::now();
        use crate::qrd_tunnel_pump::{DeviceEnd, Limits};
        if let Some(forward) = self.port_forward_socket.take() {
            log::info!("Running port forwarding loop");
            self.stream.start_tunnel();
            let says_end = self.lr.qrd_caps & crate::client::QRD_CAP_TUNNEL_END != 0
                && self.stream.can_say_end();
            // From here on the stream carries no messages.
            self.last_words = false;
            let mut hbbs_rx = crate::hbbs_http::sync::signal_receiver();
            let mut end_all = QRD_END_ALL.subscribe();
            // The message may have gone out before this line.
            let mut ended_before = qrd_over(self.inner.id);
            let mut leaves = QRD_AGENT_LEAVES.subscribe();
            #[cfg(target_os = "macos")]
            crate::qrd_broker::tunnel_begins(self.inner.id);
            let ms = Duration::from_millis;
            let limits = Limits {
                local: ms(SEND_TIMEOUT_OTHER),
                // Not before an unused tunnel ends anyway: the controller's program may just not
                // read for a while. A line that answers nothing any more is noticed by KCP or TCP.
                // 不早于闲置隧道本来的时限：控制端的程序可能只是暂时不读。线路完全没有应答时，由
                // KCP 或 TCP 发现。
                tunnel: H1,
            };
            let mut tunnel = DeviceEnd::new(forward, limits, says_end);
            tunnel.set_sign(crate::qrd_tunnel_beats::sign_for(
                self.lr.qrd_caps,
                self.stream.can_say_end(),
            ));
            let ended: ResultType<()> = async {
                loop {
                    tokio::select! {
                        // An end comes before more data.
                        // 先看是否已结束，再转发数据。
                        biased;
                        // Nothing is said here: the stream carries the forwarded bytes only.
                        // `close` below breaks it off.
                        // 这里不发任何消息：流里只有转发的数据。由下面的 `close` 中断它。
                        Ok(end) = async {
                            match ended_before.take() {
                                Some(end) => Ok(end),
                                None => end_all.recv().await,
                            }
                        } => {
                            bail!("{}", match end {
                                QrdEnd::Restarting => "this process is being restarted",
                                QrdEnd::Here => "sharing stopped on this computer",
                                _ => "ended on this computer before it began",
                            });
                        }
                        _ = async { leaves.wait_for(|l| *l).await.ok(); } => {
                            // Noted before `leaves` is gone, see `qrd_agent_leaves`.
                            qrd_ends(QrdEnd::Restarting, |id| id == self.inner.id);
                            bail!("this process goes away, and the session broker does not move a tunnel");
                        }
                        Some(data) = rx_from_cm.recv() => {
                            match data {
                                ipc::Data::Close => {
                                    bail!("Close requested from connection manager");
                                }
                                ipc::Data::CmErr(e) => {
                                    log::error!("Connection manager error: {e}");
                                    bail!("{e}");
                                }
                                _ => {}
                            }
                        }
                        _ = self.timer.tick() => {
                            if last_recv_time.elapsed() >= H1 {
                                bail!("Timeout");
                            }
                        }
                        Ok(conns) = hbbs_rx.recv() => {
                            if conns.contains(&self.inner.id) {
                                // todo: check reconnect
                                bail!("Closed manually by the web console");
                            }
                        }
                        used = tunnel.used(&mut self.stream) => {
                            used?;
                            last_recv_time = Instant::now();
                        }
                    }
                }
            }
            .await;
            self.tunnel_rest = tunnel.close(&mut self.stream);
            return ended;
        }
        Ok(())
    }

    async fn send_permission(&mut self, permission: Permission, enabled: bool) {
        let mut misc = Misc::new();
        misc.set_permission_info(PermissionInfo {
            permission: permission.into(),
            enabled,
            ..Default::default()
        });
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        self.send(msg_out).await;
    }

    async fn check_privacy_mode_on(&mut self) -> bool {
        if privacy_mode::is_in_privacy_mode() {
            self.send_login_error("Someone turns on privacy mode, exit")
                .await;
            false
        } else {
            true
        }
    }

    /// The IP allow list. Empty, or containing `0.0.0.0`, allows everyone; anyone else is refused
    /// and an alarm is recorded.
    ///
    /// IP 白名单：为空或含 `0.0.0.0` 时不限制；不在名单内的拒绝并记告警。
    async fn check_whitelist(&mut self, addr: &SocketAddr) -> bool {
        let whitelist: Vec<String> = Config::get_option("whitelist")
            .split(",")
            .filter(|x| !x.is_empty())
            .map(|x| x.to_owned())
            .collect();
        if !whitelist.is_empty()
            && whitelist
                .iter()
                .filter(|x| x == &"0.0.0.0")
                .next()
                .is_none()
            && whitelist
                .iter()
                .filter(|x| IpCidr::from_str(x).map_or(false, |y| y.contains(addr.ip())))
                .next()
                .is_none()
        {
            self.send_login_error("Your ip is blocked by the peer")
                .await;
            self.post_alarm_audit(
                AlarmAuditType::IpWhitelist, //"ip whitelist",
                json!({ "ip":addr.ip() }),
            );
            return false;
        }
        true
    }

    /// legacy 1.6.0: account blacklist (`qrd-blacklist-ips`), pushed by
    /// QRDeskServer or set locally. Same answer as the whitelist, so
    /// the controller cannot tell which list refused it.
    ///
    /// 账号黑名单（`qrd-blacklist-ips`），由 QRDeskServer 下发或在本机设置。答复与白名单相同，
    /// 控制端分不出是哪个名单拒绝了它。
    async fn check_qrd_blacklist_ip(&mut self, addr: &SocketAddr) -> bool {
        if !crate::hbbs_http::qrd_api::ip_blacklisted(addr.ip()) {
            return true;
        }
        log::warn!("#{} refused: {} is blacklisted", self.inner.id, addr.ip());
        self.send_login_error("Your ip is blocked by the peer")
            .await;
        self.post_alarm_audit_raw(
            QRD_ALARM_BLACKLIST,
            json!({ "ip": addr.ip(), "list": "ip" }),
        );
        false
    }

    /// Whether the server's same-account word holds for this login. Since 1.0 b35 the server
    /// names the requesting device and its key, and the password is skipped only if the
    /// controller signed our login challenge with that key (`LoginRequest.qrd_same_sig`): a
    /// signalling proof captured on the wire is worth nothing without the device's private key.
    /// If no device is named, the ID differs or the signature is missing or wrong, the grant is
    /// withdrawn for this connection and the login goes on to the password.
    ///
    /// 服务端所说的“同账号”对这次登录是否成立。自 1.0 b35 起，服务端会给出发起设备及其公钥；控
    /// 制端必须用对应私钥对我方的登录挑战签名（`LoginRequest.qrd_same_sig`）才免密，这样在网络
    /// 上截获的信令证明离开该设备的私钥就毫无用处。没有给出设备、ID 不符、缺签名或签名不对时，
    /// 本连接撤回免密，转为校验密码。
    fn qrd_check_same_account(&mut self, lr: &LoginRequest) {
        if !self.same_account {
            return;
        }
        let Some((from, pk)) = self.qrd_requester.as_ref() else {
            // Doc 29 P0-1: no grant without the requesting device it names.
            log::warn!(
                "#{} same-account grant without a requesting device withdrawn",
                self.inner.id()
            );
            self.same_account = false;
            return;
        };
        if let Some(reason) = qrd_same_account_withdrawal(
            from,
            pk,
            &lr.my_id,
            &lr.qrd_same_sig,
            &Config::get_id(),
            &self.hash.challenge,
        ) {
            log::warn!(
                "#{} same-account grant for {} withdrawn: {}",
                self.inner.id(),
                from,
                reason
            );
            self.same_account = false;
            self.qrd_requester = None;
        }
    }

    /// `qrd-blacklist-ids`. `my_id` is self-reported, so this only stops controllers that tell
    /// the truth; the IP list is the real defence.
    ///
    /// `qrd-blacklist-ids`。`my_id` 由控制端自报，只能拦住如实报告的；真正起作用的是 IP 名单。
    async fn check_qrd_blacklist_id(&mut self) -> bool {
        if !crate::hbbs_http::qrd_api::id_blacklisted(&self.lr.my_id) {
            return true;
        }
        log::warn!(
            "#{} refused: id {} is blacklisted",
            self.inner.id,
            self.lr.my_id
        );
        self.send_login_error("Your ID is blocked by the peer")
            .await;
        self.post_alarm_audit_raw(
            QRD_ALARM_BLACKLIST,
            json!({ "id": self.lr.my_id.clone(), "ip": self.ip.clone(), "name": self.lr.my_name.clone(), "list": "id" }),
        );
        false
    }

    /// Same limit as the blacklist: `my_id` is self-reported. The failure counter below is what
    /// makes trying out IDs slow.
    ///
    /// 与黑名单一样，`my_id` 是自报的；靠下面的失败计数让逐个试 ID 变慢。
    async fn check_id_whitelist(&mut self) -> bool {
        let id_whitelist: Vec<String> = Config::get_option(keys::OPTION_ID_WHITELIST)
            .split(',')
            .map(|x| x.trim().to_owned())
            .filter(|x| !x.is_empty())
            .collect();
        if id_whitelist.is_empty() {
            return true;
        }
        // Limit before matching, or a match returning early would never touch the counter and
        // leave enumeration unthrottled. Not cleared here: `my_id` is self-reported, so that
        // would let anyone holding one allowed id reset the budget between probes.
        self.decay_id_whitelist_failures();
        let (failure, res) = self.check_failure(FAILURE_IDX_ID_WHITELIST).await;
        if !res {
            return false;
        }
        if id_whitelist_allows(&id_whitelist, &self.lr.my_id) {
            return true;
        }
        self.update_failure(failure, false, FAILURE_IDX_ID_WHITELIST);
        self.send_login_error("Your ID is blocked by the peer")
            .await;
        self.post_alarm_audit(
            AlarmAuditType::IdWhitelist,
            json!({ "id": self.lr.my_id.clone(), "ip": self.ip.clone(), "name": self.lr.my_name.clone() }),
        );
        false
    }

    // What `check_failure` consults: the source address, plus shared IPv6 prefixes.
    fn failure_keys(&self) -> Vec<String> {
        let mut keys = vec![self.ip.clone()];
        if let Some((p64, p56, p48)) = self.get_ipv6_prefixes() {
            keys.extend([p64, p56, p48]);
        }
        keys
    }

    // Only this connection's own keys, so it stays O(1) instead of scanning the map.
    fn decay_id_whitelist_failures(&self) {
        decay_stale_failures(
            &mut LOGIN_FAILURES[FAILURE_IDX_ID_WHITELIST].lock().unwrap(),
            &self.failure_keys(),
            (get_time() / 60_000) as i32,
            ID_WHITELIST_FAILURE_DECAY_MINUTES,
        );
    }

    // Not `update_failure(.., true, ..)`: it no-ops when the peer's own address has no entry,
    // normal on IPv6, leaving the shared prefixes that are what actually block it.
    fn clear_id_whitelist_failures(&self) {
        clear_failures(
            &mut LOGIN_FAILURES[FAILURE_IDX_ID_WHITELIST].lock().unwrap(),
            &self.failure_keys(),
        );
    }

    /// What an address must pass before it gets our salt and challenge. `false` ends the
    /// connection.
    ///
    /// 对方地址要先通过这里的检查，才能拿到盐和挑战；返回 `false` 即断开。
    async fn on_open(&mut self, addr: SocketAddr) -> bool {
        log::debug!("#{} Connection opened from {}.", self.inner.id, addr);
        if !self.check_whitelist(&addr).await {
            return false;
        }
        if !self.check_qrd_blacklist_ip(&addr).await {
            return false;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if crate::is_server() && Config::get_option("allow-only-conn-window-open") == "Y" {
            if !crate::check_process("", !crate::platform::is_root()) {
                self.send_login_error("The main window is not open").await;
                return false;
            }
        }
        if !self.qrd_web_welcome().await {
            return false;
        }
        self.ip = addr.ip().to_string();
        let mut msg_out = Message::new();
        msg_out.set_hash(self.hash.clone());
        self.send(msg_out).await;
        self.get_api_server();
        let mut audit = json!({
            "ip": addr.ip(),
            "action": "new",
        });
        if let Some(audit_ref) = self.conn_audit_ref() {
            audit["conn_audit_ref"] = json!(audit_ref);
        }
        // Doc 72 §7.9: not for a question about restarting; see `Audit`.
        // 询问重启之类的连接不写这条记录，见 `Audit`。
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            self.qrd_audit = qrd_power_login::Audit::Waiting(audit);
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        self.post_conn_audit(audit);
        true
    }

    fn get_api_server(&mut self) {
        self.server_audit_conn = crate::get_audit_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
            "conn".to_owned(),
        );
        self.server_audit_file = crate::get_audit_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
            "file".to_owned(),
        );
    }

    fn conn_audit_ref(&self) -> Option<&str> {
        let audit_ref = self
            .controlled_context
            .as_ref()
            .map(|c| c.conn_audit_ref.as_str())?;
        if audit_ref.is_empty() {
            None
        } else {
            Some(audit_ref)
        }
    }

    fn post_conn_audit(&self, v: Value) {
        #[cfg(test)]
        qrd_power_login::tests::audited(self.inner.id, &v);
        if self.server_audit_conn.is_empty() {
            return;
        }
        let url = self.server_audit_conn.clone();
        let mut v = v;
        v["id"] = json!(Config::get_id());
        v["uuid"] = json!(crate::encode64(hbb_common::get_uuid()));
        v["conn_id"] = json!(self.inner.id);
        v["session_id"] = json!(self.lr.session_id);
        // Unique per record; the api server dedups retried posts by it.
        v["nonce"] = json!(uuid::Uuid::new_v4().to_string());
        allow_err!(self.tx_post_seq.send((url, v)));
    }

    fn get_files_for_audit(job_type: fs::JobType, mut files: Vec<FileEntry>) -> Vec<(String, i64)> {
        files
            .drain(..)
            .map(|f| {
                (
                    if job_type == fs::JobType::Printer {
                        "Remote print".to_owned()
                    } else {
                        f.name
                    },
                    f.size as _,
                )
            })
            .collect()
    }

    fn post_file_audit(
        &self,
        r#type: FileAuditType,
        path: &str,
        files: Vec<(String, i64)>,
        info: Value,
    ) {
        if self.server_audit_file.is_empty() {
            return;
        }
        let url = self.server_audit_file.clone();
        let file_num = files.len();
        let mut files = files;
        files.sort_by(|a, b| b.1.cmp(&a.1));
        files.truncate(10);
        let is_file = files.len() == 1 && files[0].0.is_empty();
        let mut info = info;
        info["ip"] = json!(self.ip.clone());
        info["name"] = json!(self.lr.my_name.clone());
        info["num"] = json!(file_num);
        info["files"] = json!(files);
        let v = json!({
            "id":json!(Config::get_id()),
            "uuid":json!(crate::encode64(hbb_common::get_uuid())),
            "peer_id":json!(self.lr.my_id),
            "conn_id":json!(self.inner.id()),
            "type": r#type as i8,
            "path":path,
            "is_file":is_file,
            "info":json!(info).to_string(),
            "nonce": uuid::Uuid::new_v4().to_string(),
        });
        tokio::spawn(async move {
            allow_err!(Self::post_audit_async(url, v).await);
        });
    }

    /// The answer to `QrdAuthRestart`, queued on the session's outgoing channel
    /// (callable from a spawned task).
    #[cfg(target_os = "macos")]
    fn send_auth_restart_result(inner: &mut ConnInner, result: Result<(), String>) {
        let mut misc = Misc::new();
        misc.set_qrd_auth_restart_result(QrdAuthRestartResult {
            ok: result.is_ok(),
            error: result.err().unwrap_or_default(),
            ..Default::default()
        });
        let mut msg = Message::new();
        msg.set_misc(misc);
        inner.send(msg.into());
    }

    /// The controller's message box for a failed log-out.
    fn send_logout_failed(inner: &mut ConnInner, err: &str) {
        log::warn!("#{} log-out failed: {err}", inner.id);
        let mut msg_out = Message::new();
        msg_out.set_message_box(MessageBox {
            msgtype: "custom-nook-nocancel-hasclose".to_owned(),
            title: "qrd_logout".to_owned(),
            text: crate::qrd_logout::ERR_GENERIC.to_owned(),
            link: "".to_owned(),
            ..Default::default()
        });
        inner.send(msg_out.into());
    }

    /// legacy 1.6.0 alarm types (>= 1000, outside upstream's enum).
    ///
    /// 自有的告警类型（>= 1000，不与上游的枚举冲突）。
    fn post_alarm_audit_raw(&self, typ: i64, info: Value) {
        Self::post_alarm_raw(self.inner.id(), typ, info)
    }

    /// `post_alarm_audit_raw` for tasks that no longer hold the connection.
    fn post_alarm_raw(conn_id: i32, typ: i64, info: Value) {
        let url = crate::get_audit_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
            "alarm".to_owned(),
        );
        if url.is_empty() {
            return;
        }
        let v = json!({
            "id": Config::get_id(),
            "uuid": crate::encode64(hbb_common::get_uuid()),
            "typ": typ,
            "info": info.to_string(),
            "conn_id": conn_id,
            "nonce": uuid::Uuid::new_v4().to_string(),
        });
        tokio::spawn(async move {
            allow_err!(Self::post_audit_async(url, v).await);
        });
    }

    fn post_alarm_audit(&self, typ: AlarmAuditType, info: Value) {
        let url = crate::get_audit_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
            "alarm".to_owned(),
        );
        if url.is_empty() {
            return;
        }
        let mut v = Value::default();
        v["id"] = json!(Config::get_id());
        v["uuid"] = json!(crate::encode64(hbb_common::get_uuid()));
        v["typ"] = json!(typ as i8);
        v["info"] = serde_json::Value::String(info.to_string());
        v["conn_id"] = json!(self.inner.id());
        v["nonce"] = json!(uuid::Uuid::new_v4().to_string());
        if typ == AlarmAuditType::IpWhitelist || typ == AlarmAuditType::IdWhitelist {
            if let Some(audit_ref) = self.conn_audit_ref() {
                v["conn_audit_ref"] = json!(audit_ref);
            }
        }
        tokio::spawn(async move {
            allow_err!(Self::post_audit_async(url, v).await);
        });
    }

    fn post_session_scope_violation_alarm(&self, message: &'static str) {
        let conn_type = self
            .authed_conn_type()
            .map(AuthConnType::as_str)
            .unwrap_or("unknown");
        self.post_alarm_audit(
            AlarmAuditType::SessionScopeViolation,
            json!({
                "id": self.lr.my_id.clone(),
                "name": self.lr.my_name.clone(),
                "ip": &self.ip,
                "conn_type": conn_type,
                "message": message,
            }),
        );
    }

    async fn post_audit_async(url: String, v: Value) -> ResultType<String> {
        // Audit records are compliance evidence; retry transport errors and
        // 5xx (e.g. a reverse proxy answering while the api server restarts)
        // so transient failures don't silently drop them. A 4xx is a
        // deterministic rejection and fails immediately.
        //
        // The delays, not the attempt count, are what cover the case this exists
        // for: a proxy answering 502 during a restart fails fast, so without them
        // every attempt lands within a few seconds and none outlives the restart.
        //
        // The window is bounded on the other side: the api server only remembers a
        // record's nonce for five minutes, so a retry arriving after that expired
        // would be stored a second time. Counting attempts cannot bound it - one
        // attempt is already up to 84s (post_request_ retries the TLS handshake up
        // to four times at 12s each, then the TCP-proxy fallback adds 36s), and a
        // suspend between attempts stretches the wall clock without limit. So stop
        // by elapsed time instead, early enough that the last attempt still lands
        // inside the server's window.
        const RETRY_DEADLINE: Duration = Duration::from_secs(120);
        // One delay per retry, so the attempt count follows from the table and the
        // two cannot drift apart.
        const RETRY_BACKOFF_SECS: [u64; 2] = [10, 30];
        const ATTEMPTS: usize = RETRY_BACKOFF_SECS.len() + 1;
        let body = v.to_string();
        // legacy 1.6.0: a QRDeskServer takes signed records (qrd_api.rs).
        // Anything else only gets them when `api-server` was set on purpose -- the
        // derived address is a guess, and against QRDeskServer < 1.6 every record
        // was a 404.
        let qrd = crate::hbbs_http::qrd_api::is_qrd_url(&url, "audit").await;
        if !qrd && Config::get_option("api-server").is_empty() {
            log::debug!("audit not sent: no audit-capable API server");
            return Ok(String::new());
        }
        let started = Instant::now();
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let posted = if qrd {
                crate::hbbs_http::qrd_api::post_signed(&url, body.clone())
                    .await
                    .map(|r| (r.status, r.body))
            } else {
                crate::post_request_with_status(url.clone(), body.clone(), "").await
            };
            let (retryable, err) = match posted {
                Ok((status, text)) => {
                    if (200..300).contains(&status) {
                        // Success is an empty body. hbbs reports handler
                        // failures (e.g. a db write error) as 200 with an
                        // {"error": ...} body - retryable: the server
                        // releases the record's nonce when its write fails,
                        // so trying again is what stores the record. Any
                        // other nonempty body did not come from the audit
                        // handler (a proxy interposing a 2xx maintenance
                        // page, a malformed error) and must not be mistaken
                        // for storage, so it is retried rather than dropped.
                        if text.trim().is_empty() {
                            return Ok(text);
                        }
                        let server_err = serde_json::from_str::<Value>(&text)
                            .ok()
                            .and_then(|v| v.get("error")?.as_str().map(|s| s.to_owned()))
                            .filter(|e| !e.is_empty());
                        let (label, detail) = match &server_err {
                            Some(e) => ("server error", e.as_str()),
                            None => ("unexpected response body", text.as_str()),
                        };
                        let brief: String = detail.chars().take(128).collect();
                        (true, format!("{}: {}", label, brief))
                    } else {
                        let brief: String = text.chars().take(128).collect();
                        // 408 and 429 are the transient 4xx: the request timed
                        // out upstream, or a proxy is shedding load. Every other
                        // 4xx is a deterministic rejection and retrying it would
                        // only delay the log line.
                        let transient = status >= 500 || status == 408 || status == 429;
                        (transient, format!("status {}: {}", status, brief))
                    }
                }
                Err(e) => (true, e.to_string()),
            };
            let elapsed = started.elapsed();
            if qrd_audit_unbound(&err) {
                // Expected, not a failure: the server keeps no records for a
                // device bound to no account (qrd.rs audit_admit). Say it once
                // per process instead of an ERROR on every session event.
                if !QRD_AUDIT_UNBOUND_SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    log::info!(
                        "audit: this device is not signed in to an account, so the server keeps no access records for it"
                    );
                }
                bail!("{}", err);
            }
            if !retryable || attempt >= ATTEMPTS || elapsed >= RETRY_DEADLINE {
                log::error!(
                    "Audit post dropped (attempt {}/{}, {:?} elapsed): {}",
                    attempt,
                    ATTEMPTS,
                    elapsed,
                    err
                );
                bail!("{}", err);
            }
            log::warn!(
                "Audit post failed (attempt {}/{}): {}",
                attempt,
                ATTEMPTS,
                err
            );
            // In range by construction: the guard above returns at ATTEMPTS.
            time::sleep(Duration::from_secs(RETRY_BACKOFF_SECS[attempt - 1])).await;
            // Re-checked after the delay so no attempt starts past the deadline;
            // the check above alone would let one begin up to a backoff later.
            if started.elapsed() >= RETRY_DEADLINE {
                log::error!(
                    "Audit post dropped (attempt {}/{}, deadline passed during backoff): {}",
                    attempt,
                    ATTEMPTS,
                    err
                );
                bail!("{}", err);
            }
        }
    }

    fn set_conn_audit_primary_auth(&mut self, method: ConnAuditPrimaryAuth) {
        self.conn_audit_primary_auth = method;
    }

    fn set_conn_audit_two_factor(&mut self, two_factor: ConnAuditTwoFactor) {
        self.conn_audit_two_factor = two_factor;
    }

    fn normalize_conn_audit_auth_fields(&mut self) {
        if matches!(
            self.conn_audit_primary_auth,
            ConnAuditPrimaryAuth::Click | ConnAuditPrimaryAuth::SwitchSides
        ) {
            self.conn_audit_two_factor = ConnAuditTwoFactor::None;
        }
    }

    fn normalize_port_forward_target(pf: &mut PortForward) -> (String, bool) {
        let mut is_rdp = false;
        if pf.host == "RDP" && pf.port == 0 {
            pf.host = "localhost".to_owned();
            pf.port = 3389;
            is_rdp = true;
        }
        if pf.host.is_empty() {
            pf.host = "localhost".to_owned();
        }
        (format!("{}:{}", pf.host, pf.port), is_rdp)
    }

    async fn connect_port_forward_if_needed(&mut self) -> bool {
        if self.port_forward_socket.is_some() {
            return true;
        }
        let Some(login_request::Union::PortForward(pf)) = self.lr.union.as_ref() else {
            return true;
        };
        let mut pf = pf.clone();
        let (mut addr, is_rdp) = Self::normalize_port_forward_target(&mut pf);
        self.port_forward_address = addr.clone();
        match dial_forward(TcpStream::connect(addr.clone()), PORT_FORWARD_DIAL).await {
            Ok(sock) => {
                self.port_forward_socket = Some(Framed::new(sock, BytesCodec::new()));
                true
            }
            Err(failed) => {
                // The reason stays here: the controller is not to learn from it which ports are open in
                // this network.
                // 原因只写在本机日志里：不让控制端借此判断这个网络里哪些端口开着。
                log::warn!("Port forward connect failed for {}: {}", addr, failed);
                #[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
                qrd_tunnel_login_tests::note_dial(self.inner.id(), &addr, failed);
                if is_rdp {
                    addr = "RDP".to_owned();
                }
                self.send_login_error(format!(
                    "Failed to access remote {}. Please make sure it is reachable/open.",
                    addr
                ))
                .await;
                false
            }
        }
    }

    /// How long a send may be stuck: at the start of the connection and again at the login. Up to b82
    /// it was only set at the start, when neither files nor a terminal had been asked for yet, so
    /// they got the short limit of a picture.
    ///
    /// 一次发送最多能卡多久：连接开始时设一次，登录时再设一次。b82 及以前只在开始时设，那时还没有请求传文件或
    /// 终端，它们得到的是画面用的短时限。
    fn qrd_set_send_timeout(&mut self) {
        let patient =
            self.file_transfer.is_some() || self.port_forward_socket.is_some() || self.terminal;
        self.stream
            .set_send_timeout(qrd_send_timeout(self.authorized, patient));
    }

    // Returns whether this connection should be kept alive.
    // `true` does not necessarily mean authorization succeeded (e.g. REQUIRE_2FA case).
    // The single place that sets `authorized`: whatever way in was used, 2FA is asked here,
    // except after "switch sides" or for a recent session that already passed it ("Accept" has
    // dropped it before calling).
    // 唯一把 `authorized` 置真的地方：不论从哪个出口进来，2FA 都在这里要求；例外是“切换控制方
    // 向”，以及已通过 2FA 的最近会话（点“接受”时在调用前就已免去）。返回值只表示是否保留连接，
    // 不表示已授权。
    async fn send_logon_response_and_keep_alive(&mut self) -> bool {
        if self.authorized {
            return true;
        }
        // Doc 63 §3.6: whatever led here, no browser gets past this without its ticket.
        // 不管从哪里走到这里，没有用票据登录的浏览器都过不去。
        if self.qrd_web.is_some() && !self.qrd_web_ok {
            log::error!("#{} browser login without a ticket", self.inner.id());
            return false;
        }
        if self.require_2fa.is_some() && !self.is_recent_session(true) && !self.from_switch {
            self.require_2fa.as_ref().map(|totp| {
                let bot = crate::auth_2fa::TelegramBot::get();
                let bot = match bot {
                    Ok(Some(bot)) => bot,
                    Err(err) => {
                        log::error!("Failed to get telegram bot: {}", err);
                        return;
                    }
                    _ => return,
                };
                let code = totp.generate_current();
                if let Ok(code) = code {
                    let text = format!(
                        "2FA code: {}\n\nA new connection has been established to your device with ID {}. The source IP address is {}.",
                        code,
                        Config::get_id(),
                        self.ip,
                    );
                    tokio::spawn(async move {
                        if let Err(err) =
                            crate::auth_2fa::send_2fa_code_to_telegram(&text, bot).await
                        {
                            log::error!("Failed to send 2fa code to telegram bot: {}", err);
                        }
                    });
                }
            });
            self.awaiting_2fa = true;
            self.send_login_error(crate::client::REQUIRE_2FA).await;
            // Keep the connection alive so the client can continue with 2FA.
            return true;
        }
        self.awaiting_2fa = false;
        if let Some(keep_alive) = self.prepare_terminal_login_for_authorization().await {
            return keep_alive;
        }
        if !self.connect_port_forward_if_needed().await {
            return false;
        }
        // The tunnel only begins later. If the session is ended before that, the service must not take it
        // for a proper end either; the pump makes it one again when it is.
        // 隧道稍后才开始。会话如果在那之前结束，也不能让本地服务当成正常结束；真的正常结束时，由 `Pump` 改回来。
        if let Some(service) = &self.port_forward_socket {
            crate::qrd_tunnel_pump::resets_when_closed(service);
        }
        // The login may have taken a while. Nobody gets in after "stop sharing".
        // 登录可能花了一些时间。停止共享之后，谁也不能再登录成功。
        if let Some(end) = qrd_over(self.inner.id()) {
            self.qrd_ended_from_here(end).await;
            return false;
        }
        self.authorized = true;
        self.qrd_set_send_timeout();
        // QRD (doc 29c C-2): the pre-login frame limit set in
        // `create_tcp_connection` ends here. Clipboard images, files and key
        // frames have no reliable upper bound, so none is set from now on.
        // 登录前的帧长上限到此解除：剪贴板图片、文件和关键帧没有可靠的上界。
        // A browser sends no such things, so for it the limit stays.
        // 浏览器不发这些，它的上限保留。
        if self.qrd_web.is_none() {
            self.stream.set_max_packet_length(usize::MAX);
        }
        // Releases the budget `check_id_whitelist` charges against this address: only a peer
        // that got this far proved more than a self-reported id.
        self.clear_id_whitelist_failures();
        let (conn_type, auth_conn_type) = if self.qrd_is_files() {
            (1, AuthConnType::WebFiles)
        } else if self.file_transfer.is_some() {
            (1, AuthConnType::FileTransfer)
        } else if self.port_forward_socket.is_some() {
            (2, AuthConnType::PortForward)
        } else if self.view_camera {
            (3, AuthConnType::ViewCamera)
        } else if self.terminal {
            (4, AuthConnType::Terminal)
        } else if self.qrd_web.is_some() {
            (0, AuthConnType::Web)
        } else {
            (0, AuthConnType::Remote)
        };
        self.authed_conn_id = Some(self::raii::AuthedConnID::new(
            self.inner.id(),
            auth_conn_type,
            self.session_key(),
            self.tx_from_authed.clone(),
            self.lr.clone(),
            self.qrd_verified_device(),
        ));
        self.session_last_recv_time = SESSIONS
            .lock()
            .unwrap()
            .get(&self.session_key())
            .map(|s| s.last_recv_time.clone());
        self.normalize_conn_audit_auth_fields();
        let mut audit = json!({"peer": ((&self.lr.my_id, &self.lr.my_name)), "type": conn_type});
        if self.conn_audit_primary_auth != ConnAuditPrimaryAuth::None {
            audit["primary_auth"] = json!(self.conn_audit_primary_auth.as_i64());
        }
        if self.conn_audit_two_factor != ConnAuditTwoFactor::None {
            audit["two_factor"] = json!(self.conn_audit_two_factor.as_i64());
        }
        // legacy 1.6.0: lets QRDeskServer keep same-account logins quiet
        // in its notifications.
        if self.same_account {
            audit["same_account"] = json!(true);
        }
        if self.qrd_is_files() {
            audit["via"] = json!("browser");
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_audit_opened();
        self.post_conn_audit(audit);
        // Doc 71 §6.5: no picture, no displays, no unlocking. The page learns the version, that is all.
        // 文档 71 §6.5：不涉及画面、显示器和自动解锁，只告诉网页版本。
        if self.qrd_is_files() {
            let mut res = LoginResponse::new();
            res.set_peer_info(PeerInfo {
                version: crate::common::PROTOCOL_VERSION.to_owned(),
                ..Default::default()
            });
            let mut msg_out = Message::new();
            msg_out.set_login_response(res);
            self.send(msg_out).await;
            return true;
        }
        #[allow(unused_mut)]
        let mut username = crate::platform::get_active_username();
        let mut res = LoginResponse::new();
        // QRDesk 1.0 b32: path migration when the controller speaks
        // it, for sessions that carry ordinary framed messages.
        let qrd_path = self.lr.qrd_path_v >= 1
            && crate::qrd_pathfinder::enabled()
            && self.port_forward_socket.is_none()
            && !self.terminal;
        let mut pi = PeerInfo {
            username: username.clone(),
            // QRD: the wire version, not QRDesk's own (see PROTOCOL_VERSION).
            version: crate::common::PROTOCOL_VERSION.to_owned(),
            // b39: the version both sides speak (2 authenticates control
            // frames); a b32–b38 controller announces 1 and gets 1.
            qrd_path_v: if qrd_path {
                hbb_common::qrd_mig::negotiate(self.lr.qrd_path_v)
            } else {
                0
            },
            ..Default::default()
        };

        #[cfg(not(target_os = "android"))]
        {
            pi.hostname = crate::whoami_hostname();
            pi.platform = hbb_common::whoami::platform().to_string();
        }
        #[cfg(target_os = "android")]
        {
            pi.hostname = DEVICE_NAME.lock().unwrap().clone();
            pi.platform = "Android".into();
        }
        #[cfg(all(target_os = "macos", not(feature = "unix-file-copy-paste")))]
        let mut platform_additions = serde_json::Map::new();
        #[cfg(any(
            target_os = "windows",
            target_os = "linux",
            all(target_os = "macos", feature = "unix-file-copy-paste")
        ))]
        let mut platform_additions = serde_json::Map::new();
        #[cfg(target_os = "linux")]
        {
            if crate::platform::current_is_wayland() {
                platform_additions.insert("is_wayland".into(), json!(true));
            }
            #[cfg(target_os = "linux")]
            if crate::platform::is_headless_allowed() {
                if linux_desktop_manager::is_headless() {
                    platform_additions.insert("headless".into(), json!(true));
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            platform_additions.insert(
                "is_installed".into(),
                json!(crate::platform::is_installed()),
            );
            if crate::platform::is_installed() {
                platform_additions.extend(virtual_display_manager::get_platform_additions());
            }
            platform_additions.insert(
                "supported_privacy_mode_impl".into(),
                json!(privacy_mode::get_supported_privacy_mode_impl()),
            );
        }
        #[cfg(target_os = "macos")]
        {
            platform_additions.insert(
                "supported_privacy_mode_impl".into(),
                json!(privacy_mode::get_supported_privacy_mode_impl()),
            );
        }
        // Doc 58: this host opens its connection window when asked (`Misc.qrd_show_cm`).
        #[cfg(target_os = "linux")]
        let qrd_has_cm = !linux_desktop_manager::is_headless();
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios")))]
        let qrd_has_cm = true;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if qrd_has_cm && self.is_remote() {
            platform_additions.insert("qrd_show_cm".into(), json!(true));
        }
        // Doc 70: we check ourselves where an OS password goes; and we can stop sending the picture
        // while nobody sees it.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if self.is_remote() {
            platform_additions.insert("qrd_os_pw".into(), json!(1));
            if qrd_may_pause(&Config::get_option(keys::OPTION_ALLOW_AUTO_RECORD_INCOMING)) {
                platform_additions.insert("qrd_pause".into(), json!(1));
            }
        }
        // QRDesk: macOS virtual displays. Runs before the display list is
        // built so a headless Mac has something to show, and before the additions
        // are reported so the toolbar sees the result.
        //
        // 1.8 (non-blocking virtual display): off the async worker, and at most 6 s: a slow create (or a
        // queue behind another session's) lets this login go on without a
        // virtual display instead of stalling; the display still appears and the
        // session sees it on the next display-list refresh.
        #[cfg(target_os = "macos")]
        let vdisplay_initial = if self.is_remote() {
            let (conn_id, cdi) = (
                self.inner.id(),
                self.lr.qrd_client_display.clone().into_option(),
            );
            match tokio::time::timeout(
                std::time::Duration::from_secs(6),
                tokio::task::spawn_blocking(move || crate::vdisplay::on_login(conn_id, cdi)),
            )
            .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    log::warn!("vdisplay: login of conn {} failed: {}", conn_id, e);
                    None
                }
                Err(_) => {
                    log::warn!(
                        "vdisplay: conn {} logs in without waiting for the virtual display (> 6 s)",
                        conn_id
                    );
                    None
                }
            }
        } else {
            None
        };
        // QRDesk (doc 36 A.12 item 3): a GNOME session with no monitor gets a temporary
        // virtual one when capture starts; size it to this controller's main display, in
        // pixels, with the controller's scale. While somebody else is connected it keeps the
        // size it has for them.
        #[cfg(target_os = "linux")]
        if self.is_remote()
            && !crate::platform::linux::is_x11()
            && !other_controller_connected(self.inner.id(), &self.lr.my_id)
        {
            if let Some(c) = self.lr.qrd_client_display.as_ref() {
                if let Some((px, scale)) =
                    scrap::wayland::mutter::virtual_target_from(c.width, c.height, c.scale)
                {
                    scrap::wayland::mutter::set_virtual_target(px, scale);
                    scrap::wayland::mutter::follow_target();
                }
            }
        }
        // QRDesk (doc 36 §5.2): log out; a LUKS disk is reported like FileVault without
        // auth-restart (qrd_fv 1, qrd_authrestart 0): a restart leaves it offline.
        #[cfg(target_os = "linux")]
        {
            if crate::qrd_logout::supported() {
                platform_additions.insert("qrd_logout".into(), json!(true));
            }
            if *QRD_LINUX_LUKS {
                platform_additions.insert("qrd_fv".into(), json!(1));
                platform_additions.insert("qrd_authrestart".into(), json!(0));
            }
            // Shown in the viewer's diagnostics only (doc 38 A.3.4).
            if let Some(v) = scrap::wayland::mutter_cursor::desktop_version() {
                platform_additions.insert("qrd_desktop".into(), json!(v));
            }
        }
        #[cfg(target_os = "macos")]
        if crate::platform::is_installed() {
            platform_additions.insert("is_installed".into(), json!(true));
            // Session-menu log out: the controller offers "Log out" (restart permission).
            if crate::qrd_logout::supported() {
                platform_additions.insert("qrd_logout".into(), json!(true));
            }
            platform_additions.extend(crate::vdisplay::platform_additions());
            // legacy 1.6.0: lets the controller offer "secure restart".
            // 1.8 (non-blocking login path): the cached value only (refreshed in the background);
            // unknown right after start = not declared, rather than running
            // fdesetup on the login path.
            // Doc 54 P0-3: right after start, wait briefly for the first read
            // instead of leaving the secure restart out of this session.
            let mut fv_state = crate::qrd_restart::filevault_cached();
            let fv_wait = std::time::Instant::now();
            while fv_state.is_none() && fv_wait.elapsed() < std::time::Duration::from_millis(1500) {
                hbb_common::sleep(0.1).await;
                fv_state = crate::qrd_restart::filevault_cached();
            }
            if let Some((fv, auth)) = fv_state {
                platform_additions.insert("qrd_fv".into(), json!(fv as i32));
                platform_additions.insert("qrd_authrestart".into(), json!(auth as i32));
                // Doc 54 §5.2/§5.4: what a controller needs to unlock this Mac
                // at its pre-boot screen later: whether pre-boot SSH unlock is on,
                // its host keys (the same keys as the running sshd) and our LAN
                // addresses. Sent inside the authenticated, encrypted session.
                if fv {
                    if let Some((on, keys)) = crate::qrd_restart::fvssh_cached() {
                        platform_additions.insert("qrd_fvssh".into(), json!(on as i32));
                        if on {
                            platform_additions.insert("qrd_fvssh_keys".into(), json!(keys));
                            platform_additions.insert(
                                "qrd_lan_addrs".into(),
                                json!(crate::qrd_fv_unlock::host_lan_addrs()),
                            );
                        }
                    }
                }
            }
        }

        #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
        {
            let is_both_windows = cfg!(target_os = "windows")
                && self.lr.my_platform == hbb_common::whoami::Platform::Windows.to_string();
            #[cfg(feature = "unix-file-copy-paste")]
            let is_unix_and_peer_supported = crate::is_support_file_copy_paste(&self.lr.version);
            #[cfg(not(feature = "unix-file-copy-paste"))]
            let is_unix_and_peer_supported = false;
            let is_both_macos = cfg!(target_os = "macos")
                && self.lr.my_platform == hbb_common::whoami::Platform::MacOS.to_string();
            let is_peer_support_paste_if_macos =
                crate::is_support_file_paste_if_macos(&self.lr.version);
            let has_file_clipboard = is_both_windows
                || (is_unix_and_peer_supported
                    && (!is_both_macos || is_peer_support_paste_if_macos));
            platform_additions.insert("has_file_clipboard".into(), json!(has_file_clipboard));
        }

        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            platform_additions.insert("support_view_camera".into(), json!(true));
        }

        // Doc 38 B.7.
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        if self.is_remote() && self.qrd_web.is_none() {
            let h = crate::qrd_mcp::host::now();
            platform_additions.extend(crate::qrd_mcp::host::additions(h));
            self.qrd_agent_host = Some(h);
        }

        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        if self.qrd_web.is_some() {
            crate::qrd_web_host::trim_additions(&mut platform_additions);
            let files = self.qrd_files_begin();
            crate::qrd_web_host::add_own(&mut platform_additions, files);
        }
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        if !platform_additions.is_empty() {
            pi.platform_additions = serde_json::to_string(&platform_additions).unwrap_or("".into());
        }

        if self.port_forward_socket.is_some() {
            let mut msg_out = Message::new();
            res.set_peer_info(pi);
            msg_out.set_login_response(res);
            self.send(msg_out).await;
            return true;
        }
        #[cfg(target_os = "linux")]
        if self.is_remote() {
            let mut msg = "".to_string();
            // QRDesk (doc 36 A.15): the greeter `--server` serves the login screen through Mutter.
            if login_screen_unsupported().await {
                msg = crate::client::LOGIN_SCREEN_WAYLAND.to_owned()
            } else {
                let dtype = crate::platform::linux::get_display_server();
                if dtype != crate::platform::linux::DISPLAY_SERVER_X11
                    && dtype != crate::platform::linux::DISPLAY_SERVER_WAYLAND
                {
                    msg = format!(
                        "Unsupported display server type \"{}\", x11 or wayland expected",
                        dtype
                    );
                }
            }
            if !msg.is_empty() {
                res.set_error(msg);
                let mut msg_out = Message::new();
                msg_out.set_login_response(res);
                self.send(msg_out).await;
                return true;
            }
        }
        #[allow(unused_mut)]
        let mut sas_enabled = false;
        #[cfg(windows)]
        if crate::platform::is_root() {
            sas_enabled = true;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if self.file_transfer.is_some() {
            if crate::platform::is_prelogin() {
                // }|| self.tx_to_cm.send(ipc::Data::Test).is_err() {
                username = "".to_owned();
            }
        }

        // Terminal feature is supported on desktop only
        #[allow(unused_mut)]
        let mut terminal = cfg!(not(any(target_os = "android", target_os = "ios")));
        #[cfg(target_os = "windows")]
        {
            terminal = terminal && portable_pty::win::check_support().is_ok();
        }
        pi.username = username;
        pi.sas_enabled = sas_enabled;
        pi.features = Some(Features {
            privacy_mode: self.qrd_web.is_none() && privacy_mode::is_privacy_mode_supported(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            terminal: terminal && self.qrd_web.is_none(),
            ..Default::default()
        })
        .into();

        let mut sub_service = false;
        #[allow(unused_mut)]
        let mut wait_session_id_confirm = false;
        #[cfg(windows)]
        if !self.terminal && self.qrd_web.is_none() {
            self.handle_windows_specific_session(&mut pi, &mut wait_session_id_confirm);
        }
        if self.file_transfer.is_some() || self.terminal {
            res.set_peer_info(pi);
        } else if self.view_camera {
            let supported_encoding = scrap::codec::Encoder::supported_encoding();
            self.last_supported_encoding = Some(supported_encoding.clone());
            log::info!("peer info supported_encoding: {:?}", supported_encoding);
            pi.encoding = Some(supported_encoding).into();

            pi.displays = camera::Cameras::all_info().unwrap_or(Vec::new());
            pi.current_display = camera::PRIMARY_CAMERA_IDX as _;
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                pi.resolutions = Some(SupportedResolutions {
                    resolutions: camera::Cameras::get_camera_resolution(
                        pi.current_display as usize,
                    )
                    .ok()
                    .into_iter()
                    .collect(),
                    ..Default::default()
                })
                .into();
            }
            res.set_peer_info(pi);
            self.update_codec_on_login();
        } else {
            let supported_encoding = scrap::codec::Encoder::supported_encoding();
            self.last_supported_encoding = Some(supported_encoding.clone());
            log::info!("peer info supported_encoding: {:?}", supported_encoding);
            pi.encoding = Some(supported_encoding).into();
            if let Some(msg_out) = super::display_service::is_inited_msg() {
                self.send(msg_out).await;
            }

            try_activate_screen();

            // QRDesk (doc 36 A.10): a locked GNOME session is unlocked once the peer is
            // authenticated (we only get here then), before capture starts.
            #[cfg(target_os = "linux")]
            if self.is_remote()
                && !crate::platform::linux::is_x11()
                && qrd_over(self.inner.id()).is_none()
            {
                let _ =
                    tokio::task::spawn_blocking(crate::platform::linux::unlock_for_remote_session)
                        .await;
            }

            match super::display_service::update_get_sync_displays_on_login().await {
                Err(err) => {
                    // QRDesk: the whole chain, so "connection refused" says what refused.
                    log::error!("displays at login: {:#}", err);
                    res.set_error(format!("{:#}", err));
                }
                Ok((displays, primary_display_idx)) => {
                    // For compatibility with old versions, we need to send the displays to the peer.
                    // But the displays may be updated later, before creating the video capturer.
                    #[cfg(target_os = "macos")]
                    {
                        self.retina.set_displays(&displays);
                    }
                    // A separate primary lookup here could race with display hot-plug.
                    self.display_idx = primary_display_idx;
                    // QRDesk: start on the persistent virtual display.
                    #[cfg(target_os = "macos")]
                    if let Some(vd) = vdisplay_initial {
                        if let Some(i) = displays.iter().position(|d| d.name == vd.to_string()) {
                            log::info!("vdisplay: session starts on display {} (id {})", i, vd);
                            self.display_idx = i;
                        }
                    }
                    pi.displays = displays;
                    pi.current_display = self.display_idx as _;
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    {
                        pi.resolutions = Some(SupportedResolutions {
                            resolutions: pi
                                .displays
                                .get(self.display_idx)
                                .map(|d| crate::platform::resolutions(&d.name))
                                .unwrap_or(vec![]),
                            ..Default::default()
                        })
                        .into();
                    }
                    res.set_peer_info(pi);
                    sub_service = true;

                    #[cfg(target_os = "linux")]
                    {
                        // use rdp_input when uinput is not available in wayland. Ex: flatpak
                        if input_service::wayland_use_rdp_input() {
                            let _ = setup_rdp_input().await;
                        }
                    }
                }
            }
            self.on_remote_authorized();
        }
        let mut msg_out = Message::new();
        msg_out.set_login_response(res);
        self.send(msg_out).await;
        // Doc 53: on a broker's local link the broker runs path migration.
        if qrd_path && !self.stream.is_local() {
            if let Some(ctl) = self.stream.qrd_wrap("session", false) {
                let auth = ctl.set_version(hbb_common::qrd_mig::negotiate(self.lr.qrd_path_v));
                log::info!(
                    "#{} path migration on (control frames {})",
                    self.inner.id(),
                    if auth { "authenticated" } else { "plain" }
                );
                crate::qrd_pathfinder::spawn_controlled(ctl);
            }
        }
        self.update_scoped_login_options().await;
        if let Some(mut request) = self.file_transfer.clone() {
            self.keyboard = false;
            if !std::path::Path::new(&request.dir).is_dir() {
                request.dir.clear();
            }
            if !wait_session_id_confirm {
                self.read_dir(request);
            } else {
                self.delayed_read_dir = Some(request);
            }
        } else if self.terminal {
            self.keyboard = false;
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            self.init_terminal_service().await;
        } else if self.view_camera {
            if !wait_session_id_confirm {
                self.try_sub_camera_displays();
            }
            self.keyboard = false;
            self.send_permission(Permission::Keyboard, false).await;
        } else if sub_service {
            if !wait_session_id_confirm {
                self.try_sub_monitor_services();
            }
        }
        true
    }

    fn try_sub_camera_displays(&mut self) {
        if let Some(s) = self.server.upgrade() {
            let mut s = s.write().unwrap();

            s.try_add_primary_camera_service();
            s.add_camera_connection(self.inner.clone());
        }
    }

    #[inline]
    fn is_remote(&self) -> bool {
        self.file_transfer.is_none()
            && self.port_forward_socket.is_none()
            && !self.view_camera
            && !self.terminal
            && !self.qrd_is_files()
    }

    #[inline]
    fn qrd_drop_owner(&self, job: i32) -> String {
        drop_owner(
            self.file_transfer.as_ref(),
            &self.lr.my_id,
            self.lr.session_id,
            job,
        )
    }

    /// Of a browser, and for files only (doc 71 §6.5).
    #[inline]
    fn qrd_is_files(&self) -> bool {
        self.qrd_files.is_some()
    }

    fn try_sub_monitor_services(&mut self) {
        let is_remote = self.is_remote();
        if is_remote && !self.services_subed {
            self.services_subed = true;
            if let Some(s) = self.server.upgrade() {
                let mut noperms = Vec::new();
                if !self.peer_keyboard_enabled() && !self.show_remote_cursor {
                    noperms.push(NAME_CURSOR);
                }
                if !self.show_remote_cursor {
                    noperms.push(NAME_POS);
                }
                if !self.follow_remote_window {
                    noperms.push(NAME_WINDOW_FOCUS);
                }
                if !self.can_sub_clipboard_service() {
                    noperms.push(super::clipboard_service::NAME);
                }
                #[cfg(feature = "unix-file-copy-paste")]
                if !self.can_sub_file_clipboard_service() {
                    noperms.push(super::clipboard_service::FILE_NAME);
                }
                if !self.audio_enabled() {
                    noperms.push(super::audio_service::NAME);
                }
                let mut s = s.write().unwrap();
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                let _h = try_start_record_cursor_pos();
                self.auto_disconnect_timer = Self::get_auto_disconenct_timer();
                s.try_add_monitor_service(self.display_idx);
                s.add_monitor_connection(self.inner.clone(), &noperms, self.display_idx);
            }
        }
    }

    #[cfg(windows)]
    fn handle_windows_specific_session(
        &mut self,
        pi: &mut PeerInfo,
        wait_session_id_confirm: &mut bool,
    ) {
        let sessions = crate::platform::get_available_sessions(true);
        if let Some(current_sid) = crate::platform::get_current_process_session_id() {
            if crate::platform::is_installed()
                && crate::platform::is_share_rdp()
                && raii::AuthedConnID::non_port_forward_conn_count() == 1
                && sessions.len() > 1
                && sessions.iter().any(|e| e.sid == current_sid)
                && get_version_number(&self.lr.version) >= get_version_number("1.2.4")
            {
                pi.windows_sessions = Some(WindowsSessions {
                    sessions,
                    current_sid,
                    ..Default::default()
                })
                .into();
                *wait_session_id_confirm = true;
            }
        }
    }

    fn on_remote_authorized(&self) {
        self.update_codec_on_login();
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        if config::option2bool(
            "allow-remove-wallpaper",
            &Config::get_option("allow-remove-wallpaper"),
        ) {
            // multi connections set once
            let mut wallpaper = WALLPAPER_REMOVER.lock().unwrap();
            if wallpaper.is_none() {
                match crate::platform::WallPaperRemover::new() {
                    Ok(remover) => {
                        *wallpaper = Some(remover);
                    }
                    Err(e) => {
                        log::info!("create wallpaper remover failed: {:?}", e);
                    }
                }
            }
        }
    }

    fn peer_keyboard_enabled(&self) -> bool {
        self.keyboard && !self.disable_keyboard
    }

    fn clipboard_enabled(&self) -> bool {
        self.clipboard && !self.disable_clipboard
    }

    #[inline]
    fn can_sub_clipboard_service(&self) -> bool {
        self.clipboard_enabled()
            && self.peer_keyboard_enabled()
            && crate::get_builtin_option(keys::OPTION_ONE_WAY_CLIPBOARD_REDIRECTION) != "Y"
    }

    fn audio_enabled(&self) -> bool {
        self.audio && !self.disable_audio
    }

    #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
    fn file_transfer_enabled(&self) -> bool {
        self.file && self.enable_file_transfer
    }

    #[cfg(feature = "unix-file-copy-paste")]
    fn can_sub_file_clipboard_service(&self) -> bool {
        self.clipboard_enabled()
            && self.file_transfer_enabled()
            && crate::get_builtin_option(keys::OPTION_ONE_WAY_FILE_TRANSFER) != "Y"
    }

    /// What this login asks for, as the prompt shows it.
    fn qrd_session_kind(&self) -> String {
        if self.terminal {
            "terminal".to_owned()
        } else if self.file_transfer.is_some() {
            "file transfer".to_owned()
        } else if self.view_camera {
            "camera".to_owned()
        } else if !self.port_forward_address.is_empty() {
            format!("tunnel {}", self.port_forward_address)
        } else if self.qrd_is_files() {
            "web files".to_owned()
        } else if self.qrd_files_offered {
            "desktop, web files".to_owned()
        } else {
            "desktop".to_owned()
        }
    }

    fn try_start_cm(&mut self, peer_id: String, name: String, authorized: bool) {
        if !authorized {
            self.qrd_prompted_kind = Some(self.qrd_session_kind());
        }
        self.send_to_cm(ipc::Data::Login {
            id: self.inner.id(),
            is_file_transfer: self.file_transfer.is_some() || self.qrd_is_files(),
            is_view_camera: self.view_camera,
            is_terminal: self.terminal,
            port_forward: self.port_forward_address.clone(),
            peer_id,
            name,
            source: self.qrd_web.is_some() as u8,
            web_files: self.qrd_files_offered,
            avatar: crate::qrd_cm::peer_avatar(
                &self.lr.avatar,
                authorized,
                &crate::ui_interface::get_api_server(),
            ),
            authorized,
            keyboard: self.keyboard,
            clipboard: self.clipboard,
            audio: self.audio,
            file: self.file,
            file_transfer_enabled: self.file,
            restart: self.restart,
            recording: self.recording,
            block_input: self.block_input,
            privacy_mode: self.privacy_mode,
            from_switch: self.from_switch,
            auth_kind: crate::qrd_cm::auth_kind(
                authorized,
                self.same_account,
                self.conn_audit_primary_auth.as_i64(),
            )
            .to_owned(),
            peer_device_name: crate::common::clean_qrd_device_name(&self.lr.qrd_device_name),
        });
    }

    /// Notes "in use" activity (`qrd_cm::ACT_*`) and sends it to the CM when due.
    ///
    /// 记下一次“正在使用”活动（`qrd_cm::ACT_*`），到点就发给 CM。
    #[inline]
    fn qrd_note_activity(&mut self, kinds: u8) {
        if let Some(kinds) = self.qrd_activity.note(kinds, std::time::Instant::now()) {
            let id = self.inner.id();
            self.send_to_cm(ipc::Data::QrdInputActivity { id, kinds });
        }
    }

    /// Doc 38 B.7: shown in the CM and recorded; not a security boundary.
    ///
    /// 在 CM 里显示并写入记录；这不是安全边界，AI 与人用的是同一个连接、同样的权限。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_set_agent(&mut self, on: bool, why: &'static str) {
        if on == self.qrd_agent {
            return;
        }
        self.qrd_agent = on;
        let why = if on { "approved" } else { why };
        log::info!("#{} AI assistant: {on} ({why})", self.inner.id());
        if on {
            self.qrd_note_activity(crate::qrd_cm::ACT_AGENT);
            if crate::qrd_mcp::host::started(&self.lr.my_id) {
                Self::qrd_post_agent(self.inner.id(), &self.lr, &self.ip, true, why);
            }
        } else {
            self.qrd_release_buttons();
            // An approval outlives a short break in the connection.
            let wait = match why {
                "closed" => crate::qrd_mcp::host::AWAY,
                _ => crate::qrd_mcp::host::STOPPED,
            };
            let (id, lr, ip) = (self.inner.id(), self.lr.clone(), self.ip.clone());
            let since = crate::qrd_mcp::host::away(&lr.my_id);
            tokio::spawn(async move {
                time::sleep(wait).await;
                if crate::qrd_mcp::host::ended(&lr.my_id, since) {
                    Self::qrd_post_agent(id, &lr, &ip, false, why);
                }
            });
        }
    }

    /// Notes which mouse buttons are down while an AI operates the connection.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_note_buttons(&mut self, me: &MouseEvent) {
        let button = me.mask >> 3;
        match me.mask & MOUSE_TYPE_MASK {
            MOUSE_TYPE_DOWN if self.qrd_agent => self.qrd_buttons |= button,
            MOUSE_TYPE_UP => self.qrd_buttons &= !button,
            _ => {}
        }
    }

    /// The release may never come: the connection broke in the middle of a drag.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_release_buttons(&mut self) {
        let down = std::mem::take(&mut self.qrd_buttons);
        for n in 0..5 {
            if down & (1 << n) != 0 {
                let me = MouseEvent {
                    mask: (1 << n) << 3 | MOUSE_TYPE_UP,
                    ..Default::default()
                };
                // FL-05 (doc 43, fixed with doc 46): a left-button up counts as
                // a click, as on the normal path, so the connection window
                // still ignores the remote "click" that this release could
                // land on it.
                if is_left_up(&me) {
                    CLICK_TIME.store(get_time(), Ordering::SeqCst);
                }
                self.qrd_held.on_mouse(&me);
                let (id, name) = (self.inner.id(), self.lr.my_name.clone());
                self.input_mouse(me, id, name, self.peer_argb, true, false);
            }
        }
    }

    /// Access record for an AI that took or gave up control.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_post_agent(id: i32, lr: &LoginRequest, ip: &str, on: bool, why: &str) {
        Self::post_alarm_raw(
            id,
            crate::qrd_cm::QRD_ALARM_AGENT,
            json!({
                "kind": "agent", "id": lr.my_id, "name": lr.my_name, "ip": ip,
                "on": on, "why": why,
            }),
        );
    }

    /// Once a second: tells the other side when this computer starts or stops allowing AIs,
    /// or leaves the login screen.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_agent_tick(&mut self) {
        let Some(told) = self.qrd_agent_host.filter(|_| self.authorized) else {
            return;
        };
        if self.qrd_agent {
            self.qrd_note_activity(crate::qrd_cm::ACT_AGENT);
        }
        let mut now = crate::qrd_mcp::host::Host {
            allows: crate::qrd_mcp::host::allowed(),
            ..told
        };
        // Elsewhere logging in ends the connection. On Windows it may go on.
        if cfg!(windows) && told.login_screen {
            now = crate::qrd_mcp::host::now();
        }
        if now != told {
            if let Some(msg) = display_service::qrd_agent_msg(now) {
                self.qrd_agent_host = Some(now);
                self.send(msg).await;
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn qrd_agent_text(&self, cb: &Clipboard) -> Option<String> {
        let text = cb.format.enum_value() == Ok(ClipboardFormat::Text);
        if !self.qrd_agent || !text || cb.compress {
            return None;
        }
        String::from_utf8(cb.content.to_vec()).ok()
    }

    /// Whether a message has to be dropped: an AI's input, and AIs are not allowed here.
    ///
    /// 是否要丢弃这条消息：来自 AI 的输入，而本机不允许 AI 操作。松开按键或鼠标键总是放行，免得
    /// 卡在按下状态。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_agent_refused(&self, msg: &Message) -> bool {
        // What is down may always go up.
        let up = match &msg.union {
            // One without a button only asks whether the input before it was done. It was not.
            Some(message::Union::MouseEvent(m)) => {
                m.mask & MOUSE_TYPE_MASK == MOUSE_TYPE_UP && (m.mask >> 3 != 0 || m.qrd_seq == 0)
            }
            Some(message::Union::KeyEvent(k)) => !k.down && !k.press,
            _ => false,
        };
        self.qrd_agent
            && !up
            && matches!(
                msg.union,
                Some(message::Union::MouseEvent(_))
                    | Some(message::Union::PointerDeviceEvent(_))
                    | Some(message::Union::KeyEvent(_))
                    | Some(message::Union::Clipboard(_))
                    | Some(message::Union::MultiClipboards(_))
                    | Some(message::Union::Cliprdr(_))
            )
            && !crate::qrd_mcp::host::allowed()
    }

    /// A permission was changed in this computer's connection window: write an access record
    /// (`/api/audit/alarm`, type perm_change = 1005). Without a server, `post_alarm_audit_raw`
    /// does nothing.
    ///
    /// 被控端在提示窗里改了权限，写一条访问记录（`/api/audit/alarm`，类型码 perm_change =
    /// 1005）。没配置服务器时 `post_alarm_audit_raw` 自己什么都不做。
    fn qrd_post_perm_change(&self, name: &str, enabled: bool) {
        if !self.authorized || !crate::qrd_cm::is_audited_permission(name) {
            return;
        }
        self.post_alarm_audit_raw(
            crate::qrd_cm::QRD_ALARM_PERM_CHANGE,
            crate::qrd_cm::perm_change_info(
                &self.lr.my_id,
                &self.lr.my_name,
                &self.ip,
                name,
                enabled,
            ),
        );
    }

    #[inline]
    fn send_to_cm(&mut self, data: ipc::Data) {
        self.tx_to_cm.send(data).ok();
    }

    #[inline]
    fn send_fs(&mut self, data: ipc::FS) {
        self.send_to_cm(ipc::Data::FS(data));
    }

    async fn send_login_error<T: std::string::ToString>(&mut self, err: T) {
        let mut msg_out = Message::new();
        let mut res = LoginResponse::new();
        res.set_error(err.to_string());
        if err.to_string() == crate::client::REQUIRE_2FA {
            res.enable_trusted_devices = Self::enable_trusted_devices();
        }
        msg_out.set_login_response(res);
        self.send(msg_out).await;
        self.last_words = true;
    }

    #[inline]
    pub fn send_block_input_error(
        s: &Sender,
        state: back_notification::BlockInputState,
        details: String,
    ) {
        let mut misc = Misc::new();
        let mut back_notification = BackNotification {
            details,
            ..Default::default()
        };
        back_notification.set_block_input_state(state);
        misc.set_back_notification(back_notification);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        s.send((Instant::now(), Arc::new(msg_out))).ok();
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn input_mouse(
        &self,
        msg: MouseEvent,
        conn_id: i32,
        username: String,
        argb: u32,
        simulate: bool,
        show_cursor: bool,
    ) {
        super::qrd_static_refine::on_input();
        self.tx_input
            .send(MessageInput::Mouse(InputMouse {
                msg,
                conn_id,
                username,
                argb,
                simulate,
                show_cursor,
                received: Instant::now(),
                clipboard: crate::clipboard::WRITE_GATE.newest(),
            }))
            .ok();
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn input_pointer(&self, msg: PointerDeviceEvent, conn_id: i32) {
        super::qrd_static_refine::on_input();
        self.tx_input
            .send(MessageInput::Pointer((msg, conn_id)))
            .ok();
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn input_key(&self, msg: KeyEvent, press: bool) {
        // to-do: if is the legacy mode, and the key is function key "LockScreen".
        // Switch to the primary display.
        super::qrd_static_refine::on_input();
        self.tx_input
            .send(MessageInput::Key(InputKey::new(msg, press)))
            .ok();
    }

    /// Checks the controller's proof against `h1` = SHA-256(password, salt). The password
    /// itself never travels; the proof also covers this connection's challenge, so it cannot be
    /// replayed on another one.
    ///
    /// 用 `h1` = SHA-256(密码, 盐) 核对控制端的证明。密码本身从不传输；证明还包含本连接的挑战，
    /// 不能拿到别的连接重放。
    fn verify_h1(&self, h1: &[u8]) -> bool {
        // Doc 30 (b50) E2: on the encrypted LAN port only the proof bound to
        // this connection's handshake counts, so one relayed by a man in the
        // middle (who sees another handshake) does not.
        if let Some(bind) = self.qrd_lan_bind.as_ref() {
            let h2 = crate::qrd_lan::bound_h2(h1, self.hash.challenge.as_bytes(), bind);
            return constant_time_eq(&h2[..], &self.lr.password[..]);
        }
        let mut hasher2 = Sha256::new();
        hasher2.update(h1);
        hasher2.update(self.hash.challenge.as_bytes());
        // A normal `==` on slices may short-circuit on the first mismatch, which can leak how many leading
        // bytes matched via timing. In typical remote scenarios this is difficult to exploit due to network
        // jitter, changing challenges, and login attempt throttling, but a constant-time comparison here is
        // low-cost defensive programming.
        constant_time_eq(&hasher2.finalize()[..], &self.lr.password[..])
    }

    /// Checks the answer to our challenge against a plain password; an empty password never
    /// matches.
    ///
    /// 用明文密码核对对方对质询的应答；空密码永远不通过。
    fn validate_password_plain(&self, password: &str) -> bool {
        if password.is_empty() {
            return false;
        }

        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        hasher.update(self.hash.salt.as_bytes());
        let h1_plain = hasher.finalize();
        self.verify_h1(&h1_plain[..])
    }

    /// Accepts the stored password in either form. The caller has already checked that the
    /// storage is usable, so a damaged hash is never taken for plain text.
    ///
    /// 两种存储形式都能校验。调用者须先确认存储可用，损坏的散列才不会被当成明文密码。
    fn validate_password_storage(&self, storage: &str) -> bool {
        if storage.is_empty() {
            return false;
        }

        // Use strict decode success to detect hashed storage.
        // If decode fails, treat as legacy plaintext storage for compatibility.
        if let Some(h1) = decode_permanent_password_h1_from_storage(storage) {
            return self.verify_h1(&h1[..]);
        }

        // Legacy plaintext storage path.
        self.validate_password_plain(storage)
    }

    /// Preset password: plain text when it has no salt, else a hash that must decode.
    ///
    /// 预设密码：没有盐时是明文，否则必须是能解码的散列。
    fn validate_preset_password_storage(&self, storage: &str, salt: &str) -> bool {
        if salt.is_empty() {
            return self.validate_password_plain(storage);
        }
        let Some(h1) = decode_preset_password_h1_from_storage(storage) else {
            return false;
        };
        self.verify_h1(&h1[..])
    }

    // This is coarse brute-force protection for the current temporary password value.
    // We only care whether the active temporary password itself was presented correctly,
    // not whether later authorization steps succeed. A successful temporary-password
    // match clears this state immediately, and the counter also resets whenever the
    // temporary password changes or is rotated.
    // 临时密码连续输错 10 次就换新，不论来自哪个地址；按地址的限速拦不住分散来源的穷举。输对即
    // 清零，密码变化时也清零。
    fn check_update_temporary_password(&self, temporary_password_success: bool) {
        const MAX_CONSECUTIVE_FAILURES: i32 = 10;
        #[derive(Default)]
        struct State {
            password: String,
            failures: i32,
        }
        lazy_static::lazy_static! {
            static ref TEMPORARY_PASSWORD_FAILURES: Mutex<State> =
                Mutex::new(State::default());
        }

        if !password::temporary_enabled() {
            return;
        }

        let mut state = TEMPORARY_PASSWORD_FAILURES.lock().unwrap();
        let current_password = password::temporary_password();
        if current_password.is_empty() {
            return;
        }
        if state.password != current_password {
            state.password = current_password;
            state.failures = 0;
        }

        if temporary_password_success {
            state.failures = 0;
            return;
        }
        state.failures += 1;

        if state.failures < MAX_CONSECUTIVE_FAILURES {
            return;
        }

        password::update_temporary_password();
        let new_password = password::temporary_password();
        log::warn!(
            "Temporary password rotated after too many consecutive wrong attempts: failures={}, ip={}",
            state.failures,
            self.ip,
        );
        state.password = new_password;
        state.failures = 0;
    }

    /// The password step proper: the temporary password first, then the permanent one (the
    /// local one if set, else the preset). `allow_permanent_password` is the login-screen
    /// exception. The caller must have passed `check_failure` and must count a failure.
    ///
    /// 真正的密码校验：先临时密码，再固定密码（本机设了就用本机的，否则用预置的）。
    /// `allow_permanent_password` 是登录界面的例外。调用者必须先通过 `check_failure`，失败后必
    /// 须计数。
    fn validate_password(&mut self, allow_permanent_password: bool) -> bool {
        if password::temporary_enabled() {
            let password = password::temporary_password();
            if self.validate_password_plain(&password) {
                self.set_conn_audit_primary_auth(ConnAuditPrimaryAuth::TemporaryPassword);
                raii::AuthedConnID::update_or_insert_session(
                    self.session_key(),
                    Some(password),
                    Some(false),
                );
                self.check_update_temporary_password(true);
                return true;
            }
        }
        if password::permanent_enabled() || allow_permanent_password {
            let print_fallback = || {
                if allow_permanent_password && !password::permanent_enabled() {
                    log::info!("Permanent password accepted via logon-screen fallback");
                }
            };
            // Strictly check storage usability before auth so malformed encrypted/hash storage
            // cannot fall back to being accepted as legacy plaintext.
            let (local_storage, local_salt) =
                Config::get_local_permanent_password_storage_and_salt();
            if !local_storage.is_empty() {
                if local_permanent_password_storage_is_usable_for_auth(&local_storage, &local_salt)
                    && self.validate_password_storage(&local_storage)
                {
                    self.set_conn_audit_primary_auth(ConnAuditPrimaryAuth::PermanentPassword);
                    print_fallback();
                    return true;
                }
            } else {
                let (hard, salt) = Config::get_preset_password_storage_and_salt();
                if preset_permanent_password_storage_is_usable_for_auth(&hard, &salt)
                    && self.validate_preset_password_storage(&hard, &salt)
                {
                    self.set_conn_audit_primary_auth(ConnAuditPrimaryAuth::PermanentPassword);
                    print_fallback();
                    return true;
                }
            }
        }
        false
    }

    /// QRDesk 1.0 b63 (doc 52): the controller comes back after a login on
    /// this computer with the ticket the login-window side gave it.
    ///
    /// 本机登录之后，控制端带着登录界面一侧给它的票据回来。票据只能用一次，核对的同时就作废。
    fn qrd_handover_ok(&mut self) -> bool {
        if self.lr.qrd_handover.is_empty() {
            return false;
        }
        if crate::qrd_handover::accept_here(&self.lr.qrd_handover, &self.lr.my_id) {
            log::info!(
                "#{} authorized without password: session hand-over after a login, from {}",
                self.inner.id(),
                self.lr.my_id
            );
            true
        } else {
            log::warn!(
                "#{} hand-over ticket from {} refused",
                self.inner.id(),
                self.lr.my_id
            );
            false
        }
    }

    /// Whether the controller comes back within `SESSION_TIMEOUT` of its last message. With
    /// `tfa` false it replaces the check against the *current* temporary password, which
    /// changed when the session ended: the proof must match the one that session used. With
    /// `tfa` true it only tells that this session has already passed 2FA.
    ///
    /// 控制端是否在最后一条消息后的 `SESSION_TIMEOUT` 内回来。`tfa` 为假时，代替对“当前”临时密
    /// 码的校验（会话结束时它已更换）：证明必须对应那次会话用的密码。`tfa` 为真时，只表示这个会
    /// 话已通过 2FA。
    fn is_recent_session(&mut self, tfa: bool) -> bool {
        // Never a browser: it needs a new ticket every time (doc 63 §3.6).
        // 浏览器不算：它每次都要新票据（文档 63 §3.6）。
        if self.qrd_web.is_some() {
            return false;
        }
        SESSIONS
            .lock()
            .unwrap()
            .retain(|_, s| s.last_recv_time.lock().unwrap().elapsed() < SESSION_TIMEOUT);
        let session = SESSIONS
            .lock()
            .unwrap()
            .get(&self.session_key())
            .map(|s| s.to_owned());
        // last_recv_time is a mutex variable shared with connection, can be updated lively.
        if let Some(session) = session {
            if !self.lr.password.is_empty()
                && (tfa && session.tfa
                    || !tfa && self.validate_password_plain(&session.random_password))
            {
                if tfa {
                    self.set_conn_audit_two_factor(ConnAuditTwoFactor::Totp);
                } else {
                    self.set_conn_audit_primary_auth(ConnAuditPrimaryAuth::TemporaryPassword);
                }
                log::info!("is recent session");
                return true;
            }
        }
        false
    }

    #[inline]
    pub fn is_permission_enabled_locally(enable_prefix_option: &str) -> bool {
        #[cfg(feature = "flutter")]
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let access_mode = Config::get_option("access-mode");
            if access_mode == "full" {
                return true;
            } else if access_mode == "view" {
                return false;
            }
        }
        config::option2bool(
            enable_prefix_option,
            &Config::get_option(enable_prefix_option),
        )
    }

    /// What the server's per-connection permissions say, else this device's own options. It is
    /// asked once at the start; later changes come from the connection window.
    ///
    /// 先看服务端为本连接下发的权限，没有规定的才看本机设置。连接开始时取一次，之后的改动来自连
    /// 接窗口。
    fn permission(
        enable_prefix_option: &str,
        control_permissions: &Option<ControlPermissions>,
    ) -> bool {
        use hbb_common::rendezvous_proto::control_permissions::Permission;
        if let Some(control_permissions) = control_permissions {
            let permission = match enable_prefix_option {
                keys::OPTION_ENABLE_KEYBOARD => Some(Permission::keyboard),
                keys::OPTION_ENABLE_REMOTE_PRINTER => Some(Permission::remote_printer),
                keys::OPTION_ENABLE_CLIPBOARD => Some(Permission::clipboard),
                keys::OPTION_ENABLE_FILE_TRANSFER => Some(Permission::file),
                keys::OPTION_ENABLE_AUDIO => Some(Permission::audio),
                keys::OPTION_ENABLE_CAMERA => Some(Permission::camera),
                keys::OPTION_ENABLE_TERMINAL => Some(Permission::terminal),
                keys::OPTION_ENABLE_TUNNEL => Some(Permission::tunnel),
                keys::OPTION_ENABLE_REMOTE_RESTART => Some(Permission::restart),
                keys::OPTION_ENABLE_RECORD_SESSION => Some(Permission::recording),
                keys::OPTION_ENABLE_BLOCK_INPUT => Some(Permission::block_input),
                keys::OPTION_ENABLE_PRIVACY_MODE => Some(Permission::privacy_mode),
                _ => None,
            };
            if let Some(permission) = permission {
                if let Some(enabled) =
                    crate::get_control_permission(control_permissions.permissions, permission)
                {
                    return enabled;
                }
            }
        }
        Self::is_permission_enabled_locally(enable_prefix_option)
    }

    fn update_codec_on_login(&self) {
        use scrap::codec::{Encoder, EncodingUpdate::*};
        if let Some(o) = self.lr.clone().option.as_ref() {
            if let Some(q) = o.supported_decoding.clone().take() {
                Encoder::update(Update(self.inner.id(), q));
            } else {
                Encoder::update(NewOnlyVP9(self.inner.id()));
            }
        } else {
            Encoder::update(NewOnlyVP9(self.inner.id()));
        }
    }

    #[inline]
    fn enable_trusted_devices() -> bool {
        config::option2bool(
            keys::OPTION_ENABLE_TRUSTED_DEVICES,
            &Config::get_option(keys::OPTION_ENABLE_TRUSTED_DEVICES),
        )
    }

    fn reset_session_scope_for_login(&mut self) {
        self.file_transfer = None;
        self.view_camera = false;
        self.terminal = false;
        self.port_forward_address.clear();
        self.terminal_persistent = false;
    }

    /// Takes over what the login request says. Nothing here has been authenticated yet: the
    /// caller decides whether to let the controller in. A trusted device only spares the 2FA
    /// step, never the password.
    ///
    /// 记下登录请求里的内容。此时尚未鉴权，是否放行由调用者决定。受信任设备只免去 2FA，不免密
    /// 码。
    async fn handle_login_request_without_validation(&mut self, lr: &LoginRequest) {
        self.lr = lr.clone();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_held
            .set_reports(lr.qrd_caps & crate::client::QRD_CAP_HELD != 0);
        self.peer_argb = crate::str2color(&format!("{}{}", &lr.my_id, &lr.my_platform), 0xff);
        if let Some(o) = lr.option.as_ref() {
            self.options_in_login = Some(o.clone());
        }
        if self.require_2fa.is_some() && !lr.hwid.is_empty() && Self::enable_trusted_devices() {
            let devices = Config::get_trusted_devices();
            if let Some(device) = devices.iter().find(|d| d.hwid == lr.hwid) {
                if !device.outdate()
                    && device.id == lr.my_id
                    && device.name == lr.my_name
                    && device.platform == lr.my_platform
                {
                    log::info!("2FA bypassed by trusted devices");
                    self.set_conn_audit_two_factor(ConnAuditTwoFactor::TrustedDevice);
                    self.require_2fa = None;
                }
            }
        }
        self.video_ack_required = lr.video_ack_required;
        // LOCAL FORK (fast.6): let the video service know whose acks to trust.
        video_service::set_conn_video_ack(self.inner.id, lr.video_ack_required);
        if lr.video_ack_required {
            // LOCAL FORK (1.9 congestion response): starting cap from this peer's last session.
            // A browser has its own record: what holds for a direct session from the same
            // address does not for one over the relay.
            let link = match self.qrd_web {
                Some(_) => format!("{}{}", crate::qrd_web_host::ID_PREFIX, self.ip),
                None => self.ip.clone(),
            };
            video_service::VIDEO_QOS.lock().unwrap().link_peer(&link);
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn try_start_cm_ipc(&mut self) {
        if let Some(p) = self.start_cm_ipc_para.take() {
            // The socket is that of the QRDesk installed on this computer: a test would open a
            // connection window there. Held until the connection ends, like a manager that is
            // silent.
            // 这个套接字就是本机已安装的 QRDesk 所用的：测试会在那里弹出连接小窗。这里保留到连接结束，
            // 相当于一个不说话的管理进程。
            if cfg!(test) {
                tokio::spawn(async move {
                    let whole = p;
                    whole.tx_from_cm.closed().await;
                });
                return;
            }
            let id = self.inner.id();
            tokio::spawn(async move {
                let tx_from_cm_clone = p.tx_from_cm.clone();
                let mut connected = false;
                if let Err(err) = start_ipc(
                    id,
                    p.rx_to_cm,
                    p.tx_from_cm,
                    p.rx_desktop_ready,
                    p.tx_cm_stream_ready,
                    &mut connected,
                )
                .await
                {
                    log::warn!("ipc to connection manager exit: {}", err);
                    // https://github.com/rustdesk/rustdesk-server-pro/discussions/382#discussioncomment-10525725, cm may start failed
                    #[cfg(windows)]
                    if !crate::platform::is_prelogin()
                        && !err.to_string().contains(crate::platform::EXPLORER_EXE)
                        && !crate::hbbs_http::sync::is_pro()
                    {
                        allow_err!(tx_from_cm_clone.send(Data::CmErr(err.to_string())));
                    }
                    // Doc 58 §4.3: without the connection manager nobody here can see, chat with
                    // or disconnect the controller. It may come back, with a new one. The wait:
                    // when the user logs out everything ends, and this process with it.
                    #[cfg(not(windows))]
                    if connected && err.to_string() != "expected" {
                        sleep(2.).await;
                        tx_from_cm_clone.send(Data::CmErr(err.to_string())).ok();
                    }
                }
            });
            #[cfg(all(windows, feature = "flutter"))]
            std::thread::spawn(move || {
                if crate::is_server() && !crate::check_process("--tray", false) {
                    crate::platform::run_as_user(vec!["--tray"]).ok();
                }
            });
        }
    }

    /// Doc 63 §3.6: the limits of a browser session, set before anything is received. Nothing the
    /// server says about permissions or accounts counts, only this device's own settings.
    ///
    /// 浏览器会话的限制，在收到任何内容之前设好。服务器给的权限和账号结论都不算数，只看本机设置。
    fn qrd_limit_web(&mut self) {
        if self.qrd_web.is_none() {
            return;
        }
        self.control_permissions = None;
        self.same_account = false;
        self.qrd_requester = None;
        self.qrd_broker_resume = false;
        self.keyboard = Self::qrd_web_may("keyboard");
        self.clipboard = Self::qrd_web_may("clipboard");
        self.audio = false;
        self.file = false;
        self.restart = false;
        self.recording = false;
        self.block_input = false;
        self.privacy_mode = false;
    }

    /// The only way a browser's clipboard gets onto this device: text only, unpacked with a size
    /// limit, and only while the user and the local settings allow it.
    ///
    /// 浏览器的剪贴板只能经这里写进本机：只收文字，解压有大小上限，而且用户和本机设置都允许才写。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_web_clipboard(&mut self, clips: Vec<Clipboard>) {
        if !self.should_handle_text_clipboard_message() || !self.clipboard_enabled() {
            return;
        }
        self.qrd_note_activity(crate::qrd_cm::ACT_CLIPBOARD);
        let id = self.inner.id();
        match crate::qrd_web_host::unpack_text(clips) {
            Some(clips) => crate::clipboard::update_clipboard_for(id, clips),
            // A write that fails, so that a paste after it does not paste something else.
            // 当作一次失败的写入，免得随后的粘贴贴出别的内容。
            None => {
                crate::clipboard::queue_write(Some(id), || bail!("too much text from a browser"))
            }
        }
    }

    /// Whether a browser session may have this permission, by its name in the connection window:
    /// if it is one of the few for browsers and the local settings allow it.
    fn qrd_web_may(name: &str) -> bool {
        crate::qrd_web_host::option_of(name).map_or(false, Self::is_permission_enabled_locally)
    }

    /// Whether the connection window may give this back to a browser session.
    fn qrd_web_may_give(&self, name: &str) -> bool {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if name == qrd_web_transfer::PERMISSION {
            return self.qrd_files_may_give();
        }
        Self::qrd_web_may(name)
    }

    /// The last checks of a browser before it gets our salt and challenge; the IP lists have
    /// been through already, with the address in its ticket.
    ///
    /// 浏览器拿到盐和挑战之前的最后几项检查；IP 名单已用票据里的地址查过。
    async fn qrd_web_welcome(&mut self) -> bool {
        if self.qrd_web.is_none() {
            return true;
        }
        // An allow list of device IDs is meant to keep out everything else, and a browser has
        // no ID anybody could have listed.
        // 设备 ID 白名单的意思是其他一概不许进，而浏览器没有可以列进名单的编号。
        let listed_only = Config::get_option(keys::OPTION_ID_WHITELIST)
            .split(',')
            .any(|x| !x.trim().is_empty());
        let refusal = if !crate::qrd_web_host::allowed() {
            crate::qrd_web_host::ERR_OFF
        } else if listed_only {
            crate::qrd_web_host::ERR_ID_LIST
        } else {
            return true;
        };
        log::warn!("#{} browser refused: {}", self.inner.id(), refusal);
        self.send_login_error(refusal).await;
        false
    }

    /// The only login of a browser session (doc 63 §3.6). In this order: only remote control;
    /// the page's signature, which uses up the ticket; then what this device asks for besides:
    /// a click, the password, 2FA. The prompt comes after the signature because accepting it
    /// lets the controller in at once. The page logs in again on the same connection to give the
    /// password; the ticket was checked then, and the connection is the same.
    /// Any error up to the signature ends the connection. `false` ends it.
    ///
    /// 浏览器会话唯一的登录途径（文档 63 §3.6）。顺序是：只能是远程控制；网页签名，同时用掉票据；
    /// 然后才是本机另外的要求：点击同意、设备密码、两步验证。弹窗必须在签名之后，因为点“接受”就直
    /// 接放行。网页为了补上密码会在同一条连接上再次登录，票据此前已核对，连接也没变。
    /// 签名之前（含签名）出任何错都断开。返回 `false` 即断开。
    async fn qrd_web_login(&mut self, lr: LoginRequest) -> bool {
        use crate::qrd_web_host::{self as web, Need};
        let Some(origin) = self.qrd_web.clone() else {
            return false;
        };
        // Asked already. Again would mean another prompt, or another 2FA code sent out, until
        // somebody gives in.
        // 已经在等人点击或等验证码。再来一次就会再弹窗或再推送一条验证码，可以用来骚扰到对方误点。
        if self.awaiting_2fa || self.qrd_web_asked {
            return true;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(login_request::Union::QrdWebFiles(_)) = &lr.union {
            return self.qrd_web_files_login(lr).await;
        }
        self.qrd_web_logins += 1;
        let refusal = if lr.union.is_some() {
            Some((web::ERR_KIND, "not remote control"))
        } else if self.qrd_web_logins > web::MAX_LOGINS {
            Some((web::ERR_LOGIN, "too many logins"))
        } else if !web::allowed() {
            Some((web::ERR_OFF, "turned off"))
        } else if self.qrd_web_ok {
            None
        } else {
            web::use_ticket(&origin, &self.hash.challenge, &lr.qrd_web_sig)
                .err()
                .map(|why| (web::ERR_LOGIN, why))
        };
        if let Some((text, why)) = refusal {
            log::warn!("#{} browser login refused: {}", self.inner.id(), why);
            self.send_login_error(text).await;
            sleep(1.).await;
            return false;
        }
        self.qrd_web_ok = true;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_files_offer();
        // Doc 43 (CC-03), as for every other login: what somebody was asked to accept stays what it
        // was.
        // 与其他登录一样：请人点“接受”时写的是什么，就一直是什么。
        if let Some(shown) = self.qrd_prompted_kind.as_ref() {
            if *shown != self.qrd_session_kind() {
                log::warn!(
                    "#{} browser login refused: no longer {shown}",
                    self.inner.id()
                );
                self.send_login_error(web::ERR_LOGIN).await;
                sleep(1.).await;
                return false;
            }
        }
        #[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
        if let Some(go_on) = self.qrd_test_login(&origin).await {
            return go_on;
        }
        // The rest opens a window and captures the screen, not for a test.
        #[cfg(test)]
        if true {
            self.send_login_error(if self.audio_enabled() {
                "sound"
            } else {
                crate::qrd_web_host::TEST_SIGNED_IN
            })
            .await;
            return true;
        }
        let lr = origin.login(&lr);
        self.handle_login_request_without_validation(&lr).await;
        self.reset_session_scope_for_login();
        if !self.check_qrd_blacklist_id().await || !self.check_privacy_mode_on().await {
            return false;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.try_start_cm_ipc();
        #[cfg(target_os = "linux")]
        {
            let err = self
                .linux_headless_handle
                .try_start_desktop(lr.os_login.as_ref());
            if !err.is_empty() {
                self.send_login_error(err).await;
                sleep(1.).await;
                return false;
            }
        }
        let need = web::need(
            password::approve_mode(),
            web::ask_password(),
            password::has_valid_password(),
        );
        match need {
            Need::Nothing => {}
            Need::Click => {
                self.qrd_web_asked = true;
                self.try_start_cm(lr.my_id, lr.my_name, false);
                self.send_login_error(crate::client::LOGIN_MSG_NO_PASSWORD_ACCESS)
                    .await;
                return true;
            }
            Need::Password if lr.password.is_empty() => {
                self.try_start_cm(lr.my_id, lr.my_name, false);
                self.send_login_error(crate::client::LOGIN_MSG_PASSWORD_EMPTY)
                    .await;
                return true;
            }
            Need::Password => {
                let (failure, res) = self.check_failure(0).await;
                if !res {
                    return true;
                }
                let good = self.validate_password(false);
                self.update_failure_with_scope(failure, good, 0, FailureScope::Default);
                if !good {
                    self.check_update_temporary_password(false);
                    self.send_login_error(crate::client::LOGIN_MSG_PASSWORD_WRONG)
                        .await;
                    self.try_start_cm(lr.my_id, lr.my_name, false);
                    return true;
                }
            }
        }
        #[cfg(target_os = "linux")]
        self.linux_headless_handle.wait_desktop_cm_ready().await;
        if !self.send_logon_response_and_keep_alive().await {
            return false;
        }
        self.try_start_cm(lr.my_id, lr.my_name, self.authorized);
        true
    }

    /// Text from the other side, which may not have logged in: on one line, and not too long.
    ///
    /// 对方发来的文字（可能还没登录）写日志前处理：只占一行，且不会太长。
    fn qrd_for_log(s: &str) -> String {
        let mut start: String = s.chars().take(200).collect();
        if start.len() < s.len() {
            start.push('…');
        }
        format!("{start:?}")
    }

    /// Every message from the controller. Before `authorized`, only a close reason, login, 2FA,
    /// delay test and switch-sides answer are acted on; afterwards, messages outside the kind
    /// of session that was authorized are dropped (or end the session, by option). `false` ends
    /// the connection.
    ///
    /// 控制端的所有消息都从这里进来。`authorized` 之前只处理关闭原因、登录、2FA、延迟测试和切换
    /// 控制方向的应答；之后，超出已授权会话类型的消息会被丢弃（按设置也可断开）。返回 `false`
    /// 即断开。
    async fn on_message(&mut self, msg: Message) -> bool {
        #[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
        qrd_last_words_tests::note_message(self.inner.id());
        if let Some(message::Union::Misc(misc)) = &msg.union {
            // Move the CloseReason forward, as this message needs to be received when unauthorized, especially for kcp.
            if let Some(misc::Union::CloseReason(s)) = &misc.union {
                log::info!("receive close reason: {}", Self::qrd_for_log(s));
                self.on_close("Peer close", true).await;
                raii::AuthedConnID::check_remove_session(self.inner.id(), self.session_key());
                return false;
            }
        }
        if self.authorized {
            if matches!(msg.union.as_ref(), Some(message::Union::LoginRequest(_))) {
                return true;
            }
            if let Some(message) = self.authorized_scope_violation(&msg) {
                return self.handle_authorized_scope_violation(message).await;
            }
        }
        // Before whatever this login adds to the records.
        // 先于这次登录产生的其他记录。
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if msg.has_login_request() && !qrd_power_login::takes(&self.qrd_power, &msg) {
            self.qrd_audit_opened();
        }
        if self.qrd_web.is_some() && !self.authorized {
            if !crate::qrd_web_host::early(&msg, self.qrd_web_ok) {
                let kind = Self::message_family(&msg);
                if self.qrd_early_messages.insert(kind) {
                    log::warn!(
                        "#{} {kind} before the browser logged in; ignored",
                        self.inner.id()
                    );
                }
                self.qrd_web_refused += 1;
                if self.qrd_web_refused > crate::qrd_web_host::MAX_EARLY_REFUSED {
                    self.on_close("too many messages before the login", true)
                        .await;
                    return false;
                }
                return true;
            }
            // Its own way in, and the only one.
            // 浏览器单独走一条登录途径，也只有这一条。
            if let Some(message::Union::LoginRequest(lr)) = msg.union {
                return self.qrd_web_login(lr).await;
            }
        }
        // Doc 72 §7.4: before every other way to log in, and never one of them.
        // 先于其他任何登录途径分出去，也绝不会变成登录。
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if !self.authorized && qrd_power_login::takes(&self.qrd_power, &msg) {
            return self.qrd_power_message(msg).await;
        }
        // After handling CloseReason messages, proceed to process other message types
        if let Some(message::Union::LoginRequest(lr)) = msg.union {
            // Only a ticket makes a browser session; nobody else may look like one.
            // 只有票据才能成为浏览器会话，别人不得冒用这种编号。
            if lr.my_id.starts_with(crate::qrd_web_host::ID_PREFIX) {
                log::warn!("#{} a controller calls itself a browser", self.inner.id());
                self.send_login_error("Connection not allowed").await;
                sleep(1.).await;
                return false;
            }
            self.awaiting_2fa = false;
            self.qrd_check_same_account(&lr);
            self.handle_login_request_without_validation(&lr).await;
            if self.authorized {
                return true;
            }
            self.reset_session_scope_for_login();
            if !self.check_id_whitelist().await {
                return false;
            }
            if !self.check_qrd_blacklist_id().await {
                return false;
            }
            match lr.union {
                Some(login_request::Union::FileTransfer(ft)) => {
                    if !Self::permission(
                        keys::OPTION_ENABLE_FILE_TRANSFER,
                        &self.control_permissions,
                    ) {
                        self.send_login_error("No permission of file transfer")
                            .await;
                        sleep(1.).await;
                        return false;
                    }
                    self.file_transfer = Some(ft.into());
                }
                Some(login_request::Union::ViewCamera(_vc)) => {
                    if !Self::permission(keys::OPTION_ENABLE_CAMERA, &self.control_permissions) {
                        self.send_login_error("No permission of viewing camera")
                            .await;
                        sleep(1.).await;
                        return false;
                    }
                    self.view_camera = true;
                }
                Some(login_request::Union::Terminal(terminal)) => {
                    if !Self::permission(keys::OPTION_ENABLE_TERMINAL, &self.control_permissions) {
                        self.send_login_error("No permission of terminal").await;
                        sleep(1.).await;
                        return false;
                    }
                    #[cfg(target_os = "windows")]
                    if !lr.os_login.username.is_empty() && !crate::platform::is_installed() {
                        self.send_login_error("Supported only in the installed version.")
                            .await;
                        sleep(1.).await;
                        return false;
                    }

                    self.terminal = true;
                    if let Some(o) = self.options_in_login.as_ref() {
                        self.terminal_persistent =
                            o.terminal_persistent.enum_value() == Ok(BoolOption::Yes);
                    }
                    self.terminal_service_id = terminal.service_id;
                }
                Some(login_request::Union::PortForward(mut pf)) => {
                    if !Self::permission(keys::OPTION_ENABLE_TUNNEL, &self.control_permissions) {
                        self.send_login_error("No permission of IP tunneling").await;
                        sleep(1.).await;
                        return false;
                    }
                    let (addr, _is_rdp) = Self::normalize_port_forward_target(&mut pf);
                    self.port_forward_address = addr;
                }
                // Handled above (qrd_power_login.rs), except on phones. Whoever asks for this
                // wants no remote session, so it must not fall into the remote-control arm below.
                //
                // 已在上面处理（qrd_power_login.rs），手机上除外。发起方要的不是远程会话，不能落到下面的
                // 远程控制分支。
                Some(login_request::Union::QrdPower(_)) => {
                    self.send_login_error("Connection not allowed").await;
                    sleep(1.).await;
                    return false;
                }
                // Doc 71 §6.5: only a browser session has a file connection, and it is let in
                // by its token (qrd_web_login), never as an ordinary login.
                //
                // 只有浏览器会话才有文件连接，而且凭令牌进入（qrd_web_login），不能当成普通登录。
                Some(login_request::Union::QrdWebFiles(_)) => {
                    self.send_login_error("Connection not allowed").await;
                    sleep(1.).await;
                    return false;
                }
                _ => {
                    if !self.check_privacy_mode_on().await {
                        return false;
                    }
                }
            }

            // Doc 43 (CC-03): the user is answering a prompt for one kind of session;
            // a later login request must not turn it into another.
            // 本机用户正在回答某一种会话的提示，之后的登录请求不得把它换成另一种。
            if let Some(shown) = self.qrd_prompted_kind.as_ref() {
                let now = self.qrd_session_kind();
                if *shown != now {
                    log::warn!(
                        "#{} asked for {} while the prompt shows {}; closing",
                        self.inner.id(),
                        now,
                        shown
                    );
                    self.send_login_error("Connection not allowed").await;
                    sleep(1.).await;
                    return false;
                }
            }

            if !crate::common::is_direct_ip_access(&lr.username) && lr.username != Config::get_id()
            {
                self.send_login_error(crate::client::LOGIN_MSG_OFFLINE)
                    .await;
                return false;
            }

            // Doc 43 (CP-01): at the macOS login window (and where Linux has no greeter
            // account) this process is root. The device password stands for the rights
            // of the logged-in user, so it must not open a root shell or root's files.
            // 在 macOS 登录界面（以及没有专用登录界面账号的 Linux）上，本进程是 root。设备密码
            // 只代表已登录用户的权限，不能打开 root 终端或读取 root 的文件。
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if qrd_refuse_as_root(
                self.terminal,
                self.file_transfer.is_some(),
                // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
                unsafe { hbb_common::libc::geteuid() } == 0,
            ) {
                self.send_login_error(
                    "No active console user logged on, please connect and logon first.",
                )
                .await;
                sleep(1.).await;
                return false;
            }

            #[cfg(target_os = "windows")]
            if self.terminal
                && lr.os_login.username.trim().is_empty()
                && crate::platform::is_prelogin()
            {
                self.send_login_error(
                    "No active console user logged on, please connect and logon first.",
                )
                .await;
                sleep(1.).await;
                return false;
            }

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if !should_use_terminal_os_login_scope(self.terminal, &lr.os_login.username) {
                self.try_start_cm_ipc();
            }

            #[cfg(target_os = "linux")]
            if should_check_linux_headless_os_auth_before_desktop_start(
                self.linux_headless_handle.is_headless_allowed,
                &lr.os_login.username,
            ) {
                let (_failure, res) = self.check_failure(0).await;
                if !res {
                    return true;
                }
            }

            #[cfg(not(target_os = "linux"))]
            let err_msg = "".to_owned();
            #[cfg(target_os = "linux")]
            let err_msg = self
                .linux_headless_handle
                .try_start_desktop(lr.os_login.as_ref());

            // If err is LOGIN_MSG_DESKTOP_SESSION_NOT_READY, just keep this msg and go on checking password.
            if !err_msg.is_empty() && err_msg != crate::client::LOGIN_MSG_DESKTOP_SESSION_NOT_READY
            {
                #[cfg(target_os = "linux")]
                if should_record_linux_headless_os_auth_failure(
                    self.linux_headless_handle.is_headless_allowed,
                    &lr.os_login.username,
                    &err_msg,
                ) {
                    let (failure, res) = self.check_failure(0).await;
                    if !res {
                        return true;
                    }
                    self.update_failure(failure, false, 0);
                }
                self.send_login_error(err_msg).await;
                return true;
            }

            // https://github.com/rustdesk/rustdesk-server-pro/discussions/646
            // `is_logon` is used to check login with `OPTION_ALLOW_LOGON_SCREEN_PASSWORD` == "Y".
            // `is_logon_ui()` is a fallback for logon UI detection on Windows.
            #[cfg(target_os = "windows")]
            let is_logon = || {
                crate::platform::is_prelogin() || crate::platform::is_locked() || {
                    match crate::platform::is_logon_ui() {
                        Ok(result) => result,
                        Err(e) => {
                            log::error!("Failed to detect logon UI: {:?}", e);
                            false
                        }
                    }
                }
            };
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let is_logon = || crate::platform::is_prelogin() || crate::platform::is_locked();
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let is_logon = || crate::platform::is_prelogin();

            let allow_logon_screen_password =
                crate::get_builtin_option(keys::OPTION_ALLOW_LOGON_SCREEN_PASSWORD) == "Y"
                    && is_logon();

            // Doc 53: the session broker moved this session here from another
            // GUI session (a login, logout or user switch) where the controller
            // had already been let in. Checked before the approve-mode gate on
            // purpose (user decision 2026-12-19): the person at this Mac just
            // logged in themselves; asking again would only stall the session.
            // Only the broker sets the flag, over its authorized `_broker`
            // link (`ipc::qrd_authorize_broker_peer`); a controller cannot.
            // 会话代理把会话从另一个图形会话移到这里（登录、注销或切换用户），控制端先前已获
            // 准。有意放在审批检查之前（用户 2026-12-19 决定）：坐在这台 Mac 前的人刚刚登录，再
            // 问一次只会让会话停住。这个标志只有代理能经已核对的 `_broker` 连接置位，控制端做不
            // 到。设了 2FA 的仍会要求。
            if self.qrd_broker_resume && err_msg.is_empty() {
                log::info!(
                    "#{} authorized without password: session moved here by the broker, from {}",
                    self.inner.id(),
                    lr.my_id
                );
                if !self.send_logon_response_and_keep_alive().await {
                    return false;
                }
                self.try_start_cm(lr.my_id.clone(), lr.my_name.clone(), self.authorized);
                return true;
            }

            if (password::approve_mode() == ApproveMode::Click && !allow_logon_screen_password)
                || password::approve_mode() == ApproveMode::Both && !password::has_valid_password()
            {
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                if should_use_terminal_os_login_scope(self.terminal, &lr.os_login.username) {
                    if let Some(keep_alive) = self.prepare_terminal_login_for_authorization().await
                    {
                        return keep_alive;
                    }
                }
                self.try_start_cm(lr.my_id, lr.my_name, false);
                if hbb_common::get_version_number(&lr.version)
                    >= hbb_common::get_version_number("1.2.0")
                {
                    self.send_login_error(crate::client::LOGIN_MSG_NO_PASSWORD_ACCESS)
                        .await;
                }
                return true;
            } else if self.same_account || self.is_recent_session(false) || self.qrd_handover_ok() {
                // LOCAL FORK: `same_account` means the rendezvous server matched the caller's
                // account against this machine's and both are bound to the same one, and
                // `qrd_check_same_account` found the login challenge signed by the device the
                // server named. The server's word rides in on PunchHole / FetchLocalAddr /
                // RequestRelay, which only the server can produce, over a signalling connection
                // checked with its public key: trusting it is trusting the server.
                //
                // Deliberately placed beside `is_recent_session`: that is upstream's existing
                // "skip the password" exit, and it is checked *after* the approve-mode gate
                // above, so an operator who set "click to accept" still gets asked. Being in
                // the same account loosens the password, not consent.
                //
                // What this rests on: a device bound to the account, or the server itself, can
                // reach every device in the account without a password. Acceptable on a private
                // deployment only.
                // `same_account` 表示 ID 服务器核对过双方绑定同一账号，并且
                // `qrd_check_same_account` 确认登录挑战由服务器点名的设备签了名。服务器的结论随
                // PunchHole / FetchLocalAddr / RequestRelay 到达，只有服务器能发出，信令连接又
                // 用其公钥校验：信任它就是信任服务器。
                // 有意与 `is_recent_session` 放在一起，排在上面的审批检查之后：设了“点击接受”的
                // 机器仍会询问。同账号放宽的是密码，不是本人同意。
                // 代价：绑定该账号的任一设备，或服务器本身，都能免密进入同账号的所有设备，只适
                // 合私有部署。
                if self.same_account {
                    log::info!(
                        "#{} authorized without password: same address-book account as {}",
                        self.inner.id(),
                        lr.my_id
                    );
                }
                if err_msg.is_empty() {
                    #[cfg(target_os = "linux")]
                    self.linux_headless_handle.wait_desktop_cm_ready().await;
                    if !self.send_logon_response_and_keep_alive().await {
                        return false;
                    }
                    self.try_start_cm(lr.my_id.clone(), lr.my_name.clone(), self.authorized);
                } else {
                    self.send_login_error(err_msg).await;
                }
            } else if lr.password.is_empty() {
                if err_msg.is_empty() {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if should_use_terminal_os_login_scope(self.terminal, &lr.os_login.username) {
                        if let Some(keep_alive) =
                            self.prepare_terminal_login_for_authorization().await
                        {
                            return keep_alive;
                        }
                    }
                    self.try_start_cm(lr.my_id, lr.my_name, false);
                } else {
                    self.send_login_error(
                        crate::client::LOGIN_MSG_DESKTOP_SESSION_NOT_READY_PASSWORD_EMPTY,
                    )
                    .await;
                }
            } else {
                let (failure, res) = self.check_failure(0).await;
                if !res {
                    return true;
                }
                if !self.validate_password(allow_logon_screen_password) {
                    self.update_failure_with_scope(failure, false, 0, FailureScope::Default);
                    self.check_update_temporary_password(false);
                    if err_msg.is_empty() {
                        self.send_login_error(crate::client::LOGIN_MSG_PASSWORD_WRONG)
                            .await;
                        self.try_start_cm(lr.my_id, lr.my_name, false);
                    } else {
                        self.send_login_error(
                            crate::client::LOGIN_MSG_DESKTOP_SESSION_NOT_READY_PASSWORD_WRONG,
                        )
                        .await;
                    }
                } else {
                    self.update_failure_with_scope(failure, true, 0, FailureScope::Default);
                    if err_msg.is_empty() {
                        #[cfg(target_os = "linux")]
                        self.linux_headless_handle.wait_desktop_cm_ready().await;
                        if !self.send_logon_response_and_keep_alive().await {
                            return false;
                        }
                        self.try_start_cm(lr.my_id, lr.my_name, self.authorized);
                    } else {
                        self.send_login_error(err_msg).await;
                    }
                }
            }
        } else if let Some(message::Union::Auth2fa(tfa)) = msg.union {
            // A 2FA response may arrive after click authorization has completed.
            // Ignore it unless this connection is still waiting for the response.
            // 只有仍在等 2FA 时才处理；点“接受”之后才到的应答不理会。
            if !self.awaiting_2fa {
                return true;
            }
            let (failure, res) = self.check_failure(1).await;
            if !res {
                return true;
            }
            if let Some(totp) = self.require_2fa.as_ref() {
                if let Ok(res) = totp.check_current(&tfa.code) {
                    if res {
                        self.update_failure(failure, true, 1);
                        self.require_2fa.take();
                        self.set_conn_audit_two_factor(ConnAuditTwoFactor::Totp);
                        if self.qrd_web.is_none() {
                            raii::AuthedConnID::set_session_2fa(self.session_key());
                        }
                        if !self.send_logon_response_and_keep_alive().await {
                            return false;
                        }
                        self.try_start_cm(
                            self.lr.my_id.to_owned(),
                            self.lr.my_name.to_owned(),
                            self.authorized,
                        );
                        if !tfa.hwid.is_empty()
                            && self.qrd_web.is_none()
                            && Self::enable_trusted_devices()
                        {
                            Config::add_trusted_device(TrustedDevice {
                                hwid: tfa.hwid,
                                time: hbb_common::get_time(),
                                id: self.lr.my_id.clone(),
                                name: self.lr.my_name.clone(),
                                platform: self.lr.my_platform.clone(),
                            });
                        }
                    } else {
                        self.update_failure(failure, false, 1);
                        self.send_login_error(crate::client::LOGIN_MSG_2FA_WRONG)
                            .await;
                    }
                }
            }
        } else if let Some(message::Union::TestDelay(t)) = msg.union {
            if t.from_client {
                let mut msg_out = Message::new();
                msg_out.set_test_delay(t);
                self.inner.send(msg_out.into());
            } else {
                if let Some(tm) = self.last_test_delay {
                    self.last_test_delay = None;
                    let new_delay = tm.elapsed().as_millis() as u32;
                    video_service::VIDEO_QOS
                        .lock()
                        .unwrap()
                        .user_network_delay(self.inner.id(), new_delay);
                    self.network_delay = new_delay;
                }
            }
        } else if let Some(message::Union::SwitchSidesResponse(_s)) = msg.union {
            #[cfg(feature = "flutter")]
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if let Some(lr) = _s.lr.clone().take() {
                SWITCH_SIDES_UUID
                    .lock()
                    .unwrap()
                    .retain(|_, v| v.0.elapsed() < Duration::from_secs(10));
                // Switch sides: the user here was controlling that computer and asked it to
                // control this one instead, with a one-time UUID. Its answer logs in without a
                // password, so the UUID is taken out before it is compared, lives 10 s and only
                // opens a remote desktop session.
                // 切换控制方向：本机用户原先在控制对方，带着一次性 UUID 请对方反过来控制本机。
                // 对方的应答不要密码即可登录，所以 UUID 先取出再比对、只留 10 秒，并且只能打开
                // 远程桌面。
                let uuid_old = SWITCH_SIDES_UUID.lock().unwrap().remove(&lr.my_id);
                if let Ok(uuid) = uuid::Uuid::from_slice(_s.uuid.to_vec().as_ref()) {
                    if let Some((_instant, uuid_old)) = uuid_old {
                        if uuid == uuid_old {
                            if lr.union.is_some() {
                                log::warn!(
                                    "Rejected switch sides response for non-remote-desktop session; closing connection"
                                );
                                self.send_login_error("Connection not allowed").await;
                                return false;
                            }
                            self.reset_session_scope_for_login();
                            self.handle_login_request_without_validation(&lr).await;
                            // Switching sides authorizes without a password, so it must not bypass
                            // the whitelist, which can be a locked policy pushed by the server.
                            if !self.check_id_whitelist().await {
                                return false;
                            }
                            // Nor the blacklist (doc 56 §8).
                            // 切换方向不要密码，所以白名单和黑名单都不能绕过。
                            if !self.check_qrd_blacklist_id().await {
                                return false;
                            }
                            self.from_switch = true;
                            self.set_conn_audit_primary_auth(ConnAuditPrimaryAuth::SwitchSides);
                            if !self.send_logon_response_and_keep_alive().await {
                                return false;
                            }
                            self.try_start_cm(
                                lr.my_id.clone(),
                                lr.my_name.clone(),
                                self.authorized,
                            );
                            #[cfg(not(any(target_os = "android", target_os = "ios")))]
                            self.try_start_cm_ipc();
                        }
                    }
                }
            }
        } else if self.authorized {
            if self.port_forward_socket.is_some() {
                return true;
            }
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if self.qrd_agent_refused(&msg) {
                return true;
            }
            match msg.union {
                #[allow(unused_mut)]
                Some(message::Union::MouseEvent(mut me)) => {
                    if self.is_authed_view_camera_conn() {
                        return true;
                    }
                    #[cfg(any(target_os = "android", target_os = "ios"))]
                    if let Err(e) = call_main_service_pointer_input("mouse", me.mask, me.x, me.y) {
                        log::debug!("call_main_service_pointer_input fail:{}", e);
                    }
                    if self.peer_keyboard_enabled() {
                        self.qrd_note_activity(crate::qrd_cm::ACT_MOUSE);
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if self.peer_keyboard_enabled() {
                        self.qrd_note_buttons(&me);
                        self.qrd_held.on_mouse(&me);
                        if is_left_up(&me) {
                            CLICK_TIME.store(get_time(), Ordering::SeqCst);
                        } else {
                            MOUSE_MOVE_TIME.store(get_time(), Ordering::SeqCst);
                        }
                        #[cfg(target_os = "macos")]
                        self.retina.on_mouse_event(&mut me, self.display_idx);
                        self.input_mouse(
                            me,
                            self.inner.id(),
                            self.lr.my_name.clone(),
                            self.peer_argb,
                            true,
                            self.show_my_cursor,
                        );
                    } else if self.show_my_cursor {
                        #[cfg(target_os = "macos")]
                        self.retina.on_mouse_event(&mut me, self.display_idx);
                        self.input_mouse(
                            me,
                            self.inner.id(),
                            self.lr.my_name.clone(),
                            self.peer_argb,
                            false,
                            true,
                        );
                    }
                    self.update_auto_disconnect_timer();
                }
                Some(message::Union::PointerDeviceEvent(pde)) => {
                    if self.is_authed_view_camera_conn() {
                        return true;
                    }
                    #[cfg(any(target_os = "android", target_os = "ios"))]
                    if let Err(e) = match pde.union {
                        Some(pointer_device_event::Union::TouchEvent(touch)) => match touch.union {
                            Some(touch_event::Union::PanStart(pan_start)) => {
                                call_main_service_pointer_input(
                                    "touch",
                                    4,
                                    pan_start.x,
                                    pan_start.y,
                                )
                            }
                            Some(touch_event::Union::PanUpdate(pan_update)) => {
                                call_main_service_pointer_input(
                                    "touch",
                                    5,
                                    pan_update.x,
                                    pan_update.y,
                                )
                            }
                            Some(touch_event::Union::PanEnd(pan_end)) => {
                                call_main_service_pointer_input("touch", 6, pan_end.x, pan_end.y)
                            }
                            _ => Ok(()),
                        },
                        _ => Ok(()),
                    } {
                        log::debug!("call_main_service_pointer_input fail:{}", e);
                    }
                    if self.peer_keyboard_enabled() {
                        self.qrd_note_activity(crate::qrd_cm::ACT_MOUSE);
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if self.peer_keyboard_enabled() {
                        MOUSE_MOVE_TIME.store(get_time(), Ordering::SeqCst);
                        self.input_pointer(pde, self.inner.id());
                    }
                    self.update_auto_disconnect_timer();
                }
                #[cfg(any(target_os = "ios"))]
                Some(message::Union::KeyEvent(..)) => {}
                #[cfg(any(target_os = "android"))]
                Some(message::Union::KeyEvent(mut me)) => {
                    if self.is_authed_view_camera_conn() {
                        return true;
                    }
                    let key = match me.mode.enum_value() {
                        Ok(KeyboardMode::Map) => {
                            Some(crate::keyboard::keycode_to_rdev_key(me.chr()))
                        }
                        Ok(KeyboardMode::Translate) => {
                            if let Some(key_event::Union::Chr(code)) = me.union {
                                Some(crate::keyboard::keycode_to_rdev_key(code & 0x0000FFFF))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                    .filter(crate::keyboard::is_modifier);

                    let is_press =
                        (me.press || me.down) && !(crate::is_modifier(&me) || key.is_some());

                    if let Some(key) = key {
                        if is_press {
                            self.pressed_modifiers.insert(key);
                        } else {
                            self.pressed_modifiers.remove(&key);
                        }
                    }

                    let mut modifiers = vec![];

                    for key in self.pressed_modifiers.iter() {
                        if let Some(control_key) = map_key_to_control_key(key) {
                            modifiers.push(EnumOrUnknown::new(control_key));
                        }
                    }

                    me.modifiers = modifiers;

                    let encode_result = me.write_to_bytes();

                    match encode_result {
                        Ok(data) => {
                            let result = call_main_service_key_event(&data);
                            if let Err(e) = result {
                                log::debug!("call_main_service_key_event fail: {}", e);
                            }
                        }
                        Err(e) => {
                            log::debug!("encode key event fail: {}", e);
                        }
                    }
                }
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                Some(message::Union::KeyEvent(me)) => {
                    if self.is_authed_view_camera_conn() {
                        return true;
                    }
                    if self.peer_keyboard_enabled() {
                        self.qrd_note_activity(crate::qrd_cm::ACT_KEYBOARD);
                        if is_enter(&me) {
                            CLICK_TIME.store(get_time(), Ordering::SeqCst);
                        }
                        // https://github.com/rustdesk/rustdesk/issues/8633
                        MOUSE_MOVE_TIME.store(get_time(), Ordering::SeqCst);

                        let key = match me.mode.enum_value() {
                            Ok(KeyboardMode::Map) => {
                                Some(crate::keyboard::keycode_to_rdev_key(me.chr()))
                            }
                            Ok(KeyboardMode::Translate) => {
                                if let Some(key_event::Union::Chr(code)) = me.union {
                                    Some(crate::keyboard::keycode_to_rdev_key(code & 0x0000FFFF))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        }
                        .filter(crate::keyboard::is_modifier);

                        // handle all down as press
                        // fix unexpected repeating key on remote linux, seems also fix abnormal alt/shift, which
                        // make sure all key are released
                        // https://github.com/rustdesk/rustdesk/issues/6793
                        let is_press = if cfg!(target_os = "linux") {
                            (me.press || me.down) && !(crate::is_modifier(&me) || key.is_some())
                        } else {
                            me.press
                        };

                        self.qrd_held.on_key(&me, is_press);
                        if is_press {
                            match me.union {
                                Some(key_event::Union::Unicode(_))
                                | Some(key_event::Union::Seq(_)) => {
                                    self.input_key(me, false);
                                }
                                _ => {
                                    self.input_key(me, true);
                                }
                            }
                        } else {
                            self.input_key(me, false);
                        }
                    }
                    self.update_auto_disconnect_timer();
                }
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                Some(message::Union::Clipboard(cb)) if self.qrd_web.is_some() => {
                    self.qrd_web_clipboard(vec![cb]);
                }
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                Some(message::Union::MultiClipboards(all)) if self.qrd_web.is_some() => {
                    self.qrd_web_clipboard(all.clipboards);
                }
                Some(message::Union::Clipboard(cb)) => {
                    if self.should_handle_text_clipboard_message() && self.clipboard_enabled() {
                        self.qrd_note_activity(crate::qrd_cm::ACT_CLIPBOARD);
                        // An AI pastes with Shift+Insert: terminals take the primary selection.
                        #[cfg(target_os = "linux")]
                        if let Some(text) = self.qrd_agent_text(&cb) {
                            crate::clipboard::queue_write(Some(self.inner.id()), move || {
                                crate::clipboard::set_text_clipboard_with_owner_sync(
                                    &text,
                                    ClipboardSide::Host,
                                )
                            });
                        } else {
                            crate::clipboard::update_clipboard_for(self.inner.id(), vec![cb]);
                        }
                        #[cfg(any(target_os = "macos", target_os = "windows"))]
                        crate::clipboard::update_clipboard_for(self.inner.id(), vec![cb]);
                        // ios as the controlled side is actually not supported for now.
                        // The following code is only used to preserve the logic of handling text clipboard on mobile.
                        #[cfg(target_os = "ios")]
                        {
                            let content = if cb.compress {
                                hbb_common::compress::decompress(&cb.content)
                            } else {
                                cb.content.into()
                            };
                            if let Ok(content) = String::from_utf8(content) {
                                let data =
                                    HashMap::from([("name", "clipboard"), ("content", &content)]);
                                if let Ok(data) = serde_json::to_string(&data) {
                                    let _ = crate::flutter::push_global_event(
                                        crate::flutter::APP_TYPE_MAIN,
                                        data,
                                    );
                                }
                            }
                        }
                        #[cfg(target_os = "android")]
                        crate::clipboard::handle_msg_clipboard(cb);
                    }
                }
                Some(message::Union::MultiClipboards(_mcb)) => {
                    if self.should_handle_text_clipboard_message() && self.clipboard_enabled() {
                        self.qrd_note_activity(crate::qrd_cm::ACT_CLIPBOARD);
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        update_clipboard(_mcb.clipboards, ClipboardSide::Host);
                        #[cfg(target_os = "android")]
                        crate::clipboard::handle_msg_multi_clipboards(_mcb);
                    }
                }
                #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                Some(message::Union::Cliprdr(clip)) => {
                    self.qrd_note_activity(crate::qrd_cm::ACT_FILE);
                    // The files are what a paste means from now on, not the text before them.
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if let Some(cliprdr::Union::FormatList(_)) = &clip.union {
                        crate::clipboard::WRITE_GATE.copied_here();
                    }
                    if let Some(cliprdr::Union::Files(files)) = &clip.union {
                        self.post_file_audit(
                            FileAuditType::RemoteReceive,
                            "",
                            files
                                .files
                                .iter()
                                .map(|f| (f.name.clone(), f.size as i64))
                                .collect::<Vec<(String, i64)>>(),
                            json!({}),
                        );
                    } else if let Some(clip) = msg_2_clip(clip) {
                        #[cfg(target_os = "windows")]
                        {
                            self.send_to_cm(ipc::Data::ClipboardFile(clip));
                        }
                        #[cfg(feature = "unix-file-copy-paste")]
                        if crate::is_support_file_copy_paste(&self.lr.version) {
                            let mut out_msgs = vec![];

                            #[cfg(target_os = "macos")]
                            if clipboard::platform::unix::macos::should_handle_msg(&clip) {
                                if let Err(e) = clipboard::ContextSend::make_sure_enabled() {
                                    log::error!("failed to restart clipboard context: {}", e);
                                } else {
                                    let _ =
                                        clipboard::ContextSend::proc(|context| -> ResultType<()> {
                                            context
                                                .server_clip_file(self.inner.id(), clip)
                                                .map_err(|e| e.into())
                                        });
                                }
                            } else {
                                out_msgs = unix_file_clip::serve_clip_messages(
                                    ClipboardSide::Host,
                                    clip,
                                    self.inner.id(),
                                );
                            }

                            #[cfg(not(target_os = "macos"))]
                            {
                                out_msgs = unix_file_clip::serve_clip_messages(
                                    ClipboardSide::Host,
                                    clip,
                                    self.inner.id(),
                                );
                            }

                            for msg in out_msgs.into_iter() {
                                if let Some(message::Union::Cliprdr(cliprdr)) = msg.union.as_ref() {
                                    if let Some(cliprdr::Union::Files(files)) =
                                        cliprdr.union.as_ref()
                                    {
                                        self.post_file_audit(
                                            FileAuditType::RemoteSend,
                                            "",
                                            files
                                                .files
                                                .iter()
                                                .map(|f| (f.name.clone(), f.size as i64))
                                                .collect::<Vec<(String, i64)>>(),
                                            json!({}),
                                        );
                                        continue;
                                    }
                                }
                                self.send(msg).await;
                            }
                        }
                    }
                }
                Some(message::Union::FileAction(fa)) => {
                    let mut handle_fa = self.file_transfer.is_some();
                    if !handle_fa {
                        if let Some(file_action::Union::Send(s)) = fa.union.as_ref() {
                            if JobType::from_proto(s.file_type) == JobType::Printer {
                                handle_fa = true;
                            }
                        }
                    }
                    if handle_fa {
                        self.qrd_note_activity(crate::qrd_cm::ACT_FILE);
                        if self.delayed_read_dir.is_some() {
                            if let Some(file_action::Union::ReadDir(rd)) = fa.union {
                                self.delayed_read_dir = Some(rd.into());
                            }
                            return true;
                        }
                        if crate::get_builtin_option(keys::OPTION_ONE_WAY_FILE_TRANSFER) == "Y" {
                            let mut job_id = None;
                            match &fa.union {
                                Some(file_action::Union::Send(s)) => {
                                    job_id = Some(s.id);
                                }
                                Some(file_action::Union::RemoveFile(rf)) => {
                                    job_id = Some(rf.id);
                                }
                                Some(file_action::Union::Rename(r)) => {
                                    job_id = Some(r.id);
                                }
                                Some(file_action::Union::Create(c)) => {
                                    job_id = Some(c.id);
                                }
                                Some(file_action::Union::RemoveDir(rd)) => {
                                    job_id = Some(rd.id);
                                }
                                _ => {}
                            }
                            if let Some(job_id) = job_id {
                                self.send(fs::new_error(job_id, "one-way-file-transfer-tip", 0))
                                    .await;
                                return true;
                            }
                        }
                        match fa.union {
                            Some(file_action::Union::ReadEmptyDirs(rd)) => {
                                self.read_empty_dirs(&rd.path, rd.include_hidden);
                            }
                            Some(file_action::Union::ReadDir(rd)) => {
                                self.read_dir(rd.into());
                            }
                            Some(file_action::Union::AllFiles(f)) => {
                                if crate::common::need_fs_cm_send_files() {
                                    self.send_fs(ipc::FS::ReadAllFiles {
                                        path: f.path,
                                        id: f.id,
                                        include_hidden: f.include_hidden,
                                        conn_id: self.inner.id(),
                                    });
                                } else {
                                    match fs::get_recursive_files(&f.path, f.include_hidden) {
                                        Err(err) => {
                                            log::error!(
                                                "Failed to get recursive files for {}: {}",
                                                fs::qrd_name_for_log(&f.path),
                                                err
                                            );
                                            self.send(fs::new_error(f.id, err, -1)).await;
                                        }
                                        Ok(files) => {
                                            if let Err(msg) =
                                                crate::ui_cm_interface::check_file_count_limit(
                                                    files.len(),
                                                )
                                            {
                                                self.send(fs::new_error(f.id, msg, -1)).await;
                                            } else {
                                                self.send(fs::new_dir(f.id, f.path, files)).await;
                                            }
                                        }
                                    }
                                }
                            }
                            Some(file_action::Union::Send(s)) => {
                                // server to client
                                let id = s.id;
                                let path = s.path.clone();
                                let job_type = JobType::from_proto(s.file_type);
                                match job_type {
                                    JobType::Generic => {
                                        let od = can_enable_overwrite_detection(
                                            get_version_number(&self.lr.version),
                                        );
                                        if crate::common::need_fs_cm_send_files() {
                                            // Delegate file reading to CM on Windows
                                            self.cm_read_job_ids.insert(id);
                                            self.send_fs(ipc::FS::ReadFile {
                                                path,
                                                id,
                                                file_num: s.file_num,
                                                include_hidden: s.include_hidden,
                                                conn_id: self.inner.id(),
                                                overwrite_detection: od,
                                            });
                                        } else {
                                            // Handle file reading in Connection on non-Windows
                                            let data_source =
                                                fs::DataSource::FilePath(PathBuf::from(&path));
                                            self.create_and_start_read_job(
                                                id,
                                                job_type,
                                                data_source,
                                                s.file_num,
                                                s.include_hidden,
                                                od,
                                                path,
                                                true, // check file count limit
                                            )
                                            .await;
                                        }
                                    }
                                    JobType::Printer => {
                                        if let Some((_, _, data)) = self
                                            .printer_data
                                            .iter()
                                            .position(|(_, p, _)| *p == path)
                                            .map(|index| self.printer_data.remove(index))
                                        {
                                            let data_source = fs::DataSource::MemoryCursor(
                                                std::io::Cursor::new(data),
                                            );
                                            // Printer jobs don't need file count limit check
                                            self.create_and_start_read_job(
                                                id,
                                                job_type,
                                                data_source,
                                                s.file_num,
                                                s.include_hidden,
                                                true, // always enable overwrite detection for printer
                                                path,
                                                false, // no file count limit for printer
                                            )
                                            .await;
                                        } else {
                                            // Ignore this message if the printer data is not found
                                            return true;
                                        }
                                    }
                                }
                                self.file_transferred = true;
                            }
                            Some(file_action::Union::Receive(r)) => {
                                // client to server
                                // note: 1.1.10 introduced identical file detection, which breaks original logic of send/recv files
                                // whenever got send/recv request, check peer version to ensure old version of rustdesk
                                let od = can_enable_overwrite_detection(get_version_number(
                                    &self.lr.version,
                                ));
                                self.send_fs(ipc::FS::NewWrite {
                                    path: r.path.clone(),
                                    id: r.id,
                                    file_num: r.file_num,
                                    files: r
                                        .files
                                        .to_vec()
                                        .drain(..)
                                        .map(|f| (f.name, f.modified_time))
                                        .collect(),
                                    overwrite_detection: od,
                                    total_size: r.total_size,
                                    conn_id: self.inner.id(),
                                    qrd_keep: self.qrd_drop_owner(r.id),
                                });
                                self.post_file_audit(
                                    FileAuditType::RemoteReceive,
                                    &r.path,
                                    Self::get_files_for_audit(fs::JobType::Generic, r.files),
                                    json!({}),
                                );
                                self.file_transferred = true;
                            }
                            Some(file_action::Union::RemoveDir(d)) => {
                                self.send_fs(ipc::FS::RemoveDir {
                                    path: d.path.clone(),
                                    id: d.id,
                                    recursive: d.recursive,
                                });
                                self.file_remove_log_control.on_remove_dir(d);
                            }
                            Some(file_action::Union::RemoveFile(f)) => {
                                self.send_fs(ipc::FS::RemoveFile {
                                    path: f.path.clone(),
                                    id: f.id,
                                    file_num: f.file_num,
                                });
                                self.file_remove_log_control.on_remove_file(f);
                            }
                            Some(file_action::Union::Create(c)) => {
                                self.send_fs(ipc::FS::CreateDir {
                                    path: c.path.clone(),
                                    id: c.id,
                                });
                                self.send_to_cm(ipc::Data::FileTransferLog((
                                    "create_dir".to_string(),
                                    serde_json::to_string(&FileActionLog {
                                        id: c.id,
                                        conn_id: self.inner.id(),
                                        path: c.path,
                                        dir: true,
                                    })
                                    .unwrap_or_default(),
                                )));
                            }
                            Some(file_action::Union::Cancel(c)) => {
                                self.send_fs(ipc::FS::CancelWrite { id: c.id });
                                let _ = self.cm_read_job_ids.remove(&c.id);
                                self.qrd_file_queue.forget(c.id);
                                self.qrd_pause_reading();
                                self.send_fs(ipc::FS::CancelRead {
                                    id: c.id,
                                    conn_id: self.inner.id(),
                                });
                                if let Some(job) = fs::remove_job(c.id, &mut self.read_jobs) {
                                    self.send_to_cm(ipc::Data::FileTransferLog((
                                        "transfer".to_string(),
                                        fs::serialize_transfer_job(&job, false, true, ""),
                                    )));
                                }
                            }
                            Some(file_action::Union::SendConfirm(r)) => {
                                if let Some(job) = fs::get_job(r.id, &mut self.read_jobs) {
                                    job.confirm(&r).await;
                                } else if self.cm_read_job_ids.contains(&r.id) {
                                    // Forward to CM for CM-read jobs
                                    self.send_fs(ipc::FS::SendConfirmForRead {
                                        id: r.id,
                                        file_num: r.file_num,
                                        skip: r.skip(),
                                        offset_blk: r.offset_blk(),
                                        conn_id: self.inner.id(),
                                    });
                                } else {
                                    if let Ok(sc) = r.write_to_bytes() {
                                        self.send_fs(ipc::FS::SendConfirm(sc));
                                    }
                                }
                            }
                            Some(file_action::Union::Rename(r)) => {
                                self.send_fs(ipc::FS::Rename {
                                    id: r.id,
                                    path: r.path.clone(),
                                    new_name: r.new_name.clone(),
                                });
                                self.send_to_cm(ipc::Data::FileTransferLog((
                                    "rename".to_string(),
                                    serde_json::to_string(&FileRenameLog {
                                        conn_id: self.inner.id(),
                                        path: r.path,
                                        new_name: r.new_name,
                                    })
                                    .unwrap_or_default(),
                                )));
                            }
                            _ => {}
                        }
                    }
                }
                Some(message::Union::FileResponse(fr)) => match fr.union {
                    Some(file_response::Union::Block(block)) => {
                        self.qrd_note_activity(crate::qrd_cm::ACT_FILE);
                        self.send_fs(ipc::FS::WriteBlock {
                            id: block.id,
                            file_num: block.file_num,
                            data: block.data,
                            compressed: block.compressed,
                        });
                    }
                    Some(file_response::Union::Done(d)) => {
                        self.send_fs(ipc::FS::WriteDone {
                            id: d.id,
                            file_num: d.file_num,
                        });
                    }
                    Some(file_response::Union::Digest(d)) => self.send_fs(ipc::FS::CheckDigest {
                        id: d.id,
                        file_num: d.file_num,
                        file_size: d.file_size,
                        last_modified: d.last_modified,
                        is_upload: true,
                        is_resume: d.is_resume,
                    }),
                    Some(file_response::Union::Error(e)) => {
                        self.send_fs(ipc::FS::WriteError {
                            id: e.id,
                            file_num: e.file_num,
                            err: e.error,
                        });
                    }
                    _ => {}
                },
                Some(message::Union::Misc(misc)) => match misc.union {
                    Some(misc::Union::SwitchDisplay(s)) => {
                        self.handle_switch_display(s).await;
                    }
                    Some(misc::Union::CaptureDisplays(displays)) => {
                        let add = displays.add.iter().map(|d| *d as usize).collect::<Vec<_>>();
                        let sub = displays.sub.iter().map(|d| *d as usize).collect::<Vec<_>>();
                        let set = displays.set.iter().map(|d| *d as usize).collect::<Vec<_>>();
                        self.capture_displays(&add, &sub, &set).await;
                    }
                    // CP-13 (doc 46): like macOS, adding or removing a display
                    // changes the host's desktop, so it needs keyboard/mouse control.
                    #[cfg(windows)]
                    Some(misc::Union::ToggleVirtualDisplay(t)) => {
                        if !self.view_camera && self.keyboard {
                            self.toggle_virtual_display(t).await;
                        }
                    }
                    #[cfg(target_os = "macos")]
                    Some(misc::Union::ToggleVirtualDisplay(t)) => {
                        if !self.view_camera && self.keyboard {
                            self.toggle_mac_virtual_display(t).await;
                        }
                    }
                    Some(misc::Union::TogglePrivacyMode(t)) => {
                        if !self.view_camera {
                            self.toggle_privacy_mode(t).await;
                        }
                    }
                    Some(misc::Union::ChatMessage(c)) => {
                        self.send_to_cm(ipc::Data::ChatMessage { text: c.text });
                        self.chat_unanswered = true;
                        self.update_auto_disconnect_timer();
                    }
                    Some(misc::Union::Option(o)) => {
                        if self.authed_conn_type() == Some(AuthConnType::Remote) {
                            self.update_options(&o).await;
                        } else if let Some(option) = self.scoped_update_option_message(&o) {
                            self.update_options(&option).await;
                        }
                    }
                    Some(misc::Union::RefreshVideo(r)) => {
                        if self.should_handle_render_broadcast_message() {
                            if r {
                                // Refresh all videos.
                                // Compatibility with old versions and sciter(remote).
                                self.refresh_video_display(None);
                            }
                            self.update_auto_disconnect_timer();
                        }
                    }
                    Some(misc::Union::RefreshVideoDisplay(display)) => {
                        if self.should_handle_render_broadcast_message() {
                            self.refresh_video_display(Some(display as usize));
                            self.update_auto_disconnect_timer();
                        }
                    }
                    Some(misc::Union::VideoReceived(_)) => {
                        video_service::notify_video_frame_fetched_by_conn_id(
                            self.inner.id,
                            Some(Instant::now().into()),
                        );
                    }
                    // legacy 1.6.0: FileVault-aware restart (qrd_restart.rs).
                    // Same permission as the plain restart below.
                    #[cfg(target_os = "macos")]
                    Some(misc::Union::QrdAuthRestart(mut r)) => {
                        // 1.8 (FileVault auth-restart hardening): move the credentials out of the message at once.
                        // 立刻把凭据移出消息；下面每条不使用它们的分支都要先抹掉。
                        let username = std::mem::take(&mut r.username);
                        let password = std::mem::take(&mut r.password);
                        drop(r);
                        if !self.restart {
                            let (mut u, mut p) = (username, password);
                            zeroize::Zeroize::zeroize(&mut u);
                            zeroize::Zeroize::zeroize(&mut p);
                            Self::send_auth_restart_result(
                                &mut self.inner,
                                Err("not_permitted".to_owned()),
                            );
                        } else if QRD_AUTH_RESTART_BUSY.swap(true, Ordering::SeqCst) {
                            let (mut u, mut p) = (username, password);
                            zeroize::Zeroize::zeroize(&mut u);
                            zeroize::Zeroize::zeroize(&mut p);
                            log::info!("#{} secure restart already in progress", self.inner.id);
                            Self::send_auth_restart_result(
                                &mut self.inner,
                                Err(crate::qrd_restart::ERR_GENERIC.to_owned()),
                            );
                        } else {
                            log::info!("#{} secure restart requested", self.inner.id);
                            // The service may take up to 30 s; the controller
                            // declares the peer dead after 8 s without data, so the
                            // session loop keeps running and the result is sent
                            // from here when it arrives.
                            let mut inner = self.inner.clone();
                            let (by, ip) = (self.lr.my_id.clone(), self.ip.clone());
                            tokio::spawn(async move {
                                let conn_id = inner.id;
                                let reason =
                                    match crate::qrd_restart::request(username, password).await {
                                        Ok(x) => x,
                                        Err(e) => {
                                            log::warn!(
                                            "#{conn_id} secure restart: service unreachable: {e}"
                                        );
                                            Err("unavailable".to_owned())
                                        }
                                    };
                                // Alarm only on credential failures and lockouts; an
                                // unavailable service is not an authentication attempt.
                                if let Err(reason) = &reason {
                                    if reason == crate::qrd_restart::REASON_LOCKED
                                        || reason == crate::qrd_restart::REASON_AUTH_FAILED
                                    {
                                        Self::post_alarm_raw(
                                            conn_id,
                                            QRD_ALARM_AUTH_RESTART_FAILED,
                                            json!({ "reason": reason }),
                                        );
                                    }
                                }
                                let result =
                                    reason.map_err(|_| crate::qrd_restart::ERR_GENERIC.to_owned());
                                if result.is_ok() {
                                    Self::post_alarm_raw(
                                        conn_id,
                                        QRD_ALARM_AUTH_RESTART,
                                        json!({ "event": "auth_restart", "by": by, "ip": ip }),
                                    );
                                }
                                Self::send_auth_restart_result(&mut inner, result);
                                QRD_AUTH_RESTART_BUSY.store(false, Ordering::SeqCst);
                            });
                        }
                    }
                    // Doc 58: the controller asks for the connection window of this host.
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::QrdShowCm(_)) => self.qrd_show_cm(),
                    // Session-menu log out: log out the user session (qrd_logout.rs). Same
                    // permission as restart.
                    Some(misc::Union::QrdLogout(_)) => {
                        if !self.restart {
                            Self::send_logout_failed(&mut self.inner, "not_permitted");
                        } else {
                            log::info!("#{} log-out requested by {}", self.inner.id, self.lr.my_id);
                            // Who logged the user out, like auth-restart.
                            self.post_alarm_audit_raw(
                                QRD_ALARM_REMOTE_LOGOUT,
                                json!({ "event": "logout", "by": self.lr.my_id.clone(), "ip": self.ip.clone() }),
                            );
                            // Up to 10 s on macOS; off the session loop.
                            let mut inner = self.inner.clone();
                            tokio::spawn(async move {
                                let result = match crate::qrd_logout::request().await {
                                    Ok(r) => r,
                                    Err(e) => Err(format!("service unreachable: {e}")),
                                };
                                if let Err(e) = result {
                                    Self::send_logout_failed(&mut inner, &e);
                                }
                            });
                        }
                    }
                    Some(misc::Union::RestartRemoteDevice(_)) => {
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        if self.restart {
                            // QRDesk (doc 36 §5.2): Linux through the root service.
                            #[cfg(target_os = "linux")]
                            {
                                let id = self.inner.id;
                                tokio::spawn(async move {
                                    match crate::qrd_reboot_linux::linux_reboot().await {
                                        Ok(Ok(())) => log::info!("#{id} restart by the peer"),
                                        Ok(Err(e)) => log::error!("#{id} restart failed: {e}"),
                                        Err(e) => {
                                            log::error!("#{id} restart: service unreachable: {e}")
                                        }
                                    }
                                });
                            }
                            // force_reboot, not work on linux vm and macos 14
                            #[cfg(target_os = "windows")]
                            match system_shutdown::force_reboot() {
                                Ok(_) => log::info!("Restart by the peer"),
                                Err(e) => log::error!("Failed to restart: {}", e),
                            }
                            #[cfg(target_os = "macos")]
                            match system_shutdown::reboot() {
                                Ok(_) => log::info!("Restart by the peer"),
                                Err(e) => log::error!("Failed to restart: {}", e),
                            }
                        }
                    }
                    #[cfg(windows)]
                    Some(misc::Union::ElevationRequest(r)) => match r.union {
                        Some(elevation_request::Union::Direct(_)) => {
                            self.handle_elevation_request(portable_client::StartPara::Direct)
                                .await;
                        }
                        Some(elevation_request::Union::Logon(r)) => {
                            self.handle_elevation_request(portable_client::StartPara::Logon(
                                r.username, r.password,
                            ))
                            .await;
                        }
                        _ => {}
                    },
                    Some(misc::Union::AudioFormat(format)) => {
                        if !self.disable_audio {
                            // Drop the audio sender previously.
                            drop(std::mem::replace(&mut self.audio_sender, None));
                            self.audio_sender = Some(start_audio_thread());
                            self.audio_sender
                                .as_ref()
                                .map(|a| allow_err!(a.send(MediaData::AudioFormat(format))));
                        }
                    }
                    #[cfg(feature = "flutter")]
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::SwitchSidesRequest(s)) => {
                        if let Ok(uuid) = uuid::Uuid::from_slice(&s.uuid.to_vec()[..]) {
                            crate::server::insert_pending_switch_sides_uuid(
                                self.lr.my_id.clone(),
                                uuid.clone(),
                            );
                            crate::run_me(vec![
                                "--connect",
                                &self.lr.my_id,
                                "--switch_uuid",
                                uuid.to_string().as_ref(),
                            ])
                            .ok();
                            self.on_close("switch sides", false).await;
                            return false;
                        }
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::ChangeResolution(r)) => {
                        if !self.view_camera {
                            self.change_resolution(None, &r);
                        }
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::ChangeDisplayResolution(dr)) => {
                        if !self.view_camera {
                            self.change_resolution(Some(dr.display as _), &dr.resolution);
                        }
                    }
                    Some(misc::Union::AutoAdjustFps(fps)) => video_service::VIDEO_QOS
                        .lock()
                        .unwrap()
                        .user_auto_adjust_fps(self.inner.id(), fps),
                    Some(misc::Union::ClientRecordStatus(status)) => video_service::VIDEO_QOS
                        .lock()
                        .unwrap()
                        .user_record(self.inner.id(), status),
                    #[cfg(windows)]
                    Some(misc::Union::SelectedSid(sid)) => {
                        if let Some(current_process_sid) =
                            crate::platform::get_current_process_session_id()
                        {
                            let sessions = crate::platform::get_available_sessions(false);
                            if crate::platform::is_installed()
                                && crate::platform::is_share_rdp()
                                && raii::AuthedConnID::non_port_forward_conn_count() == 1
                                && sessions.len() > 1
                                && current_process_sid != sid
                                && sessions.iter().any(|e| e.sid == sid)
                            {
                                std::thread::spawn(move || {
                                    let _ = ipc::connect_to_user_session(Some(sid));
                                });
                                return false;
                            }
                            if self.file_transfer.is_some() {
                                if let Some(request) = self.delayed_read_dir.take() {
                                    self.read_dir(request);
                                }
                            } else if self.view_camera {
                                self.try_sub_camera_displays();
                            } else if !self.terminal {
                                self.try_sub_monitor_services();
                            }
                        }
                    }
                    Some(misc::Union::MessageQuery(mq)) => {
                        if let Some(msg_out) = video_service::make_display_changed_msg(
                            mq.switch_display as _,
                            None,
                            self.video_source(),
                        ) {
                            self.send(msg_out).await;
                        }
                    }
                    // Doc 63 §6: defined, not implemented yet. The two results only ever go
                    // to the controller.
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::QrdHeld(held)) => {
                        if self.peer_keyboard_enabled() {
                            let inputs = self.qrd_held.on_report(&held);
                            self.qrd_held_input(inputs, "report");
                        }
                    }
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::QrdOsPassword(request)) => {
                        self.qrd_on_os_password(request).await;
                    }
                    Some(misc::Union::QrdOsPasswordResult(_))
                    | Some(misc::Union::QrdUiQuery(_))
                    | Some(misc::Union::QrdPowerResult(_))
                    | Some(misc::Union::QrdUiTree(_)) => {}
                    // Doc 71 §3.2, §6.5: browser sessions only. A native session may send any
                    // Misc, so the handlers put here must check `qrd_web` themselves.
                    // 只用于浏览器会话。原生会话可以发任何 Misc，写在这里的处理要自己核对 `qrd_web`。
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::QrdWebFile(m)) => return self.qrd_on_web_file(m).await,
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::QrdWebLock(l)) => self.qrd_on_web_lock(l),
                    _ => {}
                },
                Some(message::Union::AudioFrame(frame)) => {
                    if !self.disable_audio {
                        if let Some(sender) = &self.audio_sender {
                            allow_err!(sender.send(MediaData::AudioFrame(Box::new(frame))));
                        } else {
                            log::warn!(
                                "Processing audio frame without the voice call audio sender."
                            );
                        }
                    }
                }
                Some(message::Union::VoiceCallRequest(request)) => {
                    if request.is_connect {
                        self.voice_call_request_timestamp = Some(
                            NonZeroI64::new(request.req_timestamp)
                                .unwrap_or(NonZeroI64::new(get_time()).unwrap()),
                        );
                        // Notify the connection manager.
                        self.send_to_cm(Data::VoiceCallIncoming);
                    } else {
                        self.close_voice_call().await;
                    }
                }
                Some(message::Union::VoiceCallResponse(_response)) => {
                    // TODO: Maybe we can do a voice call from cm directly.
                }
                Some(message::Union::ScreenshotRequest(request)) => {
                    if let Some(tx) = self.inner.tx.clone() {
                        crate::video_service::set_take_screenshot(
                            self.video_source(),
                            request.display as _,
                            request.sid.clone(),
                            tx,
                        );
                        self.refresh_video_display(Some(request.display as usize));
                    }
                }
                Some(message::Union::TerminalAction(action)) => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    allow_err!(self.handle_terminal_action(action).await);
                    #[cfg(any(target_os = "android", target_os = "ios"))]
                    log::warn!("Terminal action received but not supported on this platform");
                }
                _ => {}
            }
        }
        true
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn fill_terminal_user_token(
        &mut self,
        _username: &str,
        _password: &str,
    ) -> Option<&'static str> {
        self.terminal_user_token = Some(TerminalUserToken::SelfUser);
        None
    }

    // Try to fill user token for terminal connection.
    // If username is empty, use the user token of the current session.
    // If username is not empty, try to logon and check if the user is an administrator.
    //    If the user is an administrator, use the user token of current process (SYSTEM).
    //    If the user is not an administrator, return an error message.
    // Note: Only local and domain users are supported, Microsoft account (online account) not supported for now.
    #[cfg(target_os = "windows")]
    fn fill_terminal_user_token(&mut self, username: &str, password: &str) -> Option<&'static str> {
        // No need to check if the password is empty.
        if !username.is_empty() {
            return self.handle_administrator_check(username, password);
        }

        if crate::platform::is_prelogin() {
            self.terminal_user_token = None;
            return Some("No active console user logged on, please connect and logon first.");
        }

        if crate::platform::is_installed() {
            return self.handle_installed_user();
        }

        self.terminal_user_token = Some(TerminalUserToken::SelfUser);
        None
    }

    /// Terminal: the given Windows account must log in and be an administrator; every failure gives
    /// the same message.
    ///
    /// 终端：所给 Windows 账号须能登录且是管理员；任何失败都给同一提示。
    #[cfg(target_os = "windows")]
    fn handle_administrator_check(
        &mut self,
        username: &str,
        password: &str,
    ) -> Option<&'static str> {
        let check_admin_res =
            crate::platform::get_logon_user_token(username, password).map(|token| {
                let is_token_admin = crate::platform::is_user_token_admin(token);
                unsafe {
                    hbb_common::allow_err!(CloseHandle(HANDLE(token as _)));
                };
                is_token_admin
            });
        match check_admin_res {
            Ok(Ok(b)) => {
                if b {
                    self.terminal_user_token = Some(TerminalUserToken::SelfUser);
                    None
                } else {
                    Some(TERMINAL_OS_LOGIN_FAILED_MSG)
                }
            }
            Ok(Err(e)) => {
                log::error!("Failed to check if the user is an administrator: {}", e);
                Some(TERMINAL_OS_LOGIN_FAILED_MSG)
            }
            Err(e) => {
                log::error!("Failed to get logon user token: {}", e);
                Some(TERMINAL_OS_LOGIN_FAILED_MSG)
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn handle_installed_user(&mut self) -> Option<&'static str> {
        let session_id = crate::platform::get_current_session_id(true);
        if session_id == 0xFFFFFFFF {
            return Some("Failed to get current session id.");
        }
        let token = crate::platform::get_user_token(session_id, true);
        if !token.is_null() {
            match crate::platform::ensure_primary_token(token) {
                Ok(t) => {
                    self.terminal_user_token = Some(TerminalUserToken::CurrentLogonUser(
                        crate::terminal_service::UserToken::new(t as usize),
                    ));
                }
                Err(e) => {
                    log::error!("Failed to ensure primary token: {}", e);
                    self.terminal_user_token = Some(TerminalUserToken::CurrentLogonUser(
                        crate::terminal_service::UserToken::new(token as usize),
                    ));
                }
            }
            None
        } else {
            log::error!(
                "Failed to get user token for terminal action, {}",
                std::io::Error::last_os_error()
            );
            Some("Failed to get user token.")
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn prepare_terminal_login_for_authorization(&mut self) -> Option<bool> {
        if !self.terminal || self.terminal_user_token.is_some() {
            return None;
        }

        #[derive(Copy, Clone)]
        enum TerminalAuthorizationMode {
            OsLogin {
                failure: (FailureEntry, i32),
                scope: FailureScope,
            },
            SessionUser,
        }

        let normalized_username = self.lr.os_login.username.trim().to_owned();
        let auth_mode = if should_use_terminal_os_login_scope(self.terminal, &normalized_username) {
            // Check failure state
            let failure_scope = FailureScope::TerminalOsLogin;
            let (failure, res) = self.check_failure_with_scope(0, failure_scope).await;
            if !res {
                log::warn!(
                    "OS credential login blocked by failure policy: ip={} conn_id={} scope={:?}",
                    self.ip,
                    self.inner.id(),
                    failure_scope
                );
                // Terminal OS login is sensitive. Close this connection instead of keeping it
                // alive for retries on the same socket after a rate-limit block.
                return Some(false);
            }
            TerminalAuthorizationMode::OsLogin {
                failure,
                scope: failure_scope,
            }
        } else {
            TerminalAuthorizationMode::SessionUser
        };

        let is_terminal_os_login = matches!(auth_mode, TerminalAuthorizationMode::OsLogin { .. });
        let failure_scope = match auth_mode {
            TerminalAuthorizationMode::OsLogin { scope, .. } => scope,
            TerminalAuthorizationMode::SessionUser => FailureScope::Default,
        };

        let username = normalized_username;
        let password = self.lr.os_login.password.clone();
        let terminal_login_error = {
            #[cfg(target_os = "windows")]
            {
                // Concurrency gate for terminal OS login with credentials, to prevent brute-force attacks.
                let _os_login_concurrency_guard = if is_terminal_os_login {
                    let guard = try_acquire_os_credential_login_gate();
                    if guard.is_err() {
                        log::warn!(
                            "OS credential login blocked by concurrency gate: ip={} conn_id={} scope={:?}",
                            self.ip,
                            self.inner.id(),
                            failure_scope
                        );
                        self.send_login_error("Please try 1 minute later").await;
                        sleep(1.).await;
                        self.post_alarm_audit(
                            AlarmAuditType::TerminalOsLoginConcurrency,
                            json!({
                                "ip": self.ip,
                                "id": self.lr.my_id.clone(),
                                "name": self.lr.my_name.clone(),
                            }),
                        );
                        return Some(false);
                    }
                    guard.ok()
                } else {
                    None
                };
                self.fill_terminal_user_token(&username, &password)
            }
            #[cfg(not(target_os = "windows"))]
            {
                self.fill_terminal_user_token(&username, &password)
            }
        };
        if let Some(msg) = terminal_login_error {
            if let TerminalAuthorizationMode::OsLogin { failure, scope } = auth_mode {
                self.update_failure_with_scope(failure, false, 0, scope);
            }
            let auth_context = if is_terminal_os_login {
                "OS credential login verification"
            } else {
                "Terminal session-user authorization"
            };
            log::warn!(
                "{} failed: ip={} conn_id={} scope={:?} msg='{}'",
                auth_context,
                self.ip,
                self.inner.id(),
                failure_scope,
                msg
            );
            self.send_login_error(msg).await;
            sleep(1.).await;
            return Some(false);
        }
        if let TerminalAuthorizationMode::OsLogin { failure, scope } = auth_mode {
            self.update_failure_with_scope(failure, true, 0, scope);
        }

        if let Some(is_user) =
            terminal_service::is_service_specified_user(&self.terminal_service_id)
        {
            if let Some(user_token) = &self.terminal_user_token {
                let has_service_token = user_token.to_terminal_service_token().is_some();
                if is_user != has_service_token {
                    log::error!(
                        "Terminal service user mismatch: ip={} conn_id={} service_is_user={} has_service_token={}. The service ID may have been manually changed in the configuration, causing validation to fail.",
                        self.ip,
                        self.inner.id(),
                        is_user,
                        has_service_token
                    );
                    // No need to translate the following message, because it is in an abnormal case.
                    self.send_login_error("Terminal service user mismatch detected.")
                        .await;
                    sleep(1.).await;
                    return Some(false);
                }
            }
        }
        if is_terminal_os_login {
            self.try_start_cm_ipc();
        }
        None
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    async fn prepare_terminal_login_for_authorization(&mut self) -> Option<bool> {
        None
    }

    // Try to parse connection IP as IPv6 address, returning /64, /56, and /48 prefixes.
    // Parsing an IPv4 address just returns None.
    // note: we specifically don't use hbb_common::is_ipv6_str to avoid divergence issues
    // between its regex and the system std::net::Ipv6Addr implementation.
    fn get_ipv6_prefixes(&self) -> Option<(String, String, String)> {
        fn mask_u128(addr: u128, prefix: u8) -> u128 {
            let mask = if prefix == 0 || prefix > 128 {
                0
            } else {
                (!0u128) << (128 - prefix)
            };
            addr & mask
        }
        // eliminate zone-ids like "fe80::1%eth0"
        let ip_only = self.ip.split('%').next().unwrap_or(&self.ip).trim();
        let ip = Ipv6Addr::from_str(ip_only).ok()?;

        let as_u128 = u128::from_be_bytes(ip.octets());

        let p64 = Ipv6Addr::from(mask_u128(as_u128, 64).to_be_bytes()).to_string() + "/64";
        let p56 = Ipv6Addr::from(mask_u128(as_u128, 56).to_be_bytes()).to_string() + "/56";
        let p48 = Ipv6Addr::from(mask_u128(as_u128, 48).to_be_bytes()).to_string() + "/48";

        Some((p64, p56, p48))
    }

    /// [`Self::update_failure_with_scope`] for the ordinary logins.
    fn update_failure(&self, failure: (FailureEntry, i32), remove: bool, i: usize) {
        self.update_failure_with_scope(failure, remove, i, FailureScope::Default);
    }

    /// Counts a failed login, or forgets the address after a good one (`remove`). IPv6 also
    /// counts by /64, /56 and /48, since one host can use many addresses. OS account logins
    /// have their own global policy.
    ///
    /// 登录失败时计数；成功（`remove`）则清掉该地址。IPv6 还按 /64、/56、/48 前缀计数，因为一台
    /// 机器可以换很多地址。操作系统账号登录另用全局策略。
    fn update_failure_with_scope(
        &self,
        (failure, time): (FailureEntry, i32),
        remove: bool,
        i: usize,
        scope: FailureScope,
    ) {
        let os_credential_scope = matches!(scope, FailureScope::TerminalOsLogin);
        if os_credential_scope {
            if !remove {
                record_os_credential_failure(scope);
            }
            return;
        }

        let map_mutex = &LOGIN_FAILURES[i];
        if self.qrd_web.is_some() {
            let mut m = map_mutex.lock().unwrap();
            if remove {
                m.remove(ALL_BROWSERS);
            } else {
                count_failure(&mut m, ALL_BROWSERS, time);
            }
        }
        if remove {
            if failure.0 != 0 {
                if let Some((p64, p56, p48)) = self.get_ipv6_prefixes() {
                    let mut m = map_mutex.lock().unwrap();
                    m.remove(&p64);
                    m.remove(&p56);
                    m.remove(&p48);
                    m.remove(&self.ip);
                } else {
                    map_mutex.lock().unwrap().remove(&self.ip);
                }
            }
            return;
        }
        // Bump the prefixes, fetching existing values
        if let Some((p64, p56, p48)) = self.get_ipv6_prefixes() {
            let mut m = map_mutex.lock().unwrap();
            for key in [&p64, &p56, &p48, &self.ip] {
                count_failure(&mut m, key, time);
            }
        } else {
            // Adds to the entry as it is now, in case another failed attempt updated it.
            count_failure(&mut map_mutex.lock().unwrap(), &self.ip, time);
        }
    }

    /// [`Self::check_failure_with_scope`] for the ordinary logins.
    async fn check_failure(&mut self, i: usize) -> ((FailureEntry, i32), bool) {
        self.check_failure_with_scope(i, FailureScope::Default)
            .await
    }

    /// Whether this address may try again. After more than 30 failures in all it waits
    /// 10 minutes, doubled by every further failure up to 4 hours; after more than 6 within one
    /// clock minute, until the next minute. A right proof is refused as well while it waits, or
    /// the answer would tell a guesser. 24 hours without a failure clear the count, which is
    /// kept in memory only. Call it before looking at any proof, and pass the first value on to
    /// `update_failure`. (Doc 63 item 22: it used to refuse for good, until a restart.)
    ///
    /// 该地址能否再试。累计失败超过 30 次要等 10 分钟，之后每错一次加倍，最长 4 小时；同一分钟内
    /// 超过 6 次则等到下一分钟。等待期间即使证明正确也拒绝，否则回答会给猜密码的人提示。24 小时
    /// 没有失败就清零，次数只存在内存里。必须在查看证明之前调用，并把第一个返回值交给
    /// `update_failure`。（文档 63 第 22 项：以前超限后一直拒绝，直到重启。）
    async fn check_failure_with_scope(
        &mut self,
        i: usize,
        scope: FailureScope,
    ) -> ((FailureEntry, i32), bool) {
        let time = (get_time() / 60_000) as i32;

        if matches!(scope, FailureScope::TerminalOsLogin) {
            let decision = evaluate_os_credential_policy(scope, get_time());
            let res = if decision.allowed {
                true
            } else {
                log::warn!(
                    "OS credential login blocked by policy: ip={} conn_id={} i={} msg='{}'",
                    self.ip,
                    self.inner.id(),
                    i,
                    decision.login_error.as_deref().unwrap_or("")
                );
                if let Some(login_error) = decision.login_error {
                    // Rare branch and currently temporary response copy; translation can be added later if needed.
                    self.send_login_error(login_error).await;
                }
                if let Some(audit) = decision.audit {
                    // For OS blocked/backoff events, we currently emit one alarm report per blocked attempt.
                    // TODO: Add unified cumulative/aggregation fields across alarm producers.
                    self.post_alarm_audit(
                        audit,
                        json!({
                                    "ip": self.ip,
                                    "id": self.lr.my_id.clone(),
                                    "name": self.lr.my_name.clone(),
                        }),
                    );
                }
                false
            };
            return (((0, 0, 0), time), res);
        }

        // IPv6 addresses are cheap to make so we check prefix/netblock as well
        // IPv6 地址很容易换，所以网段也一起查。
        let mut prefixes = match self.get_ipv6_prefixes() {
            Some((p64, p56, p48)) => vec![(p64, 60), (p56, 80), (p48, 100)],
            None => vec![],
        };
        // A browser's address is what the server put into its ticket, so also count them together.
        // 浏览器的地址是服务端写进票据的，所以再合起来计一次数。
        if self.qrd_web.is_some() {
            prefixes.push((ALL_BROWSERS.to_owned(), ALL_BROWSERS_LIMIT));
        }
        let (failure, limit) = check_login_failures(
            &mut LOGIN_FAILURES[i].lock().unwrap(),
            &self.ip,
            &prefixes,
            time,
        );
        let refusal = match limit {
            LoginLimit::Open => None,
            // Every controller shows it in English, and those that have the text (b75+) in the
            // user's language: `translate` takes the part in braces out of the key.
            // 所有控制端都能显示英文；有这条翻译的（b75 起）显示用户的语言，因为 `translate`
            // 会把花括号里的部分从键里取出来。
            LoginLimit::Cooling { minutes, by_prefix } => Some((
                format!(
                    "Too many wrong attempts. Please try again in {{{}}} min.",
                    minutes
                ),
                if by_prefix && self.qrd_web.is_none() {
                    AlarmAuditType::ExceedIPv6PrefixAttempts
                } else {
                    AlarmAuditType::ExceedThirtyAttempts
                },
            )),
            LoginLimit::NextMinute => Some((
                "Please try 1 minute later".to_owned(),
                AlarmAuditType::SixAttemptsWithinOneMinute,
            )),
        };
        let res = refusal.is_none();
        if let Some((message, audit)) = refusal {
            self.send_login_error(message).await;
            self.post_alarm_audit(
                audit,
                json!({
                            "ip": self.ip,
                            "id": self.lr.my_id.clone(),
                            "name": self.lr.my_name.clone(),
                }),
            );
        }
        ((failure, time), res)
    }

    fn refresh_video_display(&self, display: Option<usize>) {
        video_service::refresh();
        self.server.upgrade().map(|s| {
            s.read().unwrap().set_video_service_opt(
                display.map(|d| (self.video_source(), d)),
                video_service::OPTION_REFRESH,
                super::service::SERVICE_OPTION_VALUE_TRUE,
            );
        });
    }

    async fn handle_switch_display(&mut self, s: SwitchDisplay) {
        let display_idx = s.display as usize;
        if self.display_idx != display_idx {
            if let Some(server) = self.server.upgrade() {
                if !self.switch_display_to(display_idx, server.clone()) {
                    return;
                }

                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                if !self.view_camera && s.width != 0 && s.height != 0 {
                    self.change_resolution(
                        None,
                        &Resolution {
                            width: s.width,
                            height: s.height,
                            ..Default::default()
                        },
                    );
                }
            }

            // Send display changed message.
            // 1. For compatibility with old versions ( < 1.2.4 ).
            // 2. Sciter version.
            // 3. Update `SupportedResolutions`.
            if let Some(msg_out) =
                video_service::make_display_changed_msg(self.display_idx, None, self.video_source())
            {
                self.send(msg_out).await;
            }
        }
    }

    fn video_source_count(video_source: VideoSource) -> usize {
        match video_source {
            VideoSource::Monitor => display_service::get_sync_displays().len(),
            VideoSource::Camera => camera::Cameras::get_sync_cameras().len(),
        }
    }

    fn video_source(&self) -> VideoSource {
        if self.view_camera {
            VideoSource::Camera
        } else {
            VideoSource::Monitor
        }
    }

    fn switch_display_to(&mut self, display_idx: usize, server: Arc<RwLock<Server>>) -> bool {
        let source_count = Self::video_source_count(self.video_source());
        if display_idx >= source_count {
            // Do not remap an explicit switch: its resolution belongs to the requested source.
            log::warn!(
                "Ignore switch to invalid {:?} index {}, available source count: {}",
                self.video_source(),
                display_idx,
                source_count
            );
            return false;
        }

        let new_service_name = video_service::get_service_name(self.video_source(), display_idx);
        let old_service_name =
            video_service::get_service_name(self.video_source(), self.display_idx);
        // Before subscribing: the first key frame must already be one this controller can decode.
        self.qrd_set_watching(true);
        let mut lock = server.write().unwrap();
        if !lock.contains(&new_service_name) {
            lock.add_service(Box::new(video_service::new(
                self.video_source(),
                display_idx,
            )));
        }
        // For versions greater than 1.2.4, a `CaptureDisplays` message will be sent immediately.
        // Unnecessary capturers will be removed then.
        if !crate::common::is_support_multi_ui_session(&self.lr.version) {
            lock.subscribe(&old_service_name, self.inner.clone(), false);
        }
        lock.subscribe(&new_service_name, self.inner.clone(), true);
        self.display_idx = display_idx;
        drop(lock);
        true
    }

    #[cfg(windows)]
    async fn handle_elevation_request(&mut self, para: portable_client::StartPara) {
        let mut err;
        if !self.keyboard {
            err = "No permission".to_string();
        } else {
            err = "No need to elevate".to_string();
            if !crate::platform::is_installed() && !portable_client::running() {
                err = portable_client::start_portable_service(para)
                    .err()
                    .map_or("".to_string(), |e| e.to_string());
            }
        }

        let mut misc = Misc::new();
        misc.set_elevation_response(err);
        let mut msg = Message::new();
        msg.set_misc(misc);
        self.send(msg).await;
        self.update_auto_disconnect_timer();
    }

    async fn capture_displays(&mut self, add: &[usize], sub: &[usize], set: &[usize]) {
        if qrd_keeps_pictures(
            self.qrd_web.is_some(),
            add.len() + sub.len() + set.len(),
            &Config::get_option(keys::OPTION_ALLOW_AUTO_RECORD_INCOMING),
        ) {
            log::info!("#{} no pause while recording", self.inner.id());
            return;
        }
        let video_source = self.video_source();
        let source_count = Self::video_source_count(video_source);
        // Only add/set can create services; sub only narrows existing subscriptions.
        let valid_add = add
            .iter()
            .copied()
            .filter(|display| *display < source_count)
            .collect::<Vec<_>>();
        let valid_sub = sub
            .iter()
            .copied()
            .filter(|display| *display < source_count)
            .collect::<Vec<_>>();
        let valid_set = set
            .iter()
            .copied()
            .filter(|display| *display < source_count)
            .collect::<Vec<_>>();
        let invalid_count =
            add.len() + sub.len() + set.len() - valid_add.len() - valid_sub.len() - valid_set.len();
        if invalid_count != 0 {
            log::warn!(
                "Ignore {} invalid {:?} indices, available source count: {}",
                invalid_count,
                video_source,
                source_count
            );
        }
        // Passing an invalid sub request as an empty exclude list would unsubscribe all services.
        if (!add.is_empty() && valid_add.is_empty())
            || (add.is_empty() && !sub.is_empty() && valid_sub.is_empty())
            || (add.is_empty() && sub.is_empty() && !set.is_empty() && valid_set.is_empty())
        {
            return;
        }

        if let Some(server) = self.server.upgrade() {
            // Before subscribing, as in `switch_display_to`; a pause is noted after unsubscribing.
            if !valid_add.is_empty() || (sub.is_empty() && !valid_set.is_empty()) {
                self.qrd_set_watching(true);
            }
            let mut lock = server.write().unwrap();
            for display in valid_add.iter() {
                let service_name = video_service::get_service_name(video_source, *display);
                if !lock.contains(&service_name) {
                    lock.add_service(Box::new(video_service::new(video_source, *display)));
                }
            }
            for display in valid_set.iter() {
                let service_name = video_service::get_service_name(video_source, *display);
                if !lock.contains(&service_name) {
                    lock.add_service(Box::new(video_service::new(video_source, *display)));
                }
            }
            if !add.is_empty() {
                lock.capture_displays(self.inner.clone(), video_source, &valid_add, true, false);
            } else if !sub.is_empty() {
                lock.capture_displays(self.inner.clone(), video_source, &valid_sub, false, true);
            } else {
                lock.capture_displays(self.inner.clone(), video_source, &valid_set, true, true);
            }
            let watched = lock.get_subbed_displays_count(self.inner.id());
            self.multi_ui_session = watched > 1;
            if self.follow_remote_window {
                lock.subscribe(
                    NAME_WINDOW_FOCUS,
                    self.inner.clone(),
                    !self.multi_ui_session,
                );
            }
            drop(lock);
            self.qrd_set_watching(watched > 0);
        }
    }

    /// Whether this controller wants pictures now; see `VideoQoS::user_watching`.
    fn qrd_set_watching(&mut self, watching: bool) {
        if self.qrd_paused == watching {
            self.qrd_paused = !watching;
            let id = self.inner.id();
            video_service::VIDEO_QOS
                .lock()
                .unwrap()
                .user_watching(id, watching);
            scrap::codec::Encoder::update(scrap::codec::EncodingUpdate::Watching(id, watching));
        }
    }

    #[cfg(windows)]
    async fn toggle_virtual_display(&mut self, t: ToggleVirtualDisplay) {
        let make_msg = |text: String| {
            let mut msg_out = Message::new();
            let res = MessageBox {
                msgtype: "nook-nocancel-hasclose".to_owned(),
                title: "Virtual display".to_owned(),
                text,
                link: "".to_owned(),
                ..Default::default()
            };
            msg_out.set_message_box(res);
            msg_out
        };

        if t.on {
            if !virtual_display_manager::is_virtual_display_supported() {
                self.send(make_msg("idd_not_support_under_win10_2004_tip".to_string()))
                    .await;
            } else {
                if let Err(e) = virtual_display_manager::plug_in_monitor() {
                    log::error!("Failed to plug in virtual display: {}", e);
                    self.send(make_msg(format!(
                        "Failed to plug in virtual display: {}",
                        e
                    )))
                    .await;
                }
            }
        } else {
            if let Err(e) = virtual_display_manager::plug_out_monitor(t.display, false, true) {
                log::error!("Failed to plug out virtual display {}: {}", t.display, e);
                self.send(make_msg(format!(
                    "Failed to plug out virtual displays: {}",
                    e
                )))
                .await;
            }
        }
    }

    /// QRDesk: `ToggleVirtualDisplay` on a macOS controlled side.
    #[cfg(target_os = "macos")]
    async fn toggle_mac_virtual_display(&mut self, t: ToggleVirtualDisplay) {
        let id = self.inner.id();
        let r = tokio::task::spawn_blocking(move || crate::vdisplay::toggle(id, t.display, t.on))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        if let Err(text) = r {
            log::warn!("vdisplay: toggle {} {} refused: {}", t.display, t.on, text);
            let mut msg_out = Message::new();
            msg_out.set_message_box(MessageBox {
                msgtype: "nook-nocancel-hasclose".to_owned(),
                title: "Virtual display".to_owned(),
                text,
                link: "".to_owned(),
                ..Default::default()
            });
            self.send(msg_out).await;
        }
    }

    async fn toggle_privacy_mode(&mut self, t: TogglePrivacyMode) {
        if t.on {
            self.turn_on_privacy(t.impl_key).await;
        } else {
            self.turn_off_privacy(t.impl_key).await;
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn change_resolution(&mut self, d: Option<usize>, r: &Resolution) {
        // QRDesk (doc 36 A.12 item 3): our Mutter virtual monitor is resized by recreating it.
        #[cfg(target_os = "linux")]
        if self.keyboard
            && !crate::platform::linux::is_x11()
            && scrap::wayland::mutter::request_virtual_resize(r.width as _, r.height as _)
        {
            log::info!(
                "mutter: virtual monitor resize to {}x{} requested",
                r.width,
                r.height
            );
            return;
        }
        // QRDesk (doc 36 A.21): a real monitor on GNOME/Wayland is switched through Mutter.
        #[cfg(target_os = "linux")]
        if self.keyboard
            && !crate::platform::linux::is_x11()
            && scrap::wayland::mutter::is_available()
        {
            let Some(display) = display_service::get_display_info(d.unwrap_or(self.display_idx))
            else {
                return;
            };
            if display.name.is_empty() || r.width <= 0 || r.height <= 0 {
                log::warn!(
                    "mutter: resolution change to {}x{} ignored",
                    r.width,
                    r.height
                );
                return;
            }
            if (display.width, display.height) == (r.width, r.height) {
                return;
            }
            display_service::set_last_changed_resolution(
                &display.name,
                (display.width, display.height),
                (r.width, r.height),
            );
            scrap::wayland::mutter::request_mode(&display.name, r.width as _, r.height as _);
            return;
        }
        if self.keyboard {
            if let Ok(displays) = display_service::try_get_displays() {
                let display_idx = d.unwrap_or(self.display_idx);
                if let Some(display) = displays.get(display_idx) {
                    let name = display.name();
                    // QRDesk: our macOS virtual displays are resized by
                    // re-declaring their modes, not by the generic mode switch.
                    #[cfg(target_os = "macos")]
                    // 1.8: queued on the vdisplay actor, not waited for.
                    if let Ok(id) = name.parse::<u32>() {
                        if crate::vdisplay::set_resolution(id, r.width as _, r.height as _) {
                            return;
                        }
                    }
                    #[allow(unused_mut)]
                    let mut record_changed = true;
                    #[cfg(windows)]
                    if virtual_display_manager::amyuni_idd::is_my_display(&name) {
                        record_changed = false;
                    }
                    #[cfg(not(target_os = "macos"))]
                    let scale = 1.0;
                    #[cfg(target_os = "macos")]
                    let scale = display.scale();
                    let original = (
                        ((display.width() as f64) / scale).round() as _,
                        (display.height() as f64 / scale).round() as _,
                    );
                    if record_changed {
                        display_service::set_last_changed_resolution(
                            &name,
                            original,
                            (r.width, r.height),
                        );
                    }
                    if let Err(e) =
                        crate::platform::change_resolution(&name, r.width as _, r.height as _)
                    {
                        log::error!(
                            "Failed to change resolution '{}' to ({},{}): {:?}",
                            &name,
                            r.width,
                            r.height,
                            e
                        );
                    }
                }
            }
        }
    }

    pub async fn handle_voice_call(&mut self, accepted: bool) {
        if let Some(ts) = self.voice_call_request_timestamp.take() {
            let msg = new_voice_call_response(ts.get(), accepted);
            if accepted {
                crate::audio_service::set_voice_call_input_device(
                    crate::get_default_sound_input(),
                    false,
                );
                self.send_to_cm(Data::StartVoiceCall);
            } else {
                self.send_to_cm(Data::CloseVoiceCall("".to_owned()));
            }
            self.send(msg).await;
            self.voice_calling = accepted;
            if self.is_authed_view_camera_conn() {
                if let Some(s) = self.server.upgrade() {
                    s.write().unwrap().subscribe(
                        super::audio_service::NAME,
                        self.inner.clone(),
                        self.audio_enabled() && accepted,
                    );
                }
            }
        } else {
            log::warn!("Possible a voice call attack.");
        }
    }

    pub async fn close_voice_call(&mut self) {
        crate::audio_service::set_voice_call_input_device(None, true);
        // Notify the connection manager that the voice call has been closed.
        self.send_to_cm(Data::CloseVoiceCall("".to_owned()));
        self.voice_calling = false;
        if self.is_authed_view_camera_conn() {
            if let Some(s) = self.server.upgrade() {
                s.write()
                    .unwrap()
                    .subscribe(super::audio_service::NAME, self.inner.clone(), false);
            }
        }
    }

    async fn update_options(&mut self, o: &OptionMessage) {
        // Not without end: whoever is logged in can send any number of them.
        self.qrd_option_updates = self.qrd_option_updates.saturating_add(1);
        if self.qrd_option_updates <= 100 {
            log::info!("Option update: {:?}", o);
        } else if self.qrd_option_updates == 101 {
            log::info!("further option updates of this connection are not logged");
        }
        if let Ok(q) = o.image_quality.enum_value() {
            let image_quality;
            if let ImageQuality::NotSet = q {
                if o.custom_image_quality > 0 {
                    image_quality = o.custom_image_quality;
                } else {
                    image_quality = -1;
                }
            } else {
                image_quality = q.value();
            }
            if image_quality > 0 {
                video_service::VIDEO_QOS
                    .lock()
                    .unwrap()
                    .user_image_quality(self.inner.id(), image_quality);
            }
        }
        if o.custom_fps > 0 {
            video_service::VIDEO_QOS
                .lock()
                .unwrap()
                .user_custom_fps(self.inner.id(), o.custom_fps as _);
        }
        if let Some(q) = o.supported_decoding.clone().take() {
            scrap::codec::Encoder::update(scrap::codec::EncodingUpdate::Update(self.inner.id(), q));
        }
        // 1.9 b108: the viewer's window size for this display.
        if o.qrd_view_size != 0 {
            log::debug!(
                "#{} view size: {}",
                self.inner.id(),
                if o.qrd_view_size > 0 {
                    format!("{}x{}", o.qrd_view_size >> 16, o.qrd_view_size & 0xffff)
                } else {
                    "no limit".to_owned()
                }
            );
            video_service::VIDEO_QOS
                .lock()
                .unwrap()
                .user_view_size(self.inner.id(), o.qrd_view_size);
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Ok(q) = o.qrd_agent.enum_value() {
            if q != BoolOption::NotSet {
                self.qrd_set_agent(q == BoolOption::Yes, "stopped");
            }
        }
        // 1.9 b107: the viewer's "allow automatic resolution lowering" switch.
        if let Ok(q) = o.qrd_keep_resolution.enum_value() {
            if q != BoolOption::NotSet {
                log::info!(
                    "#{} keep resolution: {}",
                    self.inner.id(),
                    q == BoolOption::Yes
                );
                video_service::VIDEO_QOS
                    .lock()
                    .unwrap()
                    .user_keep_resolution(self.inner.id(), q == BoolOption::Yes);
            }
        }
        if let Ok(q) = o.lock_after_session_end.enum_value() {
            if q != BoolOption::NotSet {
                self.lock_after_session_end = q == BoolOption::Yes;
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Ok(q) = o.show_remote_cursor.enum_value() {
            if q != BoolOption::NotSet {
                self.show_remote_cursor = q == BoolOption::Yes;
                if let Some(s) = self.server.upgrade() {
                    s.write().unwrap().subscribe(
                        NAME_CURSOR,
                        self.inner.clone(),
                        self.peer_keyboard_enabled() || self.show_remote_cursor,
                    );
                    s.write().unwrap().subscribe(
                        NAME_POS,
                        self.inner.clone(),
                        self.show_remote_cursor,
                    );
                }
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Ok(q) = o.follow_remote_cursor.enum_value() {
            if q != BoolOption::NotSet {
                self.follow_remote_cursor = q == BoolOption::Yes;
            }
        }
        if let Ok(q) = o.follow_remote_window.enum_value() {
            if q != BoolOption::NotSet {
                self.follow_remote_window = q == BoolOption::Yes;
                if let Some(s) = self.server.upgrade() {
                    s.write().unwrap().subscribe(
                        NAME_WINDOW_FOCUS,
                        self.inner.clone(),
                        self.follow_remote_window,
                    );
                }
            }
        }
        if let Ok(q) = o.disable_audio.enum_value() {
            if q != BoolOption::NotSet {
                self.disable_audio = q == BoolOption::Yes;
                if let Some(s) = self.server.upgrade() {
                    if self.is_authed_view_camera_conn() {
                        if self.voice_calling || !self.audio_enabled() {
                            s.write().unwrap().subscribe(
                                super::audio_service::NAME,
                                self.inner.clone(),
                                self.audio_enabled(),
                            );
                        }
                    } else {
                        s.write().unwrap().subscribe(
                            super::audio_service::NAME,
                            self.inner.clone(),
                            self.audio_enabled(),
                        );
                    }
                }
            }
        }
        #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
        if let Ok(q) = o.enable_file_transfer.enum_value() {
            if q != BoolOption::NotSet {
                self.enable_file_transfer = q == BoolOption::Yes;
                #[cfg(target_os = "windows")]
                self.send_to_cm(ipc::Data::ClipboardFileEnabled(
                    self.file_transfer_enabled(),
                ));
                #[cfg(feature = "unix-file-copy-paste")]
                if !self.enable_file_transfer {
                    self.try_empty_file_clipboard();
                }
                #[cfg(feature = "unix-file-copy-paste")]
                if let Some(s) = self.server.upgrade() {
                    s.write().unwrap().subscribe(
                        super::clipboard_service::FILE_NAME,
                        self.inner.clone(),
                        self.can_sub_file_clipboard_service(),
                    );
                }
            }
        }
        if let Ok(q) = o.disable_clipboard.enum_value() {
            if q != BoolOption::NotSet {
                self.disable_clipboard = q == BoolOption::Yes;
                if let Some(s) = self.server.upgrade() {
                    s.write().unwrap().subscribe(
                        super::clipboard_service::NAME,
                        self.inner.clone(),
                        self.can_sub_clipboard_service(),
                    );
                }
            }
        }
        if let Ok(q) = o.disable_keyboard.enum_value() {
            if q != BoolOption::NotSet {
                self.disable_keyboard = q == BoolOption::Yes;
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                self.qrd_files_sync();
                if let Some(s) = self.server.upgrade() {
                    s.write().unwrap().subscribe(
                        super::clipboard_service::NAME,
                        self.inner.clone(),
                        self.can_sub_clipboard_service(),
                    );
                    #[cfg(feature = "unix-file-copy-paste")]
                    s.write().unwrap().subscribe(
                        super::clipboard_service::FILE_NAME,
                        self.inner.clone(),
                        self.can_sub_file_clipboard_service(),
                    );
                    s.write().unwrap().subscribe(
                        NAME_CURSOR,
                        self.inner.clone(),
                        self.peer_keyboard_enabled() || self.show_remote_cursor,
                    );
                }
            }
        }
        // For compatibility with old versions ( < 1.2.4 ).
        if hbb_common::get_version_number(&self.lr.version)
            < hbb_common::get_version_number("1.2.4")
        {
            if let Ok(q) = o.privacy_mode.enum_value() {
                if self.keyboard {
                    match q {
                        BoolOption::Yes => {
                            self.turn_on_privacy("".to_owned()).await;
                        }
                        BoolOption::No => {
                            self.turn_off_privacy("".to_owned()).await;
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Ok(q) = o.block_input.enum_value() {
            if self.keyboard && self.block_input {
                match q {
                    BoolOption::Yes => {
                        self.tx_input.send(MessageInput::BlockOn).ok();
                    }
                    BoolOption::No => {
                        self.tx_input.send(MessageInput::BlockOff).ok();
                    }
                    _ => {}
                }
            } else {
                if q != BoolOption::NotSet {
                    let state = if q == BoolOption::Yes {
                        back_notification::BlockInputState::BlkOnFailed
                    } else {
                        back_notification::BlockInputState::BlkOffFailed
                    };
                    if let Some(tx) = &self.inner.tx {
                        Self::send_block_input_error(tx, state, "No permission".to_string());
                    }
                }
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Ok(q) = o.terminal_persistent.enum_value() {
            if q != BoolOption::NotSet {
                self.update_terminal_persistence(q == BoolOption::Yes).await;
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Ok(q) = o.show_my_cursor.enum_value() {
            if q != BoolOption::NotSet {
                use crate::whiteboard;
                self.show_my_cursor = q == BoolOption::Yes;
                #[cfg(target_os = "windows")]
                let is_lower_win10 = !crate::platform::windows::is_win_10_or_greater();
                #[cfg(not(target_os = "windows"))]
                let is_lower_win10 = false;
                #[cfg(target_os = "linux")]
                let is_linux_supported = crate::whiteboard::is_supported();
                #[cfg(not(target_os = "linux"))]
                let is_linux_supported = false;
                let not_support_msg = if is_lower_win10 {
                    "Windows 10 or greater is required."
                } else if cfg!(target_os = "linux") && !is_linux_supported {
                    "This feature is not supported on native Wayland, please install XWayland or switch to X11."
                } else {
                    ""
                };
                if q == BoolOption::Yes {
                    if not_support_msg.is_empty() {
                        whiteboard::register_whiteboard(whiteboard::get_key_cursor(self.inner.id));
                    } else {
                        let mut msg_out = Message::new();
                        let res = MessageBox {
                            msgtype: "nook-nocancel-hasclose".to_owned(),
                            title: "Show my cursor".to_owned(),
                            text: not_support_msg.to_owned(),
                            link: "".to_owned(),
                            ..Default::default()
                        };
                        msg_out.set_message_box(res);
                        self.send(msg_out).await;
                    }
                } else {
                    if not_support_msg.is_empty() {
                        whiteboard::unregister_whiteboard(whiteboard::get_key_cursor(
                            self.inner.id,
                        ));
                    }
                }
            }
        }
    }

    async fn turn_on_privacy(&mut self, impl_key: String) {
        if !self.is_authed_remote_conn() || !self.privacy_mode {
            let msg_out = crate::common::make_privacy_mode_msg(
                back_notification::PrivacyModeState::PrvOnFailedDenied,
                impl_key,
            );
            self.send(msg_out).await;
            return;
        }
        // b50 (doc 32): reply with the mode really used (old keys are mapped).
        let impl_key = privacy_mode::resolve_impl_key(&impl_key);

        let msg_out = if !privacy_mode::is_privacy_mode_supported() {
            crate::common::make_privacy_mode_msg_with_details(
                back_notification::PrivacyModeState::PrvNotSupported,
                "Unsupported. 1 Multi-screen is not supported. 2 Please confirm the license is activated.".to_string(),
                impl_key,
            )
        } else {
            let is_pre_privacy_on = privacy_mode::is_in_privacy_mode();
            let pre_impl_key = privacy_mode::get_cur_impl_key();

            if is_pre_privacy_on {
                if let Some(pre_impl_key) = pre_impl_key {
                    if !privacy_mode::is_current_privacy_mode_impl(&pre_impl_key) {
                        let off_msg = crate::common::make_privacy_mode_msg(
                            back_notification::PrivacyModeState::PrvOffSucceeded,
                            pre_impl_key,
                        );
                        self.send(off_msg).await;
                    }
                }
            }

            let turn_on_res = privacy_mode::turn_on_privacy(&impl_key, self.inner.id).await;
            match turn_on_res {
                Some(Ok(res)) => {
                    if res {
                        let err_msg = privacy_mode::check_privacy_mode_err(
                            self.inner.id,
                            self.display_idx,
                            5_000,
                        );
                        if err_msg.is_empty() {
                            crate::common::make_privacy_mode_msg(
                                back_notification::PrivacyModeState::PrvOnSucceeded,
                                impl_key,
                            )
                        } else {
                            log::error!(
                                "Check privacy mode failed: {}, turn off privacy mode.",
                                &err_msg
                            );
                            let _ = Self::turn_off_privacy_to_msg(self.inner.id, String::new());
                            crate::common::make_privacy_mode_msg_with_details(
                                back_notification::PrivacyModeState::PrvOnFailed,
                                err_msg,
                                impl_key,
                            )
                        }
                    } else {
                        crate::common::make_privacy_mode_msg(
                            back_notification::PrivacyModeState::PrvOnFailedPlugin,
                            impl_key,
                        )
                    }
                }
                Some(Err(e)) => {
                    log::error!("Failed to turn on privacy mode. {}", e);
                    if privacy_mode::is_in_privacy_mode() {
                        let _ = Self::turn_off_privacy_to_msg(
                            privacy_mode::INVALID_PRIVACY_MODE_CONN_ID,
                            String::new(),
                        );
                    }
                    crate::common::make_privacy_mode_msg_with_details(
                        back_notification::PrivacyModeState::PrvOnFailed,
                        e.to_string(),
                        impl_key,
                    )
                }
                None => crate::common::make_privacy_mode_msg_with_details(
                    back_notification::PrivacyModeState::PrvOffFailed,
                    "Not supported".to_string(),
                    impl_key,
                ),
            }
        };
        self.send(msg_out).await;
    }

    async fn turn_off_privacy(&mut self, impl_key: String) {
        let msg_out = if !privacy_mode::is_privacy_mode_supported() {
            crate::common::make_privacy_mode_msg_with_details(
                back_notification::PrivacyModeState::PrvNotSupported,
                // This error message is used for magnifier. It is ok to use it here.
                "Unsupported. 1 Multi-screen is not supported. 2 Please confirm the license is activated.".to_string(),
                impl_key,
            )
        } else {
            Self::turn_off_privacy_to_msg(self.inner.id, impl_key)
        };
        self.send(msg_out).await;
    }

    pub fn turn_off_privacy_to_msg(_conn_id: i32, impl_key: String) -> Message {
        Self::turn_off_privacy_result_to_msg(
            privacy_mode::turn_off_privacy(_conn_id, None),
            impl_key,
        )
    }

    fn turn_off_privacy_result_to_msg(
        turn_off_res: Option<hbb_common::ResultType<()>>,
        impl_key: String,
    ) -> Message {
        match turn_off_res {
            Some(Ok(_)) => crate::common::make_privacy_mode_msg(
                back_notification::PrivacyModeState::PrvOffSucceeded,
                impl_key,
            ),
            Some(Err(e)) => {
                log::error!("Failed to turn off privacy mode {}", e);
                crate::common::make_privacy_mode_msg_with_details(
                    back_notification::PrivacyModeState::PrvOffFailed,
                    e.to_string(),
                    impl_key,
                )
            }
            None => crate::common::make_privacy_mode_msg_with_details(
                back_notification::PrivacyModeState::PrvOffFailed,
                "Not supported".to_string(),
                impl_key,
            ),
        }
    }

    async fn on_close(&mut self, reason: &str, lock: bool) {
        if self.closed {
            return;
        }
        self.closed = true;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_files_stop();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_release_held();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_set_agent(false, "closed");
        // If voice A,B -> C, and A,B has voice call
        // B disconnects, C will reset the voice call input.
        //
        // It may be acceptable, because it's not a common case,
        // and it's immediately known when the input device changes.
        // C can change the input device manually in cm interface.
        //
        // We can add a (Vec<conn_id>, input device) to avoid this.
        // But it's not necessary now and we have to consider two audio services(client, server).
        crate::audio_service::set_voice_call_input_device(None, true);
        log::info!("#{} Connection closed: {}", self.inner.id(), reason);
        if lock && self.lock_after_session_end && self.keyboard {
            // Locking types a shortcut on some systems, and Windows takes no more input for this
            // desktop then: what was held goes up first. But the lock does not wait for long, as
            // the input thread may be waiting for a clipboard.
            //
            // 锁屏在有的系统上靠模拟快捷键，在 Windows 上锁屏后这个桌面不再接受输入，所以先把按住
            // 的键松开；但锁屏不能久等，输入线程可能正在等剪贴板。
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                Self::qrd_lock_after_input(&self.tx_input).await;
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let data = if self.chat_unanswered || self.file_transferred && cfg!(feature = "flutter") {
            ipc::Data::Disconnected
        } else {
            ipc::Data::Close
        };
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let data = ipc::Data::Close;
        self.tx_to_cm.send(data).ok();
        self.port_forward_socket.take();
    }

    /// [`Self::on_close`] when the controller is gone: nobody is left to read last words.
    async fn on_lost(&mut self, reason: &str, lock: bool) {
        if let Some(end) = qrd_end_of(self.inner.id()) {
            return self.qrd_ended_from_here(end).await;
        }
        self.last_words = false;
        self.on_close(reason, lock).await;
    }

    /// Ended from this side. Also when a send was stuck and the loop never came to the message about
    /// it: the controller may be there and only slow, so it gets the reason.
    ///
    /// 由本端结束。发送卡住、循环没有机会处理那条消息时也走这里：控制端可能还在、只是慢，所以仍告诉它原因。
    async fn qrd_ended_from_here(&mut self, end: QrdEnd) {
        let (log, lock) = match end {
            QrdEnd::Here => {
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                self.qrd_power_last_word().await;
                ("sharing stopped on this computer", true)
            }
            QrdEnd::Window => {
                self.chat_unanswered = false;
                self.file_transferred = false;
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                self.qrd_files_revoke();
                ("connection manager", true)
            }
            QrdEnd::Console => {
                self.post_alarm_audit_raw(
                    QRD_ALARM_REMOTE_DISCONNECT,
                    json!({ "ip": self.ip.clone() }),
                );
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                self.qrd_files_revoke();
                ("web console", true)
            }
            QrdEnd::Service => ("stop service", false),
            QrdEnd::Restarting => {
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                self.qrd_power_last_word().await;
                // The controller is meant to come back, so its recent session stays, and the screen
                // is not locked.
                // 控制端应当重连，所以保留它的最近会话，也不锁屏。
                self.send_last_reason(end.reason());
                return self
                    .on_close("this process is being restarted", false)
                    .await;
            }
        };
        self.send_close_reason_no_retry(end.reason()).await;
        self.on_close(log, lock).await;
    }

    /// The stream, if the controller still has to read why the connection ended. Only for a
    /// connection that is dropped next.
    fn take_last_words(&mut self, ip: IpAddr) -> Option<LastWords> {
        (self.last_words || self.tunnel_rest.is_some()).then(|| LastWords {
            stream: self.stream.take(),
            tunnel_rest: self.tunnel_rest.take(),
            #[cfg(target_os = "macos")]
            reason: self.last_reason.take(),
            authorized: self.authorized,
            ip,
            _waiting: Waiting::new(),
        })
    }

    /// Waits until the input thread has done what it was given so far; at most `limit`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_input_done(tx_input: &std_mpsc::Sender<MessageInput>, limit: Duration) -> bool {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx_input.send(MessageInput::Flush(tx)).is_ok()
            && matches!(time::timeout(limit, rx).await, Ok(Ok(())))
    }

    /// Waits up to `LOCK_WAITS` for input queued so far to reach the input thread, then locks the screen.
    ///
    /// 先等此前排队的输入送到输入线程（最多 `LOCK_WAITS`），再锁屏：尽量让锁屏前发出的按键在锁屏前执行完，
    /// 避免锁屏动作插到输入前面导致按键打到锁屏密码框。等待超时（`qrd_input_done` 返回 `false`）只表示不再等，
    /// 不阻断随后的锁屏请求。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_lock_after_input(tx_input: &std_mpsc::Sender<MessageInput>) {
        Self::qrd_input_done(tx_input, LOCK_WAITS).await;
        lock_screen().await;
    }

    // The `reason` should be consistent with `check_if_retry` if not empty
    async fn send_close_reason_no_retry(&mut self, reason: &str) {
        self.send_last_reason(reason);
        raii::AuthedConnID::check_remove_session(self.inner.id(), self.session_key());
    }

    /// Says why the connection ends, which it must do next.
    fn send_last_reason(&mut self, reason: &str) {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_files_stop();
        let mut misc = Misc::new();
        let reason = close_reason(reason).to_owned();
        #[cfg(target_os = "macos")]
        {
            self.last_reason = Some(reason.clone());
        }
        misc.set_close_reason(reason);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        // The connection ends right after this. A controller that misses the reason takes it for
        // a lost connection and comes back. But a slow network must not keep the session up: what
        // is not written yet waits for `LastWords`.
        //
        // 连接随后就结束。控制端没收到原因会当成断线，又连回来。但网络慢不能让会话迟迟不结束，没
        // 写完的留给 `LastWords`。
        allow_err!(self.stream.say_last(&msg_out));
        self.last_words = true;
    }

    async fn handle_read_job_init_result(
        &mut self,
        id: i32,
        _file_num: i32,
        _include_hidden: bool,
        result: Result<Vec<u8>, String>,
    ) {
        // Check if this response is still expected (not stale/cancelled)
        if !self.cm_read_job_ids.contains(&id) {
            log::warn!(
                "Received ReadJobInitResult for unknown or stale job id={}, ignoring",
                id
            );
            return;
        }

        match result {
            Err(error) => {
                self.cm_read_job_ids.remove(&id);
                self.send(fs::new_error(id, error, 0)).await;
            }
            Ok(dir_bytes) => {
                // Deserialize FileDirectory from protobuf bytes
                let dir = match FileDirectory::parse_from_bytes(&dir_bytes) {
                    Ok(d) => d,
                    Err(e) => {
                        log::error!("Failed to parse FileDirectory: {}", e);
                        self.cm_read_job_ids.remove(&id);
                        self.send(fs::new_error(id, "internal error".to_string(), 0))
                            .await;
                        return;
                    }
                };

                let path_str = dir.path.clone();
                let file_entries: Vec<FileEntry> = dir.entries.into();

                // Send file directory to client
                self.send(fs::new_dir(id, path_str.clone(), file_entries.clone()))
                    .await;

                // Post audit for file transfer
                self.post_file_audit(
                    FileAuditType::RemoteSend,
                    &path_str,
                    Self::get_files_for_audit(fs::JobType::Generic, file_entries),
                    json!({}),
                );

                // CM will handle the actual file reading and send blocks via IPC
                self.file_transferred = true;
            }
        }
    }

    /// Puts what belongs to a file aside until its turn, returns the rest.
    fn qrd_queue_file_data(&mut self, data: ipc::Data) -> Option<ipc::Data> {
        let id = self.inner.id();
        let rest = self.qrd_file_queue.take(id, &self.cm_read_job_ids, data);
        self.qrd_pause_reading();
        rest
    }

    fn qrd_pause_reading(&mut self) {
        if let Some(paused) = self.qrd_file_queue.pause() {
            self.send_fs(ipc::FS::PauseRead { paused });
        }
    }

    /// How large a block of a file may go now; `None`: later, the timer is set.
    ///
    /// 现在可以发多大的一块文件；`None` 表示稍后再发，定时器已设好。
    fn qrd_file_turn(&mut self) -> Option<usize> {
        let (id, device) = (self.inner.id(), self.qrd_verified_device());
        let pass = self
            .qrd_file_pass
            .get_or_insert_with(|| super::qrd_yield::Pass::new(id, device.clone()));
        let pictures = || {
            let conns = AUTHED_CONNS.lock().unwrap();
            conns
                .iter()
                .filter(|c| {
                    c.conn_type.controls_screen() || c.conn_type == AuthConnType::ViewCamera
                })
                .filter(|c| c.qrd_is_of(id, &device))
                .map(|c| c.conn_id)
                .collect()
        };
        match pass.turn(pictures) {
            super::qrd_yield::Turn::Send(most) => Some(most),
            super::qrd_yield::Turn::Wait(d) => {
                self.qrd_file_queue.hold();
                let at = Instant::now() + d;
                self.file_timer = crate::rustdesk_interval(time::interval_at(at, MILLI1));
                None
            }
        }
    }

    /// The public key of the controlling device, if this computer has checked it itself: the ID server named
    /// the device and its key, and the key has signed our login challenge (`qrd_check_same_account`). The ID
    /// a controller gives itself is no proof of anything.
    ///
    /// 控制端设备的公钥，仅当本机亲自验证过才有：ID 服务器给出设备及公钥，并且对方用它签了我方的登录挑战
    /// （`qrd_check_same_account`）。控制端自报的 ID 证明不了任何事。
    fn qrd_verified_device(&self) -> Option<Vec<u8>> {
        let (_, key) = self.qrd_requester.as_ref().filter(|_| self.same_account)?;
        (!key.is_empty()).then(|| key.clone())
    }

    fn qrd_file_sent(&self, bytes: usize) {
        if let Some(pass) = self.qrd_file_pass.as_ref().filter(|_| bytes > 0) {
            pass.sent(bytes);
        }
    }

    /// Sending took this long, reading the file not counted.
    fn qrd_file_waited(&self, waited: Duration) {
        if let Some(pass) = self.qrd_file_pass.as_ref() {
            pass.waited(waited);
        }
    }

    /// The next message about a file that the connection manager reads.
    async fn qrd_send_queued_file_data(&mut self) {
        let Some(most) = self.qrd_file_turn() else {
            return;
        };
        let Some(data) = self.qrd_file_queue.next(most) else {
            return;
        };
        self.qrd_pause_reading();
        match data {
            ipc::Data::ReadJobInitResult {
                id,
                file_num,
                include_hidden,
                result,
                ..
            } => {
                self.handle_read_job_init_result(id, file_num, include_hidden, result)
                    .await
            }
            ipc::Data::FileBlockFromCM {
                id,
                file_num,
                data,
                compressed,
                ..
            } => {
                if self.cm_read_job_ids.contains(&id) {
                    self.qrd_file_sent(data.len());
                }
                let began = Instant::now();
                self.handle_file_block_from_cm(id, file_num, data, compressed)
                    .await;
                self.qrd_file_waited(began.elapsed());
            }
            ipc::Data::FileReadDone { id, file_num, .. } => {
                self.handle_file_read_done(id, file_num).await
            }
            ipc::Data::FileReadError {
                id, file_num, err, ..
            } => self.handle_file_read_error(id, file_num, err).await,
            ipc::Data::FileDigestFromCM {
                id,
                file_num,
                last_modified,
                file_size,
                is_resume,
                ..
            } => {
                self.handle_file_digest_from_cm(id, file_num, last_modified, file_size, is_resume)
                    .await
            }
            _ => {}
        }
    }

    async fn handle_file_block_from_cm(
        &mut self,
        id: i32,
        file_num: i32,
        data: bytes::Bytes,
        compressed: bool,
    ) {
        // Check if the job is still valid (not cancelled)
        if !self.cm_read_job_ids.contains(&id) {
            log::debug!(
                "Dropping file block for cancelled/unknown job id={}, file_num={}",
                id,
                file_num
            );
            return;
        }

        // Forward file block to client
        let mut block = FileTransferBlock::new();
        block.id = id;
        block.file_num = file_num;
        block.data = data.to_vec().into();
        block.compressed = compressed;

        let mut msg = Message::new();
        let mut fr = FileResponse::new();
        fr.set_block(block);
        msg.set_file_response(fr);
        self.send(msg).await;
    }

    async fn handle_file_read_done(&mut self, id: i32, file_num: i32) {
        // Drop stale completions for cancelled/unknown jobs
        if !self.cm_read_job_ids.remove(&id) {
            log::debug!(
                "Dropping FileReadDone for cancelled/unknown job id={}, file_num={}",
                id,
                file_num
            );
            return;
        }

        // Forward done message to client
        let mut done = FileTransferDone::new();
        done.id = id;
        done.file_num = file_num;

        let mut msg = Message::new();
        let mut fr = FileResponse::new();
        fr.set_done(done);
        msg.set_file_response(fr);
        self.send(msg).await;
    }

    async fn handle_file_read_error(&mut self, id: i32, file_num: i32, err: String) {
        // Drop stale errors for cancelled/unknown jobs
        if !self.cm_read_job_ids.remove(&id) {
            log::debug!(
                "Dropping FileReadError for cancelled/unknown job id={}, file_num={}",
                id,
                file_num
            );
            return;
        }

        // Forward error to client
        self.send(fs::new_error(id, err, file_num)).await;
    }

    async fn handle_file_digest_from_cm(
        &mut self,
        id: i32,
        file_num: i32,
        last_modified: u64,
        file_size: u64,
        is_resume: bool,
    ) {
        // Check if the job is still valid (not cancelled)
        if !self.cm_read_job_ids.contains(&id) {
            log::debug!(
                "Dropping digest for cancelled/unknown job id={}, file_num={}",
                id,
                file_num
            );
            return;
        }

        // Forward digest to client for overwrite detection
        let mut digest = FileTransferDigest::new();
        digest.id = id;
        digest.file_num = file_num;
        digest.last_modified = last_modified;
        digest.file_size = file_size;
        digest.is_upload = false; // Server sending to client
        digest.is_resume = is_resume;

        let mut msg = Message::new();
        let mut fr = FileResponse::new();
        fr.set_digest(digest);
        msg.set_file_response(fr);
        self.send(msg).await;
    }

    async fn process_new_read_job(&mut self, mut job: fs::TransferJob, path: String) {
        let files = job.files().to_owned();
        let job_type = job.r#type;
        self.send(fs::new_dir(job.id, path.clone(), files.clone()))
            .await;
        job.is_remote = true;
        job.conn_id = self.inner.id();
        self.read_jobs.push(job);
        self.file_timer = crate::rustdesk_interval(time::interval(MILLI1));
        let audit_path = if job_type == fs::JobType::Printer {
            "Remote print".to_owned()
        } else {
            path
        };
        self.post_file_audit(
            FileAuditType::RemoteSend,
            &audit_path,
            Self::get_files_for_audit(job_type, files),
            json!({}),
        );
    }

    async fn handle_all_files_result(
        &mut self,
        id: i32,
        path: String,
        result: Result<Vec<u8>, String>,
    ) {
        match result {
            Err(err) => {
                self.send(fs::new_error(id, err, -1)).await;
            }
            Ok(bytes) => {
                // Deserialize FileDirectory from protobuf bytes and send as FileResponse
                match FileDirectory::parse_from_bytes(&bytes) {
                    Ok(fd) => {
                        let mut msg = Message::new();
                        let mut fr = FileResponse::new();
                        fr.set_dir(fd);
                        msg.set_file_response(fr);
                        self.send(msg).await;
                    }
                    Err(e) => {
                        self.send(fs::new_error(
                            id,
                            format!("deserialize failed for {}: {}", path, e),
                            -1,
                        ))
                        .await;
                    }
                }
            }
        }
    }

    fn read_empty_dirs(&mut self, dir: &str, include_hidden: bool) {
        let dir = dir.to_string();
        self.send_fs(ipc::FS::ReadEmptyDirs {
            dir,
            include_hidden,
        });
    }

    fn read_dir(&mut self, request: ReadDirRequest) {
        self.send_fs(request.into());
    }

    /// Create a new read job and start processing it (Connection-side).
    ///
    /// This is a generic Connection-side read job creation helper used for:
    /// - Generic file transfers on non-Windows platforms
    /// - Printer jobs on all platforms (including Windows)
    ///
    /// On Windows, generic file reads are delegated to CM via `start_read_job()` in
    /// `src/ui_cm_interface.rs` for elevated access. Printer jobs bypass this delegation
    /// since they read from in-memory data (`MemoryCursor`), not the filesystem.
    ///
    /// Both Connection-side and CM-side implementations use `TransferJob::new_read()`
    /// with similar parameters. When modifying job creation logic, ensure both paths
    /// stay in sync.
    async fn create_and_start_read_job(
        &mut self,
        id: i32,
        job_type: fs::JobType,
        data_source: fs::DataSource,
        file_num: i32,
        include_hidden: bool,
        overwrite_detection: bool,
        path: String,
        check_file_limit: bool,
    ) {
        match fs::TransferJob::new_read(
            id,
            job_type,
            "".to_string(),
            data_source,
            file_num,
            include_hidden,
            false,
            overwrite_detection,
        ) {
            Err(err) => {
                self.send(fs::new_error(id, err, 0)).await;
            }
            Ok(job) => {
                if check_file_limit {
                    if let Err(msg) =
                        crate::ui_cm_interface::check_file_count_limit(job.files().len())
                    {
                        self.send(fs::new_error(id, msg, -1)).await;
                        return;
                    }
                }
                self.process_new_read_job(job, path).await;
            }
        }
    }

    #[inline]
    async fn send(&mut self, msg: Message) {
        allow_err!(self.qrd_send(Outgoing::Message(&msg)).await);
    }

    /// Sends. While that is stuck, on a network that is gone, say, nothing else in this task runs;
    /// so the keys and buttons of a silent controller are timed here meanwhile (doc 63 item 2).
    async fn qrd_send(&mut self, msg: Outgoing<'_>) -> ResultType<()> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if self.qrd_files.is_some() {
            return self.qrd_files_send(msg).await;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if !self.qrd_held.is_idle() {
            if let Some(inbound) = self.stream.inbound() {
                return self.qrd_send_and_time(msg, inbound).await;
            }
        }
        msg.send(&mut self.stream).await
    }

    /// [`Self::qrd_send`] while something is held: borrows the parts one by one, for `stream` is busy
    /// sending.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_send_and_time(
        &mut self,
        msg: Outgoing<'_>,
        inbound: hbb_common::qrd_mig::Inbound,
    ) -> ResultType<()> {
        let (id, tx_input, agent_buttons) = (self.inner.id, &self.tx_input, &mut self.qrd_buttons);
        crate::qrd_held::while_sending(
            &mut self.qrd_held,
            msg.send(&mut self.stream),
            || {
                let last = inbound.last_frame().map(Instant::from);
                (last, inbound.partial_reads())
            },
            |inputs| {
                let why = "nothing from the controller while sending";
                Self::qrd_queue_held(tx_input, id, agent_buttons, inputs, why);
            },
        )
        .await
    }

    pub fn alive_conns() -> Vec<i32> {
        ALIVE_CONNS.lock().unwrap().clone()
    }

    #[cfg(windows)]
    fn portable_check(&mut self) {
        if self.portable.is_installed || !self.is_remote() || !self.keyboard {
            return;
        }
        let running = portable_client::running();
        let show_elevation = !running;
        self.send_to_cm(ipc::Data::DataPortableService(
            ipc::DataPortableService::CmShowElevation(show_elevation),
        ));
        if self.authorized {
            let p = &mut self.portable;
            if Some(running) != p.last_running {
                p.last_running = Some(running);
                let mut misc = Misc::new();
                misc.set_portable_service_running(running);
                let mut msg = Message::new();
                msg.set_misc(misc);
                self.inner.send(msg.into());
            }
            let uac = crate::video_service::IS_UAC_RUNNING.lock().unwrap().clone();
            if p.last_uac != uac {
                p.last_uac = uac;
                if !uac || !running {
                    let mut misc = Misc::new();
                    misc.set_uac(uac);
                    let mut msg = Message::new();
                    msg.set_misc(misc);
                    self.inner.send(msg.into());
                }
            }
            let foreground_window_elevated = crate::video_service::IS_FOREGROUND_WINDOW_ELEVATED
                .lock()
                .unwrap()
                .clone();
            if p.last_foreground_window_elevated != foreground_window_elevated {
                p.last_foreground_window_elevated = foreground_window_elevated;
                if !foreground_window_elevated || !running {
                    let mut misc = Misc::new();
                    misc.set_foreground_window_elevated(foreground_window_elevated);
                    let mut msg = Message::new();
                    msg.set_misc(misc);
                    self.inner.send(msg.into());
                }
            }
        }
    }

    /// Every half second: lets go of what a silent controller holds, and of everything once it
    /// may no longer use the keyboard, for its own releases are dropped then.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_held_tick(&mut self, last_recv: Instant) {
        let progress = self.stream.partial_reads();
        let inputs = self.qrd_held.on_tick(Instant::now(), last_recv, progress);
        self.qrd_held_input(inputs, "nothing from the controller");
        if !self.qrd_held.is_idle() && !self.peer_keyboard_enabled() {
            let inputs = self.qrd_held.drain();
            self.qrd_held_input(inputs, "no keyboard permission");
        }
    }

    /// Doc 71 §3.2: a browser wants the screen locked, and to know whether it is. In a task of its own,
    /// so that the picture goes on meanwhile. Only an authorized browser session; a native one may send
    /// any `Misc`, so the kind of session is checked here.
    ///
    /// 浏览器请求锁屏，并要知道是否真的锁上。放在单独的任务里，画面不受影响。只接受已授权的浏览器会话；
    /// 原生会话可以发任何 `Misc`，所以在这里核对会话类型。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_on_web_lock(&mut self, request: QrdWebLock) {
        use hbb_common::message_proto::qrd_web_lock::State;
        use qrd_web_lock::{Admit, Step};
        let id = self.inner.id();
        let browser = self.qrd_web.is_some() && self.authed_conn_type() == Some(AuthConnType::Web);
        let admit = qrd_web_lock::admit(browser, self.peer_keyboard_enabled());
        if admit == Admit::Drop {
            if self.scope_violation_messages.insert("misc.qrd_web_lock") {
                log::warn!("#{id} asks for a browser's lock, but is no browser; ignored");
            }
            return;
        }
        if request.state.enum_value() != Ok(State::ASK) {
            return;
        }
        let Some(said) = self.qrd_lock_requests.take(Instant::now()) else {
            return;
        };
        let mut inner = self.inner.clone();
        let mut answer = move |state: State| {
            said.log(|more| log::info!("#{id} lock the screen: {state:?}{more}"));
            let mut misc = Misc::new();
            misc.set_qrd_web_lock(QrdWebLock {
                state: state.into(),
                ..Default::default()
            });
            let mut msg = Message::new();
            msg.set_misc(misc);
            inner.send(Arc::new(msg));
        };
        if admit == Admit::Denied {
            answer(State::DENIED);
            return;
        }
        let (busy, tx_input) = match self.qrd_web_lock.ask(Instant::now()) {
            Step::Ignore => return,
            Step::Look(busy) => (busy, None),
            Step::Lock(busy) => (busy, Some(self.tx_input.clone())),
        };
        let lock = tx_input.map(|tx_input| async move {
            // What the page has typed goes first, or it would end up on the lock screen.
            // 网页先前的输入要先做完，否则会落到锁屏上。
            Self::qrd_lock_after_input(&tx_input).await;
        });
        tokio::spawn(async move {
            let state =
                qrd_web_lock::result(qrd_lock_state::look, lock, qrd_web_lock::PATIENCE).await;
            answer(state);
            drop(busy);
        });
    }

    /// Taken anew for each step. An AI's session is refused here and not in `qrd_agent_refused`, since
    /// every request has to be answered.
    ///
    /// 每一步都重新取。AI 操作的会话在这里拒绝，而不是在 `qrd_agent_refused` 里丢弃，因为每个请求都要有应答。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_os_password_rights(&self) -> qrd_os_password::Rights {
        qrd_os_password::Rights {
            authorized: self.authorized,
            remote_control: self.authed_conn_type() == Some(AuthConnType::Remote),
            keyboard: self.keyboard,
            view_only: self.disable_keyboard,
            browser: self.qrd_web.is_some(),
            agent_refused: self.qrd_agent && !crate::qrd_mcp::host::allowed(),
        }
    }

    /// Doc 70 item 1: the controller wants an OS password typed here. Looks at the screen first; what
    /// happens then is decided in `qrd_os_password_seen`. Every request gets one answer.
    ///
    /// 文档 70 第 1 项：控制端请求在本机输入系统密码。先查屏幕状态，之后怎么办由 `qrd_os_password_seen`
    /// 决定。每个请求都有一个应答。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_on_os_password(&mut self, request: QrdOsPassword) {
        #[cfg(target_os = "linux")]
        if !crate::platform::linux::is_x11()
            && qrd_os_password::needs_the_clipboard(&request.password)
        {
            // Dropped like any other, but wiped as well.
            drop(qrd_os_password::Secret::new(request.password));
            log::warn!("OS password not typed: it has characters without a key on Wayland");
            let refused = qrd_os_password_result::Result::NOT_ALLOWED;
            self.qrd_os_password_answer(qrd_os_password::Reply(refused, request.by_hand))
                .await;
            return;
        }
        let rights = self.qrd_os_password_rights();
        match self.qrd_os_password.ask(request, rights, Instant::now()) {
            Ok(()) => self.qrd_os_password.look_after(async {}),
            Err(reply) => self.qrd_os_password_answer(reply).await,
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_os_password_answer(&mut self, reply: qrd_os_password::Reply) {
        log::info!("#{} OS password: {:?}", self.inner.id(), reply.0);
        self.send(qrd_os_password::answer(reply)).await;
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn qrd_os_password_seen(&mut self, seen: qrd_os_password::Seen) {
        use qrd_os_password::{Next, WAKE};
        let rights = self.qrd_os_password_rights();
        let now = Instant::now();
        match self.qrd_os_password.seen(seen.state, rights, now) {
            None => {}
            Some(Next::Reply(reply)) => self.qrd_os_password_answer(reply).await,
            Some(Next::Wake) => {
                let steps = self.qrd_wake_steps();
                let tx_input = self.tx_input.clone();
                self.qrd_os_password.look_after(async move {
                    for step in steps {
                        tx_input.send(MessageInput::OsWake(step, seen.at)).ok();
                        time::sleep(Duration::from_millis(50)).await;
                    }
                    time::sleep(WAKE).await;
                });
            }
            Some(Next::Type(typing)) => {
                self.qrd_note_activity(crate::qrd_cm::ACT_KEYBOARD);
                CLICK_TIME.store(get_time(), Ordering::SeqCst);
                MOUSE_MOVE_TIME.store(get_time(), Ordering::SeqCst);
                super::qrd_static_refine::on_input();
                self.tx_input
                    .send(MessageInput::OsPassword(typing, seen.at))
                    .ok();
                self.update_auto_disconnect_timer();
            }
        }
    }

    /// A click in the corner brings up the password field: the same moves and pauses as
    /// `client::activate_os`, which older controllers send. Only for a lock screen. Press and release
    /// are one step.
    ///
    /// 在角落点一下，让密码框出现：动作和间隔与 `client::activate_os`（旧控制端发的）相同。只用于锁屏。
    /// 按下和松开是同一步。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_wake_steps(&mut self) -> Vec<WakeStep> {
        let left = crate::input::MOUSE_BUTTON_LEFT << 3;
        let (down, up) = (left | MOUSE_TYPE_DOWN, left | MOUSE_TYPE_UP);
        let mut steps = Vec::new();
        for events in [
            vec![(up, 0)],
            vec![(0, 0)],
            vec![(0, 3)],
            vec![(down, 0), (up, 0)],
        ] {
            let event = |(mask, to)| {
                #[allow(unused_mut)]
                let mut msg = MouseEvent {
                    mask,
                    x: to,
                    y: to,
                    ..Default::default()
                };
                #[cfg(target_os = "macos")]
                self.retina.on_mouse_event(&mut msg, self.display_idx);
                msg
            };
            steps.push(WakeStep {
                events: events.into_iter().map(event).collect(),
                conn_id: self.inner.id(),
                username: self.lr.my_name.clone(),
                argb: self.peer_argb,
                show_cursor: self.show_my_cursor,
            });
        }
        steps
    }

    /// Input that `HeldGuard` asks for, on the same way as the controller's own.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_held_input(&mut self, inputs: Vec<HeldInput>, why: &str) {
        Self::qrd_queue_held(
            &self.tx_input,
            self.inner.id,
            &mut self.qrd_buttons,
            inputs,
            why,
        );
    }

    /// Without `self`, so that it can also run while the stream is sending. A modifier that goes down
    /// again is ordinary input; a release goes separately, since it is tried again if the system
    /// refuses it.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_queue_held(
        tx_input: &std_mpsc::Sender<MessageInput>,
        id: i32,
        agent_buttons: &mut i32,
        inputs: Vec<HeldInput>,
        why: &str,
    ) {
        if inputs.is_empty() {
            return;
        }
        // Not which ones: that would be a record of what was typed.
        log::info!(
            "#{id} {} held key(s) or button(s) changed: {why}",
            inputs.len()
        );
        for input in inputs {
            let input = match input {
                // A modifier that goes down again.
                HeldInput::Key(e) if e.down => MessageInput::Key(InputKey::new(e, false)),
                input => {
                    if let HeldInput::ButtonUp(button) = &input {
                        *agent_buttons &= !(*button as i32);
                    }
                    MessageInput::Release(input)
                }
            };
            tx_input.send(input).ok();
        }
    }

    /// The connection is over: nothing it held may stay down.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_release_held(&mut self) {
        let inputs = self.qrd_held.drain();
        self.qrd_held_input(inputs, "the connection ended");
    }

    fn get_auto_disconenct_timer() -> Option<(Instant, u64)> {
        if Config::get_option("allow-auto-disconnect") == "Y" {
            let mut minute: u64 = Config::get_option("auto-disconnect-timeout")
                .parse()
                .unwrap_or(10);
            if minute == 0 {
                minute = 10;
            }
            Some((Instant::now(), minute))
        } else {
            None
        }
    }

    fn update_auto_disconnect_timer(&mut self) {
        self.auto_disconnect_timer
            .as_mut()
            .map(|t| t.0 = Instant::now());
    }

    #[cfg(feature = "hwcodec")]
    fn update_supported_encoding(&mut self) {
        let Some(last) = &self.last_supported_encoding else {
            return;
        };
        let usable = scrap::codec::Encoder::usable_encoding();
        let Some(usable) = usable else {
            return;
        };
        if usable.vp8 != last.vp8
            || usable.av1 != last.av1
            || usable.h264 != last.h264
            || usable.h265 != last.h265
        {
            let mut misc: Misc = Misc::new();
            let supported_encoding = SupportedEncoding {
                vp8: usable.vp8,
                av1: usable.av1,
                h264: usable.h264,
                h265: usable.h265,
                ..last.clone()
            };
            log::info!("update supported encoding: {:?}", supported_encoding);
            self.last_supported_encoding = Some(supported_encoding.clone());
            misc.set_supported_encoding(supported_encoding);
            let mut msg = Message::new();
            msg.set_misc(misc);
            self.inner.send(msg.into());
        };
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn handle_cursor_switch_display(&mut self, pos: CursorPosition) {
        if self.multi_ui_session {
            return;
        }
        let displays = super::display_service::get_sync_displays();
        let d_index = displays.iter().position(|d| {
            let scale = d.scale;
            pos.x >= d.x
                && pos.y >= d.y
                && (pos.x - d.x) as f64 * scale < d.width as f64
                && (pos.y - d.y) as f64 * scale < d.height as f64
        });
        if let Some(d_index) = d_index {
            if self.display_idx != d_index {
                let mut misc = Misc::new();
                misc.set_follow_current_display(d_index as i32);
                let mut msg_out = Message::new();
                msg_out.set_misc(misc);
                self.send(msg_out).await;
            }
        }
    }

    #[inline]
    fn session_key(&self) -> SessionKey {
        SessionKey {
            peer_id: self.lr.my_id.clone(),
            name: self.lr.my_name.clone(),
            session_id: self.lr.session_id,
        }
    }

    /// Opens the connection window on the screen the controller looks at.
    ///
    /// 在控制端正在看的那个屏幕上打开连接窗口；只对已授权的远程桌面有效，每秒最多一次。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_show_cm(&mut self) {
        let now = Instant::now();
        if !self.is_authed_remote_conn()
            || self
                .qrd_show_cm_at
                .map_or(false, |t| now.duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.qrd_show_cm_at = Some(now);
        let id = self.inner.id();
        log::info!("#{id} asks for the connection window");
        let (x, y) =
            display_service::get_display_info(self.display_idx).map_or((0, 0), |d| (d.x, d.y));
        self.send_to_cm(ipc::Data::QrdShowCm { id, x, y });
    }

    fn is_authed_remote_conn(&self) -> bool {
        if let Some(id) = self.authed_conn_id.as_ref() {
            return id.conn_type().controls_screen();
        }
        false
    }

    fn is_authed_view_camera_conn(&self) -> bool {
        if let Some(id) = self.authed_conn_id.as_ref() {
            return id.conn_type() == AuthConnType::ViewCamera;
        }
        false
    }

    fn should_handle_render_broadcast_message(&self) -> bool {
        matches!(
            self.authed_conn_type(),
            Some(AuthConnType::Remote | AuthConnType::Web | AuthConnType::ViewCamera)
        )
    }

    fn should_handle_text_clipboard_message(&self) -> bool {
        matches!(
            self.authed_conn_type(),
            Some(AuthConnType::Remote | AuthConnType::Web)
        )
    }

    fn scoped_update_option_message(&self, option: &OptionMessage) -> Option<OptionMessage> {
        match self.authed_conn_type() {
            Some(AuthConnType::ViewCamera) => Self::scoped_view_camera_option(option).0,
            Some(AuthConnType::Terminal) => Self::scoped_terminal_login_option(option).0,
            Some(AuthConnType::Web) => crate::qrd_web_host::option_for(option).0,
            Some(
                AuthConnType::Remote
                | AuthConnType::FileTransfer
                | AuthConnType::PortForward
                | AuthConnType::WebFiles,
            )
            | None => None,
        }
    }

    fn authed_conn_type(&self) -> Option<AuthConnType> {
        self.authed_conn_id.as_ref().map(|id| id.conn_type())
    }

    /// Reports a message outside the session's kind (once each) and, if configured, closes. Returns
    /// false when closed; the caller must drop the message either way.
    ///
    /// 记录超出会话类型的消息（每种一次），按设置可断开；已断开返回 false。无论如何调用者都要丢
    /// 弃该消息。
    async fn handle_authorized_scope_violation(&mut self, message: &'static str) -> bool {
        let conn_type = self
            .authed_conn_type()
            .map(AuthConnType::as_str)
            .unwrap_or("unknown");
        let is_first = self.scope_violation_messages.insert(message);
        if is_first {
            log::warn!(
                "Received out-of-scope message in {} session: {}",
                conn_type,
                message
            );
        } else {
            log::debug!(
                "Received repeated out-of-scope message in {} session: {}",
                conn_type,
                message
            );
        }
        if is_first && Config::get_bool_option(keys::OPTION_ALLOW_SCOPE_VIOLATION_ALARM) {
            self.post_session_scope_violation_alarm(message);
        }
        if Config::get_bool_option(keys::OPTION_ALLOW_SCOPE_VIOLATION_CLOSE) {
            self.send_close_reason_no_retry("Connection not allowed")
                .await;
            self.on_close("Session scope violation", true).await;
            return false;
        }
        true
    }

    /// Whether an authorized session received a message of another kind of session: a login for
    /// files only must not turn into remote control. `Some` names what was wrong.
    ///
    /// 已授权的会话是否收到了别种会话的消息：只为传文件而获准的登录，不能变成远程控制。`Some`
    /// 给出违规的类别。
    fn authorized_scope_violation(&self, msg: &Message) -> Option<&'static str> {
        let Some(conn_type) = self.authed_conn_type() else {
            return (!Self::is_connection_housekeeping_message(msg)).then_some("session.auth_type");
        };
        Self::authorized_message_scope_violation(conn_type, msg)
    }

    async fn update_scoped_login_options(&mut self) {
        let Some(option) = self.options_in_login.take() else {
            return;
        };
        let Some(conn_type) = self.authed_conn_type() else {
            // Unreachable, but just in case, we drop the options if the connection type is unknown.
            log::warn!(
                "Dropping scoped login options because authorized connection type is unknown"
            );
            return;
        };
        let (scoped, violation) = Self::scoped_login_option(conn_type, &option);
        if let Some(message) = violation {
            log::debug!(
                "Filtering {} session login options outside scope: {}",
                conn_type.as_str(),
                message
            );
        }
        if let Some(option) = scoped {
            self.update_options(&option).await;
        }
    }

    /// The login options this kind of session may set.
    ///
    /// 该类会话可以设置的登录选项。
    fn scoped_login_option(
        conn_type: AuthConnType,
        option: &OptionMessage,
    ) -> (Option<OptionMessage>, Option<&'static str>) {
        match conn_type {
            AuthConnType::Remote => (Some(option.clone()), None),
            AuthConnType::ViewCamera => Self::scoped_view_camera_option(option),
            AuthConnType::Terminal => Self::scoped_terminal_login_option(option),
            AuthConnType::Web => {
                let (kept, all) = crate::qrd_web_host::option_for(option);
                (kept, (!all).then_some("login.option"))
            }
            AuthConnType::FileTransfer | AuthConnType::PortForward | AuthConnType::WebFiles => {
                let violation = Self::option_has_any_field(option).then_some("login.option");
                (None, violation)
            }
        }
    }

    fn scoped_terminal_login_option(
        option: &OptionMessage,
    ) -> (Option<OptionMessage>, Option<&'static str>) {
        let mut scoped = OptionMessage::new();
        let mut violation = false;
        match option.terminal_persistent.enum_value() {
            Ok(value) => scoped.terminal_persistent = value.into(),
            Err(_) => violation = true,
        }
        if Self::option_has_non_terminal_login_field(option) {
            violation = true;
        }
        let scoped = Self::option_has_any_field(&scoped).then_some(scoped);
        (scoped, violation.then_some("login.option"))
    }

    /// The allow list of messages per kind of session. A new message type is refused outside remote
    /// control until it is added here.
    ///
    /// 每种会话可收的消息名单。新增消息类型在加进来之前，除远程控制外一律拒绝。
    fn authorized_message_scope_violation(
        conn_type: AuthConnType,
        msg: &Message,
    ) -> Option<&'static str> {
        if Self::is_connection_housekeeping_message(msg) {
            return None;
        }
        // Legacy clients can broadcast render-refresh messages to all opened sessions.
        // Clipboard messages may also be broadcast to FileTransfer/Terminal sessions while
        // the client still considers text clipboard sync required, and handlers ignore them.
        let noop_compat = match conn_type {
            AuthConnType::FileTransfer | AuthConnType::Terminal => {
                Self::is_render_broadcast_noop_compat_message(msg)
                    || Self::is_text_clipboard_noop_compat_message(msg)
            }
            AuthConnType::PortForward => Self::is_render_broadcast_noop_compat_message(msg),
            AuthConnType::ViewCamera => Self::is_text_clipboard_noop_compat_message(msg),
            _ => false,
        };
        if noop_compat {
            return None;
        }
        let allowed = match conn_type {
            AuthConnType::Remote => true,
            AuthConnType::FileTransfer => Self::is_file_transfer_scoped_message(msg),
            AuthConnType::PortForward => false,
            AuthConnType::ViewCamera => Self::is_view_camera_scoped_message(msg),
            AuthConnType::Terminal => Self::is_terminal_scoped_message(msg),
            AuthConnType::Web => crate::qrd_web_host::accepts(msg),
            AuthConnType::WebFiles => crate::qrd_web_host::accepts_on_files(msg),
        };
        (!allowed).then(|| Self::message_family(msg))
    }

    fn is_render_broadcast_noop_compat_message(msg: &Message) -> bool {
        let Some(message::Union::Misc(misc)) = msg.union.as_ref() else {
            return false;
        };
        match misc.union.as_ref() {
            Some(misc::Union::RefreshVideo(_)) | Some(misc::Union::RefreshVideoDisplay(_)) => true,
            Some(misc::Union::Option(option)) => Self::is_supported_decoding_only_option(option),
            _ => false,
        }
    }

    fn is_text_clipboard_noop_compat_message(msg: &Message) -> bool {
        matches!(
            msg.union.as_ref(),
            Some(message::Union::Clipboard(_)) | Some(message::Union::MultiClipboards(_))
        )
    }

    fn is_supported_decoding_only_option(option: &OptionMessage) -> bool {
        option.supported_decoding.is_some()
            && option.image_quality.enum_value() == Ok(ImageQuality::NotSet)
            && option.custom_image_quality == 0
            && option.custom_fps == 0
            && Self::is_bool_option_not_set(option.lock_after_session_end)
            && Self::is_bool_option_not_set(option.show_remote_cursor)
            && Self::is_bool_option_not_set(option.privacy_mode)
            && Self::is_bool_option_not_set(option.block_input)
            && Self::is_bool_option_not_set(option.disable_audio)
            && Self::is_bool_option_not_set(option.disable_clipboard)
            && Self::is_bool_option_not_set(option.enable_file_transfer)
            && Self::is_bool_option_not_set(option.disable_keyboard)
            && Self::is_bool_option_not_set(option.follow_remote_cursor)
            && Self::is_bool_option_not_set(option.follow_remote_window)
            && Self::is_bool_option_not_set(option.disable_camera)
            && Self::is_bool_option_not_set(option.terminal_persistent)
            && Self::is_bool_option_not_set(option.show_my_cursor)
            && Self::is_bool_option_not_set(option.qrd_keep_resolution)
            && Self::is_bool_option_not_set(option.qrd_agent)
            && option.qrd_view_size == 0
    }

    fn is_connection_housekeeping_message(msg: &Message) -> bool {
        match msg.union.as_ref() {
            Some(message::Union::LoginRequest(_)) => true,
            Some(message::Union::TestDelay(_)) => true,
            Some(message::Union::Misc(misc)) => {
                matches!(misc.union.as_ref(), Some(misc::Union::CloseReason(_)))
            }
            _ => false,
        }
    }

    fn is_file_transfer_scoped_message(msg: &Message) -> bool {
        match msg.union.as_ref() {
            Some(message::Union::FileAction(_)) | Some(message::Union::FileResponse(_)) => true,
            Some(message::Union::Misc(misc)) => Self::is_file_transfer_scoped_misc(misc),
            _ => false,
        }
    }

    fn is_file_transfer_scoped_misc(misc: &Misc) -> bool {
        #[cfg(windows)]
        if matches!(misc.union.as_ref(), Some(misc::Union::SelectedSid(_))) {
            return true;
        }
        #[cfg(not(windows))]
        let _ = misc;
        false
    }

    fn is_terminal_scoped_message(msg: &Message) -> bool {
        match msg.union.as_ref() {
            Some(message::Union::TerminalAction(_)) => true,
            Some(message::Union::Misc(misc)) => Self::is_terminal_scoped_misc(misc),
            _ => false,
        }
    }

    fn is_terminal_scoped_misc(misc: &Misc) -> bool {
        match misc.union.as_ref() {
            Some(misc::Union::ChatMessage(_)) => true,
            Some(misc::Union::Option(option)) => Self::is_terminal_scoped_option(option),
            _ => false,
        }
    }

    fn is_terminal_scoped_option(option: &OptionMessage) -> bool {
        Self::scoped_terminal_login_option(option).1.is_none()
    }

    fn is_view_camera_scoped_message(msg: &Message) -> bool {
        match msg.union.as_ref() {
            Some(message::Union::ScreenshotRequest(_)) => true,
            Some(message::Union::Misc(misc)) => Self::is_view_camera_scoped_misc(misc),
            // Legacy clients may send auto-login input during view-camera connect.
            // The handlers intentionally ignore these messages for view-camera sessions.
            Some(message::Union::MouseEvent(_))
            | Some(message::Union::PointerDeviceEvent(_))
            | Some(message::Union::KeyEvent(_)) => true,
            Some(message::Union::AudioFrame(_))
            | Some(message::Union::VoiceCallRequest(_))
            | Some(message::Union::VoiceCallResponse(_)) => true,
            _ => false,
        }
    }

    fn is_view_camera_scoped_misc(misc: &Misc) -> bool {
        match misc.union.as_ref() {
            Some(misc::Union::SwitchDisplay(_))
            | Some(misc::Union::CaptureDisplays(_))
            | Some(misc::Union::RefreshVideo(_))
            | Some(misc::Union::RefreshVideoDisplay(_))
            | Some(misc::Union::VideoReceived(_))
            | Some(misc::Union::ChatMessage(_))
            | Some(misc::Union::AudioFormat(_))
            | Some(misc::Union::ClientRecordStatus(_))
            // Though these messages are not expected in normal view-camera sessions,
            // keep them allowed to avoid breaking existing clients that may send them.
            | Some(misc::Union::MessageQuery(_))
            | Some(misc::Union::TogglePrivacyMode(_))
            | Some(misc::Union::ToggleVirtualDisplay(_))
            | Some(misc::Union::ChangeResolution(_))
            | Some(misc::Union::ChangeDisplayResolution(_)) => true,
            Some(misc::Union::Option(option)) => Self::is_view_camera_scoped_option(option),
            #[cfg(windows)]
            Some(misc::Union::SelectedSid(_)) => true,
            _ => false,
        }
    }

    fn is_view_camera_scoped_option(option: &OptionMessage) -> bool {
        Self::scoped_view_camera_option(option).1.is_none()
    }

    // Keep these OptionMessage field lists in sync with message.proto and update_options().
    // New fields must be classified here before limited session types can receive them.
    fn scoped_view_camera_option(
        option: &OptionMessage,
    ) -> (Option<OptionMessage>, Option<&'static str>) {
        let mut scoped = OptionMessage::new();
        let mut violation = false;
        if option.image_quality.enum_value().is_ok() {
            scoped.image_quality = option.image_quality;
        }
        if option.custom_image_quality >= 0 {
            scoped.custom_image_quality = option.custom_image_quality;
        }
        if option.custom_fps >= 0 {
            scoped.custom_fps = option.custom_fps;
        }
        scoped.supported_decoding = option.supported_decoding.clone();
        if let Ok(value) = option.disable_audio.enum_value() {
            scoped.disable_audio = value.into();
        }
        if Self::option_has_non_view_camera_login_field(option) {
            violation = true;
        }
        let scoped = Self::option_has_any_field(&scoped).then_some(scoped);
        (scoped, violation.then_some("login.option"))
    }

    fn option_has_non_view_camera_login_field(option: &OptionMessage) -> bool {
        !(Self::is_bool_option_not_set(option.lock_after_session_end)
            && Self::is_bool_option_not_set(option.show_remote_cursor)
            && Self::is_bool_option_not_set(option.privacy_mode)
            && Self::is_bool_option_not_set(option.block_input)
            && Self::is_bool_option_not_set(option.disable_clipboard)
            && Self::is_bool_option_not_set(option.enable_file_transfer)
            && Self::is_bool_option_not_set(option.disable_keyboard)
            && Self::is_bool_option_not_set(option.follow_remote_cursor)
            && Self::is_bool_option_not_set(option.follow_remote_window)
            && Self::is_bool_option_not_set(option.disable_camera)
            && Self::is_bool_option_not_set(option.terminal_persistent)
            && Self::is_bool_option_not_set(option.qrd_agent)
            && Self::is_bool_option_not_set(option.show_my_cursor))
    }

    fn option_has_non_terminal_login_field(option: &OptionMessage) -> bool {
        option.image_quality.enum_value() != Ok(ImageQuality::NotSet)
            || option.custom_image_quality != 0
            || option.custom_fps != 0
            || option.supported_decoding.is_some()
            || !Self::is_bool_option_not_set(option.lock_after_session_end)
            || !Self::is_bool_option_not_set(option.show_remote_cursor)
            || !Self::is_bool_option_not_set(option.privacy_mode)
            || !Self::is_bool_option_not_set(option.block_input)
            || !Self::is_bool_option_not_set(option.disable_audio)
            || !Self::is_bool_option_not_set(option.disable_clipboard)
            || !Self::is_bool_option_not_set(option.enable_file_transfer)
            || !Self::is_bool_option_not_set(option.disable_keyboard)
            || !Self::is_bool_option_not_set(option.follow_remote_cursor)
            || !Self::is_bool_option_not_set(option.follow_remote_window)
            || !Self::is_bool_option_not_set(option.disable_camera)
            || !Self::is_bool_option_not_set(option.qrd_agent)
            || !Self::is_bool_option_not_set(option.show_my_cursor)
    }

    fn option_has_any_field(option: &OptionMessage) -> bool {
        Self::option_has_non_terminal_login_field(option)
            || !Self::is_bool_option_not_set(option.terminal_persistent)
    }

    fn is_bool_option_not_set(option: hbb_common::protobuf::EnumOrUnknown<BoolOption>) -> bool {
        option.enum_value() == Ok(BoolOption::NotSet)
    }

    fn message_family(msg: &Message) -> &'static str {
        match msg.union.as_ref() {
            Some(message::Union::MouseEvent(_)) => "mouse_event",
            Some(message::Union::AudioFrame(_)) => "audio_frame",
            Some(message::Union::PointerDeviceEvent(_)) => "pointer_device_event",
            Some(message::Union::KeyEvent(_)) => "key_event",
            Some(message::Union::Clipboard(_)) => "clipboard",
            Some(message::Union::FileAction(_)) => "file_action",
            Some(message::Union::FileResponse(_)) => "file_response",
            Some(message::Union::VoiceCallRequest(_)) => "voice_call_request",
            Some(message::Union::VoiceCallResponse(_)) => "voice_call_response",
            Some(message::Union::MultiClipboards(_)) => "multi_clipboards",
            Some(message::Union::ScreenshotRequest(_)) => "screenshot_request",
            Some(message::Union::ScreenshotResponse(_)) => "screenshot_response",
            Some(message::Union::TerminalAction(_)) => "terminal_action",
            Some(message::Union::TerminalResponse(_)) => "terminal_response",
            Some(message::Union::Misc(misc)) => Self::misc_message_family(misc),
            Some(_) => "message.other",
            None => "empty",
        }
    }

    fn misc_message_family(misc: &Misc) -> &'static str {
        match misc.union.as_ref() {
            Some(misc::Union::ChatMessage(_)) => "misc.chat_message",
            Some(misc::Union::SwitchDisplay(_)) => "misc.switch_display",
            Some(misc::Union::Option(_)) => "misc.option",
            Some(misc::Union::AudioFormat(_)) => "misc.audio_format",
            Some(misc::Union::CaptureDisplays(_)) => "misc.capture_displays",
            Some(misc::Union::ClientRecordStatus(_)) => "misc.client_record_status",
            Some(misc::Union::TogglePrivacyMode(_)) => "misc.toggle_privacy_mode",
            Some(misc::Union::ToggleVirtualDisplay(_)) => "misc.toggle_virtual_display",
            Some(misc::Union::SelectedSid(_)) => "misc.selected_sid",
            Some(misc::Union::ChangeResolution(_)) => "misc.change_resolution",
            Some(misc::Union::ChangeDisplayResolution(_)) => "misc.change_display_resolution",
            Some(misc::Union::MessageQuery(_)) => "misc.message_query",
            Some(misc::Union::FollowCurrentDisplay(_)) => "misc.follow_current_display",
            Some(misc::Union::SwitchSidesRequest(_)) => "misc.switch_sides_request",
            Some(misc::Union::QrdHeld(_)) => "misc.qrd_held",
            Some(misc::Union::QrdPowerResult(_)) => "misc.qrd_power_result",
            Some(misc::Union::QrdUiQuery(_)) => "misc.qrd_ui_query",
            Some(misc::Union::QrdUiTree(_)) => "misc.qrd_ui_tree",
            Some(misc::Union::QrdOsPassword(_)) => "misc.qrd_os_password",
            Some(misc::Union::QrdOsPasswordResult(_)) => "misc.qrd_os_password_result",
            Some(misc::Union::QrdWebFile(_)) => "misc.qrd_web_file",
            Some(misc::Union::QrdWebLock(_)) => "misc.qrd_web_lock",
            Some(_) => "misc.other",
            None => "misc.empty",
        }
    }

    #[cfg(feature = "unix-file-copy-paste")]
    async fn handle_file_clip(&mut self, clip: clipboard::ClipboardFile) {
        let is_stopping_allowed = clip.is_stopping_allowed();
        let file_transfer_enabled = self.file_transfer_enabled();
        let stop = is_stopping_allowed && !file_transfer_enabled;
        log::debug!(
            "Process clipboard message from clip, stop: {}, is_stopping_allowed: {}, file_transfer_enabled: {}",
            stop, is_stopping_allowed, file_transfer_enabled);
        if !stop {
            use hbb_common::config::keys::OPTION_ONE_WAY_FILE_TRANSFER;
            // Note: Code will not reach here if `crate::get_builtin_option(OPTION_ONE_WAY_FILE_TRANSFER) == "Y"` is true.
            // Because `file-clipboard` service will not be subscribed.
            // But we still check it here to keep the same logic to windows version in `ui_cm_interface.rs`.
            if clip.is_beginning_message()
                && crate::get_builtin_option(OPTION_ONE_WAY_FILE_TRANSFER) == "Y"
            {
                // If one way file transfer is enabled, don't send clipboard file to client
            } else {
                // Maybe we should end the connection, because copy&paste files causes everything to wait.
                allow_err!(
                    self.stream
                        .send(&crate::clipboard_file::clip_2_msg(clip))
                        .await
                );
            }
        }
    }

    #[inline]
    #[cfg(feature = "unix-file-copy-paste")]
    fn try_empty_file_clipboard(&mut self) {
        try_empty_clipboard_files(ClipboardSide::Host, self.inner.id());
    }

    #[cfg(all(target_os = "windows", feature = "flutter"))]
    async fn send_printer_request(&mut self, data: Vec<u8>) {
        // This path is only used to identify the printer job.
        let path = format!("RustDesk://FsJob//Printer/{}", get_time());

        let msg = fs::new_send(0, fs::JobType::Printer, path.clone(), 1, false);
        self.send(msg).await;
        self.printer_data
            .retain(|(t, _, _)| t.elapsed().as_secs() < 60);
        self.printer_data.push((Instant::now(), path, data));
    }

    #[cfg(all(target_os = "windows", feature = "flutter"))]
    async fn send_remote_printing_disallowed(&mut self) {
        let mut msg_out = Message::new();
        let res = MessageBox {
            msgtype: "custom-nook-nocancel-hasclose".to_owned(),
            title: "remote-printing-disallowed-tile-tip".to_owned(),
            text: "remote-printing-disallowed-text-tip".to_owned(),
            link: "".to_owned(),
            ..Default::default()
        };
        msg_out.set_message_box(res);
        self.send(msg_out).await;
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn update_terminal_persistence(&mut self, persistent: bool) {
        self.terminal_persistent = persistent;
        terminal_service::set_persistent(&self.terminal_service_id, persistent).ok();
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn init_terminal_service(&mut self) {
        debug_assert!(self.terminal_user_token.is_some());
        let Some(user_token) = self.terminal_user_token.clone() else {
            // unreachable, but keep it for safety
            log::error!("Terminal user token is not set.");
            return;
        };
        if self.terminal_service_id.is_empty() {
            self.terminal_service_id = terminal_service::generate_service_id();
        }
        let s = Box::new(terminal_service::new(
            self.terminal_service_id.clone(),
            self.terminal_persistent,
            user_token.to_terminal_service_token(),
        ));
        s.on_subscribe(self.inner.clone());
        self.terminal_generic_service = Some(s);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    async fn handle_terminal_action(&mut self, action: TerminalAction) -> ResultType<()> {
        debug_assert!(self.terminal_user_token.is_some());
        let Some(user_token) = self.terminal_user_token.clone() else {
            // unreacheable, but keep it for safety
            bail!("Terminal user token is not set.");
        };
        let mut proxy = terminal_service::TerminalServiceProxy::new(
            self.terminal_service_id.clone(),
            Some(self.terminal_persistent),
            user_token.to_terminal_service_token(),
        );

        match proxy.handle_action(&action) {
            Ok(Some(response)) => {
                let mut msg_out = Message::new();
                msg_out.set_terminal_response(response);
                self.send(msg_out).await;
            }
            Ok(None) => {
                // No response needed
            }
            Err(err) => {
                let mut response = TerminalResponse::new();
                let mut error = TerminalError::new();
                error.message = format!("Failed to handle action: {}", err);
                response.set_error(error);
                let mut msg_out = Message::new();
                msg_out.set_terminal_response(response);
                self.send(msg_out).await;
            }
        }

        Ok(())
    }
}

/// Remembers the UUID we send when we ask `id` to control this computer instead; its answer
/// must carry it (see `on_message`).
///
/// 记下请 `id` 反过来控制本机时发出的 UUID；对方的应答必须带上它（见 `on_message`）。
#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn insert_switch_sides_uuid(id: String, uuid: uuid::Uuid) {
    SWITCH_SIDES_UUID
        .lock()
        .unwrap()
        .insert(id, (tokio::time::Instant::now(), uuid));
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn insert_pending_switch_sides_uuid(id: String, uuid: uuid::Uuid) {
    let mut uuids = PENDING_SWITCH_SIDES_UUID.lock().unwrap();
    uuids.retain(|_, (instant, _)| instant.elapsed() < Duration::from_secs(10));
    uuids.insert(id, (tokio::time::Instant::now(), uuid));
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn remove_pending_switch_sides_uuid(id: &str, uuid: &uuid::Uuid) -> bool {
    let mut uuids = PENDING_SWITCH_SIDES_UUID.lock().unwrap();
    uuids.retain(|_, (instant, _)| instant.elapsed() < Duration::from_secs(10));
    if uuids.get(id).map(|(_, stored_uuid)| stored_uuid == uuid) == Some(true) {
        uuids.remove(id);
        true
    } else {
        false
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
// IPC bootstrap summary:
// - Resolve target CM socket (headless/non-headless, optional UID-scoped path on Linux).
// - Start CM when missing, then bridge bidirectional messages between this task and CM IPC.
async fn start_ipc(
    id: i32,
    mut rx_to_cm: mpsc::UnboundedReceiver<ipc::Data>,
    tx_from_cm: mpsc::UnboundedSender<ipc::Data>,
    mut _rx_desktop_ready: mpsc::Receiver<()>,
    tx_stream_ready: mpsc::Sender<()>,
    // Set once the connection manager answered.
    connected: &mut bool,
) -> ResultType<()> {
    use hbb_common::anyhow::anyhow;

    loop {
        if !crate::platform::is_prelogin() {
            break;
        }
        sleep(1.).await;
    }
    #[cfg(target_os = "linux")]
    let headless_cm = crate::is_server()
        && crate::platform::is_headless_allowed()
        && linux_desktop_manager::is_headless();
    #[cfg(not(target_os = "linux"))]
    let headless_cm = false;
    // One start at a time: connections that arrive together would each start a manager, and
    // the sessions would end up split between them or without one. Bounded, so that a start
    // that hangs does not hold up the others for good.
    // 同一时刻只启动一个：同时到来的几条连接若各启动一个管理进程，会话就会分散在几个进程里，甚至没有
    // 管理进程。等待有上限，某次启动卡住时不会一直拖住其他连接。
    static STARTING: hbb_common::tokio::sync::Mutex<()> =
        hbb_common::tokio::sync::Mutex::const_new(());
    let starting = if headless_cm {
        None
    } else {
        timeout(10_000, STARTING.lock()).await.ok()
    };
    let mut stream = None;
    if !headless_cm {
        if let Ok(s) = crate::ipc::connect(1000, "_cm").await {
            stream = Some(s);
        }
    }
    if stream.is_none() {
        #[allow(unused_mut)]
        #[allow(unused_assignments)]
        #[cfg(feature = "flutter")]
        let mut args = crate::qrd_cm_split::manager_args();
        #[allow(unused_mut)]
        #[allow(unused_assignments)]
        #[cfg(not(feature = "flutter"))]
        let mut args = vec!["--cm"];
        #[allow(unused_mut)]
        #[cfg(target_os = "linux")]
        let mut user = None;

        // Cm run as user, wait until desktop session is ready.
        #[cfg(target_os = "linux")]
        if headless_cm {
            let mut username = linux_desktop_manager::get_username();
            loop {
                if !username.is_empty() {
                    break;
                }
                // `_rx_desktop_ready` is used as a wake-up signal from desktop/session state
                // changes (for example wait_desktop_cm_ready paths). It is not itself a proof
                // of CM readiness.
                // TODO: when `_rx_desktop_ready` is closed, `recv()` returns `None` immediately
                // and this loop may spin if `username` remains empty. Keep behavior unchanged
                // for now; if field reports appear, handle `Ok(None)` by breaking/returning to
                // avoid hot-looping.
                let _res = timeout(1_000, _rx_desktop_ready.recv()).await;
                username = linux_desktop_manager::get_username();
            }
            let uid = {
                let username_for_cmd = username.clone();
                let mut uid_cmd = hbb_common::tokio::process::Command::new("id");
                // TODO: keep current behavior for now to minimize change risk. If usernames
                // starting with '-' are observed in the field, prefer: `id -u -- <username>` to
                // avoid option-parsing ambiguity. Already verified that `id -u -- <username>`
                // works as expected on macOS and Ubuntu 24.04.
                uid_cmd.arg("-u").arg(&username_for_cmd).kill_on_drop(true);
                let output = timeout(10_000, uid_cmd.output())
                    .await
                    .map_err(|_| anyhow!("Timed out querying uid for {}", username))?
                    .map_err(|e| anyhow!("Failed to run `id -u {}`: {}", username, e))?;
                if !output.status.success() {
                    bail!("Failed to query uid for {}", username);
                }
                let output = String::from_utf8_lossy(&output.stdout);
                let output = output.trim();
                if output.parse::<u32>().is_err() {
                    bail!("Invalid uid {}", output);
                }
                output.to_string()
            };
            user = Some((uid, username));
            args = vec!["--cm-no-ui"];
        }
        #[cfg(target_os = "linux")]
        let cm_uid: Option<u32> = match &user {
            Some((uid, _)) => Some(
                uid.parse::<u32>()
                    .map_err(|_| anyhow!("Invalid uid {}", uid))?,
            ),
            None => None,
        };
        #[cfg(target_os = "linux")]
        if let Some(uid) = cm_uid {
            if let Ok(s) = crate::ipc::connect_for_uid(1000, uid, "_cm").await {
                stream = Some(s);
            }
        }
        if stream.is_none() {
            let run_done;
            if crate::platform::is_root() {
                let mut res = Ok(None);
                for _ in 0..10 {
                    #[cfg(not(any(target_os = "linux")))]
                    {
                        log::debug!("Start cm");
                        res = crate::platform::run_as_user(args.clone());
                    }
                    #[cfg(target_os = "linux")]
                    {
                        log::debug!("Start cm");
                        res = crate::platform::run_as_user(
                            args.clone(),
                            user.clone(),
                            None::<(&str, &str)>,
                        );
                    }
                    if res.is_ok() {
                        break;
                    }
                    log::error!("Failed to run cm: {res:?}");
                    sleep(1.).await;
                }
                if let Some(task) = res? {
                    super::CHILD_PROCESS.lock().unwrap().push(task);
                }
                run_done = true;
            } else {
                run_done = false;
            }
            if !run_done {
                log::debug!("Start cm");
                super::CHILD_PROCESS
                    .lock()
                    .unwrap()
                    .push(crate::run_me(args)?);
            }
            for _ in 0..20 {
                sleep(0.3).await;
                #[cfg(target_os = "linux")]
                {
                    if let Some(uid) = cm_uid {
                        if let Ok(s) = crate::ipc::connect_for_uid(1000, uid, "_cm").await {
                            stream = Some(s);
                            break;
                        }
                        continue;
                    }
                }
                if let Ok(s) = crate::ipc::connect(1000, "_cm").await {
                    stream = Some(s);
                    break;
                }
            }
        }
    }
    drop(starting);
    if stream.is_none() {
        bail!("Failed to connect to connection manager");
    }

    *connected = true;
    let _res = tx_stream_ready.send(()).await;
    let mut stream = stream.ok_or(anyhow!("none stream"))?;
    #[cfg(windows)]
    let own = match crate::ipc::authorize_connection_manager(&stream) {
        Ok(()) => true,
        Err(e) => {
            log::warn!("#{id} no files of a browser through this connection manager: {e}");
            false
        }
    };
    #[cfg(not(windows))]
    let own = true;
    bridge_manager(id, &mut stream, &mut rx_to_cm, tx_from_cm, own).await
}

/// Passes messages between a connection and its connection manager until one of them is gone. `own`: the
/// manager belongs to the user of this session; files of a browser do not go through another one's.
///
/// 在连接与它的连接管理进程之间转发，直到一方结束。`own`：该进程属于本会话的用户；浏览器的文件不经过别人的。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn bridge_manager<T>(
    id: i32,
    stream: &mut ipc::ConnectionTmpl<T>,
    rx_to_cm: &mut mpsc::UnboundedReceiver<ipc::Data>,
    tx_from_cm: mpsc::UnboundedSender<ipc::Data>,
    own: bool,
) -> ResultType<()>
where
    T: hbb_common::tokio::io::AsyncRead + hbb_common::tokio::io::AsyncWrite + Unpin,
{
    loop {
        tokio::select! {
            res = stream.next() => {
                match res {
                    Err(err) => {
                        return Err(err.into());
                    }
                    Ok(Some(data)) => {
                        // First: the connection may be stuck in sending to a page that does not read.
                        // 最先处理：连接可能正卡在给不读数据的网页发送。
                        qrd_web_link::on_window(id, &data);
                        if matches!(data, ipc::Data::Close) {
                            qrd_ends(QrdEnd::Window, |i| i == id);
                        }
                        match data {
                            ipc::Data::ClickTime(_)=> {
                                let ct = CLICK_TIME.load(Ordering::SeqCst);
                                let data = ipc::Data::ClickTime(ct);
                                stream.send(&data).await?;
                            }
                            // FileBlockFromCM: data is always sent separately via send_raw.
                            // The data field has #[serde(skip)], so it's empty after deserialization.
                            // Read the raw data bytes following this message.
                            //
                            // Note: Empty data (for empty files) is correctly handled. BytesCodec with
                            // raw=false adds a length prefix, so next_raw() returns empty BytesMut for
                            // zero-length frames. This mirrors the WriteBlock pattern below.
                            ipc::Data::FileBlockFromCM { id, file_num, data: _, compressed, conn_id } => {
                                let raw_data = stream.next_raw().await?;
                                tx_from_cm.send(ipc::Data::FileBlockFromCM {
                                    id,
                                    file_num,
                                    data: raw_data.into(),
                                    compressed,
                                    conn_id,
                                })?;
                            }
                            ipc::Data::QrdWebFs { head, raw: true, .. } => {
                                let data = stream.next_raw().await?.into();
                                if own {
                                    tx_from_cm.send(ipc::Data::QrdWebFs { head, data, raw: true })?;
                                }
                            }
                            ipc::Data::QrdWebFs { .. } if !own => {}
                            _ => {
                                tx_from_cm.send(data)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
            res = rx_to_cm.recv() => {
                match res {
                    Some(data) => {
                        if let Data::FS(ipc::FS::WriteBlock{id,
                            file_num,
                            data,
                            compressed}) = data {
                                stream.send(&Data::FS(ipc::FS::WriteBlock{id, file_num, data: Bytes::new(), compressed})).await?;
                                stream.send_raw(data).await?;
                        } else if let Data::QrdWebFs { head, .. } = &data {
                            if own {
                                crate::qrd_web_files::send_ipc(stream, data).await?;
                            } else if let Some(no) = crate::qrd_web_files::no_user(head) {
                                tx_from_cm.send(no)?;
                            }
                        } else {
                            stream.send(&data).await?;
                        }
                    }
                    None => {
                        bail!("expected");
                    }
                }
            }
        }
    }
}

// in case screen is sleep and blank, here to activate it
fn try_activate_screen() {
    #[cfg(windows)]
    std::thread::spawn(|| {
        mouse_move_relative(-6, -6);
        std::thread::sleep(std::time::Duration::from_millis(30));
        mouse_move_relative(6, 6);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AlarmAuditType {
    IpWhitelist = 0,
    ExceedThirtyAttempts = 1,
    SixAttemptsWithinOneMinute = 2,
    // ExceedThirtyLoginAttempts = 3,
    // MultipleLoginsAttemptsWithinOneMinute = 4,
    // MultipleLoginsAttemptsWithinOneHour = 5,
    ExceedIPv6PrefixAttempts = 6,
    TerminalOsLoginBackoff = 7,
    TerminalOsLoginConcurrency = 8,
    SessionScopeViolation = 9,
    IdWhitelist = 10,
}

/// legacy 1.6.0 alarm types; names live in QRDeskServer's qrd.rs.
/// FileVault auth-restart requested.
pub const QRD_ALARM_AUTH_RESTART: i64 = 1001;
/// A session was disconnected from the server side (admin console).
pub const QRD_ALARM_REMOTE_DISCONNECT: i64 = 1002;
/// A connection was refused by the blacklist.
pub const QRD_ALARM_BLACKLIST: i64 = 1003;
/// 1.8: FileVault auth-restart failed or locked out.
pub const QRD_ALARM_AUTH_RESTART_FAILED: i64 = 1004;
/// The session user was logged out remotely (`by`, `ip`). 1005 is
/// qrd_cm::QRD_ALARM_PERM_CHANGE.
pub const QRD_ALARM_REMOTE_LOGOUT: i64 = 1006;
/// Doc 72 §7.9: a restart or shutdown without a session: accepted, refused, cancelled or failed.
#[cfg_attr(test, allow(dead_code))]
pub const QRD_ALARM_POWER: i64 = 1008;
/// One FileVault secure restart at a time, whichever session asked.
#[cfg(target_os = "macos")]
static QRD_AUTH_RESTART_BUSY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub enum FileAuditType {
    RemoteSend = 0,
    RemoteReceive = 1,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileActionLog {
    id: i32,
    conn_id: i32,
    path: String,
    dir: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileRenameLog {
    conn_id: i32,
    path: String,
    new_name: String,
}

struct FileRemoveLogControl {
    conn_id: i32,
    instant: Instant,
    removed_files: Vec<FileRemoveFile>,
    removed_dirs: Vec<FileRemoveDir>,
}

impl FileRemoveLogControl {
    fn new(conn_id: i32) -> Self {
        FileRemoveLogControl {
            conn_id,
            instant: Instant::now(),
            removed_files: vec![],
            removed_dirs: vec![],
        }
    }

    fn on_remove_file(&mut self, f: FileRemoveFile) -> Option<ipc::Data> {
        self.instant = Instant::now();
        self.removed_files.push(f.clone());
        Some(ipc::Data::FileTransferLog((
            "remove".to_string(),
            serde_json::to_string(&FileActionLog {
                id: f.id,
                conn_id: self.conn_id,
                path: f.path,
                dir: false,
            })
            .unwrap_or_default(),
        )))
    }

    fn on_remove_dir(&mut self, d: FileRemoveDir) -> Option<ipc::Data> {
        self.instant = Instant::now();
        let direct_child = |parent: &str, child: &str| {
            PathBuf::from(child).parent().map(|x| x.to_path_buf()) == Some(PathBuf::from(parent))
        };
        self.removed_files
            .retain(|f| !direct_child(&f.path, &d.path));
        self.removed_dirs
            .retain(|x| !direct_child(&d.path, &x.path));
        if !self
            .removed_dirs
            .iter()
            .any(|x| direct_child(&x.path, &d.path))
        {
            self.removed_dirs.push(d.clone());
        }
        Some(ipc::Data::FileTransferLog((
            "remove".to_string(),
            serde_json::to_string(&FileActionLog {
                id: d.id,
                conn_id: self.conn_id,
                path: d.path,
                dir: true,
            })
            .unwrap_or_default(),
        )))
    }

    fn on_timer(&mut self) -> Vec<ipc::Data> {
        if self.instant.elapsed().as_secs() < 1 {
            return vec![];
        }
        let mut v: Vec<ipc::Data> = vec![];
        self.removed_files
            .drain(..)
            .map(|f| {
                v.push(ipc::Data::FileTransferLog((
                    "remove".to_string(),
                    serde_json::to_string(&FileActionLog {
                        id: f.id,
                        conn_id: self.conn_id,
                        path: f.path,
                        dir: false,
                    })
                    .unwrap_or_default(),
                )));
            })
            .count();
        self.removed_dirs
            .drain(..)
            .map(|d| {
                v.push(ipc::Data::FileTransferLog((
                    "remove".to_string(),
                    serde_json::to_string(&FileActionLog {
                        id: d.id,
                        conn_id: self.conn_id,
                        path: d.path,
                        dir: true,
                    })
                    .unwrap_or_default(),
                )));
            })
            .count();
        v
    }
}

fn start_wakelock_thread() -> std::sync::mpsc::Sender<(usize, usize)> {
    // Check if we should keep awake during incoming sessions
    use crate::platform::{get_wakelock, WakeLock};
    let (tx, rx) = std::sync::mpsc::channel::<(usize, usize)>();
    std::thread::spawn(move || {
        let mut wakelock: Option<WakeLock> = None;
        let mut last_display = false;
        loop {
            match rx.recv() {
                Ok((conn_count, remote_count)) => {
                    let keep_awake = config::Config::get_bool_option(
                        keys::OPTION_KEEP_AWAKE_DURING_INCOMING_SESSIONS,
                    );
                    *WAKELOCK_KEEP_AWAKE_OPTION.lock().unwrap() = Some(keep_awake);
                    if conn_count == 0 || !keep_awake {
                        if wakelock.is_some() {
                            wakelock = None;
                            log::info!("drop wakelock");
                        }
                    } else {
                        let mut display = remote_count > 0;
                        if let Some(_w) = wakelock.as_mut() {
                            if display != last_display {
                                #[cfg(any(target_os = "windows", target_os = "macos"))]
                                {
                                    log::info!("set wakelock display to {display}");
                                    if let Err(e) = _w.set_display(display) {
                                        log::error!(
                                            "failed to set wakelock display to {display}: {e:?}"
                                        );
                                    }
                                }
                            }
                        } else {
                            if cfg!(target_os = "linux") {
                                display = true;
                            }
                            wakelock = Some(get_wakelock(display));
                        }
                        last_display = display;
                    }
                }
                Err(e) => {
                    log::error!("wakelock receive error: {e:?}");
                    break;
                }
            }
        }
    });
    tx
}

#[cfg(all(target_os = "windows", feature = "flutter"))]
pub fn on_printer_data(data: Vec<u8>) {
    crate::server::AUTHED_CONNS
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.printer)
        .next()
        .map(|c| {
            c.sender.send(Data::PrinterData(data)).ok();
        });
}

#[cfg(windows)]
pub struct PortableState {
    pub last_uac: bool,
    pub last_foreground_window_elevated: bool,
    pub last_running: Option<bool>,
    pub is_installed: bool,
}

#[cfg(windows)]
impl Default for PortableState {
    fn default() -> Self {
        Self {
            is_installed: crate::platform::is_installed(),
            last_uac: Default::default(),
            last_foreground_window_elevated: Default::default(),
            last_running: Default::default(),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.qrd_release_held();

        if let Some(s) = self.terminal_generic_service.as_ref() {
            s.join();
        }

        #[cfg(target_os = "windows")]
        if let Some(TerminalUserToken::CurrentLogonUser(token)) = self.terminal_user_token.take() {
            if token.as_raw() != 0 {
                unsafe {
                    hbb_common::allow_err!(CloseHandle(HANDLE(token.as_raw() as _)));
                };
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct LinuxHeadlessHandle {
    pub is_headless_allowed: bool,
    pub is_headless: bool,
    pub wait_ipc_timeout: u64,
    pub rx_cm_stream_ready: mpsc::Receiver<()>,
    pub tx_desktop_ready: mpsc::Sender<()>,
}

#[cfg(target_os = "linux")]
impl LinuxHeadlessHandle {
    pub fn new(rx_cm_stream_ready: mpsc::Receiver<()>, tx_desktop_ready: mpsc::Sender<()>) -> Self {
        let is_headless_allowed = crate::is_server() && crate::platform::is_headless_allowed();
        let is_headless = is_headless_allowed && linux_desktop_manager::is_headless();
        Self {
            is_headless_allowed,
            is_headless,
            wait_ipc_timeout: 10_000,
            rx_cm_stream_ready,
            tx_desktop_ready,
        }
    }

    pub fn try_start_desktop(&mut self, os_login: Option<&OSLogin>) -> String {
        if self.is_headless_allowed {
            match os_login {
                Some(os_login) => {
                    linux_desktop_manager::try_start_desktop(&os_login.username, &os_login.password)
                }
                None => linux_desktop_manager::try_start_desktop("", ""),
            }
        } else {
            "".to_string()
        }
    }

    pub async fn wait_desktop_cm_ready(&mut self) {
        if self.is_headless {
            self.tx_desktop_ready.send(()).await.ok();
            let _res = timeout(self.wait_ipc_timeout, self.rx_cm_stream_ready.recv()).await;
        }
    }
}

/// Every connection that was let in, of whatever kind (doc 72 §7.3, §7.5).
pub fn qrd_open_sessions() -> usize {
    AUTHED_CONNS.lock().unwrap().len()
}

/// Whether an authorised remote control connection exists.
#[cfg(target_os = "linux")]
pub fn has_remote_connection() -> bool {
    AUTHED_CONNS
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.conn_type.controls_screen())
}

/// Whether another device than `peer_id` has an authorised remote control connection.
#[cfg(target_os = "linux")]
fn other_controller_connected(conn_id: i32, peer_id: &str) -> bool {
    AUTHED_CONNS.lock().unwrap().iter().any(|c| {
        c.conn_id != conn_id && c.conn_type.controls_screen() && c.session_key.peer_id != peer_id
    })
}

extern "C" fn connection_shutdown_hook() {
    // https://stackoverflow.com/questions/35980148/why-does-an-atexit-handler-panic-when-it-accesses-stdout
    // Please make sure there is no print in the call stack
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        *WALLPAPER_REMOVER.lock().unwrap() = None;
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
struct Retina {
    displays: Vec<DisplayInfo>,
}

#[cfg(target_os = "macos")]
impl Retina {
    #[inline]
    fn set_displays(&mut self, displays: &Vec<DisplayInfo>) {
        self.displays = displays.clone();
    }

    #[inline]
    fn on_mouse_event(&mut self, e: &mut MouseEvent, current: usize) {
        let evt_type = e.mask & crate::input::MOUSE_TYPE_MASK;
        // Delta-based events do not contain absolute coordinates.
        // Avoid applying Retina coordinate scaling to them.
        if evt_type == crate::input::MOUSE_TYPE_WHEEL
            || evt_type == crate::input::MOUSE_TYPE_TRACKPAD
            || evt_type == crate::input::MOUSE_TYPE_MOVE_RELATIVE
        {
            return;
        }
        let Some(d) = self.displays.get(current) else {
            return;
        };
        let s = d.scale;
        if s > 1.0 && e.x >= d.x && e.y >= d.y && e.x < d.x + d.width && e.y < d.y + d.height {
            e.x = d.x + ((e.x - d.x) as f64 / s) as i32;
            e.y = d.y + ((e.y - d.y) as f64 / s) as i32;
        }
    }

    #[inline]
    fn on_cursor_pos(&mut self, pos: &CursorPosition, current: usize) -> Option<Message> {
        let Some(d) = self.displays.get(current) else {
            return None;
        };
        let s = d.scale;
        if s > 1.0
            && pos.x >= d.x
            && pos.y >= d.y
            && (pos.x - d.x) as f64 * s < d.width as f64
            && (pos.y - d.y) as f64 * s < d.height as f64
        {
            let mut pos = pos.clone();
            pos.x = d.x + ((pos.x - d.x) as f64 * s) as i32;
            pos.y = d.y + ((pos.y - d.y) as f64 * s) as i32;
            let mut msg = Message::new();
            msg.set_cursor_position(pos);
            return Some(msg);
        }
        None
    }
}

/// Get control permission state from CONTROL_PERMISSIONS_ARRAY.
/// Returns: Some(false) if any disable, Some(true) if any enable (and no disable), None if not set.
pub fn get_control_permission_state(
    permission: hbb_common::rendezvous_proto::control_permissions::Permission,
    disable_if_has_disabled: bool,
) -> Option<bool> {
    let control_permissions = CONTROL_PERMISSIONS_ARRAY.lock().unwrap();
    let mut has_enable = false;
    let mut has_disable = false;
    for (_, cp) in control_permissions.iter() {
        match crate::get_control_permission(cp.permissions, permission) {
            Some(false) => has_disable = true,
            Some(true) => has_enable = true,
            None => {}
        }
    }
    if disable_if_has_disabled {
        if has_disable {
            Some(false)
        } else if has_enable {
            Some(true)
        } else {
            None
        }
    } else {
        if has_enable {
            Some(true)
        } else if has_disable {
            Some(false)
        } else {
            None
        }
    }
}

/// QRDesk 1.0 b63 (doc 52): tell every controller that this side is going
/// away because a user is logging in, and give each a hand-over ticket so the
/// desktop side lets it back in. Returns how many were told.
///
/// 因为有用户正在登录、这一侧即将退出，通知所有控制端，并各给一张交接票据，让桌面一侧重新放行。
/// 返回通知到的数量。启用会话代理时不走这里。
pub fn notify_session_switch(wait_secs: u32) -> usize {
    // Doc 53: with the session broker, sessions move to the next GUI session
    // instead; the broker tells the controllers.
    if crate::qrd_broker::enabled() {
        return 0;
    }
    use hbb_common::protobuf::Message as _;
    let conns = AUTHED_CONNS.lock().unwrap();
    let mut told = 0;
    for c in conns.iter() {
        // Ends with its session, and the page then asks for a new one.
        if c.conn_type == AuthConnType::WebFiles {
            continue;
        }
        let mut s = QrdSessionSwitch::new();
        s.wait_secs = wait_secs;
        // A browser is told, but gets no hand-over ticket (doc 63 §3.6): with one, the page
        // could come back as a native controller. It asks the server for a new ticket.
        // 浏览器只收到通知，不发交接票据：拿到它就能换成不受限制的原生连接。网页会向服务器要新票。
        let ticket = match c.conn_type {
            AuthConnType::Web => Some(Vec::new()),
            _ => crate::qrd_handover::make_here(&c.session_key.peer_id),
        };
        match ticket {
            Some(t) => s.handover = t.into(),
            None => log::warn!("session switch: no hand-over ticket for #{}", c.conn_id),
        }
        let mut misc = Misc::new();
        misc.set_qrd_session_switch(s);
        let mut msg = Message::new();
        msg.set_misc(misc);
        match msg.write_to_bytes() {
            Ok(bytes) => {
                if c.sender.send(Data::RawMessage(bytes)).is_ok() {
                    told += 1;
                }
            }
            Err(e) => log::error!("session switch: cannot encode the notice: {e}"),
        }
    }
    told
}

pub struct AuthedConn {
    pub conn_id: i32,
    pub conn_type: AuthConnType,
    pub session_key: SessionKey,
    pub sender: mpsc::UnboundedSender<Data>,
    pub printer: bool,
    /// See `Connection::qrd_verified_device`.
    pub qrd_device: Option<Vec<u8>>,
}

impl AuthedConn {
    /// Whether this is connection `id`, or another one of the same `device`. Two that are not known to be of
    /// any device are not of the same one, whatever they say.
    ///
    /// 是否就是连接 `id`，或属于同一台 `device`。来源都未经验证的两条连接不算同一台，不管它们自称什么。
    fn qrd_is_of(&self, id: i32, device: &Option<Vec<u8>>) -> bool {
        self.conn_id == id || device.is_some() && self.qrd_device == *device
    }
}

mod raii {
    // ALIVE_CONNS: all connections, including unauthorized connections
    // AUTHED_CONNS: all authorized connections
    // CONTROL_PERMISSIONS_ARRAY: all non-None control permissions

    use super::*;
    pub struct ConnectionID(i32);

    impl ConnectionID {
        pub fn new(id: i32) -> Self {
            ALIVE_CONNS.lock().unwrap().push(id);
            Self(id)
        }
    }

    impl Drop for ConnectionID {
        fn drop(&mut self) {
            let mut active_conns_lock = ALIVE_CONNS.lock().unwrap();
            active_conns_lock.retain(|&c| c != self.0);
        }
    }

    pub struct AuthedConnID(i32, AuthConnType);

    impl AuthedConnID {
        pub fn new(
            conn_id: i32,
            conn_type: AuthConnType,
            session_key: SessionKey,
            sender: mpsc::UnboundedSender<Data>,
            lr: LoginRequest,
            qrd_device: Option<Vec<u8>>,
        ) -> Self {
            let printer = conn_type == crate::server::AuthConnType::Remote
                && crate::is_support_remote_print(&lr.version)
                && lr.my_platform == hbb_common::whoami::Platform::Windows.to_string();
            AUTHED_CONNS.lock().unwrap().push(AuthedConn {
                conn_id,
                conn_type,
                session_key,
                sender,
                printer,
                qrd_device,
            });
            Self::check_wake_lock();
            use std::sync::Once;
            static _ONCE: Once = Once::new();
            _ONCE.call_once(|| {
                shutdown_hooks::add_shutdown_hook(connection_shutdown_hook);
            });
            if conn_type.controls_screen() || conn_type == AuthConnType::ViewCamera {
                video_service::VIDEO_QOS
                    .lock()
                    .unwrap()
                    .on_connection_open(conn_id);
            }
            Self(conn_id, conn_type)
        }

        fn check_wake_lock() {
            // Files from a browser never come without a session that counts itself.
            // 浏览器传文件时必有一个画面会话，由那个会话计入。
            let conn_count = AUTHED_CONNS
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.conn_type != AuthConnType::WebFiles)
                .count();
            let remote_count = AUTHED_CONNS
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.conn_type.controls_screen())
                .count();
            allow_err!(WAKELOCK_SENDER
                .lock()
                .unwrap()
                .send((conn_count, remote_count)));
        }

        pub fn check_wake_lock_on_setting_changed() {
            let current =
                config::Config::get_bool_option(keys::OPTION_KEEP_AWAKE_DURING_INCOMING_SESSIONS);
            let cached = *WAKELOCK_KEEP_AWAKE_OPTION.lock().unwrap();
            if cached != Some(current) {
                Self::check_wake_lock();
            }
        }

        #[cfg(windows)]
        pub fn non_port_forward_conn_count() -> usize {
            AUTHED_CONNS
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.conn_type != AuthConnType::PortForward)
                .count()
        }

        /// Forgets the recent session, so the controller needs the password again. Called
        /// whenever a session is ended on purpose.
        ///
        /// 清掉最近会话，控制端再来就要密码。凡是有意结束会话时都要调用。
        pub fn check_remove_session(conn_id: i32, key: SessionKey) {
            let mut lock = SESSIONS.lock().unwrap();
            let contains = lock.contains_key(&key);
            if contains {
                // No two remote connections with the same session key, just for ensure.
                let is_remote = AUTHED_CONNS
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|c| c.conn_id == conn_id && c.conn_type == AuthConnType::Remote);
                // If there are 2 connections with the same peer_id and session_id, a remote connection and a file transfer or port forward connection,
                // If any of the connections is closed allowing retry, this will not be called;
                // If the file transfer/port forward connection is closed with no retry, the session should be kept for remote control menu action;
                // If the remote connection is closed with no retry, keep the session is not reasonable in case there is a retry button in the remote side, and ignore network fluctuations.
                let another_remote = AUTHED_CONNS.lock().unwrap().iter().any(|c| {
                    c.conn_id != conn_id
                        && c.session_key == key
                        && c.conn_type == AuthConnType::Remote
                });
                if is_remote || !another_remote {
                    lock.remove(&key);
                    log::info!("remove session");
                } else {
                    // Keep the session if there is another remote connection with same peer_id and session_id.
                    log::info!("skip remove session");
                }
            }
        }

        /// Remembers which temporary password the session used, or that it passed 2FA; see
        /// `is_recent_session`. A new password login resets the 2FA mark.
        ///
        /// 记下会话用的临时密码，或已通过 2FA，见 `is_recent_session`。重新用密码登录会清掉 2FA
        /// 标记。
        pub fn update_or_insert_session(
            key: SessionKey,
            password: Option<String>,
            tfa: Option<bool>,
        ) {
            let mut lock = SESSIONS.lock().unwrap();
            let session = lock.get_mut(&key);
            if let Some(session) = session {
                if let Some(password) = password {
                    session.random_password = password;
                }
                if let Some(tfa) = tfa {
                    session.tfa = tfa;
                }
            } else {
                lock.insert(
                    key,
                    Session {
                        random_password: password.unwrap_or_default(),
                        tfa: tfa.unwrap_or_default(),
                        last_recv_time: Arc::new(Mutex::new(Instant::now())),
                    },
                );
            }
        }

        /// Remembers that 2FA was passed, for reconnects of the same recent session.
        ///
        /// 记下已通过两步验证，供同一最近会话重连时使用。
        pub fn set_session_2fa(key: SessionKey) {
            let mut lock = SESSIONS.lock().unwrap();
            let session = lock.get_mut(&key);
            if let Some(session) = session {
                session.tfa = true;
            } else {
                lock.insert(
                    key,
                    Session {
                        last_recv_time: Arc::new(Mutex::new(Instant::now())),
                        random_password: "".to_owned(),
                        tfa: true,
                    },
                );
            }
        }

        pub fn conn_type(&self) -> AuthConnType {
            self.1
        }
    }

    impl Drop for AuthedConnID {
        fn drop(&mut self) {
            if self.1.controls_screen() || self.1 == AuthConnType::ViewCamera {
                scrap::codec::Encoder::update(scrap::codec::EncodingUpdate::Remove(self.0));
                video_service::VIDEO_QOS
                    .lock()
                    .unwrap()
                    .on_connection_close(self.0);
            }
            // Clear per-connection state to avoid stale behavior if conn ids are reused.
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            clear_relative_mouse_active(self.0);
            AUTHED_CONNS.lock().unwrap().retain(|c| c.conn_id != self.0);
            let remote_count = AUTHED_CONNS
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.conn_type.controls_screen())
                .count();
            #[cfg(target_os = "macos")]
            if self.1.controls_screen() {
                crate::vdisplay::on_conn_closed(self.0, remote_count);
            }
            if remote_count == 0 {
                #[cfg(any(target_os = "windows", target_os = "linux"))]
                {
                    *WALLPAPER_REMOVER.lock().unwrap() = None;
                }
                // Before the modes are restored: nothing should record the monitors then.
                #[cfg(target_os = "linux")]
                scrap::wayland::pipewire::try_close_session();
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                if super::qrd_display_restore::ends_control(self.1.controls_screen(), remote_count)
                {
                    display_service::restore_resolutions();
                }
                #[cfg(windows)]
                let _ = virtual_display_manager::reset_all();
                #[cfg(target_os = "linux")]
                std::thread::spawn(crate::platform::linux::relock_after_remote_sessions);
            }
            Self::check_wake_lock();
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                use crate::whiteboard;
                whiteboard::unregister_whiteboard(whiteboard::get_key_cursor(self.0));
            }
        }
    }

    pub struct ControlPermissionsID {
        id: i32,
        control_permissions: Option<ControlPermissions>,
    }

    impl Drop for ControlPermissionsID {
        fn drop(&mut self) {
            if self.control_permissions.is_some() {
                let mut lock = CONTROL_PERMISSIONS_ARRAY.lock().unwrap();
                lock.retain(|(conn_id, _)| *conn_id != self.id);
            }
        }
    }
    impl ControlPermissionsID {
        pub fn new(id: i32, control_permissions: &Option<ControlPermissions>) -> Self {
            if let Some(s) = control_permissions {
                CONTROL_PERMISSIONS_ARRAY
                    .lock()
                    .unwrap()
                    .push((id, s.clone()));
            }
            Self {
                id,
                control_permissions: control_permissions.clone(),
            }
        }
    }
}

// An empty whitelist allows everyone.
//
// A peer connecting across servers reports `<its id>@<its own server>` (see
// `create_login_msg`), so the bare id is matched as well. That suffix is self-asserted and
// unsigned, so matching only the full form would reject the honest cross-server peer while
// an attacker just reports the bare id: it can produce false rejects but no true ones.
fn id_whitelist_allows(id_whitelist: &[String], my_id: &str) -> bool {
    if id_whitelist.is_empty() {
        return true;
    }
    let bare_id = my_id.split('@').next().unwrap_or(my_id);
    id_whitelist
        .iter()
        .any(|x| wildcard_match(x, my_id) || wildcard_match(x, bare_id))
}

// Drop `keys` whose last failure (`.0`, in minutes) is at least `window` old. A backwards
// clock gives a negative age and keeps the entry, so it never widens access.
fn decay_stale_failures(
    failures: &mut HashMap<String, FailureEntry>,
    keys: &[String],
    now: i32,
    window: i32,
) {
    for key in keys {
        if failures
            .get(key)
            .is_some_and(|v| now.saturating_sub(v.0) >= window)
        {
            failures.remove(key);
        }
    }
}

// Unconditionally forget `keys`, unlike `update_failure`'s remove path which requires the
// per-address entry to exist.
fn clear_failures(failures: &mut HashMap<String, FailureEntry>, keys: &[String]) {
    for key in keys {
        failures.remove(key);
    }
}

// Simple glob matching for the ID whitelist: '*' matches any sequence of characters
// (including the empty one), '?' matches exactly one character. Case-insensitive.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let t: Vec<char> = text.trim().to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi + 1, ti));
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The decision behind `Connection::qrd_check_same_account`, once the server
/// has vouched for the login as same-account and named the requesting device
/// `from` with its registered key `pk`: `None` keeps the password-free grant,
/// `Some(reason)` withdraws it (the login then needs the password).
///
/// `Connection::qrd_check_same_account` 的判断部分：服务端已作证为同账号，并给出发起设备 `from`
/// 及其登记的公钥 `pk`。返回 `None` 则保留免密，`Some(原因)` 则撤回，登录改为要密码。
fn qrd_same_account_withdrawal(
    from: &str,
    pk: &[u8],
    login_id: &str,
    sig: &[u8],
    local_id: &str,
    challenge: &str,
) -> Option<&'static str> {
    if login_id != from {
        Some("login comes from another device id")
    } else if sig.is_empty() {
        Some("no device signature")
    } else if !crate::hbbs_http::qrd_auth::same_login_sig_ok(pk, sig, from, local_id, challenge) {
        Some("device signature does not verify")
    } else {
        None
    }
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod qrd_root_tests {
    use super::qrd_refuse_as_root as refuse;

    #[test]
    fn qrd_root_process_gives_no_shell_and_no_files() {
        assert!(refuse(true, false, true));
        assert!(refuse(false, true, true));
        // Remote desktop at the login window stays possible.
        assert!(!refuse(false, false, true));
        assert!(!refuse(true, true, false));
    }
}

#[cfg(test)]
mod test {
    #[allow(unused)]
    use super::*;

    /// A controller that claims another one's ID must not slow down that one's files.
    #[test]
    fn qrd_a_claimed_id_makes_no_group() {
        let conn = |conn_id, device: Option<&[u8]>| AuthedConn {
            conn_id,
            conn_type: AuthConnType::Remote,
            session_key: SessionKey {
                peer_id: "the-same".to_owned(),
                name: "the same".to_owned(),
                session_id: 1,
            },
            sender: mpsc::unbounded_channel().0,
            printer: false,
            qrd_device: device.map(|d| d.to_vec()),
        };
        let conns = [
            conn(1, Some(b"key a")),
            conn(2, Some(b"key a")),
            conn(3, Some(b"key b")),
            conn(4, None),
            conn(5, None),
        ];
        let of = |id: i32, device: Option<&[u8]>| -> Vec<i32> {
            let device = device.map(|d| d.to_vec());
            let all = conns.iter().filter(|c| c.qrd_is_of(id, &device));
            all.map(|c| c.conn_id).collect()
        };
        assert_eq!(of(1, Some(b"key a")), [1, 2]);
        assert_eq!(of(3, Some(b"key b")), [3]);
        assert_eq!(of(4, None), [4]);
        assert!(of(9, None).is_empty());
    }

    /// #37: the same-account (password-free) decision at the login step.
    #[test]
    fn qrd_same_account_needs_the_requesting_device_signature() {
        use hbb_common::sodiumoxide::crypto::sign;
        let (pk, sk) = sign::gen_keypair();
        let (from, local, challenge) = ("111111111", "222222222", "AbC123");
        let sig =
            crate::hbbs_http::qrd_auth::same_login_sig(&sk.0, from, local, challenge).unwrap();

        // Valid signature from the named device: the grant stands.
        assert_eq!(
            qrd_same_account_withdrawal(from, &pk.0, from, &sig, local, challenge),
            None
        );
        // No qrd_same_sig (older controller): fall back to the password.
        assert_eq!(
            qrd_same_account_withdrawal(from, &pk.0, from, &[], local, challenge),
            Some("no device signature")
        );
        // my_id is not the device the server named: fall back, even with a
        // signature that would verify for the named device.
        assert_eq!(
            qrd_same_account_withdrawal(from, &pk.0, "333333333", &sig, local, challenge),
            Some("login comes from another device id")
        );
        // Signature over another challenge, target, or by another key.
        assert_eq!(
            qrd_same_account_withdrawal(from, &pk.0, from, &sig, local, "XyZ789"),
            Some("device signature does not verify")
        );
        assert_eq!(
            qrd_same_account_withdrawal(from, &pk.0, from, &sig, "444444444", challenge),
            Some("device signature does not verify")
        );
        let (other_pk, _) = sign::gen_keypair();
        assert_eq!(
            qrd_same_account_withdrawal(from, &other_pk.0, from, &sig, local, challenge),
            Some("device signature does not verify")
        );
        // An empty challenge never verifies.
        let sig_empty = crate::hbbs_http::qrd_auth::same_login_sig(&sk.0, from, local, "").unwrap();
        assert_eq!(
            qrd_same_account_withdrawal(from, &pk.0, from, &sig_empty, local, ""),
            Some("device signature does not verify")
        );
    }

    #[test]
    fn test_wildcard_match() {
        // Exact match.
        assert!(wildcard_match("123456789", "123456789"));
        assert!(!wildcard_match("123456789", "123456780"));
        assert!(!wildcard_match("12345678", "123456789"));
        assert!(!wildcard_match("123456789", "12345678"));
        // Case-insensitive.
        assert!(wildcard_match("MyCustomId", "mycustomid"));
        // '*' matches any sequence.
        assert!(wildcard_match("*", "123456789"));
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("*", "*abc"));
        assert!(wildcard_match("123*", "123456789"));
        assert!(wildcard_match("123*", "123"));
        assert!(wildcard_match("12*", "12*9"));
        assert!(!wildcard_match("123*", "124456789"));
        assert!(wildcard_match("*789", "123456789"));
        assert!(wildcard_match("1*9", "123456789"));
        assert!(wildcard_match("1*4*9", "123456789"));
        assert!(!wildcard_match("1*4*9", "123456780"));
        assert!(wildcard_match("*456*", "123456789"));
        // '?' matches exactly one character.
        assert!(wildcard_match("12345678?", "123456789"));
        assert!(!wildcard_match("123456789?", "123456789"));
        assert!(wildcard_match("???456???", "123456789"));
        assert!(wildcard_match("1?3*7?9", "123456789"));
        // Whitespace around entries is ignored.
        assert!(wildcard_match(" 123456789 ", "123456789"));
    }

    #[test]
    fn test_decay_stale_failures() {
        let entry = |minute: i32| (minute, 1, 40);
        let keys = ["ip".to_string(), "p64".to_string(), "absent".to_string()];
        let mut m: HashMap<String, FailureEntry> = HashMap::new();
        m.insert("ip".to_string(), entry(100));
        m.insert("p64".to_string(), entry(160));
        m.insert("untouched".to_string(), entry(100));

        // Exactly at the window: forgotten. Still inside it: kept.
        decay_stale_failures(&mut m, &keys, 160, 60);
        assert!(!m.contains_key("ip"));
        assert!(m.contains_key("p64"));
        // Keys that were not passed in are never visited, absent ones are a no-op.
        assert!(m.contains_key("untouched"));

        // One minute short of the window keeps the entry.
        decay_stale_failures(&mut m, &keys, 219, 60);
        assert!(m.contains_key("p64"));
        decay_stale_failures(&mut m, &keys, 220, 60);
        assert!(!m.contains_key("p64"));

        // A clock that jumped backwards must not drop anything.
        m.insert("ip".to_string(), entry(500));
        decay_stale_failures(&mut m, &keys, 0, 60);
        assert!(m.contains_key("ip"));
    }

    #[test]
    fn test_clear_failures_drops_shared_prefixes() {
        // On IPv6 a whitelisted peer usually has no entry of its own, while the shared
        // prefixes that block it do. Clearing must not depend on the per-address entry.
        let mut m: HashMap<String, FailureEntry> = HashMap::new();
        m.insert("p64".to_string(), (100, 1, 55));
        m.insert("p56".to_string(), (100, 1, 75));
        m.insert("p48".to_string(), (100, 1, 95));
        m.insert("someone-else".to_string(), (100, 1, 95));
        let keys = ["ip", "p64", "p56", "p48"].map(|k| k.to_string());

        clear_failures(&mut m, &keys);

        for key in ["p64", "p56", "p48"] {
            assert!(!m.contains_key(key), "{key} should have been cleared");
        }
        // Keys belonging to other peers are left alone.
        assert!(m.contains_key("someone-else"));
    }

    #[test]
    fn test_id_whitelist_allows() {
        let list = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        // An empty whitelist allows everyone.
        assert!(id_whitelist_allows(&[], "123456789"));

        // Same server: the peer reports a bare id.
        assert!(id_whitelist_allows(&list(&["123456789"]), "123456789"));
        assert!(!id_whitelist_allows(&list(&["123456789"]), "987654321"));

        // Cross server: the peer appends its own server, which must not reject it.
        assert!(id_whitelist_allows(
            &list(&["123456789"]),
            "123456789@example.com:21116"
        ));
        // Cross server from web, whose server is a WebSocket URI.
        assert!(id_whitelist_allows(
            &list(&["123456789"]),
            "123456789@wss://example.com:21118/ws/id"
        ));
        // A different id is still rejected, suffix or not.
        assert!(!id_whitelist_allows(
            &list(&["123456789"]),
            "987654321@example.com:21116"
        ));

        // An entry pinned to one server keeps matching that exact form.
        assert!(id_whitelist_allows(
            &list(&["123456789@example.com:21116"]),
            "123456789@example.com:21116"
        ));
        assert!(!id_whitelist_allows(
            &list(&["123456789@example.com:21116"]),
            "123456789@other.com:21116"
        ));
        // ... and no longer matches the bare id, which is the point of pinning.
        assert!(!id_whitelist_allows(
            &list(&["123456789@example.com:21116"]),
            "123456789"
        ));

        // Wildcards keep working on both forms.
        assert!(id_whitelist_allows(&list(&["abc*"]), "abcdef"));
        assert!(id_whitelist_allows(
            &list(&["abc*"]),
            "abcdef@example.com:21116"
        ));
        assert!(id_whitelist_allows(
            &list(&["*"]),
            "123456789@example.com:21116"
        ));

        // Any entry of the list is enough.
        assert!(id_whitelist_allows(
            &list(&["111111111", "123456789", "222222222"]),
            "123456789@example.com:21116"
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn retina() {
        let mut retina = Retina {
            displays: vec![DisplayInfo {
                x: 10,
                y: 10,
                width: 1000,
                height: 1000,
                scale: 2.0,
                ..Default::default()
            }],
        };
        let mut mouse: MouseEvent = MouseEvent {
            x: 510,
            y: 510,
            ..Default::default()
        };
        retina.on_mouse_event(&mut mouse, 0);
        assert_eq!(mouse.x, 260);
        assert_eq!(mouse.y, 260);
        let pos = CursorPosition {
            x: 260,
            y: 260,
            ..Default::default()
        };
        let msg = retina.on_cursor_pos(&pos, 0).unwrap();
        let pos = msg.cursor_position();
        assert_eq!(pos.x, 510);
        assert_eq!(pos.y, 510);
    }

    #[test]
    fn ipv6() {
        assert!(Ipv6Addr::from_str("::1").is_ok());
        assert!(Ipv6Addr::from_str("127.0.0.1").is_err());
        assert!(Ipv6Addr::from_str("0").is_err());
    }

    fn msg(set: impl FnOnce(&mut Message)) -> Message {
        let mut msg = Message::new();
        set(&mut msg);
        msg
    }

    fn misc_msg(set: impl FnOnce(&mut Misc)) -> Message {
        msg(|msg| {
            let mut misc = Misc::new();
            set(&mut misc);
            msg.set_misc(misc);
        })
    }

    fn option_msg(set: impl FnOnce(&mut OptionMessage)) -> Message {
        misc_msg(|misc| {
            let mut option = OptionMessage::new();
            set(&mut option);
            misc.set_option(option);
        })
    }

    fn set_supported_decoding(option: &mut OptionMessage) {
        option.supported_decoding = hbb_common::protobuf::MessageField::some(Default::default());
    }

    fn assert_scopes(
        conn_type: AuthConnType,
        cases: impl IntoIterator<Item = (Message, Option<&'static str>)>,
    ) {
        for (msg, expected) in cases {
            assert_eq!(
                Connection::authorized_message_scope_violation(conn_type, &msg),
                expected
            );
        }
    }

    #[test]
    fn session_scope_allows_only_messages_for_authenticated_session_type() {
        let cases = [
            (
                AuthConnType::FileTransfer,
                vec![
                    (msg(|m| m.set_file_action(FileAction::new())), None),
                    (msg(|m| m.set_file_response(FileResponse::new())), None),
                    (msg(|m| m.set_login_request(LoginRequest::new())), None),
                    (
                        msg(|m| m.set_screenshot_request(ScreenshotRequest::new())),
                        Some("screenshot_request"),
                    ),
                    (
                        misc_msg(|m| m.set_capture_displays(CaptureDisplays::new())),
                        Some("misc.capture_displays"),
                    ),
                    (
                        misc_msg(|m| m.set_switch_sides_request(SwitchSidesRequest::new())),
                        Some("misc.switch_sides_request"),
                    ),
                    (msg(|m| m.set_clipboard(Clipboard::new())), None),
                    (
                        msg(|m| m.set_multi_clipboards(MultiClipboards::new())),
                        None,
                    ),
                    (misc_msg(|m| m.set_refresh_video(true)), None),
                    (misc_msg(|m| m.set_refresh_video_display(0)), None),
                    (
                        option_msg(|o| {
                            o.supported_decoding =
                                hbb_common::protobuf::MessageField::some(Default::default())
                        }),
                        None,
                    ),
                    (
                        option_msg(|o| {
                            o.supported_decoding =
                                hbb_common::protobuf::MessageField::some(Default::default());
                            o.disable_audio = BoolOption::Yes.into();
                        }),
                        Some("misc.option"),
                    ),
                ],
            ),
            (
                AuthConnType::Terminal,
                vec![
                    (msg(|m| m.set_terminal_action(TerminalAction::new())), None),
                    (
                        option_msg(|o| o.terminal_persistent = BoolOption::Yes.into()),
                        None,
                    ),
                    (
                        msg(|m| m.set_screenshot_request(ScreenshotRequest::new())),
                        Some("screenshot_request"),
                    ),
                    (
                        msg(|m| m.set_file_action(FileAction::new())),
                        Some("file_action"),
                    ),
                    (
                        misc_msg(|m| m.set_toggle_privacy_mode(TogglePrivacyMode::new())),
                        Some("misc.toggle_privacy_mode"),
                    ),
                    (
                        misc_msg(|m| m.set_switch_sides_request(SwitchSidesRequest::new())),
                        Some("misc.switch_sides_request"),
                    ),
                    (misc_msg(|m| m.set_chat_message(ChatMessage::new())), None),
                    (msg(|m| m.set_clipboard(Clipboard::new())), None),
                    (
                        msg(|m| m.set_multi_clipboards(MultiClipboards::new())),
                        None,
                    ),
                    (
                        misc_msg(|m| m.set_toggle_virtual_display(ToggleVirtualDisplay::new())),
                        Some("misc.toggle_virtual_display"),
                    ),
                    (
                        misc_msg(|m| m.set_change_resolution(Resolution::new())),
                        Some("misc.change_resolution"),
                    ),
                    (
                        misc_msg(|m| m.set_change_display_resolution(DisplayResolution::new())),
                        Some("misc.change_display_resolution"),
                    ),
                    (misc_msg(|m| m.set_refresh_video(true)), None),
                    (misc_msg(|m| m.set_refresh_video_display(0)), None),
                    (
                        option_msg(|o| {
                            o.supported_decoding =
                                hbb_common::protobuf::MessageField::some(Default::default())
                        }),
                        None,
                    ),
                    (
                        option_msg(|o| {
                            o.supported_decoding =
                                hbb_common::protobuf::MessageField::some(Default::default());
                            o.disable_audio = BoolOption::Yes.into();
                        }),
                        Some("misc.option"),
                    ),
                ],
            ),
            (
                AuthConnType::ViewCamera,
                vec![
                    (
                        misc_msg(|m| m.set_switch_display(SwitchDisplay::new())),
                        None,
                    ),
                    (misc_msg(|m| m.set_chat_message(ChatMessage::new())), None),
                    (
                        msg(|m| m.set_voice_call_request(VoiceCallRequest::new())),
                        None,
                    ),
                    (msg(|m| m.set_audio_frame(AudioFrame::new())), None),
                    (
                        option_msg(|o| o.image_quality = ImageQuality::Balanced.into()),
                        None,
                    ),
                    (
                        misc_msg(|m| m.set_toggle_privacy_mode(TogglePrivacyMode::new())),
                        None,
                    ),
                    (
                        misc_msg(|m| m.set_toggle_virtual_display(ToggleVirtualDisplay::new())),
                        None,
                    ),
                    (
                        misc_msg(|m| m.set_change_resolution(Resolution::new())),
                        None,
                    ),
                    (
                        misc_msg(|m| m.set_change_display_resolution(DisplayResolution::new())),
                        None,
                    ),
                    (msg(|m| m.set_mouse_event(MouseEvent::new())), None),
                    (
                        msg(|m| m.set_pointer_device_event(PointerDeviceEvent::new())),
                        None,
                    ),
                    (msg(|m| m.set_key_event(KeyEvent::new())), None),
                    (misc_msg(|m| m.set_client_record_status(true)), None),
                    (
                        msg(|m| m.set_file_response(FileResponse::new())),
                        Some("file_response"),
                    ),
                    (
                        msg(|m| m.set_terminal_action(TerminalAction::new())),
                        Some("terminal_action"),
                    ),
                    (
                        misc_msg(|m| m.set_switch_sides_request(SwitchSidesRequest::new())),
                        Some("misc.switch_sides_request"),
                    ),
                ],
            ),
            (
                AuthConnType::Remote,
                vec![
                    (
                        msg(|m| m.set_screenshot_request(ScreenshotRequest::new())),
                        None,
                    ),
                    (msg(|m| m.set_terminal_action(TerminalAction::new())), None),
                    (
                        misc_msg(|m| m.set_switch_sides_request(SwitchSidesRequest::new())),
                        None,
                    ),
                ],
            ),
            (
                AuthConnType::PortForward,
                vec![
                    (msg(|m| m.set_test_delay(TestDelay::new())), None),
                    (misc_msg(|m| m.set_close_reason("closed".to_owned())), None),
                    (
                        msg(|m| m.set_file_action(FileAction::new())),
                        Some("file_action"),
                    ),
                    (
                        msg(|m| m.set_terminal_action(TerminalAction::new())),
                        Some("terminal_action"),
                    ),
                    (
                        msg(|m| m.set_screenshot_request(ScreenshotRequest::new())),
                        Some("screenshot_request"),
                    ),
                    (
                        misc_msg(|m| m.set_switch_sides_request(SwitchSidesRequest::new())),
                        Some("misc.switch_sides_request"),
                    ),
                    (misc_msg(|m| m.set_refresh_video(true)), None),
                    (misc_msg(|m| m.set_refresh_video_display(0)), None),
                    (
                        option_msg(|o| {
                            o.supported_decoding =
                                hbb_common::protobuf::MessageField::some(Default::default())
                        }),
                        None,
                    ),
                ],
            ),
        ];

        for (conn_type, messages) in cases {
            assert_scopes(conn_type, messages);
        }
    }

    /// Doc 63 §3.6: a browser session's messages are let in by name.
    fn web_file(union: hbb_common::message_proto::qrd_web_file::Union) -> Message {
        misc_msg(|m| {
            m.set_qrd_web_file(QrdWebFile {
                union: Some(union),
                ..Default::default()
            })
        })
    }

    /// Doc 71 §6.5: files, and nothing else.
    #[test]
    fn qrd_session_scope_of_a_browsers_files() {
        use hbb_common::message_proto::qrd_web_file::Union;
        let ok = [
            msg(|m| m.set_test_delay(TestDelay::new())),
            misc_msg(|m| m.set_close_reason(String::new())),
            web_file(Union::Offer(Default::default())),
            web_file(Union::Data(Default::default())),
            web_file(Union::Credit(Default::default())),
            web_file(Union::Cancel(1)),
            web_file(Union::List(Default::default())),
            web_file(Union::Get(Default::default())),
        ];
        assert_scopes(AuthConnType::WebFiles, ok.into_iter().map(|m| (m, None)));
        let refused = [
            msg(|m| m.set_mouse_event(MouseEvent::new())),
            msg(|m| m.set_key_event(KeyEvent::new())),
            msg(|m| m.set_pointer_device_event(PointerDeviceEvent::new())),
            msg(|m| m.set_clipboard(Clipboard::new())),
            msg(|m| m.set_multi_clipboards(MultiClipboards::new())),
            msg(|m| m.set_cliprdr(Cliprdr::new())),
            msg(|m| m.set_file_action(FileAction::new())),
            msg(|m| m.set_file_response(FileResponse::new())),
            msg(|m| m.set_terminal_action(TerminalAction::new())),
            msg(|m| m.set_screenshot_request(ScreenshotRequest::new())),
            misc_msg(|m| m.set_qrd_web_lock(QrdWebLock::new())),
            misc_msg(|m| m.set_qrd_held(QrdHeld::new())),
            misc_msg(|m| m.set_refresh_video(true)),
            misc_msg(|m| m.set_refresh_video_display(0)),
            misc_msg(|m| m.set_video_received(true)),
            misc_msg(|m| m.set_capture_displays(CaptureDisplays::new())),
            misc_msg(|m| m.set_switch_display(SwitchDisplay::new())),
            option_msg(|o| o.image_quality = ImageQuality::Low.into()),
            option_msg(|o| o.disable_keyboard = BoolOption::Yes.into()),
            web_file(Union::Ask(true)),
            web_file(Union::OpenFolder(Default::default())),
            web_file(Union::Grant(Default::default())),
            web_file(Union::Answer(Default::default())),
            web_file(Union::Done(Default::default())),
            web_file(Union::Allowed(true)),
            misc_msg(|m| m.set_qrd_web_file(QrdWebFile::new())),
            Message::new(),
        ];
        for m in refused {
            let t = AuthConnType::WebFiles;
            let refused = Connection::authorized_message_scope_violation(t, &m);
            assert!(refused.is_some(), "{m:?}");
        }
        let mut option = OptionMessage::new();
        option.disable_audio = BoolOption::Yes.into();
        let (kept, why) = Connection::scoped_login_option(AuthConnType::WebFiles, &option);
        assert!(kept.is_none() && why.is_some());
    }

    #[test]
    fn qrd_session_scope_of_a_browser() {
        use hbb_common::message_proto::qrd_web_file::Union;
        let clip = |f: ClipboardFormat| {
            msg(move |m| {
                m.set_clipboard(Clipboard {
                    format: f.into(),
                    ..Default::default()
                })
            })
        };
        let ok = [
            msg(|m| m.set_mouse_event(MouseEvent::new())),
            msg(|m| m.set_key_event(KeyEvent::new())),
            msg(|m| m.set_test_delay(TestDelay::new())),
            misc_msg(|m| m.set_qrd_held(QrdHeld::new())),
            misc_msg(|m| m.set_qrd_web_lock(QrdWebLock::new())),
            web_file(Union::Ask(true)),
            web_file(Union::OpenFolder(Default::default())),
            misc_msg(|m| m.set_close_reason(String::new())),
            misc_msg(|m| m.set_refresh_video(true)),
            misc_msg(|m| m.set_refresh_video_display(0)),
            misc_msg(|m| m.set_video_received(true)),
            misc_msg(|m| m.set_capture_displays(CaptureDisplays::new())),
            misc_msg(|m| m.set_switch_display(SwitchDisplay::new())),
            option_msg(|o| o.image_quality = ImageQuality::Low.into()),
            option_msg(|o| o.disable_audio = BoolOption::Yes.into()),
            clip(ClipboardFormat::Text),
        ];
        assert_scopes(AuthConnType::Web, ok.into_iter().map(|m| (m, None)));
        let refused = [
            msg(|m| m.set_file_action(FileAction::new())),
            msg(|m| m.set_file_response(FileResponse::new())),
            msg(|m| m.set_cliprdr(Cliprdr::new())),
            msg(|m| m.set_terminal_action(TerminalAction::new())),
            msg(|m| m.set_screenshot_request(ScreenshotRequest::new())),
            msg(|m| m.set_voice_call_request(VoiceCallRequest::new())),
            msg(|m| m.set_audio_frame(AudioFrame::new())),
            msg(|m| m.set_switch_sides_response(SwitchSidesResponse::new())),
            msg(|m| m.set_pointer_device_event(PointerDeviceEvent::new())),
            misc_msg(|m| m.set_switch_sides_request(SwitchSidesRequest::new())),
            misc_msg(|m| m.set_change_resolution(Resolution::new())),
            misc_msg(|m| m.set_change_display_resolution(DisplayResolution::new())),
            misc_msg(|m| m.set_restart_remote_device(true)),
            misc_msg(|m| m.set_toggle_privacy_mode(TogglePrivacyMode::new())),
            misc_msg(|m| m.set_toggle_virtual_display(ToggleVirtualDisplay::new())),
            misc_msg(|m| m.set_elevation_request(ElevationRequest::new())),
            misc_msg(|m| m.set_chat_message(ChatMessage::new())),
            misc_msg(|m| m.set_audio_format(AudioFormat::new())),
            misc_msg(|m| m.set_qrd_auth_restart(QrdAuthRestart::new())),
            misc_msg(|m| m.set_qrd_ui_query(QrdUiQuery::new())),
            misc_msg(|m| m.set_qrd_os_password(QrdOsPassword::new())),
            misc_msg(|m| m.set_qrd_os_password_result(QrdOsPasswordResult::new())),
            misc_msg(|m| {
                m.set_switch_display(SwitchDisplay {
                    width: 800,
                    height: 600,
                    ..Default::default()
                })
            }),
            option_msg(|o| o.privacy_mode = BoolOption::Yes.into()),
            option_msg(|o| o.block_input = BoolOption::Yes.into()),
            option_msg(|o| o.lock_after_session_end = BoolOption::No.into()),
            option_msg(|o| o.enable_file_transfer = BoolOption::Yes.into()),
            option_msg(|o| o.qrd_agent = BoolOption::Yes.into()),
            clip(ClipboardFormat::ImagePng),
            clip(ClipboardFormat::Html),
            // Those of the file connection, and our own.
            web_file(Union::Offer(Default::default())),
            web_file(Union::Data(Default::default())),
            web_file(Union::Credit(Default::default())),
            web_file(Union::Cancel(1)),
            web_file(Union::List(Default::default())),
            web_file(Union::Get(Default::default())),
            web_file(Union::Grant(Default::default())),
            web_file(Union::Allowed(true)),
            misc_msg(|m| m.set_qrd_web_file(QrdWebFile::new())),
            Message::new(),
        ];
        for m in refused {
            assert!(
                Connection::authorized_message_scope_violation(AuthConnType::Web, &m).is_some(),
                "{m:?}"
            );
        }
        assert!(AuthConnType::Web.controls_screen() && AuthConnType::Remote.controls_screen());
        for t in [
            AuthConnType::FileTransfer,
            AuthConnType::PortForward,
            AuthConnType::ViewCamera,
            AuthConnType::Terminal,
            AuthConnType::WebFiles,
        ] {
            assert!(!t.controls_screen());
        }
    }

    #[test]
    fn qrd_pause_not_while_recording_incoming_sessions() {
        assert!(qrd_may_pause("") && qrd_may_pause("N"));
        assert!(!qrd_may_pause("Y"));
        // Turned on after the controller was told.
        assert!(qrd_keeps_pictures(false, 0, "Y"));
        assert!(!qrd_keeps_pictures(false, 0, "N") && !qrd_keeps_pictures(false, 0, ""));
        assert!(!qrd_keeps_pictures(false, 1, "Y"), "another display");
        assert!(!qrd_keeps_pictures(true, 0, "Y"), "a browser");
    }

    /// Doc 63 §6: the new messages have a name of their own in the logs, and reach nothing
    /// but a remote control session.
    #[test]
    fn qrd_session_scope_covers_the_doc_63_messages() {
        let all = || {
            [
                (
                    misc_msg(|m| m.set_qrd_held(QrdHeld::new())),
                    "misc.qrd_held",
                ),
                (
                    misc_msg(|m| m.set_qrd_power_result(QrdPowerResult::new())),
                    "misc.qrd_power_result",
                ),
                (
                    misc_msg(|m| m.set_qrd_ui_query(QrdUiQuery::new())),
                    "misc.qrd_ui_query",
                ),
                (
                    misc_msg(|m| m.set_qrd_ui_tree(QrdUiTree::new())),
                    "misc.qrd_ui_tree",
                ),
                (
                    misc_msg(|m| m.set_qrd_os_password(QrdOsPassword::new())),
                    "misc.qrd_os_password",
                ),
                (
                    misc_msg(|m| m.set_qrd_os_password_result(QrdOsPasswordResult::new())),
                    "misc.qrd_os_password_result",
                ),
            ]
        };
        for (m, name) in all() {
            assert_eq!(Connection::message_family(&m), name);
        }
        for conn_type in [
            AuthConnType::FileTransfer,
            AuthConnType::Terminal,
            AuthConnType::ViewCamera,
            AuthConnType::PortForward,
        ] {
            assert_scopes(conn_type, all().map(|(m, name)| (m, Some(name))));
        }
        assert_scopes(AuthConnType::Remote, all().map(|(m, _)| (m, None)));
    }

    #[test]
    fn session_scope_login_options_are_limited_to_authenticated_session_type() {
        let mut option = OptionMessage::new();
        option.image_quality = ImageQuality::Balanced.into();
        option.disable_audio = BoolOption::Yes.into();
        option.block_input = BoolOption::Yes.into();
        option.privacy_mode = BoolOption::Yes.into();

        let (scoped, violation) =
            Connection::scoped_login_option(AuthConnType::ViewCamera, &option);
        let scoped = scoped.unwrap();
        assert_eq!(violation, Some("login.option"));
        assert_eq!(
            scoped.image_quality.enum_value(),
            Ok(ImageQuality::Balanced)
        );
        assert_eq!(scoped.disable_audio.enum_value(), Ok(BoolOption::Yes));
        assert_eq!(scoped.block_input.enum_value(), Ok(BoolOption::NotSet));
        assert_eq!(scoped.privacy_mode.enum_value(), Ok(BoolOption::NotSet));

        let (scoped, violation) =
            Connection::scoped_login_option(AuthConnType::FileTransfer, &option);
        assert!(scoped.is_none());
        assert_eq!(violation, Some("login.option"));
    }

    #[test]
    fn session_scope_limited_render_noop_options_reject_mixed_fields() {
        for conn_type in [
            AuthConnType::FileTransfer,
            AuthConnType::Terminal,
            AuthConnType::PortForward,
        ] {
            let supported_decoding_only = option_msg(set_supported_decoding);
            assert_eq!(
                Connection::authorized_message_scope_violation(conn_type, &supported_decoding_only),
                None
            );

            let mixed_option = option_msg(|o| {
                set_supported_decoding(o);
                o.disable_audio = BoolOption::Yes.into();
            });
            assert_eq!(
                Connection::authorized_message_scope_violation(conn_type, &mixed_option),
                Some("misc.option")
            );
        }
    }

    #[test]
    fn session_scope_view_camera_options_keep_only_camera_fields() {
        let mut option = OptionMessage::new();
        option.image_quality = ImageQuality::Balanced.into();
        option.custom_image_quality = 80;
        option.custom_fps = 24;
        set_supported_decoding(&mut option);
        option.disable_audio = BoolOption::Yes.into();
        option.block_input = BoolOption::Yes.into();
        option.disable_clipboard = BoolOption::Yes.into();
        option.enable_file_transfer = BoolOption::Yes.into();
        option.terminal_persistent = BoolOption::Yes.into();

        let (scoped, violation) =
            Connection::scoped_login_option(AuthConnType::ViewCamera, &option);
        let scoped = scoped.unwrap();
        assert_eq!(violation, Some("login.option"));
        assert_eq!(
            scoped.image_quality.enum_value(),
            Ok(ImageQuality::Balanced)
        );
        assert_eq!(scoped.custom_image_quality, 80);
        assert_eq!(scoped.custom_fps, 24);
        assert!(scoped.supported_decoding.is_some());
        assert_eq!(scoped.disable_audio.enum_value(), Ok(BoolOption::Yes));
        assert_eq!(scoped.block_input.enum_value(), Ok(BoolOption::NotSet));
        assert_eq!(
            scoped.disable_clipboard.enum_value(),
            Ok(BoolOption::NotSet)
        );
        assert_eq!(
            scoped.enable_file_transfer.enum_value(),
            Ok(BoolOption::NotSet)
        );
        assert_eq!(
            scoped.terminal_persistent.enum_value(),
            Ok(BoolOption::NotSet)
        );
    }
}

/// Set once the "not signed in, no access records" line has been logged.
static QRD_AUDIT_UNBOUND_SAID: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The server's answer to an audit post from a device bound to no account
/// (`status 403: {"error":"unbound"}`, as `post_audit_async` words it).
fn qrd_audit_unbound(err: &str) -> bool {
    err.starts_with("status 403:")
        && serde_json::from_str::<Value>(err["status 403:".len()..].trim())
            .ok()
            .and_then(|v| v.get("error")?.as_str().map(|e| e == "unbound"))
            .unwrap_or(false)
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod qrd_input_done_tests {
    use super::*;

    /// Doc 70 item 1: the input thread was busy for too long after the look at the screen. (The other
    /// case would type for real.)
    #[test]
    fn qrd_the_input_thread_does_not_type_a_password_late() {
        let (tx_input, rx_input) = std_mpsc::channel();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let long_ago = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .expect("the computer runs for longer than that");
        let typing = qrd_os_password::Typing {
            password: qrd_os_password::Secret::new("not-a-real-password".to_owned()),
            by_hand: true,
        };
        let step = WakeStep {
            events: vec![MouseEvent::new()],
            conn_id: -1,
            username: String::new(),
            argb: 0,
            show_cursor: false,
        };
        tx_input.send(MessageInput::OsWake(step, long_ago)).ok();
        tx_input
            .send(MessageInput::OsPassword(typing, long_ago))
            .ok();
        drop(tx_input);
        Connection::handle_input(rx_input, tx, -1, Hurry::default());
        let (_, msg) = rx.try_recv().unwrap();
        assert_eq!(
            msg.misc().qrd_os_password_result().result.enum_value(),
            Ok(qrd_os_password_result::Result::UNKNOWN)
        );
        assert!(msg.misc().qrd_os_password_result().by_hand);
        assert!(rx.try_recv().is_err());
    }

    /// What still waits for the input thread when the session is ended here is not done. A password for
    /// which it is too late shows it: without the end it is answered. (Anything else would be real input.)
    ///
    /// 本端结束会话时还在排队的输入不再执行。用一条已过时的密码来验证：会话没结束时它会得到回复。
    #[test]
    fn qrd_the_input_thread_drops_what_waits_when_the_session_was_ended() {
        for ended in [false, true] {
            let (tx_input, rx_input) = std_mpsc::channel();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let long_ago = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
            let typing = qrd_os_password::Typing {
                password: qrd_os_password::Secret::new("not-a-real-password".to_owned()),
                by_hand: true,
            };
            let input = MessageInput::OsPassword(typing, long_ago);
            tx_input.send(input).ok();
            let (done, flushed) = tokio::sync::oneshot::channel();
            tx_input.send(MessageInput::Flush(done)).ok();
            drop(tx_input);
            let over = Hurry::default();
            if ended {
                over.now();
            }
            Connection::handle_input(rx_input, tx, -1, over);
            assert_eq!(rx.try_recv().is_err(), ended);
            assert!(flushed.blocking_recv().is_ok());
        }
    }

    /// From the message to what is carried out, through the real input thread and the real key input.
    /// The main thread and the locking are stand-ins. `press` is what a Linux host makes of any press.
    ///
    /// 从消息一直走到执行：输入线程和按键处理都是真的，主线程和锁屏是替身。
    #[cfg(target_os = "macos")]
    #[test]
    fn qrd_a_command_is_carried_out_once_however_it_is_sent() {
        use crate::server::input_service::qrd_stand_in::*;

        // (down, press) of each message.
        const WAYS: [(&str, &[(bool, bool)]); 4] = [
            ("down", &[(true, false)]),
            ("press", &[(false, true)]),
            ("down and press", &[(true, true)]),
            ("down, then up", &[(true, false), (false, false)]),
        ];
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Ended {
            No,
            BeforeTheInputThread,
            BeforeTheMainThread,
        }
        for k in [ControlKey::CtrlAltDel, ControlKey::LockScreen] {
            for (way, messages) in WAYS {
                for ended in [
                    Ended::No,
                    Ended::BeforeTheInputThread,
                    Ended::BeforeTheMainThread,
                ] {
                    let (tx_input, rx_input) = std_mpsc::channel();
                    let (tx, _rx) = mpsc::unbounded_channel();
                    let mut guard = crate::qrd_held::HeldGuard::new(-1, true);
                    for (down, press) in messages {
                        let mut msg = KeyEvent {
                            down: *down,
                            mode: KeyboardMode::Legacy.into(),
                            ..Default::default()
                        };
                        msg.set_control_key(k);
                        guard.on_key(&msg, *press);
                        tx_input
                            .send(MessageInput::Key(InputKey::new(msg, *press)))
                            .unwrap();
                    }
                    // What the end of the session lets go of.
                    for input in guard.drain() {
                        tx_input.send(MessageInput::Release(input)).unwrap();
                    }
                    drop(tx_input);
                    let over = Hurry::default();
                    if ended == Ended::BeforeTheInputThread {
                        over.now();
                    }
                    keep_for_main_thread();
                    Connection::handle_input(rx_input, tx, -1, over.clone());
                    let kept = kept_for_main_thread();
                    assert!(carried_out().is_empty());
                    if ended == Ended::BeforeTheMainThread {
                        over.now();
                    }
                    kept.into_iter().for_each(|work| work());
                    let expected = if ended == Ended::No { vec![k] } else { vec![] };
                    assert_eq!(carried_out(), expected, "{k:?}, {way}, ended: {ended:?}");
                }
            }
        }
    }

    /// "Lock after the session" and the lock button of a web page: once, by the stand-in.
    #[tokio::test]
    async fn qrd_the_lock_at_the_end_is_counted_in_tests() {
        use crate::server::input_service::qrd_stand_in::carried_out;

        // Its input thread is gone: that must not keep it from locking.
        let (tx_input, _) = std_mpsc::channel();
        Connection::qrd_lock_after_input(&tx_input).await;
        assert_eq!(carried_out(), vec![ControlKey::LockScreen]);
    }

    #[test]
    fn qrd_only_letting_go_follows_the_end() {
        let mouse = |mask| {
            MessageInput::Mouse(InputMouse {
                msg: MouseEvent {
                    mask,
                    ..Default::default()
                },
                conn_id: -1,
                username: String::new(),
                argb: 0,
                simulate: true,
                show_cursor: false,
                received: Instant::now(),
                clipboard: 0,
            })
        };
        let left = 1 << 3;
        assert!(mouse(left | MOUSE_TYPE_UP).may_follow_the_end());
        for mask in [
            0,
            left,
            left | MOUSE_TYPE_DOWN,
            crate::input::MOUSE_TYPE_WHEEL,
        ] {
            assert!(!mouse(mask).may_follow_the_end(), "{mask}");
        }
        let key = |union, down, press| {
            let msg = KeyEvent {
                down,
                union: Some(union),
                ..Default::default()
            };
            MessageInput::Key(InputKey {
                msg,
                press,
                received: Instant::now(),
                clipboard: 0,
            })
        };
        let a = || key_event::Union::Chr('a' as u32);
        assert!(key(a(), false, false).may_follow_the_end());
        assert!(!key(a(), true, false).may_follow_the_end());
        assert!(!key(a(), false, true).may_follow_the_end());
        // Doc 89a T3: Ctrl+Alt+Del and the lock screen are commands; neither half is done any more.
        for k in [ControlKey::CtrlAltDel, ControlKey::LockScreen] {
            for (down, press) in [(true, false), (false, false), (true, true), (false, true)] {
                let input = key(key_event::Union::ControlKey(k.into()), down, press);
                assert!(!input.may_follow_the_end(), "{k:?} {down} {press}");
            }
        }
        let shift = key_event::Union::ControlKey(ControlKey::Shift.into());
        assert!(key(shift, false, false).may_follow_the_end());
        // Text is typed whatever `down` says.
        let text = key_event::Union::Seq("a".to_owned());
        assert!(!key(text, false, false).may_follow_the_end());
        assert!(!key(key_event::Union::Unicode(97), false, false).may_follow_the_end());
        assert!(!MessageInput::BlockOn.may_follow_the_end());
        assert!(MessageInput::BlockOff.may_follow_the_end());
    }

    /// The lock screen comes after what was let go of, or after `limit`.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_the_lock_waits_for_the_input_thread_but_not_for_long() {
        let (tx_input, rx_input) = std_mpsc::channel();
        let (tx, _rx) = mpsc::unbounded_channel();
        let thread = std::thread::spawn(move || {
            Connection::handle_input(rx_input, tx, -1, Hurry::default())
        });
        assert!(Connection::qrd_input_done(&tx_input, Duration::from_secs(5)).await);
        drop(tx_input);
        thread.join().unwrap();

        // Busy, then gone.
        let (tx_input, rx_input) = std_mpsc::channel();
        let limit = Duration::from_millis(50);
        assert!(!Connection::qrd_input_done(&tx_input, limit).await);
        drop(rx_input);
        assert!(!Connection::qrd_input_done(&tx_input, Duration::from_secs(5)).await);
    }
}

#[cfg(test)]
mod qrd_send_tests {
    /// A send that goes past `qrd_send` stops the timing of held keys while it is stuck (doc 63
    /// item 2). Looks at the source, for some of it is only compiled on Windows.
    #[test]
    fn qrd_the_session_loop_sends_through_one_place() {
        let source = include_str!("connection.rs");
        for call in [".send(", ".send_raw(", ".send_bytes("] {
            for from in ["conn.stream", "self.stream"] {
                let direct = [from, call].concat();
                assert!(!source.contains(&direct), "{direct}");
            }
        }
    }
}

#[cfg(test)]
mod qrd_audit_unbound_tests {
    use super::qrd_audit_unbound;

    #[test]
    fn only_the_unbound_refusal_is_quiet() {
        assert!(qrd_audit_unbound(r#"status 403: {"error":"unbound"}"#));
        assert!(!qrd_audit_unbound(r#"status 403: {"error":"bad_sig"}"#));
        assert!(!qrd_audit_unbound(r#"status 400: {"error":"unbound"}"#));
        assert!(!qrd_audit_unbound("status 403: <html>unbound</html>"));
        assert!(!qrd_audit_unbound(r#"server error: unbound"#));
    }
}

#[cfg(test)]
mod qrd_stops_tests {
    use super::QrdStops;

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn qrd_stop_sharing_ends_those_who_were_there_and_nobody_else() {
        let stops = QrdStops::new();
        let old = [stops.next(1500), stops.next(1501)];
        assert_eq!(old, [1501, 1502]);
        assert!(!stops.ended(old[1]));
        stops.stop();
        assert!(old.iter().all(|id| stops.ended(*id)));
        // Also on a second server that counts from a lower number.
        let new = [stops.next(1502), stops.next(1001)];
        assert_eq!(new, [1503, 1504]);
        assert!(new.iter().all(|id| !stops.ended(*id)));
    }

    #[test]
    fn qrd_nobody_is_ended_before_the_first_stop() {
        let stops = QrdStops::new();
        assert!(!stops.ended(1) && !stops.ended(stops.next(0)));
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod qrd_last_words_tests {
    use super::*;
    use hbb_common::{tokio::net::TcpListener, Stream};

    async fn streams() -> (Stream, Stream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        (
            Stream::from(s.unwrap().0, addr),
            Stream::from(c.unwrap(), addr),
        )
    }

    fn input() -> Message {
        let mut msg = Message::new();
        msg.set_mouse_event(MouseEvent::new());
        msg
    }

    const LOGGED_IN: i32 = -70_010;
    static MESSAGES: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

    /// The connection with this number starts as if its controller had logged in.
    pub(super) fn is_logged_in(id: i32) -> bool {
        id == LOGGED_IN
    }

    /// Everything a controller asks for passes `on_message`, which notes it here.
    pub(super) fn note_message(id: i32) {
        MESSAGES.lock().unwrap().push(id);
    }

    fn messages(id: i32) -> usize {
        MESSAGES
            .lock()
            .unwrap()
            .iter()
            .filter(|i| **i == id)
            .count()
    }

    /// The connection is gone when its last words begin; what the controller sends meanwhile is
    /// read by nobody who could act on it, and the reason arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_a_stopped_connection_is_gone_before_its_last_words() {
        let _sessions = crate::qrd_web_host::tests::SESSIONS.read().await;
        // Ended by "stop sharing" from the start, as every number given out before it is.
        let id = QRD_STOPS.up_to.load(Ordering::SeqCst);
        assert!(qrd_ended_here(id));
        let (host, mut controller) = streams().await;
        for _ in 0..200 {
            controller.send(&input()).await.unwrap();
        }
        let addr = "127.0.0.1:1".parse().unwrap();
        let run = Connection::run(addr, host, id, Default::default(), Default::default());
        let rest = time::timeout(Duration::from_secs(20), run).await.unwrap();
        let rest = rest.expect("there is something to say");
        assert!(!Connection::alive_conns().contains(&id));
        assert!(!rest.authorized);
        let rest = tokio::spawn(rest.finish_within(Duration::from_secs(60)));
        let mut why = String::new();
        while let Some(Ok(b)) = controller.next().await {
            let msg = Message::parse_from_bytes(&b).unwrap();
            if msg.misc().has_close_reason() {
                why = msg.misc().close_reason().to_owned();
                break;
            }
            controller.send(&input()).await.ok();
        }
        assert_eq!(why, crate::common::QRD_CLOSE_STOPPED_LOCALLY);
        // It is over when the controller has gone, not when the time is.
        drop(controller);
        let rest = time::timeout(Duration::from_secs(10), rest).await;
        rest.expect("it waited").unwrap();
    }

    /// Nobody is left to tell anything.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_no_last_words_for_a_controller_that_left() {
        let _sessions = crate::qrd_web_host::tests::SESSIONS.read().await;
        let (host, mut controller) = streams().await;
        let mut misc = Misc::new();
        misc.set_close_reason("bye".to_owned());
        let mut bye = Message::new();
        bye.set_misc(misc);
        controller.send(&bye).await.unwrap();
        let addr = "127.0.0.1:1".parse().unwrap();
        let id = i32::MAX - 1;
        let run = Connection::run(addr, host, id, Default::default(), Default::default());
        let rest = time::timeout(Duration::from_secs(20), run).await.unwrap();
        assert!(rest.is_none());
        assert_eq!(messages(id), 1);
    }

    /// Of a controller that had logged in, nothing is acted on any more either: no input, no
    /// clipboard, no files.
    ///
    /// 已登录的控制端也一样，收尾期间的键鼠、剪贴板、文件一条都不执行。
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_nothing_is_acted_on_during_last_words() {
        let _sessions = crate::qrd_web_host::tests::SESSIONS.read().await;
        assert!(qrd_ended_here(LOGGED_IN));
        let (host, mut controller) = streams().await;
        let addr = "127.0.0.1:1".parse().unwrap();
        let run = Connection::run(
            addr,
            host,
            LOGGED_IN,
            Default::default(),
            Default::default(),
        );
        let rest = time::timeout(Duration::from_secs(20), run).await.unwrap();
        let rest = rest.expect("there is something to say");
        assert!(rest.authorized);
        assert!(!Connection::alive_conns().contains(&LOGGED_IN));
        let rest = tokio::spawn(rest.finish());

        let with = |set: fn(&mut Message)| {
            let mut msg = Message::new();
            set(&mut msg);
            msg
        };
        let all = [
            input(),
            with(|m| m.set_key_event(KeyEvent::new())),
            with(|m| m.set_pointer_device_event(PointerDeviceEvent::new())),
            with(|m| m.set_clipboard(Clipboard::new())),
            with(|m| m.set_multi_clipboards(MultiClipboards::new())),
            with(|m| m.set_cliprdr(Cliprdr::new())),
            with(|m| m.set_file_action(FileAction::new())),
            with(|m| m.set_file_response(FileResponse::new())),
        ];
        for _ in 0..20 {
            for msg in &all {
                controller.send(msg).await.unwrap();
            }
        }
        time::sleep(Duration::from_millis(300)).await;
        assert!(!rest.is_finished(), "it must still be reading");
        drop(controller);
        time::timeout(Duration::from_secs(5), rest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(messages(LOGGED_IN), 0);
    }

    #[test]
    fn qrd_only_so_many_may_wait() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let slots = Slots::new(5, 2);
        // One source gets its share, and leaves the rest to others.
        let a = slots.take(ip("192.0.2.1"));
        let b = slots.take(ip("::ffff:192.0.2.1"));
        assert!(a.is_some() && b.is_some());
        assert!(slots.take(ip("192.0.2.1")).is_none());
        // A /64 is one source.
        let c = slots.take(ip("2001:db8:0:1::1"));
        let d = slots.take(ip("2001:db8:0:1:ffff::2"));
        assert!(c.is_some() && d.is_some());
        assert!(slots.take(ip("2001:db8:0:1::3")).is_none());
        let e = slots.take(ip("2001:db8:0:2::1"));
        assert!(e.is_some());
        // All are taken.
        assert!(slots.take(ip("192.0.2.2")).is_none());
        drop(a);
        let again = slots.take(ip("192.0.2.1"));
        assert!(again.is_some());
        assert!(slots.take(ip("192.0.2.1")).is_none());
        drop((again, b, c, d, e));
        assert!(slots.taken().is_empty());
    }

    /// The place is given back however the wait ends.
    #[tokio::test]
    async fn qrd_a_place_is_free_again_after_a_cancel_or_a_panic() {
        static SLOTS: Slots = Slots::new(1, 1);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let wait = tokio::spawn(async move {
            let _slot = SLOTS.take(ip).unwrap();
            std::future::pending::<()>().await;
        });
        while SLOTS.taken().is_empty() {
            tokio::task::yield_now().await;
        }
        wait.abort();
        assert!(wait.await.unwrap_err().is_cancelled());
        assert!(SLOTS.taken().is_empty());
        let panics = tokio::spawn(async move {
            let _slot = SLOTS.take(ip).unwrap();
            panic!("on purpose");
        });
        assert!(panics.await.unwrap_err().is_panic());
        assert!(SLOTS.taken().is_empty());
    }

    /// A connection that never logged in gets two seconds at most, whatever it does.
    #[tokio::test]
    async fn qrd_without_a_login_it_is_short() {
        // It counts among those that are waited for.
        let _sessions = crate::qrd_web_host::tests::SESSIONS.read().await;
        let (stream, _controller) = streams().await;
        let start = Instant::now();
        let rest = LastWords {
            stream,
            tunnel_rest: None,
            #[cfg(target_os = "macos")]
            reason: None,
            authorized: false,
            ip: "192.0.2.1".parse().unwrap(),
            _waiting: Waiting::new(),
        };
        // And a second more, see `Stream::last_words`.
        rest.finish_within(LastWords::limit(false)).await;
        assert!(start.elapsed() < Duration::from_secs(20));
        assert_eq!(LastWords::limit(false), Duration::from_secs(1));
        assert_eq!(LastWords::limit(true), Duration::from_secs(4));
    }
}

#[cfg(test)]
mod qrd_drop_request_tests {
    use super::*;

    /// Doc 89e §2.2, review S11: from the login to the process that reads and writes.
    #[test]
    fn qrd_the_login_of_dropped_files_asks_for_downloads_and_replaces_nothing() {
        let login = |downloads: bool| -> ReadDirRequest {
            FileTransfer {
                dir: "/x".to_owned(),
                qrd_downloads: downloads,
                ..Default::default()
            }
            .into()
        };
        for downloads in [false, true] {
            let ipc::FS::ReadDir {
                dir, qrd_downloads, ..
            } = login(downloads).into()
            else {
                panic!("not a folder request")
            };
            assert_eq!((&*dir, qrd_downloads), ("/x", downloads));
        }
        let (window, drop) = (login(false), login(true));
        assert_eq!(drop_owner(Some(&window), "1", 2, 3), "");
        assert_eq!(drop_owner(None, "1", 2, 3), "");
        let owner = drop_owner(Some(&drop), "1", 2, 3);
        assert_eq!(owner.len(), 32);
        assert_eq!(drop_owner(Some(&drop), "1", 2, 3), owner);
        for (id, session, job) in [("2", 2, 3), ("1", 3, 3), ("1", 2, 4), ("1\n2", 3, 3)] {
            assert_ne!(drop_owner(Some(&drop), id, session, job), owner);
        }
    }
}
