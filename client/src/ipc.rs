#[path = "ipc/auth.rs"]
mod ipc_auth;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "ipc/fs.rs"]
mod ipc_fs;
// The DRM/KMS capture producer, the `_drm` channel and its SCM_RIGHTS framing live in their own
// module, declared the same way as the other pieces of this file, so the opt-in feature adds a
// bounded, self-contained surface here instead of ~1800 lines in the middle of the shared IPC.
#[cfg(all(target_os = "linux", feature = "drm"))]
#[path = "ipc/drm.rs"]
mod ipc_drm;
// Re-exported so the paths callers already use (`crate::ipc::start_drm`, `crate::ipc::connect_drm`,
// `crate::ipc::DrmDisplayInfo`) keep working, and so the `Data` variants can name the two
// payload types.
#[cfg(all(target_os = "linux", feature = "drm"))]
pub(crate) use ipc_drm::connect_drm;
#[cfg(all(target_os = "linux", feature = "drm"))]
pub(crate) use ipc_drm::DrmConn;
#[cfg(all(target_os = "linux", feature = "drm"))]
pub use ipc_drm::{start_drm, DmabufDesc, DrmDisplayInfo};

use crate::{
    common::{is_server, CheckTestNatType},
    privacy_mode,
    privacy_mode::PrivacyModeState,
    rendezvous_mediator::RendezvousMediator,
    ui_interface::{get_local_option, set_local_option},
};
use bytes::Bytes;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use clipboard::ClipboardFile;
#[cfg(target_os = "linux")]
use hbb_common::anyhow;
use hbb_common::{
    allow_err, bail, bytes,
    bytes_codec::BytesCodec,
    config::{self, keys::OPTION_ALLOW_WEBSOCKET, Config, Config2},
    futures::StreamExt as _,
    futures_util::sink::SinkExt,
    log, password_security as password, timeout,
    tokio::{
        self,
        io::{AsyncRead, AsyncWrite},
    },
    tokio_util::codec::Framed,
    ResultType,
};
#[cfg(all(
    feature = "flutter",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
#[cfg(windows)]
pub(crate) use ipc_auth::authorize_connection_manager;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use ipc_auth::authorize_power_switch;
#[cfg(target_os = "macos")]
use ipc_auth::authorize_user_server_process;
#[cfg(windows)]
pub(crate) use ipc_auth::authorize_windows_portable_service_ipc_connection;
#[cfg(windows)]
pub(crate) use ipc_auth::ensure_peer_executable_matches_current_by_pid_opt;
#[cfg(windows)]
pub(crate) use ipc_auth::log_rejected_windows_ipc_connection;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) use ipc_auth::qrd_server_in_other_session;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use ipc_auth::{active_uid, authorize_service_scoped_ipc_connection};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) use ipc_auth::{authorize_mcp, authorize_mcp_server, authorize_same_app};
#[cfg(windows)]
use ipc_auth::{
    authorize_windows_main_ipc_connection, portable_service_listener_security_attributes,
    should_allow_everyone_create_on_windows,
};
#[cfg(target_os = "linux")]
pub(crate) use ipc_auth::{
    ensure_peer_executable_matches_current_by_fd, is_allowed_service_peer_uid,
    log_rejected_uinput_connection, peer_uid_from_fd,
};
#[cfg(target_os = "linux")]
use ipc_fs::terminal_count_candidate_uids;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use ipc_fs::{
    check_pid, ensure_secure_ipc_parent_dir, scrub_secure_ipc_parent_dir,
    should_scrub_parent_entries_after_check_pid, write_pid,
};
// Gated with the module that uses it, so a `drm`-less build does not carry an unused import.
#[cfg(all(target_os = "linux", feature = "drm"))]
use ipc_fs::remove_ipc_entry_via_secure_parent_fd;
use parity_tokio_ipc::{
    Connection as Conn, ConnectionClient as ConnClient, Endpoint, Incoming, SecurityAttributes,
};
use serde_derive::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::cell::Cell;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
};

// IPC actions here.
pub const IPC_ACTION_CLOSE: &str = "close";
#[cfg(target_os = "windows")]
const PORTABLE_SERVICE_IPC_HANDSHAKE_TIMEOUT_MS: u64 = 3_000;
#[cfg(target_os = "windows")]
pub(crate) const IPC_TOKEN_LEN: usize = 64;
#[cfg(target_os = "windows")]
const IPC_TOKEN_RANDOM_BYTES: usize = IPC_TOKEN_LEN / 2;
#[cfg(target_os = "windows")]
const _: () = assert!(IPC_TOKEN_LEN % 2 == 0);
pub static EXIT_RECV_CLOSE: AtomicBool = AtomicBool::new(true);

#[cfg(any(target_os = "linux", target_os = "macos"))]
thread_local! {
    static USE_USER_MAIN_IPC: Cell<bool> = Cell::new(false);
}

#[must_use = "bind this guard to a local variable to keep the IPC scope active"]
/// Thread-local guard for routing root main IPC to the active user on Linux/macOS.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct UserMainIpcScope {
    previous: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl UserMainIpcScope {
    pub(crate) fn new() -> Self {
        let previous = USE_USER_MAIN_IPC.with(|use_user_main| {
            let previous = use_user_main.get();
            use_user_main.set(true);
            previous
        });
        Self { previous }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for UserMainIpcScope {
    fn drop(&mut self) {
        USE_USER_MAIN_IPC.with(|use_user_main| use_user_main.set(self.previous));
    }
}

/// Connects to the root service (`_service`). Its other end checks who we are; on macOS and
/// Linux this side checks that the socket was opened by root, because what goes through it
/// includes the FileVault password and the device's configuration (doc 56 §8).
///
/// 连接 root 服务（`_service`）。对方会核对我方身份；在 macOS 和 Linux 上，本端也核对这个套接字
/// 是 root 打开的，因为经过它的内容包括 FileVault 密码和本机配置（文档 56 §8）。
#[inline]
pub async fn connect_service(ms_timeout: u64) -> ResultType<ConnectionTmpl<ConnClient>> {
    let conn = connect(ms_timeout, crate::POSTFIX_SERVICE).await?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if !ipc_auth::is_root_service_uid(conn.peer_uid()) {
        bail!("the service socket does not belong to root");
    }
    Ok(conn)
}

/// A string that never shows up in `{:?}` output (Data derives Debug and is logged).
///
/// 在 `{:?}` 输出中不会现形的字符串（Data 派生了 Debug，会写进日志），释放时抹掉。
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// What is shown at the computer before it restarts or shuts down (doc 72 §7.5).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct QrdPowerNotice {
    pub restart: bool,
    /// The device that asked: its name, and the id the server vouched for.
    pub name: String,
    pub id: String,
    /// Unix time in ms at which it happens.
    pub until_ms: i64,
}

/// See `Data::QrdDiagLogs`. Anything more in it, a path for example, makes it invalid.
///
/// 见 `Data::QrdDiagLogs`。多出任何内容（例如路径）都算无效请求。
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct QrdDiagLogsRequest {
    pub days: u8,
    pub known: Secret,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum FS {
    ReadEmptyDirs {
        dir: String,
        include_hidden: bool,
    },
    ReadDir {
        dir: String,
        include_hidden: bool,
        /// Doc 89e §2.2: the user's Downloads folder instead of `dir`.
        #[serde(default)]
        qrd_downloads: bool,
    },
    RemoveDir {
        path: String,
        id: i32,
        recursive: bool,
    },
    RemoveFile {
        path: String,
        id: i32,
        file_num: i32,
    },
    CreateDir {
        path: String,
        id: i32,
    },
    NewWrite {
        path: String,
        id: i32,
        file_num: i32,
        files: Vec<(String, u64)>,
        overwrite_detection: bool,
        total_size: u64,
        conn_id: i32,
        /// Doc 89e §2.2: never replace a file; this tells the parts of the job from others. Empty:
        /// an ordinary transfer.
        #[serde(default)]
        qrd_keep: String,
    },
    CancelWrite {
        id: i32,
    },
    WriteBlock {
        id: i32,
        file_num: i32,
        data: Bytes,
        compressed: bool,
    },
    WriteDone {
        id: i32,
        file_num: i32,
    },
    WriteError {
        id: i32,
        file_num: i32,
        err: String,
    },
    WriteOffset {
        id: i32,
        file_num: i32,
        offset_blk: u32,
    },
    CheckDigest {
        id: i32,
        file_num: i32,
        file_size: u64,
        last_modified: u64,
        is_upload: bool,
        is_resume: bool,
    },
    SendConfirm(Vec<u8>),
    Rename {
        id: i32,
        path: String,
        new_name: String,
    },
    // CM-side file reading operations (Windows only)
    // These enable Connection Manager to read files and stream them back to Connection
    ReadFile {
        path: String,
        id: i32,
        file_num: i32,
        include_hidden: bool,
        conn_id: i32,
        overwrite_detection: bool,
    },
    CancelRead {
        id: i32,
        conn_id: i32,
    },
    SendConfirmForRead {
        id: i32,
        file_num: i32,
        skip: bool,
        offset_blk: u32,
        conn_id: i32,
    },
    ReadAllFiles {
        path: String,
        id: i32,
        include_hidden: bool,
        conn_id: i32,
    },
    /// Enough is read for now, or no longer (`server::qrd_file_queue`).
    PauseRead {
        paused: bool,
    },
}

#[cfg(target_os = "windows")]
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t")]
pub struct ClipboardNonFile {
    pub compress: bool,
    pub content: bytes::Bytes,
    pub content_len: usize,
    pub next_raw: bool,
    pub width: i32,
    pub height: i32,
    // message.proto: ClipboardFormat
    pub format: i32,
    pub special_name: String,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum DataKeyboard {
    Sequence(String),
    KeyDown(enigo::Key),
    KeyUp(enigo::Key),
    KeyClick(enigo::Key),
    GetKeyState(enigo::Key),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum DataKeyboardResponse {
    GetKeyState(bool),
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum DataMouse {
    MoveTo(i32, i32),
    MoveRelative(i32, i32),
    Down(enigo::MouseButton),
    Up(enigo::MouseButton),
    Click(enigo::MouseButton),
    ScrollX(i32),
    ScrollY(i32),
    Refresh,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum DataControl {
    Resolution {
        minx: i32,
        maxx: i32,
        miny: i32,
        maxy: i32,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum DataPortableService {
    Ping,
    Pong,
    AuthToken(String),
    AuthResult(bool),
    ConnCount(Option<usize>),
    Mouse((Vec<u8>, i32, String, u32, bool, bool)),
    Pointer((Vec<u8>, i32)),
    Key(Vec<u8>),
    RequestStart,
    WillClose,
    CmShowElevation(bool),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum Data {
    Login {
        id: i32,
        is_file_transfer: bool,
        is_view_camera: bool,
        is_terminal: bool,
        peer_id: String,
        name: String,
        avatar: String,
        authorized: bool,
        port_forward: String,
        keyboard: bool,
        clipboard: bool,
        audio: bool,
        file: bool,
        file_transfer_enabled: bool,
        restart: bool,
        recording: bool,
        block_input: bool,
        privacy_mode: bool,
        from_switch: bool,
        /// How the controller was let in, see `qrd_cm::auth_kind`; empty while not authorized.
        ///
        /// 认证方式，见 `qrd_cm::auth_kind`；未授权时为空。
        #[serde(default)]
        auth_kind: String,
        /// Name of the controller's device (LoginRequest.qrd_device_name); empty from older
        /// controllers.
        ///
        /// 对方设备名称（LoginRequest.qrd_device_name），旧控制端为空。
        #[serde(default)]
        peer_device_name: String,
        /// 0: a native controller, 1: a browser. A number, not text: see the size limit in the
        /// tests.
        #[serde(default)]
        source: u8,
        /// Doc 71 §6.3: this browser session may also move files (`Misc.qrd_web_file`); the
        /// prompt has to say so.
        ///
        /// 这个浏览器会话还能传文件，弹窗必须写明。
        #[serde(default)]
        web_files: bool,
    },
    /// Server -> CM: what a connection was used for in the last second (bits of
    /// `qrd_cm::ACT_*`), at most one a second for each connection.
    ///
    /// 服务进程 -> CM，某连接最近 1 秒内的“正在使用”位集（`qrd_cm::ACT_*`），每连接每秒最多一
    /// 条。
    QrdInputActivity {
        id: i32,
        kinds: u8,
    },
    /// Tray <-> CM (doc 45): `qrd_cm_tray::ToCm`, answered with `qrd_cm_tray::State`; JSON.
    QrdCmTray(String),
    /// Connection manager <-> its window (doc 58): `qrd_cm_split::Msg`, JSON.
    QrdCmUi(String),
    /// Server -> CM: the controller of `id` asks for the window, on the screen with this point.
    QrdShowCm {
        id: i32,
        x: i32,
        y: i32,
    },
    ChatMessage {
        text: String,
    },
    SwitchPermission {
        name: String,
        enabled: bool,
    },
    SystemInfo(Option<String>),
    ClickTime(i64),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    MouseMoveTime(i64),
    Authorize,
    Close,
    #[cfg(windows)]
    SAS,
    UserSid(Option<u32>),
    OnlineStatus(Option<(i64, bool)>),
    Config((String, Option<String>)),
    Options(Option<HashMap<String, String>>),
    NatType(Option<i32>),
    ConfirmedKey(Option<(Vec<u8>, Vec<u8>)>),
    RawMessage(Vec<u8>),
    /// QRDesk doc 53: session broker local protocol.
    QrdBroker(Box<crate::qrd_broker::BrokerMsg>),
    Socks(Option<config::Socks5Server>),
    FS(FS),
    Test,
    SyncConfig(Option<Box<(Config, Config2)>>),
    /// legacy 1.6.0 (macOS): user `--server` -> root service, arm a one-time
    /// FileVault unlock and restart (qrd_restart.rs). Only accepted on `_service`.
    ///
    /// 用户 `--server` -> root 服务：准备一次性的 FileVault 解锁并重启。只在 `_service` 上接
    /// 受。
    QrdAuthRestart {
        username: Secret,
        password: Secret,
    },
    QrdAuthRestartResult {
        ok: bool,
        error: String,
    },
    /// Doc 71 §6.6, `--server` <-> connection manager, both ways on the connection of that
    /// session: one `QrdWebFile` message as bytes. The manager reads and writes the files as the
    /// signed-in user; `--server` only checks and passes on. The manager must check names, keys,
    /// offsets and sizes itself.
    ///
    /// `--server` 与连接管理进程之间双向传一条 `QrdWebFile`（字节）。连接管理进程以登录用户身份读
    /// 写文件，并自己核对文件名、编号、偏移和大小；`--server` 只核对权限并转发。
    ///
    /// `raw`: the content of the file follows as a frame of its own (like `FS::WriteBlock`).
    ///
    /// `raw`：文件内容随后另作一帧（与 `FS::WriteBlock` 一样）。
    QrdWebFs {
        head: Vec<u8>,
        #[serde(skip)]
        data: bytes::Bytes,
        raw: bool,
    },
    /// Doc 72 §5, `--status` -> `--server`: asked with None, answered with JSON
    /// (`qrd_status`). Only reads. Never an address, key, password, token or account name.
    ///
    /// `--status` 向 `--server` 查询，应答为 JSON。只读；绝不含地址、密钥、密码、令牌、账号名。
    QrdStatus(Option<String>),
    /// Doc 72 §4.3: the process that may read the logs is asked for them, already scrubbed. macOS /
    /// Linux: the root service on `_service`; Windows: `--server` on its main channel. Takes no
    /// path. `known` is JSON (`qrd_diag_pack`): the salt and the names to replace, hence a
    /// `Secret`. Answered with any number of `QrdDiagLogsPart`.
    ///
    /// 向有权限读日志的进程要日志，由它自己脱敏后分块返回。请求里没有路径；`known` 含盐和要替换的
    /// 名称，所以用 `Secret`，不进调试输出。
    QrdDiagLogs(QrdDiagLogsRequest),
    QrdDiagLogsPart {
        /// `<process>/<date>.log`, as in the package.
        name: String,
        /// Scrubbed already; the next piece of that file.
        text: String,
        /// The last part of the answer.
        done: bool,
        /// Why this file is missing, a few fixed words.
        error: String,
    },
    /// Doc 74 A6, `--server` or `--status` -> the service that starts `--server` (Windows,
    /// Linux): asked with None, answered with JSON (`qrd_host_exits::Report`): how the ones before
    /// ended. Only reads; codes and times, no text from elsewhere.
    ///
    /// `--server` 或 `--status` 向启动 `--server` 的服务（Windows、Linux）查询之前几个是怎么退出
    /// 的，应答为 JSON。只读；只有代码和时间，没有外来文字。
    QrdHostExits(Option<String>),
    /// Session-menu log out (macOS): user `--server` -> root service, log out the console user
    /// (qrd_logout.rs). Only accepted on `_service`.
    ///
    /// 用户 `--server` -> root 服务：注销控制台用户。只在 `_service` 上接受。
    QrdLogout,
    QrdLogoutResult {
        ok: bool,
        error: String,
    },
    /// Restart (Linux, doc 36 §5.2): user `--server` -> root service, `systemctl reboot`
    /// (qrd_reboot_linux::linux_reboot_as_root). Only accepted on `_service`.
    ///
    /// 用户 `--server` -> root 服务：重启（Linux）。只在 `_service` 上接受。
    QrdReboot,
    /// `--mcp` <-> main window (doc 38 B). Only on `_mcp`; JSON, kept out of `{:?}` because
    /// it carries typed text and pictures.
    QrdMcp {
        id: u64,
        body: Secret,
    },
    /// Linux (doc 36 A.14): user `--server` -> root service, hold a logind sleep block
    /// while this connection stays open (qrd_reboot_linux::SleepBlock). Answered with
    /// QrdRebootResult. Only accepted on `_service`.
    QrdSleepBlock,
    /// Doc 70 §4: main window -> root / SYSTEM service (portable: the program itself), what came
    /// of "stay awake when nobody is connected". Asked with None, answered with
    /// `qrd_stay_awake::state()`. Only reads.
    QrdStayAwake(Option<String>),
    /// Doc 72 §7.3: the switch for restart and shutdown without a session. Some: change it, None:
    /// what is it. From the settings page or the command line to `--server`, and from there to
    /// `_service` where only root may write it. Answered with `QrdPowerState`.
    ///
    /// 免会话重启、关机的开关。Some 表示修改，None 表示查询。由设置页或命令行发给 `--server`；只有 root
    /// 能写的系统上再由它转给 `_service`。应答是 `QrdPowerState`。
    QrdPowerSwitch(Option<bool>),
    /// `on` is read back, whatever was asked for.
    QrdPowerState {
        on: bool,
        supported: bool,
        error: String,
        /// How many sessions the answering `--server` has now. None from `_service`.
        #[serde(default)]
        sessions: Option<usize>,
    },
    /// `--server` -> `_service`: restart or shut down now. Holds no command, and the service looks
    /// at the switch itself. Only accepted on `_service`.
    ///
    /// `--server` -> `_service`：现在重启或关机。不含命令文字，服务自己再核对开关。只在 `_service` 上接受。
    QrdPowerRun {
        restart: bool,
        request_id: Vec<u8>,
        creds: Option<(Secret, Secret)>,
    },
    QrdPowerRunResult {
        error: String,
    },
    /// Main window -> `--server`: sign this power request with the device key. Only its fields are
    /// sent, the signed text is made by the signer. Answered with `sig` filled in.
    ///
    /// 主窗口 -> `--server`：用设备密钥给电源请求签名。只传字段，被签名的文本由签名方自己拼。应答里填好
    /// `sig`。
    QrdPowerSig {
        target: String,
        challenge: String,
        /// `QrdPower` without the login data, which only counts as there or not there.
        request: Vec<u8>,
        sig: Vec<u8>,
    },
    /// `--server` -> connection manager: a countdown to show, None: it is over.
    QrdPowerNotice(Option<QrdPowerNotice>),
    /// Connection manager -> `--server`: the user here stops it.
    QrdPowerStop,
    QrdRebootResult {
        ok: bool,
        error: String,
    },
    /// "Stop service" was chosen and authorised here: `--server` ends every session as with "stop
    /// sharing", then answers how many. Asked with None. See `qrd_stop_service`.
    ///
    /// 本机用户选择了“停止服务”并已授权：`--server` 按“停止共享”结束所有会话，再回答数量。
    QrdStopSharing(Option<usize>),
    /// legacy 1.7.0: main window -> `--server`: "state" | "check" |
    /// "install" | "skip" (qrd_update::ipc_command). Answered with QrdUpdateState.
    QrdUpdate(String),
    QrdUpdateState(String),
    /// 1.0 b60: main window -> `--server`: sign a same-account login
    /// challenge (`LoginRequest.qrd_same_sig`) with the device key that
    /// `--server` registered with the ID server. The main window's own copy of
    /// the key can be stale (macOS: synced from root once, at start). Sent with
    /// `sig` empty; answered with `sig` filled in (empty: no usable key).
    ///
    /// 主窗口 -> `--server`：用 `--server` 在 ID 服务器登记的设备密钥签名同账号登录挑战；主窗口
    /// 自己的密钥副本可能过期。请求时 `sig` 为空，应答时填好（仍为空表示没有可用密钥）。
    QrdSameSig {
        target: String,
        challenge: String,
        sig: Vec<u8>,
    },
    /// Any window -> `--server`: how a session's path began and ended, for the server's count
    /// (design 66 §3). Not answered.
    QrdPathStat(crate::qrd_path_stat::Stat),
    /// legacy 1.7.0 (macOS): user `--server` -> root service, install a
    /// downloaded release. The root side re-verifies everything
    /// (qrd_update::install_as_root). Only accepted on `_service`.
    ///
    /// 用户 `--server` -> root 服务：安装已下载的发布包。root 一侧会把所有检查重做一遍。只在
    /// `_service` 上接受。
    QrdUpdateInstall {
        manifest: String,
        sig: String,
        path: String,
        /// The user clicked "update now" (warned that sessions will close):
        /// skip the root updater's active-session guard.
        #[serde(default)]
        interrupt: bool,
    },
    QrdUpdateInstallResult {
        ok: bool,
        error: String,
    },
    /// legacy 1.8 (update health marker, macOS): user `--server` -> root service, "this build
    /// reached the server". Root writes the update health marker under /var/run
    /// (qrd_update::write_root_health). Only accepted on `_service`.
    ///
    /// 用户 `--server` -> root 服务：“这个 build 已连上服务器”，由 root 写入更新的健康标记。只
    /// 在 `_service` 上接受。
    QrdHealth {
        build: i64,
    },
    QrdHealthResult {
        ok: bool,
        error: String,
    },
    /// legacy 1.8 (signed device binding): main window -> `--server`, bind / unbind this
    /// device to the signed-in account (qrd_api::bind). Answered with QrdBindResult.
    /// Also `rekey` (doc 72 §6.4, qrd_api::rekey): the account releases this device's new key.
    ///
    /// 主窗口 -> `--server`：把本设备绑定到当前登录的账号，或解除绑定。
    QrdBind {
        action: String,
        token: Secret,
        seq: u64,
    },
    QrdBindResult {
        ok: bool,
        bound: bool,
        error: String,
        /// The server's `bind_seq_stored` (r2).
        #[serde(default)]
        stored: u64,
    },
    #[cfg(target_os = "windows")]
    ClipboardFile(ClipboardFile),
    ClipboardFileEnabled(bool),
    #[cfg(target_os = "windows")]
    ClipboardNonFile(Option<(String, Vec<ClipboardNonFile>)>),
    PrivacyModeState((i32, PrivacyModeState, String)),
    TestRendezvousServer,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Keyboard(DataKeyboard),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    KeyboardResponse(DataKeyboardResponse),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Mouse(DataMouse),
    Control(DataControl),
    Theme(String),
    Language(String),
    Empty,
    Disconnected,
    DataPortableService(DataPortableService),
    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    SwitchSidesRequest(String),
    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    SwitchSidesUuid(String, String, Option<bool>),
    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    SwitchSidesBack,
    UrlLink(String),
    VoiceCallIncoming,
    StartVoiceCall,
    VoiceCallResponse(bool),
    CloseVoiceCall(String),
    #[cfg(windows)]
    SyncWinCpuUsage(Option<f64>),
    FileTransferLog((String, String)),
    #[cfg(windows)]
    ControlledSessionCount(usize),
    CmErr(String),
    // CM-side file reading responses (Windows only)
    // These are sent from CM back to Connection when CM handles file reading
    /// Response to ReadFile: contains initial file list or error
    ReadJobInitResult {
        id: i32,
        file_num: i32,
        include_hidden: bool,
        conn_id: i32,
        /// Serialized protobuf bytes of FileDirectory, or error string
        result: Result<Vec<u8>, String>,
    },
    /// File data block read by CM.
    ///
    /// The actual data is sent separately via `send_raw()` after this message to avoid
    /// JSON encoding overhead for large binary data. This mirrors the `WriteBlock` pattern.
    ///
    /// **Protocol:**
    /// - Sender: `send(FileBlockFromCM{...})` then `send_raw(data)`
    /// - Receiver: `next()` returns `FileBlockFromCM`, then `next_raw()` returns data bytes
    ///
    /// **Note on empty data (e.g., empty files):**
    /// Empty data is supported. The IPC connection uses `BytesCodec` with `raw=false` (default),
    /// which prefixes each frame with a length header. So `send_raw(Bytes::new())` sends a
    /// 1-byte frame (length=0), and `next_raw()` correctly returns an empty `BytesMut`.
    /// See `libs/hbb_common/src/bytes_codec.rs` test `test_codec2` for verification.
    FileBlockFromCM {
        id: i32,
        file_num: i32,
        /// Data is sent separately via `send_raw()` to avoid JSON encoding overhead.
        /// This field is skipped during serialization; sender must call `send_raw()` after sending.
        /// Receiver must call `next_raw()` and populate this field manually.
        #[serde(skip)]
        data: bytes::Bytes,
        compressed: bool,
        conn_id: i32,
    },
    /// File read completed successfully
    FileReadDone {
        id: i32,
        file_num: i32,
        conn_id: i32,
    },
    /// File read failed with error
    FileReadError {
        id: i32,
        file_num: i32,
        err: String,
        conn_id: i32,
    },
    /// Digest info from CM for overwrite detection
    FileDigestFromCM {
        id: i32,
        file_num: i32,
        last_modified: u64,
        file_size: u64,
        is_resume: bool,
        conn_id: i32,
    },
    /// Response to ReadAllFiles: recursive directory listing
    AllFilesResult {
        id: i32,
        conn_id: i32,
        path: String,
        /// Serialized protobuf bytes of FileDirectory, or error string
        result: Result<Vec<u8>, String>,
    },
    CheckHwcodec,
    #[cfg(feature = "flutter")]
    VideoConnCount(Option<usize>),
    // Although the key is not necessary, it is used to avoid hardcoding the key.
    WaylandScreencastRestoreToken((String, String)),
    HwCodecConfig(Option<String>),
    RemoveTrustedDevices(Vec<Bytes>),
    ClearTrustedDevices,
    #[cfg(all(target_os = "windows", feature = "flutter"))]
    PrinterData(Vec<u8>),
    InstallOption(Option<(String, String)>),
    #[cfg(all(
        feature = "flutter",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    ControllingSessionCount(usize),
    #[cfg(target_os = "linux")]
    TerminalSessionCount(usize),
    #[cfg(target_os = "windows")]
    PortForwardSessionCount(Option<usize>),
    SocksWs(Option<Box<(Option<config::Socks5Server>, String)>>),
    #[cfg(target_os = "macos")]
    HasNoActiveConns(Option<bool>),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Whiteboard((String, crate::whiteboard::CustomEvent)),
    ControlPermissionsRemoteModify(Option<bool>),
    #[cfg(target_os = "windows")]
    FileTransferEnabledState(Option<bool>),
    // --- DRM/KMS capture (opt-in `drm` feature) over the `_drm` service-scoped channel ---
    // All of the following are `cfg(all(linux, drm))`, so the drm-off IPC wire is byte-identical
    // to upstream. Protocol on `_drm`: on connect the root service sends `DrmDisplayList`, the
    // client replies `DrmStart{display}`, then the service streams `DrmFrame` + send_raw(BGRA) and
    // `DrmCursor` + send_raw(RGBA). A frame/cursor header is ALWAYS immediately followed by exactly
    // one `send_raw()` payload (the same header-then-raw pairing as `FileBlockFromCM`). This keeps
    // the header extensible. The zero-copy `DrmFrameDmabuf(DmabufDesc)` sibling below carries only a
    // small JSON metadata descriptor; the scanout dma-buf fd rides an SCM_RIGHTS ancillary message on
    // the same `DrmConn` send (see `DrmConn::send_msg`), so it has NO trailing `send_raw()` body.
    /// Client -> service: begin streaming the chosen display.
    #[cfg(all(target_os = "linux", feature = "drm"))]
    // `need_cpu` is set by an unprivileged consumer that could not open a render-node convert context
    // (drmtap_open_render failed, e.g. no /dev/dri/renderD* access). The service then streams the
    // CPU-converted `DrmFrame` path for this connection instead of a dma-buf fd the consumer cannot
    // detile, so a render-node-less seat still captures instead of losing the stream.
    DrmStart {
        display: i32,
        need_cpu: bool,
    },
    /// Service -> client: the enumerated DRM displays (sent once, before frames).
    #[cfg(all(target_os = "linux", feature = "drm"))]
    DrmDisplayList(Vec<DrmDisplayInfo>),
    /// Service -> client: the connector topology changed mid-stream (a monitor hotplug/unplug/modeset,
    /// observed by the service's udev DRM-uevent listener). Carries the freshly-enumerated list so the
    /// consumer can swap its sticky positive availability cache off the hot path, WITHOUT re-probing
    /// `_drm` (which would trip the enumeration restart loop). Interleaved with frames on the same
    /// stream; carries no `send_raw()` body and no fd.
    #[cfg(all(target_os = "linux", feature = "drm"))]
    DrmDisplaysChanged(Vec<DrmDisplayInfo>),
    /// Service -> client: a frame header; the packed BGRA pixels follow via `send_raw()`.
    /// CPU-fallback path (no render node, or no transferable dma-buf): pixels cross the wire.
    #[cfg(all(target_os = "linux", feature = "drm"))]
    DrmFrame {
        width: u32,
        height: u32,
    },
    /// Service -> client: a zero-copy dma-buf frame descriptor. The scanout fd is NOT a field; when
    /// `desc.has_fd` it rides an SCM_RIGHTS ancillary message on the same `DrmConn::send_msg`, and
    /// there is NO trailing `send_raw()` body. The unprivileged `--server` imports the fd and does
    /// the EGL detile/convert itself (see `DmabufDesc`).
    #[cfg(all(target_os = "linux", feature = "drm"))]
    DrmFrameDmabuf(DmabufDesc),
    /// Service -> client: a hardware-cursor header; the RGBA pixels follow via `send_raw()`.
    #[cfg(all(target_os = "linux", feature = "drm"))]
    DrmCursor {
        id: u64,
        width: u32,
        height: u32,
        hotx: i32,
        hoty: i32,
    },
}

/// Serves one IPC channel. Who may use it is settled once, when the peer connects: by an
/// explicit check on the service channels and on Windows' main channel, elsewhere by the
/// socket's permissions (this user, or root). Messages are not checked again, so a handler may
/// assume no more than "sent by this user". `_service` additionally accepts only the messages
/// listed below.
///
/// 提供一个 IPC 通道。谁能使用在对方连接时就已确定：服务类通道和 Windows 主通道做显式核对，其余
/// 靠套接字权限（本用户或 root）。之后不再逐条核对，因此处理函数最多只能认为“来自本用户”。
/// `_service` 另外只接受下面列出的几种消息。
#[tokio::main(flavor = "current_thread")]
pub async fn start(postfix: &str) -> ResultType<()> {
    let mut incoming = new_listener(postfix).await?;
    loop {
        if let Some(result) = incoming.next().await {
            match result {
                Ok(stream) => {
                    let mut stream = Connection::new(stream);
                    let postfix = postfix.to_owned();
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    if config::is_service_ipc_postfix(&postfix) {
                        if !authorize_service_scoped_ipc_connection(&stream, &postfix) {
                            continue;
                        }
                    }
                    #[cfg(windows)]
                    if postfix.is_empty() {
                        // Windows main IPC (`postfix == ""`) is authorized here.
                        // Other security-sensitive channels use dedicated authorization paths:
                        // - `_portable_service`: portable-service listener + handshake policy
                        // - service-scoped postfixes: service-specific listener/authorization
                        if !authorize_windows_main_ipc_connection(&stream, &postfix) {
                            continue;
                        }
                    }
                    tokio::spawn(async move {
                        loop {
                            match stream.next().await {
                                Err(err) => {
                                    log::trace!("ipc '{}' connection closed: {}", postfix, err);
                                    break;
                                }
                                Ok(Some(data)) => {
                                    // On Linux/macOS, the protected `_service` channel carries
                                    // config sync between the root service and the active user
                                    // process, and the few requests below that need root:
                                    // installing an update, its health marker, restart, sleep
                                    // block, log-out. Everything else ends the connection.
                                    //
                                    // NOTE: `is_service_ipc_postfix()` also includes
                                    // `_uinput_*`, but those channels are handled by the
                                    // dedicated uinput listener/protocol in
                                    // `src/server/uinput.rs` and therefore do not share this
                                    // allowlist.
                                    //
                                    // Keep this explicit branch to avoid policy drift between
                                    // `_service` and uinput IPC paths while still minimizing
                                    // exposed message surface here. What a request does as root
                                    // must check its own input again.
                                    // 在 Linux / macOS 上，受保护的 `_service` 通道只用于 root
                                    // 服务与当前用户进程之间的配置同步，以及下面几种需要 root
                                    // 的请求：安装更新及其健康标记、重启、阻止睡眠、注销。收到
                                    // 别的消息就断开。以 root 执行的每种请求都必须自己重新核对
                                    // 输入。
                                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                                    if postfix == crate::POSTFIX_SERVICE {
                                        if matches!(
                                            &data,
                                            Data::SyncConfig(_)
                                                | Data::QrdStayAwake(_)
                                                | Data::QrdHostExits(None)
                                        ) {
                                            handle(data, &mut stream).await;
                                        } else if let Data::QrdDiagLogs(r) = data {
                                            // Doc 72 §4.3: same peer checks as SyncConfig. Holds
                                            // no path; reads our own log folder only.
                                            crate::qrd_diag_pack::send_logs(
                                                r.days,
                                                r.known,
                                                &mut stream,
                                            )
                                            .await;
                                        } else if cfg!(any(
                                            target_os = "macos",
                                            target_os = "linux"
                                        )) && matches!(
                                            &data,
                                            Data::QrdUpdateInstall { .. }
                                        ) {
                                            // legacy 1.7.0, same peer checks as below;
                                            // Linux since doc 36 §10.2.
                                            #[cfg(any(target_os = "macos", target_os = "linux"))]
                                            if let Data::QrdUpdateInstall {
                                                manifest,
                                                sig,
                                                path,
                                                interrupt,
                                            } = data
                                            {
                                                let r = hbb_common::tokio::task::spawn_blocking(
                                                    move || {
                                                        crate::qrd_update::install_as_root(
                                                            &manifest, &sig, &path, interrupt,
                                                        )
                                                    },
                                                )
                                                .await
                                                .unwrap_or_else(|e| Err(e.to_string()));
                                                if let Err(e) = &r {
                                                    log::error!(
                                                        "qrd_update: root install refused: {e}"
                                                    );
                                                }
                                                allow_err!(
                                                    stream
                                                        .send(&Data::QrdUpdateInstallResult {
                                                            ok: r.is_ok(),
                                                            error: r.err().unwrap_or_default(),
                                                        })
                                                        .await
                                                );
                                            }
                                        } else if cfg!(target_os = "macos")
                                            && matches!(&data, Data::QrdHealth { .. })
                                        {
                                            // legacy 1.8 (update health marker), same peer checks as above.
                                            #[cfg(target_os = "macos")]
                                            if let Data::QrdHealth { build } = data {
                                                let r = crate::qrd_update::write_root_health(build);
                                                if let Err(e) = &r {
                                                    log::warn!(
                                                        "qrd_update: health marker refused: {e}"
                                                    );
                                                }
                                                allow_err!(
                                                    stream
                                                        .send(&Data::QrdHealthResult {
                                                            ok: r.is_ok(),
                                                            error: r.err().unwrap_or_default(),
                                                        })
                                                        .await
                                                );
                                            }
                                        } else if cfg!(target_os = "macos")
                                            && matches!(&data, Data::QrdAuthRestart { .. })
                                        {
                                            // legacy 1.6.0. Same peer checks as
                                            // SyncConfig (authorize_service_scoped_ipc_connection
                                            // above): only our own binary, run by the console
                                            // user or root, gets this far.
                                            #[cfg(target_os = "macos")]
                                            if let Data::QrdAuthRestart {
                                                mut username,
                                                mut password,
                                            } = data
                                            {
                                                let r = hbb_common::tokio::task::spawn_blocking(
                                                    move || {
                                                        crate::qrd_restart::run_as_root(
                                                            std::mem::take(&mut username.0),
                                                            std::mem::take(&mut password.0),
                                                        )
                                                    },
                                                )
                                                .await
                                                .unwrap_or_else(|e| Err(e.to_string()));
                                                allow_err!(
                                                    stream
                                                        .send(&Data::QrdAuthRestartResult {
                                                            ok: r.is_ok(),
                                                            error: r.err().unwrap_or_default(),
                                                        })
                                                        .await
                                                );
                                            }
                                        } else if let Data::QrdPowerSwitch(Some(on)) = data {
                                            // Doc 72 §7.3: same peer checks as SyncConfig.
                                            let r = crate::qrd_power::switch::write(on);
                                            allow_err!(
                                                stream
                                                    .send(&Data::QrdPowerState {
                                                        on: *r.as_ref().unwrap_or(&false),
                                                        supported: true,
                                                        error: r.err().unwrap_or_default(),
                                                        sessions: None,
                                                    })
                                                    .await
                                            );
                                        } else if let Data::QrdPowerRun { restart, creds, .. } =
                                            data
                                        {
                                            // Doc 72 §7.6: same peer checks as above, and the
                                            // switch is looked at again inside.
                                            // 身份核对同上，里面会再次核对开关。
                                            let r = hbb_common::tokio::task::spawn_blocking(
                                                move || {
                                                    crate::qrd_power::exec::as_root(restart, creds)
                                                },
                                            )
                                            .await
                                            .unwrap_or_else(|e| Err(e.to_string()));
                                            allow_err!(
                                                stream
                                                    .send(&Data::QrdPowerRunResult {
                                                        error: r.err().unwrap_or_default(),
                                                    })
                                                    .await
                                            );
                                        } else if cfg!(target_os = "linux")
                                            && matches!(&data, Data::QrdReboot)
                                        {
                                            // Restart: same peer checks as QrdAuthRestart above.
                                            #[cfg(target_os = "linux")]
                                            {
                                                let r =
                                                    crate::qrd_reboot_linux::linux_reboot_as_root();
                                                allow_err!(
                                                    stream
                                                        .send(&Data::QrdRebootResult {
                                                            ok: r.is_ok(),
                                                            error: r.err().unwrap_or_default(),
                                                        })
                                                        .await
                                                );
                                            }
                                        } else if cfg!(target_os = "linux")
                                            && matches!(&data, Data::QrdSleepBlock)
                                        {
                                            // Sleep block: same peer checks as above. Held until
                                            // the peer closes the connection.
                                            #[cfg(target_os = "linux")]
                                            {
                                                let r = crate::qrd_reboot_linux::sleep_block(
                                                    "remote session in progress",
                                                );
                                                match &r {
                                                    Ok(_) => log::info!(
                                                        "sleep block: taken for a remote session"
                                                    ),
                                                    Err(e) => log::error!("sleep block: {e}"),
                                                }
                                                allow_err!(
                                                    stream
                                                        .send(&Data::QrdRebootResult {
                                                            ok: r.is_ok(),
                                                            error: r
                                                                .as_ref()
                                                                .err()
                                                                .cloned()
                                                                .unwrap_or_default(),
                                                        })
                                                        .await
                                                );
                                                let _held = r.ok();
                                                while let Ok(Some(_)) = stream.next().await {}
                                                log::info!("sleep block: released");
                                                break;
                                            }
                                        } else if cfg!(target_os = "macos")
                                            && matches!(&data, Data::QrdLogout)
                                        {
                                            // Log out: same peer checks as QrdAuthRestart above.
                                            #[cfg(target_os = "macos")]
                                            {
                                                let r = hbb_common::tokio::task::spawn_blocking(
                                                    crate::qrd_logout::run_as_root,
                                                )
                                                .await
                                                .unwrap_or_else(|e| Err(e.to_string()));
                                                allow_err!(
                                                    stream
                                                        .send(&Data::QrdLogoutResult {
                                                            ok: r.is_ok(),
                                                            error: r.err().unwrap_or_default(),
                                                        })
                                                        .await
                                                );
                                            }
                                        } else {
                                            log::warn!(
                                                "Rejected non-sync data on protected _service IPC channel: postfix={}, data_kind={:?}, peer_uid={:?}",
                                                postfix,
                                                std::mem::discriminant(&data),
                                                stream.peer_uid()
                                            );
                                            // Close the connection to avoid keeping a protected channel
                                            // alive while repeatedly receiving invalid traffic.
                                            break;
                                        }
                                        continue;
                                    }
                                    handle(data, &mut stream).await;
                                }
                                Ok(None) => {
                                    // `Ok(None)` means a complete frame arrived but did not
                                    // deserialize into `Data`. Peer close/reset is returned as
                                    // `Err` by `ConnectionTmpl::next()`. Keep the historical
                                    // ignore behavior except on the protected `_service` channel.
                                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                                    {
                                        if postfix == crate::POSTFIX_SERVICE {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(err) => {
                    log::error!("Couldn't get client: {:?}", err);
                }
            }
        }
    }
}

pub async fn new_listener(postfix: &str) -> ResultType<Incoming> {
    let path = Config::ipc_path(postfix);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let should_scrub_parent_entries = ensure_secure_ipc_parent_dir(&path, postfix)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let existing_listener_alive = check_pid(postfix).await;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if should_scrub_parent_entries_after_check_pid(
        should_scrub_parent_entries,
        existing_listener_alive,
    ) {
        scrub_secure_ipc_parent_dir(&path, postfix)?;
    }
    let mut endpoint = Endpoint::new(path.clone());
    let security_attrs = {
        #[cfg(windows)]
        {
            if postfix == "_portable_service" || postfix == crate::qrd_mcp::IPC_POSTFIX {
                portable_service_listener_security_attributes()
            } else if should_allow_everyone_create_on_windows(postfix) {
                SecurityAttributes::allow_everyone_create()
            } else {
                Ok(SecurityAttributes::empty())
            }
        }
        #[cfg(not(windows))]
        {
            SecurityAttributes::allow_everyone_create()
        }
    };
    match security_attrs {
        Ok(attr) => endpoint.set_security_attributes(attr),
        Err(err) => {
            log::error!("Failed to set ipc{} security: {}", postfix, err);
            #[cfg(windows)]
            if postfix == "_portable_service" || postfix == crate::qrd_mcp::IPC_POSTFIX {
                // Fail closed for `_portable_service` (and `_mcp`) when SDDL construction
                // fails. This endpoint is security-critical and must not start with default
                // ACLs.
                // 构造访问控制失败时，`_portable_service` 和 `_mcp` 直接不启动：绝不能带着默认
                // 权限运行。
                return Err(err.into());
            }
        }
    };
    match endpoint.incoming() {
        Ok(incoming) => {
            if postfix == crate::POSTFIX_SERVICE {
                log::info!("Started protected ipc service server: postfix={}", postfix);
            } else {
                log::info!("Started ipc{} server at path: {}", postfix, &path);
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                // NOTE: On Linux/macOS, some IPC sockets are intentionally world-connectable
                // (0666) so the active (non-root) user process can connect. Authorization is
                // enforced at accept-time for these channels, and the protected `_service`
                // channel is further restricted by an explicit message allowlist (see `start`).
                // All others are 0600: only the user who owns the socket, and root.
                // 有些套接字有意让所有用户都能连接（0666），好让当前的非 root 用户进程连上；这
                // 些通道在接受连接时核对对方，`_service` 还有消息白名单（见 `start`）。其余通道
                // 为 0600，只有所属用户和 root 能连。
                let socket_mode = if config::is_service_ipc_postfix(postfix) {
                    0o0666
                } else {
                    0o0600
                };
                if let Err(err) =
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(socket_mode))
                {
                    log::error!(
                        "Failed to set permissions on ipc{} socket at path {}: {}",
                        postfix,
                        &path,
                        err
                    );
                    std::fs::remove_file(&path).ok();
                    return Err(err.into());
                }
                write_pid(postfix);
            }
            Ok(incoming)
        }
        Err(err) => {
            log::error!(
                "Failed to start ipc{} server at path {}: {}",
                postfix,
                path,
                err
            );
            Err(err.into())
        }
    }
}

/// Unix: removes the files of a listener of this process that has ended. Those of another
/// process stay: it is still listening, and without them nobody could reach it.
///
/// Unix：删除本进程已结束的监听留下的文件。属于其他进程的不删：它还在监听，文件没了就再也连不上它。
pub fn qrd_remove_listener(_postfix: &str) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let pid_file = std::path::PathBuf::from(ipc_fs::get_pid_file(_postfix));
        if ipc_fs::read_pid_file_secure(&pid_file) != Some(std::process::id() as usize) {
            return;
        }
        std::fs::remove_file(Config::ipc_path(_postfix)).ok();
        std::fs::remove_file(ipc_fs::get_pid_file(_postfix)).ok();
    }
}

pub struct CheckIfRestart {
    stop_service: String,
    rendezvous_servers: Vec<String>,
    audio_input: String,
    voice_call_input: String,
    ws: String,
    disable_udp: String,
    allow_insecure_tls_fallback: String,
    api_server: String,
}

impl CheckIfRestart {
    pub fn new() -> CheckIfRestart {
        CheckIfRestart {
            stop_service: Config::get_option("stop-service"),
            rendezvous_servers: Config::get_rendezvous_servers(),
            audio_input: Config::get_option("audio-input"),
            voice_call_input: Config::get_option("voice-call-input"),
            ws: Config::get_option(OPTION_ALLOW_WEBSOCKET),
            disable_udp: Config::get_option(config::keys::OPTION_DISABLE_UDP),
            allow_insecure_tls_fallback: Config::get_option(
                config::keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK,
            ),
            api_server: Config::get_option("api-server"),
        }
    }
}
impl Drop for CheckIfRestart {
    fn drop(&mut self) {
        // If https proxy is used, we need to restart rendezvous mediator.
        // No need to check if https proxy is used, because this option does not change frequently
        // and restarting mediator is safe even https proxy is not used.
        let allow_insecure_tls_fallback_changed = self.allow_insecure_tls_fallback
            != Config::get_option(config::keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK);
        if allow_insecure_tls_fallback_changed
            || self.stop_service != Config::get_option("stop-service")
            || self.rendezvous_servers != Config::get_rendezvous_servers()
            || self.ws != Config::get_option(OPTION_ALLOW_WEBSOCKET)
            || self.disable_udp != Config::get_option(config::keys::OPTION_DISABLE_UDP)
            || self.api_server != Config::get_option("api-server")
        {
            if allow_insecure_tls_fallback_changed {
                hbb_common::tls::reset_tls_cache();
            }
            RendezvousMediator::restart();
        }
        if self.audio_input != Config::get_option("audio-input") {
            crate::audio_service::restart();
        }
        if self.voice_call_input != Config::get_option("voice-call-input") {
            crate::audio_service::set_voice_call_input_device(
                Some(Config::get_option("voice-call-input")),
                true,
            )
        }
    }
}

/// QRDesk: serve `vdisplay-status` / `vdisplay-cmd:<json>` from the
/// `--server` process. Trust boundary: this IPC socket is only reachable by the
/// logged-in user's own processes, the same audience that can already change any
/// option through it, so no further authorisation is applied. Runs blocking work
/// (display creation takes ~0.7 s) off the IPC task.
///
/// 在 `--server` 进程里处理 `vdisplay-status` / `vdisplay-cmd:<json>`。信任边界：这个套接字只有
/// 已登录用户自己的进程能连上，它们本来就能经此改任何设置，所以不再另做授权。耗时操作不占用 IPC
/// 任务。
#[cfg(target_os = "macos")]
async fn vdisplay_ipc(name: &str) -> Option<String> {
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        if name == "vdisplay-status" {
            crate::vdisplay::status_json()
        } else {
            match crate::vdisplay::command(&name["vdisplay-cmd:".len()..]) {
                Ok(t) => format!("OK:{}", t),
                Err(e) => format!("ERR:{}", e),
            }
        }
    })
    .await
    .ok()
}

#[cfg(not(target_os = "macos"))]
async fn vdisplay_ipc(_name: &str) -> Option<String> {
    None
}

async fn handle(data: Data, stream: &mut Connection) {
    match data {
        Data::SystemInfo(_) => {
            let info = format!(
                "log_path: {}, config: {}, username: {}",
                Config::log_path().to_str().unwrap_or(""),
                Config::file().to_str().unwrap_or(""),
                crate::username(),
            );
            allow_err!(stream.send(&Data::SystemInfo(Some(info))).await);
        }
        Data::QrdUpdate(cmd) => {
            let s = crate::qrd_update::ipc_command(&cmd);
            allow_err!(stream.send(&Data::QrdUpdateState(s)).await);
        }
        // Signs for whoever reaches this user's `""` socket. What it signs is
        // bound to this device's own ID, the named target and the target's
        // one-time challenge (qrd_auth::same_login_sig), so an answer only
        // proves "this device logs in to that target now"; the target still
        // checks the server-registered key and the account (b35 B1, doc 15).
        // 凡能连上本用户 `""` 套接字的程序都可请求签名。签名内容绑定本设备 ID、指定的目标和目标
        // 的一次性挑战，所以只能证明“本设备现在要登录那台目标”；目标仍会核对服务端登记的公钥和
        // 账号。
        Data::QrdSameSig {
            target, challenge, ..
        } => {
            let sig = crate::hbbs_http::qrd_auth::same_login_sig_here(&target, &challenge)
                .unwrap_or_default();
            allow_err!(
                stream
                    .send(&Data::QrdSameSig {
                        target,
                        challenge,
                        sig
                    })
                    .await
            );
        }
        // Doc 72 §7.3. Reading is free; changing it is for this program only.
        // 查询不限；修改只接受本程序。
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdPowerSwitch(to) => {
            use crate::qrd_power::switch;
            let (on, error) = match to {
                None => (switch::is_on(), String::new()),
                Some(_) if !authorize_power_switch(stream) => {
                    (switch::is_on(), "refused".to_owned())
                }
                Some(on) => switch::change(on, crate::server::qrd_open_sessions()).await,
            };
            allow_err!(
                stream
                    .send(&Data::QrdPowerState {
                        on,
                        supported: switch::supported(),
                        error,
                        sessions: Some(crate::server::qrd_open_sessions()),
                    })
                    .await
            );
        }
        // Doc 72 §7.4: like `QrdSameSig`, and for this program only: with this signature a device
        // restarts.
        // 与 `QrdSameSig` 相同，但只接受本程序：有了这个签名就能让设备重启。
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdPowerSig {
            target,
            challenge,
            request,
            ..
        } => {
            let sig = if authorize_power_switch(stream) {
                crate::qrd_power::controller::sign_here(&target, &challenge, &request)
            } else {
                None
            };
            allow_err!(
                stream
                    .send(&Data::QrdPowerSig {
                        target,
                        challenge,
                        request,
                        sig: sig.unwrap_or_default(),
                    })
                    .await
            );
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdStayAwake(_) => {
            let state = crate::qrd_stay_awake::state();
            allow_err!(stream.send(&Data::QrdStayAwake(Some(state))).await);
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdPathStat(stat) => {
            tokio::spawn(crate::qrd_path_stat::send(stat));
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdBind { action, token, .. } if action == "rekey" => {
            // Doc 72 §6.4: the account releases this device's new key; `error` is a code.
            let r = crate::hbbs_http::qrd_api::rekey(&token.0).await;
            drop(token);
            let answer = Data::QrdBindResult {
                ok: r.is_ok(),
                bound: false,
                stored: 0,
                error: r.err().unwrap_or_default().to_owned(),
            };
            allow_err!(stream.send(&answer).await);
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdBind { action, token, seq } => {
            let r = crate::hbbs_http::qrd_api::bind(&action, &token.0, seq).await;
            drop(token);
            if let Err(e) = &r {
                log::warn!("qrd bind ({action}, seq {seq}) failed: {e}");
            }
            let (bound, stored) = *r.as_ref().unwrap_or(&(false, 0));
            allow_err!(
                stream
                    .send(&Data::QrdBindResult {
                        ok: r.is_ok(),
                        bound,
                        stored,
                        error: r.err().map(|e| e.to_string()).unwrap_or_default(),
                    })
                    .await
            );
        }
        // Doc 72 §4, §5, doc 74 A6. An older build does not answer these; the asker must say so
        // instead of waiting for ever.
        // 旧版本不会应答这几种；得不到应答的一方要如实说明，不能一直等。
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdStatus(None) => {
            let status = crate::qrd_status::answer().await;
            allow_err!(stream.send(&Data::QrdStatus(Some(status))).await);
        }
        #[cfg(windows)]
        Data::QrdDiagLogs(r) => {
            // Doc 72 §4.3: only the service's `--server` has the logs of SYSTEM; the caller was
            // checked by `authorize_windows_main_ipc_connection`.
            crate::qrd_diag_pack::send_logs(r.days, r.known, stream).await;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdHostExits(None) => {
            let report = crate::qrd_host_exits::report_json();
            allow_err!(stream.send(&Data::QrdHostExits(Some(report))).await);
        }
        Data::ClickTime(_) => {
            let t = crate::server::CLICK_TIME.load(Ordering::SeqCst);
            allow_err!(stream.send(&Data::ClickTime(t)).await);
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::MouseMoveTime(_) => {
            let t = crate::server::MOUSE_MOVE_TIME.load(Ordering::SeqCst);
            allow_err!(stream.send(&Data::MouseMoveTime(t)).await);
        }
        Data::Close => {
            log::info!("Receive close message");
            if EXIT_RECV_CLOSE.load(Ordering::SeqCst) {
                // Silent reconnect: the service is restarting this host process (session
                // change, upgrade). Say so before going, to every kind of session: over
                // KCP a controller gets no close signal and would sit on a frozen frame,
                // a transfer or a tunnel until its receive timeout. The service gives this
                // process half a second.
                // 静默重连：服务正在重启本进程（会话切换、升级）。退出前要告诉所有类型的会话：KCP 上
                // 控制端收不到关闭信号，画面、传文件或隧道会一直停着，直到接收超时。服务只给本进程半秒。
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                if is_server() {
                    let limit = crate::server::QRD_RESTART_LIMIT;
                    crate::server::qrd_end_sessions_for_restart(limit).await;
                }
                #[cfg(not(target_os = "android"))]
                crate::server::input_service::fix_key_down_timeout_at_exit();
                #[cfg(target_os = "linux")]
                if is_server() {
                    crate::platform::linux::end_remote_sessions_before_exit();
                }
                if is_server() {
                    let _ = privacy_mode::turn_off_privacy(0, Some(PrivacyModeState::OffByPeer));
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                if crate::is_main() {
                    // below part is for main windows can be reopen during rustdesk installation and installing service from UI
                    // this make new ipc server (domain socket) can be created.
                    std::fs::remove_file(&Config::ipc_path("")).ok();
                    // The new window would otherwise find this one's listener alive.
                    qrd_remove_listener(crate::qrd_mcp::IPC_POSTFIX);
                    #[cfg(target_os = "linux")]
                    {
                        hbb_common::sleep((crate::platform::SERVICE_INTERVAL * 2) as f32 / 1000.0)
                            .await;
                        // https://github.com/rustdesk/rustdesk/discussions/9254
                        crate::run_me::<&str>(vec!["--no-server"]).ok();
                    }
                    #[cfg(target_os = "macos")]
                    {
                        // our launchagent interval is 1 second
                        hbb_common::sleep(1.5).await;
                        std::process::Command::new("open")
                            .arg("-n")
                            .arg(&format!("/Applications/{}.app", crate::get_app_name()))
                            .spawn()
                            .ok();
                    }
                    // leave above open a little time
                    hbb_common::sleep(0.3).await;
                    // QRDesk (doc 36 A.23): Flutter may still be drawing the window.
                    #[cfg(all(target_os = "linux", feature = "flutter"))]
                    crate::platform::exit_gui(0);
                    // in case below exit failed
                    #[cfg(not(all(target_os = "linux", feature = "flutter")))]
                    crate::platform::quit_gui();
                }
                // Doc 74 A6: told to close, not a failure.
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                crate::qrd_host_exits::leaving(crate::qrd_host_exits::Kind::Closed);
                std::process::exit(-1); // to make sure --server luauchagent process can restart because SuccessfulExit used
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::QrdStopSharing(None) => {
            let n = crate::server::qrd_stop_sharing(crate::qrd_stop_service::WAIT).await;
            log::info!("the service is being stopped: {n} connection(s) ended");
            allow_err!(stream.send(&Data::QrdStopSharing(Some(n))).await);
        }
        Data::OnlineStatus(_) => {
            let x = config::get_online_state();
            let confirmed = Config::get_key_confirmed();
            allow_err!(stream.send(&Data::OnlineStatus(Some((x, confirmed)))).await);
        }
        Data::ConfirmedKey(None) => {
            let out = if Config::get_key_confirmed() {
                Some(Config::get_key_pair())
            } else {
                None
            };
            allow_err!(stream.send(&Data::ConfirmedKey(out)).await);
        }
        Data::Socks(s) => match s {
            None => {
                allow_err!(stream.send(&Data::Socks(Config::get_socks())).await);
            }
            Some(data) => {
                let _nat = CheckTestNatType::new();
                if data.proxy.is_empty() {
                    Config::set_socks(None);
                } else {
                    Config::set_socks(Some(data));
                }
                RendezvousMediator::restart();
                log::info!("socks updated");
            }
        },
        Data::SocksWs(s) => match s {
            None => {
                allow_err!(
                    stream
                        .send(&Data::SocksWs(Some(Box::new((
                            Config::get_socks(),
                            Config::get_option(OPTION_ALLOW_WEBSOCKET)
                        )))))
                        .await
                );
            }
            _ => {}
        },
        #[cfg(feature = "flutter")]
        Data::VideoConnCount(None) => {
            let n = crate::server::AUTHED_CONNS
                .lock()
                .unwrap()
                .iter()
                .filter(|x| x.conn_type.controls_screen())
                .count();
            allow_err!(stream.send(&Data::VideoConnCount(Some(n))).await);
        }
        Data::Config((name, value)) => match value {
            None => {
                let value;
                if name == "id" {
                    value = Some(Config::get_id());
                } else if name == "temporary-password" {
                    value = Some(password::temporary_password());
                } else if name == "permanent-password-storage-and-salt" {
                    let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
                    value = Some(storage + "\n" + &salt);
                } else if name == "permanent-password-set" {
                    value = Some(if Config::has_permanent_password() {
                        "Y".to_owned()
                    } else {
                        "N".to_owned()
                    });
                } else if name == "permanent-password-is-preset" {
                    value = Some(if Config::is_using_preset_password() {
                        "Y".to_owned()
                    } else {
                        "N".to_owned()
                    });
                } else if name == "salt" {
                    value = Some(Config::get_salt());
                } else if name == "rendezvous_server" {
                    value = Some(format!(
                        "{},{}",
                        Config::get_rendezvous_server(),
                        Config::get_rendezvous_servers().join(",")
                    ));
                } else if name == "rendezvous_servers" {
                    value = Some(Config::get_rendezvous_servers().join(","));
                } else if name == "fingerprint" {
                    value = if Config::get_key_confirmed() {
                        Some(crate::common::pk_to_fingerprint(Config::get_key_pair().1))
                    } else {
                        None
                    };
                } else if name == "hide_cm" {
                    value = if crate::hbbs_http::sync::is_pro() || crate::common::is_custom_client()
                    {
                        Some(hbb_common::password_security::hide_cm().to_string())
                    } else {
                        None
                    };
                } else if name == "qrd-key-pending" {
                    // Doc 72 §1.7: the administrator has to allow this device's new key.
                    value = Some(crate::qrd_reg_client::pending_state());
                } else if name == "voice-call-input" {
                    value = crate::audio_service::get_voice_call_input_device();
                } else if name == "unlock-pin" {
                    value = Some(Config::get_unlock_pin());
                } else if name == "trusted-devices" {
                    value = Some(Config::get_trusted_devices_json());
                } else if cfg!(target_os = "macos")
                    && (name == "vdisplay-status" || name.starts_with("vdisplay-cmd:"))
                {
                    // QRDesk: macOS virtual displays live in this (--server)
                    // process; the settings page and `--vdisplay` reach them here.
                    // A command is a read so its result comes back on the same call.
                    value = vdisplay_ipc(&name).await;
                } else {
                    value = None;
                }
                allow_err!(stream.send(&Data::Config((name, value))).await);
            }
            Some(value) => {
                let mut updated = true;
                if name == "id" {
                    // An empty id would wipe the local id and unconfirm the key (cf. #15626).
                    if value.is_empty() {
                        log::warn!("Ignoring empty id write over IPC");
                        updated = false;
                    } else {
                        Config::set_key_confirmed(false);
                        Config::set_id(&value);
                    }
                } else if name == "temporary-password" {
                    password::update_temporary_password();
                } else if name == "permanent-password" {
                    if Config::is_disable_change_permanent_password() {
                        log::warn!("Changing permanent password is disabled");
                        updated = false;
                    } else {
                        updated = Config::set_permanent_password(&value);
                    }
                    // Explicitly ACK/NACK permanent-password writes. This allows UIs/FFI to
                    // distinguish "accepted by daemon" vs "IPC send succeeded" without
                    // reading back any secret.
                    let ack = if updated { "Y" } else { "N" }.to_owned();
                    allow_err!(stream.send(&Data::Config((name.clone(), Some(ack)))).await);
                } else if name == "salt" {
                    Config::set_salt(&value);
                } else if name == "qrd-key-pending" {
                    crate::qrd_reg_client::pending_choice(&value);
                } else if name == "voice-call-input" {
                    crate::audio_service::set_voice_call_input_device(Some(value), true);
                } else if name == "unlock-pin" {
                    Config::set_unlock_pin(&value);
                } else {
                    return;
                }
                if updated {
                    log::info!("{} updated", name);
                }
            }
        },
        Data::Options(value) => match value {
            None => {
                let v = Config::get_options();
                allow_err!(stream.send(&Data::Options(Some(v))).await);
            }
            Some(value) => {
                let _chk = CheckIfRestart::new();
                let _nat = CheckTestNatType::new();
                if let Some(v) = value.get("privacy-mode-impl-key") {
                    crate::privacy_mode::switch(v);
                }
                Config::set_options(value);
                allow_err!(stream.send(&Data::Options(None)).await);
            }
        },
        Data::NatType(_) => {
            let t = Config::get_nat_type();
            allow_err!(stream.send(&Data::NatType(Some(t))).await);
        }
        Data::SyncConfig(Some(configs)) => {
            let (config, config2) = *configs;
            let _chk = CheckIfRestart::new();
            Config::set(config);
            Config2::set(config2);
            allow_err!(stream.send(&Data::SyncConfig(None)).await);
        }
        Data::SyncConfig(None) => {
            allow_err!(
                stream
                    .send(&Data::SyncConfig(Some(
                        (Config::get(), Config2::get()).into()
                    )))
                    .await
            );
        }
        #[cfg(windows)]
        Data::SyncWinCpuUsage(None) => {
            allow_err!(
                stream
                    .send(&Data::SyncWinCpuUsage(
                        hbb_common::platform::windows::cpu_uage_one_minute()
                    ))
                    .await
            );
        }
        Data::TestRendezvousServer => {
            crate::test_rendezvous_server();
        }
        #[cfg(feature = "flutter")]
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::SwitchSidesRequest(id) => {
            let uuid = uuid::Uuid::new_v4();
            crate::server::insert_switch_sides_uuid(id, uuid.clone());
            crate::hbbs_http::sync::register_switch_grant(uuid.to_string());
            allow_err!(
                stream
                    .send(&Data::SwitchSidesRequest(uuid.to_string()))
                    .await
            );
        }
        #[cfg(feature = "flutter")]
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::SwitchSidesUuid(uuid, id, None) => {
            let allowed = uuid
                .parse::<uuid::Uuid>()
                .map(|uuid| crate::server::remove_pending_switch_sides_uuid(&id, &uuid))
                .unwrap_or(false);
            allow_err!(
                stream
                    .send(&Data::SwitchSidesUuid(uuid, id, Some(allowed)))
                    .await
            );
        }
        #[cfg(windows)]
        Data::ControlledSessionCount(_) => {
            allow_err!(
                stream
                    .send(&Data::ControlledSessionCount(
                        crate::Connection::alive_conns().len()
                    ))
                    .await
            );
        }
        #[cfg(target_os = "macos")]
        Data::HasNoActiveConns(None) => {
            allow_err!(
                stream
                    .send(&Data::HasNoActiveConns(Some(
                        crate::updater::has_no_active_conns()
                    )))
                    .await
            );
        }
        #[cfg(all(
            feature = "flutter",
            not(any(target_os = "android", target_os = "ios"))
        ))]
        Data::ControllingSessionCount(count) => {
            crate::updater::update_controlling_session_count(count);
        }
        #[cfg(target_os = "linux")]
        Data::TerminalSessionCount(_) => {
            let count = crate::terminal_service::get_terminal_session_count(true);
            allow_err!(stream.send(&Data::TerminalSessionCount(count)).await);
        }
        #[cfg(feature = "hwcodec")]
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::CheckHwcodec => {
            scrap::hwcodec::start_check_process();
        }
        #[cfg(feature = "hwcodec")]
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Data::HwCodecConfig(c) => {
            match c {
                None => {
                    let v = match scrap::hwcodec::HwCodecConfig::get_set_value() {
                        Some(v) => Some(serde_json::to_string(&v).unwrap_or_default()),
                        None => None,
                    };
                    allow_err!(stream.send(&Data::HwCodecConfig(v)).await);
                }
                Some(v) => {
                    // --server and portable
                    scrap::hwcodec::HwCodecConfig::set(v);
                }
            }
        }
        Data::WaylandScreencastRestoreToken((key, value)) => {
            let v = if value == "get" {
                let opt = get_local_option(key.clone());
                #[cfg(not(target_os = "linux"))]
                {
                    Some(opt)
                }
                #[cfg(target_os = "linux")]
                {
                    let v = if opt.is_empty() {
                        if scrap::wayland::pipewire::is_rdp_session_hold() {
                            "fake token".to_string()
                        } else {
                            "".to_owned()
                        }
                    } else {
                        opt
                    };
                    Some(v)
                }
            } else if value == "clear" {
                set_local_option(key.clone(), "".to_owned());
                #[cfg(target_os = "linux")]
                scrap::wayland::pipewire::close_session();
                Some("".to_owned())
            } else {
                None
            };
            if let Some(v) = v {
                allow_err!(
                    stream
                        .send(&Data::WaylandScreencastRestoreToken((key, v)))
                        .await
                );
            }
        }
        Data::RemoveTrustedDevices(v) => {
            Config::remove_trusted_devices(&v);
        }
        Data::ClearTrustedDevices => {
            Config::clear_trusted_devices();
        }
        Data::InstallOption(opt) => match opt {
            Some((_k, _v)) => {
                #[cfg(target_os = "windows")]
                if let Err(e) = crate::platform::windows::update_install_option(&_k, &_v) {
                    log::error!(
                        "Failed to update install option \"{}\" to \"{}\", error: {}",
                        &_k,
                        &_v,
                        e
                    );
                }
            }
            None => {
                // `None` is usually used to get values.
                // This branch is left blank for unification and further use.
            }
        },
        #[cfg(target_os = "windows")]
        Data::PortForwardSessionCount(c) => match c {
            None => {
                let count = crate::server::AUTHED_CONNS
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|c| c.conn_type == crate::server::AuthConnType::PortForward)
                    .count();
                allow_err!(
                    stream
                        .send(&Data::PortForwardSessionCount(Some(count)))
                        .await
                );
            }
            _ => {
                // Port forward session count is only a get value.
            }
        },
        Data::ControlPermissionsRemoteModify(_) => {
            use hbb_common::rendezvous_proto::control_permissions::Permission;
            let state =
                crate::server::get_control_permission_state(Permission::remote_modify, true);
            allow_err!(
                stream
                    .send(&Data::ControlPermissionsRemoteModify(state))
                    .await
            );
        }
        #[cfg(target_os = "windows")]
        Data::FileTransferEnabledState(_) => {
            use hbb_common::rendezvous_proto::control_permissions::Permission;
            let state = crate::server::get_control_permission_state(Permission::file, false);
            let enabled = state.unwrap_or_else(|| {
                crate::server::Connection::is_permission_enabled_locally(
                    config::keys::OPTION_ENABLE_FILE_TRANSFER,
                )
            });
            allow_err!(
                stream
                    .send(&Data::FileTransferEnabledState(Some(enabled)))
                    .await
            );
        }
        _ => {}
    };
}

/// A one-time token from the OS random source for the portable service's IPC.
///
/// 便携服务 IPC 的一次性令牌，取自系统随机源。
#[cfg(target_os = "windows")]
pub(crate) fn generate_one_time_ipc_token() -> ResultType<String> {
    use hbb_common::rand::{rngs::OsRng, RngCore as _};
    use std::fmt::Write as _;

    let mut random_bytes = [0u8; IPC_TOKEN_RANDOM_BYTES];
    let mut rng = OsRng;
    rng.try_fill_bytes(&mut random_bytes).map_err(|err| {
        hbb_common::anyhow::anyhow!(
            "failed to generate portable service ipc token from OsRng: {}",
            err
        )
    })?;

    let mut token = String::with_capacity(IPC_TOKEN_LEN);
    for byte in random_bytes {
        let _ = write!(token, "{:02x}", byte);
    }
    Ok(token)
}

/// Compares without stopping at the first difference; a wrong length is always a mismatch.
///
/// 比较时不在第一处不同就停下；长度不对一律判为不符。
#[cfg(target_os = "windows")]
pub(crate) fn constant_time_ipc_token_eq(expected: &str, candidate: &str) -> bool {
    if expected.len() != IPC_TOKEN_LEN || candidate.len() != IPC_TOKEN_LEN {
        return false;
    }
    expected
        .as_bytes()
        .iter()
        .zip(candidate.as_bytes().iter())
        .fold(0u8, |diff, (left, right)| diff | (*left ^ *right))
        == 0
}

#[cfg(target_os = "windows")]
pub(crate) async fn portable_service_ipc_handshake_as_client<T>(
    stream: &mut ConnectionTmpl<T>,
    token: &str,
) -> ResultType<()>
where
    T: AsyncRead + AsyncWrite + std::marker::Unpin,
{
    stream
        .send(&Data::DataPortableService(DataPortableService::AuthToken(
            token.to_owned(),
        )))
        .await?;
    match stream
        .next_timeout(PORTABLE_SERVICE_IPC_HANDSHAKE_TIMEOUT_MS)
        .await?
    {
        Some(Data::DataPortableService(DataPortableService::AuthResult(true))) => Ok(()),
        Some(Data::DataPortableService(DataPortableService::AuthResult(false))) => {
            bail!("portable service ipc handshake was rejected by server")
        }
        Some(_) | None => bail!("portable service ipc handshake returned an unexpected response"),
    }
}

/// The privileged side's check of the one-time token: anything but a correct token as the first
/// message, or silence for 3 s, refuses the peer.
///
/// 特权一侧核对一次性令牌：第一条消息不是正确的令牌，或 3 秒内没有消息，都拒绝对方。
#[cfg(target_os = "windows")]
pub(crate) async fn portable_service_ipc_handshake_as_server<T, F>(
    stream: &mut ConnectionTmpl<T>,
    mut validate_token: F,
) -> ResultType<()>
where
    T: AsyncRead + AsyncWrite + std::marker::Unpin,
    // Token validators must use `constant_time_ipc_token_eq` or an equivalent
    // fixed-length comparison; this handshake is part of the privilege boundary.
    F: FnMut(&str) -> bool,
{
    let authorized = match stream
        .next_timeout(PORTABLE_SERVICE_IPC_HANDSHAKE_TIMEOUT_MS)
        .await?
    {
        Some(Data::DataPortableService(DataPortableService::AuthToken(token))) => {
            validate_token(&token)
        }
        Some(_) | None => false,
    };
    stream
        .send(&Data::DataPortableService(DataPortableService::AuthResult(
            authorized,
        )))
        .await?;
    if !authorized {
        bail!("portable service ipc handshake failed")
    }
    Ok(())
}

#[inline]
async fn connect_with_path(ms_timeout: u64, path: &str) -> ResultType<ConnectionTmpl<ConnClient>> {
    let client = timeout(ms_timeout, Endpoint::connect(path)).await??;
    Ok(ConnectionTmpl::new(client))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn select_server_uid_for_user_main_ipc(
    server_uids: &[u32],
    active_uid: Option<u32>,
    prefer_root: bool,
) -> ResultType<u32> {
    let mut server_uids = server_uids.to_vec();
    server_uids.sort_unstable();
    server_uids.dedup();

    match server_uids.as_slice() {
        [] => {
            if let Some(uid) = active_uid {
                // If no `--server` processes are found but the active user is identifiable,
                // try the active user anyway because the main process may also listen on "" IPC.
                return Ok(uid);
            } else {
                bail!("No --server process found for user main IPC")
            }
        }
        [uid] => return Ok(*uid),
        _ => {}
    }

    if prefer_root && server_uids.contains(&0) {
        return Ok(0);
    }
    if let Some(active_uid) = active_uid.filter(|uid| server_uids.contains(uid)) {
        return Ok(active_uid);
    }
    bail!("Multiple --server processes found for user main IPC");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn running_server_uids_for_current_exe() -> ResultType<Vec<u32>> {
    let current_exe = std::env::current_exe()?;
    let current_exe_path = std::fs::canonicalize(&current_exe)?;
    let current_pid = hbb_common::sysinfo::Pid::from_u32(std::process::id());
    let mut sys = hbb_common::sysinfo::System::new();
    sys.refresh_processes();
    let mut server_uids = Vec::new();
    for process in sys.processes().values() {
        if process.pid() == current_pid {
            continue;
        }
        if process.cmd().get(1).map_or(true, |arg| arg != "--server") {
            continue;
        }
        let Ok(process_path) = std::fs::canonicalize(process.exe()) else {
            continue;
        };
        if process_path != current_exe_path {
            continue;
        }
        if !crate::platform::is_own_process(process.pid().as_u32()) {
            continue;
        }
        let Some(uid) = process.user_id().map(|uid| **uid as u32) else {
            // Root CLI management commands need a stable matching `--server` target.
            // If this key process races during enumeration, failing the command is clearer
            // than silently skipping it; `--server` is not expected to exit frequently.
            bail!("Failed to read --server process uid");
        };
        server_uids.push(uid);
    }
    Ok(server_uids)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn user_main_ipc_server_uid() -> ResultType<u32> {
    let server_uids = running_server_uids_for_current_exe()?;
    #[cfg(target_os = "linux")]
    let prefer_root = crate::platform::linux::is_login_screen_wayland();
    #[cfg(target_os = "macos")]
    let prefer_root = false;
    select_server_uid_for_user_main_ipc(&server_uids, active_uid(), prefer_root)
}

pub async fn connect(ms_timeout: u64, postfix: &str) -> ResultType<ConnectionTmpl<ConnClient>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let use_user_main_ipc = USE_USER_MAIN_IPC.with(|use_user_main| use_user_main.get());
        let is_root_main_ipc =
            unsafe { hbb_common::libc::geteuid() == 0 } && postfix.is_empty() && use_user_main_ipc;
        if is_root_main_ipc {
            let uid = user_main_ipc_server_uid()?;
            let path = Config::ipc_path_for_uid(uid, postfix);
            return connect_with_path(ms_timeout, &path).await;
        }
        let path = Config::ipc_path(postfix);
        return connect_with_path(ms_timeout, &path).await;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let path = Config::ipc_path(postfix);
        connect_with_path(ms_timeout, &path).await
    }
}

/// Connects to another user's channel, from root. On macOS the main channel's owner is
/// verified, because that user decides what listens there.
///
/// root 连接另一个用户的通道。macOS 上会核实主通道的监听者，因为在那里监听什么由该用户决定。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn connect_for_uid(
    ms_timeout: u64,
    uid: u32,
    postfix: &str,
) -> ResultType<ConnectionTmpl<ConnClient>> {
    let path = Config::ipc_path_for_uid(uid, postfix);
    let conn = connect_with_path(ms_timeout, &path).await?;
    #[cfg(target_os = "macos")]
    if postfix.is_empty() && !authorize_user_server_process(conn.peer_uid(), conn.peer_pid(), uid) {
        bail!("Rejected user IPC peer for uid {}", uid);
    }
    Ok(conn)
}

/// The main channel of every running `--server` of this executable.
#[cfg(target_os = "linux")]
pub async fn qrd_connect_servers() -> Vec<ConnectionTmpl<ConnClient>> {
    let mut servers = vec![];
    for uid in running_server_uids_for_current_exe().unwrap_or_default() {
        servers.extend(connect_for_uid(500, uid, "").await);
    }
    servers
}

/// QRDesk (doc 36 A.17): asks every running `--server` of this executable to close, the way
/// the Windows service does before it restarts one: each tells its connections the host is
/// restarting (`QRD_CLOSE_HOST_RESTARTING`), so the controller reconnects at once instead of
/// waiting out a dead path, then exits. Returns how many were asked.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
pub async fn qrd_close_servers_for_restart() -> usize {
    let mut n = 0;
    for mut c in qrd_connect_servers().await {
        if c.send(&Data::Close).await.is_ok() {
            n += 1;
        }
    }
    if n > 0 {
        // The server waits 0.3 s after telling its connections, puts the screen lock and
        // the monitor modes back, then exits; it is killed after this wait.
        hbb_common::sleep(1.5).await;
    }
    n
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
pub async fn start_pa() {
    use crate::audio_service::AUDIO_DATA_SIZE_U8;

    match new_listener("_pa").await {
        Ok(mut incoming) => {
            loop {
                if let Some(result) = incoming.next().await {
                    match result {
                        Ok(stream) => {
                            let mut stream = Connection::new(stream);
                            let mut device: String = "".to_owned();
                            if let Some(Ok(Some(Data::Config((_, Some(x)))))) =
                                stream.next_timeout2(1000).await
                            {
                                device = x;
                            }
                            if !device.is_empty() {
                                device = crate::platform::linux::get_pa_source_name(&device);
                            }
                            if device.is_empty() {
                                device = crate::platform::linux::get_pa_monitor();
                            }
                            if device.is_empty() {
                                continue;
                            }
                            let spec = pulse::sample::Spec {
                                format: pulse::sample::Format::F32le,
                                channels: 2,
                                rate: crate::platform::PA_SAMPLE_RATE,
                            };
                            log::info!("pa monitor found");
                            // systemctl --user status pulseaudio.service
                            let mut buf: Vec<u8> = vec![0; AUDIO_DATA_SIZE_U8];
                            match psimple::Simple::new(
                                None,                             // Use the default server
                                &crate::get_app_name(),           // Our application’s name
                                pulse::stream::Direction::Record, // We want a record stream
                                Some(&device),                    // Use the default device
                                "record",                         // Description of our stream
                                &spec,                            // Our sample format
                                None,                             // Use default channel map
                                None, // Use default buffering attributes
                            ) {
                                Ok(s) => loop {
                                    if let Ok(_) = s.read(&mut buf) {
                                        let out =
                                            if buf.iter().filter(|x| **x != 0).next().is_none() {
                                                vec![]
                                            } else {
                                                buf.clone()
                                            };
                                        if let Err(err) = stream.send_raw(out.into()).await {
                                            log::error!("Failed to send audio data:{}", err);
                                            break;
                                        }
                                    }
                                },
                                Err(err) => {
                                    log::error!("Could not create simple pulse: {}", err);
                                }
                            }
                        }
                        Err(err) => {
                            log::error!("Couldn't get pa client: {:?}", err);
                        }
                    }
                }
            }
        }
        Err(err) => {
            log::error!("Failed to start pa ipc server: {}", err);
        }
    }
}

pub struct ConnectionTmpl<T> {
    inner: Framed<T, BytesCodec>,
}

pub type Connection = ConnectionTmpl<Conn>;

impl<T> ConnectionTmpl<T>
where
    T: AsyncRead + AsyncWrite + std::marker::Unpin,
{
    pub fn new(conn: T) -> Self {
        Self {
            inner: Framed::new(conn, BytesCodec::new()),
        }
    }

    /// Refuses larger messages from the other side.
    ///
    /// 拒收对方发来的更大的消息。
    pub fn qrd_limit_frames(&mut self, n: usize) {
        self.inner.codec_mut().set_max_packet_length(n);
    }

    pub async fn send(&mut self, data: &Data) -> ResultType<()> {
        let v = serde_json::to_vec(data)?;
        self.inner.send(bytes::Bytes::from(v)).await?;
        Ok(())
    }

    /// Like `send`, but the serialized copy is wiped when the codec drops it
    /// (legacy 1.8 FileVault restart hardening). Not wipeable from here: the frame copy inside the
    /// codec's write buffer (consumed bytes are advanced past, never exposed) and
    /// the kernel pipe buffer.
    ///
    /// 与 `send` 相同，但序列化后的副本在编解码器丢弃时会被抹掉。编解码器写缓冲里的那份和内核管
    /// 道缓冲无法从这里抹除。
    pub async fn send_secret(&mut self, data: &Data) -> ResultType<()> {
        let v = zeroize::Zeroizing::new(serde_json::to_vec(data)?);
        self.inner.send(Bytes::from_owner(v)).await?;
        Ok(())
    }

    async fn send_config(&mut self, name: &str, value: String) -> ResultType<()> {
        self.send(&Data::Config((name.to_owned(), Some(value))))
            .await
    }

    pub async fn next_timeout(&mut self, ms_timeout: u64) -> ResultType<Option<Data>> {
        Ok(timeout(ms_timeout, self.next()).await??)
    }

    pub async fn next_timeout2(&mut self, ms_timeout: u64) -> Option<ResultType<Option<Data>>> {
        if let Ok(x) = timeout(ms_timeout, self.next()).await {
            Some(x)
        } else {
            None
        }
    }

    pub async fn next(&mut self) -> ResultType<Option<Data>> {
        match self.inner.next().await {
            Some(res) => {
                let bytes = res?;
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    if let Ok(data) = serde_json::from_str::<Data>(s) {
                        return Ok(Some(data));
                    }
                }
                return Ok(None);
            }
            _ => {
                bail!("reset by the peer");
            }
        }
    }

    pub async fn send_raw(&mut self, data: Bytes) -> ResultType<()> {
        self.inner.send(data).await?;
        Ok(())
    }

    /// QRDesk doc 53: the underlying stream for a session's local link, with
    /// what was read beyond the last frame. The peer may write its first
    /// session frame right behind the frame that ends the IPC part; one read
    /// can take both, so that buffer must go along (b66 lost the agent's
    /// login challenge this way when the broker was slow to read).
    pub fn into_parts(self) -> (T, bytes::BytesMut) {
        let p = self.inner.into_parts();
        (p.io, p.read_buf)
    }

    pub async fn next_raw(&mut self) -> ResultType<bytes::BytesMut> {
        match self.inner.next().await {
            Some(Ok(res)) => Ok(res),
            _ => {
                bail!("reset by the peer");
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
pub async fn get_config(name: &str) -> ResultType<Option<String>> {
    get_config_async(name, 1_000).await
}

/// QRDesk: a virtual-display status read or command (`vdisplay-status`,
/// `vdisplay-cmd:<json>`), with a timeout long enough to create a display.
#[tokio::main(flavor = "current_thread")]
pub async fn vdisplay_request(name: &str, ms_timeout: u64) -> ResultType<Option<String>> {
    get_config_async(name, ms_timeout).await
}

async fn get_config_async(name: &str, ms_timeout: u64) -> ResultType<Option<String>> {
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::Config((name.to_owned(), None))).await?;
    if let Some(Data::Config((name2, value))) = c.next_timeout(ms_timeout).await? {
        if name == name2 {
            return Ok(value);
        }
    }
    return Ok(None);
}

/// 1.0 b60: `QrdSameSig` from `--server`; `None` when it does not answer.
///
/// 向 `--server` 请求 `QrdSameSig`；它没有回应则为 `None`，调用者改用自己的签名。
pub async fn qrd_same_sig(target: &str, challenge: &str) -> Option<Vec<u8>> {
    let mut c = connect(1000, "").await.ok()?;
    c.send(&Data::QrdSameSig {
        target: target.to_owned(),
        challenge: challenge.to_owned(),
        sig: Vec::new(),
    })
    .await
    .ok()?;
    match c.next_timeout(1000).await.ok()? {
        Some(Data::QrdSameSig { sig, .. }) if !sig.is_empty() => Some(sig),
        _ => None,
    }
}

/// The power switch of `--server` (doc 72 §7.3): `Some` changes it. (on, supported, error), all
/// from what was read back. None: `--server` does not answer, or is too old.
///
/// `--server` 的电源开关；`Some` 表示修改。返回（是否打开、本机能否使用、原因），都以回读为准。None 表示
/// `--server` 没有应答或版本太旧。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main(flavor = "current_thread")]
pub async fn qrd_power_switch(to: Option<bool>) -> Option<(bool, bool, String)> {
    let mut c = connect(1000, "").await.ok()?;
    c.send(&Data::QrdPowerSwitch(to)).await.ok()?;
    // Longer than `--server` waits for the service.
    match c.next_timeout(6000).await.ok()? {
        Some(Data::QrdPowerState {
            on,
            supported,
            error,
            ..
        }) => Some((on, supported, error)),
        _ => None,
    }
}

/// What one place where a `--server` may listen says about its sessions.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy, Debug, PartialEq)]
enum QrdSessions {
    Number(usize),
    /// Certain that nobody listens there.
    Nobody,
    /// Anything else: no answer, another program, an error.
    Unknown,
}

/// For root: how many remote sessions this computer has now, over every `--server` of this
/// executable, and over the active user's window, which takes connections itself when there is
/// no `--server`. None: nobody knows.
///
/// 供 root 使用：本机现在有多少远程会话。询问本程序的每个 `--server`，以及当前用户的主窗口（没有
/// `--server` 时由它接受连接）。None 表示不知道。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn qrd_all_sessions() -> Option<usize> {
    let servers = qrd_running_servers()?;
    let mut said = vec![];
    for &uid in &servers {
        said.push(qrd_sessions_of(uid).await);
    }
    let window = match active_uid().filter(|uid| !servers.contains(uid)) {
        Some(uid) => qrd_sessions_of(uid).await,
        None => QrdSessions::Nobody,
    };
    qrd_total_sessions(&said, window)
}

/// `servers`: those seen running, so each of them has to say. Only the window may be absent.
///
/// `servers` 是确实在运行的，所以每个都必须给出数目；只有主窗口可以不存在。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qrd_total_sessions(servers: &[QrdSessions], window: QrdSessions) -> Option<usize> {
    let window = match window {
        QrdSessions::Nobody => QrdSessions::Number(0),
        w => w,
    };
    servers
        .iter()
        .chain([&window])
        .map(|s| match s {
            QrdSessions::Number(n) => Some(*n),
            _ => None,
        })
        .sum()
}

/// The users with a running `--server` of this program; None when that is not certain.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qrd_running_servers() -> Option<std::collections::BTreeSet<u32>> {
    let current = std::fs::canonicalize(std::env::current_exe().ok()?).ok()?;
    let mut sys = hbb_common::sysinfo::System::new();
    sys.refresh_processes();
    let servers = sys
        .processes()
        .values()
        .filter(|p| p.cmd().get(1).is_some_and(|arg| arg == "--server"))
        .filter(|p| crate::platform::is_own_process(p.pid().as_u32()))
        .map(|p| {
            // The link itself: only there can one see that the file is gone.
            // 直接读链接：只有这样才看得出文件已不在。
            #[cfg(target_os = "linux")]
            let exe = std::fs::read_link(format!("/proc/{}/exe", p.pid())).ok();
            #[cfg(not(target_os = "linux"))]
            let exe = std::fs::canonicalize(p.exe()).ok();
            (exe, p.user_id().map(|uid| **uid as u32))
        });
    let uids = qrd_server_uids(servers, &current);
    if uids.is_none() {
        log::warn!("ipc: a --server runs that cannot be asked, or was replaced on disk");
    }
    uids
}

/// From the (program, user) of every process with `--server`: the users to ask. Another program
/// does not matter. None: one whose program cannot be read, or whose file was replaced by an
/// upgrade, which is ours but not this version.
///
/// 从每个带 `--server` 的进程的（程序，用户）得出要询问哪些用户。别的程序不管。返回 None 的情况：读不出是
/// 什么程序，或程序文件已被升级替换（是本程序，但不是这个版本）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qrd_server_uids(
    processes: impl Iterator<Item = (Option<std::path::PathBuf>, Option<u32>)>,
    current: &std::path::Path,
) -> Option<std::collections::BTreeSet<u32>> {
    let mut gone = current.as_os_str().to_owned();
    gone.push(" (deleted)");
    let mut uids = std::collections::BTreeSet::new();
    for (exe, uid) in processes {
        let exe = exe?;
        if exe.as_os_str() == gone {
            return None;
        }
        if exe == current {
            uids.insert(uid?);
        }
    }
    Some(uids)
}

/// Asks the program that listens for this user, when it is that user's and this program. The
/// folder of the socket is in `/tmp`, so somebody else may have made it. A program that was
/// replaced on disk is not recognised, and so counts as unknown too.
///
/// 询问替该用户监听的程序，前提是它属于该用户并且就是本程序。套接字的目录在 `/tmp` 下，可能是别人建的。
/// 程序文件已被替换的认不出来，也算不知道。
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn qrd_sessions_of(uid: u32) -> QrdSessions {
    let mut c = match connect_for_uid(1000, uid, "").await {
        Ok(c) => c,
        Err(e) if qrd_nobody_listens(&e) => return QrdSessions::Nobody,
        Err(e) => {
            log::warn!("ipc: cannot ask uid {uid} for its sessions: {e}");
            return QrdSessions::Unknown;
        }
    };
    let program = ipc_auth::ensure_peer_executable_matches_current_by_pid_opt(c.peer_pid(), "");
    if !qrd_may_believe(uid, c.peer_uid(), &program) {
        log::warn!("ipc: not asked for its sessions: uid {uid}, {program:?}");
        return QrdSessions::Unknown;
    }
    qrd_ask_sessions(&mut c)
        .await
        .map_or(QrdSessions::Unknown, QrdSessions::Number)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qrd_may_believe(uid: u32, peer_uid: Option<u32>, program: &ResultType<()>) -> bool {
    peer_uid == Some(uid) && program.is_ok()
}

/// No socket, or one left behind. A timeout or a refusal of access is not that.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qrd_nobody_listens(e: &hbb_common::anyhow::Error) -> bool {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| matches!(e.kind(), NotFound | ConnectionRefused))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn qrd_ask_sessions<T>(c: &mut ConnectionTmpl<T>) -> Option<usize>
where
    T: AsyncRead + AsyncWrite + std::marker::Unpin,
{
    c.send(&Data::QrdPowerSwitch(None)).await.ok()?;
    match c.next_timeout(2000).await.ok()? {
        Some(Data::QrdPowerState { sessions, .. }) => sessions,
        _ => None,
    }
}

/// `--server` -> `_service`, where root writes the switch.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[cfg_attr(test, allow(dead_code))]
pub async fn qrd_power_switch_at_service(on: bool) -> ResultType<()> {
    let mut c = connect_service(2000).await?;
    c.send(&Data::QrdPowerSwitch(Some(on))).await?;
    match c.next_timeout(3000).await? {
        Some(Data::QrdPowerState { error, .. }) if error.is_empty() => Ok(()),
        Some(Data::QrdPowerState { error, .. }) => bail!("{error}"),
        _ => bail!("no answer, or an older service"),
    }
}

/// `QrdPowerSig` from `--server`; None when it does not answer.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn qrd_power_sig(target: &str, challenge: &str, request: &[u8]) -> Option<Vec<u8>> {
    let mut c = connect(1000, "").await.ok()?;
    c.send(&Data::QrdPowerSig {
        target: target.to_owned(),
        challenge: challenge.to_owned(),
        request: request.to_vec(),
        sig: Vec::new(),
    })
    .await
    .ok()?;
    match c.next_timeout(1000).await.ok()? {
        Some(Data::QrdPowerSig { sig, .. }) if !sig.is_empty() => Some(sig),
        _ => None,
    }
}

/// `Data::QrdStayAwake` of the service, or of the program that runs without one.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main(flavor = "current_thread")]
pub async fn qrd_stay_awake_state(service: bool) -> Option<String> {
    let mut c = if service {
        connect_service(1000).await.ok()?
    } else {
        connect(1000, "").await.ok()?
    };
    c.send(&Data::QrdStayAwake(None)).await.ok()?;
    match c.next_timeout(1000).await.ok()? {
        Some(Data::QrdStayAwake(state)) => state,
        _ => None,
    }
}

pub async fn set_config_async(name: &str, value: String) -> ResultType<()> {
    let mut c = connect(1000, "").await?;
    c.send_config(name, value).await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub async fn set_data(data: &Data) -> ResultType<()> {
    set_data_async(data).await
}

async fn set_data_async(data: &Data) -> ResultType<()> {
    let mut c = connect(1000, "").await?;
    c.send(data).await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub async fn set_config(name: &str, value: String) -> ResultType<()> {
    set_config_async(name, value).await
}

pub fn update_temporary_password() -> ResultType<()> {
    set_config("temporary-password", "".to_owned())
}

fn apply_permanent_password_storage_and_salt_payload(payload: Option<&str>) -> ResultType<()> {
    let Some(payload) = payload else {
        return Ok(());
    };
    let Some((storage, salt)) = payload.split_once('\n') else {
        bail!("Invalid permanent-password-storage-and-salt payload");
    };

    Config::set_permanent_password_storage_for_sync(storage, salt)?;
    Ok(())
}

pub fn sync_permanent_password_storage_from_daemon() -> ResultType<()> {
    let v = get_config("permanent-password-storage-and-salt")?;
    apply_permanent_password_storage_and_salt_payload(v.as_deref())
}

async fn sync_permanent_password_storage_from_daemon_async() -> ResultType<()> {
    let ms_timeout = 1_000;
    let v = get_config_async("permanent-password-storage-and-salt", ms_timeout).await?;
    apply_permanent_password_storage_and_salt_payload(v.as_deref())
}

pub fn is_permanent_password_set() -> bool {
    match get_config("permanent-password-set") {
        Ok(Some(v)) => {
            let v = v.trim();
            return v == "Y";
        }
        Ok(None) => {
            // No response/value (timeout).
        }
        Err(_) => {
            // Connection error.
        }
    }
    log::warn!("Failed to query permanent password state from daemon");
    false
}

pub fn is_permanent_password_preset() -> bool {
    if let Ok(Some(v)) = get_config("permanent-password-is-preset") {
        let v = v.trim();
        return v == "Y";
    }
    false
}

pub fn get_fingerprint() -> String {
    get_config("fingerprint")
        .unwrap_or_default()
        .unwrap_or_default()
}

pub fn set_permanent_password(v: String) -> ResultType<()> {
    if Config::is_disable_change_permanent_password() {
        bail!("Changing permanent password is disabled");
    }
    if set_permanent_password_with_ack(v)? {
        Ok(())
    } else {
        bail!("Changing permanent password was rejected by daemon");
    }
}

/// Sends the new password to `--server`, which stores its hash; `false` if it refused.
/// Afterwards the hash is copied to this process's config.
///
/// 把新密码交给 `--server`，由它存成散列；被拒绝则返回 `false`。成功后把散列同步到本进程的配
/// 置。
#[tokio::main(flavor = "current_thread")]
pub async fn set_permanent_password_with_ack(v: String) -> ResultType<bool> {
    set_permanent_password_with_ack_async(v).await
}

async fn set_permanent_password_with_ack_async(v: String) -> ResultType<bool> {
    // The daemon ACK/NACK is expected quickly since it applies the config in-process.
    let ms_timeout = 1_000;
    let mut c = connect(ms_timeout, "").await?;
    c.send_config("permanent-password", v).await?;
    if let Some(Data::Config((name2, Some(v)))) = c.next_timeout(ms_timeout).await? {
        if name2 == "permanent-password" {
            let v = v.trim();
            let ok = v == "Y";
            if ok {
                // Ensure the hashed permanent password storage is written to the user config file.
                // This sync must not affect the daemon ACK outcome.
                if let Err(err) = sync_permanent_password_storage_from_daemon_async().await {
                    log::warn!("Failed to sync permanent password storage from daemon: {err}");
                }
            }
            return Ok(ok);
        }
    }
    Ok(false)
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn set_unlock_pin(v: String, translate: bool) -> ResultType<()> {
    let v = v.trim().to_owned();
    let min_len = 4;
    let max_len = crate::ui_interface::max_encrypt_len();
    let len = v.chars().count();
    if !v.is_empty() {
        if len < min_len {
            let err = if translate {
                crate::lang::translate(
                    "Requires at least {".to_string() + &format!("{min_len}") + "} characters",
                )
            } else {
                // Sometimes, translated can't show normally in command line
                format!("Requires at least {} characters", min_len)
            };
            bail!(err);
        }
        if len > max_len {
            bail!("No more than {max_len} characters");
        }
    }
    Config::set_unlock_pin(&v);
    set_config("unlock-pin", v)
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get_unlock_pin() -> String {
    if let Ok(Some(v)) = get_config("unlock-pin") {
        Config::set_unlock_pin(&v);
        v
    } else {
        Config::get_unlock_pin()
    }
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get_trusted_devices() -> String {
    if let Ok(Some(v)) = get_config("trusted-devices") {
        v
    } else {
        Config::get_trusted_devices_json()
    }
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn remove_trusted_devices(hwids: Vec<Bytes>) {
    Config::remove_trusted_devices(&hwids);
    allow_err!(set_data(&Data::RemoveTrustedDevices(hwids)));
}

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn clear_trusted_devices() {
    Config::clear_trusted_devices();
    allow_err!(set_data(&Data::ClearTrustedDevices));
}

pub fn get_id() -> String {
    // An empty id may come from a process that took over the main IPC with a
    // config scope that has no id yet (e.g. a user GUI that became the server
    // while the installed service was restarting). Treat it as no answer,
    // otherwise the empty id is adopted below and wipes the local one.
    if let Ok(Some(v)) = get_config("id") {
        if !v.is_empty() {
            // update salt also, so that next time reinstallation not causing first-time auto-login failure
            if let Ok(Some(v2)) = get_config("salt") {
                Config::set_salt(&v2);
            }
            if v != Config::get_id() {
                Config::set_key_confirmed(false);
                Config::set_id(&v);
            }
            return v;
        }
    }
    Config::get_id()
}

pub async fn get_rendezvous_server(ms_timeout: u64) -> (String, Vec<String>) {
    if let Ok(Some(v)) = get_config_async("rendezvous_server", ms_timeout).await {
        let mut urls = v.split(",");
        let a = urls.next().unwrap_or_default().to_owned();
        let b: Vec<String> = urls.map(|x| x.to_owned()).collect();
        (a, b)
    } else {
        (
            Config::get_rendezvous_server(),
            Config::get_rendezvous_servers(),
        )
    }
}

async fn get_options_(ms_timeout: u64) -> ResultType<HashMap<String, String>> {
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::Options(None)).await?;
    if let Some(Data::Options(Some(value))) = c.next_timeout(ms_timeout).await? {
        Config::set_options(value.clone());
        Ok(value)
    } else {
        Ok(Config::get_options())
    }
}

pub async fn get_options_async() -> HashMap<String, String> {
    get_options_(1000).await.unwrap_or(Config::get_options())
}

#[tokio::main(flavor = "current_thread")]
pub async fn get_options() -> HashMap<String, String> {
    get_options_async().await
}

pub async fn get_option_async(key: &str) -> String {
    if let Some(v) = get_options_async().await.get(key) {
        v.clone()
    } else {
        "".to_owned()
    }
}

pub fn set_option(key: &str, value: &str) {
    let mut options = get_options();
    if value.is_empty() {
        options.remove(key);
    } else {
        options.insert(key.to_owned(), value.to_owned());
    }
    set_options(options).ok();
}

/// What became of a setting given on the command line.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrdWritten {
    /// `--server` has taken it.
    Confirmed,
    /// Only written down, as no `--server` runs; the next one reads it.
    ForTheNextStart,
    /// A `--server` runs, but did not say that it has taken it.
    Unconfirmed,
}

/// Hands the settings to `--server`; writes nothing itself.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) async fn qrd_hand_over_options(options: HashMap<String, String>) -> QrdWritten {
    let mut c = match connect(1000, "").await {
        Ok(c) => c,
        Err(e) if crate::qrd_status::nobody_runs(&e) => return QrdWritten::ForTheNextStart,
        Err(_) => return QrdWritten::Unconfirmed,
    };
    if c.send(&Data::Options(Some(options))).await.is_err() {
        return QrdWritten::Unconfirmed;
    }
    match c.next_timeout(1000).await {
        Ok(Some(Data::Options(None))) => QrdWritten::Confirmed,
        _ => QrdWritten::Unconfirmed,
    }
}

/// Like `set_option`, for the command line: tells whether `--server` confirmed the change.
///
/// 与 `set_option` 相同，供命令行使用：说明 `--server` 有没有确认。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main(flavor = "current_thread")]
pub async fn qrd_set_option_confirmed(key: &str, value: &str) -> QrdWritten {
    let mut options = get_options_async().await;
    if value.is_empty() {
        options.remove(key);
    } else {
        options.insert(key.to_owned(), value.to_owned());
    }
    let _nat = CheckTestNatType::new();
    let written = qrd_hand_over_options(options.clone()).await;
    // As before: also into this process's own configuration, which is what counts while no
    // `--server` runs.
    Config::set_options(options);
    written
}

#[tokio::main(flavor = "current_thread")]
pub async fn set_options(value: HashMap<String, String>) -> ResultType<()> {
    let _nat = CheckTestNatType::new();
    if let Ok(mut c) = connect(1000, "").await {
        c.send(&Data::Options(Some(value.clone()))).await?;
        // do not put below before connect, because we need to check should_exit
        c.next_timeout(1000).await.ok();
    }
    Config::set_options(value);
    Ok(())
}

#[inline]
async fn get_nat_type_(ms_timeout: u64) -> ResultType<i32> {
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::NatType(None)).await?;
    if let Some(Data::NatType(Some(value))) = c.next_timeout(ms_timeout).await? {
        Config::set_nat_type(value);
        Ok(value)
    } else {
        Ok(Config::get_nat_type())
    }
}

pub async fn get_nat_type(ms_timeout: u64) -> i32 {
    get_nat_type_(ms_timeout)
        .await
        .unwrap_or(Config::get_nat_type())
}

pub async fn get_rendezvous_servers(ms_timeout: u64) -> Vec<String> {
    if let Ok(Some(v)) = get_config_async("rendezvous_servers", ms_timeout).await {
        return v.split(',').map(|x| x.to_owned()).collect();
    }
    return Config::get_rendezvous_servers();
}

#[inline]
async fn get_socks_(ms_timeout: u64) -> ResultType<Option<config::Socks5Server>> {
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::Socks(None)).await?;
    if let Some(Data::Socks(value)) = c.next_timeout(ms_timeout).await? {
        Config::set_socks(value.clone());
        Ok(value)
    } else {
        Ok(Config::get_socks())
    }
}

pub async fn get_socks_async(ms_timeout: u64) -> Option<config::Socks5Server> {
    get_socks_(ms_timeout).await.unwrap_or(Config::get_socks())
}

#[tokio::main(flavor = "current_thread")]
pub async fn get_socks() -> Option<config::Socks5Server> {
    get_socks_async(1_000).await
}

#[tokio::main(flavor = "current_thread")]
pub async fn set_socks(value: config::Socks5Server) -> ResultType<()> {
    let _nat = CheckTestNatType::new();
    Config::set_socks(if value.proxy.is_empty() {
        None
    } else {
        Some(value.clone())
    });
    connect(1_000, "")
        .await?
        .send(&Data::Socks(Some(value)))
        .await?;
    Ok(())
}

async fn get_socks_ws_(ms_timeout: u64) -> ResultType<(Option<config::Socks5Server>, String)> {
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::SocksWs(None)).await?;
    if let Some(Data::SocksWs(Some(value))) = c.next_timeout(ms_timeout).await? {
        Config::set_socks(value.0.clone());
        Config::set_option(OPTION_ALLOW_WEBSOCKET.to_string(), value.1.clone());
        Ok(*value)
    } else {
        Ok((
            Config::get_socks(),
            Config::get_option(OPTION_ALLOW_WEBSOCKET),
        ))
    }
}

#[tokio::main(flavor = "current_thread")]
pub async fn get_socks_ws() -> (Option<config::Socks5Server>, String) {
    get_socks_ws_(1_000).await.unwrap_or((
        Config::get_socks(),
        Config::get_option(OPTION_ALLOW_WEBSOCKET),
    ))
}

pub fn get_proxy_status() -> bool {
    Config::get_socks().is_some()
}
#[tokio::main(flavor = "current_thread")]
pub async fn test_rendezvous_server() -> ResultType<()> {
    let mut c = connect(1000, "").await?;
    c.send(&Data::TestRendezvousServer).await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub async fn send_url_scheme(url: String) -> ResultType<()> {
    connect(1_000, "_url")
        .await?
        .send(&Data::UrlLink(url))
        .await?;
    Ok(())
}

// Emit `close` events to ipc.
pub fn close_all_instances() -> ResultType<bool> {
    match crate::ipc::send_url_scheme(IPC_ACTION_CLOSE.to_owned()) {
        Ok(_) => Ok(true),
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
pub async fn connect_to_user_session(usid: Option<u32>) -> ResultType<()> {
    let mut stream = crate::ipc::connect_service(1000).await?;
    timeout(1000, stream.send(&crate::ipc::Data::UserSid(usid))).await??;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub async fn notify_server_to_check_hwcodec() -> ResultType<()> {
    connect(1_000, "").await?.send(&&Data::CheckHwcodec).await?;
    Ok(())
}

#[cfg(target_os = "windows")]
pub async fn get_port_forward_session_count(ms_timeout: u64) -> ResultType<usize> {
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::PortForwardSessionCount(None)).await?;
    if let Some(Data::PortForwardSessionCount(Some(count))) = c.next_timeout(ms_timeout).await? {
        return Ok(count);
    }
    bail!("Failed to get port forward session count");
}

#[cfg(feature = "hwcodec")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tokio::main(flavor = "current_thread")]
pub async fn get_hwcodec_config_from_server(ms_timeout: u64) -> ResultType<()> {
    if !scrap::codec::enable_hwcodec_option() || scrap::hwcodec::HwCodecConfig::already_set() {
        return Ok(());
    }
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::HwCodecConfig(None)).await?;
    if let Some(Data::HwCodecConfig(v)) = c.next_timeout(ms_timeout).await? {
        match v {
            Some(v) => {
                scrap::hwcodec::HwCodecConfig::set(v);
                return Ok(());
            }
            None => {
                bail!("hwcodec config is none");
            }
        }
    }
    bail!("failed to get hwcodec config");
}

#[cfg(feature = "hwcodec")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn client_get_hwcodec_config_thread(wait_sec: u64) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if !crate::platform::is_installed()
        || !scrap::codec::enable_hwcodec_option()
        || scrap::hwcodec::HwCodecConfig::already_set()
    {
        return;
    }
    ONCE.call_once(move || {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let mut waited: u64 = 1;
            for i in qrd_hwcodec_retry_schedule(wait_sec).drain(..) {
                if i > 0 {
                    std::thread::sleep(std::time::Duration::from_secs(i));
                    waited += i;
                }
                // No answer for as long as one check may take: ask the service to check, in case
                // the first request was lost while it was starting. It does nothing if a check is
                // running or was tried often enough.
                // 一次检测的时间都过了还没有答案，就再请服务检测一次：第一次请求可能在服务启动时丢了。
                // 正在检测或已经试够次数时，服务不会再做。
                if waited >= 30 {
                    crate::ipc::notify_server_to_check_hwcodec().ok();
                }
                // 500 ms: the service can be busy starting up, and this thread can wait.
                // 500 毫秒：服务可能正忙着启动，而这个线程等得起。
                if get_hwcodec_config_from_server(500).is_ok() {
                    return;
                }
            }
            // Not what a computer without a usable GPU looks like: there the check succeeds, and
            // its result names only the software decoders. No result at all means that the check
            // crashed, hung or could not hand its result over (doc 89h §6); the log of the service
            // says which. A session that starts later asks once more.
            // 这不是“没有可用显卡”的表现：那种电脑检测也会成功，结果里只有软件解码器。完全没有结果，说明检测
            // 崩溃、卡住或交不出结果，具体看服务的日志。以后新开的会话还会再问一次。
            log::warn!(
                "the service has no result of its hwcodec check after {waited} s (see its log); decoding stays on software codecs"
            );
        });
    });
}

/// The pauses between two attempts to get the hwcodec config from the service.
/// The service checks up to four times, up to 30 s each (`scrap::qrd_hwcodec_check`), and the
/// polling has to outlast all of them by at least 10 s, or a result that comes late is missed.
/// Bounded as well: a service whose check never succeeds must not be polled without end.
///
/// 两次向服务要硬件编解码检测结果之间的间隔。服务最多检测四次，每次最多 30 秒，轮询必须比它们加起来至少多 10 秒，
/// 否则来得晚的结果就错过了；同时有上限：检测总不成功时，不能没完没了地问。
#[cfg(any(feature = "hwcodec", test))]
fn qrd_hwcodec_retry_schedule(wait_sec: u64) -> Vec<u64> {
    // wait_sec is the caller's own head start (the server path passes 0, the UI 3).
    // wait_sec 是调用方自己先等的秒数（服务端路径传 0，界面传 3）。
    vec![wait_sec, 3, 3, 6, 9, 15, 15, 30, 30, 30, 15]
}

/// The check process (`CHECK_ARG`): checks `scope` and hands the result to the service. Exits
/// with `CHECK_NOT_SENT` when the check went well but the result could not be handed over, so
/// that the waiting process does not take it for a crash and narrow the next run.
///
/// 检测进程（`CHECK_ARG`）：检测 `scope` 并把结果交给服务。检测正常、结果却交不出去时以
/// `CHECK_NOT_SENT` 退出，让等着的进程不把它当成崩溃而缩小下一次的范围。
#[cfg(feature = "hwcodec")]
#[tokio::main(flavor = "current_thread")]
pub async fn hwcodec_process(scope: Option<String>) {
    use scrap::qrd_hwcodec_check::{CheckScope, CHECK_NOT_SENT};
    hbb_common::platform::CRASH_KEEPS_HWCODEC.store(true, std::sync::atomic::Ordering::Relaxed);
    let scope = CheckScope::from_arg(scope.as_deref());
    let s = scrap::hwcodec::check_available_hwcodec_in(scope);
    for _ in 0..5 {
        match crate::ipc::connect(1000, "").await {
            Ok(mut conn) => {
                match conn
                    .send(&crate::ipc::Data::HwCodecConfig(Some(s.clone())))
                    .await
                {
                    Ok(()) => {
                        log::info!("send ok");
                        return;
                    }
                    Err(e) => {
                        log::error!("send failed: {e:?}");
                    }
                }
            }
            Err(e) => {
                log::error!("connect failed: {e:?}");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    // So that the process that waits knows: the check went well, only the result was lost.
    // 让等着的进程知道：检测本身没问题，只是结果没交出去。
    std::process::exit(CHECK_NOT_SENT);
}

#[tokio::main(flavor = "current_thread")]
pub async fn get_wayland_screencast_restore_token(key: String) -> ResultType<String> {
    let v = handle_wayland_screencast_restore_token(key, "get".to_owned()).await?;
    Ok(v.unwrap_or_default())
}

#[tokio::main(flavor = "current_thread")]
pub async fn clear_wayland_screencast_restore_token(key: String) -> ResultType<bool> {
    if let Some(v) = handle_wayland_screencast_restore_token(key, "clear".to_owned()).await? {
        return Ok(v.is_empty());
    }
    return Ok(false);
}

#[cfg(all(
    feature = "flutter",
    not(any(target_os = "android", target_os = "ios"))
))]
#[tokio::main(flavor = "current_thread")]
pub async fn update_controlling_session_count(count: usize) -> ResultType<()> {
    let mut c = connect(1000, "").await?;
    c.send(&Data::ControllingSessionCount(count)).await?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
pub async fn get_terminal_session_count() -> ResultType<usize> {
    let timeout_ms = 1_000;
    let effective_uid = unsafe { hbb_common::libc::geteuid() as u32 };
    let candidate_uids = terminal_count_candidate_uids(effective_uid);
    let mut last_err: Option<anyhow::Error> = None;
    for candidate_uid in candidate_uids {
        let socket_path = Config::ipc_path_for_uid(candidate_uid, "");
        let connect_result = timeout(timeout_ms, Endpoint::connect(&socket_path))
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "Timeout connecting to terminal ipc at {}: {}",
                    socket_path,
                    err
                )
            });
        let connection = match connect_result {
            Ok(Ok(connection)) => connection,
            Ok(Err(err)) => {
                last_err = Some(anyhow::anyhow!(
                    "Failed to connect to terminal ipc at {}: {}",
                    socket_path,
                    err
                ));
                continue;
            }
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        };
        let mut ipc_conn = ConnectionTmpl::new(connection);
        if let Err(err) = ipc_conn.send(&Data::TerminalSessionCount(0)).await {
            last_err = Some(anyhow::anyhow!(
                "Failed to request terminal session count via ipc at {}: {}",
                socket_path,
                err
            ));
            continue;
        }
        match ipc_conn.next_timeout(timeout_ms).await {
            Ok(Some(Data::TerminalSessionCount(session_count))) => {
                return Ok(session_count);
            }
            Ok(None) => {
                last_err = Some(anyhow::anyhow!(
                    "Invalid response when requesting terminal session count via ipc at {}",
                    socket_path
                ));
            }
            Ok(other) => {
                last_err = Some(anyhow::anyhow!(
                    "Unexpected response when requesting terminal session count via ipc at {}: {:?}",
                    socket_path,
                    other.map(|v| std::mem::discriminant(&v))
                ));
            }
            Err(err) => {
                last_err = Some(anyhow::anyhow!(
                    "Failed to read terminal session count via ipc at {}: {}",
                    socket_path,
                    err
                ));
            }
        }
    }
    if let Some(err) = last_err {
        Err(err.into())
    } else {
        Ok(0)
    }
}

async fn handle_wayland_screencast_restore_token(
    key: String,
    value: String,
) -> ResultType<Option<String>> {
    let ms_timeout = 1_000;
    let mut c = connect(ms_timeout, "").await?;
    c.send(&Data::WaylandScreencastRestoreToken((key, value)))
        .await?;
    if let Some(Data::WaylandScreencastRestoreToken((_key, v))) = c.next_timeout(ms_timeout).await?
    {
        return Ok(Some(v));
    }
    return Ok(None);
}

#[tokio::main(flavor = "current_thread")]
pub async fn set_install_option(k: String, v: String) -> ResultType<()> {
    if let Ok(mut c) = connect(1000, "").await {
        c.send(&&Data::InstallOption(Some((k, v)))).await?;
        // do not put below before connect, because we need to check should_exit
        c.next_timeout(1000).await.ok();
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    /// A result of the last run the service may make must still be fetched.
    /// 服务最后一次检测才得到的结果，也要能取到。
    #[test]
    fn qrd_hwcodec_polling_outlasts_the_service_check() {
        for wait in [0u64, 3] {
            let schedule = qrd_hwcodec_retry_schedule(wait);
            let total: u64 = 1 + schedule.iter().sum::<u64>();
            let longest = scrap::qrd_hwcodec_check::longest_check_secs();
            assert!(
                total >= longest + 10,
                "polling gives up after {total} s but the checks may take {longest} s: {schedule:?}"
            );
            assert!(total <= 165, "polling drags on for {total} s: {schedule:?}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn qrd_power_every_server_has_to_say() {
        use QrdSessions::*;
        assert_eq!(qrd_total_sessions(&[], Nobody), Some(0));
        assert_eq!(qrd_total_sessions(&[Number(0), Number(2)], Nobody), Some(2));
        assert_eq!(qrd_total_sessions(&[Number(1)], Number(1)), Some(2));
        assert_eq!(qrd_total_sessions(&[], Unknown), None);
        assert_eq!(qrd_total_sessions(&[Number(0), Unknown], Nobody), None);
        // It runs, so silence at its socket is not "no sessions".
        assert_eq!(qrd_total_sessions(&[Nobody], Nobody), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn qrd_power_servers_to_ask() {
        let ours = std::path::Path::new("/usr/share/qrdesk/qrdesk");
        let uids = |list: &[(&str, Option<u32>)]| {
            let list = list.iter().map(|(exe, uid)| {
                let exe = (!exe.is_empty()).then(|| std::path::PathBuf::from(exe));
                (exe, *uid)
            });
            qrd_server_uids(list, ours).map(|uids| uids.into_iter().collect::<Vec<_>>())
        };
        let me = "/usr/share/qrdesk/qrdesk";
        assert_eq!(uids(&[]), Some(vec![]));
        assert_eq!(
            uids(&[(me, Some(1000)), (me, Some(0)), (me, Some(1000))]),
            Some(vec![0, 1000])
        );
        // Another program, there or gone.
        assert_eq!(
            uids(&[("/opt/x", Some(1)), ("/opt/x (deleted)", None)]),
            Some(vec![])
        );
        // Replaced by an upgrade, whoever runs it; not readable; no user.
        let old = "/usr/share/qrdesk/qrdesk (deleted)";
        assert_eq!(uids(&[(me, Some(1000)), (old, Some(1001))]), None);
        assert_eq!(uids(&[("", Some(1001))]), None);
        assert_eq!(uids(&[(me, None)]), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn qrd_power_only_this_program_of_that_user_is_believed() {
        assert!(qrd_may_believe(1000, Some(1000), &Ok(())));
        assert!(!qrd_may_believe(1000, Some(1001), &Ok(())));
        assert!(!qrd_may_believe(1000, None, &Ok(())));
        let other = Err(hbb_common::anyhow::anyhow!("another program"));
        assert!(!qrd_may_believe(1000, Some(1000), &other));
    }

    /// With real sockets of this test alone: none, one left behind, one that is not reachable.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn qrd_power_nobody_listens_only_when_that_is_certain() {
        // Short: the path of a socket has a limit.
        let path = std::path::PathBuf::from(format!("/tmp/qrd-t{}", std::process::id()));
        let connect = || async {
            let r = connect_with_path(1000, path.to_str().unwrap()).await;
            r.map(|_| ()).unwrap_err()
        };
        assert!(qrd_nobody_listens(&connect().await));
        // Bound but never listened on. One that did listen may still do so after it was dropped
        // here: a program that another test starts just then holds a copy until its `exec`.
        // 只绑定、从不监听。曾经监听过的套接字在这里关闭后仍可能有效：别的测试此刻启动的程序，在 `exec`
        // 之前持有一份副本。
        let left = hbb_common::tokio::net::UnixSocket::new_stream().unwrap();
        left.bind(&path).unwrap();
        assert!(qrd_nobody_listens(&connect().await));
        // Such a copy that still listens is somebody who does not answer, never "nobody".
        let silent = left.listen(1).unwrap();
        assert!(connect_with_path(1000, path.to_str().unwrap())
            .await
            .is_ok());
        drop(silent);
        std::fs::remove_file(&path).unwrap();
        let late = timeout(1, std::future::pending::<()>()).await.unwrap_err();
        assert!(!qrd_nobody_listens(&late.into()));
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(!qrd_nobody_listens(&denied.into()));
    }

    /// Doc 72 §7.3: only a number that was really given counts; no answer is not "no session".
    ///
    /// 只有对方真正给出的数目才算；没有应答不等于没有会话。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn qrd_power_sessions_are_what_the_server_says() {
        async fn ask(answer: Option<&'static str>) -> Option<usize> {
            let (a, b) = hbb_common::tokio::io::duplex(4096);
            let (mut a, mut b) = (ConnectionTmpl::new(a), ConnectionTmpl::new(b));
            let server = async move {
                // It is a question, and changes nothing.
                assert!(matches!(
                    b.next().await.unwrap(),
                    Some(Data::QrdPowerSwitch(None))
                ));
                if let Some(answer) = answer {
                    b.send_raw(Bytes::from_static(answer.as_bytes()))
                        .await
                        .unwrap();
                }
            };
            hbb_common::tokio::join!(qrd_ask_sessions(&mut a), server).0
        }
        let state =
            r#"{"t":"QrdPowerState","c":{"on":false,"supported":true,"error":"","sessions":2}}"#;
        assert_eq!(ask(Some(state)).await, Some(2));
        // An older program does not say.
        let old = r#"{"t":"QrdPowerState","c":{"on":false,"supported":true,"error":""}}"#;
        assert_eq!(ask(Some(old)).await, None);
        assert_eq!(ask(Some("{}")).await, None);
        assert_eq!(ask(None).await, None);
    }

    /// Only the process that made a listener may remove its files.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn qrd_listener_files_of_another_process_stay() {
        let postfix = "_qrd_test_owner";
        let sock = std::path::PathBuf::from(Config::ipc_path(postfix));
        let pid = std::path::PathBuf::from(ipc_fs::get_pid_file(postfix));
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        std::fs::write(&sock, "").unwrap();
        std::fs::write(&pid, "1").unwrap();
        qrd_remove_listener(postfix);
        assert!(sock.exists() && pid.exists());
        std::fs::write(&pid, std::process::id().to_string()).unwrap();
        qrd_remove_listener(postfix);
        assert!(!sock.exists() && !pid.exists());
    }

    #[test]
    fn verify_ffi_enum_data_size() {
        println!("{}", std::mem::size_of::<Data>());
        // Upstream keeps this at 120. `Data::Login` carries two more Strings
        // here (auth_kind, peer_device_name, stage E), which makes it 168 on
        // 64-bit targets; the bound still catches any further growth.
        assert!(std::mem::size_of::<Data>() <= 168);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_service_ipc_path_is_shared_across_uids() {
        assert_eq!(
            Config::ipc_path_for_uid(0, crate::POSTFIX_SERVICE),
            Config::ipc_path_for_uid(501, crate::POSTFIX_SERVICE)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_ipc_path_differs_by_uid_for_cm() {
        let effective_uid = unsafe { hbb_common::libc::geteuid() as u32 };
        let other_uid = effective_uid.saturating_add(1);
        let postfix = "_cm";

        // Default connect path targets the current effective uid.
        assert_eq!(
            Config::ipc_path(postfix),
            Config::ipc_path_for_uid(effective_uid, postfix)
        );
        // A different uid yields a different socket path - this is the root cause of the
        // cross-user regression when root spawns a user process but still connects as uid 0.
        assert_ne!(
            Config::ipc_path(postfix),
            Config::ipc_path_for_uid(other_uid, postfix)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_select_server_uid_uses_active_uid_when_no_server_found() {
        assert_eq!(
            select_server_uid_for_user_main_ipc(&[], Some(501), false).unwrap(),
            501
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_select_server_uid_uses_single_server_uid() {
        assert_eq!(
            select_server_uid_for_user_main_ipc(&[501], None, false).unwrap(),
            501
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_select_server_uid_prefers_active_uid_with_multiple_servers() {
        assert_eq!(
            select_server_uid_for_user_main_ipc(&[0, 501], Some(501), false).unwrap(),
            501
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_select_server_uid_prefers_root_on_wayland_login_screen() {
        assert_eq!(
            select_server_uid_for_user_main_ipc(&[0, 501], Some(501), true).unwrap(),
            0
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_select_server_uid_fails_when_multiple_servers_are_ambiguous() {
        assert!(select_server_uid_for_user_main_ipc(&[501, 502], None, false).is_err());
    }
}

/// QRDesk doc 53: who may use the session broker's socket: this program
/// (same executable), as root (the login window's agent) or as the console
/// user (a desktop agent; `qrd_broker` checks the check-in against the uid).
/// Returns the peer's uid.
///
/// 谁能使用会话代理的套接字：必须是本程序（同一个可执行文件），并且是 root（登录界面的代理进
/// 程）或控制台用户（桌面的代理进程，`qrd_broker` 会再用 uid 核对它的登记）。返回对方的 uid；有
/// 任何疑问都拒绝。
#[cfg(target_os = "macos")]
pub(crate) fn qrd_authorize_broker_peer(conn: &Connection) -> Option<u32> {
    let uid = conn.peer_uid()?;
    let console = crate::platform::macos::qrd_console_uid();
    if uid != 0 && Some(uid) != console {
        log::warn!("session broker: refused a peer of uid {uid} (console {console:?})");
        return None;
    }
    if let Err(e) =
        ipc_auth::ensure_peer_executable_matches_current_by_pid_opt(conn.peer_pid(), "_broker")
    {
        log::warn!("session broker: refused a peer of uid {uid}: {e}");
        return None;
    }
    Some(uid)
}
