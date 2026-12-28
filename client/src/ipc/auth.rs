//! Peer authorization for the local IPC channels (LOCAL FORK).
//!
//! Upstream's IPC sockets are reachable by anything running on the box: whoever
//! connects to `<app>_service` can drive the daemon, which runs as root on macOS
//! and LocalSystem on Windows. This module is the gate in front of them. Every
//! check here answers one of two questions:
//!
//!   * **Who is the peer?** `peer_uid_from_fd` / `peer_pid_from_fd` read the
//!     credentials off the socket itself (`SO_PEERCRED` on Linux, `getpeereid` and
//!     `LOCAL_PEERPID` on macOS) rather than trusting anything the peer says. For
//!     the service-scoped channels that uid must be root or the user holding the
//!     graphical session (on macOS the owner of `/dev/console`), so a second
//!     logged-in or SSH user cannot reach its daemon. On Windows the
//!     `_portable_service` listener is narrowed at creation time with an SDDL ACL
//!     (`portable_service_listener_security_attributes`), and the main channel
//!     checks the login session of the peer.
//!
//!   * **Is the peer our own binary?** `ensure_peer_executable_matches_current_by_pid`
//!     resolves the peer's executable by pid and requires it to be the *same file*
//!     as ours (canonicalised, so symlinks and `/private` prefixes do not fool it).
//!
//! Two deliberate exceptions exist, both kept as narrow as the deployment allows:
//!
//!   * macOS, `_service` and `_broker` only: the listener is the `service` binary inside the app
//!     bundle while the connecting GUI is the app executable, so the two differ by
//!     name. `macos_service_ipc_allows_gui_and_service_binaries` accepts that pair
//!     **only** when both live in the same directory and both names are one of the
//!     two expected ones.
//!   * Windows, `_portable_service` only, and only in the non-flutter build: the
//!     logon helper is a separate executable, accepted only when it canonicalises
//!     to the path `portable_service_logon_helper_paths()` reports *and* its
//!     SHA-256 is identical to the running executable's — the helper is a copy of
//!     the same exe, so anything else at that path is rejected
//!     (`portable_service_helper_is_trusted`).
//!
//! A rejection must stay cheap to log: a peer that retries in a loop would
//! otherwise fill the log, so `RefusalLog` collapses repeats.
//!
//! **When editing, keep the default deny.** Every helper here returns `false` /
//! `Err` on anything it cannot positively verify — an unreadable `/proc` entry, a
//! missing parent directory, a pid that has already exited. That is why the
//! failure paths look repetitive; they are the safe side, not oversight.
//!
//! 本机 IPC 通道的对端核对（LOCAL FORK）。
//!
//! 上游的 IPC 套接字本机任何程序都能连，连上 `<app>_service` 就能指挥 macOS 上的 root 或
//! Windows 上的 LocalSystem 守护进程；本模块就是挡在前面的关口。每项检查只回答两个问题：
//!
//!   * **对方是谁**：从套接字本身读取凭据（Linux 用 `SO_PEERCRED`，macOS 用 `getpeereid` /
//!     `LOCAL_PEERPID`），不听对方自报。服务类通道要求 uid 为 root 或正在使用图形会话的用户。
//!     Windows 的 `_portable_service` 在创建监听时用 SDDL 收窄权限，主通道则核对对方所在的登录
//!     会话。
//!
//!   * **对方是不是我们自己的程序**：按 pid 取得对方的可执行文件，必须与本程序是同一个文件。
//!
//! 有意保留的例外有两个，都已收到最窄：macOS 的 `_service` 和 `_broker` 上，应用包内同一目录的
//! 主程序与 `service` 互认；Windows 非 flutter 版的 `_portable_service` 上，路径和 SHA-256 都相
//! 符的登录辅助程序。另外，Windows `_portable_service` 在读不到对方身份时只记日志，由管道权限和
//! 一次性令牌把关。
//!
//! 被拒绝的连接只限速记录日志，免得反复重试把日志写满。
//!
//! **修改时必须保持默认拒绝**：任何无法确认的情况都返回 `false` / `Err`。

use crate::ipc::{Connection, ConnectionTmpl};
#[cfg(all(windows, not(feature = "flutter")))]
use hbb_common::sha2::{Digest, Sha256};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use hbb_common::{anyhow, bail, log, ResultType};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use hbb_common::{
    libc,
    tokio::io::{AsyncRead, AsyncWrite},
};
#[cfg(windows)]
use parity_tokio_ipc::SecurityAttributes;
#[cfg(windows)]
use std::io;
#[cfg(all(windows, not(feature = "flutter")))]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::os::unix::fs::MetadataExt;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::io::RawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
#[cfg(windows)]
use windows::Win32::{
    Foundation::HANDLE,
    System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
    },
};

#[cfg(windows)]
/// Whether this pipe is created with an ACL that lets Everyone create/open it on Windows (the main
/// channel `""` and service-scoped postfixes). `_portable_service` and `_mcp` are excluded in the
/// caller and get a tighter DACL instead. On a pipe with this permissive ACL the pipe ACL is not the
/// access control: the caller must run the `authorize_*` peer user/session and executable checks
/// after `accept`.
///
/// Windows 上该通道是否用允许 Everyone 创建/打开的 ACL 建管道（主通道 `""` 与 `_service` 等服务类后缀；
/// `_portable_service` 与 `_mcp` 由调用处另行排除，走更严的 DACL）。在这类宽松 ACL 的管道上，真正的访问控制
/// 不在管道 ACL，调用者必须在 `accept` 后执行 `authorize_*` 的对端用户/会话与可执行文件核对，不能省略。
#[inline]
pub(crate) fn should_allow_everyone_create_on_windows(postfix: &str) -> bool {
    postfix.is_empty() || hbb_common::config::is_service_ipc_postfix(postfix)
}

/// Only SYSTEM and the current user may open the pipe. The caller must not listen without it.
///
/// 只有 SYSTEM 和当前用户能打开这个管道。取不到时调用者不得开始监听。
#[cfg(windows)]
#[inline]
pub(crate) fn portable_service_listener_security_attributes() -> io::Result<SecurityAttributes> {
    let user_sid = crate::platform::windows::current_process_user_sid_string().map_err(|err| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("failed to resolve current process SID: {}", err),
        )
    })?;
    debug_assert!(
        user_sid.starts_with("S-1-")
            && user_sid
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'-'),
        "current_process_user_sid_string returned a non-SDDL SID: {}",
        user_sid
    );
    // SDDL:
    // - `D:P`                => protected DACL (no inherited ACEs)
    // - `(A;;GA;;;SY)`       => allow GENERIC_ALL to LocalSystem
    // - `(A;;GA;;;{user_sid})` => allow GENERIC_ALL to current process user SID
    // References:
    // - Security Descriptor String Format: https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format
    // - ACE strings in SDDL: https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})");
    SecurityAttributes::from_sddl(&sddl).map_err(|err| {
        io::Error::new(
            io::ErrorKind::Other,
            format!(
                "failed to build portable service listener security attributes from SDDL '{}': {}",
                sddl, err
            ),
        )
    })
}

/// Accepts the app executable and `service` for each other, only from the same folder and under
/// exactly these names.
///
/// 让主程序与 `service` 互认，仅限同一目录下且名字正是这两个。
#[cfg(target_os = "macos")]
#[inline]
fn macos_service_ipc_allows_gui_and_service_binaries(
    peer_exe: &Path,
    current_exe: &Path,
    postfix: &str,
) -> bool {
    // `_broker` (doc 53): the session broker runs in the `service` binary and
    // the per-session agents (`--server`) connect from the app executable.
    if postfix != crate::POSTFIX_SERVICE && postfix != crate::qrd_broker::IPC_POSTFIX {
        return false;
    }
    let Some(peer_dir) = peer_exe.parent() else {
        return false;
    };
    let Some(current_dir) = current_exe.parent() else {
        return false;
    };
    if !executable_paths_match(peer_dir, current_dir) {
        return false;
    }

    // On installed macOS builds, `_service` is listened by the `service` binary while the GUI
    // process connects from the app executable within the same app bundle.
    let gui_exe_name = std::ffi::OsString::from(crate::get_app_name());
    let gui_exe = gui_exe_name.as_os_str();
    let service_exe = std::ffi::OsStr::new("service");
    let allowed_exe = [Some(gui_exe), Some(service_exe)];
    let peer_name = peer_exe.file_name();
    let current_name = current_exe.file_name();
    allowed_exe
        .iter()
        .any(|name| os_str_eq_ignore_ascii_case(peer_name, *name))
        && allowed_exe
            .iter()
            .any(|name| os_str_eq_ignore_ascii_case(current_name, *name))
}

#[cfg(target_os = "windows")]
#[inline]
fn windows_portable_service_ipc_allows_logon_helper_executable(
    _peer_exe: &Path,
    postfix: &str,
) -> bool {
    if postfix != "_portable_service" {
        return false;
    }
    #[cfg(feature = "flutter")]
    {
        false
    }
    #[cfg(not(feature = "flutter"))]
    {
        let Some((_, expected)) = crate::platform::windows::portable_service_logon_helper_paths()
        else {
            return false;
        };
        let Ok(expected) = fs::canonicalize(expected) else {
            return false;
        };
        let Ok(current_exe) = current_exe_canonical_path() else {
            return false;
        };
        portable_service_helper_is_trusted(_peer_exe, &expected, &current_exe)
    }
}

/// SYSTEM, or a process of the expected session; an unknown session on either side means no.
///
/// 只允许 SYSTEM 或指定会话内的进程；任一方会话未知都判“否”。
#[cfg(windows)]
#[inline]
pub(crate) fn is_allowed_windows_session_scoped_peer(
    client_is_system: bool,
    client_session_id: Option<u32>,
    expected_session_id: Option<u32>,
) -> bool {
    client_is_system
        || matches!(
            (client_session_id, expected_session_id),
            (Some(client), Some(expected)) if client == expected
        )
}

/// SYSTEM only; an unknown identity is refused.
///
/// 只允许 SYSTEM；身份不明则拒绝。
#[cfg(windows)]
#[inline]
fn is_allowed_windows_portable_service_peer(
    client_is_system: Option<bool>,
    _client_session_id: Option<u32>,
    _expected_session_id: Option<u32>,
) -> bool {
    // Portable-service listener DACL includes SYSTEM and current-process SID.
    // In the portable-service path, current process is expected to run as SYSTEM,
    // and the higher-layer peer policy stays SYSTEM-only.
    matches!(client_is_system, Some(true))
}

/// Root or the user of the graphical session. No session user known means root only.
///
/// 只允许 root 或图形会话的用户；不知道会话用户时只允许 root。
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[inline]
pub(crate) fn is_allowed_service_peer_uid(peer_uid: u32, active_uid: Option<u32>) -> bool {
    // Root is allowed at the UID gate because the service side may run as root.
    // Callers still enforce executable matching before accepting service-scoped peers.
    peer_uid == 0 || active_uid.is_some_and(|uid| uid == peer_uid)
}

#[cfg(target_os = "macos")]
#[inline]
fn console_owner_uid() -> Option<u32> {
    fs::metadata("/dev/console")
        .ok()
        .map(|metadata| metadata.uid())
}

#[cfg(target_os = "macos")]
#[inline]
fn active_uid_strict() -> Option<u32> {
    // Prefer the filesystem metadata over parsing external command output.
    console_owner_uid()
}

#[cfg(target_os = "linux")]
#[inline]
fn active_uid_strict() -> Option<u32> {
    let reported_uid_raw = crate::platform::linux::get_active_userid();
    let trimmed = reported_uid_raw.trim();
    if let Ok(uid) = trimmed.parse::<u32>() {
        return Some(uid);
    }
    if trimmed.is_empty() {
        log::debug!("Failed to resolve active user uid on linux: active uid is empty");
    } else {
        log::warn!("Failed to parse active user uid on linux: '{}'", trimmed);
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
pub(crate) fn active_uid() -> Option<u32> {
    active_uid_strict()
}

/// The active session uid read ONLY from the service-loop cache, never from a fresh (blocking) seat0
/// lookup. `None` on a cache miss. For hot, latency-sensitive, fail-closed re-auth on an async runtime
/// thread (the `_drm` per-frame re-auth), where a blocking `loginctl` per frame would stall the stream.
// Gated with the feature, not just the OS: the `_drm` per-frame re-auth is its only caller, so a
// drm-off Linux build would carry it as dead code and warn about it.
#[cfg(all(target_os = "linux", feature = "drm"))]
#[inline]
pub(crate) fn active_uid_cached() -> Option<u32> {
    crate::platform::linux::get_active_userid_cached()
}

/// Whether the far end of a `_service` connection is the root service. Credentials that cannot
/// be read count as "no".
///
/// `_service` 连接的对端是否为 root 服务；读不到凭据按“不是”处理。
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
pub(super) fn is_root_service_uid(peer_uid: Option<u32>) -> bool {
    peer_uid == Some(0)
}

/// The peer's uid as the kernel reports it, not as the peer claims.
///
/// 由内核报告的对端 uid，不采信对端自称。
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
pub(crate) fn peer_uid_from_fd(fd: RawFd) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        return peer_cred_from_fd(fd).map(|cred| cred.uid as u32);
    }
    #[cfg(target_os = "macos")]
    {
        let mut uid = 0;
        let mut gid = 0;
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0 {
            Some(uid as u32)
        } else {
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn peer_pid_from_fd(fd: RawFd) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        return peer_cred_from_fd(fd).and_then(|cred| (cred.pid > 0).then_some(cred.pid as u32));
    }
    #[cfg(target_os = "macos")]
    {
        let mut pid = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as _;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                &mut pid as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 && pid > 0 {
            Some(pid as _)
        } else {
            None
        }
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn peer_cred_from_fd(fd: RawFd) -> Option<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as _;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(cred)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[inline]
fn current_exe_canonical_path() -> ResultType<PathBuf> {
    let current = std::env::current_exe()
        .map_err(|err| anyhow::anyhow!("Failed to resolve current executable path: {}", err))?;
    fs::canonicalize(&current).map_err(|err| {
        anyhow::anyhow!(
            "Failed to canonicalize current executable path '{}': {}",
            current.display(),
            err
        )
        .into()
    })
}

#[cfg(target_os = "linux")]
#[inline]
fn peer_exe_canonical_path_by_pid(peer_pid: u32) -> ResultType<PathBuf> {
    let proc_exe = PathBuf::from(format!("/proc/{peer_pid}/exe"));
    let peer_exe = fs::read_link(&proc_exe).map_err(|err| {
        anyhow::anyhow!(
            "Failed to read peer executable link '{}': {}",
            proc_exe.display(),
            err
        )
    })?;
    fs::canonicalize(&peer_exe).map_err(|err| {
        anyhow::anyhow!(
            "Failed to canonicalize peer executable path '{}': {}",
            peer_exe.display(),
            err
        )
        .into()
    })
}

#[cfg(target_os = "macos")]
#[inline]
fn peer_exe_canonical_path_by_pid(peer_pid: u32) -> ResultType<PathBuf> {
    const PROC_PIDPATH_BUF_SIZE: usize = libc::PROC_PIDPATHINFO_MAXSIZE as _;
    let mut buffer = vec![0u8; PROC_PIDPATH_BUF_SIZE];
    let length = unsafe {
        libc::proc_pidpath(
            peer_pid as _,
            buffer.as_mut_ptr() as _,
            PROC_PIDPATH_BUF_SIZE as _,
        )
    };
    if length <= 0 {
        bail!("Failed to query peer process path from pid {}", peer_pid);
    }
    buffer.truncate(length as _);
    let path = PathBuf::from(String::from_utf8_lossy(&buffer).to_string());
    fs::canonicalize(&path).map_err(|err| {
        anyhow::anyhow!(
            "Failed to canonicalize peer executable path '{}': {}",
            path.display(),
            err
        )
        .into()
    })
}

#[cfg(target_os = "windows")]
#[inline]
fn peer_exe_canonical_path_by_pid(peer_pid: u32) -> ResultType<PathBuf> {
    let path = crate::platform::windows::get_process_executable_path(peer_pid)?;
    fs::canonicalize(&path).map_err(|err| {
        anyhow::anyhow!(
            "Failed to canonicalize peer executable path '{}': {}",
            path.display(),
            err
        )
        .into()
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[inline]
pub(crate) fn executable_paths_match(left: &Path, right: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        // Callers pass paths resolved through fs::canonicalize() first, so NT
        // namespace paths and 8.3 short names are expected to be resolved before
        // this check. Keep this normalization limited to remaining Win32 spelling
        // differences.
        fn normalize(path: &Path) -> String {
            let mut normalized = path.to_string_lossy().replace('/', "\\");
            if let Some(stripped) = normalized.strip_prefix(r"\\?\") {
                normalized = stripped.to_owned();
            }
            normalized.to_ascii_lowercase()
        }
        return normalize(left) == normalize(right);
    }
    #[cfg(target_os = "macos")]
    {
        return paths_refer_to_same_file(left, right);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        left == right
    }
}

#[cfg(target_os = "macos")]
#[inline]
fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    let (Ok(left), Ok(right)) = (fs::metadata(left), fs::metadata(right)) else {
        return false;
    };
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(target_os = "macos")]
#[inline]
fn os_str_eq_ignore_ascii_case(
    left: Option<&std::ffi::OsStr>,
    right: Option<&std::ffi::OsStr>,
) -> bool {
    let (Some(left), Some(right)) = (left, right) else {
        return false;
    };
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

#[cfg(all(windows, not(feature = "flutter")))]
#[inline]
fn file_sha256(path: &Path) -> ResultType<[u8; 32]> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8 * 1024];
    loop {
        let read_bytes = file.read(&mut buffer)?;
        if read_bytes == 0 {
            break;
        }
        hasher.update(&buffer[..read_bytes]);
    }
    Ok(hasher.finalize().into())
}

/// The helper must be at the expected path and have the same SHA-256 as this program.
///
/// 辅助程序必须在预期路径，且 SHA-256 与本程序相同。
#[cfg(all(windows, not(feature = "flutter")))]
#[inline]
fn portable_service_helper_is_trusted(
    peer_exe: &Path,
    expected_exe: &Path,
    current_exe: &Path,
) -> bool {
    if !executable_paths_match(peer_exe, expected_exe) {
        return false;
    }
    let peer_hash = match file_sha256(peer_exe) {
        Ok(hash) => hash,
        Err(err) => {
            log::warn!(
                "Failed to hash peer portable helper executable '{}': {}",
                peer_exe.display(),
                err
            );
            return false;
        }
    };
    let current_hash = match file_sha256(current_exe) {
        Ok(hash) => hash,
        Err(err) => {
            log::warn!(
                "Failed to hash current executable '{}' for portable helper trust check: {}",
                current_exe.display(),
                err
            );
            return false;
        }
    };
    peer_hash == current_hash
}

/// The peer must run the same file as this process, or one of the module's two exceptions. A
/// pid that has exited or cannot be read is a refusal.
///
/// 对方运行的必须与本进程是同一个文件，或属于模块说明中的两个例外。进程已退出或读不到时一律拒
/// 绝。
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[inline]
fn ensure_peer_executable_matches_current_by_pid(peer_pid: u32, postfix: &str) -> ResultType<()> {
    let peer_exe = peer_exe_canonical_path_by_pid(peer_pid)?;
    let current_exe = current_exe_canonical_path()?;
    if executable_paths_match(&peer_exe, &current_exe) {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if macos_service_ipc_allows_gui_and_service_binaries(&peer_exe, &current_exe, postfix) {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    if windows_portable_service_ipc_allows_logon_helper_executable(&peer_exe, postfix) {
        return Ok(());
    }
    bail!(
        "Peer executable path mismatch on ipc channel '{}': peer_pid={}, peer_exe='{}', current_exe='{}'",
        postfix,
        peer_pid,
        peer_exe.display(),
        current_exe.display()
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[inline]
pub(crate) fn ensure_peer_executable_matches_current_by_pid_opt(
    peer_pid: Option<u32>,
    postfix: &str,
) -> ResultType<()> {
    let peer_pid = peer_pid.ok_or_else(|| {
        anyhow::anyhow!("Failed to resolve peer pid on ipc channel '{}'", postfix)
    })?;
    ensure_peer_executable_matches_current_by_pid(peer_pid, postfix)
}

/// Linux: resolves the peer's pid from the socket fd itself (`SO_PEERCRED` via `peer_pid_from_fd`),
/// then requires its executable to be the same file as ours. If the pid cannot be read, `Err` is
/// returned (default deny) — a pid supplied by the peer is never accepted as a substitute.
///
/// Linux：从套接字 fd 本身读取对端 pid（经 `peer_pid_from_fd` 走 `SO_PEERCRED`），再核对它的可执行文件
/// 是否与本进程为同一文件。读不到 pid 时直接返回 `Err`（默认拒绝），绝不退而采用对端自报的 pid。
#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn ensure_peer_executable_matches_current_by_fd(
    fd: RawFd,
    postfix: &str,
) -> ResultType<()> {
    let peer_pid = peer_pid_from_fd(fd).ok_or_else(|| {
        anyhow::anyhow!("Failed to resolve peer pid on ipc channel '{}'", postfix)
    })?;
    ensure_peer_executable_matches_current_by_pid(peer_pid, postfix)
}

/// The pause after each line about the same source; the last one stays.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
const REFUSAL_LOG_PAUSES: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(60),
    Duration::from_secs(600),
    Duration::from_secs(3600),
];
/// After so long without any refusal, the next one is a new affair.
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
const REFUSAL_LOG_QUIET: Duration = Duration::from_secs(60);
/// More than any process has channels, twice: their names are our own, not the peer's.
///
/// 比任何进程的通道数的两倍还多：通道名由本程序决定，不是对方说的。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
const REFUSAL_LOGS: usize = 32;

/// Where a refused peer comes from, and what was expected: login sessions on Windows, users elsewhere.
/// Not its pid: the main window and the tray take turns, so every one would be a new source.
///
/// 被拒绝的对方来自哪里、应当是哪里：Windows 上是登录会话，其他系统上是用户。不含进程号：主窗口和托盘会交替出现，
/// 算进去就永远是“新来源”。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
type RefusalSource = (Option<u32>, Option<u32>);

/// Which refusals of one kind on one channel get a line. The first of an affair does at once, unless the
/// last line is less than 5 s old; whatever has none is counted in the next one. Who is refused has nothing
/// to do with it.
///
/// 同一个通道上同一种拒绝中，哪些要写日志。每次事件的第一个立即写，除非上一行还不到 5 秒；没有写的计入下一行。它不影响是否拒绝。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
#[derive(Default)]
struct RefusalLog {
    source: RefusalSource,
    last_refusal: Option<Instant>,
    last_line: Option<Instant>,
    /// Lines written about this source.
    lines: usize,
    suppressed: u64,
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
impl RefusalLog {
    /// Whether to write, and how many refusals had no line before this one.
    fn on_reject(&mut self, now: Instant, source: RefusalSource) -> Option<u64> {
        let last = self.last_refusal.replace(now);
        let quiet = last.map_or(true, |l| {
            now.saturating_duration_since(l) > REFUSAL_LOG_QUIET
        });
        if quiet || source != self.source {
            self.source = source;
            self.lines = 0;
        }
        let n = self
            .lines
            .saturating_sub(1)
            .min(REFUSAL_LOG_PAUSES.len() - 1);
        if self
            .last_line
            .is_some_and(|l| now.saturating_duration_since(l) < REFUSAL_LOG_PAUSES[n])
        {
            self.suppressed += 1;
            return None;
        }
        self.last_line = Some(now);
        self.lines += 1;
        Some(std::mem::take(&mut self.suppressed))
    }
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy, PartialEq)]
enum Refused {
    /// The peer's user or login session.
    User,
    /// The peer's program.
    Program,
}

/// A log for every kind of refusal on every channel, so that none hides another: an old window that tries
/// on and on must not leave a stranger on `_mcp`, say, without a line for an hour.
///
/// 每个通道上的每种拒绝各记各的，谁也不会把谁挤掉：旧窗口不停重试时，不能让连接别的通道（例如 `_mcp`）的外来程序一小时没有日志。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
struct RefusalLogs(Vec<(Refused, String, RefusalLog)>);

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
impl RefusalLogs {
    fn on_reject(
        &mut self,
        now: Instant,
        kind: Refused,
        postfix: &str,
        source: RefusalSource,
    ) -> Option<u64> {
        let logs = &mut self.0;
        let known = logs.iter().position(|l| l.0 == kind && l.1 == postfix);
        let i = known.unwrap_or_else(|| {
            if logs.len() >= REFUSAL_LOGS {
                // The one unused for longest.
                let oldest = (0..logs.len()).min_by_key(|i| logs[*i].2.last_refusal);
                logs.swap_remove(oldest.unwrap_or(0));
            }
            logs.push((kind, postfix.to_owned(), RefusalLog::default()));
            logs.len() - 1
        });
        logs[i].2.on_reject(now, source)
    }
}

/// `line` without its end, if this refusal gets one.
///
/// Only throttles logging; it never changes the allow/deny outcome. Refusals are bucketed by
/// `(kind, postfix)` (capped at `REFUSAL_LOGS`, evicting the least recently used): the first refusal in a
/// window is logged as a warning, later repeats are counted and reported as `suppressed N similar events`
/// on the next emitted line. `line` is only evaluated when a line is actually written.
///
/// 只对拒绝日志做限速，绝不改变放行/拒绝结果。按 `(kind, postfix)` 分桶（桶数上限 `REFUSAL_LOGS`，满了淘汰
/// 最久未命中的桶）：窗口内首次拒绝记一条 warn，后续重复拒绝只计数并在下一条输出时附带
/// `suppressed N similar events`。只有确实要输出日志时才执行 `line()` 构造字符串。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
fn log_refusal(kind: Refused, postfix: &str, source: RefusalSource, line: impl FnOnce() -> String) {
    static LOGS: Mutex<RefusalLogs> = Mutex::new(RefusalLogs(Vec::new()));
    let suppressed = LOGS.lock().unwrap_or_else(|e| e.into_inner()).on_reject(
        Instant::now(),
        kind,
        postfix,
        source,
    );
    match suppressed {
        Some(0) => log::warn!("{}", line()),
        Some(n) => log::warn!("{} (suppressed {n} similar events)", line()),
        None => {}
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn log_rejected_service_connection(postfix: &str, peer_uid: Option<u32>, active_uid: Option<u32>) {
    log_refusal(Refused::User, postfix, (peer_uid, active_uid), || {
        format!(
            "Rejected unauthorized connection on protected service-scoped IPC channel: postfix={}, peer_uid={:?}, active_uid={:?}",
            postfix, peer_uid, active_uid
        )
    });
}

#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn log_rejected_uinput_connection(
    postfix: &str,
    peer_uid: Option<u32>,
    active_uid: Option<u32>,
) {
    log_refusal(Refused::User, postfix, (peer_uid, active_uid), || {
        format!(
            "Rejected unauthorized connection on uinput ipc channel: postfix={}, peer_uid={:?}, active_uid={:?}",
            postfix, peer_uid, active_uid
        )
    });
}

#[cfg(windows)]
#[inline]
pub(crate) fn log_rejected_windows_ipc_connection(
    postfix: &str,
    peer_pid: Option<u32>,
    peer_session_id: Option<u32>,
    expected_session_id: Option<u32>,
    peer_is_system: Option<bool>,
    peer_is_elevated: Option<bool>,
) {
    log_refusal(
        Refused::User,
        postfix,
        (peer_session_id, expected_session_id),
        || {
            format!(
            "Rejected unauthorized connection on ipc channel: postfix={}, peer_pid={:?}, peer_session_id={:?}, expected_session_id={:?}, peer_is_system={:?}, peer_is_elevated={:?}",
            postfix, peer_pid, peer_session_id, expected_session_id, peer_is_system, peer_is_elevated
        )
        },
    );
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
fn log_other_program(
    postfix: &str,
    peer_pid: Option<u32>,
    source: RefusalSource,
    err: &anyhow::Error,
) {
    log_refusal(Refused::Program, postfix, source, || {
        format!(
            "Rejected unauthorized connection on ipc channel due to executable mismatch: postfix={postfix}, peer_pid={peer_pid:?}, err={err}"
        )
    });
}

/// The gate of the root service's channels: uid first, then the executable. Must be called
/// before reading anything from the peer.
///
/// root 服务各通道的关口：先核对 uid，再核对可执行文件。必须在读取对方任何数据之前调用。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn authorize_service_scoped_ipc_connection(stream: &Connection, postfix: &str) -> bool {
    let peer_pid = stream.peer_pid();
    let (authorized, peer_uid, active_uid) = stream.service_authorization_status();
    if !authorized {
        log_rejected_service_connection(postfix, peer_uid, active_uid);
        return false;
    }
    if let Err(err) = ensure_peer_executable_matches_current_by_pid_opt(peer_pid, postfix) {
        log_other_program(postfix, peer_pid, (peer_uid, active_uid), &err);
        return false;
    }
    true
}

/// For root when it connects to a user's `--server`: the listener must belong to that user and
/// be the installed app, not something else holding the socket name.
///
/// 供 root 连接某用户的 `--server` 时使用：监听者必须属于该用户，并且是已安装的本应用，而不是占
/// 用了套接字名字的别的程序。
#[cfg(target_os = "macos")]
pub(crate) fn authorize_user_server_process(
    peer_uid: Option<u32>,
    peer_pid: Option<u32>,
    expected_uid: u32,
) -> bool {
    if peer_uid != Some(expected_uid) {
        return false;
    }
    let Some(peer_pid) = peer_pid else {
        return false;
    };
    let Ok(peer_exe) = peer_exe_canonical_path_by_pid(peer_pid) else {
        return false;
    };
    let expected_path = PathBuf::from(format!(
        "/Applications/{}.app/Contents/MacOS/{}",
        crate::get_app_name(),
        crate::get_app_name()
    ));
    let Ok(expected_path) = fs::canonicalize(expected_path) else {
        return false;
    };
    paths_refer_to_same_file(&peer_exe, &expected_path)
}

/// The gate of the main channel on Windows, whose pipe anybody may open: the same login
/// session, SYSTEM or an elevated administrator, and the same executable.
///
/// Windows 主通道的关口（管道本身谁都能打开）：必须是同一登录会话、SYSTEM 或已提权的管理员，并
/// 且是同一个可执行文件。
#[cfg(windows)]
pub(crate) fn authorize_windows_main_ipc_connection(stream: &Connection, postfix: &str) -> bool {
    let (
        authorized,
        peer_pid,
        peer_session_id,
        server_session_id,
        peer_is_system,
        peer_is_elevated,
    ) = stream.server_authorization_status();
    if !authorized {
        log_rejected_windows_ipc_connection(
            postfix,
            peer_pid,
            peer_session_id,
            server_session_id,
            peer_is_system,
            peer_is_elevated,
        );
        return false;
    }
    if let Err(err) = ensure_peer_executable_matches_current_by_pid_opt(peer_pid, postfix) {
        let source = (peer_session_id, server_session_id);
        log_other_program(postfix, peer_pid, source, &err);
        return false;
    }
    true
}

/// `_mcp` (doc 38 B.2): only this program, run by this user in this login session. The pid,
/// or whether it is another build of it: Linux, after the package was upgraded.
///
/// `_mcp`：只允许本用户在本登录会话中运行的本程序。返回对方 pid；失败时的布尔值表示对方是否只是
/// 另一个版本的本程序（Linux 升级软件包之后）。
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn authorize_mcp(stream: &Connection) -> Result<u32, bool> {
    authorize_same_app(stream, crate::qrd_mcp::IPC_POSTFIX)
}

/// This program, run by this user in this login session; see `authorize_mcp`.
///
/// 只允许本用户在本登录会话中运行的本程序，见 `authorize_mcp`。
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn authorize_same_app(stream: &Connection, postfix: &str) -> Result<u32, bool> {
    let pid = stream.peer_pid();
    #[cfg(windows)]
    if !authorize_windows_main_ipc_connection(stream, postfix) {
        return Err(false);
    }
    #[cfg(not(windows))]
    {
        let uid = stream.peer_uid();
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        if uid != Some(unsafe { libc::geteuid() }) {
            log::warn!("ipc{postfix}: refused a connection of uid {uid:?}");
            return Err(false);
        }
        if let Err(e) = ensure_peer_executable_matches_current_by_pid_opt(pid, postfix) {
            log::warn!("ipc{postfix}: refused a connection: {e}");
            #[cfg(target_os = "linux")]
            {
                let gone = |p: u32| {
                    fs::read_link(format!("/proc/{p}/exe"))
                        .is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"))
                };
                return Err(pid.is_some_and(gone) || gone(std::process::id()));
            }
            #[cfg(not(target_os = "linux"))]
            return Err(false);
        }
    }
    pid.ok_or(false)
}

/// For changing the power switch and signing power requests (doc 72 §7): this program, run by
/// this user, or by root, which is how `--option` is used on macOS. On Linux a user's process
/// cannot read which program a process of root is, so root is refused here, and `--option`
/// writes the switch itself (`qrd_power::switch`).
///
/// 用于修改电源开关和给电源请求签名：只接受本用户运行的本程序，或者 root 运行的（macOS 上的 `--option`
/// 就是这样）。Linux 上普通用户的进程读不到 root 的进程是哪个程序，所以这里会拒绝 root，`--option` 改为
/// 自己写入开关（见 `qrd_power::switch`）。
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn authorize_power_switch(stream: &Connection) -> bool {
    #[cfg(not(windows))]
    if stream.peer_uid() == Some(0) {
        let r = ensure_peer_executable_matches_current_by_pid_opt(stream.peer_pid(), "");
        if let Err(e) = &r {
            log::warn!("ipc: a power message refused: {e}");
        }
        return r.is_ok();
    }
    authorize_same_app(stream, "").is_ok()
}

/// The other way round: that `--mcp` talks to this user's QRDesk, not to a program of another
/// user that took the name first.
///
/// 反方向的核对：确认 `--mcp` 连到的是本用户的 QRDesk，而不是别的用户抢先占了名字的程序。
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn authorize_mcp_server(
    conn: &super::ConnectionTmpl<super::ConnClient>,
) -> ResultType<()> {
    authorize_server_of_this_user(conn, crate::qrd_mcp::IPC_POSTFIX)
}

/// Whether the connection manager at the other end belongs to the user this process works for (doc 71
/// §6.6). On Windows its pipe has one name for the whole computer: after a switch of users the manager of
/// the one before may still answer, and another user may have made the pipe first. Elsewhere the socket
/// lies in a folder of the user.
///
/// 另一端的连接管理进程是否属于本进程服务的用户（文档 71 §6.6）。Windows 上它的管道全机同名：切换用户后，
/// 应答的可能还是前一个用户的进程，别的用户也可能抢先建立管道。其他系统的套接字在用户自己的目录里。
#[cfg(windows)]
pub(crate) fn authorize_connection_manager(
    conn: &super::ConnectionTmpl<super::ConnClient>,
) -> ResultType<()> {
    authorize_server_of_this_user(conn, "_cm")
}

#[cfg(windows)]
fn pipe_server_pid(conn: &super::ConnectionTmpl<super::ConnClient>) -> ResultType<u32> {
    let mut pid = 0u32;
    let pipe = HANDLE(conn.inner.get_ref().as_raw_handle());
    // SAFETY: `pipe` is the open handle owned by `conn`, which outlives the call; `pid` is
    // a valid u32 to write to.
    unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }?;
    Ok(pid)
}

/// The login session of the server at the other end, which the pipe itself knows. By its pid it takes the
/// right to query that process, which a program of normal privileges may lack for one of SYSTEM; that way
/// is left for when the first fails.
///
/// 另一端后台所在的登录会话，管道自己就知道。按进程号去查，需要对该进程的查询权限，普通权限的程序对 SYSTEM 的进程可能没有；
/// 只在第一种办法失败时才用。
#[cfg(windows)]
fn pipe_server_session(conn: &super::ConnectionTmpl<super::ConnClient>) -> Option<u32> {
    let mut session = 0u32;
    let pipe = HANDLE(conn.inner.get_ref().as_raw_handle());
    // SAFETY: `pipe` is the handle owned by `conn`, which outlives the call: it stays open even if the
    // server has closed its end. `session` is a valid u32 to write to.
    // SAFETY：`pipe` 归 `conn` 所有，`conn` 在调用期间一直存在：即使后台已关闭它那一端，句柄仍然有效。
    // `session` 是可写的 u32。
    match unsafe { GetNamedPipeServerSessionId(pipe, &mut session) } {
        Ok(()) => Some(session),
        Err(_) => pipe_server_pid(conn)
            .ok()
            .and_then(crate::platform::windows::get_session_id_of_process),
    }
}

/// Whether the server at the other end runs in another login session than this process (doc 89a A6). None:
/// not known, and off Windows, where every user has a channel of his own. Only for what the user is told.
///
/// 另一端的后台是否在别的登录会话里（文档 89a A6）。None 表示不知道；Windows 以外也是 None，那里每个用户各有通道。
/// 只用来决定向用户显示什么。
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub(crate) fn qrd_server_in_other_session(
    _conn: &super::ConnectionTmpl<super::ConnClient>,
) -> Option<bool> {
    #[cfg(windows)]
    return crate::qrd_ipc_wait::is_other_session(
        pipe_server_session(_conn),
        crate::platform::windows::get_current_process_session_id(),
    );
    #[cfg(not(windows))]
    None
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn authorize_server_of_this_user(
    conn: &super::ConnectionTmpl<super::ConnClient>,
    postfix: &str,
) -> ResultType<()> {
    #[cfg(not(windows))]
    let pid = {
        let uid = conn.peer_uid();
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        if uid != Some(unsafe { libc::geteuid() }) {
            bail!("it runs as uid {uid:?}");
        }
        conn.peer_pid()
    };
    #[cfg(windows)]
    let pid = {
        let pid = pipe_server_pid(conn)?;
        let session = crate::platform::windows::get_session_id_of_process(pid);
        if session.is_none()
            || session != crate::platform::windows::get_current_process_session_id()
        {
            bail!("it runs in login session {session:?}");
        }
        Some(pid)
    };
    ensure_peer_executable_matches_current_by_pid_opt(pid, postfix)
}

/// `true` does not finish the authorization: when the peer's identity cannot be read it only
/// means "go on to the token handshake", which the caller must still require.
///
/// 返回 `true` 并不代表授权完成：读不到对方身份时只表示“继续做令牌握手”，调用者仍必须要求握手通
/// 过。
#[cfg(windows)]
pub(crate) fn authorize_windows_portable_service_ipc_connection(
    stream: &Connection,
    postfix: &str,
) -> bool {
    // Portable service IPC policy:
    // - only SYSTEM peers are authorized by is_allowed_windows_portable_service_peer()
    // - expected_session_id is still collected for diagnostics and identity checks
    // - final privilege boundary is enforced by named-pipe ACL + one-time token handshake
    // - when peer identity is unavailable on some hosts, executable verification remains
    //   best-effort telemetry (not fail-closed) to avoid breaking valid SYSTEM bootstrap
    //   flows that cannot be fully introspected
    let expected_session_id = crate::platform::windows::get_current_process_session_id();
    let (authorized, peer_pid, peer_session_id, peer_is_system) =
        stream.portable_service_authorization_status_for_session(expected_session_id);
    if !authorized {
        // Session lookup may succeed while SYSTEM identity lookup fails, so only the
        // SYSTEM identity result determines whether peer identity is unavailable here.
        // Don't use `peer_pid.is_some() && peer_session_id.is_none() && peer_is_system.is_none();` here.
        let identity_unavailable = peer_pid.is_some() && peer_is_system.is_none();
        if identity_unavailable {
            // In portable-service startup, resolving SYSTEM peer identity may fail on some hosts.
            // `ProcessIdToSessionId` can still succeed while `OpenProcessToken(TOKEN_QUERY)` is
            // denied by the peer token DACL or missing privileges. Treat that partial identity
            // failure as unavailable and defer final authorization to pipe ACL + token handshake.
            if let Err(err) = ensure_peer_executable_matches_current_by_pid_opt(peer_pid, postfix) {
                log::warn!(
                    "Portable service ipc peer identity unavailable and executable verification failed; continue with ACL+token-gated flow: postfix={}, peer_pid={:?}, err={}",
                    postfix,
                    peer_pid,
                    err
                );
            } else {
                log::warn!(
                    "Portable service ipc peer identity unavailable; executable verification matched, continue with ACL+token-gated flow: postfix={}, peer_pid={:?}, expected_session_id={:?}",
                    postfix,
                    peer_pid,
                    expected_session_id
                );
            }
            return true;
        }
        log::warn!(
            "Rejected unauthorized connection on portable service ipc channel: postfix={}, peer_pid={:?}, peer_session_id={:?}, expected_session_id={:?}, peer_is_system={:?}",
            postfix,
            peer_pid,
            peer_session_id,
            expected_session_id,
            peer_is_system
        );
        return false;
    }
    true
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl<T> ConnectionTmpl<T>
where
    T: AsyncRead + AsyncWrite + std::marker::Unpin + std::os::unix::io::AsRawFd,
{
    pub(super) fn peer_uid(&self) -> Option<u32> {
        peer_uid_from_fd(self.inner.get_ref().as_raw_fd())
    }

    fn service_authorization_status(&self) -> (bool, Option<u32>, Option<u32>) {
        let peer_uid = self.peer_uid();
        // On Linux, `_service` can use the cached active UID from the service loop for
        // stable config sync. Uinput does a fresh active-UID lookup in its own authorizer.
        let active_uid = active_uid();
        let authorized = peer_uid.is_some_and(|uid| is_allowed_service_peer_uid(uid, active_uid));
        (authorized, peer_uid, active_uid)
    }

    pub(super) fn peer_pid(&self) -> Option<u32> {
        peer_pid_from_fd(self.inner.get_ref().as_raw_fd())
    }
}

#[cfg(windows)]
impl ConnectionTmpl<parity_tokio_ipc::Connection> {
    fn peer_pid(&self) -> Option<u32> {
        let pipe_handle = self.inner.get_ref().as_raw_handle();
        if pipe_handle.is_null() {
            return None;
        }
        let mut pid = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(HANDLE(pipe_handle), &mut pid as *mut u32) }
            .is_ok();
        if ok && pid != 0 {
            Some(pid)
        } else {
            None
        }
    }

    /// Main IPC: same-session peers, SYSTEM and elevated administrators. Service channels have
    /// their own, stricter check.
    ///
    /// 主 IPC 允许同会话进程、SYSTEM 和已提权的管理员；服务通道另有更严的检查。
    fn server_authorization_status(
        &self,
    ) -> (
        bool,
        Option<u32>,
        Option<u32>,
        Option<u32>,
        Option<bool>,
        Option<bool>,
    ) {
        let peer_pid = self.peer_pid();
        let server_session_id = crate::platform::windows::get_current_process_session_id();
        let peer_session_id =
            peer_pid.and_then(crate::platform::windows::get_session_id_of_process);
        let peer_is_system_result =
            peer_pid.map(crate::platform::windows::is_process_running_as_system);
        let peer_is_system = peer_is_system_result
            .as_ref()
            .and_then(|r| r.as_ref().ok().copied());
        let session_authorized = is_allowed_windows_session_scoped_peer(
            peer_is_system.unwrap_or(false),
            peer_session_id,
            server_session_id,
        );
        let peer_is_elevated_result = if session_authorized {
            None
        } else {
            peer_pid.map(|pid| crate::platform::windows::is_elevated(Some(pid)))
        };
        let peer_is_elevated = peer_is_elevated_result
            .as_ref()
            .and_then(|r| r.as_ref().ok().copied());
        if server_session_id.is_none()
            && !peer_is_system.unwrap_or(false)
            && !peer_is_elevated.unwrap_or(false)
        {
            // When the server session id cannot be determined, the session-id allow-path is
            // disabled and only privileged peers can be authorized.
            log::debug!(
                "IPC authorization: server session id unavailable; rejecting non-privileged peer, peer_pid={:?}, peer_session_id={:?}",
                peer_pid,
                peer_session_id
            );
        }
        // Main IPC trusts same-session peers, LocalSystem, and elevated administrators.
        // Service-scoped IPC channels keep their own stricter authorization paths.
        let authorized = session_authorized || peer_is_elevated.unwrap_or(false);
        if !authorized {
            if let (Some(pid), Some(Err(err))) = (peer_pid, peer_is_system_result.as_ref()) {
                log::debug!(
                    "Failed to determine whether peer process is SYSTEM, pid={}, err={}",
                    pid,
                    err
                );
            }
            if let (Some(pid), Some(Err(err))) = (peer_pid, peer_is_elevated_result.as_ref()) {
                log::debug!(
                    "Failed to determine whether peer process is elevated, pid={}, err={}",
                    pid,
                    err
                );
            }
        }
        (
            authorized,
            peer_pid,
            peer_session_id,
            server_session_id,
            peer_is_system,
            peer_is_elevated,
        )
    }

    pub(crate) fn service_authorization_status_for_session(
        &self,
        expected_active_session_id: Option<u32>,
    ) -> (bool, Option<u32>, Option<u32>, Option<bool>) {
        let peer_pid = self.peer_pid();
        let peer_session_id =
            peer_pid.and_then(crate::platform::windows::get_session_id_of_process);
        let peer_is_system_result =
            peer_pid.map(crate::platform::windows::is_process_running_as_system);
        let peer_is_system = peer_is_system_result
            .as_ref()
            .and_then(|r| r.as_ref().ok().copied());
        let authorized = is_allowed_windows_session_scoped_peer(
            peer_is_system.unwrap_or(false),
            peer_session_id,
            expected_active_session_id,
        );
        if !authorized {
            if let (Some(pid), Some(Err(err))) = (peer_pid, peer_is_system_result.as_ref()) {
                log::debug!(
                    "Failed to determine whether peer process is SYSTEM, pid={}, err={}",
                    pid,
                    err
                );
            }
        }
        (authorized, peer_pid, peer_session_id, peer_is_system)
    }

    pub(crate) fn portable_service_authorization_status_for_session(
        &self,
        expected_active_session_id: Option<u32>,
    ) -> (bool, Option<u32>, Option<u32>, Option<bool>) {
        // Portable-service policy:
        // only SYSTEM peers are allowed.
        let (_service_authorized, peer_pid, peer_session_id, peer_is_system) =
            self.service_authorization_status_for_session(expected_active_session_id);
        (
            is_allowed_windows_portable_service_peer(
                peer_is_system,
                peer_session_id,
                expected_active_session_id,
            ),
            peer_pid,
            peer_session_id,
            peer_is_system,
        )
    }
}

#[cfg(all(
    test,
    any(target_os = "windows", target_os = "linux", target_os = "macos")
))]
mod tests {
    use super::{RefusalLog, RefusalLogs, RefusalSource, Refused};
    #[cfg(windows)]
    use hbb_common::tokio;
    use std::time::{Duration, Instant};

    const ELSEWHERE: RefusalSource = (Some(1), Some(2));

    /// At which of these seconds there is a line, and how many each says were left out.
    fn lines(
        log: &mut RefusalLog,
        start: Instant,
        at: impl IntoIterator<Item = (u64, RefusalSource)>,
    ) -> Vec<(u64, u64)> {
        let one = |(s, source)| {
            let n = log.on_reject(start + Duration::from_secs(s), source);
            n.map(|n| (s, n))
        };
        at.into_iter().filter_map(one).collect()
    }

    /// Doc 89a T11. The main window and the tray are refused every second.
    #[test]
    fn qrd_refusals_from_the_same_source_have_few_lines() {
        let start = Instant::now();
        let twice = |s| [(s, ELSEWHERE), (s, ELSEWHERE)];
        let got = lines(
            &mut RefusalLog::default(),
            start,
            (0..3 * 3600).flat_map(twice),
        );
        assert_eq!(
            got,
            [
                (0, 0),
                (5, 9),
                (65, 119),
                (665, 1199),
                (4265, 7199),
                (7865, 7199)
            ]
        );
        // One that tries rarely is no new affair every time.
        let rarely = (0..=80).map(|n| (45 * n, ELSEWHERE));
        let got = lines(&mut RefusalLog::default(), start, rarely);
        assert!(got.len() <= 5, "{got:?}");
    }

    #[test]
    fn qrd_refusals_after_a_quiet_minute_are_new() {
        let start = Instant::now();
        let mut log = RefusalLog::default();
        lines(&mut log, start, (0..700).map(|s| (s, ELSEWHERE)));
        let got = lines(&mut log, start, (800..870).map(|s| (s, ELSEWHERE)));
        let at: Vec<_> = got.iter().map(|l| l.0).collect();
        assert_eq!(at, [800, 805, 865]);
    }

    #[test]
    fn qrd_refusals_from_another_source_start_anew() {
        let start = Instant::now();
        let mut log = RefusalLog::default();
        let source = |s| {
            if s < 100 {
                ELSEWHERE
            } else {
                (Some(3), Some(2))
            }
        };
        let got = lines(&mut log, start, (0..110).map(|s| (s, source(s))));
        let at: Vec<_> = got.iter().map(|l| l.0).collect();
        assert_eq!(at, [0, 5, 65, 100, 105]);
        // Every time another one: still not more than one line in 5 s.
        let many = (0..60).map(|s| (s, (Some(s as u32), None)));
        let got = lines(&mut RefusalLog::default(), start, many);
        assert_eq!(got.len(), 12);
        assert!(got.windows(2).all(|l| l[1].0 - l[0].0 == 5), "{got:?}");
    }

    /// An old window is refused every second. Others that are refused meanwhile, from the same place, have
    /// their line at once: on another channel, or for another reason.
    #[test]
    fn qrd_refusals_on_one_channel_do_not_hide_others() {
        let start = Instant::now();
        let mut logs = RefusalLogs(vec![]);
        let mut got = vec![];
        for s in 0..1000 {
            let now = start + Duration::from_secs(s);
            let mut refuse = |kind, postfix| {
                if let Some(n) = logs.on_reject(now, kind, postfix, ELSEWHERE) {
                    got.push((s, postfix, n));
                }
            };
            refuse(Refused::Program, "");
            match s {
                700 => refuse(Refused::Program, "_mcp"),
                750 => refuse(Refused::User, ""),
                _ => {}
            }
        }
        assert_eq!(
            got,
            [
                (0, "", 0),
                (5, "", 4),
                (65, "", 59),
                (665, "", 599),
                (700, "_mcp", 0),
                (750, "", 0),
            ]
        );
    }

    #[test]
    fn qrd_refusals_are_kept_for_few_channels() {
        let start = Instant::now();
        let mut logs = RefusalLogs(vec![]);
        for s in 0..200 {
            let now = start + Duration::from_secs(s);
            assert_eq!(
                logs.on_reject(now, Refused::User, "", ELSEWHERE).is_some(),
                matches!(s, 0 | 5 | 65),
                "the one in use is not dropped: {s}"
            );
            logs.on_reject(now, Refused::User, &format!("_{s}"), ELSEWHERE);
            assert!(logs.0.len() <= super::REFUSAL_LOGS);
        }
    }

    /// By hand, with the installed program running, in a normal (not elevated) window at the desktop: the
    /// service is SYSTEM in session 0. Nothing is sent to it, nothing is changed.
    ///
    /// 手工运行：装好的程序正在运行，在桌面上普通权限（不提权）的窗口里。服务是会话 0 的 SYSTEM。不向它发送任何内容，
    /// 不改任何设置。
    #[cfg(windows)]
    #[tokio::test]
    #[ignore]
    async fn qrd_manual_session_of_a_system_program_is_known() {
        use crate::platform::windows::{get_current_process_session_id, is_elevated};
        assert!(!is_elevated(None).unwrap(), "run it without elevation");
        let own = get_current_process_session_id();
        assert_ne!(own, Some(0), "run it at the desktop, not over SSH");
        // Under test the names of our own channels are others.
        let pipe = r"\\.\pipe\QRDesk\query_service";
        let conn = super::super::connect_with_path(1000, pipe).await.unwrap();
        let by_pid = super::pipe_server_pid(&conn)
            .ok()
            .and_then(crate::platform::windows::get_session_id_of_process);
        println!("own {own:?}, by pid {by_pid:?}");
        // At once, and after the service has closed its end.
        for _ in 0..2 {
            assert_eq!(super::pipe_server_session(&conn), Some(0));
            assert_eq!(super::qrd_server_in_other_session(&conn), Some(true));
            hbb_common::sleep(1.).await;
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn qrd_only_root_is_the_service() {
        assert!(super::is_root_service_uid(Some(0)));
        assert!(!super::is_root_service_uid(Some(501)));
        assert!(!super::is_root_service_uid(None));
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn test_service_peer_uid_policy() {
        assert!(super::is_allowed_service_peer_uid(0, None));
        assert!(super::is_allowed_service_peer_uid(501, Some(501)));
        assert!(!super::is_allowed_service_peer_uid(502, Some(501)));
        assert!(!super::is_allowed_service_peer_uid(501, None));
    }

    #[test]
    #[cfg(windows)]
    fn test_windows_server_peer_policy() {
        assert!(super::is_allowed_windows_session_scoped_peer(
            true, None, None
        ));
        assert!(super::is_allowed_windows_session_scoped_peer(
            false,
            Some(1),
            Some(1)
        ));
        assert!(!super::is_allowed_windows_session_scoped_peer(
            false,
            Some(1),
            Some(2)
        ));
        assert!(!super::is_allowed_windows_session_scoped_peer(
            false,
            None,
            Some(1)
        ));
    }

    #[test]
    #[cfg(windows)]
    fn test_windows_portable_service_peer_policy() {
        assert!(super::is_allowed_windows_portable_service_peer(
            Some(true),
            None,
            None
        ));
        assert!(!super::is_allowed_windows_portable_service_peer(
            Some(false),
            Some(1),
            Some(1)
        ));
        assert!(!super::is_allowed_windows_portable_service_peer(
            Some(false),
            Some(1),
            Some(2)
        ));
        assert!(!super::is_allowed_windows_portable_service_peer(
            None,
            Some(1),
            Some(1)
        ));
    }

    #[test]
    #[cfg(windows)]
    fn test_should_allow_everyone_create_on_windows_policy() {
        assert!(super::should_allow_everyone_create_on_windows(""));
        assert!(super::should_allow_everyone_create_on_windows("_service"));
        assert!(!super::should_allow_everyone_create_on_windows(
            "_portable_service"
        ));
    }

    #[test]
    #[cfg(windows)]
    fn test_executable_paths_match_windows_normalization() {
        let left = std::path::PathBuf::from(r"\\?\C:\Program Files\RustDesk\RustDesk.exe");
        let right = std::path::PathBuf::from(r"c:\program files\rustdesk\rustdesk.exe");
        assert!(super::executable_paths_match(&left, &right));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_os_str_eq_ignore_ascii_case_for_process_names() {
        assert!(super::os_str_eq_ignore_ascii_case(
            Some(std::ffi::OsStr::new("RustDesk")),
            Some(std::ffi::OsStr::new("rustdesk"))
        ));
        assert!(!super::os_str_eq_ignore_ascii_case(
            Some(std::ffi::OsStr::new("RustDesk")),
            Some(std::ffi::OsStr::new("service"))
        ));
    }

    #[cfg(all(windows, not(feature = "flutter")))]
    struct TempDirGuard(std::path::PathBuf);

    #[cfg(all(windows, not(feature = "flutter")))]
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg(all(windows, not(feature = "flutter")))]
    fn test_portable_service_helper_trust_requires_content_match() {
        let unique = format!(
            "rustdesk-portable-helper-trust-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&base).unwrap();
        let _cleanup = TempDirGuard(base.clone());

        let current_exe = base.join("current.exe");
        let helper_exe = base.join("helper.exe");
        std::fs::write(&current_exe, b"trusted-binary").unwrap();
        std::fs::write(&helper_exe, b"tampered-binary").unwrap();

        assert!(
            !super::portable_service_helper_is_trusted(&helper_exe, &helper_exe, &current_exe),
            "helper trust check must reject path-match-only binaries with mismatched content"
        );
    }

    #[test]
    #[cfg(all(windows, not(feature = "flutter")))]
    fn test_portable_service_helper_trust_accepts_matching_content() {
        let unique = format!(
            "rustdesk-portable-helper-trust-match-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&base).unwrap();
        let _cleanup = TempDirGuard(base.clone());

        let current_exe = base.join("current.exe");
        let helper_exe = base.join("helper.exe");
        std::fs::write(&current_exe, b"trusted-binary").unwrap();
        std::fs::write(&helper_exe, b"trusted-binary").unwrap();

        assert!(super::portable_service_helper_is_trusted(
            &helper_exe,
            &helper_exe,
            &current_exe
        ));
    }

    /// LOCAL FORK: this used to assert that `console_owner_uid()` and
    /// `get_active_userid()` are equal. They are deliberately allowed to differ
    /// now.
    ///
    /// `get_active_userid()` was changed to ask the System Configuration
    /// dynamic store for the console session, because `/dev/console`'s owner
    /// does not reliably follow the logged-in user -- see
    /// `platform::macos::console_user_from_dynamic_store`. `active_uid_strict()`
    /// below is a *security* check and deliberately keeps reading the node's
    /// metadata rather than parsing anything, so the two now answer different
    /// questions: "who owns this device node" versus "who owns the GUI
    /// session".
    ///
    /// What still has to hold is that both are resolvable and self-consistent,
    /// and that this module's own check is unaffected by the platform change.
    #[cfg(target_os = "macos")]
    #[test]
    fn test_console_owner_uid_and_active_userid_are_both_resolvable() {
        let console_uid =
            super::console_owner_uid().expect("/dev/console must have a resolvable uid");
        assert_eq!(
            super::active_uid_strict(),
            Some(console_uid),
            "the IPC auth check must keep using the device node, not the session"
        );
        let raw_uid = crate::platform::macos::get_active_userid();
        raw_uid
            .trim()
            .parse::<u32>()
            .unwrap_or_else(|_| panic!("failed to parse get_active_userid() output: '{raw_uid}'"));
    }

    /// Doc 53 / b65: the broker listens in `service`, the agents connect from
    /// the app executable of the same bundle. b65 refused them (`_broker` was
    /// not in the exception), so no session could reach an agent.
    #[cfg(target_os = "macos")]
    #[test]
    fn test_broker_ipc_allows_the_app_and_service_binaries_of_one_bundle() {
        use std::path::Path;
        let dir = "/Applications/QRDesk.app/Contents/MacOS";
        let app = format!("{dir}/{}", crate::get_app_name());
        let service = format!("{dir}/service");
        let broker = crate::qrd_broker::IPC_POSTFIX;
        assert!(super::macos_service_ipc_allows_gui_and_service_binaries(
            Path::new(&app),
            Path::new(&service),
            broker
        ));
        assert!(super::macos_service_ipc_allows_gui_and_service_binaries(
            Path::new(&service),
            Path::new(&app),
            broker
        ));
        // Another bundle, another binary, another channel: still refused.
        assert!(!super::macos_service_ipc_allows_gui_and_service_binaries(
            Path::new(&format!(
                "/tmp/x.app/Contents/MacOS/{}",
                crate::get_app_name()
            )),
            Path::new(&service),
            broker
        ));
        assert!(!super::macos_service_ipc_allows_gui_and_service_binaries(
            Path::new(&format!("{dir}/other")),
            Path::new(&service),
            broker
        ));
        assert!(!super::macos_service_ipc_allows_gui_and_service_binaries(
            Path::new(&app),
            Path::new(&service),
            "_mcp"
        ));
    }
}
