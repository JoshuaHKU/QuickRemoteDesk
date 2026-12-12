//! "Log out" in the session menu. Upstream has
//! no remote log-out, only lock screen and restart.
//!
//! - Windows: the host process runs as SYSTEM in the user's session, where
//!   `ExitWindowsEx(EWX_LOGOFF)` would end SYSTEM's own logon session, not the
//!   user's. `WTSLogoffSession` on the session this process runs in ends the
//!   user's session; the service then starts the host on the login screen.
//! - macOS: AppleScript (`System Events` / `loginwindow`) needs an Automation
//!   grant that nobody can click remotely. The user `--server` hands the request
//!   to the root service (protected `_service` IPC, as qrd_restart.rs does),
//!   which runs `launchctl bootout gui/<console uid>`: the GUI session ends at
//!   once, unsaved work included (the controller confirms first), and the Mac
//!   shows the login window, where the root service keeps serving.
//!
//! Same permission as restart. Never logs out root or the login window.

use hbb_common::{log, ResultType};

/// Shown to the controller when log-out fails; details stay in the host log.
pub const ERR_GENERIC: &str = "qrd_logout_failed";

/// Whether this host offers log-out (PeerInfo `platform_additions.qrd_logout`).
pub fn supported() -> bool {
    cfg!(any(target_os = "windows", target_os = "macos"))
}

/// From the connection.
pub async fn request() -> ResultType<Result<(), String>> {
    #[cfg(target_os = "windows")]
    {
        return Ok(windows_logoff());
    }
    #[cfg(target_os = "macos")]
    {
        if crate::platform::is_root() {
            return Ok(hbb_common::tokio::task::spawn_blocking(run_as_root)
                .await
                .unwrap_or_else(|e| Err(e.to_string())));
        }
        let mut conn = crate::ipc::connect_service(3000).await?;
        conn.send(&crate::ipc::Data::QrdLogout).await?;
        return match conn.next_timeout(10_000).await? {
            Some(crate::ipc::Data::QrdLogoutResult { ok: true, .. }) => Ok(Ok(())),
            Some(crate::ipc::Data::QrdLogoutResult { error, .. }) => Ok(Err(error)),
            Some(_) => Ok(Err("unexpected answer from service".to_owned())),
            None => Ok(Err("no answer from service".to_owned())),
        };
    }
    #[allow(unreachable_code)]
    Ok(Err("not supported on this platform".to_owned()))
}

// winapi 0.3's wtsapi32 module does not declare WTSLogoffSession.
#[cfg(target_os = "windows")]
#[link(name = "wtsapi32")]
extern "system" {
    fn WTSLogoffSession(
        h_server: winapi::shared::ntdef::HANDLE,
        session_id: u32,
        b_wait: winapi::shared::minwindef::BOOL,
    ) -> winapi::shared::minwindef::BOOL;
}

#[cfg(target_os = "windows")]
fn windows_logoff() -> Result<(), String> {
    use winapi::um::processthreadsapi::{GetCurrentProcessId, ProcessIdToSessionId};
    // WTS_CURRENT_SERVER_HANDLE
    const WTS_CURRENT_SERVER_HANDLE: winapi::shared::ntdef::HANDLE = std::ptr::null_mut();
    let mut session: u32 = 0;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 {
        return Err(format!(
            "ProcessIdToSessionId: {}",
            std::io::Error::last_os_error()
        ));
    }
    if session == 0 {
        return Err("host runs in session 0, no user session to log off".to_owned());
    }
    // bWait = FALSE: return at once; the connection drops when the session ends.
    if unsafe { WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, session, 0) } == 0 {
        return Err(format!(
            "WTSLogoffSession({session}): {}",
            std::io::Error::last_os_error()
        ));
    }
    log::info!("qrd_logout: logging off session {session}");
    Ok(())
}

/// Root side (macOS): end the console user's GUI session.
#[cfg(target_os = "macos")]
pub fn run_as_root() -> Result<(), String> {
    let uid = crate::platform::get_active_userid();
    let uid: u32 = uid
        .trim()
        .parse()
        .map_err(|_| format!("no console user ({uid:?})"))?;
    if !is_loggable_uid(uid) {
        return Err(format!("console uid {uid} is not a user session"));
    }
    let out = std::process::Command::new("/bin/launchctl")
        .args(["bootout", &format!("gui/{uid}")])
        .output()
        .map_err(|e| format!("launchctl: {e}"))?;
    // bootout tears down the domain asynchronously and may report an error
    // for services that were already exiting; only a missing domain is a failure.
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if err.contains("No such process") || err.contains("Could not find") {
            return Err(format!("launchctl bootout gui/{uid}: {err}"));
        }
        log::warn!("qrd_logout: launchctl bootout gui/{uid}: {err}");
    }
    log::info!("qrd_logout: logged out uid {uid}");
    Ok(())
}

/// Real login users only: not root, not system accounts (macOS gives normal
/// users uid >= 501; the login window runs as root or uid 89).
#[cfg(any(target_os = "macos", test))]
fn is_loggable_uid(uid: u32) -> bool {
    uid >= 501
}

#[cfg(test)]
mod tests {
    #[test]
    fn never_logs_out_root_or_system_accounts() {
        assert!(!super::is_loggable_uid(0));
        assert!(!super::is_loggable_uid(89));
        assert!(!super::is_loggable_uid(500));
        assert!(super::is_loggable_uid(501));
    }
}
