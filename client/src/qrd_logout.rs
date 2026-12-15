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
//! - Linux (doc 36 §5.2): `loginctl terminate-session <served session>` from the
//!   user `--server` itself: logind lets a user end their own sessions without
//!   polkit (verified on GNOME 50 from outside any session, as `--server` is).
//!   The session's programs are closed; the machine shows the GDM login screen,
//!   which qrd_gdm_greeter.rs serves (doc 36 A.15, A.16).
//!
//! Same permission as restart. Never logs out root or the login window.

use hbb_common::{log, ResultType};

/// Shown to the controller when log-out fails; details stay in the host log.
pub const ERR_GENERIC: &str = "qrd_logout_failed";

/// Whether this host offers log-out (PeerInfo `platform_additions.qrd_logout`).
pub fn supported() -> bool {
    cfg!(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux"
    ))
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
    #[cfg(target_os = "linux")]
    {
        return Ok(hbb_common::tokio::task::spawn_blocking(linux_terminate)
            .await
            .unwrap_or_else(|e| Err(e.to_string())));
    }
    #[allow(unreachable_code)]
    Ok(Err("not supported on this platform".to_owned()))
}

/// Linux: end the session this `--server` serves (a user session of its own user).
#[cfg(target_os = "linux")]
fn linux_terminate() -> Result<(), String> {
    let sid = crate::platform::linux::served_session_id()
        .ok_or_else(|| "no user session of this user to log out".to_owned())?;
    let out = std::process::Command::new("loginctl")
        .args(["terminate-session", &sid])
        .output()
        .map_err(|e| format!("loginctl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "loginctl terminate-session {sid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    log::info!("qrd_logout: terminated session {sid}");
    Ok(())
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

/// Windows: logs off the session this (service-side) process runs in, without
/// waiting; refused in session 0, which has no user to log off.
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
    // for services that were already exiting; a missing domain is a failure.
    let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if !out.status.success() {
        if err.contains("No such process") || err.contains("Could not find") {
            return Err(format!("launchctl bootout gui/{uid}: {err}"));
        }
        log::warn!("qrd_logout: launchctl bootout gui/{uid}: {err}");
    }
    // Doc 29c C-9: whatever the exit code said, the log-out happened only if
    // the console user changes. Well inside the caller's 10 s IPC wait.
    let started = std::time::Instant::now();
    match wait_gone(
        || crate::platform::get_active_userid().trim().parse().ok(),
        uid,
        CONFIRM_WITHIN,
        CONFIRM_STEP,
        std::thread::sleep,
    ) {
        Gone::Yes => {
            log::info!(
                "qrd_logout: logged out uid {uid} (confirmed after {} ms)",
                started.elapsed().as_millis()
            );
            Ok(())
        }
        Gone::No => Err(format!(
            "launchctl bootout gui/{uid}: uid {uid} still the console user after {} s{}",
            CONFIRM_WITHIN.as_secs(),
            if err.is_empty() {
                String::new()
            } else {
                format!(" ({err})")
            }
        )),
        Gone::Unknown => Err(format!(
            "launchctl bootout gui/{uid}: console user unreadable for {} s{}",
            CONFIRM_WITHIN.as_secs(),
            if err.is_empty() {
                String::new()
            } else {
                format!(" ({err})")
            }
        )),
    }
}

/// How long the root side waits for the console user to change; less than
/// the 10 s the user-side `request` waits for the answer.
#[cfg(any(target_os = "macos", test))]
const CONFIRM_WITHIN: std::time::Duration = std::time::Duration::from_secs(6);
#[cfg(any(target_os = "macos", test))]
const CONFIRM_STEP: std::time::Duration = std::time::Duration::from_millis(300);

/// Outcome of [`wait_gone`].
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, PartialEq, Eq)]
enum Gone {
    /// The console user is no longer `uid`.
    Yes,
    /// Still `uid` at the deadline.
    No,
    /// The console user could not be read at all until the deadline.
    Unknown,
}

/// Polls `read` (the console uid, `None` if unreadable) every `step` until it
/// is something other than `uid` or `within` has passed. `sleep` is injected
/// so tests run instantly.
#[cfg(any(target_os = "macos", test))]
fn wait_gone(
    mut read: impl FnMut() -> Option<u32>,
    uid: u32,
    within: std::time::Duration,
    step: std::time::Duration,
    mut sleep: impl FnMut(std::time::Duration),
) -> Gone {
    let rounds = (within.as_millis() / step.as_millis().max(1)).max(1);
    let mut seen_uid = false;
    for i in 0..=rounds {
        match read() {
            Some(u) if u != uid => return Gone::Yes,
            Some(_) => seen_uid = true,
            None => {}
        }
        if i < rounds {
            sleep(step);
        }
    }
    if seen_uid {
        Gone::No
    } else {
        Gone::Unknown
    }
}

/// Real login users only: not root, not system accounts (macOS gives normal
/// users uid >= 501; the login window runs as root or uid 89).
#[cfg(any(target_os = "macos", test))]
fn is_loggable_uid(uid: u32) -> bool {
    uid >= 501
}

#[cfg(test)]
mod tests {
    use super::{wait_gone, Gone, CONFIRM_STEP, CONFIRM_WITHIN};
    use std::{cell::Cell, time::Duration};

    /// Runs `wait_gone` over a scripted sequence of reads (the last repeats);
    /// returns the outcome and the simulated time spent.
    fn run(script: &[Option<u32>]) -> (Gone, Duration) {
        let i = Cell::new(0usize);
        let slept = Cell::new(Duration::ZERO);
        let g = wait_gone(
            || {
                let n = i.get();
                i.set(n + 1);
                script[n.min(script.len() - 1)]
            },
            501,
            CONFIRM_WITHIN,
            CONFIRM_STEP,
            |d| slept.set(slept.get() + d),
        );
        (g, slept.get())
    }

    #[test]
    fn logout_confirmation() {
        assert!(
            CONFIRM_WITHIN < Duration::from_secs(10),
            "must answer within the IPC wait"
        );
        // Gone at once (login window = root).
        assert_eq!(run(&[Some(0)]), (Gone::Yes, Duration::ZERO));
        // Gone after a few polls, through an unreadable moment.
        let (g, t) = run(&[Some(501), Some(501), None, Some(0)]);
        assert_eq!(g, Gone::Yes);
        assert_eq!(t, CONFIRM_STEP * 3);
        // Another user took the console: also gone.
        assert_eq!(run(&[Some(501), Some(502)]).0, Gone::Yes);
        // Never leaves: failure after the deadline, not before.
        let (g, t) = run(&[Some(501)]);
        assert_eq!(g, Gone::No);
        assert_eq!(t, CONFIRM_WITHIN);
        // Seen once, then unreadable: still not confirmed.
        assert_eq!(run(&[Some(501), None]).0, Gone::No);
        // Never readable.
        assert_eq!(run(&[None]).0, Gone::Unknown);
    }

    #[test]
    fn never_logs_out_root_or_system_accounts() {
        assert!(!super::is_loggable_uid(0));
        assert!(!super::is_loggable_uid(89));
        assert!(!super::is_loggable_uid(500));
        assert!(super::is_loggable_uid(501));
    }
}
