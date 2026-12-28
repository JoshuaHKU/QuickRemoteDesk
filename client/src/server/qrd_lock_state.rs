//! Is this computer's screen locked right now (doc 70 §1)?
//!
//! Asked just before an OS password is typed here: a password belongs on the lock screen, not into
//! the chat window that happens to be in front. So the question is not "is it probably locked"; what
//! cannot be found out, takes too long or contradicts itself is `Unknown`, and nothing is typed
//! then unless a person insists.
//!
//! 本机此刻是否停在锁屏上（文档 70 §1）。输入系统密码之前的最后一刻才问：密码只该进锁屏，不该进恰好
//! 在前台的聊天窗口。所以问的不是“大概锁了吗”；查不到、查得太久或互相矛盾的一律是 `Unknown`，此时除非
//! 有人坚持，否则什么也不输入。

use hbb_common::{
    log,
    tokio::{task::spawn_blocking, time::timeout},
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LockState {
    /// The lock screen of a user who is logged in.
    Locked,
    /// Nobody is logged in. The focus may be in the field for the user name, which shows what is typed.
    LoginScreen,
    /// Windows asks for consent or for an administrator's password (UAC).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    SecurePrompt,
    Unlocked,
    Unknown,
}

/// Longer than this counts as unknown.
const LIMIT: Duration = Duration::from_secs(1);
/// Checks that may hang at the same time; each of them occupies a thread.
const MAX_HANGING: usize = 4;

/// Never blocks, and answers within `LIMIT`.
///
/// 不阻塞，`LIMIT` 之内必有答案。
pub(super) async fn look() -> LockState {
    static RUNNING: AtomicUsize = AtomicUsize::new(0);
    look_with(&RUNNING, LIMIT, ask_system).await
}

/// Too late, failed or too many still running: `Unknown`.
///
/// 超时、出错、还没返回的检查太多，都是 `Unknown`。
async fn look_with(
    running: &'static AtomicUsize,
    limit: Duration,
    ask: impl FnOnce() -> LockState + Send + 'static,
) -> LockState {
    struct Done(&'static AtomicUsize);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let before = running.fetch_add(1, Ordering::SeqCst);
    let done = Done(running);
    if before >= MAX_HANGING {
        log::warn!("the state of the lock screen: {before} checks still running");
        return LockState::Unknown;
    }
    let task = spawn_blocking(move || {
        let _done = done;
        ask()
    });
    match timeout(limit, task).await {
        Ok(Ok(state)) => state,
        Ok(Err(e)) => {
            log::warn!("the state of the lock screen: {e}");
            LockState::Unknown
        }
        Err(_) => {
            log::warn!("the state of the lock screen: no answer within {limit:?}");
            LockState::Unknown
        }
    }
}

#[cfg(target_os = "windows")]
fn ask_system() -> LockState {
    let l = crate::platform::windows::qrd_lock_look();
    from_windows(l.consent, l.user, l.locked, l.normal_desktop)
}

#[cfg(target_os = "macos")]
fn ask_system() -> LockState {
    from_mac(
        crate::platform::is_prelogin(),
        super::qrd_stop_guard::session(),
    )
}

#[cfg(target_os = "linux")]
fn ask_system() -> LockState {
    use crate::platform::linux;
    // Without a name `is_prelogin` looks at every account.
    let login_screen = linux::is_login_screen_wayland()
        || !linux::get_active_username().is_empty() && linux::is_prelogin();
    from_linux(login_screen, || {
        // Only the session this process shows and types into.
        session_is_locked(&linux::served_session_id()?)
    })
}

/// None: `loginctl` failed, was ended by a signal, or gave no answer.
/// None：`loginctl` 失败、被信号结束，或没有给出答案。
#[cfg(target_os = "linux")]
pub fn session_is_locked(sid: &str) -> Option<bool> {
    let out = std::process::Command::new("loginctl")
        .args(["show-session", sid, "--property=LockedHint"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| locked_hint(&String::from_utf8_lossy(&out.stdout)))?
}

/// `consent`: an elevation prompt is open in our session. `user`: somebody is logged in there.
/// `normal_desktop`: input goes to the desktop of the user's own windows. `None`: not found out.
///
/// The desktop counts only for "not locked". It alone does not prove a lock: Ctrl+Alt+Del leaves the
/// normal desktop too, and there is no field for a password then.
///
/// `consent`：本会话里开着提权提示；`user`：本会话有用户登录；`normal_desktop`：输入进的是用户窗口所在的
/// 桌面；`None` 表示没查到。
///
/// 桌面只用来认定“没锁”。单凭它不能认定锁屏：按 Ctrl+Alt+Del 也会离开普通桌面，而那里没有密码框。
#[cfg(any(target_os = "windows", test))]
fn from_windows(
    consent: Option<bool>,
    user: Option<bool>,
    locked: Option<bool>,
    normal_desktop: Option<bool>,
) -> LockState {
    match (consent, user, locked, normal_desktop) {
        (Some(true), ..) => LockState::SecurePrompt,
        (None, ..) => LockState::Unknown,
        (_, Some(false), ..) => LockState::LoginScreen,
        (_, None, ..) => LockState::Unknown,
        (_, _, Some(true), _) => LockState::Locked,
        (_, _, Some(false), Some(true)) => LockState::Unlocked,
        _ => LockState::Unknown,
    }
}

/// `session`: locked, and at the console with somebody logged in (see `qrd_stop_guard::session`). A
/// session in the background after fast user switching does not get what is typed here.
///
/// `session`：是否锁屏、是否在前台且有人登录（见 `qrd_stop_guard::session`）。快速切换用户后留在后台的会话，
/// 收不到这里输入的内容。
#[cfg(any(target_os = "macos", test))]
fn from_mac(prelogin: bool, session: (Option<bool>, Option<bool>)) -> LockState {
    if prelogin {
        return LockState::LoginScreen;
    }
    match session {
        (Some(true), Some(true)) => LockState::Locked,
        (Some(false), Some(true)) => LockState::Unlocked,
        _ => LockState::Unknown,
    }
}

#[cfg(any(target_os = "linux", test))]
fn from_linux(login_screen: bool, locked: impl FnOnce() -> Option<bool>) -> LockState {
    if login_screen {
        return LockState::LoginScreen;
    }
    match locked() {
        Some(true) => LockState::Locked,
        Some(false) => LockState::Unlocked,
        None => LockState::Unknown,
    }
}

/// The answer of `loginctl`.
#[cfg(any(target_os = "linux", test))]
fn locked_hint(out: &str) -> Option<bool> {
    match out.trim() {
        "LockedHint=yes" => Some(true),
        "LockedHint=no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use LockState::*;

    const ALL: [Option<bool>; 3] = [Some(true), Some(false), None];

    #[test]
    fn qrd_windows_lock_state() {
        let (yes, no) = (Some(true), Some(false));
        assert_eq!(from_windows(no, yes, yes, no), Locked);
        // The picture before the password field may be on the normal desktop.
        assert_eq!(from_windows(no, yes, yes, yes), Locked);
        assert_eq!(from_windows(no, yes, no, yes), Unlocked);
        // Ctrl+Alt+Del: not locked, but not the normal desktop either.
        assert_eq!(from_windows(no, yes, no, no), Unknown);
        assert_eq!(from_windows(no, yes, no, None), Unknown);
        for a in ALL {
            for b in ALL {
                // A prompt goes before everything else, and then the login screen.
                for c in ALL {
                    assert_eq!(from_windows(yes, a, b, c), SecurePrompt);
                    assert_eq!(from_windows(None, a, b, c), Unknown);
                }
                assert_eq!(from_windows(no, no, a, b), LoginScreen);
                assert_eq!(from_windows(no, None, a, b), Unknown);
            }
            assert_eq!(from_windows(no, yes, None, a), Unknown);
        }
    }

    #[test]
    fn qrd_mac_lock_state() {
        let front = Some(true);
        assert_eq!(from_mac(false, (Some(true), front)), Locked);
        assert_eq!(from_mac(false, (Some(false), front)), Unlocked);
        assert_eq!(from_mac(false, (None, front)), Unknown);
        for locked in ALL {
            // Switched away, or not known.
            assert_eq!(from_mac(false, (locked, Some(false))), Unknown);
            assert_eq!(from_mac(false, (locked, None)), Unknown);
            for console in ALL {
                assert_eq!(from_mac(true, (locked, console)), LoginScreen);
            }
        }
    }

    #[test]
    fn qrd_linux_lock_state() {
        assert_eq!(from_linux(false, || Some(true)), Locked);
        assert_eq!(from_linux(false, || Some(false)), Unlocked);
        assert_eq!(from_linux(false, || None), Unknown);
        assert_eq!(from_linux(true, || Some(true)), LoginScreen);
        assert_eq!(locked_hint("LockedHint=yes\n"), Some(true));
        assert_eq!(locked_hint("LockedHint=no\n"), Some(false));
        for out in ["", "yes", "LockedHint=", "LockedHint=yes\nLockedHint=no"] {
            assert_eq!(locked_hint(out), None, "{out:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_no_answer_in_time_is_unknown() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        let long = Duration::from_secs(20);
        assert_eq!(look_with(&RUNNING, long, || Locked).await, Locked);
        assert_eq!(
            look_with(&RUNNING, long, || panic!("a test")).await,
            Unknown
        );

        // Checks that hang do not fill up the threads, and each says unknown.
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        for _ in 0..MAX_HANGING {
            let wait = wait.clone();
            let hang = move || {
                let _ = wait.lock().unwrap_or_else(|e| e.into_inner()).recv();
                Locked
            };
            let short = Duration::from_millis(20);
            assert_eq!(look_with(&RUNNING, short, hang).await, Unknown);
        }
        let not_asked = || -> LockState { unreachable!("one too many") };
        assert_eq!(look_with(&RUNNING, long, not_asked).await, Unknown);
        drop(go);
        while RUNNING.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(look_with(&RUNNING, long, || Unlocked).await, Unlocked);
    }

    /// Whatever the state is, asking must neither fail nor take long.
    #[cfg(target_os = "macos")]
    #[test]
    fn qrd_the_mac_can_be_asked_again_and_again() {
        for _ in 0..200 {
            super::super::qrd_stop_guard::session();
        }
    }
}
