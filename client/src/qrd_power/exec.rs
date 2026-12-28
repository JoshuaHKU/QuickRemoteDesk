//! The execution of a power request (doc 72 §7.6). `system` below is the only code of this
//! feature that restarts or shuts down a computer, and it is not compiled into test builds:
//! there, whatever is asked for is only written down.
//!
//! No text of a command is ever taken from anybody: the request says restart or shut down, and
//! this file knows the command.
//!
//! 执行电源请求（文档 72 §7.6）。下面的 `system` 是本功能唯一真正重启或关机的代码，不编译进测试程序；
//! 测试里只把要做的事记下来。
//!
//! 绝不接受任何人给出的命令文字：请求只说重启或关机，命令由本文件决定。

use hbb_common::{log, ResultType};
use std::time::Duration;

/// Login name and password for the one-time FileVault unlock. Overwritten when dropped.
///
/// 一次性解锁 FileVault 用的登录名和密码，释放时覆写。
pub type Credentials = (crate::ipc::Secret, crate::ipc::Secret);

/// The time for the answer to go out before the computer goes down.
#[cfg_attr(windows, allow(dead_code))]
const ANSWER_FIRST: Duration = Duration::from_millis(1500);

/// From the countdown, in `--server`. On macOS and Linux the root service does it, unless this
/// is root already (login window). Ok: accepted, which is not the same as done.
///
/// 倒计时结束后在 `--server` 里调用。macOS / Linux 交给 root 服务，本身就是 root（登录界面）时直接做。
/// Ok 只表示已受理，不等于已经重启。
#[cfg(not(test))]
pub async fn run(
    restart: bool,
    request_id: &[u8],
    creds: Option<Credentials>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = (request_id, creds);
        hbb_common::tokio::task::spawn_blocking(move || as_root(restart, None))
            .await
            .unwrap_or_else(|e| Err(e.to_string()))
    }
    #[cfg(not(windows))]
    {
        if crate::platform::is_root() {
            return hbb_common::tokio::task::spawn_blocking(move || as_root(restart, creds))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
        }
        through_service(restart, request_id, creds)
            .await
            .unwrap_or_else(|e| Err(format!("service unreachable: {e}")))
    }
}

#[cfg_attr(any(test, windows), allow(dead_code))]
async fn through_service(
    restart: bool,
    request_id: &[u8],
    creds: Option<Credentials>,
) -> ResultType<Result<(), String>> {
    use crate::ipc::Data;
    let mut conn = crate::ipc::connect_service(3000).await?;
    let data = Data::QrdPowerRun {
        restart,
        request_id: request_id.to_vec(),
        creds,
    };
    let sent = conn.send_secret(&data).await;
    drop(data);
    sent?;
    // As long as checking the FileVault password may take.
    Ok(match conn.next_timeout(30_000).await? {
        Some(Data::QrdPowerRunResult { error }) if error.is_empty() => Ok(()),
        Some(Data::QrdPowerRunResult { error }) => Err(error),
        _ => Err("no answer from service".to_owned()),
    })
}

/// With the rights to do it: the root service, or `--server` as SYSTEM or root. Looks at the
/// switch once more, whoever asked.
///
/// 由有权限的进程调用：root 服务，或者以 SYSTEM / root 运行的 `--server`。不论谁发来，都再核对一次开关。
pub fn as_root(restart: bool, creds: Option<Credentials>) -> Result<(), String> {
    if !super::switch::is_on() {
        log::warn!("qrd_power: refused, the switch is off");
        return Err(super::error::OFF.to_owned());
    }
    log::info!(
        "qrd_power: {}, asked for by a device of the account",
        if restart {
            "restarting"
        } else {
            "shutting down"
        }
    );
    if let Some((mut user, mut password)) = creds {
        let (user, password) = (std::mem::take(&mut user.0), std::mem::take(&mut password.0));
        return unlock_and_restart(restart, user, password);
    }
    #[cfg(windows)]
    return system(restart);
    // The outcome is known only after the answer is out: `systemctl` may be told no by a program
    // that blocks it. Then the computer stays up, which the controller notices by itself.
    // 结果要等应答发出之后才知道：`systemctl` 可能被某个程序阻止。那时电脑仍开着，控制端会自己观察到。
    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        blocked()?;
        std::thread::spawn(move || {
            std::thread::sleep(ANSWER_FIRST);
            if let Err(e) = system(restart) {
                log::error!("qrd_power: {e}");
            }
        });
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn unlock_and_restart(restart: bool, user: String, password: String) -> Result<(), String> {
    use zeroize::Zeroize;
    let (mut user, mut password) = (user, password);
    if !restart || cfg!(test) {
        user.zeroize();
        password.zeroize();
        return Err(super::error::UNSUPPORTED.to_owned());
    }
    crate::qrd_restart::run_as_root(user, password)
}

#[cfg(not(target_os = "macos"))]
fn unlock_and_restart(_: bool, mut user: String, mut password: String) -> Result<(), String> {
    use zeroize::Zeroize;
    user.zeroize();
    password.zeroize();
    Err(super::error::UNSUPPORTED.to_owned())
}

/// Whether a program holds a "block" lock on shutting down. systemd would refuse then; the
/// controller is told while it can still be.
///
/// 是否有程序阻止关机。那时 systemd 会拒绝，趁还能应答时告诉控制端。
#[cfg(target_os = "linux")]
fn blocked() -> Result<(), String> {
    let out = std::process::Command::new("systemd-inhibit")
        .args(["--list", "--no-legend", "--no-pager"])
        .output();
    let Ok(out) = out else { return Ok(()) };
    match who_blocks(&String::from_utf8_lossy(&out.stdout)) {
        Some(line) => {
            log::warn!("qrd_power: blocked by: {line}");
            Err("blocked".to_owned())
        }
        None => Ok(()),
    }
}

/// The columns are WHO UID USER PID COMM WHAT WHY MODE, and WHO and WHY may contain spaces.
#[cfg(any(target_os = "linux", test))]
fn who_blocks(list: &str) -> Option<&str> {
    list.lines().find(|l| {
        l.split_whitespace().last() == Some("block")
            && l.split_whitespace()
                .any(|w| w.split(':').any(|what| what == "shutdown"))
    })
}

/// The real thing. Not in test builds.
///
/// 真正执行。测试编译里没有这一段。
#[cfg(all(not(test), not(windows)))]
pub(crate) fn system(restart: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let (program, args): (_, &[&str]) = (
        "/sbin/shutdown",
        &[if restart { "-r" } else { "-h" }, "now"],
    );
    #[cfg(not(target_os = "macos"))]
    let (program, args): (_, &[&str]) =
        ("systemctl", &[if restart { "reboot" } else { "poweroff" }]);
    match std::process::Command::new(program).args(args).status() {
        Ok(s) if s.success() => Ok(()),
        r => Err(format!("{program}: {r:?}")),
    }
}

#[cfg(all(not(test), windows))]
pub(crate) fn system(restart: bool) -> Result<(), String> {
    crate::platform::windows::qrd_power::shut_down(restart).map_err(|e| e.to_string())
}

/// What was asked for in a test, instead of doing it.
#[cfg(test)]
pub static DONE: std::sync::Mutex<Vec<(Vec<u8>, bool)>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn system(_: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
pub async fn run(
    restart: bool,
    request_id: &[u8],
    creds: Option<Credentials>,
) -> Result<(), String> {
    DONE.lock().unwrap().push((request_id.to_vec(), restart));
    // By which a test asks for a failure.
    match creds {
        Some((_, p)) if p.0 == "wrong" => Err("auth_failed".to_owned()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §7.10: whoever talks to the root service directly gets nowhere while the switch is off.
    #[test]
    fn qrd_power_the_switch_is_looked_at_again() {
        assert_eq!(as_root(true, None), Err("off".to_owned()));
        assert_eq!(as_root(false, None), Err("off".to_owned()));
        let creds = || {
            Some((
                crate::ipc::Secret("u".into()),
                crate::ipc::Secret("p".into()),
            ))
        };
        assert_eq!(as_root(true, creds()), Err("off".to_owned()));
    }

    #[test]
    fn qrd_power_a_lock_that_blocks() {
        let list = "ModemManager 0 root 912 ModemManager sleep ModemManager needs to reset delay\n\
            Software updater 0 root 1 dpkg shutdown:sleep Installing packages block\n";
        assert!(who_blocks(list).unwrap().starts_with("Software"));
        assert_eq!(who_blocks("a 0 root 1 x shutdown Because delay\n"), None);
        assert_eq!(who_blocks("a 0 root 1 x sleep Because block\n"), None);
        assert_eq!(who_blocks(""), None);
    }

    /// The commands stand behind `cfg(not(test))`, and nowhere else in this feature.
    ///
    /// 执行命令只在 `cfg(not(test))` 后面，本功能的其他文件里都没有。
    #[test]
    fn qrd_power_no_test_build_has_the_commands() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let words = [
            concat!("/sbin/", "shutdown"),
            concat!("\"power", "off\""),
            concat!("InitiateSystem", "ShutdownExW"),
        ];
        // Git may have made the line ends those of Windows.
        let text = |p: &std::path::Path| std::fs::read_to_string(p).unwrap().replace('\r', "");
        let of = |p: &std::path::Path| {
            let s = text(p);
            words.iter().filter(|w| s.contains(**w)).count()
        };
        for e in std::fs::read_dir(dir.join("qrd_power")).unwrap() {
            let p = e.unwrap().path();
            let expected = if p.ends_with("exec.rs") { 2 } else { 0 };
            assert_eq!(of(&p), expected, "{}", p.display());
        }
        for f in ["qrd_power.rs", "server/qrd_power_login.rs"] {
            assert_eq!(of(&dir.join(f)), 0, "{f}");
        }
        let own = text(&dir.join("qrd_power/exec.rs"));
        for w in &words[..2] {
            let before = &own[..own.find(w).unwrap()];
            let gate = before.rfind("#[cfg(all(not(").unwrap();
            assert_eq!(before[gate..].matches("\npub(crate) fn ").count(), 1);
        }
        let windows = text(&dir.join("platform/windows.rs"));
        assert!(windows.contains("#[cfg(not(test))]\npub mod qrd_power;"));
    }
}
