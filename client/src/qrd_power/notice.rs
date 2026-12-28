//! The countdown as the user at the computer sees it (doc 72 §7.5), in the connection manager's
//! process: the connection window with "Cancel", and a notification of the system.
//!
//! 电脑前的人看到的倒计时（文档 72 §7.5），在连接管理进程里：带“取消”的连接窗口，以及系统通知。

use crate::ipc::{Data, QrdPowerNotice};
use hbb_common::{log, tokio::sync::mpsc::UnboundedSender};
use std::sync::Mutex;

/// What is shown, and the way to the countdown.
static SHOWN: Mutex<Option<(QrdPowerNotice, UnboundedSender<Data>)>> = Mutex::new(None);

/// Keeps it and gives what the window is told: the notice as JSON, or "" when there is none.
pub fn set(n: Option<(QrdPowerNotice, UnboundedSender<Data>)>) -> String {
    let new = n.is_some();
    *SHOWN.lock().unwrap() = n;
    if new {
        if let Some(n) = SHOWN.lock().unwrap().as_ref().map(|s| s.0.clone()) {
            tell(sentence(&n));
        }
    }
    json()
}

pub fn json() -> String {
    let shown = SHOWN.lock().unwrap();
    shown
        .as_ref()
        .and_then(|s| serde_json::to_string(&s.0).ok())
        .unwrap_or_default()
}

/// The end of the channel that brought it. Only its own notice goes, not a newer one.
///
/// 送来提示的通道结束了。只清掉它自己的那一条，不动更新的。
pub fn gone(tx: &UnboundedSender<Data>) -> bool {
    let mut shown = SHOWN.lock().unwrap();
    let own = shown.as_ref().is_some_and(|s| s.1.same_channel(tx));
    if own {
        *shown = None;
    }
    own
}

/// "Cancel" was clicked in the window.
pub fn stop() {
    if let Some((_, tx)) = SHOWN.lock().unwrap().as_ref() {
        log::info!("qrd_power: stopped at the computer");
        tx.send(Data::QrdPowerStop).ok();
    }
}

fn sentence(n: &QrdPowerNotice) -> String {
    let left = (n.until_ms - hbb_common::get_time()).max(0) / 1000;
    let key = if n.restart {
        "qrd_power_notice_restart"
    } else {
        "qrd_power_notice_shutdown"
    };
    let name = if n.name.is_empty() { &n.id } else { &n.name };
    crate::client::translate(key.to_owned())
        .replace("{device}", name)
        .replace("{n}", &left.to_string())
}

/// A notification of the system, also for the controlling side: a device did not come back while
/// the window was in the tray.
///
/// 系统通知；控制端也用：窗口在托盘里时，有设备没有重新上线。
pub fn tell(text: String) {
    std::thread::spawn(move || notify(text));
}

/// The notification only tells; it is answered in the window. Windows has none for programs
/// without a registered shortcut, so there the window on top of the others has to do.
///
/// 通知只用来提醒，要取消得到窗口里点。Windows 的通知要求程序有登记过的快捷方式，因此那里只靠置顶的窗口。
#[allow(unused_variables)]
fn notify(text: String) {
    if cfg!(test) {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        // The text goes in as an argument, never as a piece of the script: the name of the other
        // device is in it.
        // 文本作为参数传入，绝不拼进脚本：里面有对方设备的名字。
        let r = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 1 of argv) with title (item 2 of argv)",
                "-e",
                "end run",
                "--",
            ])
            .args([text, crate::get_app_name()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !r.as_ref().is_ok_and(|s| s.success()) {
            log::info!("qrd_power: no notification: {r:?}");
        }
    }
    #[cfg(target_os = "linux")]
    {
        let r = dbus::blocking::Connection::new_session().and_then(|c| {
            let p = c.with_proxy(
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                std::time::Duration::from_secs(5),
            );
            let hints: dbus::arg::PropMap = Default::default();
            let r: Result<(u32,), _> = p.method_call(
                "org.freedesktop.Notifications",
                "Notify",
                (
                    "QRDesk",
                    0u32,
                    "qrdesk",
                    crate::get_app_name(),
                    text,
                    Vec::<String>::new(),
                    hints,
                    -1i32,
                ),
            );
            r
        });
        if let Err(e) = r {
            log::info!("qrd_power: no notification: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio::sync::mpsc::unbounded_channel;

    #[test]
    fn qrd_power_notice_and_its_cancel() {
        let notice = |id: &str| QrdPowerNotice {
            restart: true,
            name: String::new(),
            id: id.into(),
            until_ms: hbb_common::get_time() + 30_500,
        };
        let (old, mut old_rx) = unbounded_channel();
        let (new, mut new_rx) = unbounded_channel();
        set(Some((notice("1"), old.clone())));
        assert!(set(Some((notice("2"), new.clone()))).contains("\"id\":\"2\""));
        // The older channel ends late: the notice of the newer one stays.
        assert!(!gone(&old));
        stop();
        assert!(matches!(new_rx.try_recv(), Ok(Data::QrdPowerStop)));
        assert!(old_rx.try_recv().is_err());
        assert!(gone(&new));
        assert_eq!(json(), "");
        stop();
        assert!(new_rx.try_recv().is_err());
    }
}
