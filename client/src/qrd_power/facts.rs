//! What the controller is told about this computer (doc 72 §7.5, §7.8). Nothing here changes
//! anything. What cannot be found out stays `None`, and the controller says so.
//!
//! 告诉控制端的本机情况（文档 72 §7.5、§7.8），只读不改。查不到的保持 `None`，由控制端如实显示。

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    /// Somebody is logged in at the desktop.
    pub logged_in: Option<bool>,
    /// Since the last key or mouse input. Input of a remote session may count as well, so it is
    /// only ever a reason to ask once more.
    ///
    /// 距最近一次键鼠输入多久。远程注入的输入也可能算在内，所以只用来多问一次。
    pub idle_secs: Option<u64>,
    /// After a restart somebody has to type a password at the computer.
    pub disk_encrypted: Option<bool>,
    /// A FileVault Mac that can be restarted past its unlock screen.
    pub safe_restart: bool,
    /// What the network adapter is set to, which is no promise.
    pub can_wake: Option<bool>,
}

/// `all`: the disk and the network adapter too, which only the question before a restart needs.
#[cfg(not(test))]
pub async fn gather(all: bool) -> Facts {
    use hbb_common::tokio;
    use std::time::Duration;
    async fn within<T: Default + Send + 'static>(
        secs: u64,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let look = tokio::task::spawn_blocking(f);
        match tokio::time::timeout(Duration::from_secs(secs), look).await {
            Ok(Ok(v)) => v,
            _ => T::default(),
        }
    }
    // Each on its own: PowerShell may take long for the last two, and the controller does not wait
    // for ever, but whether somebody is there must be known all the same.
    // 各查各的：后两项要用 PowerShell，可能很慢，控制端不会一直等；但有没有人在用必须知道。
    let (logged_in, idle_secs, (disk_encrypted, safe_restart), can_wake) = tokio::join!(
        within(3, || Some(!crate::platform::is_prelogin())),
        within(3, idle),
        within(6, move || if all { disk() } else { (None, false) }),
        within(6, move || if all { can_wake() } else { None }),
    );
    Facts {
        logged_in,
        idle_secs,
        disk_encrypted,
        safe_restart,
        can_wake,
    }
}

#[cfg(test)]
thread_local! {
    pub static IN_TEST: std::cell::RefCell<Facts> = Default::default();
    /// How long it takes to find out.
    pub static TAKES: std::cell::Cell<std::time::Duration> = Default::default();
}

#[cfg(test)]
pub async fn gather(_all: bool) -> Facts {
    hbb_common::tokio::time::sleep(TAKES.with(|t| t.get())).await;
    IN_TEST.with(|f| f.borrow().clone())
}

#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn idle() -> Option<u64> {
    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        fn CGEventSourceSecondsSinceLastEventType(state: i32, kind: u32) -> f64;
    }
    // `kCGEventSourceStateHIDSystemState`, `kCGAnyInputEventType`.
    // SAFETY: a plain question without pointers.
    let secs = unsafe { CGEventSourceSecondsSinceLastEventType(1, !0) };
    (secs.is_finite() && secs >= 0.0).then_some(secs as u64)
}

#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn disk() -> (Option<bool>, bool) {
    let (on, safe) = crate::qrd_restart::filevault();
    (Some(on), on && safe)
}

/// The input of the session this process runs in, which is the one at the screen.
#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
fn idle() -> Option<u64> {
    use winapi::um::{
        sysinfoapi::GetTickCount,
        winuser::{GetLastInputInfo, LASTINPUTINFO},
    };
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a live local with its size filled in; GetTickCount has no arguments.
    unsafe {
        (GetLastInputInfo(&mut info) != 0)
            .then(|| (GetTickCount().wrapping_sub(info.dwTime) / 1000) as u64)
    }
}

/// BitLocker counts only when it wants something at the start: a PIN, a password, a USB key.
/// With the TPM alone Windows starts by itself. Asking takes a while, so the answer is kept.
///
/// BitLocker 只有开机时要输入 PIN、口令或插入密钥时才算；只用 TPM 时能自己启动。查询较慢，结果会保留。
#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
fn disk() -> (Option<bool>, bool) {
    use std::{
        os::windows::process::CommandExt,
        sync::Mutex,
        time::{Duration, Instant},
    };
    static KEPT: Mutex<Option<(Option<bool>, Instant)>> = Mutex::new(None);
    if let Some((v, at)) = *KEPT.lock().unwrap() {
        if at.elapsed() < Duration::from_secs(3600) {
            return (v, false);
        }
    }
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let v = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; \
             \"$($v.ProtectionStatus):$($v.KeyProtector.KeyProtectorType -join ',')\"",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .and_then(|o| bitlocker_asks(&String::from_utf8_lossy(&o.stdout)));
    *KEPT.lock().unwrap() = Some((v, Instant::now()));
    (v, false)
}

#[cfg(any(windows, test))]
fn bitlocker_asks(answer: &str) -> Option<bool> {
    let (status, kinds) = answer.trim().split_once(':')?;
    match status {
        "Off" => Some(false),
        "On" => {
            // `Tpm` alone starts by itself; `RecoveryPassword` is only for emergencies.
            let by_itself = kinds.split(',').any(|k| k.trim() == "Tpm");
            Some(!by_itself)
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
fn idle() -> Option<u64> {
    use dbus::blocking::Connection;
    let c = Connection::new_session().ok()?;
    let p = c.with_proxy(
        "org.gnome.Mutter.IdleMonitor",
        "/org/gnome/Mutter/IdleMonitor/Core",
        std::time::Duration::from_secs(2),
    );
    let r: Result<(u64,), _> = p.method_call("org.gnome.Mutter.IdleMonitor", "GetIdletime", ());
    r.ok().map(|(ms,)| ms / 1000)
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
fn disk() -> (Option<bool>, bool) {
    (Some(crate::qrd_reboot_linux::linux_luks()), false)
}

#[cfg(not(target_os = "linux"))]
#[cfg_attr(test, allow(dead_code))]
fn can_wake() -> Option<bool> {
    use crate::hbbs_http::qrd_api::{collect_nics, wol_hint};
    wol_hint(&collect_nics())["magic"].as_bool()
}

/// Whether the kernel lets a network adapter wake the computer.
#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
fn can_wake() -> Option<bool> {
    let adapters = std::fs::read_dir("/sys/class/net").ok()?;
    let states: Vec<bool> = adapters
        .flatten()
        .filter_map(|a| std::fs::read_to_string(a.path().join("device/power/wakeup")).ok())
        .map(|s| s.trim() == "enabled")
        .collect();
    (!states.is_empty()).then(|| states.contains(&true))
}

pub fn uptime() -> u64 {
    hbb_common::sysinfo::System::new().uptime()
}

#[cfg(test)]
mod tests {
    #[test]
    fn qrd_power_bitlocker_that_asks_at_the_start() {
        let asks = super::bitlocker_asks;
        assert_eq!(asks("Off:\r\n"), Some(false));
        assert_eq!(asks("On:Tpm,RecoveryPassword\r\n"), Some(false));
        assert_eq!(asks("On:TpmPin,RecoveryPassword"), Some(true));
        assert_eq!(asks("On:Password"), Some(true));
        assert_eq!(asks("Unknown:Tpm"), None);
        assert_eq!(asks(""), None);
    }
}
