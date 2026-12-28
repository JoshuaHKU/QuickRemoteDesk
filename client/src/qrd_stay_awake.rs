//! "Stay awake when nobody is connected" (doc 70 §4): off, on AC power, or always. Off unless
//! set, and only at this computer: a server cannot set it.
//!
//! The root / SYSTEM service holds the request, so that it also works at the login screen and
//! while users change. Without a service (portable) the program itself holds it. Nothing has to be
//! cleaned up: the system drops the request with the process.
//!
//! Independent of "keep awake during incoming sessions": either one keeps the computer awake.
//!
//! “没有连接时也保持唤醒”（文档 70 §4）：关、仅接通电源时、始终。默认关，只能在本机设置，服务器
//! 不能改。
//!
//! 由 root / SYSTEM 服务持有，停在登录界面、切换用户时也有效；没有服务（便携运行）时由程序自己持有。
//! 进程一结束系统就自动收回，不会残留。
//!
//! 与“有连接时保持唤醒”互相独立，任何一个要求唤醒就不睡。

use hbb_common::{
    config::{keys, Config},
    log,
    serde_json::json,
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const CHECK_EVERY: Duration = Duration::from_secs(30);
const RETRY_AFTER: Duration = Duration::from_secs(600);
/// Let go at this charge, take it again only at the other one: no going back and forth.
const LOW: u8 = 20;
const ENOUGH: u8 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum When {
    #[default]
    Off,
    OnAc,
    Always,
}

impl When {
    /// Anything unknown is off.
    ///
    /// 不认识的值一律按“关”。
    fn parse(option: &str) -> Self {
        match option {
            "ac" => Self::OnAc,
            "always" => Self::Always,
            _ => Self::Off,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Off => "",
            Self::OnAc => "ac",
            Self::Always => "always",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Power {
    /// Also a computer without a battery.
    Mains,
    /// Charge in percent.
    Battery(u8),
    Unknown,
}

/// Whether to stay awake. `low`: the battery was low and has not recovered; kept by the caller.
///
/// 是否保持唤醒。`low` 表示电量低过、还没有回升，由调用者保存。
fn wants(when: When, power: Power, low: &mut bool) -> bool {
    match power {
        Power::Mains => *low = false,
        Power::Battery(p) if p <= LOW => *low = true,
        Power::Battery(p) if p >= ENOUGH => *low = false,
        _ => {}
    }
    match (when, power) {
        (When::Off, _) => false,
        (_, Power::Mains) => true,
        (When::OnAc, _) => false,
        (When::Always, Power::Battery(_)) => !*low,
        (When::Always, Power::Unknown) => true,
    }
}

/// Holds the request `H` while it is wanted; a refusal is tried again after `RETRY_AFTER`.
struct Keeper<H> {
    held: Option<H>,
    low: bool,
    refused: Option<Instant>,
}

impl<H> Keeper<H> {
    fn new() -> Self {
        Self {
            held: None,
            low: false,
            refused: None,
        }
    }

    /// The state for the settings page.
    fn tick(
        &mut self,
        when: When,
        power: Power,
        now: Instant,
        take: impl FnOnce() -> Result<H, String>,
    ) -> &'static str {
        if !wants(when, power, &mut self.low) {
            if self.held.take().is_some() {
                log::info!("stay awake: released ({when:?}, {power:?})");
            }
            self.refused = None;
            return if when == When::Off { "off" } else { "paused" };
        }
        if self.held.is_some() {
            return "held";
        }
        let wait = |t: Instant| now.saturating_duration_since(t) < RETRY_AFTER;
        if self.refused.map_or(false, wait) {
            return "failed";
        }
        match take() {
            Ok(h) => {
                log::info!("stay awake: held ({when:?}, {power:?})");
                self.held = Some(h);
                self.refused = None;
                "held"
            }
            Err(e) => {
                log::error!("stay awake: the system refused: {e}");
                self.refused = Some(now);
                "failed"
            }
        }
    }
}

lazy_static::lazy_static! {
    /// (the setting in effect, what came of it)
    static ref STATE: Mutex<Option<(When, &'static str)>> = Mutex::new(None);
}

/// In the root / SYSTEM service.
pub fn start_in_service() {
    start(service_setting);
}

/// In a program that serves connections itself. Does nothing where a service does it.
pub fn start_without_service() {
    if !has_service() {
        start(own_setting);
    }
}

fn has_service() -> bool {
    #[cfg(target_os = "macos")]
    return crate::platform::macos::is_installed_daemon(false);
    #[cfg(not(target_os = "macos"))]
    return crate::platform::is_installed();
}

/// `setting` gives (the option, `stop-service`), or None when it cannot be read just now.
fn start(setting: fn() -> Option<(String, String)>) {
    let r = std::thread::Builder::new()
        .name("qrd-stay-awake".into())
        .spawn(move || {
            let mut keeper = Keeper::new();
            let mut when = When::Off;
            loop {
                // What was read last stays in force when the file is being replaced.
                if let Some((option, stop)) = setting() {
                    when = in_force(&option, &stop);
                }
                let power = if when == When::Off {
                    Power::Unknown
                } else {
                    power()
                };
                let state = keeper.tick(when, power, Instant::now(), hold);
                *STATE.lock().unwrap() = Some((when, state));
                std::thread::sleep(CHECK_EVERY);
            }
        });
    if let Err(e) = r {
        log::error!("stay awake: no thread: {e}");
    }
}

/// With the service stopped by the user nobody can connect, so nothing keeps the computer awake.
fn in_force(option: &str, stop_service: &str) -> When {
    if hbb_common::config::option2bool("stop-service", stop_service) {
        When::Off
    } else {
        When::parse(option)
    }
}

fn own_setting() -> Option<(String, String)> {
    Some((
        Config::get_option(keys::OPTION_QRD_STAY_AWAKE),
        Config::get_option("stop-service"),
    ))
}

/// The user's `--server` sends its settings to the root service (`sync_and_watch_config_dir`).
#[cfg(not(windows))]
fn service_setting() -> Option<(String, String)> {
    own_setting()
}

/// On Windows the service and its `--server` both run as SYSTEM and share one file, but only
/// `--server` is told of changes: the service would keep what it read at its start. So the file
/// is read again.
///
/// Windows 上服务和它启动的 `--server` 都以 SYSTEM 运行，用同一个配置文件；但只有 `--server` 会
/// 收到改动，服务内存里一直是启动时读到的值，因此每次重新读文件。
#[cfg(windows)]
fn service_setting() -> Option<(String, String)> {
    let text = match std::fs::read_to_string(hbb_common::config::Config2::file()) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return None,
    };
    let get = |k: &str, o: &HashMap<String, String>| o.get(k).cloned().unwrap_or_default();
    let options = options_in(&text)?;
    Some((
        get(keys::OPTION_QRD_STAY_AWAKE, &options),
        get("stop-service", &options),
    ))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn options_in(text: &str) -> Option<HashMap<String, String>> {
    let file: hbb_common::toml::Value = hbb_common::toml::from_str(text).ok()?;
    let Some(options) = file.get("options").and_then(|o| o.as_table()) else {
        return Some(HashMap::new());
    };
    let strings = options
        .iter()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())));
    Some(strings.collect())
}

/// For whoever asks over IPC: the setting this process goes by and its state.
pub fn state() -> String {
    let state = *STATE.lock().unwrap();
    match state {
        Some((when, state)) => json!({"setting": when.name(), "state": state}).to_string(),
        None => String::new(),
    }
}

/// From the settings page: `state` of the process that holds the request; empty if it does not
/// answer.
pub fn ask() -> String {
    crate::ipc::qrd_stay_awake_state(has_service()).unwrap_or_default()
}

#[cfg(windows)]
fn hold() -> Result<crate::platform::windows::QrdPowerRequest, String> {
    crate::platform::windows::QrdPowerRequest::new(&crate::get_app_name())
}

/// `PreventUserIdleSystemSleep`; shown by `pmset -g assertions`.
#[cfg(target_os = "macos")]
fn hold() -> Result<keepawake::AwakeHandle, String> {
    keepawake::Builder::new()
        .display(false)
        .idle(true)
        .sleep(false)
        .reason(format!("{}: stay awake is on", crate::get_app_name()))
        .create()
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn hold() -> Result<keepawake::AwakeHandle, String> {
    crate::qrd_reboot_linux::sleep_block("stay awake is on")
}

#[cfg(windows)]
fn power() -> Power {
    crate::platform::windows::qrd_power_status().map_or(Power::Unknown, windows_power)
}

/// ACLineStatus (0 battery, 1 mains, 255 unknown), BatteryFlag (bit 128: no battery, 255:
/// unknown), BatteryLifePercent (255: unknown).
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_power((line, flag, percent): (u8, u8, u8)) -> Power {
    match line {
        1 => Power::Mains,
        _ if flag != 255 && flag & 128 != 0 => Power::Mains,
        0 if percent <= 100 => Power::Battery(percent),
        _ => Power::Unknown,
    }
}

#[cfg(target_os = "macos")]
fn power() -> Power {
    match crate::platform::macos::qrd_power_source() {
        (1, _) => Power::Mains,
        (2, percent @ 0..=100) => Power::Battery(percent as u8),
        _ => Power::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn power() -> Power {
    supplies("/sys/class/power_supply".as_ref()).map_or(Power::Unknown, |s| linux_power(&s))
}

/// One entry of `/sys/class/power_supply`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default)]
struct Supply {
    kind: String,
    /// `Device`: the battery of a mouse or a headset, not of the computer.
    scope: String,
    status: String,
    online: bool,
    absent: bool,
    capacity: Option<u8>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn supplies(dir: &std::path::Path) -> Option<Vec<Supply>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(d) => d,
        // A kernel without the class: no battery it knows of.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(vec![]),
        Err(_) => return None,
    };
    let supplies = entries.flatten().map(|e| {
        let read = |name: &str| {
            let text = std::fs::read_to_string(e.path().join(name));
            text.map(|t| t.trim().to_owned()).unwrap_or_default()
        };
        Supply {
            kind: read("type"),
            scope: read("scope"),
            status: read("status"),
            // 2: a programmable supply (USB PD)
            online: matches!(read("online").as_str(), "1" | "2"),
            absent: read("present") == "0",
            capacity: read("capacity").parse().ok().filter(|p| *p <= 100),
        }
    });
    Some(supplies.collect())
}

/// Batteries of devices do not count, or a desktop with a wireless mouse would seem to run on
/// battery.
///
/// 无线鼠标、耳机等的电池不算，否则台式机会被当成在用电池。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_power(all: &[Supply]) -> Power {
    let own = || all.iter().filter(|s| s.scope != "Device");
    let batteries: Vec<_> = own()
        .filter(|s| matches!(s.kind.as_str(), "Battery" | "UPS") && !s.absent)
        .collect();
    if batteries.is_empty() || own().any(|s| s.kind == "Mains" && s.online) {
        return Power::Mains;
    }
    let discharging = batteries.iter().any(|b| b.status == "Discharging");
    // A USB port is also "online" when it feeds something, so the battery is asked first.
    let fed = own().any(|s| s.kind.starts_with("USB") && s.online)
        || batteries
            .iter()
            .any(|b| matches!(b.status.as_str(), "Charging" | "Full" | "Not charging"));
    if !discharging && fed {
        return Power::Mains;
    }
    if !discharging && !own().any(|s| s.kind == "Mains") {
        return Power::Unknown;
    }
    let charges: Vec<u32> = batteries
        .iter()
        .filter_map(|b| b.capacity.map(u32::from))
        .collect();
    if charges.is_empty() {
        return Power::Unknown;
    }
    Power::Battery((charges.iter().sum::<u32>() / charges.len() as u32) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_only_known_values_turn_it_on() {
        assert_eq!(When::parse("ac"), When::OnAc);
        assert_eq!(When::parse("always"), When::Always);
        for v in ["", "Y", "N", "AC", "Always", " ac", "1", "never"] {
            assert_eq!(When::parse(v), When::Off, "{v:?}");
        }
        for w in [When::Off, When::OnAc, When::Always] {
            assert_eq!(When::parse(w.name()), w);
        }
        assert_eq!(in_force("always", ""), When::Always);
        assert_eq!(in_force("always", "Y"), When::Off);
    }

    #[test]
    fn qrd_every_combination() {
        let w = |when, power| wants(when, power, &mut false);
        for p in [
            Power::Mains,
            Power::Battery(80),
            Power::Battery(5),
            Power::Unknown,
        ] {
            assert!(!w(When::Off, p));
        }
        assert!(w(When::OnAc, Power::Mains));
        assert!(!w(When::OnAc, Power::Battery(80)));
        assert!(!w(When::OnAc, Power::Battery(20)));
        assert!(!w(When::OnAc, Power::Unknown));
        assert!(w(When::Always, Power::Mains));
        assert!(w(When::Always, Power::Battery(21)));
        assert!(!w(When::Always, Power::Battery(20)));
        assert!(w(When::Always, Power::Unknown));
    }

    #[test]
    fn qrd_no_flapping_around_the_limit() {
        let mut low = false;
        let mut at = |p| wants(When::Always, Power::Battery(p), &mut low);
        assert!(at(21));
        assert!(!at(20));
        assert!(!at(21));
        assert!(!at(24));
        assert!(at(25));
        assert!(at(21));
        assert!(!at(20));
        assert!(wants(When::Always, Power::Mains, &mut low));
        assert!(wants(When::Always, Power::Battery(21), &mut low));
    }

    /// Counts what is held in place of the system.
    struct Held(std::rc::Rc<std::cell::Cell<i32>>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[test]
    fn qrd_takes_once_lets_go_and_retries() {
        let n = std::rc::Rc::new(std::cell::Cell::new(0));
        let take = || {
            n.set(n.get() + 1);
            Ok(Held(n.clone()))
        };
        let never = || -> Result<Held, String> { panic!("not now") };
        let t = Instant::now();
        let mut k = Keeper::new();
        assert_eq!(k.tick(When::Off, Power::Unknown, t, never), "off");
        assert_eq!(k.tick(When::OnAc, Power::Mains, t, take), "held");
        assert_eq!(k.tick(When::Always, Power::Mains, t, never), "held");
        assert_eq!(n.get(), 1);
        assert_eq!(k.tick(When::OnAc, Power::Battery(90), t, never), "paused");
        assert_eq!(n.get(), 0);
        let refuse = || Err("no".to_owned());
        assert_eq!(k.tick(When::Always, Power::Mains, t, refuse), "failed");
        let soon = t + RETRY_AFTER - Duration::from_secs(1);
        assert_eq!(k.tick(When::Always, Power::Mains, soon, never), "failed");
        let later = t + RETRY_AFTER;
        assert_eq!(k.tick(When::Always, Power::Mains, later, take), "held");
        assert_eq!(k.tick(When::Off, Power::Unknown, later, never), "off");
        assert_eq!(n.get(), 0);
    }

    #[test]
    fn qrd_a_server_cannot_set_it() {
        let mut o = HashMap::from([(keys::OPTION_QRD_STAY_AWAKE.to_owned(), "always".to_owned())]);
        crate::hbbs_http::qrd_api::filter_remote_options(&mut o);
        assert!(o.is_empty());
    }

    #[test]
    fn qrd_reads_the_options_of_a_file() {
        let text = "rendezvous_server = ''\nserial = 0\n\n[options]\nstop-service = 'Y'\n\
                    qrd-stay-awake = 'ac'\n";
        let o = options_in(text).unwrap();
        assert_eq!(o["qrd-stay-awake"], "ac");
        assert_eq!(o["stop-service"], "Y");
        assert!(options_in("").unwrap().is_empty());
        assert!(options_in("[options").is_none());
        // the same file as the program writes it
        let mut c = hbb_common::config::Config2::default();
        c.options.insert("qrd-stay-awake".into(), "always".into());
        let text = hbb_common::toml::to_string_pretty(&c).unwrap();
        assert_eq!(options_in(&text).unwrap()["qrd-stay-awake"], "always");
    }

    #[test]
    fn qrd_windows_power() {
        assert_eq!(windows_power((1, 8, 50)), Power::Mains);
        assert_eq!(windows_power((0, 1, 50)), Power::Battery(50));
        assert_eq!(windows_power((0, 0, 255)), Power::Unknown);
        assert_eq!(windows_power((255, 128, 255)), Power::Mains);
        assert_eq!(windows_power((0, 128, 255)), Power::Mains);
        assert_eq!(windows_power((255, 255, 255)), Power::Unknown);
    }

    fn supply(kind: &str, status: &str, capacity: Option<u8>) -> Supply {
        Supply {
            kind: kind.to_owned(),
            status: status.to_owned(),
            capacity,
            ..Default::default()
        }
    }

    #[test]
    fn qrd_linux_power() {
        let plug = |online| Supply {
            online,
            ..supply("Mains", "", None)
        };
        let usb = || Supply {
            online: true,
            ..supply("USB", "", None)
        };
        let mouse = || Supply {
            scope: "Device".to_owned(),
            ..supply("Battery", "Discharging", Some(5))
        };
        let battery = |status, p| supply("Battery", status, Some(p));
        assert_eq!(linux_power(&[]), Power::Mains);
        assert_eq!(linux_power(&[mouse()]), Power::Mains, "a desktop");
        let v = [mouse(), plug(false), battery("Discharging", 60)];
        assert_eq!(linux_power(&v), Power::Battery(60));
        let v = [plug(true), battery("Discharging", 60)];
        assert_eq!(linux_power(&v), Power::Mains);
        let v = [battery("Discharging", 60), battery("Unknown", 20)];
        assert_eq!(linux_power(&v), Power::Battery(40));
        assert_eq!(linux_power(&[battery("Charging", 60)]), Power::Mains);
        assert_eq!(linux_power(&[battery("Unknown", 60)]), Power::Unknown);
        let v = [usb(), battery("Not charging", 80)];
        assert_eq!(linux_power(&v), Power::Mains);
        let v = [usb(), battery("Discharging", 80)];
        assert_eq!(linux_power(&v), Power::Battery(80));
        let v = [plug(false), supply("Battery", "Discharging", None)];
        assert_eq!(linux_power(&v), Power::Unknown);
        let empty_bay = Supply {
            absent: true,
            ..battery("Unknown", 0)
        };
        assert_eq!(linux_power(&[empty_bay]), Power::Mains);
    }

    #[test]
    fn qrd_reads_a_supply_directory() {
        let dir = std::env::temp_dir().join(format!("qrd-ps-{}", hbb_common::uuid::Uuid::new_v4()));
        assert!(supplies(&dir).unwrap().is_empty());
        let write = |entry: &str, files: &[(&str, &str)]| {
            std::fs::create_dir_all(dir.join(entry)).unwrap();
            for (name, text) in files {
                std::fs::write(dir.join(entry).join(name), format!("{text}\n")).unwrap();
            }
        };
        write("AC", &[("type", "Mains"), ("online", "0")]);
        write(
            "BAT0",
            &[
                ("type", "Battery"),
                ("status", "Discharging"),
                ("present", "1"),
                ("capacity", "33"),
            ],
        );
        write(
            "hidpp_battery_0",
            &[
                ("type", "Battery"),
                ("scope", "Device"),
                ("status", "Discharging"),
                ("capacity", "3"),
            ],
        );
        let v = supplies(&dir).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(v.len(), 3);
        assert_eq!(linux_power(&v), Power::Battery(33));
    }

    /// Only reads the power source; nothing is held.
    #[cfg(target_os = "macos")]
    #[test]
    fn qrd_reads_this_mac() {
        assert_ne!(power(), Power::Unknown);
    }
}
