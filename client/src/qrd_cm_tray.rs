//! The host's connection window inside the tray menu (doc 45).
//!
//! The tray process polls the connection manager over the `_cm` ipc, once a second: it says
//! whether its icon can be found, sends what was clicked and gets the connections back. While the
//! icon can be found there need not be a window; otherwise it stays on the screen as a bar.
//! On Windows an icon behind the arrow of the taskbar counts too; the window only says so before
//! it goes (doc 99 §2).
//! The menu only tells who is connected, opens the window and disconnects everybody (doc 57).
//!
//! 托盘菜单里的连接信息。
//!
//! 托盘进程每秒一次经 `_cm` 通道询问连接管理：报告自己的图标是否找得到，传送菜单里的点击，取回
//! 连接列表。图标找得到时不必有窗口，否则窗口以小条形式留在屏幕上。Windows 上收在任务栏箭头里的
//! 图标也算，窗口离开前说明一句（文档 99 §2）。菜单只显示谁连着、打开窗口、断开所有连接，不能放行
//! 任何人。
//!
//! 连接管理超过 3 秒没有托盘的消息，就当作没有图标，因此托盘崩溃后仍会显示窗口：本机用户始终能看到
//! 并断开远程连接。

use crate::{
    client::translate,
    ipc::{self, Data},
    qrd_cm,
};
use hbb_common::{
    log,
    tokio::{self, sync::mpsc},
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// How often the tray asks the connection window, and looks for commands to pass on.
const POLL: Duration = Duration::from_secs(1);
/// Without word from the tray for this long, its icon does not count.
const TRAY_EXPIRY: Duration = Duration::from_secs(3);
/// This many connections are listed, the others only counted.
const MAX_LISTED: usize = 3;

/// What was clicked in the tray menu.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t")]
pub enum Cmd {
    CloseAll,
    Show,
}

/// Tray -> connection manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToCm {
    /// The icon is notice enough: no window is needed.
    /// 有图标就足够提示：不需要窗口。
    pub visible: bool,
    /// Only for the text in the window. A tray before b89 does not send it, and its `visible`
    /// meant just this.
    ///
    /// 只用于窗口里的提示文字。b89 之前的托盘不发送它，那时的 `visible` 就是这个意思。
    #[serde(default = "on_taskbar_before_b89")]
    pub on_taskbar: bool,
    pub cmd: Option<Cmd>,
}

fn on_taskbar_before_b89() -> bool {
    true
}

/// Where a person at this computer finds an icon that was put up.
/// 本机前的人在哪里能找到已经加上的图标。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Place {
    /// The desktop does not show it, nor a way to it.
    /// 桌面不显示它，也没有路径能找到它。
    Nowhere,
    /// Behind the arrow of the Windows taskbar, or it cannot be told.
    /// 收在 Windows 任务栏的箭头里，或无法判断。
    TuckedAway,
    InSight,
}

/// What the tray reports, as (`visible`, `on_taskbar`) of `ToCm`. `there`: its icon is up. One
/// click away is near enough; only the text in the window makes a difference (doc 99 §2).
///
/// 托盘报告的内容，即 `ToCm` 的（`visible`、`on_taskbar`）。`there`：图标已经加上。点一下就能看到也算
/// 数，只是窗口里的提示文字不同（文档 99 §2）。
pub fn icon_report(there: bool, place: Place) -> (bool, bool) {
    (there && place != Place::Nowhere, place != Place::TuckedAway)
}

/// What Windows has in its registry about tray icons.
/// Windows 注册表里关于托盘图标的设置。
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsIcons {
    pub windows_11: bool,
    /// The policy `NoTrayItemsDisplay`: no tray icons at all.
    /// 策略 `NoTrayItemsDisplay`：完全不显示托盘图标。
    pub none: bool,
    /// Windows 10, `EnableAutoTray` = 0: always show all icons.
    /// Windows 10，`EnableAutoTray` = 0：始终显示所有图标。
    pub all: bool,
    /// Windows 11: our icon was dragged onto the taskbar.
    /// Windows 11：我们的图标被拖到了任务栏上。
    pub promoted: bool,
    /// Windows 11, `SystemTrayChevronVisibility`: 0 when "Hidden icon menu" is off.
    /// Windows 11，`SystemTrayChevronVisibility`：关闭“隐藏的图标菜单”时为 0。
    pub arrow: Option<u32>,
}

/// Without the arrow an icon behind it cannot be reached. Each Windows has its own settings; what
/// an upgrade left of the other's does not count.
///
/// 没有箭头时，收在里面的图标就够不着了。Windows 10 和 11 各看各的设置，升级后留下的另一版的值不算。
pub fn windows_place(w: WindowsIcons) -> Place {
    let in_sight = if w.windows_11 { w.promoted } else { w.all };
    if w.none {
        Place::Nowhere
    } else if in_sight {
        Place::InSight
    } else if w.windows_11 && w.arrow == Some(0) {
        Place::Nowhere
    } else {
        Place::TuckedAway
    }
}

/// One connection, as the menu shows it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Item {
    pub id: i32,
    pub name: String,
    pub device: String,
    /// "remote", "camera", "file", "terminal" or "tunnel".
    pub kind: String,
    pub authorized: bool,
    pub secs: u64,
    pub auth_kind: String,
    /// 0: a native controller, 1: a browser.
    #[serde(default)]
    pub source: u8,
    /// `qrd_cm::ACT_*`
    pub activity: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct State {
    pub items: Vec<Item>,
}

// ---- connection manager side ----

lazy_static::lazy_static! {
    /// When the tray last reported, and `icon_report`.
    /// 托盘最后一次报告的时间，以及 `icon_report` 的结果。
    static ref TRAY: Mutex<Option<(Instant, bool, bool)>> = Mutex::new(None);
    static ref ACTIVITY: Mutex<HashMap<i32, [Option<Instant>; 8]>> = Default::default();
}

/// What the window goes by: "visible" (the icon is enough), "alive" (it is not) or "" (no tray).
///
/// 窗口依据的托盘状态："visible"（有图标就够了）、"alive"（托盘在运行但图标不算数）或 ""（没有托盘）。
pub fn tray_status() -> &'static str {
    match *TRAY.lock().unwrap() {
        Some((t, visible, _)) if t.elapsed() < TRAY_EXPIRY => {
            if visible {
                "visible"
            } else {
                "alive"
            }
        }
        _ => "",
    }
}

/// Whether the icon is there, but may be behind the arrow of the taskbar: said in the window
/// before it goes, never a reason to keep it.
///
/// 图标在，但可能收在任务栏的箭头里：窗口离开前说明一句，绝不因此留下窗口。
pub fn icon_tucked_away() -> bool {
    matches!(*TRAY.lock().unwrap(), Some((t, true, false)) if t.elapsed() < TRAY_EXPIRY)
}

/// The tray reports its icon with every poll; see `TRAY_EXPIRY`.
///
/// 托盘每次询问都会报告图标的情况，见 `TRAY_EXPIRY`。
pub fn note_tray(visible: bool, on_taskbar: bool) {
    *TRAY.lock().unwrap() = Some((Instant::now(), visible, on_taskbar));
}

pub fn note_activity(id: i32, kinds: u8) {
    let mut a = ACTIVITY.lock().unwrap();
    let last = a.entry(id).or_default();
    for (bit, t) in last.iter_mut().enumerate() {
        if kinds & (1 << bit) != 0 {
            *t = Some(Instant::now());
        }
    }
}

pub fn forget_activity(id: i32) {
    ACTIVITY.lock().unwrap().remove(&id);
}

/// The kinds seen lately, with the same expiry as in the window.
pub fn activity(id: i32) -> u8 {
    let a = ACTIVITY.lock().unwrap();
    let Some(last) = a.get(&id) else {
        return 0;
    };
    last.iter().enumerate().fold(0, |r, (bit, t)| {
        let kind = 1u8 << bit;
        let expiry = if kind == qrd_cm::ACT_AGENT { 4 } else { 2 };
        match t {
            Some(t) if t.elapsed() < Duration::from_secs(expiry) => r | kind,
            _ => r,
        }
    })
}

// ---- tray side ----

/// What the link thread and the tray's main thread share.
pub struct Link {
    state: Arc<Mutex<State>>,
    visible: Arc<Mutex<bool>>,
    tx: mpsc::UnboundedSender<Cmd>,
}

impl Link {
    pub fn start() -> Self {
        let state: Arc<Mutex<State>> = Default::default();
        let visible: Arc<Mutex<bool>> = Default::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let (s, v) = (state.clone(), visible.clone());
        std::thread::spawn(move || poll(s, v, rx));
        Self { state, visible, tx }
    }

    pub fn state(&self) -> State {
        self.state.lock().unwrap().clone()
    }

    /// Whether the icon is there as far as the tray's main thread can tell.
    pub fn set_visible(&self, v: bool) {
        *self.visible.lock().unwrap() = v;
    }

    pub fn send(&self, cmd: Cmd) {
        self.tx.send(cmd).ok();
    }
}

/// Body of the tray's link thread: tells the connection window whether the icon can be found,
/// passes clicks on and keeps `state` current.
///
/// 托盘通信线程的主体：告诉连接管理图标是否找得到，传送点击，更新 `state`。偶尔超时保留原显示，
/// 连续三次没有回应才当作已消失，并丢弃这期间的点击。
#[tokio::main(flavor = "current_thread")]
async fn poll(
    state: Arc<Mutex<State>>,
    visible: Arc<Mutex<bool>>,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
) {
    // Answers that did not come in time, one after the other.
    let mut late = 0;
    loop {
        let mut answered = false;
        let mut refused = false;
        let mut keep = false;
        if let Ok(mut c) = ipc::connect(1000, "_cm").await {
            let mut cmd = None;
            loop {
                let there = *visible.lock().unwrap();
                let place = if there { icon_place() } else { Place::Nowhere };
                let (visible, on_taskbar) = icon_report(there, place);
                let msg = ToCm {
                    visible,
                    on_taskbar,
                    cmd: cmd.take(),
                };
                let Ok(msg) = serde_json::to_string(&msg) else {
                    break;
                };
                if c.send(&Data::QrdCmTray(msg)).await.is_err() {
                    break;
                }
                // On Windows the window greets every connection with a clipboard message first.
                let answer = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        match c.next().await {
                            Ok(Some(Data::QrdCmTray(s))) => break Some(s),
                            Ok(_) => {}
                            Err(_) => break None,
                        }
                    }
                })
                .await;
                match answer {
                    Ok(Some(s)) => {
                        answered = true;
                        late = 0;
                        *state.lock().unwrap() = serde_json::from_str(&s).unwrap_or_default();
                    }
                    Ok(None) => {
                        refused = !answered;
                        break;
                    }
                    // Busy (starting up, say): the menu keeps what it showed, and a new
                    // connection is not one answer behind (doc 46 CM-01). Only a
                    // window that stays silent counts as gone.
                    Err(_) => {
                        late += 1;
                        keep = late < 3;
                        break;
                    }
                }
                cmd = tokio::time::timeout(POLL, rx.recv()).await.ok().flatten();
            }
        }
        if !keep {
            *state.lock().unwrap() = State::default();
            // Clicked in a menu whose connections are gone.
            while rx.try_recv().is_ok() {}
        }
        // Refused: the window of another login session, say.
        hbb_common::sleep(if refused { 10. } else { 1. }).await;
    }
}

/// Whether the desktop shows tray icons and has taken ours.
#[cfg(target_os = "linux")]
fn icon_place() -> Place {
    use dbus::blocking::{stdintf::org_freedesktop_dbus::Properties, Connection};
    const W: &str = "org.kde.StatusNotifierWatcher";
    const T: Duration = Duration::from_millis(500);
    let ask = || -> Result<bool, dbus::Error> {
        let conn = Connection::new_session()?;
        let w = conn.with_proxy(W, "/StatusNotifierWatcher", T);
        if !w.get::<bool>(W, "IsStatusNotifierHostRegistered")? {
            return Ok(false);
        }
        let items: Vec<String> = w.get(W, "RegisteredStatusNotifierItems")?;
        let bus = conn.with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", T);
        for item in items {
            // "<bus name>/<object path>", with GNOME's extension "<bus name>@<object path>"
            let name = item.split(['/', '@']).next().unwrap_or_default();
            let pid: Result<(u32,), _> = bus.method_call(
                "org.freedesktop.DBus",
                "GetConnectionUnixProcessID",
                (name,),
            );
            if pid.map_or(false, |p| p.0 == std::process::id()) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    if ask().unwrap_or(false) {
        Place::InSight
    } else {
        Place::Nowhere
    }
}

/// Windows puts new icons behind the taskbar's arrow until the user drags them out. Windows 10
/// does not say it of a single icon.
///
/// Windows 把新图标收在任务栏的箭头里，直到用户拖出来。Windows 10 查不到单个图标的情况。
#[cfg(windows)]
fn icon_place() -> Place {
    use winreg::{
        enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE},
        RegKey, HKEY,
    };
    const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";
    const POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    const ARROW: &str =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\TrayNotify";
    let number = |root: HKEY, path: &str, name: &str| -> Option<u32> {
        let key = RegKey::predef(root).open_subkey(path).ok()?;
        key.get_value::<u32, _>(name).ok()
    };
    windows_place(WindowsIcons {
        windows_11: hbb_common::platform::windows::is_windows_version_or_greater(
            10, 0, 22000, 0, 0,
        ),
        none: [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE]
            .into_iter()
            .any(|root| number(root, POLICY, "NoTrayItemsDisplay") == Some(1)),
        all: number(HKEY_CURRENT_USER, EXPLORER, "EnableAutoTray") == Some(0),
        promoted: icon_promoted(),
        arrow: number(HKEY_CURRENT_USER, ARROW, "SystemTrayChevronVisibility"),
    })
}

#[cfg(windows)]
fn icon_promoted() -> bool {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe = exe.to_string_lossy().to_lowercase();
    let Ok(icons) = hkcu.open_subkey(r"Control Panel\NotifyIconSettings") else {
        return false;
    };
    let shown = icons.enum_keys().flatten().any(|k| {
        let Ok(k) = icons.open_subkey(k) else {
            return false;
        };
        let path: String = k.get_value("ExecutablePath").unwrap_or_default();
        same_program(&path, &exe) && k.get_value::<u32, _>("IsPromoted").unwrap_or(0) == 1
    });
    shown
}

/// `path` as Windows records it: with a known folder's GUID in place of its path.
#[cfg(any(windows, test))]
fn same_program(path: &str, exe_lowercase: &str) -> bool {
    let path = path.to_lowercase();
    match path.split_once('}') {
        Some((guid, rest)) if guid.starts_with('{') => {
            rest.len() > 1 && exe_lowercase.ends_with(rest)
        }
        _ => path == exe_lowercase,
    }
}

/// The menu bar item itself is asked on the main thread.
#[cfg(target_os = "macos")]
fn icon_place() -> Place {
    Place::InSight
}

// ---- texts ----

pub fn title(i: &Item) -> String {
    match (i.name.is_empty(), i.device.is_empty()) {
        (false, false) => format!("{} · {}", i.name, i.device),
        (true, _) => i.device.clone(),
        _ => i.name.clone(),
    }
}

pub fn duration(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

fn t(s: &str) -> String {
    translate(s.to_owned())
}

/// Second line of a connection: how long, how it was let in, what it uses right now.
pub fn status(i: &Item) -> String {
    let browser = (i.source == 1).then(|| t("qrd_cm_from_browser"));
    if !i.authorized {
        let waiting = Some(t("qrd_cm_waiting_accept"));
        return [browser, waiting]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
    }
    let mut parts = vec![format!("{} {}", t("Connected"), duration(i.secs))];
    parts.extend(browser);
    match i.kind.as_str() {
        "camera" => parts.push(t("View camera")),
        "file" => parts.push(t("Transfer file")),
        "terminal" => parts.push(t("Terminal")),
        "tunnel" => parts.push(t("TCP tunneling")),
        _ => {}
    }
    if !i.auth_kind.is_empty() {
        parts.push(t(&format!("qrd_cm_auth_{}", i.auth_kind)));
    }
    let used: Vec<String> = [
        (qrd_cm::ACT_MOUSE, "qrd_cm_act_mouse"),
        (qrd_cm::ACT_KEYBOARD, "qrd_cm_act_keyboard"),
        (qrd_cm::ACT_CLIPBOARD, "qrd_cm_act_clipboard"),
        (qrd_cm::ACT_FILE, "qrd_cm_act_file"),
    ]
    .iter()
    .filter(|(k, _)| i.activity & k != 0)
    .map(|(_, s)| t(s))
    .collect();
    if i.activity & qrd_cm::ACT_AGENT != 0 {
        parts.push(t("qrd_cm_act_agent"));
    } else if !used.is_empty() {
        parts.push(format!("{}: {}", t("qrd_cm_in_use"), used.join(", ")));
    }
    parts.join(" · ")
}

/// The icon while somebody is connected: a dot in the corner. `template` icons (macOS) have
/// only their shape, so there the dot is cut free from the picture.
pub fn connected_icon(rgba: &[u8], w: u32, h: u32, template: bool) -> Vec<u8> {
    let mut out = rgba.to_vec();
    let size = w.min(h) as f32;
    let (dot, ring) = (size * 0.22, size * 0.30);
    let (cx, cy) = (w as f32 - ring, h as f32 - ring);
    for y in 0..h {
        for x in 0..w {
            let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
            let px = match (d <= dot, d <= ring, template) {
                (true, _, true) => [0, 0, 0, 255],
                (true, _, false) => [0x22, 0xC5, 0x5E, 255],
                (_, true, true) => [0, 0, 0, 0],
                (_, true, false) => [255, 255, 255, 255],
                _ => continue,
            };
            let i = ((y * w + x) * 4) as usize;
            if let Some(p) = out.get_mut(i..i + 4) {
                p.copy_from_slice(&px);
            }
        }
    }
    out
}

#[cfg(feature = "flutter")]
pub use menu::CmMenu;

#[cfg(feature = "flutter")]
mod menu {
    use super::*;
    use tray_icon::menu::{IsMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem};

    /// The connections at the top of the tray menu. Main thread only.
    pub struct CmMenu {
        link: Link,
        state: State,
        /// What the items were built from.
        sig: Vec<(i32, String)>,
        items: Vec<Box<dyn IsMenuItem>>,
        status: HashMap<i32, MenuItem>,
        actions: HashMap<MenuId, Cmd>,
    }

    /// Everything that changes the items themselves; the status is updated in place.
    fn signature(s: &State) -> Vec<(i32, String)> {
        s.items.iter().map(|i| (i.id, title(i))).collect()
    }

    impl CmMenu {
        pub fn new() -> Self {
            Self {
                link: Link::start(),
                state: Default::default(),
                sig: vec![],
                items: vec![],
                status: Default::default(),
                actions: Default::default(),
            }
        }

        pub fn set_icon_visible(&self, v: bool) {
            self.link.set_visible(v);
        }

        pub fn count(&self) -> usize {
            self.state.items.len()
        }

        /// Returns whether the connections themselves changed.
        pub fn tick(&mut self, menu: &Menu) -> bool {
            let state = self.link.state();
            if state == self.state {
                return false;
            }
            self.state = state;
            let sig = signature(&self.state);
            let rebuilt = sig != self.sig;
            if rebuilt {
                self.sig = sig;
                self.rebuild(menu);
            }
            for i in &self.state.items {
                if let Some(m) = self.status.get(&i.id) {
                    let s = status(i);
                    if m.text() != s {
                        m.set_text(s);
                    }
                }
            }
            rebuilt
        }

        fn action(&mut self, text: String, cmd: Cmd) -> Box<dyn IsMenuItem> {
            let m = MenuItem::new(text, true, None);
            self.actions.insert(m.id().clone(), cmd);
            Box::new(m)
        }

        /// Puts the items of `state` at the top of the menu in place of the old ones.
        fn rebuild(&mut self, menu: &Menu) {
            for i in self.items.drain(..) {
                menu.remove(i.as_ref()).ok();
            }
            self.status.clear();
            self.actions.clear();
            let mut items: Vec<Box<dyn IsMenuItem>> = vec![];
            for i in self.state.items.iter().take(MAX_LISTED) {
                let status_item = MenuItem::new(status(i), false, None);
                self.status.insert(i.id, status_item.clone());
                items.push(Box::new(MenuItem::new(title(i), false, None)));
                items.push(Box::new(status_item));
            }
            let more = self.state.items.len().saturating_sub(MAX_LISTED);
            if more > 0 {
                items.push(Box::new(MenuItem::new(format!("+{more}"), false, None)));
            }
            if !items.is_empty() {
                items.push(self.action(t("qrd_cm_show_window"), Cmd::Show));
                items.push(self.action(t("qrd_cm_disconnect_all"), Cmd::CloseAll));
                items.push(Box::new(PredefinedMenuItem::separator()));
            }
            for (n, i) in items.iter().enumerate() {
                if let Err(e) = menu.insert(i.as_ref(), n) {
                    log::warn!("tray: menu item {n}: {e}");
                }
            }
            self.items = items;
        }

        /// Whether the clicked item was one of ours.
        pub fn handle(&mut self, id: &MenuId) -> bool {
            let Some(cmd) = self.actions.get(id) else {
                return false;
            };
            self.link.send(cmd.clone());
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        assert_eq!(duration(3725), "01:02:05");
        let mut i = Item {
            name: "A".into(),
            device: "B".into(),
            ..Default::default()
        };
        assert_eq!(title(&i), "A · B");
        i.name.clear();
        assert_eq!(title(&i), "B");
    }

    #[test]
    fn activity_is_per_connection_and_forgotten() {
        note_activity(-71, qrd_cm::ACT_MOUSE | qrd_cm::ACT_AGENT);
        assert_eq!(activity(-71), qrd_cm::ACT_MOUSE | qrd_cm::ACT_AGENT);
        assert_eq!(activity(-72), 0);
        forget_activity(-71);
        assert_eq!(activity(-71), 0);
    }

    #[test]
    fn program_paths() {
        let exe = r"c:\program files\qrdesk\qrdesk.exe";
        assert!(same_program(r"C:\Program Files\QRDesk\QRDesk.exe", exe));
        assert!(same_program(
            r"{6D809377-6AF0-444B-8957-A3773F02200E}\QRDesk\QRDesk.exe",
            exe
        ));
        assert!(!same_program(r"{6D809377}\Other\Other.exe", exe));
        assert!(!same_program("", exe));
    }

    #[test]
    fn badge_stays_in_the_corner() {
        let icon = vec![10u8; 32 * 32 * 4];
        let out = connected_icon(&icon, 32, 32, false);
        assert_eq!(out.len(), icon.len());
        assert_eq!(out[..4], icon[..4]);
        assert_ne!(out, icon);
    }

    #[test]
    fn messages_survive_the_ipc() {
        let m = ToCm {
            visible: true,
            on_taskbar: false,
            cmd: Some(Cmd::CloseAll),
        };
        let s = serde_json::to_string(&m).unwrap();
        let back: ToCm = serde_json::from_str(&s).unwrap();
        assert_eq!(back.cmd, m.cmd);
        assert!(back.visible && !back.on_taskbar);
    }

    #[test]
    fn trays_and_windows_of_other_builds() {
        // A tray before b89 behind the arrow says "not visible": the bar stays, as it did.
        let old: ToCm = serde_json::from_str(r#"{"visible":false,"cmd":null}"#).unwrap();
        assert!(!old.visible && old.on_taskbar);
        let old: ToCm = serde_json::from_str(r#"{"visible":true,"cmd":{"t":"Show"}}"#).unwrap();
        assert!(old.visible && old.on_taskbar);
        assert_eq!(old.cmd, Some(Cmd::Show));

        /// `ToCm` before b89.
        #[derive(Deserialize)]
        struct Before {
            visible: bool,
            cmd: Option<Cmd>,
        }
        let new = ToCm {
            visible: true,
            on_taskbar: false,
            cmd: Some(Cmd::Show),
        };
        let seen: Before = serde_json::from_str(&serde_json::to_string(&new).unwrap()).unwrap();
        assert!(seen.visible && seen.cmd == new.cmd);
    }

    #[test]
    fn what_the_tray_reports() {
        for place in [Place::Nowhere, Place::TuckedAway, Place::InSight] {
            assert!(!icon_report(false, place).0, "{place:?}");
        }
        assert_eq!(icon_report(true, Place::Nowhere).0, false);
        assert_eq!(icon_report(true, Place::TuckedAway), (true, false));
        assert_eq!(icon_report(true, Place::InSight), (true, true));
    }

    #[test]
    fn where_windows_has_the_icon() {
        use Place::*;
        let w10 = WindowsIcons::default();
        let w11 = WindowsIcons {
            windows_11: true,
            arrow: Some(1),
            ..w10
        };
        for (what, w, want) in [
            ("10", w10, TuckedAway),
            ("10, all icons", WindowsIcons { all: true, ..w10 }, InSight),
            (
                "10 has no such menu",
                WindowsIcons {
                    arrow: Some(0),
                    ..w10
                },
                TuckedAway,
            ),
            ("11", w11, TuckedAway),
            (
                "11, dragged out",
                WindowsIcons {
                    promoted: true,
                    ..w11
                },
                InSight,
            ),
            (
                "11, menu off",
                WindowsIcons {
                    arrow: Some(0),
                    ..w11
                },
                Nowhere,
            ),
            (
                "11, menu off, value of 10",
                WindowsIcons {
                    arrow: Some(0),
                    all: true,
                    ..w11
                },
                Nowhere,
            ),
            (
                "11, menu off, dragged out",
                WindowsIcons {
                    arrow: Some(0),
                    promoted: true,
                    ..w11
                },
                InSight,
            ),
            (
                "11, no value",
                WindowsIcons { arrow: None, ..w11 },
                TuckedAway,
            ),
            (
                "11, another value",
                WindowsIcons {
                    arrow: Some(2),
                    ..w11
                },
                TuckedAway,
            ),
            (
                "10, policy",
                WindowsIcons {
                    none: true,
                    all: true,
                    ..w10
                },
                Nowhere,
            ),
            (
                "11, policy",
                WindowsIcons {
                    none: true,
                    promoted: true,
                    ..w11
                },
                Nowhere,
            ),
        ] {
            assert_eq!(windows_place(w), want, "{what}");
        }
    }
}
