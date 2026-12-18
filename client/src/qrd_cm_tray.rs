//! The host's connection window inside the tray menu (doc 45).
//!
//! The tray process polls the connection manager over the `_cm` ipc, once a second: it says
//! whether its icon can be seen, sends what was clicked and gets the connections back. While the
//! icon can be seen the window may hide completely; otherwise it stays on the screen as a bar.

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
/// The controller used the mouse or keyboard this recently: the click may be its own.
const REMOTE_INPUT: Duration = Duration::from_secs(2);

/// What was clicked in the tray menu; `id` is the connection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t")]
pub enum Cmd {
    Permission {
        id: i32,
        name: String,
        enabled: bool,
    },
    Close {
        id: i32,
    },
    CloseAll,
    Show,
    Chat {
        id: i32,
    },
}

/// Tray -> connection manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToCm {
    pub visible: bool,
    pub cmd: Option<Cmd>,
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
    /// `qrd_cm::ACT_*`
    pub activity: u8,
    pub permissions: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct State {
    pub items: Vec<Item>,
    pub can_change: bool,
}

// ---- connection manager side ----

lazy_static::lazy_static! {
    static ref TRAY: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    static ref ACTIVITY: Mutex<HashMap<i32, [Option<Instant>; 8]>> = Default::default();
}

/// What the window goes by: "visible", "alive" (the icon cannot be seen) or "".
pub fn tray_status() -> &'static str {
    match *TRAY.lock().unwrap() {
        Some((t, visible)) if t.elapsed() < TRAY_EXPIRY => {
            if visible {
                "visible"
            } else {
                "alive"
            }
        }
        _ => "",
    }
}

/// The tray reports with every poll whether its icon can be seen; see `TRAY_EXPIRY`.
pub fn note_tray(visible: bool) {
    *TRAY.lock().unwrap() = Some((Instant::now(), visible));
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

/// Whether any controller used its mouse or keyboard just now.
pub fn remote_input_now() -> bool {
    let input = qrd_cm::ACT_MOUSE | qrd_cm::ACT_KEYBOARD;
    ACTIVITY.lock().unwrap().values().any(|last| {
        last.iter().enumerate().any(|(bit, t)| {
            input & (1 << bit) != 0 && t.map_or(false, |t| t.elapsed() < REMOTE_INPUT)
        })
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

/// Body of the tray's link thread: tells the connection window whether the icon can be seen,
/// passes clicks on and keeps `state` current.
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
                let msg = ToCm {
                    visible: *visible.lock().unwrap() && desktop_shows_icon(),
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
fn desktop_shows_icon() -> bool {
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
    ask().unwrap_or(false)
}

/// Windows puts new icons behind the taskbar's arrow until the user drags them out.
#[cfg(windows)]
fn desktop_shows_icon() -> bool {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    // Windows 10: "always show all icons".
    if let Ok(k) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer") {
        if k.get_value::<u32, _>("EnableAutoTray")
            .map_or(false, |v| v == 0)
        {
            return true;
        }
    }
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
fn desktop_shows_icon() -> bool {
    true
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
    if !i.authorized {
        return t("qrd_cm_waiting_accept");
    }
    let mut parts = vec![format!("{} {}", t("Connected"), duration(i.secs))];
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

pub fn permission_label(name: &str) -> String {
    t(match name {
        "keyboard" => "Enable keyboard/mouse",
        "clipboard" => "Enable clipboard",
        "audio" => "Enable audio",
        "file" => "Enable file copy and paste",
        "restart" => "Enable remote restart",
        "recording" => "Enable recording session",
        "block_input" => "Enable blocking user input",
        "privacy_mode" => "Enable privacy mode",
        other => other,
    })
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
    use tray_icon::menu::{
        CheckMenuItem, IsMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu,
    };

    /// The connections at the top of the tray menu. Main thread only.
    pub struct CmMenu {
        link: Link,
        state: State,
        /// What the items were built from.
        sig: String,
        items: Vec<Box<dyn IsMenuItem>>,
        status: HashMap<i32, MenuItem>,
        permissions: Vec<(i32, String, CheckMenuItem)>,
        actions: HashMap<MenuId, Cmd>,
        /// A permission was clicked: its item shows what was asked for, not what is.
        recheck: bool,
    }

    /// Everything that changes the items themselves; texts and checks are updated in place.
    fn signature(s: &State) -> String {
        let items: Vec<_> = s
            .items
            .iter()
            .map(|i| {
                let names: Vec<_> = i.permissions.iter().map(|p| p.0.as_str()).collect();
                (i.id, title(i), i.authorized, names)
            })
            .collect();
        format!("{:?} {}", items, s.can_change)
    }

    impl CmMenu {
        pub fn new() -> Self {
            Self {
                link: Link::start(),
                state: Default::default(),
                sig: signature(&State::default()),
                items: vec![],
                status: Default::default(),
                permissions: vec![],
                actions: Default::default(),
                recheck: false,
            }
        }

        pub fn set_icon_visible(&self, v: bool) {
            self.link.set_visible(v);
        }

        pub fn count(&self) -> usize {
            self.state.items.len()
        }

        /// For the tooltip.
        pub fn titles(&self) -> Vec<String> {
            self.state.items.iter().map(title).collect()
        }

        /// Returns whether the connections themselves changed.
        pub fn tick(&mut self, menu: &Menu) -> bool {
            let state = self.link.state();
            if state == self.state && !self.recheck {
                return false;
            }
            // Once more when the answer to the click is there.
            self.recheck = self.recheck && state == self.state;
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
                for (id, name, check) in &self.permissions {
                    let on = i.permissions.iter().find(|p| p.0 == *name);
                    if let (true, Some((_, on))) = (*id == i.id, on) {
                        if check.is_checked() != *on {
                            check.set_checked(*on);
                        }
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
            self.permissions.clear();
            self.actions.clear();
            let state = self.state.clone();
            let mut items: Vec<Box<dyn IsMenuItem>> = vec![];
            let single = state.items.len() == 1;
            for i in &state.items {
                let status_item = MenuItem::new(status(i), false, None);
                self.status.insert(i.id, status_item.clone());
                let checks: Vec<CheckMenuItem> = i
                    .permissions
                    .iter()
                    .map(|(name, on)| {
                        let label = permission_label(name);
                        let c = CheckMenuItem::new(label, state.can_change, *on, None);
                        self.permissions.push((i.id, name.clone(), c.clone()));
                        c
                    })
                    .collect();
                let chat = (i.authorized && i.kind == "remote")
                    .then(|| self.action(t("qrd_cm_send_message"), Cmd::Chat { id: i.id }));
                let close = self.action(t("Disconnect"), Cmd::Close { id: i.id });
                if single {
                    items.push(Box::new(MenuItem::new(title(i), false, None)));
                    items.push(Box::new(status_item));
                    if !checks.is_empty() {
                        let sub = Submenu::new(t("Permissions"), true);
                        for c in &checks {
                            sub.append(c).ok();
                        }
                        items.push(Box::new(sub));
                    }
                    items.extend(chat);
                    items.push(close);
                } else {
                    // One level only: GNOME shows a submenu inside a submenu badly.
                    let sub = Submenu::new(title(i), true);
                    sub.append(&status_item).ok();
                    for c in &checks {
                        sub.append(c).ok();
                    }
                    sub.append(&PredefinedMenuItem::separator()).ok();
                    if let Some(chat) = &chat {
                        sub.append(chat.as_ref()).ok();
                    }
                    sub.append(close.as_ref()).ok();
                    items.push(Box::new(sub));
                }
            }
            if state.items.len() > 1 {
                items.push(self.action(t("qrd_cm_disconnect_all"), Cmd::CloseAll));
            }
            if !items.is_empty() {
                items.push(self.action(t("qrd_cm_show_window"), Cmd::Show));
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
            if let Some(cmd) = self.actions.get(id) {
                self.link.send(cmd.clone());
                return true;
            }
            let Some((conn, name, _)) = self.permissions.iter().find(|p| p.2.id() == id) else {
                return false;
            };
            // From what the window last said, not from the item: it has changed its own check,
            // and `tick` may have put it back since. The answer sets it right again.
            let on = self
                .state
                .items
                .iter()
                .filter(|i| i.id == *conn)
                .flat_map(|i| &i.permissions)
                .any(|p| p.0 == *name && p.1);
            self.link.send(Cmd::Permission {
                id: *conn,
                name: name.clone(),
                enabled: !on,
            });
            self.recheck = true;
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
        assert!(remote_input_now());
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
            cmd: Some(Cmd::Close { id: 7 }),
        };
        let s = serde_json::to_string(&m).unwrap();
        let back: ToCm = serde_json::from_str(&s).unwrap();
        assert_eq!(back.cmd, m.cmd);
    }
}
