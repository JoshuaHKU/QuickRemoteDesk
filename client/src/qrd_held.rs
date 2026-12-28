//! Keys and mouse buttons that are held down in a remote session (design 63 item 2).
//!
//! The controller reports once a second what is down ([`HeldReporter`], `Misc.qrd_held`). The
//! host lets go of it when the controller falls silent, and at once when the connection ends
//! (`HeldGuard`). Before, a key could stay down for 6 minutes and a mouse button for good.
//!
//! 远程会话里按着的键和鼠标键（设计 63 第 2 项）。控制端每秒上报一次按着哪些；控制端没有动静时，
//! 或连接一断，被控端就松开它们。以前键最长卡 6 分钟，鼠标键一直不松。

use hbb_common::message_proto::*;
use std::{collections::HashMap, time::Duration};

/// How often the host calls `HeldGuard::on_tick`.
pub const TICK: Duration = Duration::from_millis(500);

/// A key, the same for the event that presses it and the one that lets go of it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HeldKey {
    Control(i32),
    /// Map and translate mode: the position on the host's keyboard.
    Position(u32),
    /// Legacy mode: the character, in lower case (`A` goes down, `a` may come up).
    Char(u32),
    /// The virtual key of a Windows to Windows hotkey. Never on Windows itself, see `hotkey`.
    #[cfg_attr(windows, allow(dead_code))]
    VirtualKey(u32),
}

/// None: text, which is typed and never held.
pub(crate) fn held_key(e: &KeyEvent) -> Option<HeldKey> {
    match e.union {
        Some(key_event::Union::ControlKey(k)) => Some(HeldKey::Control(k.value())),
        Some(key_event::Union::Chr(c)) => Some(match e.mode.enum_value_or_default() {
            KeyboardMode::Legacy => HeldKey::Char(
                char::from_u32(c)
                    .and_then(|c| c.to_lowercase().next())
                    .map_or(c, |c| c as u32),
            ),
            // The high word is no part of the position.
            _ => HeldKey::Position(c & 0xffff),
        }),
        Some(key_event::Union::Win2winHotkey(v)) => Some(hotkey(v >> 16)),
        _ => None,
    }
}

/// Ctrl+Alt+Del and "lock the screen". They are commands, not keys: done once when they arrive, and
/// never held or let go of. A controller sends them with `down` alone and no release.
///
/// Ctrl+Alt+Del 和“锁屏”。这是命令，不是按键：收到时执行一次，没有“按住”，也没有“松开”。控制端只发
/// `down`，不发松开。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn is_action(e: &KeyEvent) -> bool {
    matches!(&e.union, Some(key_event::Union::ControlKey(k)) if
        matches!(k.enum_value(), Ok(ControlKey::CtrlAltDel | ControlKey::LockScreen)))
}

/// When Ctrl goes up first, a hotkey comes up as a position: both have to be the same key.
#[cfg(windows)]
fn hotkey(vk: u32) -> HeldKey {
    HeldKey::Position(rdev::vk_to_scancode(vk) & 0xffff)
}

#[cfg(not(windows))]
fn hotkey(vk: u32) -> HeldKey {
    HeldKey::VirtualKey(vk)
}

/// Legacy mode without Ctrl, Alt or Meta: the host types the character and holds nothing. Its
/// release may name another character (`!` and `1`), so it must not be waited for.
fn is_typed(e: &KeyEvent) -> bool {
    matches!(held_key(e), Some(HeldKey::Char(_)))
        && !e.modifiers.iter().any(|k| {
            matches!(
                k.enum_value(),
                Ok(ControlKey::Control
                    | ControlKey::RControl
                    | ControlKey::Alt
                    | ControlKey::RAlt
                    | ControlKey::Meta
                    | ControlKey::RWin)
            )
        })
}

/// The key of `e` and the modifiers it came with: without them the host takes the release of a
/// legacy hotkey for text and ignores it. The text of a Windows hotkey is left out.
fn bare(e: &KeyEvent, down: bool) -> KeyEvent {
    let mut out = KeyEvent {
        down,
        mode: e.mode,
        modifiers: e.modifiers.clone(),
        ..Default::default()
    };
    out.union = e.union.clone();
    if let Some(key_event::Union::Win2winHotkey(v)) = &mut out.union {
        *v &= 0xffff_0000;
    }
    out
}

/// The buttons that are down after `e`, as in `QrdHeld.buttons`.
fn buttons_after(buttons: u32, e: &MouseEvent) -> u32 {
    let changed = (e.mask >> 3) as u32;
    match e.mask & crate::input::MOUSE_TYPE_MASK {
        crate::input::MOUSE_TYPE_DOWN => buttons | changed,
        crate::input::MOUSE_TYPE_UP => buttons & !changed,
        _ => buttons,
    }
}

/// Controller: follows the input it sends, in the task that sends it, so that a report is never
/// ahead of or behind the events around it.
#[derive(Default)]
pub struct HeldReporter {
    keys: HashMap<HeldKey, KeyEvent>,
    buttons: u32,
    /// The last report named something: the empty one is still owed.
    reported: bool,
}

impl HeldReporter {
    /// Every message that goes out, in order.
    pub fn on_sent(&mut self, msg: &Message) {
        match &msg.union {
            Some(message::Union::KeyEvent(e)) if !e.press => {
                let Some(key) = held_key(e) else {
                    return;
                };
                if e.down {
                    // Also the commands of `is_action`, though nothing holds them. A host up to b84
                    // does think they are held: if a report did not name them, it would let go of
                    // them at once, which does them again, while a password is being typed, say.
                    //
                    // `is_action` 的命令也照样上报，虽然并没有按着。b84 及以前的被控端以为它们按着：上报
                    // 里没有，它就会立刻“松开”，也就是再执行一次，例如正在输入解锁密码时又锁屏。
                    if !is_typed(e) {
                        self.keys.insert(key, bare(e, true));
                    }
                } else {
                    self.keys.remove(&key);
                }
            }
            Some(message::Union::MouseEvent(e)) => self.buttons = buttons_after(self.buttons, e),
            _ => {}
        }
    }

    /// What has to go out before `msg`: when it asks the host to take no more input, the releases of
    /// everything that is down. The host ignores them afterwards, and an old one would leave the
    /// keys down.
    ///
    /// 必须在 `msg` 之前发出的内容：如果它要求被控端不再接受输入，就是所有按着的键的松开。之后再发，
    /// 被控端不理会，旧版被控端上键会一直按着。
    pub fn before(&mut self, msg: &Message) -> Vec<Message> {
        let stops = matches!(&msg.union, Some(message::Union::Misc(m)) if
            matches!(&m.union, Some(misc::Union::Option(o)) if
                o.disable_keyboard.enum_value() == Ok(option_message::BoolOption::Yes)));
        if !stops {
            return vec![];
        }
        let mut keys: Vec<_> = self.keys.drain().collect();
        // Modifiers last, as fingers do.
        keys.sort_by_key(|(k, _)| matches!(k, HeldKey::Control(_)));
        let mut out: Vec<Message> = keys
            .iter()
            .map(|(_, e)| {
                let mut m = Message::new();
                m.set_key_event(bare(e, false));
                m
            })
            .collect();
        for bit in 0..5 {
            let button = 1u32 << bit;
            if self.buttons & button != 0 {
                let mut m = Message::new();
                m.set_mouse_event(MouseEvent {
                    mask: (button << 3) as i32 | crate::input::MOUSE_TYPE_UP,
                    ..Default::default()
                });
                out.push(m);
            }
        }
        self.buttons = 0;
        out
    }

    /// Once a second. None when nothing is held and the host knows it.
    pub fn report(&mut self) -> Option<Message> {
        let holding = !self.keys.is_empty() || self.buttons != 0;
        if !holding && !self.reported {
            return None;
        }
        self.reported = holding;
        let mut misc = Misc::new();
        misc.set_qrd_held(QrdHeld {
            keys: self.keys.values().cloned().collect(),
            buttons: self.buttons,
            ..Default::default()
        });
        let mut msg = Message::new();
        msg.set_misc(misc);
        Some(msg)
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use host::*;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod host {
    use super::*;
    use hbb_common::{log, tokio::time::Instant};
    use std::{
        collections::HashSet,
        sync::{Arc, Mutex},
    };

    /// Host option: "N" = neither time out nor release on disconnect.
    pub const OPT_HELD_GUARD: &str = "qrd-held-guard";

    /// Silence after which the keys go up, and the mouse buttons. Buttons get longer: letting go of
    /// one too early drops what is being dragged.
    pub(super) const KEYS_TIMEOUT: Duration = Duration::from_millis(2_500);
    pub(super) const BUTTONS_TIMEOUT: Duration = Duration::from_millis(5_000);
    /// The host itself was busy when a tick comes this late; what arrived meanwhile is still
    /// unread, so that is no silence.
    const LATE_TICK: Duration = Duration::from_millis(750);

    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub(super) enum Item {
        Key(HeldKey),
        Button(u32),
    }

    /// A release that the system would not take is tried again this often, first after
    /// `RETRY_FIRST` and then twice as late each time, up to `RETRY_MAX`: 9 seconds in all.
    /// Windows refuses while it changes to the UAC or the lock screen.
    const RETRIES: u32 = 8;
    const RETRY_FIRST: Duration = Duration::from_millis(100);
    const RETRY_MAX: Duration = Duration::from_secs(2);

    /// Of all connections.
    #[derive(Default)]
    pub(super) struct Shared {
        /// Who holds what. A key that two controllers hold goes up with the last one.
        pub(super) holders: HashSet<(Item, i32)>,
        /// Releases on their way, until the system took them. A new press removes its key.
        releases: HashMap<Item, Release>,
    }

    struct Release {
        conn: i32,
        input: HeldInput,
        failed: u32,
        /// None: being done.
        due: Option<Instant>,
    }

    pub(super) type Holders = Arc<Mutex<Shared>>;

    lazy_static::lazy_static! {
        static ref HOLDERS: Holders = Default::default();
    }

    /// What the host has to put through its normal input path, which knows about elevated
    /// processes on Windows and about Wayland.
    #[derive(Clone, Debug, PartialEq)]
    pub enum HeldInput {
        Key(KeyEvent),
        /// One button to let go of, as in `QrdHeld.buttons`.
        ButtonUp(u32),
    }

    impl HeldInput {
        fn item(&self) -> Option<Item> {
            match self {
                HeldInput::Key(e) => held_key(e).map(Item::Key),
                HeldInput::ButtonUp(bit) => Some(Item::Button(*bit)),
            }
        }
    }

    /// The releases of one connection, for the thread that does its input.
    #[derive(Clone)]
    pub struct Releases {
        conn: i32,
        shared: Holders,
    }

    impl Releases {
        pub fn new(conn: i32) -> Self {
            Self::with_shared(conn, HOLDERS.clone())
        }

        pub(super) fn with_shared(conn: i32, shared: Holders) -> Self {
            Self { conn, shared }
        }

        /// It is over; `ok` = the system did not refuse it.
        pub fn done(&self, input: &HeldInput, ok: bool) {
            Self::note(&mut self.shared.lock().unwrap(), self.conn, input, ok);
        }

        fn note(shared: &mut Shared, conn: i32, input: &HeldInput, ok: bool) {
            let Some(item) = input.item() else {
                return;
            };
            // Gone: somebody pressed it again.
            let Some(r) = shared.releases.get_mut(&item).filter(|r| r.conn == conn) else {
                return;
            };
            if !ok {
                r.failed += 1;
                if r.failed <= RETRIES {
                    let wait = RETRY_FIRST * (1 << (r.failed - 1));
                    r.due = Some(Instant::now() + wait.min(RETRY_MAX));
                    return;
                }
                log::warn!("#{conn} a held key or button could not be released");
            } else if r.failed > 0 {
                log::info!("#{conn} released after {} failed tries", r.failed);
            }
            shared.releases.remove(&item);
        }

        /// How long until something is to be tried again. None: nothing is on its way.
        pub fn next_in(&self, now: Instant) -> Option<Duration> {
            let shared = self.shared.lock().unwrap();
            shared
                .releases
                .values()
                .filter(|r| r.conn == self.conn)
                .map(|r| r.due.map_or(TICK, |due| due.saturating_duration_since(now)))
                .min()
        }

        /// What is to be tried again now, with [`Self::release`].
        pub fn take_due(&self, now: Instant) -> Vec<HeldInput> {
            let mut shared = self.shared.lock().unwrap();
            shared
                .releases
                .values_mut()
                .filter(|r| r.conn == self.conn && r.due.map_or(false, |due| due <= now))
                .map(|r| {
                    r.due = None;
                    r.input.clone()
                })
                .collect()
        }

        /// Lets go, unless the key was pressed since, by anybody: the first time as well, for it
        /// was queued behind other input. A press waits meanwhile, so that this release cannot
        /// come after it. `inject` runs under the lock and must not come back here.
        ///
        /// 松开，除非之后又有人按下：第一次也要查，因为它排在别的输入后面。期间新的按下要等，这次松开就
        /// 不会晚于它。`inject` 在锁内执行，不能再调用这里。
        pub fn release(&self, input: &HeldInput, inject: impl FnOnce() -> bool) {
            let mut shared = self.shared.lock().unwrap();
            let ours = input
                .item()
                .and_then(|item| shared.releases.get(&item))
                .map_or(false, |r| r.conn == self.conn);
            if ours {
                let ok = inject();
                Self::note(&mut shared, self.conn, input, ok);
            }
        }

        /// The thread ends.
        pub fn forget(&self) {
            let mut shared = self.shared.lock().unwrap();
            shared.releases.retain(|_, r| r.conn != self.conn);
        }
    }

    /// Host: what one connection holds.
    pub struct HeldGuard {
        conn: i32,
        enabled: bool,
        /// The controller sends reports. An older one never does, and then a long press looks just
        /// like silence: no timeouts for it.
        ///
        /// 控制端会上报。旧控制端不会，长按和没动静无法区分，所以不给它计时。
        reports: bool,
        keys: HashMap<HeldKey, KeyEvent>,
        buttons: u32,
        /// Let go of by a timeout while the controller may still hold them.
        timed_out: HashMap<HeldKey, KeyEvent>,
        /// When the controller was last heard, and how far its frame had come then.
        pub(super) heard: Instant,
        progress: u64,
        last_tick: Option<Instant>,
        holders: Holders,
    }

    impl HeldGuard {
        pub fn new(conn: i32, enabled: bool) -> Self {
            Self::with_holders(conn, enabled, HOLDERS.clone())
        }

        pub(super) fn with_holders(conn: i32, enabled: bool, holders: Holders) -> Self {
            Self {
                conn,
                enabled,
                reports: false,
                keys: Default::default(),
                buttons: 0,
                timed_out: Default::default(),
                heard: Instant::now(),
                progress: 0,
                last_tick: None,
                holders,
            }
        }

        pub fn set_reports(&mut self, reports: bool) {
            self.reports = reports;
        }

        /// Also cancels a release of the same key that is still on its way, whoever's it was.
        fn hold(&self, item: Item) {
            let mut shared = self.holders.lock().unwrap();
            shared.releases.remove(&item);
            shared.holders.insert((item, self.conn));
        }

        fn unhold(&self, item: Item) {
            let mut shared = self.holders.lock().unwrap();
            shared.holders.remove(&(item, self.conn));
        }

        /// The release of `item`, if no other connection holds it.
        fn release(&self, item: Item, input: HeldInput) -> Option<HeldInput> {
            let mut shared = self.holders.lock().unwrap();
            shared.holders.remove(&(item, self.conn));
            if shared.holders.iter().any(|(i, _)| *i == item) {
                return None;
            }
            let release = Release {
                conn: self.conn,
                input: input.clone(),
                failed: 0,
                due: None,
            };
            shared.releases.insert(item, release);
            Some(input)
        }

        /// `e` goes to the input path as it is (`press` = down and up at once: not held).
        pub fn on_key(&mut self, e: &KeyEvent, press: bool) {
            if !self.enabled || press {
                return;
            }
            let Some(key) = held_key(e).filter(|_| !is_lock_key(e) && !is_action(e)) else {
                return;
            };
            self.timed_out.remove(&key);
            if e.down {
                if !is_typed(e) && self.keys.insert(key, bare(e, true)).is_none() {
                    self.hold(Item::Key(key));
                }
            } else if self.keys.remove(&key).is_some() {
                self.unhold(Item::Key(key));
            }
        }

        pub fn on_mouse(&mut self, e: &MouseEvent) {
            if !self.enabled {
                return;
            }
            let now = buttons_after(self.buttons, e);
            for bit in bits(now & !self.buttons) {
                self.hold(Item::Button(bit));
            }
            for bit in bits(self.buttons & !now) {
                self.unhold(Item::Button(bit));
            }
            self.buttons = now;
        }

        /// Nothing is held.
        pub fn is_idle(&self) -> bool {
            self.keys.is_empty() && self.buttons == 0
        }

        /// What the controller says it holds. Held here but not named: its release got lost. Let go
        /// of by a timeout but still named: modifiers go down again, for they give the other keys
        /// their meaning; other keys and buttons do not, they would type or drag something twice.
        ///
        /// 控制端说自己按着哪些。这里按着而它没提到的：松开的消息丢了，现在松开。因超时松开而它仍提到的：
        /// 修饰键重新按下，因为别的键要靠它；其他键和鼠标键不按，否则会重复输入或拖动。
        pub fn on_report(&mut self, report: &QrdHeld) -> Vec<HeldInput> {
            if !self.enabled || !self.reports {
                return vec![];
            }
            let named: HashSet<HeldKey> = report.keys.iter().filter_map(held_key).collect();
            let mut out = self.release_keys(|key| !named.contains(key));
            out.extend(self.release_buttons(!report.buttons));
            self.timed_out.retain(|key, _| named.contains(key));
            let again: Vec<HeldKey> = self
                .timed_out
                .iter()
                .filter(|(_, e)| is_modifier(e))
                .map(|(key, _)| *key)
                .collect();
            // In legacy mode a key event lets go of the modifiers it does not name.
            let all: Vec<_> = again
                .iter()
                .filter_map(|key| self.timed_out.get(key))
                .filter(|e| e.has_control_key())
                .map(|e| e.control_key().into())
                .collect();
            for key in again {
                if let Some(mut e) = self.timed_out.remove(&key) {
                    if e.has_control_key() {
                        let own = e.control_key().into();
                        e.modifiers = all.iter().filter(|k| **k != own).cloned().collect();
                    }
                    self.keys.insert(key, e.clone());
                    self.hold(Item::Key(key));
                    out.push(HeldInput::Key(e));
                }
            }
            out
        }

        /// The host has been busy sending since `since`, and will tick meanwhile. Whether it was
        /// late before that is to be seen now: a tick that comes after the first [`TICK`] of the
        /// send would look late by itself.
        pub fn on_blocked(&mut self, since: Instant) {
            if self.is_late(since) {
                self.heard = self.heard.max(since);
            }
        }

        fn is_late(&mut self, now: Instant) -> bool {
            self.last_tick
                .replace(now)
                .map_or(false, |t| now.saturating_duration_since(t) >= LATE_TICK)
        }

        /// Every [`TICK`]. `received` is when the last message came, `progress` a counter that
        /// moves while a long one is still arriving: a large file or clipboard blocks the reports
        /// behind it, and that is no silence either.
        ///
        /// 每隔 [`TICK`] 调用。`received` 是上一条消息到达的时间；`progress` 在长消息还没收完时会变化：大
        /// 文件或剪贴板会挡住后面的上报，那也不算没动静。
        pub fn on_tick(
            &mut self,
            now: Instant,
            received: Instant,
            progress: u64,
        ) -> Vec<HeldInput> {
            let late = self.is_late(now);
            self.heard = self.heard.max(received);
            if late || progress != self.progress {
                self.heard = now;
            }
            self.progress = progress;
            if !self.enabled || !self.reports {
                return vec![];
            }
            let silence = now.saturating_duration_since(self.heard);
            let mut out = vec![];
            if silence >= KEYS_TIMEOUT {
                let keys = self.keys.clone();
                out.extend(self.release_keys(|_| true));
                self.timed_out.extend(keys);
            }
            if silence >= BUTTONS_TIMEOUT {
                out.extend(self.release_buttons(u32::MAX));
            }
            out
        }

        /// The connection is over, or may no longer send input: let go of everything.
        pub fn drain(&mut self) -> Vec<HeldInput> {
            self.timed_out.clear();
            let mut out = self.release_keys(|_| true);
            out.extend(self.release_buttons(u32::MAX));
            out
        }

        fn release_keys(&mut self, which: impl Fn(&HeldKey) -> bool) -> Vec<HeldInput> {
            // Modifiers last, so that no other key is seen up or repeating without them.
            let mut keys: Vec<(bool, HeldKey)> = self
                .keys
                .iter()
                .filter(|(key, _)| which(key))
                .map(|(key, e)| (is_modifier(e), *key))
                .collect();
            keys.sort_by_key(|(modifier, _)| *modifier);
            keys.into_iter()
                .filter_map(|(_, key)| {
                    let e = self.keys.remove(&key)?;
                    self.release(Item::Key(key), HeldInput::Key(bare(&e, false)))
                })
                .collect()
        }

        fn release_buttons(&mut self, mask: u32) -> Vec<HeldInput> {
            let up = self.buttons & mask;
            self.buttons &= !mask;
            bits(up)
                .filter_map(|bit| self.release(Item::Button(bit), HeldInput::ButtonUp(bit)))
                .collect()
        }
    }

    /// Waits for `send`. If it is stuck, `guard` ticks here, and `let_go` gets what goes up.
    /// `inbound`: when the last message came, and the counter for [`HeldGuard::on_tick`].
    pub async fn while_sending<T>(
        guard: &mut HeldGuard,
        send: impl std::future::Future<Output = T>,
        inbound: impl Fn() -> (Option<Instant>, u64),
        mut let_go: impl FnMut(Vec<HeldInput>),
    ) -> T {
        let since = Instant::now();
        let mut stuck = false;
        hbb_common::tokio::pin!(send);
        loop {
            if let Ok(res) = hbb_common::tokio::time::timeout(TICK, &mut send).await {
                return res;
            }
            if !std::mem::replace(&mut stuck, true) {
                guard.on_blocked(since);
            }
            let (received, progress) = inbound();
            let received = received.unwrap_or(guard.heard);
            let_go(guard.on_tick(Instant::now(), received, progress));
        }
    }

    impl Drop for HeldGuard {
        fn drop(&mut self) {
            let conn = self.conn;
            let mut shared = self.holders.lock().unwrap();
            shared.holders.retain(|(_, c)| *c != conn);
        }
    }

    fn bits(mask: u32) -> impl Iterator<Item = u32> {
        (0..32).map(|n| 1 << n).filter(move |bit| mask & bit != 0)
    }

    /// The key at a position of this computer's keyboard.
    pub(crate) fn position(e: &KeyEvent) -> Option<rdev::Key> {
        match held_key(e) {
            Some(HeldKey::Position(code)) => Some(crate::keyboard::keycode_to_rdev_key(code)),
            _ => None,
        }
    }

    /// The same for the keyboard of a computer that runs `platform`.
    pub(crate) fn position_on(e: &KeyEvent, platform: &str) -> Option<rdev::Key> {
        use crate::{PLATFORM_LINUX, PLATFORM_MACOS, PLATFORM_WINDOWS};
        match held_key(e) {
            Some(HeldKey::Position(code)) => match platform {
                PLATFORM_WINDOWS => Some(rdev::win_key_from_scancode(code)),
                PLATFORM_LINUX => Some(rdev::linux_key_from_code(code)),
                PLATFORM_MACOS => Some(rdev::macos_key_from_code(code.try_into().ok()?)),
                _ => None,
            },
            _ => None,
        }
    }

    fn is_modifier(e: &KeyEvent) -> bool {
        crate::is_modifier(e) || position(e).map_or(false, |k| crate::keyboard::is_modifier(&k))
    }

    /// These toggle a state; whether they are down does not matter, and one more event would.
    fn is_lock_key(e: &KeyEvent) -> bool {
        match e.union {
            Some(key_event::Union::ControlKey(k)) => matches!(
                k.enum_value(),
                Ok(ControlKey::CapsLock | ControlKey::NumLock | ControlKey::Scroll)
            ),
            _ => matches!(
                position(e),
                Some(rdev::Key::CapsLock | rdev::Key::NumLock | rdev::Key::ScrollLock)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{MOUSE_TYPE_DOWN, MOUSE_TYPE_MOVE, MOUSE_TYPE_UP};
    use hbb_common::tokio::{self, time::Instant};

    fn control(k: ControlKey, down: bool) -> KeyEvent {
        let mut e = KeyEvent {
            down,
            ..Default::default()
        };
        e.set_control_key(k);
        e
    }

    fn chr(c: u32, mode: KeyboardMode, down: bool) -> KeyEvent {
        let mut e = KeyEvent {
            down,
            mode: mode.into(),
            ..Default::default()
        };
        e.set_chr(c);
        e
    }

    fn mouse(button: i32, t: i32) -> MouseEvent {
        MouseEvent {
            mask: button << 3 | t,
            ..Default::default()
        }
    }

    fn key_msg(e: KeyEvent) -> Message {
        let mut m = Message::new();
        m.set_key_event(e);
        m
    }

    fn mouse_msg(e: MouseEvent) -> Message {
        let mut m = Message::new();
        m.set_mouse_event(e);
        m
    }

    fn held(m: Option<Message>) -> Option<QrdHeld> {
        match m?.union {
            Some(message::Union::Misc(m)) => match m.union {
                Some(misc::Union::QrdHeld(h)) => Some(h),
                _ => None,
            },
            _ => None,
        }
    }

    fn guard(conn: i32, holders: &Holders) -> HeldGuard {
        let mut g = HeldGuard::with_holders(conn, true, holders.clone());
        g.set_reports(true);
        g
    }

    /// Ticks for `ms` with nothing received since `from`; everything that was let go of.
    fn silent(g: &mut HeldGuard, from: Instant, ms: u64) -> Vec<HeldInput> {
        let mut out = vec![];
        let mut t = 500;
        while t <= ms {
            out.extend(g.on_tick(from + Duration::from_millis(t), from, 0));
            t += 500;
        }
        out
    }

    #[test]
    fn qrd_press_and_release_name_the_same_key() {
        use KeyboardMode::*;
        let mut hotkey = [KeyEvent::new(), KeyEvent::new()];
        hotkey[0].set_win2win_hotkey(0x43 << 16 | 'c' as u32);
        hotkey[1].set_win2win_hotkey(0x43 << 16);
        assert_eq!(held_key(&hotkey[0]), held_key(&hotkey[1]));
        assert_eq!(
            held_key(&chr('A' as _, Legacy, true)),
            held_key(&chr('a' as _, Legacy, false))
        );
        assert_ne!(
            held_key(&chr(65, Map, true)),
            held_key(&chr(97, Map, false))
        );
        // A key pressed in one mode and let go of in the other.
        assert_eq!(
            held_key(&chr(56, Map, true)),
            held_key(&chr(56, Translate, false))
        );
        let mut text = KeyEvent::new();
        text.set_seq("a".to_owned());
        assert_eq!(held_key(&text), None);
        text.set_unicode(97);
        assert_eq!(held_key(&text), None);
    }

    #[test]
    fn qrd_controller_reports_while_something_is_down() {
        let mut r = HeldReporter::default();
        assert!(r.report().is_none());
        r.on_sent(&key_msg(control(ControlKey::Shift, true)));
        r.on_sent(&key_msg(chr(7, KeyboardMode::Map, true)));
        r.on_sent(&key_msg(chr(7, KeyboardMode::Map, true))); // auto-repeat
        r.on_sent(&mouse_msg(mouse(1, MOUSE_TYPE_DOWN)));
        r.on_sent(&mouse_msg(mouse(0, MOUSE_TYPE_MOVE)));
        // Pressed and released in one message: never down.
        let mut click = control(ControlKey::Return, false);
        click.press = true;
        r.on_sent(&key_msg(click));
        let h = held(r.report()).unwrap();
        assert_eq!((h.keys.len(), h.buttons), (2, 1));
        assert!(r.report().is_some());

        r.on_sent(&key_msg(control(ControlKey::Shift, false)));
        r.on_sent(&key_msg(chr(7, KeyboardMode::Map, false)));
        r.on_sent(&mouse_msg(mouse(1, MOUSE_TYPE_UP)));
        // One empty report, then nothing.
        let h = held(r.report()).unwrap();
        assert!(h.keys.is_empty() && h.buttons == 0);
        assert!(r.report().is_none());
    }

    const ACTIONS: [ControlKey; 2] = [ControlKey::CtrlAltDel, ControlKey::LockScreen];

    #[test]
    fn qrd_the_two_commands_are_known() {
        for k in ACTIONS {
            for down in [true, false] {
                assert!(is_action(&control(k, down)), "{k:?}");
            }
        }
        for e in [
            control(ControlKey::Delete, true),
            control(ControlKey::Meta, true),
            chr('l' as _, KeyboardMode::Legacy, true),
            KeyEvent::new(),
        ] {
            assert!(!is_action(&e), "{e:?}");
        }
    }

    /// Doc 89a T1: letting go of a command would do it again.
    #[test]
    fn qrd_a_command_is_never_held_by_the_host() {
        for k in ACTIONS {
            let holders = Holders::default();
            let sent = |conn| {
                let mut g = guard(conn, &holders);
                g.on_key(&control(k, true), false);
                g
            };
            // The session ends.
            let mut g = sent(1);
            assert_eq!(g.drain(), vec![], "{k:?}");
            assert!(g.is_idle());
            // The controller falls silent.
            let mut g = sent(2);
            let from = Instant::now();
            g.heard = from;
            assert_eq!(silent(&mut g, from, 6_000), vec![], "{k:?}");
            // It reports the command, as every controller does, and then no more.
            let mut g = sent(3);
            let report = QrdHeld {
                keys: vec![control(k, true)],
                ..Default::default()
            };
            assert_eq!(g.on_report(&report), vec![], "{k:?}");
            assert_eq!(g.on_report(&QrdHeld::new()), vec![], "{k:?}");
            assert!(holders.lock().unwrap().holders.is_empty());
            // A key that is really held still goes up.
            g.on_key(&control(ControlKey::Shift, true), false);
            assert_eq!(
                g.drain(),
                vec![HeldInput::Key(control(ControlKey::Shift, false))]
            );
        }
    }

    /// Doc 89a T1b: a host up to b84 does a command again as soon as a report leaves it out.
    #[test]
    fn qrd_the_controller_goes_on_reporting_a_command() {
        for k in ACTIONS {
            let mut r = HeldReporter::default();
            r.on_sent(&key_msg(control(k, true)));
            for _ in 0..3 {
                let h = held(r.report()).unwrap();
                assert_eq!(h.keys, vec![control(k, true)]);
            }
        }
    }

    #[test]
    fn qrd_all_is_let_go_of_before_only_watching() {
        let option = |on| {
            let mut misc = Misc::new();
            misc.set_option(OptionMessage {
                disable_keyboard: on,
                ..Default::default()
            });
            let mut m = Message::new();
            m.set_misc(misc);
            m
        };
        let yes = option(option_message::BoolOption::Yes.into());
        let mut r = HeldReporter::default();
        assert!(r.before(&yes).is_empty());
        r.on_sent(&key_msg(control(ControlKey::Shift, true)));
        r.on_sent(&key_msg(chr(7, KeyboardMode::Map, true)));
        r.on_sent(&mouse_msg(mouse(1, MOUSE_TYPE_DOWN)));
        r.on_sent(&mouse_msg(mouse(4, MOUSE_TYPE_DOWN)));
        // Other options leave it alone, and so does taking control.
        for m in [
            option(Default::default()),
            option(option_message::BoolOption::No.into()),
            key_msg(control(ControlKey::Alt, false)),
        ] {
            assert!(r.before(&m).is_empty());
        }
        let out = r.before(&yes);
        assert_eq!(
            out,
            vec![
                key_msg(chr(7, KeyboardMode::Map, false)),
                key_msg(control(ControlKey::Shift, false)),
                mouse_msg(mouse(1, MOUSE_TYPE_UP)),
                mouse_msg(mouse(4, MOUSE_TYPE_UP)),
            ]
        );
        // Once only; what the host hears next is that nothing is down.
        assert!(r.before(&yes).is_empty());
        assert!(held(r.report()).is_none());
    }

    #[test]
    fn qrd_silence_releases_keys_first_and_buttons_later() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        g.on_key(&control(ControlKey::Shift, true), false);
        g.on_mouse(&mouse(1, MOUSE_TYPE_DOWN));
        let from = Instant::now();
        g.heard = from;
        assert_eq!(silent(&mut g, from, 2_000), vec![]);
        let up = HeldInput::Key(control(ControlKey::Shift, false));
        assert_eq!(g.on_tick(from + KEYS_TIMEOUT, from, 0), vec![up]);
        assert!(!g.is_idle());
        for ms in [3_000, 3_500, 4_000, 4_500] {
            assert!(g
                .on_tick(from + Duration::from_millis(ms), from, 0)
                .is_empty());
        }
        assert_eq!(
            g.on_tick(from + BUTTONS_TIMEOUT, from, 0),
            vec![HeldInput::ButtonUp(1)]
        );
        assert!(g.is_idle() && holders.lock().unwrap().holders.is_empty());
    }

    #[test]
    fn qrd_no_timeout_for_a_controller_without_reports_or_while_data_arrives() {
        let holders = Holders::default();
        let from = Instant::now();
        let mut old = guard(1, &holders);
        old.set_reports(false);
        old.on_key(&control(ControlKey::DownArrow, true), false);
        assert_eq!(silent(&mut old, from, 60_000), vec![]);
        assert_eq!(old.on_report(&QrdHeld::new()), vec![]);
        // It still gets the release at the end.
        assert_eq!(old.drain().len(), 1);

        // A 20 MB image is arriving: nothing complete for 10 seconds.
        let mut g = guard(2, &holders);
        g.on_key(&control(ControlKey::DownArrow, true), false);
        for n in 1..20 {
            let now = from + TICK * n;
            assert_eq!(g.on_tick(now, from, n as u64), vec![]);
        }
        // The host was busy for 4 s itself; its next ticks count from there.
        let now = from + TICK * 20 + Duration::from_secs(4);
        assert_eq!(g.on_tick(now, from, 19), vec![]);
        assert_eq!(g.on_tick(now + TICK, from, 19), vec![]);
    }

    #[test]
    fn qrd_after_a_wrong_release_only_modifiers_come_back() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        g.on_key(&control(ControlKey::Shift, true), false);
        g.on_key(&control(ControlKey::DownArrow, true), false);
        g.on_mouse(&mouse(1, MOUSE_TYPE_DOWN));
        let from = Instant::now();
        g.heard = from;
        let up = silent(&mut g, from, 6_000);
        // The modifier goes up after the key it belongs to.
        assert_eq!(
            up,
            vec![
                HeldInput::Key(control(ControlKey::DownArrow, false)),
                HeldInput::Key(control(ControlKey::Shift, false)),
                HeldInput::ButtonUp(1),
            ]
        );
        let report = QrdHeld {
            keys: vec![
                control(ControlKey::Shift, true),
                control(ControlKey::DownArrow, true),
            ],
            buttons: 1,
            ..Default::default()
        };
        assert_eq!(
            g.on_report(&report),
            vec![HeldInput::Key(control(ControlKey::Shift, true))]
        );
        assert_eq!(g.on_report(&report), vec![]);
        // The auto-repeat of the arrow puts it down again by itself.
        g.on_key(&control(ControlKey::DownArrow, true), false);
        assert_eq!(g.drain().len(), 2);
    }

    #[test]
    fn qrd_a_key_the_report_does_not_name_goes_up() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        g.on_key(&control(ControlKey::Alt, true), false);
        g.on_key(&control(ControlKey::Shift, true), false);
        g.on_mouse(&mouse(2, MOUSE_TYPE_DOWN));
        let report = QrdHeld {
            keys: vec![control(ControlKey::Alt, true)],
            ..Default::default()
        };
        assert_eq!(
            g.on_report(&report),
            vec![
                HeldInput::Key(control(ControlKey::Shift, false)),
                HeldInput::ButtonUp(2)
            ]
        );
        // A key the host never put down is not pressed because it is named.
        let report = QrdHeld {
            keys: vec![
                control(ControlKey::Alt, true),
                control(ControlKey::Meta, true),
            ],
            ..Default::default()
        };
        assert_eq!(g.on_report(&report), vec![]);
    }

    #[test]
    fn qrd_two_controllers_on_one_key() {
        let holders = Holders::default();
        let (mut a, mut b) = (guard(1, &holders), guard(2, &holders));
        for g in [&mut a, &mut b] {
            g.on_key(&control(ControlKey::Shift, true), false);
            g.on_mouse(&mouse(1, MOUSE_TYPE_DOWN));
        }
        assert_eq!(a.drain(), vec![]);
        assert_eq!(b.drain().len(), 2);
        // One that goes away without `drain` does not hold for ever.
        a.on_key(&control(ControlKey::Shift, true), false);
        b.on_key(&control(ControlKey::Shift, true), false);
        drop(a);
        assert_eq!(b.drain().len(), 1);
    }

    /// The sending of a video frame is stuck, and the ticks come from there.
    #[test]
    fn qrd_a_stuck_send_does_not_stop_the_clock() {
        let holders = Holders::default();
        let from = Instant::now();
        let at = |ms| from + Duration::from_millis(ms);
        let mut g = guard(1, &holders);
        g.on_key(&control(ControlKey::Shift, true), false);
        g.heard = from;
        assert!(g.on_tick(at(400), from, 0).is_empty());
        // Stuck from 800 on; the first tick is 900 after the last one, and yet not late.
        g.on_blocked(at(800));
        for ms in [1_300, 1_800, 2_300] {
            assert!(g.on_tick(at(ms), from, 0).is_empty());
        }
        assert_eq!(g.on_tick(at(2_800), from, 0).len(), 1);
        // It goes on; what was held is not counted from anew.
        assert!(g.on_tick(at(3_000), from, 0).is_empty());

        // Busy before it got stuck: not the controller's silence.
        g.on_key(&control(ControlKey::Shift, true), false);
        g.on_blocked(at(6_000));
        assert!(g.on_tick(at(6_500), from, 0).is_empty());
        assert!(g.on_tick(at(8_400), at(8_300), 0).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn qrd_a_stuck_send_lets_go_unless_the_controller_still_talks() {
        use tokio::time::sleep;
        let run = |conn, talks: bool| async move {
            let mut g = guard(conn, &Holders::default());
            g.on_key(&control(ControlKey::Shift, true), false);
            let from = Instant::now();
            let mut up_after = None;
            let sent = while_sending(
                &mut g,
                sleep(Duration::from_millis(3_700)),
                || (Some(if talks { Instant::now() } else { from }), 0),
                |inputs| {
                    if !inputs.is_empty() {
                        up_after = Some(from.elapsed());
                    }
                },
            );
            sent.await;
            up_after
        };
        let (silent, talking) = tokio::join!(run(1, false), run(2, true));
        let after = silent.expect("let go of while the send was stuck");
        assert!(after >= KEYS_TIMEOUT && after < KEYS_TIMEOUT + TICK * 2);
        assert_eq!(talking, None);
    }

    #[test]
    fn qrd_a_refused_release_is_tried_again_a_few_times() {
        let shared = Holders::default();
        let mut g = guard(1, &shared);
        let mine = Releases::with_shared(1, shared.clone());
        let other = Releases::with_shared(2, shared.clone());
        let late = || Instant::now() + Duration::from_secs(60);
        g.on_key(&control(ControlKey::Shift, true), false);
        g.on_mouse(&mouse(1, MOUSE_TYPE_DOWN));
        let up = g.drain();
        assert_eq!(up.len(), 2);
        // Being done: nothing to try again yet.
        assert!(mine.take_due(late()).is_empty());
        mine.done(&up[0], false);
        mine.done(&up[1], true);
        assert!(mine.take_due(Instant::now()).is_empty());
        assert!(mine.next_in(Instant::now()).unwrap() <= Duration::from_millis(100));
        assert!(other.next_in(Instant::now()).is_none() && other.take_due(late()).is_empty());

        let mut tries = 0;
        while mine.next_in(Instant::now()).is_some() {
            assert_eq!(mine.take_due(late()), up[..1]);
            mine.release(&up[0], || {
                tries += 1;
                false
            });
        }
        assert_eq!(tries, 8);

        // One that works in the end.
        g.on_key(&control(ControlKey::Shift, true), false);
        let up = g.drain();
        mine.done(&up[0], false);
        mine.release(&up[0], || true);
        assert!(mine.next_in(Instant::now()).is_none());
    }

    #[test]
    fn qrd_a_press_by_anybody_ends_the_retries() {
        let shared = Holders::default();
        let (mut a, mut b) = (guard(1, &shared), guard(2, &shared));
        let mine = Releases::with_shared(1, shared.clone());
        for (failed_before, again_by_a) in [(true, false), (false, false), (true, true)] {
            a.on_key(&control(ControlKey::Shift, true), false);
            let up = a.drain();
            if failed_before {
                mine.done(&up[0], false);
            }
            let g = if again_by_a { &mut a } else { &mut b };
            g.on_key(&control(ControlKey::Shift, true), false);
            // Even if it is let go of again: that goes the usual way.
            g.on_key(&control(ControlKey::Shift, false), false);
            if !failed_before {
                mine.done(&up[0], false);
            }
            assert!(mine.next_in(Instant::now()).is_none());
            mine.release(&up[0], || panic!("released under somebody's finger"));
        }
    }

    /// The first try is still queued behind other input when the other controller presses.
    #[test]
    fn qrd_a_press_by_anybody_also_ends_the_first_try() {
        let shared = Holders::default();
        let (mut a, mut b) = (guard(1, &shared), guard(2, &shared));
        let mine = Releases::with_shared(1, shared.clone());
        a.on_key(&control(ControlKey::Shift, true), false);
        a.on_mouse(&mouse(1, MOUSE_TYPE_DOWN));
        let up = a.drain();
        assert_eq!(up.len(), 2);
        b.on_key(&control(ControlKey::Shift, true), false);
        mine.release(&up[0], || panic!("released under somebody's finger"));
        // Nobody holds the button, so that one goes up, once.
        let mut done = 0;
        for _ in 0..2 {
            mine.release(&up[1], || {
                done += 1;
                true
            });
        }
        assert_eq!(done, 1);
        assert!(mine.next_in(Instant::now()).is_none());
    }

    #[test]
    fn qrd_lock_keys_and_the_switch() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        g.on_key(&control(ControlKey::CapsLock, true), false);
        g.on_key(&control(ControlKey::NumLock, true), false);
        g.on_key(&control(ControlKey::Return, true), true);
        assert!(g.is_idle());
        let mut off = HeldGuard::with_holders(2, false, holders.clone());
        off.set_reports(true);
        off.on_key(&control(ControlKey::Shift, true), false);
        off.on_mouse(&mouse(1, MOUSE_TYPE_DOWN));
        assert_eq!(off.drain(), vec![]);
    }

    #[test]
    fn qrd_legacy_hotkeys_are_held_and_typed_characters_are_not() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        let mut r = HeldReporter::default();
        let typed = chr('!' as _, KeyboardMode::Legacy, true);
        g.on_key(&typed, false);
        r.on_sent(&key_msg(typed));
        assert!(g.is_idle() && r.report().is_none());

        let mut hotkey = chr('z' as _, KeyboardMode::Legacy, true);
        hotkey.modifiers.push(ControlKey::Meta.into());
        g.on_key(&hotkey, false);
        // The release names the modifier too, or the host takes it for text.
        hotkey.down = false;
        assert_eq!(g.drain(), vec![HeldInput::Key(hotkey)]);
    }

    #[test]
    fn qrd_modifiers_that_come_back_name_each_other() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        g.on_key(&control(ControlKey::Shift, true), false);
        g.on_key(&control(ControlKey::Control, true), false);
        let from = Instant::now();
        g.heard = from;
        assert_eq!(silent(&mut g, from, 3_000).len(), 2);
        let report = QrdHeld {
            keys: vec![
                control(ControlKey::Shift, true),
                control(ControlKey::Control, true),
            ],
            ..Default::default()
        };
        let back = g.on_report(&report);
        assert_eq!(back.len(), 2);
        for input in back {
            let HeldInput::Key(e) = input else { panic!() };
            assert_eq!(e.modifiers.len(), 1);
            assert_ne!(e.modifiers[0].enum_value(), Ok(e.control_key()));
        }
    }

    #[test]
    fn qrd_release_of_a_hotkey_carries_no_text() {
        let holders = Holders::default();
        let mut g = guard(1, &holders);
        let mut e = KeyEvent {
            down: true,
            mode: KeyboardMode::Translate.into(),
            ..Default::default()
        };
        e.set_win2win_hotkey(0x43 << 16 | 'c' as u32);
        g.on_key(&e, false);
        let out = g.drain();
        let [HeldInput::Key(up)] = &out[..] else {
            panic!("{out:?}");
        };
        assert_eq!(up.win2win_hotkey(), 0x43 << 16);
        assert!(!up.down && up.mode == KeyboardMode::Translate.into());
    }
}
