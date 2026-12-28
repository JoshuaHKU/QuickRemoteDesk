//! A paste waits for the clipboard that was sent before it (design 63 item 3).
//!
//! The host writes the clipboard in one thread and types in another, so Ctrl+V could be done
//! first and paste what was there before. Now everything that presses something waits for the
//! writes that came before it; that covers a paste with the mouse as well. If a write takes too
//! long the input goes on, except for a paste shortcut, which would paste the wrong thing. After a
//! write that failed, one paste of the same connection is left out for the same reason; the next one
//! goes through, as the user knows by then.
//!
//! 粘贴要等先发来的剪贴板写完（设计 63 第 3 项）。
//!
//! 被控端写剪贴板和模拟按键在两个线程里，Ctrl+V 可能先执行，贴出旧内容。现在凡是按下类的输入都等它之前的
//! 写入完成，用鼠标粘贴也包括在内。写入太慢时输入照常继续，只有粘贴快捷键例外，因为会贴错。写入失败后，
//! 同一连接的一次粘贴也因此略过；再下一次放行，那时用户已经知道了。

use crate::{
    clipboard::WriteGate,
    qrd_held::{held_key, position, HeldKey},
};
use hbb_common::{config::Config, message_proto::*, tokio::time::Instant};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

/// Host option: how long to wait, in milliseconds; 0 = never.
const OPT_PASTE_WAIT_MS: &str = "qrd-paste-wait-ms";
const DEFAULT_WAIT_MS: u64 = 1_500;
const MAX_WAIT_MS: u64 = 10_000;
/// Skipped pastes that follow each other this closely are one, and reported once.
const SAME_PASTE: Duration = Duration::from_secs(1);

/// Shown by the controller, which translates it; an older one shows it in English.
pub const SKIPPED: &str = "Paste skipped: the clipboard has not arrived yet. Please paste again.";

/// As above.
pub const FAILED: &str = "Paste skipped: the text could not be put on the clipboard of the remote computer. Please copy it again.";

/// The Windows virtual key of V.
const VK_V: u32 = 0x56;

pub fn wait_limit() -> Duration {
    parse_limit(&Config::get_option(OPT_PASTE_WAIT_MS))
}

fn parse_limit(option: &str) -> Duration {
    Duration::from_millis(
        option
            .trim()
            .parse()
            .map_or(DEFAULT_WAIT_MS, |ms: u64| ms.min(MAX_WAIT_MS)),
    )
}

/// What is to be done with a key event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Go,
    /// A paste that would paste something else. The user is to be told this.
    Skip(&'static str),
    /// Belongs to a paste that was skipped.
    Swallow,
}

/// One per connection, in the thread that does its input.
#[derive(Default)]
pub struct PasteFilter {
    /// The connection.
    id: i32,
    shortcuts: Shortcuts,
    /// Pressed and passed on.
    down: HashSet<HeldKey>,
    /// Pressed but skipped, so their auto-repeat is left out as well. True: an earlier press
    /// was passed on, so the release has to be passed on too.
    skipped: HashMap<HeldKey, bool>,
    /// The last skipped paste, and the clipboard write it waited for. Its auto-repeat may come as single presses.
    told: Option<(Instant, u64)>,
    /// The same for the last paste after a write that failed.
    told_failed: Option<(Instant, u64)>,
    /// Waited for in vain up to here. Other keys do not wait for these writes again, or a
    /// clipboard that hangs would delay every single one.
    given_up: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Modifier {
    Control,
    Shift,
    Meta,
}

fn from_control_key(k: ControlKey) -> Option<Modifier> {
    match k {
        ControlKey::Control | ControlKey::RControl => Some(Modifier::Control),
        ControlKey::Shift | ControlKey::RShift => Some(Modifier::Shift),
        ControlKey::Meta | ControlKey::RWin => Some(Modifier::Meta),
        _ => None,
    }
}

fn modifier(e: &KeyEvent, key: Option<rdev::Key>) -> Option<Modifier> {
    if let Some(key_event::Union::ControlKey(k)) = &e.union {
        return k.enum_value().ok().and_then(from_control_key);
    }
    match key? {
        rdev::Key::ControlLeft | rdev::Key::ControlRight => Some(Modifier::Control),
        rdev::Key::ShiftLeft | rdev::Key::ShiftRight => Some(Modifier::Shift),
        rdev::Key::MetaLeft | rdev::Key::MetaRight => Some(Modifier::Meta),
        _ => None,
    }
}

/// Knows a paste shortcut in a row of key events. `key` is the key at the event's position, on the
/// computer that is controlled.
#[derive(Default)]
pub struct Shortcuts {
    /// Modifiers that are down by events of their own (map and translate mode).
    modifiers: HashSet<Modifier>,
}

impl Shortcuts {
    /// After [`Self::is_paste`]. True: it is one of the modifiers.
    pub fn note(&mut self, e: &KeyEvent, key: Option<rdev::Key>) -> bool {
        let Some(m) = modifier(e, key) else {
            return false;
        };
        if !e.press {
            if e.down {
                self.modifiers.insert(m);
            } else {
                self.modifiers.remove(&m);
            }
        }
        true
    }

    /// Ctrl+V, Cmd+V, Ctrl+Shift+V or Shift+Insert.
    pub fn is_paste(&self, e: &KeyEvent, key: Option<rdev::Key>) -> bool {
        // Legacy mode names the modifiers in the event itself.
        let down = |m: Modifier| {
            self.modifiers.contains(&m)
                || e.modifiers
                    .iter()
                    .filter_map(|k| k.enum_value().ok())
                    .any(|k| from_control_key(k) == Some(m))
        };
        let insert = match &e.union {
            Some(key_event::Union::ControlKey(k)) => k.enum_value() == Ok(ControlKey::Insert),
            _ => key == Some(rdev::Key::Insert),
        };
        let v = match (&e.union, held_key(e)) {
            (Some(key_event::Union::Win2winHotkey(v)), _) => v >> 16 == VK_V,
            // How a Windows controller sends a hotkey to a Linux host in translate mode.
            (Some(key_event::Union::Seq(s)), _) => s.eq_ignore_ascii_case("v"),
            (_, Some(HeldKey::Char(c))) => c == 'v' as u32,
            _ => key == Some(rdev::Key::KeyV),
        };
        (v && (down(Modifier::Control) || down(Modifier::Meta)))
            || (insert && down(Modifier::Shift))
    }
}

impl PasteFilter {
    pub fn new(id: i32) -> Self {
        Self {
            id,
            ..Default::default()
        }
    }

    /// Before a key event is done. `newest` is the last clipboard write that had begun when it
    /// arrived at `queued`; `press`: pressed and released by this one event.
    pub fn on_key(
        &mut self,
        gate: &WriteGate,
        e: &KeyEvent,
        press: bool,
        newest: u64,
        queued: Instant,
        limit: Duration,
    ) -> Verdict {
        let key = held_key(e);
        if let Some(key) = key.filter(|_| !press) {
            if e.down && self.skipped.contains_key(&key) {
                return Verdict::Swallow;
            }
            if !e.down {
                self.down.remove(&key);
                if self.skipped.remove(&key) == Some(false) {
                    return Verdict::Swallow;
                }
            }
        }
        let presses = e.down || press;
        let at = position(e);
        let paste = presses && self.shortcuts.is_paste(e, at);
        if !press {
            self.shortcuts.note(e, at);
        }
        let written = !presses || self.written(gate, newest, queued, limit, paste) || !paste;
        let failed = (paste && written && !limit.is_zero())
            .then(|| gate.failed(self.id, newest))
            .flatten()
            .filter(|of| {
                self.told_failed
                    .map_or(true, |(t, last)| last != *of || t.elapsed() < SAME_PASTE)
            });
        let go = written && failed.is_none();
        if let Some(key) = key.filter(|_| e.down && !press) {
            if go {
                self.down.insert(key);
            } else {
                self.skipped.insert(key, self.down.contains(&key));
            }
        }
        if go {
            return Verdict::Go;
        }
        let (told, of, why) = match failed {
            Some(of) => (&mut self.told_failed, of, FAILED),
            None => (&mut self.told, newest, SKIPPED),
        };
        let repeated = told
            .replace((Instant::now(), of))
            .map_or(false, |(t, last)| last == of && t.elapsed() < SAME_PASTE);
        if repeated {
            Verdict::Swallow
        } else {
            Verdict::Skip(why)
        }
    }

    /// Before a mouse button goes down: the menu it opens or clicks may paste.
    pub fn on_mouse_down(
        &mut self,
        gate: &WriteGate,
        newest: u64,
        queued: Instant,
        limit: Duration,
    ) {
        self.written(gate, newest, queued, limit, false);
    }

    /// Waits; false when the clipboard is still not written.
    fn written(
        &mut self,
        gate: &WriteGate,
        newest: u64,
        queued: Instant,
        limit: Duration,
        paste: bool,
    ) -> bool {
        if limit.is_zero() || (!paste && newest <= self.given_up) {
            return true;
        }
        // From when the event came, so that Ctrl and V together do not wait twice.
        if gate.wait_written(newest, (queued + limit).into()) {
            return true;
        }
        self.given_up = self.given_up.max(newest);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_millis(60);
    const ME: i32 = 7;

    fn control(k: ControlKey, down: bool) -> KeyEvent {
        let mut e = KeyEvent {
            down,
            ..Default::default()
        };
        e.set_control_key(k);
        e
    }

    fn chr(c: char, down: bool, modifiers: &[ControlKey]) -> KeyEvent {
        let mut e = KeyEvent {
            down,
            modifiers: modifiers.iter().map(|k| (*k).into()).collect(),
            ..Default::default()
        };
        e.set_chr(c as u32);
        e
    }

    fn at(key: rdev::Key, down: bool) -> KeyEvent {
        #[cfg(target_os = "macos")]
        let code = rdev::macos_keycode_from_key(key).unwrap() as u32;
        #[cfg(target_os = "windows")]
        let code = rdev::win_scancode_from_key(key).unwrap();
        #[cfg(target_os = "linux")]
        let code = rdev::linux_keycode_from_key(key).unwrap() as u32;
        let mut e = KeyEvent {
            down,
            mode: KeyboardMode::Map.into(),
            ..Default::default()
        };
        e.set_chr(code);
        e
    }

    fn go(f: &mut PasteFilter, g: &WriteGate, e: &KeyEvent) -> Verdict {
        f.on_key(g, e, false, g.newest(), Instant::now(), LIMIT)
    }

    #[test]
    fn qrd_a_paste_the_clipboard_does_not_reach_is_skipped_with_its_release() {
        let gate = WriteGate::new();
        let mut f = PasteFilter::default();
        gate.begin_write();
        assert_eq!(
            go(&mut f, &gate, &at(rdev::Key::ControlLeft, true)),
            Verdict::Go
        );
        for v in [Verdict::Skip(SKIPPED), Verdict::Swallow] {
            assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, true)), v);
        }
        assert_eq!(
            go(&mut f, &gate, &at(rdev::Key::KeyV, false)),
            Verdict::Swallow
        );
        // Again, now that it is written.
        gate.finish_write(1, None, true);
        assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, true)), Verdict::Go);
        assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, false)), Verdict::Go);
        // Without Ctrl it is a letter.
        go(&mut f, &gate, &at(rdev::Key::ControlLeft, false));
        gate.begin_write();
        assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, true)), Verdict::Go);
    }

    /// Ctrl+V is held; a new clipboard comes and is not written in time. The key is really down,
    /// so its release must get through.
    #[test]
    fn qrd_the_release_of_a_key_that_went_down_is_passed_on() {
        let gate = WriteGate::new();
        let mut f = PasteFilter::default();
        go(&mut f, &gate, &at(rdev::Key::ControlLeft, true));
        assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, true)), Verdict::Go);
        gate.begin_write();
        for v in [Verdict::Skip(SKIPPED), Verdict::Swallow] {
            assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, true)), v);
        }
        assert_eq!(go(&mut f, &gate, &at(rdev::Key::KeyV, false)), Verdict::Go);
        assert!(f.skipped.is_empty() && f.down.len() == 1);
    }

    #[test]
    fn qrd_a_paste_waits_for_the_write_before_it() {
        let gate = std::sync::Arc::new(WriteGate::new());
        let gen = gate.begin_write();
        let writer = gate.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            writer.finish_write(gen, None, true);
        });
        let mut f = PasteFilter::default();
        let e = chr('v', true, &[ControlKey::Control]);
        let started = Instant::now();
        let v = f.on_key(&gate, &e, false, gen, started, Duration::from_secs(10));
        assert_eq!(v, Verdict::Go);
        assert!(started.elapsed() >= Duration::from_millis(90));
        t.join().unwrap();
        // One that began after the key came is none of its business.
        gate.begin_write();
        let v = f.on_key(&gate, &e, false, gen, Instant::now(), LIMIT);
        assert_eq!(v, Verdict::Go);
    }

    #[test]
    fn qrd_a_clipboard_that_hangs_delays_other_keys_once() {
        let gate = WriteGate::new();
        gate.begin_write();
        let mut f = PasteFilter::default();
        let started = Instant::now();
        for _ in 0..50 {
            assert_eq!(go(&mut f, &gate, &chr('a', true, &[])), Verdict::Go);
            assert_eq!(go(&mut f, &gate, &chr('a', false, &[])), Verdict::Go);
            f.on_mouse_down(&gate, 1, Instant::now(), LIMIT);
        }
        assert!(started.elapsed() < LIMIT * 10);
        // Off: nothing waits, nothing is skipped.
        let e = chr('v', true, &[ControlKey::Meta]);
        let v = f.on_key(&gate, &e, false, 1, Instant::now(), Duration::ZERO);
        assert_eq!(v, Verdict::Go);
    }

    #[test]
    fn qrd_one_paste_after_a_failed_write_is_skipped() {
        let gate = WriteGate::new();
        let mut f = PasteFilter::new(ME);
        let paste = chr('v', true, &[ControlKey::Control]);
        let letter = chr('a', true, &[]);
        let up = chr('v', false, &[ControlKey::Control]);
        gate.finish_write(gate.begin_write(), Some(ME), false);
        assert_eq!(go(&mut f, &gate, &letter), Verdict::Go);
        assert_eq!(go(&mut f, &gate, &paste), Verdict::Skip(FAILED));
        // Held down.
        assert_eq!(go(&mut f, &gate, &paste), Verdict::Swallow);
        assert_eq!(go(&mut f, &gate, &up), Verdict::Swallow);
        // Told a while ago: whoever pastes now wants what is there.
        f.told_failed.as_mut().unwrap().0 -= SAME_PASTE;
        assert_eq!(go(&mut f, &gate, &paste), Verdict::Go);
        assert_eq!(go(&mut f, &gate, &up), Verdict::Go);
        // A new clipboard that is written, and one that is not.
        gate.finish_write(gate.begin_write(), Some(ME), true);
        assert_eq!(go(&mut f, &gate, &paste), Verdict::Go);
        assert_eq!(go(&mut f, &gate, &up), Verdict::Go);
        gate.finish_write(gate.begin_write(), Some(ME), false);
        assert_eq!(go(&mut f, &gate, &paste), Verdict::Skip(FAILED));
        // The failed one came after the paste.
        let v = f.on_key(&gate, &paste, true, 2, Instant::now(), LIMIT);
        assert_eq!(v, Verdict::Go);
    }

    #[test]
    fn qrd_a_failed_write_only_matters_to_its_own_connection_and_until_something_is_copied() {
        let gate = WriteGate::new();
        let paste = chr('v', false, &[ControlKey::Control]);
        let on = |id: i32| {
            let mut f = PasteFilter::new(id);
            f.on_key(&gate, &paste, true, gate.newest(), Instant::now(), LIMIT)
        };
        gate.finish_write(gate.begin_write(), Some(ME), false);
        assert_eq!((on(ME), on(8)), (Verdict::Skip(FAILED), Verdict::Go));
        // Copied on the host itself, text or files.
        gate.copied_here();
        assert_eq!(on(ME), Verdict::Go);
        // Another connection's clipboard is there now.
        gate.finish_write(gate.begin_write(), Some(ME), false);
        gate.finish_write(gate.begin_write(), Some(8), true);
        assert_eq!(on(ME), Verdict::Go);
        // Half a minute later whoever pastes means what is there.
        gate.finish_write(gate.begin_write(), Some(ME), false);
        assert_eq!(on(ME), Verdict::Skip(FAILED));
        gate.age_failed(Duration::from_secs(31));
        assert_eq!(on(ME), Verdict::Go);
        // One of the controlling side, in the same process: nobody's.
        gate.finish_write(gate.begin_write(), None, false);
        assert_eq!(on(0), Verdict::Go);
    }

    /// Soon after the first, but of a newer clipboard: an AI that tries again has to be told.
    #[test]
    fn qrd_a_skipped_paste_of_another_clipboard_is_told_again() {
        let gate = WriteGate::new();
        let mut f = PasteFilter::default();
        let e = chr('v', false, &[ControlKey::Control]);
        for n in 1..=2 {
            gate.begin_write();
            let v = f.on_key(&gate, &e, true, n, Instant::now(), LIMIT);
            assert_eq!(v, Verdict::Skip(SKIPPED));
        }
    }

    #[test]
    fn qrd_paste_shortcuts_in_every_mode() {
        let none = Shortcuts::default();
        let paste = |e: &KeyEvent| none.is_paste(e, position(e));
        assert!(paste(&chr('v', true, &[ControlKey::Control])));
        assert!(paste(&chr(
            'V',
            true,
            &[ControlKey::RControl, ControlKey::Shift]
        )));
        assert!(paste(&chr('v', true, &[ControlKey::Meta])));
        assert!(!paste(&chr('v', true, &[ControlKey::Shift])));
        assert!(!paste(&chr('c', true, &[ControlKey::Control])));
        let mut insert = control(ControlKey::Insert, true);
        assert!(!paste(&insert));
        insert.modifiers.push(ControlKey::Shift.into());
        assert!(paste(&insert));

        let mut f = Shortcuts::default();
        f.modifiers.insert(Modifier::Control);
        assert!(f.is_paste(&at(rdev::Key::KeyV, true), Some(rdev::Key::KeyV)));
        let mut hotkey = KeyEvent::new();
        hotkey.set_win2win_hotkey(VK_V << 16);
        assert!(f.is_paste(&hotkey, None));
        let mut text = KeyEvent::new();
        text.set_seq("v".to_owned());
        assert!(f.is_paste(&text, None) && !none.is_paste(&text, None));
        text.set_seq("vv".to_owned());
        assert!(!f.is_paste(&text, None));
    }

    #[test]
    fn qrd_one_event_that_presses_and_releases_leaves_nothing_behind() {
        let gate = WriteGate::new();
        gate.begin_write();
        let mut f = PasteFilter::default();
        let e = chr('v', false, &[ControlKey::Control]);
        // Auto-repeat on a Linux host: left out every time, reported once.
        for expected in [Verdict::Skip(SKIPPED), Verdict::Swallow, Verdict::Swallow] {
            let v = f.on_key(&gate, &e, true, 1, Instant::now(), LIMIT);
            assert_eq!(v, expected);
        }
        assert!(f.skipped.is_empty());
    }

    #[test]
    fn qrd_wait_option() {
        for (s, ms) in [
            ("", 1_500),
            ("0", 0),
            ("300", 300),
            ("x", 1_500),
            ("99999", 10_000),
        ] {
            assert_eq!(parse_limit(s), Duration::from_millis(ms), "{s}");
        }
    }
}
