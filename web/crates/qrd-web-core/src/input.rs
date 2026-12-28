//! Keys and the mouse, in the terms of the controlled computer (doc 63 §3.9).

use qrd_keymap::{is_letter, is_modifier, is_numpad, position, Platform};
use qrd_proto::message::*;
use std::collections::BTreeMap;

const MOVE: i32 = 0;
const DOWN: i32 = 1;
const UP: i32 = 2;
const WHEEL: i32 = 3;
/// A wheel that rested this long starts anew: its first event scrolls at once.
const WHEEL_REST: u64 = 150;
/// Pixels of scrolling that make one notch after that.
const NOTCH: f64 = 40.0;
const MAX_NOTCHES: i32 = 5;
/// AltGr arrives as Ctrl and Alt within this time.
const ALTGR_WITHIN: u64 = 20;
/// Longest text in one event, in characters.
const TEXT_PIECE: usize = 2000;
const TEXT_MAX: usize = 100_000;

/// The computer the browser runs on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Local {
    Mac,
    Windows,
    #[default]
    Other,
}

/// What the browser says about a key.
#[derive(Clone, Debug, Default)]
pub struct Key<'a> {
    pub code: &'a str,
    pub down: bool,
    pub caps: bool,
    pub num: bool,
    pub altgr: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

pub struct Input {
    local: Local,
    pub platform: Platform,
    /// Cmd and Ctrl change places.
    pub swap: bool,
    /// What is down on the other computer, by the browser's name of the key.
    held: BTreeMap<String, KeyEvent>,
    buttons: u32,
    page_meta: bool,
    ctrl_at: Option<u64>,
    at: Option<(i32, i32)>,
    wheel_at: Option<u64>,
    wheel: (f64, f64),
    /// The last report named something, so an empty one is owed.
    reported: bool,
}

fn key_msg(e: KeyEvent) -> Message {
    let mut m = Message::new();
    m.set_key_event(e);
    m
}

impl Input {
    pub fn new(local: Local) -> Self {
        Self {
            local,
            platform: Platform::Linux,
            swap: false,
            held: BTreeMap::new(),
            buttons: 0,
            page_meta: false,
            ctrl_at: None,
            at: None,
            wheel_at: None,
            wheel: (0., 0.),
            reported: false,
        }
    }

    fn swapped<'a>(&self, code: &'a str) -> &'a str {
        match code {
            _ if !self.swap => code,
            "MetaLeft" => "ControlLeft",
            "MetaRight" => "ControlRight",
            "ControlLeft" => "MetaLeft",
            "ControlRight" => "MetaRight",
            _ => code,
        }
    }

    /// The modifiers that are down. The host lets go of any it is not told about when a mouse
    /// button goes down, so they go along with every one.
    fn modifiers(&self) -> Vec<qrd_proto::protobuf::EnumOrUnknown<ControlKey>> {
        [
            ("Shift", ControlKey::Shift),
            ("Control", ControlKey::Control),
            ("Alt", ControlKey::Alt),
            ("Meta", ControlKey::Meta),
        ]
        .into_iter()
        .filter(|(n, _)| {
            self.held.keys().any(|k| {
                k.strip_prefix(n)
                    .is_some_and(|r| r == "Left" || r == "Right")
            })
        })
        .map(|(_, k)| k.into())
        .collect()
    }

    /// `None`: the other system has no such key.
    fn event(&self, code: &str, k: &Key) -> Option<KeyEvent> {
        let mut e = KeyEvent {
            down: k.down,
            mode: KeyboardMode::Map.into(),
            ..Default::default()
        };
        if code == "Pause" && self.platform == Platform::Windows {
            // Windows has no ordinary scan code for it (as in the native client).
            e.mode = KeyboardMode::Legacy.into();
            e.modifiers = self.modifiers();
            e.set_control_key(ControlKey::Pause);
            return Some(e);
        }
        e.set_chr(position(code, self.platform)?);
        if is_letter(code) && k.caps {
            e.modifiers.push(ControlKey::CapsLock.into());
        }
        // A Mac has no NumLock: its number pad always types numbers.
        if is_numpad(code) && (k.num || self.local == Local::Mac) {
            e.modifiers.push(ControlKey::NumLock.into());
        }
        Some(e)
    }

    pub fn key(&mut self, now: u64, k: Key, out: &mut Vec<Message>) {
        let code = self.swapped(k.code);
        if self.local == Local::Mac && k.code.starts_with("Meta") {
            self.page_meta = k.down;
            if !k.down {
                // While Cmd is down a Mac browser does not say when other keys come up.
                // Cmd 按着时，Mac 浏览器不报告其他键松开，所以 Cmd 松开时把它们都松开。
                self.release(|c| !is_modifier(c), out);
            }
        }
        if k.down && k.altgr && k.code == "AltRight" && self.local == Local::Windows {
            // Windows makes AltGr out of Ctrl and Alt; the Ctrl was never pressed.
            if self.ctrl_at.is_some_and(|t| now <= t + ALTGR_WITHIN) {
                self.release(|c| c == "ControlLeft", out);
            }
        }
        if k.down && code == "ControlLeft" && !self.held.contains_key(code) {
            self.ctrl_at = Some(now);
        }
        let Some(e) = self.event(code, &k) else {
            return;
        };
        // On a Mac, CapsLock comes down when it goes on and up when it goes off: one press each.
        let caps = k.code == "CapsLock" && self.local == Local::Mac;
        if caps || (k.down && self.page_meta && !is_modifier(k.code)) {
            let mut up = e.clone();
            up.down = false;
            let mut down = e;
            down.down = true;
            out.extend([key_msg(down), key_msg(up)]);
        } else if k.down {
            self.held.insert(code.to_owned(), e.clone());
            out.push(key_msg(e));
        } else if self.held.remove(code).is_some() {
            out.push(key_msg(e));
        }
    }

    fn release(&mut self, which: impl Fn(&str) -> bool, out: &mut Vec<Message>) {
        let codes: Vec<String> = self.held.keys().filter(|c| which(c)).cloned().collect();
        for c in codes {
            if let Some(mut e) = self.held.remove(&c) {
                e.down = false;
                out.push(key_msg(e));
            }
        }
    }

    /// Lets go of every key and button: the window lost the focus, was hidden, or the session
    /// ends.
    ///
    /// 松开所有按键和鼠标键：窗口失去焦点、藏到后台或会话结束时调用。
    pub fn release_all(&mut self, out: &mut Vec<Message>) {
        self.release(|c| !is_modifier(c), out);
        self.release(|_| true, out);
        self.page_meta = false;
        for bit in 0..5 {
            if self.buttons & 1 << bit != 0 {
                self.buttons &= !(1 << bit);
                out.push(self.mouse_msg(1 << bit << 3 | UP, 0, 0));
            }
        }
    }

    /// Finished text of an input method.
    pub fn text(&self, text: &str, out: &mut Vec<Message>) {
        let all: Vec<char> = text.chars().take(TEXT_MAX).collect();
        for piece in all.chunks(TEXT_PIECE) {
            let mut e = KeyEvent::new();
            e.set_seq(piece.iter().collect());
            out.push(key_msg(e));
        }
    }

    /// A key the browser never hands to a page.
    pub fn special(&self, key: ControlKey, out: &mut Vec<Message>) {
        let mut e = KeyEvent {
            down: true,
            press: true,
            mode: KeyboardMode::Legacy.into(),
            ..Default::default()
        };
        e.set_control_key(key);
        out.push(key_msg(e));
    }

    /// Presses `codes` in order and lets go of them again.
    pub fn chord(&mut self, now: u64, codes: &[&str], out: &mut Vec<Message>) {
        self.release_all(out);
        let swap = std::mem::replace(&mut self.swap, false);
        let local = std::mem::replace(&mut self.local, Local::Other);
        for down in [true, false] {
            for i in 0..codes.len() {
                let code = codes[if down { i } else { codes.len() - 1 - i }];
                self.key(
                    now,
                    Key {
                        code,
                        down,
                        ..Default::default()
                    },
                    out,
                );
            }
        }
        self.swap = swap;
        self.local = local;
    }

    /// A click with modifiers, which are down only for it.
    pub fn click(&mut self, now: u64, button: u32, with: &[&str], out: &mut Vec<Message>) {
        let swap = std::mem::replace(&mut self.swap, false);
        let local = std::mem::replace(&mut self.local, Local::Other);
        let keys = |i: &mut Self, down: bool, out: &mut Vec<Message>| {
            for code in with {
                let k = Key {
                    code,
                    down,
                    ..Default::default()
                };
                i.key(now, k, out);
            }
        };
        keys(self, true, out);
        self.button(button, true, out);
        self.button(button, false, out);
        keys(self, false, out);
        self.swap = swap;
        self.local = local;
    }

    fn mouse_msg(&self, mask: i32, x: i32, y: i32) -> Message {
        let mut m = Message::new();
        m.set_mouse_event(MouseEvent {
            mask,
            x,
            y,
            modifiers: self.modifiers(),
            ..Default::default()
        });
        m
    }

    /// `fx`, `fy`: where on the picture, 0 to 1. From the size of the display, not of the
    /// picture, which may have been scaled down for sending.
    pub fn mouse_move(&mut self, d: Rect, fx: f64, fy: f64, out: &mut Vec<Message>) {
        // Windows snaps windows only at the very edge, one past the last pixel.
        let edge = i32::from(self.platform != Platform::Windows);
        let on = |f: f64, at: i32, len: i32| {
            let f = if f.is_finite() { f.clamp(0., 1.) } else { 0. };
            let len = len.max(1);
            at.saturating_add(((f * f64::from(len)) as i32).min(len - edge))
        };
        let to = (on(fx, d.x, d.w), on(fy, d.y, d.h));
        if self.at.replace(to) != Some(to) {
            out.push(self.mouse_msg(MOVE, to.0, to.1));
        }
    }

    /// The host's cursor may be anywhere now: send the next position even if it is the last one.
    pub fn forget_position(&mut self) {
        self.at = None;
    }

    /// `button` as in `MouseEvent.button`. The host presses where its cursor is, so the caller
    /// moves it there first.
    pub fn button(&mut self, button: u32, down: bool, out: &mut Vec<Message>) {
        let bit = match button {
            0 => 1,
            1 => 4,
            2 => 2,
            3 => 8,
            4 => 16,
            _ => return,
        };
        if down {
            self.buttons |= bit;
        } else if self.buttons & bit == 0 {
            return;
        } else {
            self.buttons &= !bit;
        }
        let kind = if down { DOWN } else { UP };
        out.push(self.mouse_msg((bit as i32) << 3 | kind, 0, 0));
    }

    /// Pixels scrolled, down and right positive. The host counts notches, up and left positive.
    pub fn wheel(&mut self, now: u64, dx: f64, dy: f64, out: &mut Vec<Message>) {
        if !(dx.is_finite() && dy.is_finite()) {
            return;
        }
        let rested = self.wheel_at.is_none_or(|t| now >= t + WHEEL_REST);
        self.wheel_at = Some(now);
        let first = |d: f64| if d == 0. { 0. } else { NOTCH.copysign(d) };
        // One axis at a time: a hand on a trackpad never moves exactly straight.
        let (dx, dy) = if dx.abs() > dy.abs() {
            (dx, 0.)
        } else {
            (0., dy)
        };
        if rested {
            self.wheel = (first(dx), first(dy));
        } else {
            self.wheel.0 += dx;
            self.wheel.1 += dy;
        }
        let take = |v: &mut f64| {
            let n = ((*v / NOTCH) as i32).clamp(-MAX_NOTCHES, MAX_NOTCHES);
            *v = if n.abs() == MAX_NOTCHES {
                0.
            } else {
                *v - f64::from(n) * NOTCH
            };
            -n
        };
        let mut w = self.wheel;
        let (x, y) = (take(&mut w.0), take(&mut w.1));
        self.wheel = w;
        if (x, y) != (0, 0) {
            out.push(self.mouse_msg(WHEEL, x, y));
        }
    }

    /// Once a second: what is down. `None` when nothing is and the host knows it. Without these
    /// reports the host lets go of everything by itself (doc 63 item 2).
    ///
    /// 每秒上报一次按着哪些键；没有按着、对方也已知道时为 `None`。收不到上报，对方会自己全部松开。
    pub fn report(&mut self) -> Option<Message> {
        let holding = !self.held.is_empty() || self.buttons != 0;
        if !holding && !self.reported {
            return None;
        }
        self.reported = holding;
        let mut misc = Misc::new();
        misc.set_qrd_held(QrdHeld {
            keys: self.held.values().cloned().collect(),
            buttons: self.buttons,
            ..Default::default()
        });
        let mut m = Message::new();
        m.set_misc(misc);
        Some(m)
    }
}
