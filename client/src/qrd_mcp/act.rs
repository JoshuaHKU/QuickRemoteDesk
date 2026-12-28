//! Input messages for the host. Built here and not by the functions behind the session
//! window, which mix in the keys the user holds and the window's key swapping.
//!
//! 发给被控端的输入消息，在这里单独构造，不用会话窗口的那套函数：那套会混入用户按住的
//! 键和窗口的按键对调。

use super::tools::{key_name, Button, Modifiers};
use crate::{
    client::{Key, KEY_MAP},
    input::*,
};
use hbb_common::message_proto::*;

fn controls(m: Modifiers) -> Vec<hbb_common::protobuf::EnumOrUnknown<ControlKey>> {
    [
        (m.alt, ControlKey::Alt),
        (m.shift, ControlKey::Shift),
        (m.ctrl, ControlKey::Control),
        (m.command, ControlKey::Meta),
    ]
    .into_iter()
    .filter(|x| x.0)
    .map(|x| x.1.into())
    .collect()
}

fn mouse(mask: i32, (x, y): (i32, i32), m: Modifiers) -> Message {
    let mut msg = Message::new();
    msg.set_mouse_event(MouseEvent {
        mask,
        x,
        y,
        modifiers: controls(m),
        ..Default::default()
    });
    msg
}

pub fn move_to(at: (i32, i32)) -> Message {
    mouse(MOUSE_TYPE_MOVE, at, Modifiers::default())
}

pub fn button(b: Button, down: bool, at: (i32, i32), m: Modifiers) -> Message {
    let b = match b {
        Button::Left => MOUSE_BUTTON_LEFT,
        Button::Right => MOUSE_BUTTON_RIGHT,
        Button::Middle => MOUSE_BUTTON_WHEEL,
    };
    let t = if down { MOUSE_TYPE_DOWN } else { MOUSE_TYPE_UP };
    mouse(b << 3 | t, at, m)
}

/// Steps to the right and down; on the wire both are the other way round.
pub fn wheel(dx: i32, dy: i32) -> Message {
    mouse(MOUSE_TYPE_WHEEL, (-dx, -dy), Modifiers::default())
}

/// A key pressed and released in one message, so that none can stay down.
pub fn key(name: &str, m: Modifiers) -> Option<Message> {
    let name = key_name(name)?;
    let mut e = KeyEvent {
        press: true,
        modifiers: controls(m),
        mode: KeyboardMode::Legacy.into(),
        ..Default::default()
    };
    match KEY_MAP.get(name.as_str()) {
        Some(Key::ControlKey(k)) => e.set_control_key(*k),
        Some(Key::Chr(c)) | Some(Key::_Raw(c)) => e.set_chr(*c),
        None => e.set_chr(name.chars().next()? as u32),
    }
    let mut msg = Message::new();
    msg.set_key_event(e);
    Some(msg)
}

pub fn text(s: &str) -> Message {
    let mut e = KeyEvent::new();
    e.set_seq(s.to_owned());
    let mut msg = Message::new();
    msg.set_key_event(e);
    msg
}

pub fn clipboard(s: &str) -> Message {
    let mut msg = Message::new();
    msg.set_clipboard(Clipboard {
        content: s.as_bytes().to_vec().into(),
        format: ClipboardFormat::Text.into(),
        ..Default::default()
    });
    msg
}

/// Does nothing over there. The host says when it got to it, and so to all input before it.
pub fn probe(seq: u32) -> Message {
    let mut msg = Message::new();
    msg.set_mouse_event(MouseEvent {
        mask: MOUSE_TYPE_UP,
        qrd_seq: seq,
        ..Default::default()
    });
    msg
}

/// The paste shortcut of the host; on Linux the one that terminals know as well.
pub fn paste(platform: &str) -> Option<Message> {
    let (name, m) = match platform {
        "Mac OS" => (
            "v",
            Modifiers {
                command: true,
                ..Default::default()
            },
        ),
        "Linux" => (
            "insert",
            Modifiers {
                shift: true,
                ..Default::default()
            },
        ),
        _ => (
            "v",
            Modifiers {
                ctrl: true,
                ..Default::default()
            },
        ),
    };
    key(name, m)
}

/// Tells the host that an AI operates the session, or no longer does.
pub fn mark(on: bool) -> Message {
    use option_message::BoolOption;
    let mut misc = Misc::new();
    misc.set_option(OptionMessage {
        qrd_agent: if on { BoolOption::Yes } else { BoolOption::No }.into(),
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_misc(misc);
    msg
}

/// Made by [`super::frame::Tap::ask`], which remembers the sid.
pub fn screenshot(display: usize, sid: String) -> Message {
    let mut msg = Message::new();
    msg.set_screenshot_request(ScreenshotRequest {
        display: display as i32,
        sid,
        ..Default::default()
    });
    msg
}

/// Marks the answers to our own screenshot requests; the display number and
/// the request's number follow.
const SCREENSHOT_SID: &str = "qrd-mcp:";

/// The session id of our `n`-th screenshot request for `display`; `Tap`
/// accepts an answer only for an id it asked with (doc 46 MCP-02).
pub fn screenshot_sid(display: usize, n: u64) -> String {
    format!("{SCREENSHOT_SID}{display}:{n}")
}

/// A screenshot answer meant for the AI tools, and for nothing else in the session.
pub fn is_screenshot_sid(sid: &str) -> bool {
    sid.starts_with(SCREENSHOT_SID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_mcp_act_keys() {
        let ctrl = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        let m = key("c", ctrl).unwrap();
        let e = m.key_event();
        assert!(e.press && !e.down && e.chr() == 'c' as u32);
        assert_eq!(e.modifiers, vec![ControlKey::Control.into()]);
        let m = key("enter", Modifiers::default()).unwrap();
        assert_eq!(m.key_event().control_key(), ControlKey::Return);
        assert!(key("nonsense", ctrl).is_none());
        let m = paste("Linux").unwrap();
        assert_eq!(m.key_event().control_key(), ControlKey::Insert);
        assert_eq!(m.key_event().modifiers, vec![ControlKey::Shift.into()]);
    }

    #[test]
    fn qrd_mcp_act_mouse() {
        let m = button(Button::Right, true, (3, -4), Modifiers::default());
        let e = m.mouse_event();
        assert_eq!((e.mask, e.x, e.y), (2 << 3 | 1, 3, -4));
        let m = wheel(0, 3);
        assert_eq!((m.mouse_event().mask, m.mouse_event().y), (3, -3));
        // No button: the host injects nothing for it.
        let m = probe(9);
        assert_eq!((m.mouse_event().mask >> 3, m.mouse_event().qrd_seq), (0, 9));
        let m = screenshot(2, screenshot_sid(2, 7));
        assert_eq!(m.screenshot_request().display, 2);
        assert!(is_screenshot_sid(&m.screenshot_request().sid));
        assert!(!is_screenshot_sid("a-session-id"));
    }
}
