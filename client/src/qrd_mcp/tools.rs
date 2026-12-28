//! The tools: their description for the AI and the checks on their arguments (doc 38 B.4).
//!
//! 工具清单：给 AI 看的说明，以及参数检查。参数一律来自 AI，不可信，检查通过才变成
//! `Call`。

use super::Fail;
use serde_json::{json, Map, Value};

pub const MAX_TEXT: usize = 2000;
pub const MAX_CLIPBOARD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Button {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Modifiers {
    pub alt: bool,
    pub ctrl: bool,
    pub shift: bool,
    pub command: bool,
}

/// A position in a screenshot.
#[derive(Debug, Clone, PartialEq)]
pub struct At {
    pub frame: String,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    Jpeg,
    Png,
}

/// What goes to the mouse and keyboard.
#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    Move(At),
    Click {
        at: At,
        button: Button,
        count: u32,
        modifiers: Modifiers,
    },
    Drag {
        at: At,
        to: (f64, f64),
        button: Button,
        duration_ms: u64,
    },
    Scroll {
        at: At,
        dx: i32,
        dy: i32,
    },
    Key {
        key: String,
        modifiers: Modifiers,
    },
    Text {
        text: String,
        paste: bool,
    },
    ClipboardSet {
        text: String,
    },
}

/// A checked tool call.
#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    List,
    Attach(String),
    Detach(String),
    State(String),
    Screenshot {
        session: String,
        display: Option<usize>,
        max_width: u32,
        format: Format,
        quality: u8,
        fresh: bool,
    },
    Wait {
        session: String,
        display: Option<usize>,
        timeout_ms: u64,
        threshold: f64,
    },
    ClipboardGet(String),
    Input(String, Input),
}

/// Reads arguments, remembering which ones exist so that a misspelt one is an error and not
/// silently ignored.
///
/// 读取参数并记下有哪些：写错名字的参数报错，而不是悄悄忽略。
struct Args<'a> {
    map: &'a Map<String, Value>,
    known: Vec<&'static str>,
}

fn bad(text: String) -> Fail {
    Fail::new("bad_argument", text)
}

impl<'a> Args<'a> {
    fn get(&mut self, name: &'static str) -> Option<&'a Value> {
        self.known.push(name);
        self.map.get(name).filter(|v| !v.is_null())
    }

    fn text(&mut self, name: &'static str, max: usize) -> Result<String, Fail> {
        let s = self
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| bad(format!("`{name}` is missing or is not a string.")))?;
        if s.is_empty() || s.len() > max {
            return Err(bad(format!("`{name}` must have 1 to {max} bytes.")));
        }
        Ok(s.to_owned())
    }

    fn number(
        &mut self,
        name: &'static str,
        default: Option<f64>,
        min: f64,
        max: f64,
    ) -> Result<f64, Fail> {
        let v = match (self.get(name), default) {
            (Some(v), _) => v
                .as_f64()
                .ok_or_else(|| bad(format!("`{name}` is not a number.")))?,
            (None, Some(d)) => d,
            (None, None) => return Err(bad(format!("`{name}` is missing."))),
        };
        if !(min..=max).contains(&v) {
            return Err(bad(format!("`{name}` must be from {min} to {max}.")));
        }
        Ok(v)
    }

    fn flag(&mut self, name: &'static str) -> Result<bool, Fail> {
        match self.get(name) {
            None => Ok(false),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| bad(format!("`{name}` is not true or false."))),
        }
    }

    /// The position of `choices` that was given; the first one is the default.
    fn choice(&mut self, name: &'static str, choices: &[&str]) -> Result<usize, Fail> {
        match self.get(name) {
            None => Ok(0),
            Some(v) => choices
                .iter()
                .position(|c| v.as_str() == Some(*c))
                .ok_or_else(|| bad(format!("`{name}` must be one of: {}.", choices.join(", ")))),
        }
    }

    fn session(&mut self) -> Result<String, Fail> {
        self.text("session", 64)
    }

    fn display(&mut self) -> Result<Option<usize>, Fail> {
        match self.map.get("display") {
            None | Some(Value::Null) => {
                self.known.push("display");
                Ok(None)
            }
            Some(_) => Ok(Some(self.number("display", None, 0.0, 63.0)? as usize)),
        }
    }

    fn at(&mut self) -> Result<At, Fail> {
        Ok(At {
            frame: self.text("frame_id", 64)?,
            x: self.number("x", None, 0.0, 1e5)?,
            y: self.number("y", None, 0.0, 1e5)?,
        })
    }

    fn button(&mut self) -> Result<Button, Fail> {
        Ok([Button::Left, Button::Right, Button::Middle]
            [self.choice("button", &["left", "right", "middle"])?])
    }

    fn modifiers(&mut self) -> Result<Modifiers, Fail> {
        let mut m = Modifiers::default();
        let Some(v) = self.get("modifiers") else {
            return Ok(m);
        };
        let list = v
            .as_array()
            .ok_or_else(|| bad("`modifiers` is not a list.".to_owned()))?;
        for v in list {
            match v.as_str() {
                Some("alt") => m.alt = true,
                Some("ctrl") => m.ctrl = true,
                Some("shift") => m.shift = true,
                Some("command") => m.command = true,
                _ => {
                    return Err(bad(
                        "`modifiers` may have: alt, ctrl, shift, command.".to_owned()
                    ))
                }
            }
        }
        Ok(m)
    }

    fn finish(&self) -> Result<(), Fail> {
        match self.map.keys().find(|k| !self.known.contains(&k.as_str())) {
            Some(k) => Err(bad(format!(
                "Unknown argument `{k}`; known: {}.",
                self.known.join(", ")
            ))),
            None => Ok(()),
        }
    }
}

/// `None` when there is no such tool.
///
/// 把一次工具调用变成检查过的 `Call`；没有这个工具时返回 `None`。
pub fn parse(name: &str, args: &Value) -> Option<Result<Call, Fail>> {
    let empty = Map::new();
    let map = match args {
        Value::Null => &empty,
        Value::Object(m) => m,
        _ => return Some(Err(bad("The arguments are not an object.".to_owned()))),
    };
    let mut a = Args {
        map,
        known: Vec::new(),
    };
    let call = parse_tool(name, &mut a)?;
    Some(call.and_then(|c| a.finish().map(|_| c)))
}

/// `None`: there is no such tool.
fn parse_tool(name: &str, a: &mut Args) -> Option<Result<Call, Fail>> {
    Some((|| {
        Ok(match name {
            "list_sessions" => Call::List,
            "attach_session" => Call::Attach(a.session()?),
            "detach_session" => Call::Detach(a.session()?),
            "session_state" => Call::State(a.session()?),
            "clipboard_get" => Call::ClipboardGet(a.session()?),
            "screenshot" => Call::Screenshot {
                session: a.session()?,
                display: a.display()?,
                max_width: a.number("max_width", Some(1280.0), 320.0, 3840.0)? as u32,
                format: [Format::Jpeg, Format::Png][a.choice("format", &["jpeg", "png"])?],
                quality: a.number("quality", Some(75.0), 20.0, 95.0)? as u8,
                fresh: a.flag("fresh")?,
            },
            "wait_for_screen_change" => Call::Wait {
                session: a.session()?,
                display: a.display()?,
                timeout_ms: a.number("timeout_ms", Some(10000.0), 100.0, 20000.0)? as u64,
                threshold: a.number("threshold", Some(0.002), 0.0005, 1.0)?,
            },
            "mouse_move" => Call::Input(a.session()?, Input::Move(a.at()?)),
            "mouse_click" => Call::Input(
                a.session()?,
                Input::Click {
                    at: a.at()?,
                    button: a.button()?,
                    count: a.number("count", Some(1.0), 1.0, 3.0)? as u32,
                    modifiers: a.modifiers()?,
                },
            ),
            "mouse_drag" => Call::Input(
                a.session()?,
                Input::Drag {
                    at: a.at()?,
                    to: (
                        a.number("to_x", None, 0.0, 1e5)?,
                        a.number("to_y", None, 0.0, 1e5)?,
                    ),
                    button: a.button()?,
                    duration_ms: a.number("duration_ms", Some(400.0), 100.0, 5000.0)? as u64,
                },
            ),
            "mouse_scroll" => Call::Input(
                a.session()?,
                Input::Scroll {
                    at: a.at()?,
                    dx: a.number("dx", Some(0.0), -50.0, 50.0)? as i32,
                    dy: a.number("dy", Some(0.0), -50.0, 50.0)? as i32,
                },
            ),
            "key_press" => {
                let session = a.session()?;
                let key = a.text("key", 32)?;
                if key_name(&key).is_none() {
                    return Err(bad(format!(
                        "Unknown key `{key}`. Use one character, or one of: {}.",
                        KEYS.iter().map(|k| k.0).collect::<Vec<_>>().join(", ")
                    )));
                }
                Call::Input(
                    session,
                    Input::Key {
                        key,
                        modifiers: a.modifiers()?,
                    },
                )
            }
            "type_text" => Call::Input(
                a.session()?,
                Input::Text {
                    text: {
                        let text = a.text("text", MAX_TEXT * 4)?;
                        if text.chars().count() > MAX_TEXT {
                            return Err(bad(format!(
                                "`text` is longer than {MAX_TEXT} characters."
                            )));
                        }
                        text
                    },
                    paste: a.choice("mode", &["auto", "paste"])? == 1,
                },
            ),
            "clipboard_set" => Call::Input(
                a.session()?,
                Input::ClipboardSet {
                    text: a.text("text", MAX_CLIPBOARD)?,
                },
            ),
            _ => return Err(Fail::new("", "")),
        })
    })())
    .filter(|r: &Result<Call, Fail>| !matches!(r, Err(f) if f.code.is_empty()))
}

/// Names for the AI and the names `input_key` knows them by (`KEY_MAP` in client.rs).
const KEYS: &[(&str, &str)] = &[
    ("enter", "VK_RETURN"),
    ("tab", "VK_TAB"),
    ("escape", "VK_ESCAPE"),
    ("backspace", "VK_BACK"),
    ("delete", "VK_DELETE"),
    ("space", "VK_SPACE"),
    ("up", "VK_UP"),
    ("down", "VK_DOWN"),
    ("left", "VK_LEFT"),
    ("right", "VK_RIGHT"),
    ("home", "VK_HOME"),
    ("end", "VK_END"),
    ("page_up", "VK_PRIOR"),
    ("page_down", "VK_NEXT"),
    ("insert", "VK_INSERT"),
    ("f1", "VK_F1"),
    ("f2", "VK_F2"),
    ("f3", "VK_F3"),
    ("f4", "VK_F4"),
    ("f5", "VK_F5"),
    ("f6", "VK_F6"),
    ("f7", "VK_F7"),
    ("f8", "VK_F8"),
    ("f9", "VK_F9"),
    ("f10", "VK_F10"),
    ("f11", "VK_F11"),
    ("f12", "VK_F12"),
];

/// The name `input_key` takes: a single printable ASCII character stands for itself.
pub fn key_name(key: &str) -> Option<String> {
    let mut chars = key.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return c.is_ascii_graphic().then(|| key.to_owned());
    }
    let lower = key.to_ascii_lowercase();
    KEYS.iter().find(|k| k.0 == lower).map(|k| k.1.to_owned())
}

/// The answer to `tools/list`.
pub fn list() -> Value {
    let session = json!({"type": "string", "description": "Session id from list_sessions."});
    let display = json!({"type": "integer", "minimum": 0,
        "description": "Display number from session_state; the one shown in the window if omitted."});
    let frame = json!({"type": "string",
        "description": "frame_id of the screenshot that the position was read from."});
    let x =
        json!({"type": "number", "description": "Pixels from the left edge of that screenshot."});
    let y =
        json!({"type": "number", "description": "Pixels from the top edge of that screenshot."});
    let button = json!({"type": "string", "enum": ["left", "right", "middle"], "default": "left"});
    let modifiers = json!({"type": "array",
        "items": {"type": "string", "enum": ["alt", "ctrl", "shift", "command"]},
        "description": "Keys held meanwhile. `command` is Command on a Mac, the Windows key or Super elsewhere."});
    let tool = |name: &str, text: &str, props: Value, required: &[&str], read_only: bool| {
        json!({
            "name": name,
            "description": text,
            "inputSchema": {"type": "object", "properties": props, "required": required,
                "additionalProperties": false},
            "annotations": {"readOnlyHint": read_only, "openWorldHint": true},
        })
    };
    json!([
        tool("list_sessions",
            "Lists the remote desktop sessions that the user has open in QRDesk. This cannot open \
                a connection: if the list is empty, ask the user to connect to the computer in \
                QRDesk first.",
            json!({}), &[], true),
        tool("attach_session",
            "Asks the user to let you operate a session. Waits up to 25 seconds; on \
                approval_pending call it again, which keeps waiting for the same question. \
                Everything else needs this first. Call detach_session when done.",
            json!({"session": session}), &["session"], false),
        tool("detach_session", "Stops operating a session. The connection stays open for the user.",
            json!({"session": session}), &["session"], false),
        tool("session_state",
            "State of a session, its displays, permissions, and the age of the last picture.",
            json!({"session": session}), &["session"], true),
        tool("screenshot",
            "The current picture of a remote display, with the frame_id that mouse tools need. A \
                high age_ms is normal: the remote computer sends no new pictures while nothing on \
                its screen changes, so do not retry with `fresh` because of it.",
            json!({"session": session, "display": display,
                "max_width": {"type": "integer", "minimum": 320, "maximum": 3840, "default": 1280},
                "format": {"type": "string", "enum": ["jpeg", "png"], "default": "jpeg"},
                "quality": {"type": "integer", "minimum": 20, "maximum": 95, "default": 75},
                "fresh": {"type": "boolean", "default": false,
                    "description": "Makes the remote computer send a new picture. Only to check that the picture is not stuck; at most once in 5 seconds."}}),
            &["session"], true),
        tool("wait_for_screen_change",
            "Waits until the picture of a display differs from your last screenshot of it, for \
                example after a click that opens a program. Answers changed=false after timeout_ms.",
            json!({"session": session, "display": display,
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 20000, "default": 10000},
                "threshold": {"type": "number", "minimum": 0.0005, "maximum": 1, "default": 0.002,
                    "description": "Share of the picture that has to change."}}),
            &["session"], true),
        tool("mouse_move", "Moves the mouse.",
            json!({"session": session, "frame_id": frame, "x": x, "y": y}),
            &["session", "frame_id", "x", "y"], false),
        tool("mouse_click", "Moves the mouse and clicks. Take a screenshot afterwards to see the result.",
            json!({"session": session, "frame_id": frame, "x": x, "y": y, "button": button,
                "count": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
                "modifiers": modifiers}),
            &["session", "frame_id", "x", "y"], false),
        tool("mouse_drag", "Presses the button at x, y and releases it at to_x, to_y.",
            json!({"session": session, "frame_id": frame, "x": x, "y": y, "to_x": x, "to_y": y,
                "button": button,
                "duration_ms": {"type": "integer", "minimum": 100, "maximum": 5000, "default": 400}}),
            &["session", "frame_id", "x", "y", "to_x", "to_y"], false),
        tool("mouse_scroll", "Moves the mouse and turns the wheel.",
            json!({"session": session, "frame_id": frame, "x": x, "y": y,
                "dx": {"type": "integer", "minimum": -50, "maximum": 50, "default": 0,
                    "description": "Steps to the right."},
                "dy": {"type": "integer", "minimum": -50, "maximum": 50, "default": 0,
                    "description": "Steps down."}}),
            &["session", "frame_id", "x", "y"], false),
        tool("key_press",
            "Presses a key or a key combination. `key` is one character or one of enter, tab, \
                escape, backspace, delete, space, up, down, left, right, home, end, page_up, \
                page_down, insert, f1 to f12.",
            json!({"session": session, "key": {"type": "string"}, "modifiers": modifiers}),
            &["session", "key"], false),
        tool("type_text",
            "Types text where the remote keyboard focus is. Never use it for passwords: ask the \
                user to enter them. On a Linux computer `auto` is subject to the input method that \
                is switched on there (with a Chinese one, letters become candidates): use `paste` \
                then. `paste` replaces the remote clipboard, as does `auto` for text that is not \
                plain ASCII on Linux; the answer says so in clipboard_replaced. \
                If `done` is false, the paste is not confirmed: look before you try again.",
            json!({"session": session, "text": {"type": "string", "maxLength": MAX_TEXT},
                "mode": {"type": "string", "enum": ["auto", "paste"], "default": "auto"}}),
            &["session", "text"], false),
        tool("clipboard_set", "Puts text on the remote computer's clipboard. The user's own clipboard is not changed.",
            json!({"session": session, "text": {"type": "string"}}), &["session", "text"], false),
        tool("clipboard_get",
            "The text that was last copied on the remote computer since attach_session. The user's own clipboard cannot be read.",
            json!({"session": session}), &["session"], true),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_mcp_tools_listed_are_parsed() {
        for t in list().as_array().unwrap() {
            let name = t["name"].as_str().unwrap();
            let mut args = Map::new();
            for r in t["inputSchema"]["required"].as_array().unwrap() {
                let r = r.as_str().unwrap();
                let v = match (
                    r,
                    t["inputSchema"]["properties"][r]["type"].as_str().unwrap(),
                ) {
                    ("key", _) => json!("enter"),
                    (_, "string") => json!("a"),
                    _ => json!(1),
                };
                args.insert(r.to_owned(), v);
            }
            let r = parse(name, &Value::Object(args.clone())).expect(name);
            assert!(r.is_ok(), "{name}: {r:?}");
            // Every described argument is one the parser knows.
            args.insert("no_such".to_owned(), json!(1));
            let e = parse(name, &Value::Object(args)).unwrap().unwrap_err();
            for p in t["inputSchema"]["properties"].as_object().unwrap().keys() {
                assert!(e.text.contains(p.as_str()), "{name} {p}: {}", e.text);
            }
        }
        assert!(parse("approve", &json!({})).is_none());
    }

    #[test]
    fn qrd_mcp_tools_check_arguments() {
        let bad = |name, args| {
            assert_eq!(
                parse(name, &args).unwrap().unwrap_err().code,
                "bad_argument"
            )
        };
        bad("attach_session", json!({}));
        bad("attach_session", json!({"session": 3}));
        bad("screenshot", json!({"session": "a", "max_width": 100}));
        bad("screenshot", json!({"session": "a", "format": "gif"}));
        bad(
            "type_text",
            json!({"session": "a", "text": "x".repeat(MAX_TEXT + 1)}),
        );
        bad("key_press", json!({"session": "a", "key": "power"}));
        bad(
            "mouse_click",
            json!({"session": "a", "frame_id": "f", "x": 1, "y": 1, "count": 9}),
        );
        bad("list_sessions", json!([1]));
        assert!(parse(
            "type_text",
            &json!({"session": "a", "text": "中".repeat(MAX_TEXT)})
        )
        .unwrap()
        .is_ok());
    }

    #[test]
    fn qrd_mcp_tools_key_names_exist() {
        for (_, vk) in KEYS {
            assert!(crate::client::KEY_MAP.contains_key(vk), "{vk}");
        }
        assert_eq!(key_name("a").as_deref(), Some("a"));
        assert_eq!(key_name("Enter").as_deref(), Some("VK_RETURN"));
        assert_eq!(key_name("中"), None);
    }
}
