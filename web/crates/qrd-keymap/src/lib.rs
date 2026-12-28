//! `KeyboardEvent.code` to the key position on the controlled computer (doc 63 §3.9).
//!
//! The browser names keys by where they sit on the keyboard (W3C UI Events code values), and the
//! "map" keyboard mode sends exactly that, in the controlled side's numbers: Windows scan codes
//! (set 1, 0xE0xx for extended keys), macOS virtual key codes, and X11 key codes (evdev + 8).
//! `web/native` compares the table with the one the native client uses.

/// The controlled computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Mac,
    Linux,
}

impl Platform {
    /// From `PeerInfo.platform`; anything unknown is taken for Linux, as the native client does.
    pub fn from_name(s: &str) -> Self {
        match s {
            "Windows" => Self::Windows,
            "Mac OS" => Self::Mac,
            _ => Self::Linux,
        }
    }
}

const NONE: u16 = 0xffff;

/// Code, Windows, macOS, Linux; sorted by code.
#[rustfmt::skip]
const KEYS: &[(&str, u16, u16, u16)] = &[
    ("AltLeft", 0x38, 0x3a, 0x40),
    ("AltRight", 0xe038, 0x3d, 0x6c),
    ("ArrowDown", 0xe050, 0x7d, 0x74),
    ("ArrowLeft", 0xe04b, 0x7b, 0x71),
    ("ArrowRight", 0xe04d, 0x7c, 0x72),
    ("ArrowUp", 0xe048, 0x7e, 0x6f),
    ("AudioVolumeDown", 0xe02e, 0x49, 0x7a),
    ("AudioVolumeMute", 0xe020, 0x4a, 0x79),
    ("AudioVolumeUp", 0xe030, 0x48, 0x7b),
    ("Backquote", 0x29, 0x32, 0x31),
    ("Backslash", 0x2b, 0x2a, 0x33),
    ("Backspace", 0xe, 0x33, 0x16),
    ("BracketLeft", 0x1a, 0x21, 0x22),
    ("BracketRight", 0x1b, 0x1e, 0x23),
    ("CapsLock", 0x3a, 0x39, 0x42),
    ("Comma", 0x33, 0x2b, 0x3b),
    ("ContextMenu", 0xe05d, 0x6e, 0x87),
    ("ControlLeft", 0x1d, 0x3b, 0x25),
    ("ControlRight", 0xe01d, 0x3e, 0x69),
    ("Convert", 0x79, 0x68, 0x64),
    ("Delete", 0xe053, 0x75, 0x77),
    ("Digit0", 0xb, 0x1d, 0x13),
    ("Digit1", 0x2, 0x12, 0xa),
    ("Digit2", 0x3, 0x13, 0xb),
    ("Digit3", 0x4, 0x14, 0xc),
    ("Digit4", 0x5, 0x15, 0xd),
    ("Digit5", 0x6, 0x17, 0xe),
    ("Digit6", 0x7, 0x16, 0xf),
    ("Digit7", 0x8, 0x1a, 0x10),
    ("Digit8", 0x9, 0x1c, 0x11),
    ("Digit9", 0xa, 0x19, 0x12),
    ("End", 0xe04f, 0x77, 0x73),
    ("Enter", 0x1c, 0x24, 0x24),
    ("Equal", 0xd, 0x18, 0x15),
    ("Escape", 0x1, 0x35, 0x9),
    ("F1", 0x3b, 0x7a, 0x43),
    ("F10", 0x44, 0x6d, 0x4c),
    ("F11", 0x57, 0x67, 0x5f),
    ("F12", 0x58, 0x6f, 0x60),
    ("F13", 0x64, 0x69, 0xbf),
    ("F14", 0x65, 0x6b, 0xc0),
    ("F15", 0x66, 0x71, 0xc1),
    ("F16", 0x67, 0x6a, 0xc2),
    ("F17", 0x68, 0x40, 0xc3),
    ("F18", 0x69, 0x4f, 0xc4),
    ("F19", 0x6a, 0x50, 0xc5),
    ("F2", 0x3c, 0x78, 0x44),
    ("F20", 0x6b, 0x5a, 0xc6),
    ("F21", 0x6c, NONE, 0xc7),
    ("F22", 0x6d, NONE, 0xc8),
    ("F23", 0x6e, NONE, 0xc9),
    ("F24", 0x76, NONE, 0xca),
    ("F3", 0x3d, 0x63, 0x45),
    ("F4", 0x3e, 0x76, 0x46),
    ("F5", 0x3f, 0x60, 0x47),
    ("F6", 0x40, 0x61, 0x48),
    ("F7", 0x41, 0x62, 0x49),
    ("F8", 0x42, 0x64, 0x4a),
    ("F9", 0x43, 0x65, 0x4b),
    ("Home", 0xe047, 0x73, 0x6e),
    ("Insert", 0xe052, 0x72, 0x76),
    ("IntlBackslash", 0x56, 0xa, 0x5e),
    ("IntlRo", 0x73, 0x5e, 0x61),
    ("IntlYen", 0x7d, 0x5d, 0x84),
    ("KanaMode", 0x70, NONE, 0x65),
    ("KeyA", 0x1e, 0x0, 0x26),
    ("KeyB", 0x30, 0xb, 0x38),
    ("KeyC", 0x2e, 0x8, 0x36),
    ("KeyD", 0x20, 0x2, 0x28),
    ("KeyE", 0x12, 0xe, 0x1a),
    ("KeyF", 0x21, 0x3, 0x29),
    ("KeyG", 0x22, 0x5, 0x2a),
    ("KeyH", 0x23, 0x4, 0x2b),
    ("KeyI", 0x17, 0x22, 0x1f),
    ("KeyJ", 0x24, 0x26, 0x2c),
    ("KeyK", 0x25, 0x28, 0x2d),
    ("KeyL", 0x26, 0x25, 0x2e),
    ("KeyM", 0x32, 0x2e, 0x3a),
    ("KeyN", 0x31, 0x2d, 0x39),
    ("KeyO", 0x18, 0x1f, 0x20),
    ("KeyP", 0x19, 0x23, 0x21),
    ("KeyQ", 0x10, 0xc, 0x18),
    ("KeyR", 0x13, 0xf, 0x1b),
    ("KeyS", 0x1f, 0x1, 0x27),
    ("KeyT", 0x14, 0x11, 0x1c),
    ("KeyU", 0x16, 0x20, 0x1e),
    ("KeyV", 0x2f, 0x9, 0x37),
    ("KeyW", 0x11, 0xd, 0x19),
    ("KeyX", 0x2d, 0x7, 0x35),
    ("KeyY", 0x15, 0x10, 0x1d),
    ("KeyZ", 0x2c, 0x6, 0x34),
    ("Lang1", 0xf2, 0x68, 0x82),
    ("Lang2", 0xf1, 0x66, 0x83),
    ("Lang3", 0x78, NONE, 0x62),
    ("Lang4", 0x77, NONE, 0x63),
    ("Lang5", 0x76, NONE, 0x5d),
    ("MetaLeft", 0xe05b, 0x37, 0x85),
    ("MetaRight", 0xe05c, 0x36, 0x86),
    ("Minus", 0xc, 0x1b, 0x14),
    ("NonConvert", 0x7b, 0x66, 0x66),
    ("NumLock", 0x45, 0x47, 0x4d),
    ("Numpad0", 0x52, 0x52, 0x5a),
    ("Numpad1", 0x4f, 0x53, 0x57),
    ("Numpad2", 0x50, 0x54, 0x58),
    ("Numpad3", 0x51, 0x55, 0x59),
    ("Numpad4", 0x4b, 0x56, 0x53),
    ("Numpad5", 0x4c, 0x57, 0x54),
    ("Numpad6", 0x4d, 0x58, 0x55),
    ("Numpad7", 0x47, 0x59, 0x4f),
    ("Numpad8", 0x48, 0x5b, 0x50),
    ("Numpad9", 0x49, 0x5c, 0x51),
    ("NumpadAdd", 0x4e, 0x45, 0x56),
    ("NumpadComma", 0x7e, 0x5f, 0x81),
    ("NumpadDecimal", 0x53, 0x41, 0x5b),
    ("NumpadDivide", 0xe035, 0x4b, 0x6a),
    ("NumpadEnter", 0xe01c, 0x4c, 0x68),
    ("NumpadEqual", 0x59, 0x51, 0x7d),
    ("NumpadMultiply", 0x37, 0x43, 0x3f),
    ("NumpadSubtract", 0x4a, 0x4e, 0x52),
    ("PageDown", 0xe051, 0x79, 0x75),
    ("PageUp", 0xe049, 0x74, 0x70),
    ("Pause", NONE, 0x71, 0x7f),
    ("Period", 0x34, 0x2f, 0x3c),
    ("PrintScreen", 0xe037, NONE, 0x6b),
    ("Quote", 0x28, 0x27, 0x30),
    ("ScrollLock", 0x46, NONE, 0x4e),
    ("Semicolon", 0x27, 0x29, 0x2f),
    ("ShiftLeft", 0x2a, 0x38, 0x32),
    ("ShiftRight", 0x36, 0x3c, 0x3e),
    ("Slash", 0x35, 0x2c, 0x3d),
    ("Space", 0x39, 0x31, 0x41),
    ("Tab", 0xf, 0x30, 0x17),
];

/// The key position of `code` on `p`, `None` if that system has no such key.
pub fn position(code: &str, p: Platform) -> Option<u32> {
    let i = KEYS.binary_search_by_key(&code, |k| k.0).ok()?;
    let k = &KEYS[i];
    let v = match p {
        Platform::Windows => k.1,
        Platform::Mac => k.2,
        Platform::Linux => k.3,
    };
    (v != NONE).then_some(v.into())
}

/// All codes of the table, for the comparison with the native client.
pub fn codes() -> impl Iterator<Item = &'static str> {
    KEYS.iter().map(|k| k.0)
}

pub fn is_modifier(code: &str) -> bool {
    matches!(
        code,
        "ShiftLeft"
            | "ShiftRight"
            | "ControlLeft"
            | "ControlRight"
            | "AltLeft"
            | "AltRight"
            | "MetaLeft"
            | "MetaRight"
    )
}

pub fn is_letter(code: &str) -> bool {
    code.len() == 4 && code.starts_with("Key")
}

/// The keys NumLock changes.
pub fn is_numpad(code: &str) -> bool {
    code == "NumpadDecimal" || (code.len() == 7 && code.starts_with("Numpad"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_sorted_and_has_no_key_twice() {
        assert!(KEYS.windows(2).all(|w| w[0].0 < w[1].0));
        // Keys that share a place, as in the native client's tables.
        let shared = ["F24", "Lang1", "Lang2", "Lang5", "Pause"];
        for p in [Platform::Windows, Platform::Mac, Platform::Linux] {
            let mut seen: Vec<u32> = codes()
                .filter(|c| !shared.contains(c))
                .filter_map(|c| position(c, p))
                .collect();
            let n = seen.len();
            seen.sort_unstable();
            seen.dedup();
            assert_eq!(seen.len(), n, "{p:?}: two keys at one place");
        }
    }

    #[test]
    fn known_positions() {
        for (code, win, mac, linux) in [
            ("KeyA", 0x1e, 0, 38),
            ("Enter", 0x1c, 36, 36),
            ("ArrowUp", 0xe048, 126, 111),
            ("MetaLeft", 0xe05b, 55, 133),
            ("ControlRight", 0xe01d, 62, 105),
        ] {
            assert_eq!(position(code, Platform::Windows), Some(win));
            assert_eq!(position(code, Platform::Mac), Some(mac));
            assert_eq!(position(code, Platform::Linux), Some(linux));
        }
        assert_eq!(position("Pause", Platform::Windows), None);
        assert_eq!(position("NoSuchKey", Platform::Mac), None);
    }
}
