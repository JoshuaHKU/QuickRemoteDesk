//! The name a file gets, whatever name the other side sends (doc 71 §6.6). The same rules on every
//! system and in both directions: a name that is harmless on this Mac may be copied to a Windows
//! computer tomorrow.
//!
//! 对方报来的名字一律经过这里（文档 71 §6.6）。三个系统、两个方向同一套规则：在这台 Mac 上无害的名字，
//! 明天可能被拷到 Windows 上。

use unicode_normalization::UnicodeNormalization;

/// In UTF-8. File systems allow 255; the rest is for the `(1)` and for `.partial` names.
pub const MAX_NAME: usize = 200;
/// What is longer than this after the last dot is not an extension.
const MAX_EXT: usize = 32;
const DEVICES: [&str; 6] = ["con", "prn", "aux", "nul", "conin$", "conout$"];

/// The name to use, or `None` if it is a path or nothing at all. What this returns comes back
/// unchanged when it is passed in again.
///
/// 返回可用的名字；若是路径或根本不成名字则返回 `None`。返回的结果再传进来，不会再变。
pub fn clean(raw: &str) -> Option<String> {
    if raw.contains(['/', '\\', '\0']) {
        return None;
    }
    // First of all, so that two names that look the same are the same.
    // 最先做，免得看起来一样的名字存成两份。
    let mut name: String = raw
        .nfc()
        .map(|c| if is_bad(c) { '_' } else { c })
        .collect::<String>()
        .nfc()
        .collect();
    // Each of these can undo another: cutting a name may leave a dot at the end or a device's name.
    // 各条规则会互相影响：截短后可能露出结尾的点，或变成设备名，所以反复查到不再变化。
    for _ in 0..8 {
        let next = pass(&name)?;
        if next == name {
            return Some(name);
        }
        name = next;
    }
    None
}

fn pass(name: &str) -> Option<String> {
    let mut name = name.trim_end_matches(['.', ' ']).to_owned();
    if name.is_empty() {
        return None;
    }
    if name.starts_with('.') || is_device(&name) {
        name.insert(0, '_');
    }
    Some(shorten(&name, MAX_NAME))
}

/// The name a file of this computer is offered under, or `None` if it would have to be changed. That a
/// letter and its accent are written as two characters, as macOS likes to do, is no change.
///
/// 本机文件给浏览器看的名字；需要改名才能用的返回 `None`。字母与重音分成两个字符写（macOS 常这样）不算改名。
pub fn offered(name: &str) -> Option<String> {
    clean(name).filter(|c| name.nfc().eq(c.chars()))
}

/// Files that a system puts into folders by itself. Nobody misses them in a list.
///
/// 系统自己放进文件夹的文件；列表里没有它们，也不必告诉用户。
pub fn is_systems_own(name: &str) -> bool {
    [".ds_store", ".localized", "desktop.ini", "thumbs.db"].contains(&name.to_lowercase().as_str())
}

/// `name (1).ext`, by the same rules.
pub fn numbered(name: &str, n: u32) -> Option<String> {
    let (stem, ext) = split(name);
    let tail = format!(" ({n}){ext}");
    let stem = cut(stem, MAX_NAME.checked_sub(tail.len())?);
    clean(&format!("{stem}{tail}"))
}

/// Equal for names that some file system takes for the same one.
///
/// 某些文件系统会视为同名的两个名字，这里得到相同结果。
pub fn fold(name: &str) -> String {
    name.nfc()
        .collect::<String>()
        .to_lowercase()
        .nfc()
        .collect()
}

/// For logs and windows: one line, with nothing in it that could move or hide a part of it. A name
/// may come here before it was checked.
///
/// 写进日志或窗口用：只占一行，也没有能挪动、藏起内容的字符。名字可能还没检查过就到这里。
pub fn printable(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(MAX_NAME + 1)
        .map(|c| if is_hidden(c) { '_' } else { c })
        .collect();
    if name.chars().nth(MAX_NAME + 1).is_some() {
        out.push('…');
    }
    out
}

fn is_bad(c: char) -> bool {
    is_hidden(c) || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
}

/// Control characters, those that change the direction of writing, and those without a width.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
            | '\u{180B}'..='\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// Windows opens a device for these, whatever follows the first dot.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.trim_matches(' ').to_lowercase();
    if DEVICES.contains(&stem.as_str()) {
        return true;
    }
    let Some(n) = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"))
    else {
        return false;
    };
    let mut n = n.chars();
    let one = matches!(n.next(), Some('0'..='9' | '¹' | '²' | '³'));
    one && n.next().is_none()
}

/// The name without its extension, and the extension with its dot.
fn split(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 && name.len() - i <= MAX_EXT => name.split_at(i),
        _ => (name, ""),
    }
}

fn shorten(name: &str, max: usize) -> String {
    if name.len() <= max {
        return name.to_owned();
    }
    let (stem, ext) = split(name);
    format!("{}{ext}", cut(stem, max - ext.len()))
}

/// Never within a character.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_web_files_names_refused() {
        for bad in [
            "",
            ".",
            "..",
            "...",
            ". .",
            "   ",
            "a/b",
            "/etc/passwd",
            "..\\..\\x",
            "a\\b",
            "\\",
            "a\0b",
            "../x",
            "C:\\x",
        ] {
            assert_eq!(clean(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn qrd_web_files_names_changed() {
        for (raw, want) in [
            ("a.txt", "a.txt"),
            ("照片 1.jpg", "照片 1.jpg"),
            ("C:x", "C_x"),
            ("a:stream", "a_stream"),
            ("a.txt::$DATA", "a.txt__$DATA"),
            ("a<b>c\"d|e?f*g", "a_b_c_d_e_f_g"),
            ("a\nb\r\tc\u{7f}\u{9b}", "a_b__c__"),
            ("x\u{202e}gpj.exe", "x_gpj.exe"),
            ("x\u{2066}y\u{200b}z\u{feff}", "x_y_z_"),
            ("a\u{200d}b", "a_b"),
            ("a\u{2028}b", "a_b"),
            (".bashrc", "_.bashrc"),
            ("..x", "_..x"),
            ("name. . ", "name"),
            ("a.txt...", "a.txt"),
            ("CON", "_CON"),
            ("con.txt", "_con.txt"),
            ("Aux.tar.gz", "_Aux.tar.gz"),
            ("nul .txt", "_nul .txt"),
            (" nul.txt", "_ nul.txt"),
            ("CONIN$", "_CONIN$"),
            ("conout$.log", "_conout$.log"),
            ("COM0", "_COM0"),
            ("com9.x", "_com9.x"),
            ("LPT1", "_LPT1"),
            ("COM¹", "_COM¹"),
            ("lpt³.txt", "_lpt³.txt"),
            ("CON.", "_CON"),
            // Not a device's name.
            ("COM10", "COM10"),
            ("COM", "COM"),
            ("console", "console"),
            ("COM⁴", "COM⁴"),
        ] {
            assert_eq!(clean(raw).as_deref(), Some(want), "{raw:?}");
        }
    }

    #[test]
    fn qrd_web_files_names_offered() {
        assert_eq!(offered("e\u{301}.txt").as_deref(), Some("\u{e9}.txt"));
        assert_eq!(offered("照片 (1).jpg").as_deref(), Some("照片 (1).jpg"));
        for bad in [
            ".hidden",
            "a:b",
            "CON",
            "x\u{202e}y",
            "a\nb",
            "a.",
            "a\\b",
            &"x".repeat(201),
        ] {
            assert_eq!(offered(bad), None, "{bad:?}");
        }
        assert!(is_systems_own(".DS_Store") && is_systems_own("Desktop.ini"));
        assert!(!is_systems_own(".profile"));
    }

    #[test]
    fn qrd_web_files_names_of_the_same_look_are_the_same() {
        let (nfd, nfc) = ("e\u{301}.txt", "\u{e9}.txt");
        assert_ne!(nfd, nfc);
        assert_eq!(clean(nfd).as_deref(), Some(nfc));
        assert_eq!(fold("E\u{301}.TXT"), fold(nfc));
        assert_eq!(fold("Photo.JPG"), fold("photo.jpg"));
        assert_ne!(fold("a"), fold("b"));
    }

    #[test]
    fn qrd_web_files_names_are_cut_between_characters() {
        let long = clean(&format!("{}.pdf", "长".repeat(300))).unwrap();
        assert!(long.len() <= MAX_NAME && long.len() > MAX_NAME - 3);
        assert!(long.starts_with("长长") && long.ends_with("长.pdf"));
        // No extension worth the name.
        let odd = clean(&format!("a.{}", "b".repeat(300))).unwrap();
        assert_eq!(odd.len(), MAX_NAME);

        // The cut lays bare a dot and a space, which go as well.
        let dots = format!("{}. . {}", "a".repeat(MAX_NAME - 3), "b".repeat(50));
        assert_eq!(clean(&dots).unwrap(), "a".repeat(MAX_NAME - 3));
        // ... or a device: "CON", then spaces up to the cut.
        let device = format!("con{}x", " ".repeat(MAX_NAME));
        assert_eq!(clean(&device).unwrap(), "_con");
    }

    #[test]
    fn qrd_web_files_names_with_a_number() {
        assert_eq!(numbered("a.txt", 1).unwrap(), "a (1).txt");
        assert_eq!(numbered("a", 12).unwrap(), "a (12)");
        assert_eq!(numbered("a.tar.gz", 2).unwrap(), "a.tar (2).gz");
        let long = clean(&format!("{}.pdf", "长".repeat(300))).unwrap();
        let next = numbered(&long, 999).unwrap();
        assert!(next.len() <= MAX_NAME && next.ends_with("长 (999).pdf"));
    }

    /// Whatever goes in, what comes out is final, and one harmless component.
    #[test]
    fn qrd_web_files_names_do_not_change_twice() {
        let parts = [
            "con",
            "COM¹",
            "nul",
            ".",
            " ",
            "..",
            "a",
            "长",
            "e\u{301}",
            "\u{301}",
            ":",
            "*",
            "\n",
            "\u{202e}",
            "\u{200d}",
            "ſ",
            "K",
            "x".repeat(MAX_NAME - 4).leak(),
            "txt",
            "_",
        ];
        for a in parts {
            for b in parts {
                for c in parts {
                    for d in parts {
                        let raw = format!("{a}{b}{c}{d}");
                        let Some(name) = clean(&raw) else { continue };
                        assert_eq!(clean(&name).as_ref(), Some(&name), "{raw:?}");
                        assert!(!name.is_empty() && name.len() <= MAX_NAME);
                        assert!(!name.starts_with('.') && !name.ends_with(['.', ' ']));
                        assert!(!name.contains(is_bad) && !is_device(&name), "{raw:?}");
                        let more = numbered(&name, 7).unwrap();
                        assert_eq!(clean(&more).as_ref(), Some(&more), "{raw:?}");
                        assert!(more.len() <= MAX_NAME);
                    }
                }
            }
        }
    }

    #[test]
    fn qrd_web_files_names_in_a_log_are_one_line() {
        assert_eq!(printable("a\nb\u{202e}/c"), "a_b_/c");
        assert!(printable(&"x".repeat(5000)).chars().count() <= MAX_NAME + 2);
    }
}
