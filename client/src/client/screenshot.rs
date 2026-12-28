#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::clipboard::{update_clipboard, ClipboardSide};
use hbb_common::{message_proto::*, ResultType};
use std::sync::Mutex;

lazy_static::lazy_static! {
    static ref SCREENSHOT: Mutex<Screenshot> = Default::default();
}

pub enum ScreenshotAction {
    SaveAs(String),
    /// Where nobody was asked: never over a file that is there.
    SaveNew(String),
    CopyToClipboard,
    Discard,
}

impl Default for ScreenshotAction {
    fn default() -> Self {
        Self::Discard
    }
}

impl From<&str> for ScreenshotAction {
    fn from(value: &str) -> Self {
        match value.chars().next() {
            Some('0') => {
                if let Some((pos, _)) = value.char_indices().nth(2) {
                    let substring = &value[pos..];
                    Self::SaveAs(substring.to_string())
                } else {
                    Self::default()
                }
            }
            Some('3') => value
                .strip_prefix("3:")
                .map_or_else(Self::default, |p| Self::SaveNew(p.to_owned())),
            Some('1') => Self::CopyToClipboard,
            Some('2') => Self::default(),
            _ => Self::default(),
        }
    }
}

impl Into<String> for ScreenshotAction {
    fn into(self) -> String {
        match self {
            Self::SaveAs(p) => format!("0:{p}"),
            Self::SaveNew(p) => format!("3:{p}"),
            Self::CopyToClipboard => "1".to_owned(),
            Self::Discard => "2".to_owned(),
        }
    }
}

#[derive(Default)]
pub struct Screenshot {
    data: Option<bytes::Bytes>,
}

impl Screenshot {
    fn set_screenshot(&mut self, data: bytes::Bytes) {
        self.data.replace(data);
    }

    fn handle_screenshot(&mut self, action: String) -> String {
        let Some(data) = self.data.take() else {
            return "No cached screenshot".to_owned();
        };
        // Answers `OK:<where it is>`; kept after a failure, for the next place.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let ScreenshotAction::SaveNew(p) = ScreenshotAction::from(&action as &str) {
            return match crate::qrd_diag_pack::save_new(&data, p.as_ref()) {
                Ok(p) => format!("OK:{}", p.display()),
                Err(e) => {
                    self.data = Some(data);
                    format!("ERR:{e}")
                }
            };
        }
        match Self::handle_screenshot_(data, action) {
            Ok(()) => "".to_owned(),
            Err(e) => e.to_string(),
        }
    }

    fn handle_screenshot_(data: bytes::Bytes, action: String) -> ResultType<()> {
        match ScreenshotAction::from(&action as &str) {
            ScreenshotAction::SaveAs(p) => {
                std::fs::write(p, data)?;
            }
            ScreenshotAction::CopyToClipboard => {
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                {
                    let clips = vec![Clipboard {
                        compress: false,
                        content: data,
                        format: ClipboardFormat::ImagePng.into(),
                        ..Default::default()
                    }];
                    update_clipboard(clips, ClipboardSide::Client);
                }
            }
            // Handled before; not on phones.
            ScreenshotAction::SaveNew(_) => {}
            ScreenshotAction::Discard => {}
        }
        Ok(())
    }
}

pub fn set_screenshot(data: bytes::Bytes) {
    SCREENSHOT.lock().unwrap().set_screenshot(data);
}

pub fn handle_screenshot(action: String) -> String {
    SCREENSHOT.lock().unwrap().handle_screenshot(action)
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    use super::*;

    #[test]
    fn qrd_screenshot_without_a_dialog_replaces_nothing() {
        let d = std::env::temp_dir().join(format!("qrd-shot-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        let to = d.join("a.png");
        std::fs::write(&to, "old").unwrap();
        let mut s = Screenshot::default();
        s.set_screenshot(bytes::Bytes::from_static(b"new"));
        let save = |s: &mut Screenshot, p: &std::path::Path| {
            s.handle_screenshot(ScreenshotAction::SaveNew(p.display().to_string()).into())
        };
        // Still there for the next place after this one failed.
        assert!(save(&mut s, &d.join("none/a.png")).starts_with("ERR:"));
        let second = d.join("a (1).png");
        assert_eq!(save(&mut s, &to), format!("OK:{}", second.display()));
        assert_eq!(std::fs::read(&to).unwrap(), b"old");
        assert_eq!(std::fs::read(&second).unwrap(), b"new");
        assert!(!save(&mut s, &to).starts_with("OK:"), "once only");
        std::fs::remove_dir_all(d).ok();
    }
}
