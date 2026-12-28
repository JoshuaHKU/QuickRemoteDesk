//! Who wants this one device to be reached over the relay only.
//!
//! Up to b81 `force-always-relay=Y` was saved with a device not only when the user asked for it
//! (the device's menu, `/r`, "connect via relay"), but also after every login over a WebSocket or
//! a proxy. There it only meant "no punching": the private addresses a device offers were used all
//! the same. Now that the mark leaves nothing but the relay, it says where it comes from; one that
//! does not is from b81 or earlier, and is read as its user would have seen it work.
//!
//! 谁要求这台设备只走中继。b81 及以前，不只是用户主动要求（设备菜单、`/r`、“经中继连接”）时才保存
//! `force-always-relay=Y`，用 WebSocket 或代理登录成功也会保存；那时它只表示“不打洞”，被控端给出的内网地址
//! 照样可用。现在有标记就只剩中继，所以要写明来源；没有来源的标记是 b81 或更早留下的，按用户当时看到的效果
//! 处理。

use super::{use_ws, Config};
use hbb_common::config::option2bool;
use std::collections::HashMap;

const MARK: &str = "force-always-relay";
/// Goes with [`MARK`] wherever it goes: "user" if the user asked for it.
const SOURCE: &str = "qrd-force-relay-by";
const BY_USER: &str = "user";

#[derive(Default, Clone, Copy, PartialEq, Debug)]
enum Mark {
    #[default]
    None,
    User,
    /// Without a source: b81 or earlier.
    Old,
}

/// How this device reaches the server.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Via {
    Neither,
    WebSocket,
    Proxy,
}

#[cfg(test)]
thread_local! {
    /// For this thread: the tests do not touch the real settings.
    pub static VIA: std::cell::Cell<Option<Via>> = const { std::cell::Cell::new(None) };
}

/// Whether a WebSocket or a proxy is on: over them there is no punching.
pub(crate) fn no_punching() -> bool {
    #[cfg(test)]
    if let Some(via) = VIA.with(|p| p.get()) {
        return via == Via::WebSocket || via == Via::Proxy;
    }
    use_ws() || Config::is_proxy()
}

/// The wish for one device, as a session knows it.
#[derive(Default)]
pub struct RelayWish {
    mark: Mark,
    /// Asked for with this session: `/r`, or a reconnect over the relay.
    asked: bool,
    /// `asked` is still to be saved. Only once: the user may remove the mark meanwhile.
    unsaved: bool,
    /// The options could not be read, so nobody knows whether there is a mark.
    unread: bool,
}

impl RelayWish {
    /// `unread`: the options are defaults, as the file of the device could not be read. Then only the
    /// relay is used, for as long as the session is open: that may be slower, but nothing goes
    /// directly against the wish of the user.
    ///
    /// `unread`：设备文件读不出来，这些选项只是默认值。此时本会话只走中继：可能慢一些，但不会违背用户的要求去直连。
    pub(super) fn new(options: &HashMap<String, String>, unread: bool, asked: bool) -> Self {
        let get = |k| options.get(k).map(String::as_str).unwrap_or_default();
        let mark = if !option2bool(MARK, get(MARK)) {
            Mark::None
        } else if get(SOURCE) == BY_USER {
            Mark::User
        } else {
            Mark::Old
        };
        Self {
            mark,
            asked,
            unsaved: asked,
            unread,
        }
    }

    /// The user wants the relay from now on.
    pub fn ask(&mut self) {
        self.asked = true;
        self.unsaved = true;
    }

    /// Why only the relay may be used, for the log; `None` if this device has no such wish. An old
    /// mark counts unless a WebSocket or a proxy is on now: then it is most likely from them.
    ///
    /// 只许走中继的原因（写日志用）；没有这个要求时为 `None`。旧标记在当前开着 WebSocket 或代理时不算数，
    /// 因为多半就是它们写下的。
    pub(super) fn why(&self) -> Option<&'static str> {
        if self.asked {
            Some("asked for with this session")
        } else if self.mark == Mark::User {
            Some("set for this device")
        } else if self.mark == Mark::Old && !no_punching() {
            Some("set for this device by b81 or earlier")
        } else if self.unread {
            Some("the settings of this device cannot be read, so it may be set there")
        } else {
            None
        }
    }

    /// There is a mark that does not count now.
    pub(super) fn is_set_aside(&self) -> bool {
        self.mark == Mark::Old && self.why().is_none()
    }

    /// Saves with the device what the user asked for, and nothing else: no old mark gets a source
    /// here, and a WebSocket or a proxy leaves no mark any more.
    ///
    /// 只保存用户主动要求的：旧标记不会在这里得到来源，WebSocket、代理也不再留下标记。
    pub(super) fn save(&mut self, options: &mut HashMap<String, String>) {
        if std::mem::take(&mut self.unsaved) {
            set_by_user(options, true);
        }
    }
}

/// The user turns the mark of a device on or off.
fn set_by_user(options: &mut HashMap<String, String>, on: bool) {
    if on {
        options.insert(MARK.to_owned(), "Y".to_owned());
        options.insert(SOURCE.to_owned(), BY_USER.to_owned());
    } else {
        options.remove(MARK);
        options.remove(SOURCE);
    }
}

/// The user sets an option of a device. True if it was the mark, which is then done.
pub(crate) fn set_option(options: &mut HashMap<String, String>, name: &str, value: &str) -> bool {
    if name == MARK {
        set_by_user(options, option2bool(MARK, value));
    }
    name == MARK
}
