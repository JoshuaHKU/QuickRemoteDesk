//! The controlled side (doc 38 B.7): says whether AI assistants may operate this computer,
//! and keeps the record of when one did.
//!
//! 被控端一侧：告诉控制端是否允许 AI 助手操作本机（默认允许），并记录何时被 AI 操作过。
//! 不允许时，`Connection::qrd_agent_refused` 会丢弃 AI 的输入；不过“这是 AI 的输入”由控制端
//! 自己申报，改动过的控制端可以不报。

use hbb_common::config::Config;
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Config, allowed by default.
const OPTION_ALLOW: &str = "qrd-allow-agent";
/// The controller keeps an approval for a minute while it connects again
/// (`machine::RECONNECT_FOR`), and needs a moment for the login.
pub const AWAY: Duration = Duration::from_secs(75);

lazy_static::lazy_static! {
    /// Connections that ended while an AI operated them, by controller.
    static ref GONE: Mutex<HashMap<String, Instant>> = Default::default();
}

/// What a controller is told, besides what it is asked to show.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Host {
    pub allows: bool,
    pub login_screen: bool,
}

pub fn allowed() -> bool {
    Config::get_option(OPTION_ALLOW) != "N"
}

pub fn now() -> Host {
    Host {
        allows: allowed(),
        login_screen: login_screen(),
    }
}

/// No user is logged in: the host tells the other side, whose AI then has to wait.
fn login_screen() -> bool {
    #[cfg(target_os = "linux")]
    {
        use crate::platform::linux;
        // Without a name `is_prelogin` looks at every account.
        return linux::is_login_screen_wayland()
            || !linux::get_active_username().is_empty() && linux::is_prelogin();
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    return crate::platform::is_prelogin();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    false
}

/// For `PeerInfo.platform_additions`.
pub fn additions(h: Host) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("qrd_agent".to_owned(), json!(h.allows as i32));
    m.insert("qrd_login_screen".to_owned(), json!(h.login_screen));
    // We say so when a paste is skipped (doc 63 item 3), before we answer `qrd_seq` of a mouse
    // event sent after it.
    m.insert("qrd_paste_told".to_owned(), json!(1));
    m
}

/// An AI operates a connection of `peer`: whether that is news, and not the same approval on
/// a connection made anew.
///
/// `peer` 的连接开始由 AI 操作：返回这是不是新的一次；重连后延续同一次批准不算。
pub fn started(peer: &str) -> bool {
    let gone = GONE.lock().unwrap_or_else(|e| e.into_inner()).remove(peer);
    !gone.is_some_and(|t| t.elapsed() < AWAY)
}

/// After the controller said that it is over. Going on again within this time is not news,
/// so that a controller cannot fill the record by switching back and forth.
pub const STOPPED: Duration = Duration::from_secs(10);

/// The connection or the AI's work ended. After `AWAY` or `STOPPED`, `ended` tells whether
/// it did not go on.
///
/// 连接断开或 AI 停止时记下时间。过了 `AWAY` 或 `STOPPED` 再用 `ended` 判断是否真的结束。
pub fn away(peer: &str) -> Instant {
    let now = Instant::now();
    let mut g = GONE.lock().unwrap_or_else(|e| e.into_inner());
    g.insert(peer.to_owned(), now);
    now
}

/// True when nothing took up again what `away` noted at `since`; the record then gets its end.
///
/// 从 `since` 起没有再继续，就算结束，记录里写上这次操作的终点。
pub fn ended(peer: &str, since: Instant) -> bool {
    let mut g = GONE.lock().unwrap_or_else(|e| e.into_inner());
    if g.get(peer) == Some(&since) {
        g.remove(peer);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_mcp_host_record() {
        assert!(started("qrd-test-a"));
        // Connected again in time: neither an end nor another start.
        let t = away("qrd-test-a");
        assert!(!started("qrd-test-a"));
        assert!(!ended("qrd-test-a", t));
        let t = away("qrd-test-a");
        assert!(ended("qrd-test-a", t));
        assert!(started("qrd-test-a"));
    }
}
