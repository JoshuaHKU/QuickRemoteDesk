//! When each device was started (doc 72 §7.6), from its signed heartbeat. For the console only,
//! in memory only: it is there again one heartbeat after a restart of the server.
//!
//! 各设备的开机时间（文档 72 §7.6），取自设备签名的心跳。只供管理台显示，只存在内存里：服务器重启后，收到下一次
//! 心跳就又有了。

use hbb_common::serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
};

struct Boot {
    id: String,
    /// Unix seconds.
    at: i64,
}

lazy_static::lazy_static! {
    static ref BOOTS: Mutex<HashMap<String, Boot>> = Default::default();
}

fn boots() -> MutexGuard<'static, HashMap<String, Boot>> {
    BOOTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// `boot`: a new one for every start, may be empty; `uptime`: seconds. An older client sends
/// neither, and then nothing is known.
///
/// `boot` 每次开机都不同，可能为空；`uptime` 是秒数。旧客户端两者都不发，那就是不知道。
pub(crate) fn note(device: &str, boot: &Value, uptime: &Value, now: i64) {
    let mut boots = boots();
    let uptime = uptime.as_i64().filter(|s| (1..=now).contains(s));
    let Some(uptime) = uptime else {
        boots.remove(device);
        return;
    };
    let id = boot.as_str().filter(|b| b.len() <= 64).unwrap_or_default();
    // The first word about a boot stays, or the time shown would move with every heartbeat.
    // 同一次开机以第一次报告为准，否则显示的时间会随每次心跳变动。
    if boots
        .get(device)
        .is_some_and(|b| b.id == id && !id.is_empty())
    {
        return;
    }
    let at = now - uptime;
    boots.insert(
        device.to_owned(),
        Boot {
            id: id.to_owned(),
            at,
        },
    );
}

/// Unix seconds.
pub(crate) fn started(device: &str) -> Option<i64> {
    boots().get(device).map(|b| b.at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::serde_json::json;

    #[test]
    fn uptime_stays_until_the_next_boot() {
        let (id, now) = ("uptime-test", 1_000_000);
        assert_eq!(started(id), None);
        note(id, &json!("a"), &json!(100), now);
        assert_eq!(started(id), Some(now - 100));
        note(id, &json!("a"), &json!(131), now + 30);
        assert_eq!(started(id), Some(now - 100));
        note(id, &json!("b"), &json!(5), now + 60);
        assert_eq!(started(id), Some(now + 55));
        // Without a name for the boot, what it says now.
        note(id, &json!(""), &json!(7), now + 60);
        assert_eq!(started(id), Some(now + 53));
        // An older client, or nonsense.
        for uptime in [json!(null), json!(-1), json!(0), json!(now * 2), json!("9")] {
            note(id, &json!("c"), &json!(5), now);
            note(id, &json!("c"), &uptime, now);
            assert_eq!(started(id), None, "{uptime}");
        }
    }
}
