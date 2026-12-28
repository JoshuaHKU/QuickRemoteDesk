//! Tells the server on which kind of path a session began and ended (design 66 §3), so that its
//! operator can see how often a direct connection comes about.
//!
//! Only when the server says that it counts them (`path_stats` in its signed capabilities), and
//! only what is in [`Stat`]: no peer, no address, no time. The server keeps a number per day. One
//! try, in the background; a failure is nobody's concern.
//!
//! 告诉服务器一次会话开始和结束时走的是哪类路径（设计 66 §3），让管理者看到直连的比例。只有服务器在
//! 签名的能力表里声明 `path_stats` 时才发，而且只发 [`Stat`] 里的内容：没有对端、没有地址、没有时刻，
//! 服务器只存每天的计数。在后台试一次，失败就算了。

use crate::hbbs_http::qrd_api;
use hbb_common::{log, tokio, ResultType};
use serde_derive::{Deserialize, Serialize};
use std::sync::Mutex;

const FEATURE: &str = "path_stats";
/// Where the server's classes of length begin. Shorter ones say nothing about the path. Only the
/// class goes out: with the time of the request, the exact length would tell when a session began.
///
/// 服务器各档时长的起点；更短的会话说明不了路径，不报。只发所在的档位：精确时长加上请求时间，就能推算出
/// 会话是什么时候开始的。
const LENGTHS: [u64; 4] = [5, 60, 600, 3600];
const PATHS: [&str; 4] = ["same_subnet", "routed", "direct", "relay"];
const WHY: [&str; 5] = ["pinned", "nat", "no_answer", "not_tried", "other"];

/// The body of the request, and all there is to it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stat {
    v: u32,
    start: String,
    end: String,
    secs: u64,
    /// Why it was not direct at the end; empty unless `end` is `relay`.
    why: String,
}

impl Stat {
    /// `None`: not worth a word.
    pub fn new(start: &str, end: &str, secs: u64, why: &str) -> Option<Self> {
        Self {
            v: 1,
            start: start.to_owned(),
            end: end.to_owned(),
            secs,
            why: if end == "relay" { why } else { "" }.to_owned(),
        }
        .checked()
    }

    /// Again after it came from another process: nothing but the known words goes out.
    ///
    /// 从别的进程收到后再查一遍：只有规定的那几个词可以发出去。
    fn checked(mut self) -> Option<Self> {
        self.secs = *LENGTHS.iter().rev().find(|l| **l <= self.secs)?;
        let path = |p: &str| PATHS.contains(&p);
        let why = match self.end.as_str() {
            "relay" => WHY.contains(&self.why.as_str()),
            _ => self.why.is_empty(),
        };
        (self.v == 1 && path(&self.start) && path(&self.end) && why).then_some(self)
    }
}

/// Hands it over and returns at once. The session's runtime ends with the session, so this takes a
/// thread of its own. `--server` sends it: its key is the one the server knows this device by, and
/// it is still there when the window closes.
///
/// 交出去就立即返回。会话的运行时随会话一起结束，所以另开一个线程。由 `--server` 发送：服务器登记的是
/// 它的设备密钥，而且窗口关闭后它还在。
pub fn report(stat: Stat) {
    // The installed program is no part of a test.
    if cfg!(test) {
        return;
    }
    let thread = std::thread::Builder::new().name("path-stat".into());
    if let Err(e) = thread.spawn(move || hand_over(stat)) {
        log::debug!("path stat: {e}");
    }
}

/// To `--server` over the local socket; sends it itself only if there is none.
#[tokio::main(flavor = "current_thread")]
async fn hand_over(stat: Stat) {
    let msg = crate::ipc::Data::QrdPathStat(stat.clone());
    let sent = match crate::ipc::connect(1000, "").await {
        Ok(mut c) => c.send(&msg).await.is_ok(),
        Err(_) => false,
    };
    // A program that runs without `--server` has the only key there is.
    if !sent {
        send(stat).await;
    }
}

/// The server that has said that it does not count. Not asked again before the next start; another
/// one is.
static OFF: Mutex<Option<String>> = Mutex::new(None);

/// In `--server`.
pub async fn send(stat: Stat) {
    let Some(stat) = stat.checked() else {
        return;
    };
    let base = qrd_api::base_url();
    if OFF.lock().unwrap().as_ref() == Some(&base) {
        return;
    }
    let counts = qrd_api::caps_for(&base)
        .await
        .map_or(false, |c| c.has(FEATURE));
    if !counts {
        return;
    }
    match post(&base, &stat).await {
        Ok(status) => {
            log::debug!("path stat: {status}");
            if status == 404 {
                *OFF.lock().unwrap() = Some(base);
            }
        }
        Err(e) => log::debug!("path stat: {e}"),
    }
}

/// Signed with the device key, as every request of a device. Returns the HTTP status.
async fn post(base: &str, stat: &Stat) -> ResultType<u16> {
    let body = serde_json::to_string(stat)?;
    let r = qrd_api::post_signed(&format!("{base}/api/qrd/path-stat"), body).await?;
    Ok(r.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_path_stat_is_what_the_server_expects() {
        let s = Stat::new("relay", "direct", 320, "nat").unwrap();
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"v":1,"start":"relay","end":"direct","secs":60,"why":""}"#
        );
        for (secs, sent) in [
            (5, 5),
            (59, 5),
            (60, 60),
            (599, 60),
            (600, 600),
            (3599, 600),
        ] {
            assert_eq!(Stat::new("relay", "direct", secs, "").unwrap().secs, sent);
        }
        for start in PATHS {
            for why in WHY {
                let s = Stat::new(start, "relay", u64::MAX, why).unwrap();
                assert_eq!((s.why.as_str(), s.secs), (why, 3600));
                assert!(serde_json::to_string(&s).unwrap().len() <= 512);
            }
        }
    }

    #[test]
    fn qrd_path_stat_says_nothing_else() {
        assert!(Stat::new("relay", "direct", 4, "").is_none());
        assert!(Stat::new("relay", "?", 60, "").is_none());
        assert!(Stat::new("same-subnet", "direct", 60, "").is_none());
        assert!(Stat::new("relay", "relay", 60, "192.0.2.1").is_none());
        assert!(Stat::new("relay", "relay", 60, "").is_none());
        // Made by another program.
        let made = |s: &str| serde_json::from_str::<Stat>(s).unwrap().checked();
        let why = r#"{"v":1,"start":"direct","end":"direct","secs":60,"why":"example.com"}"#;
        assert!(made(why).is_none());
        let v = r#"{"v":2,"start":"direct","end":"direct","secs":60,"why":""}"#;
        assert!(made(v).is_none());
    }
}
