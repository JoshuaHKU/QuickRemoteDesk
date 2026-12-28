//! Devices that did not answer a connection request (doc 70 §3).
//!
//! The ID server passes a request on and used to say nothing when the device stayed silent, so
//! the controller only saw its own timeout. Now it answers in the device's place after
//! [`wait_time`], and remembers for two minutes which device was silent and since when: a
//! device that has just gone to sleep still counts as online for up to 30 seconds, and waking
//! it must not be refused for that. What is remembered is what this server saw itself; a
//! controller cannot claim it.
//!
//! 没有应答连接请求的设备（文档 70 §3）。
//! ID 服务器把请求转给设备，设备不答时以前什么也不说，控制端只能等到自己超时。现在过了
//! [`wait_time`] 由服务器代答，并记住两分钟：哪台设备、从何时起没有动静。刚睡着的设备最长 30 秒
//! 内仍算在线，不能因此拒绝唤醒它。记下的都是本服务器自己观察到的，控制端无法伪造。

use hbb_common::log;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Sent when the device has not registered again since it was asked. Clients compare the text
/// of both answers, and builds before 79 stop retrying because of the word "offline": do not
/// reword them.
///
/// 问过之后设备没有再注册过时发。客户端按原文识别这两句，b79 以前的版本靠其中的 “offline” 停止
/// 重试，所以不能改字。
pub const SILENT: &str = "The device did not answer. It may be asleep or offline.";
/// Sent when it has registered since: alive, but no answer. Also what a device looks like that
/// chose to ignore the request; the text must not tell the two apart.
///
/// 问过之后又注册过时发：还活着，但没有应答。设备自己忽略请求时也是这一句，不能让人看出区别。
pub const BUSY: &str = "The device is registered but did not answer. It may be busy; if this goes on, treat it as offline.";

const DEFAULT_MS: u64 = 5500;
const MIN_MS: u64 = 3000;
const MAX_MS: u64 = 6500;

/// How long a silent device is remembered.
const KEEP: Duration = Duration::from_secs(120);
/// At most this many devices are remembered; past it the oldest goes.
const MAX: usize = 10_000;
/// One log line per device in this time.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// `QRD_NO_ANSWER_MS`: how long a forwarded request may stay unanswered; zero turns this off.
/// The controller sends its third and last attempt after 3 seconds and gives up after 7, so
/// anything outside 3000–6500 is brought into it.
///
/// `QRD_NO_ANSWER_MS`：转发后等多久算没有应答，0 为关闭。控制端第 3 秒发最后一次、第 7 秒放弃，
/// 所以超出 3000–6500 的值收回到这个范围。
pub fn wait_time() -> Duration {
    parse_wait(&crate::common::get_arg_or(
        "QRD_NO_ANSWER_MS",
        DEFAULT_MS.to_string(),
    ))
}

fn parse_wait(v: &str) -> Duration {
    Duration::from_millis(match v.trim().parse::<u64>() {
        Ok(0) => 0,
        Ok(n) => {
            if !(MIN_MS..=MAX_MS).contains(&n) {
                log::warn!("QRD_NO_ANSWER_MS={n} is outside {MIN_MS}-{MAX_MS}; adjusted");
            }
            n.clamp(MIN_MS, MAX_MS)
        }
        Err(_) => {
            log::warn!("QRD_NO_ANSWER_MS is not a number; using {DEFAULT_MS}");
            DEFAULT_MS
        }
    })
}

/// Per device: a time, and when the entry was made.
#[derive(Default)]
struct Memo {
    silent: HashMap<String, (Instant, Instant)>,
    /// Lines written: when, and how many were left out since.
    logged: HashMap<String, (Instant, u32)>,
}

lazy_static::lazy_static! {
    static ref MEMO: Mutex<Memo> = Default::default();
}

/// Makes room for one more entry: what has run out goes first, then the oldest.
fn make_room<T>(
    map: &mut HashMap<String, T>,
    max: usize,
    keep: Duration,
    at: impl Fn(&T) -> Instant,
) {
    if map.len() < max {
        return;
    }
    map.retain(|_, v| at(v).elapsed() < keep);
    if map.len() >= max {
        let oldest = map
            .iter()
            .min_by_key(|(_, v)| at(v))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            map.remove(&k);
        }
    }
}

impl Memo {
    fn note(&mut self, id: &str, asked_at: Instant, max: usize) {
        if !self.silent.contains_key(id) {
            make_room(&mut self.silent, max, KEEP, |v| v.1);
        }
        let now = Instant::now();
        let e = self.silent.entry(id.to_owned()).or_insert((asked_at, now));
        *e = (e.0.max(asked_at), now);
    }

    fn is_silent(&self, id: &str, last_reg: Instant) -> bool {
        self.silent
            .get(id)
            .is_some_and(|(asked, at)| at.elapsed() < KEEP && last_reg <= *asked)
    }

    /// Whether to write a line about `id` now, and how many were left out before it.
    fn log_due(&mut self, id: &str, max: usize) -> Option<u32> {
        if let Some((at, left_out)) = self.logged.get_mut(id) {
            if at.elapsed() < LOG_EVERY {
                *left_out = left_out.saturating_add(1);
                return None;
            }
            let n = *left_out;
            (*at, *left_out) = (Instant::now(), 0);
            return Some(n);
        }
        make_room(&mut self.logged, max, LOG_EVERY, |v| v.0);
        self.logged.insert(id.to_owned(), (Instant::now(), 0));
        Some(0)
    }
}

/// The device `id`, asked at `asked_at` and last registered at `last_reg`, did not answer the
/// request from `from` (already masked). Returns what to tell the requester.
///
/// 设备 `id` 在 `asked_at` 被问到，最近一次注册在 `last_reg`，没有应答来自 `from`（已隐去主机部分）的
/// 请求。返回要告诉请求方的话。
pub(crate) fn note(id: &str, asked_at: Instant, last_reg: Instant, from: &str) -> &'static str {
    let silent = last_reg <= asked_at;
    let mut m = MEMO.lock().unwrap_or_else(|e| e.into_inner());
    if silent {
        m.note(id, asked_at, MAX);
    }
    if let Some(left_out) = m.log_due(id, MAX) {
        let more = if left_out > 0 {
            format!(" (+{left_out} more)")
        } else {
            String::new()
        };
        log::info!(
            "no answer from {} in {:.1} s (registered {} s ago), asked by {from}{more}",
            crate::qrd::log_safe(id, 32),
            asked_at.elapsed().as_secs_f32(),
            last_reg.elapsed().as_secs(),
        );
    }
    if silent {
        SILENT
    } else {
        BUSY
    }
}

/// Whether `id` was silent a moment ago and has not registered since. Then it is not to be
/// taken for online, however recent `last_reg` is.
///
/// `id` 是否刚才没有应答、此后也没有再注册过。是的话，不管 `last_reg` 多近，都不能当作在线。
pub(crate) fn is_silent(id: &str, last_reg: Instant) -> bool {
    MEMO.lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_silent(id, last_reg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ago(secs: u64) -> Instant {
        Instant::now() - Duration::from_secs(secs)
    }

    #[test]
    fn the_time_is_bounded_and_can_be_turned_off() {
        for (v, ms) in [
            ("5500", 5500),
            ("0", 0),
            ("1", 3000),
            ("3000", 3000),
            ("6500", 6500),
            ("60000", 6500),
            (" 4000 ", 4000),
            ("soon", 5500),
            ("-1", 5500),
            ("", 5500),
        ] {
            assert_eq!(parse_wait(v), Duration::from_millis(ms), "{v:?}");
        }
    }

    /// Clients up to b78 stop retrying when the text says "offline".
    #[test]
    fn both_texts_stop_older_clients_from_retrying() {
        for t in [SILENT, BUSY] {
            assert!(t.to_lowercase().contains("offline"));
        }
    }

    #[test]
    fn a_registration_after_the_question_ends_it() {
        let mut m = Memo::default();
        let asked = ago(5);
        m.note("a", asked, 10);
        assert!(m.is_silent("a", ago(7)));
        assert!(m.is_silent("a", asked), "not after it");
        assert!(!m.is_silent("a", ago(2)));
        assert!(!m.is_silent("b", ago(7)));
        // A later question that was not answered either.
        m.note("a", ago(1), 10);
        assert!(m.is_silent("a", ago(2)));
        // An earlier one ending late does not take that back.
        m.note("a", ago(4), 10);
        assert!(m.is_silent("a", ago(2)));
        // Two minutes later it is forgotten.
        m.silent.insert("a".into(), (ago(130), ago(125)));
        assert!(!m.is_silent("a", ago(200)));
    }

    #[test]
    fn the_oldest_goes_when_full() {
        let mut m = Memo::default();
        for (id, s) in [("x", 30), ("y", 50), ("z", 40)] {
            m.silent.insert(id.into(), (ago(s), ago(s)));
        }
        m.note("n", ago(1), 3);
        assert_eq!(m.silent.len(), 3);
        assert!(!m.silent.contains_key("y"));
        // Known ones push nobody out.
        m.note("x", ago(1), 3);
        assert_eq!(m.silent.len(), 3);
    }

    #[test]
    fn one_line_a_minute_per_device() {
        let mut m = Memo::default();
        assert_eq!(m.log_due("a", 10), Some(0));
        assert_eq!(m.log_due("a", 10), None);
        assert_eq!(m.log_due("a", 10), None);
        assert_eq!(m.log_due("b", 10), Some(0));
        m.logged.get_mut("a").unwrap().0 = ago(61);
        assert_eq!(m.log_due("a", 10), Some(2));
        assert_eq!(m.log_due("a", 10), None);
    }
}
