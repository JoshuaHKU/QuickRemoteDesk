//! QRDesk 1.0 build 7: how long it takes from
//! "connect" to the first picture, broken into stages, on the viewer side.
//!
//! One line per session round goes to the log (`qrd_ttff: ...`) and the total
//! is shown in the session's data bar. The stages:
//!
//! - ui: click in the main window -> session started in the remote window;
//! - punch: request sent to the rendezvous server -> its answer (attempt #n);
//! - connect: answer -> relay / direct / private path up and chosen;
//! - login: path up -> peer info received;
//! - frame: peer info -> first video frame received (its size in bytes);
//! - decode: first frame received -> first frame decoded and handed over.
//!
//! 控制端：从点“连接”到看见第一帧画面用了多久，按阶段拆开。每轮连接写一行日志
//! （`qrd_ttff: ...`，不含地址），总时长显示在会话的数据栏里。只用于观察，不影响连接过程。

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// A click older than this is not attributed to a session.
const CLICK_MAX_AGE: Duration = Duration::from_secs(30);

lazy_static::lazy_static! {
    static ref CLICKS: Mutex<HashMap<String, Instant>> = Default::default();
}

fn normalize(id: &str) -> String {
    let id = id.trim().replace(' ', "");
    id.strip_suffix("/r").map(str::to_owned).unwrap_or(id)
}

/// The main window asked to connect to `id`. Desktop session windows run in
/// the same process, so the session picks this up with `take_click`.
pub fn mark_click(id: &str) {
    if let Ok(mut m) = CLICKS.lock() {
        m.retain(|_, t| t.elapsed() < CLICK_MAX_AGE);
        m.insert(normalize(id), Instant::now());
    }
}

/// Taken once, by the first session round for `id` that starts in time.
pub fn take_click(id: &str) -> Option<Instant> {
    CLICKS
        .lock()
        .ok()?
        .remove(&normalize(id))
        .filter(|t| t.elapsed() < CLICK_MAX_AGE)
}

/// Timestamps of one connection round, for the time-to-first-frame summary.
#[derive(Debug, Clone, Default)]
pub struct Ttff {
    /// Bumped at every (re)connection, so the video thread can tell rounds apart.
    pub round: u32,
    pub click: Option<Instant>,
    pub start: Option<Instant>,
    pub rdv: Option<Instant>,
    pub attempts: u32,
    pub conn: Option<Instant>,
    pub path: String,
    pub peer_info: Option<Instant>,
    pub first_video: Option<Instant>,
    pub first_bytes: usize,
    pub first_decoded: Option<Instant>,
}

fn span(a: Option<Instant>, b: Option<Instant>) -> Option<u64> {
    Some(b?.saturating_duration_since(a?).as_millis() as u64)
}

fn fmt(v: Option<u64>) -> String {
    v.map_or("-".to_owned(), |v| v.to_string())
}

impl Ttff {
    /// A new connection round starts now.
    pub fn begin(&mut self, click: Option<Instant>) {
        *self = Self {
            round: self.round.wrapping_add(1),
            click,
            start: Some(Instant::now()),
            ..Default::default()
        };
    }

    /// The rendezvous server answered the punch request (first answer wins:
    /// the TCP and UDP attempts run side by side).
    pub fn mark_rdv(&mut self, attempt: u32) {
        if self.rdv.is_none() && self.start.is_some() {
            self.rdv = Some(Instant::now());
            self.attempts = attempt;
        }
    }

    /// Connection established over `path`.
    pub fn mark_conn(&mut self, path: &str) {
        if self.conn.is_none() {
            self.conn = Some(Instant::now());
            self.path = path.to_owned();
        }
    }

    /// Peer info (displays, features) received.
    pub fn mark_peer_info(&mut self) {
        if self.peer_info.is_none() {
            self.peer_info = Some(Instant::now());
        }
    }

    /// First video frame received (`bytes` encoded size).
    pub fn mark_first_video(&mut self, bytes: usize) {
        if self.first_video.is_none() {
            self.first_video = Some(Instant::now());
            self.first_bytes = bytes;
        }
    }

    /// True the first time in a round.
    pub fn mark_first_decoded(&mut self) -> bool {
        if self.first_decoded.is_none() && self.start.is_some() {
            self.first_decoded = Some(Instant::now());
            return true;
        }
        false
    }

    /// From the click (or, without one, the session start) to the first
    /// decoded frame.
    pub fn total_ms(&self) -> Option<u64> {
        span(self.click.or(self.start), self.first_decoded)
    }

    /// One-line timing breakdown of this connection (info log; no addresses).
    pub fn summary(&self) -> String {
        // Without a punch answer (direct IP access) "connect" runs from the start.
        let after_punch = self.rdv.or(self.start);
        format!(
            "qrd_ttff: total {} ms (ui {}, punch {} [#{}], connect {}, login {}, frame {} [{} B], decode {}), path {}",
            fmt(self.total_ms()),
            fmt(span(self.click, self.start)),
            fmt(span(self.start, self.rdv)),
            self.attempts,
            fmt(span(after_punch, self.conn)),
            fmt(span(self.conn, self.peer_info)),
            fmt(span(self.peer_info, self.first_video)),
            self.first_bytes,
            fmt(span(self.first_video, self.first_decoded)),
            if self.path.is_empty() { "-" } else { &self.path },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn click_is_taken_once_and_normalized() {
        mark_click("123 456 789/r");
        assert!(take_click("123456789").is_some());
        assert!(take_click("123456789").is_none());
    }

    #[test]
    fn stages_and_total() {
        let mut t = Ttff::default();
        t.begin(None);
        let r = t.round;
        let s = t.start.unwrap();
        t.rdv = Some(s + Duration::from_millis(50));
        t.attempts = 1;
        t.conn = Some(s + Duration::from_millis(480));
        t.path = "Relay-UDP".into();
        t.peer_info = Some(s + Duration::from_millis(500));
        t.first_video = Some(s + Duration::from_millis(800));
        t.first_bytes = 1234;
        t.first_decoded = Some(s + Duration::from_millis(820));
        assert_eq!(t.total_ms(), Some(820));
        assert_eq!(
            t.summary(),
            "qrd_ttff: total 820 ms (ui -, punch 50 [#1], connect 430, login 20, frame 300 [1234 B], decode 20), path Relay-UDP"
        );
        // Only the first mark of a round counts.
        assert!(!t.mark_first_decoded());
        t.mark_rdv(3);
        assert_eq!(t.attempts, 1);
        // A new round starts clean, with a new round number.
        t.begin(None);
        assert_eq!(t.round, r + 1);
        assert!(t.first_decoded.is_none() && t.rdv.is_none());
        assert!(t.mark_first_decoded());
    }
}
