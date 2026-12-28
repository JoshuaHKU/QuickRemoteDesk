//! When to ask the encoder for one key frame instead of restarting capture (design 63, item 4).
//!
//! A viewer that joins or refreshes needs a key frame, nothing else. Restarting the capture and the
//! encoder for that made the picture of everybody already watching flash. One gate per running
//! video service merges the requests and keeps two key frames at least `MIN_INTERVAL` apart: a key
//! frame is the most expensive frame there is, and it goes to every viewer.
//!
//! 有人加入或刷新时只需要一个关键帧，不必重启采集和编码（那会让正在看的人闪一下）。每个运行中的
//! 视频服务有一个闸门：合并请求，并让两个关键帧至少相隔 `MIN_INTERVAL`，因为关键帧最大，而且会发给
//! 所有观看者。

use scrap::CodecFormat;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

const MIN_INTERVAL: Duration = Duration::from_millis(500);
/// No picture to encode for this long after a key frame was due: restart the capture.
const NO_PICTURE: Duration = Duration::from_millis(300);
/// A picture that was left out is encoded again if no newer one has come by then.
const STANDS_STILL: Duration = Duration::from_millis(100);
/// An encoder that leaves out every picture for this long is replaced.
const ONLY_DROPS: Duration = Duration::from_secs(3);
/// If that began so soon after its first picture, a new one of the same kind would do the same.
const GOT_GOING: Duration = Duration::from_secs(10);
/// A second refresh this long after the first one, with nothing captured in between, asks for a
/// real restart. The two refreshes a new connection sends come closer together than the lower bound.
const REPEATED_REFRESH: std::ops::Range<Duration> = Duration::from_secs(2)..Duration::from_secs(6);

/// What to do about a picture that was left out.
#[derive(Debug, PartialEq)]
pub enum Dropped {
    GoOn,
    /// Nothing has come out for too long: start the encoder anew.
    Restart,
    /// It has hardly ever worked: use another one.
    GiveUp,
}

/// Codecs whose encoder has worked for a while in this process, and has not failed since. Such a one
/// is started anew before it is given up: right after a restart, a very slow line with a busy
/// picture may look the same as an encoder that does not work.
///
/// 本进程里正常工作过一段时间、之后没有出过问题的编码。这样的先重建一次，再不行才放弃：刚重启时，很慢的
/// 线路加上变化很大的画面，看起来与编码器坏了一样。
static WORKED: Mutex<Vec<CodecFormat>> = Mutex::new(Vec::new());

pub fn remember(codec: CodecFormat) {
    let mut w = WORKED.lock().unwrap();
    if !w.contains(&codec) {
        w.push(codec);
    }
}

/// Whether it had worked; true once, until it has worked again.
pub fn forget(codec: CodecFormat) -> bool {
    let mut w = WORKED.lock().unwrap();
    let n = w.len();
    w.retain(|c| *c != codec);
    w.len() < n
}

#[derive(Default)]
pub struct KeyframeGate {
    pending: Option<Instant>,
    /// When the first picture came out.
    began: Option<Instant>,
    last_key: Option<Instant>,
    last_refresh: Option<Instant>,
    /// The encoder has left out every picture since then.
    dropping: Option<Instant>,
    /// When it last left out a picture that nothing has replaced since.
    missing: Option<Instant>,
}

impl KeyframeGate {
    /// Somebody needs a key frame. Requests made before it comes out are one request.
    pub fn request(&mut self, now: Instant) {
        self.pending.get_or_insert(now);
    }

    /// A viewer asked to refresh. False: restart the capture, because the viewer asked twice and
    /// nothing was captured in between, so the capture itself may be stuck.
    pub fn refresh(&mut self, now: Instant, last_capture: Option<Instant>) -> bool {
        let stuck = self.last_refresh.map_or(false, |t| {
            REPEATED_REFRESH.contains(&now.saturating_duration_since(t))
                && last_capture.map_or(true, |c| c < t)
        });
        self.last_refresh = Some(now);
        if !stuck {
            self.request(now);
        }
        !stuck
    }

    /// When the pending key frame may go out.
    fn due_at(&self) -> Option<Instant> {
        let pending = self.pending?;
        Some(
            self.last_key
                .map_or(pending, |k| pending.max(k + MIN_INTERVAL)),
        )
    }

    /// Whether the next frame should be a key frame. Stays true until one really came out.
    pub fn due(&self, now: Instant) -> bool {
        self.due_at().map_or(false, |t| now >= t)
    }

    /// A key frame is due, but there has been no picture to encode for too long.
    pub fn no_picture(&self, now: Instant) -> bool {
        self.due_at().map_or(false, |t| now >= t + NO_PICTURE)
    }

    /// Report every encoded frame. Any key frame serves the request, also one nobody asked for.
    pub fn on_encoded(&mut self, key: bool, now: Instant) {
        self.began.get_or_insert(now);
        self.dropping = None;
        self.missing = None;
        if key {
            self.pending = None;
            self.last_key = Some(now);
        }
    }

    /// Pictures still come out some time after the first one.
    pub fn has_worked(&self, now: Instant) -> bool {
        self.dropping.is_none()
            && self
                .began
                .map_or(false, |t| now.saturating_duration_since(t) >= GOT_GOING)
    }

    /// The encoder left a picture out to keep to its bitrate. No later one refers to it, so this
    /// takes no key frame, which would be larger still, unless it was one (`key`).
    pub fn on_dropped(&mut self, key: bool, now: Instant) -> Dropped {
        if key {
            self.request(now);
        }
        self.missing = Some(now);
        let since = *self.dropping.get_or_insert(now);
        if now.saturating_duration_since(since) < ONLY_DROPS {
            Dropped::GoOn
        } else if self
            .began
            .map_or(true, |t| since.saturating_duration_since(t) < GOT_GOING)
        {
            Dropped::GiveUp
        } else {
            Dropped::Restart
        }
    }

    /// The screen stands still and its last picture was left out: encode it again.
    pub fn missing(&self, now: Instant) -> bool {
        self.missing
            .map_or(false, |t| now.saturating_duration_since(t) >= STANDS_STILL)
    }

    /// The encoder failed on a picture. Ask for it again, but not at once.
    pub fn on_failed(&mut self, now: Instant) {
        self.pending = Some(now + MIN_INTERVAL);
    }

    /// Whether some picture is still to come.
    pub fn wants_any(&self) -> bool {
        self.pending.is_some() || self.missing.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn qrd_requests_merge_and_only_a_key_frame_clears_them() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        assert!(!g.due(t0));
        g.request(t0);
        g.request(t0 + ms(10));
        assert!(g.due(t0 + ms(10)));
        g.on_encoded(false, t0 + ms(20));
        assert!(g.due(t0 + ms(20)));
        g.on_encoded(true, t0 + ms(30));
        assert!(!g.due(t0 + ms(5000)));
    }

    #[test]
    fn qrd_a_dropped_picture_is_asked_for_again() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        assert_eq!(g.on_dropped(false, t0 + ms(1000)), Dropped::GoOn);
        // As an ordinary one, and only once the screen stands still.
        assert!(!g.due(t0 + ms(9000)));
        assert!(!g.missing(t0 + ms(1033)) && g.missing(t0 + ms(1100)));
        assert_eq!(g.on_dropped(false, t0 + ms(3999)), Dropped::GoOn);
        assert_ne!(g.on_dropped(false, t0 + ms(4000)), Dropped::GoOn);
        // One that comes out starts the count again.
        g.on_encoded(false, t0 + ms(4100));
        assert!(!g.wants_any() && !g.missing(t0 + ms(9000)));
        assert_eq!(g.on_dropped(false, t0 + ms(9000)), Dropped::GoOn);
        g.on_encoded(false, t0 + ms(9033));
        // A key frame stays wanted, also when an ordinary picture came out.
        assert_eq!(g.on_dropped(true, t0 + ms(9100)), Dropped::GoOn);
        assert!(g.due(t0 + ms(9100)));
        g.on_encoded(false, t0 + ms(9133));
        assert!(g.due(t0 + ms(9133)));
    }

    /// One that never works would otherwise be started again every three seconds.
    #[test]
    fn qrd_an_encoder_that_only_drops_is_given_up() {
        let t0 = Instant::now();
        // From the first picture on.
        let mut g = KeyframeGate::default();
        assert_eq!(g.on_dropped(true, t0), Dropped::GoOn);
        assert_eq!(g.on_dropped(true, t0 + ms(2999)), Dropped::GoOn);
        assert_eq!(g.on_dropped(true, t0 + ms(3000)), Dropped::GiveUp);
        // After the one that every new encoder is made to give.
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        g.on_dropped(false, t0 + ms(33));
        assert_eq!(g.on_dropped(false, t0 + ms(3033)), Dropped::GiveUp);
        // After it had worked for a while.
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        g.on_encoded(false, t0 + ms(12_000));
        g.on_dropped(false, t0 + ms(12_033));
        assert_eq!(g.on_dropped(false, t0 + ms(15_033)), Dropped::Restart);
    }

    #[test]
    fn qrd_an_encoder_that_worked_gets_another_chance() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        assert!(!g.has_worked(t0 + ms(9_999)));
        g.on_encoded(false, t0 + ms(10_000));
        assert!(g.has_worked(t0 + ms(10_000)));
        g.on_dropped(false, t0 + ms(10_033));
        assert!(!g.has_worked(t0 + ms(10_066)));
        // One no other test encodes.
        let codec = CodecFormat::Unknown;
        assert!(!forget(codec));
        remember(codec);
        remember(codec);
        assert!(forget(codec));
        assert!(!forget(codec));
    }

    #[test]
    fn qrd_a_moving_screen_that_drops_pictures_gets_no_key_frames() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        // Every other picture is left out for ten seconds.
        for i in 1..300 {
            let now = t0 + ms(i * 33);
            assert!(!g.due(now) && !g.missing(now), "{i}");
            if i % 2 == 0 {
                assert_eq!(g.on_dropped(false, now), Dropped::GoOn);
            } else {
                g.on_encoded(false, now);
            }
        }
    }

    #[test]
    fn qrd_a_failed_picture_is_tried_again_after_a_moment() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        // On a still screen; the third failure in a row takes the encoder away.
        g.on_failed(t0);
        assert!(!g.due(t0 + ms(499)) && g.due(t0 + ms(500)));
        g.on_failed(t0 + ms(500));
        assert!(!g.due(t0 + ms(999)) && g.due(t0 + ms(1000)));
        assert!(!g.no_picture(t0 + ms(1200)));
        g.on_encoded(true, t0 + ms(1000));
        assert!(!g.wants_any());
    }

    #[test]
    fn qrd_two_key_frames_are_half_a_second_apart() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        g.request(t0 + ms(100));
        assert!(!g.due(t0 + ms(499)));
        assert!(g.due(t0 + ms(500)));
        // Asking all the time gives two a second, not one per request.
        let mut keys = 0;
        let mut g = KeyframeGate::default();
        for i in 0..300 {
            let now = t0 + ms(i * 10);
            g.request(now);
            if g.due(now) {
                g.on_encoded(true, now);
                keys += 1;
            }
        }
        assert_eq!(keys, 6);
    }

    #[test]
    fn qrd_no_picture_counts_from_when_the_frame_was_due() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        g.on_encoded(true, t0);
        assert!(!g.no_picture(t0 + ms(9000)));
        g.request(t0 + ms(100));
        assert!(!g.no_picture(t0 + ms(799)));
        assert!(g.no_picture(t0 + ms(800)));
    }

    #[test]
    fn qrd_a_repeated_refresh_without_a_capture_restarts() {
        let t0 = Instant::now();
        let mut g = KeyframeGate::default();
        assert!(g.refresh(t0, None));
        // Both refreshes of a new connection.
        assert!(g.refresh(t0 + ms(300), None));
        // Asked again, and nothing was captured since the last time.
        assert!(!g.refresh(t0 + ms(2500), None));
        // Captured since then: the capture works.
        assert!(g.refresh(t0 + ms(5000), Some(t0 + ms(4000))));
        // Much later: a new request, not a repeated one.
        assert!(g.refresh(t0 + ms(60_000), Some(t0 + ms(4000))));
    }
}
