//! When to pass a new frame rate on to the running capture and encoder (design 63, item 1).
//!
//! The change itself is cheap but not free: ScreenCaptureKit takes 20 to 30 ms for it, on the video
//! thread, and leaves a gap of up to 60 ms. So changes are kept apart, and the last one wins.

use std::time::{Duration, Instant};

const MIN_GAP: Duration = Duration::from_millis(1500);

#[derive(Default)]
pub struct CaptureRate {
    /// (capture, session) rates in force.
    applied: Option<(u32, u32)>,
    /// The last try, whether it worked or not.
    tried: Option<Instant>,
}

impl CaptureRate {
    /// Whether to change to `want` now. Report the outcome with `done`.
    pub fn due(&self, want: (u32, u32), now: Instant) -> bool {
        self.applied != Some(want)
            && self
                .tried
                .map_or(true, |t| now.saturating_duration_since(t) >= MIN_GAP)
    }

    /// A change that failed, around a display change perhaps, is due again after the gap.
    pub fn done(&mut self, want: (u32, u32), ok: bool, now: Instant) {
        self.tried = Some(now);
        if ok {
            self.applied = Some(want);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_rate_changes_are_kept_apart_and_the_last_one_wins() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut r = Taken::default();
        assert_eq!(r.next((33, 30), t0), Some((33, 30)));
        assert_eq!(r.next((33, 30), t0 + ms(9000)), None);
        assert_eq!(r.next((66, 60), t0 + ms(9000)), Some((66, 60)));
        // Back and forth within the gap: nothing until it is over.
        assert_eq!(r.next((50, 45), t0 + ms(9500)), None);
        assert_eq!(r.next((66, 60), t0 + ms(9900)), None);
        assert_eq!(r.next((33, 30), t0 + ms(10_499)), None);
        assert_eq!(r.next((33, 30), t0 + ms(10_500)), Some((33, 30)));
    }

    /// Every change works.
    #[derive(Default)]
    struct Taken(CaptureRate);

    impl Taken {
        fn next(&mut self, want: (u32, u32), now: Instant) -> Option<(u32, u32)> {
            self.0.due(want, now).then(|| {
                self.0.done(want, true, now);
                want
            })
        }
    }

    #[test]
    fn qrd_a_rate_change_that_failed_is_tried_again() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut r = CaptureRate::default();
        assert!(r.due((66, 60), t0));
        r.done((66, 60), false, t0);
        assert!(!r.due((66, 60), t0 + ms(1499)));
        assert!(r.due((66, 60), t0 + ms(1500)));
        r.done((66, 60), true, t0 + ms(1500));
        assert!(!r.due((66, 60), t0 + ms(9000)));
    }
}
