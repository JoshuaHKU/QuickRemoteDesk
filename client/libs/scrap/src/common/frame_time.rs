//! When the system delivered a frame (doc 38 A.3.2), and whether it is whole. Pure parts, kept
//! apart from the platform code so that they can be tested anywhere.
//!
//! 系统交付一帧的时刻，以及这一帧是否完整。这里只有纯计算，与平台代码分开，任何平台上都能测试。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The last few buffers that entered a pipeline: (presentation time, arrival).
#[derive(Default)]
pub struct ArrivalRing(VecDeque<(Option<u64>, Instant)>);

impl ArrivalRing {
    const LEN: usize = 4;

    pub fn push(&mut self, pts: Option<u64>, at: Instant) {
        if self.0.len() == Self::LEN {
            self.0.pop_front();
        }
        self.0.push_back((pts, at));
    }

    /// The arrival of the buffer with this time; the newest one when it has none.
    pub fn find(&self, pts: Option<u64>) -> Option<Instant> {
        match pts {
            Some(_) => self.0.iter().rev().find(|x| x.0 == pts),
            None => self.0.back(),
        }
        .map(|x| x.1)
    }
}

/// How long ago a QueryPerformanceCounter value was. `None` when it lies in the future or
/// more than a second back: such a value says nothing about this frame's delay.
///
/// 某个 QueryPerformanceCounter 值距现在多久；在将来或超过一秒的值不可信，返回 `None`。
pub fn qpc_age(then: i64, now: i64, freq: i64) -> Option<Duration> {
    let d = now.checked_sub(then)?;
    if freq <= 0 || d < 0 || d > freq {
        return None;
    }
    Some(Duration::from_micros(
        (d as i128 * 1_000_000 / freq as i128) as u64,
    ))
}

/// Whether lines `pitch` bytes apart hold a picture of `width` x `height` in BGRA.
pub fn holds(pitch: i32, width: usize, height: usize) -> bool {
    let line = pitch.max(0) as usize;
    width > 0 && height > 0 && width.checked_mul(4).is_some_and(|w| w <= line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_a_line_holds_the_picture() {
        assert!(holds(16, 4, 2) && holds(24, 4, 2));
        for (pitch, w, h) in [(15, 4, 2), (0, 4, 2), (-16, 4, 2), (16, 0, 2), (16, 4, 0)] {
            assert!(!holds(pitch, w, h), "{} {} {}", pitch, w, h);
        }
        assert!(!holds(16, usize::MAX, 1));
    }

    #[test]
    fn qrd_arrival_ring() {
        let t = Instant::now();
        let at = |n: u64| t + Duration::from_millis(n);
        let mut r = ArrivalRing::default();
        assert_eq!(r.find(None), None);
        for n in 1..=5 {
            r.push(Some(n * 10), at(n));
        }
        assert_eq!(r.find(Some(30)), Some(at(3)));
        assert_eq!(r.find(Some(50)), Some(at(5)));
        // Pushed out, unknown, and without a time.
        assert_eq!(r.find(Some(10)), None);
        assert_eq!(r.find(Some(35)), None);
        assert_eq!(r.find(None), Some(at(5)));
    }

    #[test]
    fn qrd_qpc_age() {
        let f = 10_000_000;
        assert_eq!(qpc_age(0, 50_000, f), Some(Duration::from_millis(5)));
        assert_eq!(qpc_age(7, 7, f), Some(Duration::ZERO));
        assert_eq!(qpc_age(8, 7, f), None);
        assert_eq!(qpc_age(0, f + 1, f), None);
        assert_eq!(qpc_age(i64::MIN, 1, f), None);
        assert_eq!(qpc_age(0, 1, 0), None);
    }
}
