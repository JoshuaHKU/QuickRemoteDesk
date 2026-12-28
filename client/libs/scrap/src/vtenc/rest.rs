//! After a failure an encoder is not used for a while, longer each time: a session must not be
//! rebuilt over and over for it, but a closed lid must not take it away for good either.

use super::encoder::CodecKind;
use hbb_common::log;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

static H264: Mutex<Rest> = Mutex::new(Rest::NONE);
static H265: Mutex<Rest> = Mutex::new(Rest::NONE);
static H265_WORKED: AtomicBool = AtomicBool::new(false);

fn of(codec: CodecKind) -> &'static Mutex<Rest> {
    match codec {
        CodecKind::H264 => &H264,
        CodecKind::H265 => &H265,
    }
}

const RESTS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(30 * 60),
];

struct Rest {
    fails: usize,
    until: Option<Instant>,
}

impl Rest {
    const NONE: Self = Self {
        fails: 0,
        until: None,
    };

    fn over(&self, now: Instant) -> bool {
        self.until.map_or(true, |t| now >= t)
    }

    /// How long it rests now; `None` if it does already. Half an hour without a failure after the
    /// last rest starts over.
    fn failed(&mut self, now: Instant) -> Option<Duration> {
        if !self.over(now) {
            return None;
        }
        if self.until.map_or(false, |t| now >= t + RESTS[2]) {
            self.fails = 0;
        }
        let rest = RESTS[self.fails.min(RESTS.len() - 1)];
        self.fails += 1;
        self.until = Some(now + rest);
        Some(rest)
    }
}

pub(super) fn resting(codec: CodecKind) -> bool {
    !of(codec).lock().unwrap().over(Instant::now())
}

/// Not for a while. Afterwards the codec is chosen again, or nobody would notice.
pub(super) fn mark_failed(codec: CodecKind) {
    let Some(rest) = of(codec).lock().unwrap().failed(Instant::now()) else {
        return;
    };
    log::warn!("hardware {codec:?} encoder failed; not used for {rest:?}");
    std::thread::spawn(move || {
        std::thread::sleep(rest);
        crate::codec::Encoder::update(crate::codec::EncodingUpdate::Check);
    });
}

/// Whether to encode H.265 without copies now. While it rests the encoder that takes its pictures
/// from memory stands in, and if that one fails too, another codec.
pub fn h265_usable() -> bool {
    super::enabled() && !resting(CodecKind::H265)
}

pub(super) fn h265_works() {
    H265_WORKED.store(true, Ordering::Relaxed);
}

/// It worked before and may be tried again. Offered on its own, because the stand-in is not found
/// again once it has failed.
pub fn h265_worked() -> bool {
    H265_WORKED.load(Ordering::Relaxed) && h265_usable()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_an_encoder_rests_longer_each_time_it_fails() {
        let mut now = Instant::now();
        let mut r = Rest::NONE;
        assert!(r.over(now));
        let mut rests = vec![];
        for _ in 0..4 {
            let d = r.failed(now).unwrap();
            assert!(!r.over(now) && r.failed(now).is_none());
            now += d;
            assert!(r.over(now));
            rests.push(d.as_secs() / 60);
        }
        assert_eq!(rests, [1, 5, 30, 30]);
        assert_eq!(r.failed(now + RESTS[2]), Some(RESTS[0]));
    }

    /// Nothing else in the tests uses this counter: H.265 is only marked by a real failure.
    #[test]
    fn qrd_h265_gives_way_and_is_offered_again() {
        h265_works();
        assert!(h265_worked());
        let was = std::mem::replace(
            &mut *H265.lock().unwrap(),
            Rest {
                fails: 1,
                until: Some(Instant::now() + RESTS[0]),
            },
        );
        // The next run takes the other path, also after a new viewer had the codec chosen again.
        assert!(resting(CodecKind::H265) && !h265_usable() && !h265_worked());
        *H265.lock().unwrap() = was;
        assert!(h265_usable() && h265_worked());
    }
}
