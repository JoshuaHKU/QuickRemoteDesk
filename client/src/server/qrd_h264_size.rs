//! Picture size of hardware H.264 on a Mac (design 63, item 20).
//!
//! Two limits, besides those of the link and of the viewer's window: what the encoder and common
//! decoders take, and what the encoder manages. While another program encodes too, 4K falls to 14
//! or 15 frames a second (measured, stage 0); a smaller picture brings the rate back.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use hbb_common::log;
use scrap::{codec::Encoder, vtenc::h264, CodecFormat};

/// Encoding times are judged over this long, and at least `MIN_FRAMES`.
const WINDOW: Duration = Duration::from_secs(4);
const MIN_FRAMES: u32 = 24;
/// Slower than 20 frames a second: too slow.
const SLOW: Duration = Duration::from_millis(50);
/// Fast enough for 30 frames a second after going one step up.
const FAST: Duration = Duration::from_millis(28);
/// A step up only after this long without trouble; each step costs a key frame.
const CALM: Duration = Duration::from_secs(60);
const STEPS: [f32; 3] = [1.0, 0.75, 0.5];
/// Pictures up to 1080p are never made smaller for this.
const MIN_PIXELS: usize = 1920 * 1088;

#[derive(Default)]
struct Load {
    step: usize,
    /// When the step changed last, or the encoder was last too slow to go up.
    since: Option<Instant>,
    window: Option<Instant>,
    sum: Duration,
    frames: u32,
}

static LOAD: Mutex<Load> = Mutex::new(Load {
    step: 0,
    since: None,
    window: None,
    sum: Duration::ZERO,
    frames: 0,
});

impl Load {
    /// One picture of `pixels` was encoded in `took`.
    fn on_frame(&mut self, took: Duration, pixels: usize, now: Instant) {
        let start = *self.window.get_or_insert(now);
        self.sum += took;
        self.frames += 1;
        if now.saturating_duration_since(start) < WINDOW || self.frames < MIN_FRAMES {
            return;
        }
        let avg = self.sum / self.frames;
        self.new_window();
        if avg > SLOW {
            self.since = Some(now);
            if self.step + 1 < STEPS.len() && pixels > MIN_PIXELS {
                self.step += 1;
                log::info!(
                    "H.264: {avg:?} for a picture, capture scale at most {}",
                    STEPS[self.step]
                );
            }
        } else if self.step > 0 {
            let growth = STEPS[self.step - 1] / STEPS[self.step];
            if avg.mul_f32(growth * growth) > FAST {
                self.since = Some(now);
            } else if self
                .since
                .map_or(true, |t| now.saturating_duration_since(t) >= CALM)
            {
                self.step -= 1;
                self.since = Some(now);
                log::info!("H.264: capture scale at most {} again", STEPS[self.step]);
            }
        }
    }

    fn new_window(&mut self) {
        self.window = None;
        self.sum = Duration::ZERO;
        self.frames = 0;
    }
}

fn in_use() -> bool {
    Encoder::negotiated_codec() == CodecFormat::H264 && h264::usable()
}

/// Limit the capture scale of a `w` x `h` display while H.264 is in use. `keep`: the viewer wants
/// the full resolution, so only the hard limit counts.
pub(super) fn limit(scale: f32, w: usize, h: usize, keep: bool) -> f32 {
    if !in_use() {
        return scale;
    }
    let load = if keep {
        1.0
    } else {
        STEPS[LOAD.lock().unwrap().step]
    };
    scale.min(h264::fit_scale(w, h)).min(load)
}

pub(super) fn on_encoded(took: Duration, w: usize, h: usize, now: Instant) {
    LOAD.lock().unwrap().on_frame(took, w * h, now);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(l: &mut Load, now: &mut Instant, ms: u64, pixels: usize, secs: u64) {
        let end = *now + Duration::from_secs(secs);
        while *now < end {
            *now += Duration::from_millis(ms.max(33));
            l.on_frame(Duration::from_millis(ms), pixels, *now);
        }
    }

    #[test]
    fn qrd_a_busy_h264_encoder_gets_smaller_pictures() {
        let (mut l, mut now) = (Load::default(), Instant::now());
        let uhd = 3840 * 2160;
        feed(&mut l, &mut now, 20, uhd, 30);
        assert_eq!(l.step, 0);
        l.new_window();
        feed(&mut l, &mut now, 70, uhd, 5);
        assert_eq!(l.step, 1);
        // Good now, but would be too slow one step up.
        feed(&mut l, &mut now, 25, uhd / 2, 120);
        assert_eq!(l.step, 1);
        feed(&mut l, &mut now, 10, uhd / 2, 50);
        assert_eq!(l.step, 1);
        feed(&mut l, &mut now, 10, uhd / 2, 30);
        assert_eq!(l.step, 0);
        // 1080p stays as it is.
        feed(&mut l, &mut now, 90, 1920 * 1080, 60);
        assert_eq!(l.step, 0);
    }
}
