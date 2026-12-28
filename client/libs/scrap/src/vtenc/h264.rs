//! Hardware H.264 (design 63, item 20): whether this Mac can do it, and how large a picture.
//!
//! Browsers often cannot decode H.265, and the software encoders cost a lot of CPU, so H.264 is
//! the common ground. It is offered only after one picture was really encoded by the hardware. If
//! it fails later it rests for a while (`rest`).

use super::{
    encoder::{CodecKind, VtEncoder},
    rest,
};
use hbb_common::{log, ResultType};
use std::{sync::OnceLock, time::Instant};

static PROBED: OnceLock<bool> = OnceLock::new();
/// The longest side the encoder takes (measured on an M4: 4096 wide works, 4480 is refused).
const MAX_SIDE: usize = 4096;
/// Macroblocks of level 5.2, the highest one that decoders commonly support.
const MAX_BLOCKS: usize = 36_864;

/// Whether H.264 may be offered now. The first call encodes one picture, which takes some tens of
/// milliseconds; `warm_up` does it ahead of time.
pub fn usable() -> bool {
    if !super::enabled() || rest::resting(CodecKind::H264) {
        return false;
    }
    *PROBED.get_or_init(|| {
        let t = Instant::now();
        let r = probe();
        log::info!(
            "hardware H.264 encoder: {}, checked in {} ms",
            match &r {
                Ok(()) => "works".to_owned(),
                Err(e) => format!("not used, {e}"),
            },
            t.elapsed().as_millis()
        );
        r.is_ok()
    })
}

pub fn warm_up() {
    std::thread::spawn(|| usable());
}

fn probe() -> ResultType<()> {
    VtEncoder::probe(CodecKind::H264, 1920, 1080)
}

fn blocks(w: usize, h: usize) -> usize {
    ((w + 15) / 16) * ((h + 15) / 16)
}

/// Whether the encoder and common decoders take a picture of this size.
pub fn fits(w: usize, h: usize) -> bool {
    w.max(h) <= MAX_SIDE && blocks(w, h) <= MAX_BLOCKS
}

/// The largest scale (at most 1) at which a `w` x `h` display can be sent as H.264.
pub fn fit_scale(w: usize, h: usize) -> f32 {
    let mut s = 1.0f32;
    // The caller rounds to even sizes, so leave room for two pixels.
    while s > 0.1 && !fits(scaled(w, s), scaled(h, s)) {
        s -= 0.005;
    }
    s
}

fn scaled(v: usize, s: f32) -> usize {
    if s >= 1.0 {
        v
    } else {
        (v as f32 * s).ceil() as usize + 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_h264_size_limit() {
        assert!(fits(3840, 2160) && fits(4096, 2304) && fits(2160, 3840));
        assert!(!fits(5120, 2880) && !fits(4098, 100) && !fits(4096, 2560));
        assert_eq!(fit_scale(3840, 2160), 1.0);
        for (w, h) in [(5120, 2880), (6144, 3456), (4096, 2560), (2880, 5120), (5120, 1440)] {
            let s = fit_scale(w, h);
            let (a, b) = ((w as f32 * s) as usize, (h as f32 * s) as usize);
            assert!(s < 1.0 && fits(a + 2, b + 2), "{w}x{h} at {s}");
            // Not much smaller than needed.
            assert!(
                a > 3900 || b > 3900 || blocks(a, b) > MAX_BLOCKS * 95 / 100,
                "{w}x{h} at {s}"
            );
        }
    }

    /// On real hardware: what `usable` says is what the encoder does, up to the size limit.
    #[test]
    fn qrd_h264_probe_and_limit_on_this_mac() {
        match probe() {
            Ok(()) => {
                assert!(usable());
                VtEncoder::probe(CodecKind::H264, 4096, 2304).unwrap();
            }
            Err(e) => {
                eprintln!("no hardware H.264 encoder here ({e}); skipped");
                assert!(!usable());
            }
        }
    }
}
