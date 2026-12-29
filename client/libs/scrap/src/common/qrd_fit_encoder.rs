//! QRDesk (doc 97 P3): a picture that is too large for the texture encoder of the graphics card is
//! made smaller by the same card first. The Radeon Pro 580 takes 4096x2304 at most and has a screen
//! of 5120x2880. Mostly the capture gives a picture that is small enough already (doc 98); this is for
//! when it does not, and only when the encoder refuses the size, so nothing changes where that works.
//!
//! 画面超过显卡纹理编码器的上限时，先用同一块显卡缩小再编码。Radeon Pro 580 最大只收 4096x2304，屏幕却是
//! 5120x2880。多数时候采集给出的画面已经够小（文档 98）；这里是没有缩小时的后备，而且只有编码器不收该尺寸时才
//! 这样做，原来能用的一律不变。

use hbb_common::{log, ResultType};

/// The largest picture that is tried after the full size, lying or standing.
/// 原尺寸建不成时改用的上限；横屏、竖屏各按自己的方向算。
const LONG: u64 = 4096;
const SHORT: u64 = 2304;

/// The largest size within the limit with the same shape and even sides, or None if `w` x `h` is
/// within it already. Nothing is ever made larger, and the shape is off by one pixel at most.
///
/// 不超过上限、长宽比不变、两边都是偶数的最大尺寸；`w` x `h` 本来就不超过时返回 None。只缩小不放大，
/// 长宽比的误差最多一个像素。
fn fit(w: usize, h: usize) -> Option<(usize, usize)> {
    let (w, h) = (w as u64, h as u64);
    let (max_w, max_h) = if w >= h { (LONG, SHORT) } else { (SHORT, LONG) };
    if w <= max_w && h <= max_h {
        return None;
    }
    // `a` x `b` / `c`, to the nearest even number.
    // `a` x `b` / `c`，取最接近的偶数。
    let even = |a: u64, b: u64, c: u64| (((a * b + c) / (2 * c)) * 2).max(2);
    let (w, h) = if w * max_h >= h * max_w {
        (max_w, even(h, max_w, w))
    } else {
        (even(w, max_h, h), max_h)
    };
    Some((w as _, h as _))
}

/// Makes an encoder with `new`: for `size`, and if that fails and is over the limit, for the smaller
/// size. Returns also the size it is for. It is an error only when neither works, so the caller does
/// not give up the hardware encoders (`HwCodecConfig::clear`) while the smaller one does.
///
/// 用 `new` 建编码器：先按 `size`，失败且超过上限时再按缩小后的尺寸，同时返回实际用的尺寸。两次都不行才算
/// 错误；只要小尺寸能用，调用者就不会放弃硬件编码器（`HwCodecConfig::clear`）。
pub(crate) fn create<E>(
    size: (usize, usize),
    mut new: impl FnMut((usize, usize)) -> ResultType<E>,
) -> ResultType<(E, (usize, usize))> {
    let error = match new(size) {
        Ok(encoder) => return Ok((encoder, size)),
        Err(e) => e,
    };
    let Some(smaller) = fit(size.0, size.1) else {
        return Err(error);
    };
    log::warn!("no encoder for {size:?} ({error}), trying {smaller:?}");
    let encoder = new(smaller)?;
    log::info!("pictures of {size:?} are made smaller and encoded as {smaller:?}");
    Ok((encoder, smaller))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::anyhow::anyhow;

    #[test]
    fn qrd_fit_only_what_is_over_the_limit() {
        for (w, h) in [
            (4096, 2304),
            (2304, 4096),
            (3840, 2160),
            (2160, 3840),
            (1920, 1080),
            (3440, 1440),
            (2304, 2304),
            (1367, 769),
            (0, 0),
        ] {
            assert_eq!(fit(w, h), None, "{w}x{h}");
        }
        for (from, to) in [
            ((5120, 2880), (4096, 2304)),
            ((2880, 5120), (2304, 4096)),
            ((6016, 3384), (4096, 2304)),
            ((7680, 4320), (4096, 2304)),
            ((5120, 1440), (4096, 1152)),
            ((7680, 2160), (4096, 1152)),
            ((3840, 1080 * 3), (2730, 2304)),
            ((4096, 2560), (3686, 2304)),
            ((3840, 2400), (3686, 2304)),
            ((5120, 2160), (4096, 1728)),
            ((4098, 100), (4096, 100)),
            ((3000, 3000), (2304, 2304)),
            ((5121, 2881), (4096, 2304)),
        ] {
            assert_eq!(fit(from.0, from.1), Some(to), "{from:?}");
        }
    }

    #[test]
    fn qrd_fit_keeps_the_shape_and_even_sides() {
        for w in (2000..8200).step_by(37) {
            for h in (600..4400).step_by(23) {
                for (w, h) in [(w, h), (h, w)] {
                    let Some((a, b)) = fit(w, h) else {
                        assert!(w.max(h) <= 4096 && w.min(h) <= 2304, "{w}x{h}");
                        continue;
                    };
                    let what = format!("{w}x{h} as {a}x{b}");
                    assert!(a % 2 == 0 && b % 2 == 0 && a <= w && b <= h, "{}", what);
                    let (max_a, max_b) = if w >= h { (4096, 2304) } else { (2304, 4096) };
                    assert!(a <= max_a && b <= max_b, "{}", what);
                    assert!(a == max_a || b == max_b, "{}", what);
                    // The side that follows from the other is off by one pixel at most.
                    // 由另一边推出来的那条边，误差最多一个像素。
                    let off = (a as f64 - b as f64 * w as f64 / h as f64)
                        .abs()
                        .min((b as f64 - a as f64 * h as f64 / w as f64).abs());
                    assert!(off <= 1.0, "{}: {}", what, off);
                }
            }
        }
    }

    /// What `create` returns and which sizes it tried, with an encoder that takes `works`.
    fn tried(
        size: (usize, usize),
        works: impl Fn((usize, usize)) -> bool,
    ) -> (Result<(usize, usize), String>, Vec<(usize, usize)>) {
        let mut sizes = vec![];
        let r = create(size, |s| {
            sizes.push(s);
            if works(s) {
                Ok(s)
            } else {
                Err(anyhow!("not {s:?}"))
            }
        });
        let r = r.map_err(|e| e.to_string()).map(|(encoder, used)| {
            assert_eq!(encoder, used);
            used
        });
        (r, sizes)
    }

    #[test]
    fn qrd_fit_is_tried_only_after_the_full_size_failed() {
        let (big, small) = ((5120, 2880), (4096, 2304));
        assert_eq!(tried(big, |_| true), (Ok(big), vec![big]));
        assert_eq!(tried(big, |s| s != big), (Ok(small), vec![big, small]));
        let neither = Err("not (4096, 2304)".to_owned());
        assert_eq!(tried(big, |_| false), (neither, vec![big, small]));
        // Within the limit there is no second try.
        // 没超过上限的，不再试第二次。
        let hd = (1920, 1080);
        let failed = Err("not (1920, 1080)".to_owned());
        assert_eq!(tried(hd, |_| false), (failed, vec![hd]));
    }
}
