//! The size a display is encoded at (doc 98): that of the display made smaller by one factor, never
//! larger. The factor is the smallest of what the viewers' windows can show, what the encoder manages
//! and, on macOS, what the link carries.
//!
//! 一个显示器按什么尺寸编码（文档 98）：显示器尺寸乘以一个缩小系数，从不放大。系数取几项中最小的：控制端窗口
//! 显示得下多少、编码器编得动多少，macOS 上还有线路带得动多少。

#[cfg(any(windows, test))]
use std::time::{Duration, Instant};

/// `scale` of a display of `w` x `h` with the same shape and even sides, or None for the display's own
/// size.
///
/// The longer side is rounded and the shorter one follows from it. Rounding both on their own put
/// 6144x3456 at 0.55 at 3380x1900, 2.2 px off, and viewers up to legacy build 11 drop pictures more
/// than 2 px off (no picture at all).
///
/// `w` x `h` 的显示器乘以 `scale`，长宽比不变、两边都是偶数；返回 None 表示用显示器自己的尺寸。
///
/// 先取整长边，短边由它推出。两边各自取整时，6144x3456 乘 0.55 得 3380x1900，差 2.2 像素，而 legacy build 11
/// 及以前的控制端会丢掉误差超过 2 像素的画面（完全没有图像）。
pub fn scaled((w, h): (usize, usize), scale: f32) -> Option<(usize, usize)> {
    if scale >= 0.99 {
        return None;
    }
    let even = |v: f32| ((v / 2.0).round() as usize) * 2;
    Some(if w >= h {
        let a = even(w as f32 * scale);
        (a, even(a as f32 * h as f32 / w as f32))
    } else {
        let b = even(h as f32 * scale);
        (even(b as f32 * w as f32 / h as f32), b)
    })
}

/// What the pictures of a display should be like on a Windows host.
/// Windows 被控端上一个显示器的画面应该是什么样。
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Wanted {
    /// None: the size of the display.
    /// None：显示器原尺寸。
    pub size: Option<(usize, usize)>,
    /// The graphics card is the reason that it is no larger.
    /// 没有更大，是因为显卡编不动。
    pub card_limited: bool,
}

#[cfg(any(windows, test))]
impl Wanted {
    #[cfg(windows)]
    pub const FULL: Wanted = Wanted {
        size: None,
        card_limited: false,
    };

    /// `window` and `card`: how much of the display's size the viewers can show and the card manages.
    ///
    /// `window`、`card`：控制端窗口显示得下、显卡编得动显示器尺寸的多少。
    pub fn new(display: (usize, usize), window: f32, card: f32) -> Self {
        let size = scaled(display, window.min(card));
        Wanted {
            size,
            card_limited: size.is_some() && card < window,
        }
    }
}

/// Two losses further apart than this have nothing to do with each other.
/// 两次退回原尺寸相隔超过此值，就互不相干。
#[cfg(any(windows, test))]
const APART: Duration = Duration::from_secs(600);

/// A capturer that had agreed to smaller pictures and then went back to the full size, as when it falls
/// back to GDI. Once can happen, so the next one is asked again; if that goes wrong too, asking at once
/// would restart the video without end. So it waits, longer each time.
///
/// 采集器答应了给缩小的画面，后来又变回原尺寸，例如退回 GDI。偶尔一次很正常，所以下一次照样要求；再次出错时
/// 若还马上要求，视频会没完没了地重启，所以要等，一次比一次久。
#[cfg(any(windows, test))]
#[derive(Default)]
pub struct Lost {
    last: Option<Instant>,
    times: u32,
}

#[cfg(any(windows, test))]
impl Lost {
    pub fn lost(&mut self, now: Instant) {
        let apart = self
            .last
            .map_or(true, |t| now.saturating_duration_since(t) > APART);
        self.times = if apart { 1 } else { self.times + 1 };
        self.last = Some(now);
    }

    /// Whether smaller pictures may be asked for now.
    /// 现在能否要求缩小的画面。
    pub fn may_ask(&self, now: Instant) -> bool {
        let wait = match self.times {
            0 | 1 => Duration::ZERO,
            n => Duration::from_secs(10 << (n - 2).min(5)),
        };
        self.last
            .map_or(true, |t| now.saturating_duration_since(t) >= wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_target_sizes() {
        for (display, scale, size) in [
            ((5120, 2880), 1.0, None),
            ((5120, 2880), 0.99, None),
            ((5120, 2880), 0.6, Some((3072, 1728))),
            ((5120, 2880), 0.5, Some((2560, 1440))),
            ((2880, 5120), 0.5, Some((1440, 2560))),
            ((6144, 3456), 0.55, Some((3380, 1902))),
            ((3840, 2160), 0.667, Some((2562, 1442))),
            ((5120, 1440), 0.35, Some((1792, 504))),
            ((1367, 769), 0.5, Some((684, 384))),
        ] {
            assert_eq!(scaled(display, scale), size, "{display:?} x {scale}");
        }
    }

    #[test]
    fn qrd_target_keeps_the_shape_and_never_grows() {
        for (w, h) in [
            (5120, 2880),
            (1080, 1920),
            (3440, 1440),
            (7680, 2160),
            (1366, 768),
            (1367, 769),
            (1440, 2561),
        ] {
            for i in 10..100 {
                let Some((a, b)) = scaled((w, h), i as f32 / 100.0) else {
                    assert!(i >= 99);
                    continue;
                };
                assert!(a % 2 == 0 && b % 2 == 0 && a <= w && b <= h, "{a}x{b}");
                // Off by one pixel at most, in the side that follows from the other.
                // 误差只在推出来的那条边上，最多一个像素。
                let off = if w >= h {
                    b as f64 - a as f64 * h as f64 / w as f64
                } else {
                    a as f64 - b as f64 * w as f64 / h as f64
                };
                assert!(off.abs() <= 1.001, "{w}x{h} as {a}x{b}: {off}");
            }
        }
    }

    #[test]
    fn qrd_the_smaller_of_window_and_card_counts() {
        let at = |window, card| {
            let w = Wanted::new((5120, 2880), window, card);
            (w.size, w.card_limited)
        };
        assert_eq!(at(1.0, 1.0), (None, false));
        assert_eq!(at(0.5, 1.0), (Some((2560, 1440)), false));
        assert_eq!(at(1.0, 0.6), (Some((3072, 1728)), true));
        assert_eq!(at(0.5, 0.6), (Some((2560, 1440)), false));
        assert_eq!(at(0.75, 0.6), (Some((3072, 1728)), true));
        // The window alone gives the same: nobody has to hear about the card.
        // 只按窗口算也一样大：不必提显卡。
        assert_eq!(at(0.6, 0.6), (Some((3072, 1728)), false));
    }

    #[test]
    fn qrd_lost_scaling_does_not_restart_without_end() {
        let sec = Duration::from_secs;
        let (mut l, mut now) = (Lost::default(), Instant::now());
        assert!(l.may_ask(now));
        l.lost(now);
        assert!(l.may_ask(now));
        // Lost again each time as soon as it is asked for.
        // 每次一要求就又丢掉。
        let (begin, mut n) = (now, 0);
        while now < begin + sec(3600) {
            if l.may_ask(now) {
                l.lost(now);
                n += 1;
            }
            now += Duration::from_millis(200);
        }
        assert!((5..=18).contains(&n), "{n}");
        // Long after, one more is again just one.
        now += APART + sec(1);
        l.lost(now);
        assert!(l.may_ask(now));
    }
}
