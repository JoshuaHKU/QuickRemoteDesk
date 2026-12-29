//! QRDesk (doc 98): which sizes a capturer may be asked for, and when not to ask a graphics card again
//! that did not make its pictures smaller. No calls of the system here.
//!
//! 可以向采集器要求哪些画面尺寸，以及显卡缩小画面失败之后多久不再试。这里不调用系统功能。

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// Whether pictures of a display of `display` can be made `size`: never larger on either side, and even,
/// as the encoders need them.
///
/// `display` 大小的显示器，画面能不能缩成 `size`：两边都不能放大，并且都是偶数，编码器要求这样。
pub(crate) fn possible(size: (usize, usize), display: (usize, usize)) -> bool {
    let side = |side: usize, max: usize| side > 0 && side % 2 == 0 && side <= max;
    side(size.0, display.0) && side(size.1, display.1)
}

/// So many failures with less than `PAUSE` between them, and the card is left alone for `PAUSE`.
///
/// 失败达到这么多次，且每两次相隔都不到 `PAUSE`，这块显卡就停用 `PAUSE` 这么久。
const MANY: u32 = 3;
const PAUSE: Duration = Duration::from_secs(600);

/// Cards that failed, by LUID: how often, and when last. It is a failure when a picture cannot be made
/// smaller, and when a capturer of smaller pictures gives none at all.
///
/// The capture falls back to GDI then, and the host begins anew with this card, as GDI gives the full
/// size: without a memory that would go on for ever. A picture that comes out well in between changes
/// nothing, as each new beginning may have a few. After a pause the card is tried again, since the reason
/// may be gone.
///
/// 失败过的显卡，以 LUID 区分，记下次数和最后一次的时间。画面缩小不成，或者要了小画面的采集器一张都没给出来，
/// 都算失败。
///
/// 这时采集会退回 GDI，而 GDI 给的是原尺寸，被控端于是又从这块显卡重新开始：不记住就会没完没了地循环。中间有画面
/// 成功也不清零，因为每次重新开始都可能先成功几张。停一段时间后再试，因为原因可能已经消失。
#[derive(Default)]
pub(crate) struct Failures(HashMap<i64, (u32, Instant)>);

/// What to say about a failure, so that each is said once.
/// 这次失败要不要写日志，保证每种只写一次。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Say {
    Nothing,
    /// The first one, or the first after a pause.
    /// 第一次，或停用之后的第一次。
    First,
    /// The card is left alone from now on.
    /// 从现在起停用这块显卡。
    Paused,
}

impl Failures {
    /// Whether this card may be asked for smaller pictures now.
    /// 现在可不可以让这块显卡缩小画面。
    pub fn may_try(&self, card: i64, now: Instant) -> bool {
        self.0.get(&card).map_or(true, |(times, last)| {
            *times < MANY || now.saturating_duration_since(*last) >= PAUSE
        })
    }

    /// Counts a failure of this card.
    /// 给这块显卡记一次失败。
    pub fn failed(&mut self, card: i64, now: Instant) -> Say {
        let (times, last) = self.0.entry(card).or_insert((0, now));
        if now.saturating_duration_since(*last) >= PAUSE {
            *times = 0;
        }
        *times = times.saturating_add(1);
        *last = now;
        match *times {
            1 => Say::First,
            MANY => Say::Paused,
            _ => Say::Nothing,
        }
    }
}

lazy_static::lazy_static! {
    static ref FAILURES: Mutex<Failures> = Default::default();
}

/// Those of this process.
/// 整个进程共用的一份。
#[cfg_attr(not(dxgi), allow(dead_code))]
pub(crate) fn failures() -> MutexGuard<'static, Failures> {
    FAILURES.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_output_size_is_even_and_not_larger() {
        let display = (1920, 1080);
        for size in [(1920, 1080), (1280, 720), (2, 2), (1920, 540), (960, 1080)] {
            assert!(possible(size, display), "{:?}", size);
        }
        for size in [
            (0, 0),
            (0, 720),
            (1280, 0),
            (1279, 720),
            (1280, 719),
            (1922, 1080),
            (1920, 1082),
            // Standing, but the display lies.
            (1080, 1920),
        ] {
            assert!(!possible(size, display), "{:?}", size);
        }
        // Of a display with odd sides.
        assert!(possible((1366, 768), (1367, 769)));
        assert!(!possible((1368, 768), (1367, 769)));
        assert!(!possible((2, 2), (0, 0)));
    }

    #[test]
    fn qrd_output_size_leaves_a_failing_card_alone_for_a_while() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut f = Failures::default();
        assert!(f.may_try(1, at(0)));
        assert_eq!(f.failed(1, at(0)), Say::First);
        assert_eq!(f.failed(1, at(1)), Say::Nothing);
        assert!(f.may_try(1, at(1)));
        assert_eq!(f.failed(1, at(2)), Say::Paused);
        assert!(!f.may_try(1, at(2)) && !f.may_try(1, at(601)));
        // The other card has nothing to do with it.
        assert!(f.may_try(2, at(2)));
        // After the pause all begins again.
        assert!(f.may_try(1, at(602)));
        assert_eq!(f.failed(1, at(602)), Say::First);
        assert_eq!(f.failed(1, at(603)), Say::Nothing);
        assert_eq!(f.failed(1, at(604)), Say::Paused);
        assert_eq!(f.failed(1, at(604)), Say::Nothing);
        assert!(!f.may_try(1, at(605)));
        // Now and then one is nothing.
        for n in 0..10 {
            assert_eq!(f.failed(3, at(n * 600)), Say::First);
            assert!(f.may_try(3, at(n * 600)));
        }
    }
}
