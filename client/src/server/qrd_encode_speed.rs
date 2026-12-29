//! How large the pictures may be for a hardware encoder on Windows to stay fast enough (doc 98 §3).
//!
//! A card may take a size and still be slow with it: a Radeon Pro 580 needs 57 to 85 ms for a picture of
//! 4096x2304. So the time is measured, and the number of pixels that fits is computed from it, taking
//! time as proportional to pixels. That is a little pessimistic towards larger pictures, as part of the
//! time is the same for every size, and so on the safe side for going up.
//!
//! The time also depends on what the pictures show and on what else the card does. So one number, the
//! typical time over about 3 s, has to be bad before the size goes down, and a good one alone does not
//! bring it back up: all of them have to be good for a minute.
//!
//! A slow encoder is not always a reason. It must hold up the pictures, which one with little to do does
//! not, however low its clocks are. And smaller pictures must make it faster: if another program keeps the
//! card busy, a picture may take the same time at every size, and the larger one is the better one then.
//!
//! What is known is kept for each encoder while the program runs, for all displays and connections, and
//! never saved: another driver or a new card would make it wrong.
//!
//! Windows 上硬件编码器要够快，画面最多能多大（文档 98 §3）。
//!
//! 显卡收得下某个尺寸，不等于编得快：Radeon Pro 580 编一张 4096x2304 要 57 到 85 毫秒。所以实际测量用时，按用时
//! 与像素数成正比，推算出多少像素来得及。有一部分用时与尺寸无关，所以这样推算更大的画面时会略偏慢，用来决定
//! 升档正好偏稳妥。
//!
//! 用时还与画面内容、显卡在忙的别的事有关。所以要约 3 秒内的典型用时都偏慢才降；而一次变快不足以升回去，要连续
//! 一分钟每次都快。
//!
//! 编得慢不一定就该降。首先它得真的拖住了画面：没多少事做时，显卡频率再低也没有拖住谁。其次缩小后要真的变快：
//! 别的程序占着显卡时，可能多大的画面用时都一样，那还不如用大的。
//!
//! 结果按编码器各记一份，程序运行期间对所有显示器和连接有效，不写入配置：换了驱动或显卡就不对了。

use std::time::{Duration, Instant};

/// Slower than 25 pictures a second: too slow.
/// 慢于每秒 25 张：太慢。
const SLOW: Duration = Duration::from_millis(40);
/// The aim when going down, 30 pictures a second.
/// 降档时的目标：每秒 30 张。
const AIM: Duration = Duration::from_millis(33);
/// Larger pictures must not be expected to take longer than this.
/// 推算放大后的用时不超过这个数，才可以放大。
const FAST: Duration = Duration::from_millis(28);
/// The part of the time that the encoder has to be at work before it counts as holding up the pictures.
/// 编码占到总时间的这么多，才算拖住了画面。
const BUSY: f64 = 0.5;
/// Not below this many pixels for the sake of speed.
/// 不会为了速度降到这个像素数以下。
const FLOOR: usize = 1920 * 1080;
/// Between two changes: each costs a new encoder and a key frame.
/// 两次变化至少相隔这么久：每次都要重建编码器，并发一个关键帧。
const SPACING: Duration = Duration::from_secs(20);
/// For so long everything must have been good before the size goes up ...
/// 连续这么久都正常才升档……
const CALM: Duration = Duration::from_secs(60);
/// ... longer each time that it proved wrong, up to this. The same for the wait after going down was of
/// no use.
/// ……每升错一次就等得更久，最多这么久。降了没用之后的等待也照此加长。
const CALM_MAX: Duration = Duration::from_secs(16 * 60);
/// It proved wrong if it was too slow again within this.
/// 升档后在这段时间内又太慢，就算升错了。
const PROVED: Duration = Duration::from_secs(300);
/// Good measurements in a row before going up: a minute without pictures says nothing.
/// 升档前要连续这么多次测得正常：一分钟没有画面不能说明什么。
const GOOD: u32 = 5;

/// Pictures left out after the encoder was made, or after a pause.
/// 编码器刚建好、或停顿之后，前几张不算。
const SKIP_NEW: u32 = 5;
const SKIP_PAUSE: u32 = 2;
/// Without a picture for so long the screen was still; cards then slow down their clocks.
/// 这么久没有画面，说明屏幕静止了；这时显卡会降低频率。
const PAUSE: Duration = Duration::from_millis(250);
/// One measurement takes at least this long and this many pictures.
/// 一次测量至少要这么长时间、这么多张画面。
const WINDOW: Duration = Duration::from_secs(3);
const MIN_PICTURES: usize = 15;

/// One measurement.
/// 一次测量的结果。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Measured {
    /// For one picture.
    /// 一张画面的典型用时。
    pub typical: Duration,
    /// How much of the time went into the pictures, from 0 to 1.
    /// 编码占去总时间的多少，0 到 1。
    pub busy: f64,
}

/// Times of the pictures of one run of the video service.
/// 视频服务一次运行中各帧的编码时间。
pub struct Meter {
    skip: u32,
    since: Option<Instant>,
    last: Option<Instant>,
    times: Vec<Duration>,
}

impl Default for Meter {
    fn default() -> Self {
        Meter {
            skip: SKIP_NEW,
            since: None,
            last: None,
            times: Vec::new(),
        }
    }
}

impl Meter {
    /// A captured picture, not one that is encoded again, was ready at `now` and took `took`. Returns
    /// a measurement once enough of them came. The typical time is the mean, or the median where a few
    /// very slow ones spoil the mean.
    ///
    /// 一张新采集的（不是重复编码的）画面在 `now` 编完，用时 `took`。攒够之后返回一次测量结果。典型用时取平均
    /// 值；少数几张特别慢、把平均值拉高时，取中位数。
    pub fn on_picture(&mut self, took: Duration, now: Instant) -> Option<Measured> {
        let idle = self.last.map_or(Duration::ZERO, |t| {
            now.saturating_duration_since(t).saturating_sub(took)
        });
        self.last = Some(now);
        if idle > PAUSE {
            self.since = None;
            self.times.clear();
            self.skip = self.skip.max(SKIP_PAUSE);
        }
        if self.skip > 0 {
            self.skip -= 1;
            return None;
        }
        // From the start of the first one, whose time counts too.
        // 从第一张开始编的时刻算起，它的用时也计入。
        let begin = now.checked_sub(took).unwrap_or(now);
        let all = now.saturating_duration_since(*self.since.get_or_insert(begin));
        self.times.push(took);
        if all < WINDOW || self.times.len() < MIN_PICTURES {
            return None;
        }
        self.since = None;
        let mut times = std::mem::take(&mut self.times);
        times.sort_unstable();
        let sum = times.iter().sum::<Duration>();
        Some(Measured {
            typical: (sum / times.len() as u32).min(times[times.len() / 2]),
            busy: sum.as_secs_f64() / all.as_secs_f64(),
        })
    }
}

/// How it was before the size went down, until it is known whether that helped.
/// 降档之前的情况，留到弄清降档有没有用为止。
struct Before {
    typical: Duration,
    pixels: usize,
    limit: Option<usize>,
}

impl Before {
    /// Whether smaller pictures of `pixels` are clearly faster: by half of what they should be if time
    /// went by pixels alone.
    ///
    /// 缩小到 `pixels` 后有没有明显变快：至少达到“用时与像素数成正比”时应省下的一半。
    fn helped(&self, typical: Duration, pixels: usize) -> bool {
        let was = self.typical.as_secs_f64();
        let hoped = was * (1.0 - pixels as f64 / self.pixels as f64);
        was - typical.as_secs_f64() >= hoped / 2.0
    }
}

/// What is known of one encoder.
/// 对一个编码器已知的情况。
#[derive(Default)]
pub struct Limit {
    /// The most pixels it manages. None: no limit has shown.
    /// 它编得动的最大像素数。None：还没出现过上限。
    pixels: Option<usize>,
    changed: Option<Instant>,
    raised: Option<Instant>,
    /// The last time that something spoke against larger pictures.
    /// 最近一次出现“不宜放大”的迹象。
    trouble: Option<Instant>,
    good: u32,
    calm: Option<Duration>,
    before: Option<Before>,
    /// When going down was of no use, and for how long not to try again.
    /// 上次降档没用是什么时候，之后多久不再试。
    useless: Option<(Instant, Duration)>,
}

impl Limit {
    /// `m` was measured with pictures of `pixels`; the display has `full`. Returns why the limit changed,
    /// or None if it did not.
    ///
    /// The limit is for all displays, so one of them only has a say as far as it goes: a small one that
    /// fits as a whole tells nothing about a larger one, and does not touch the limit.
    ///
    /// `m` 是画面为 `pixels` 像素时测得的，显示器共有 `full` 像素。返回上限改变的原因，没变则返回 None。
    ///
    /// 上限由所有显示器共用，每个显示器只能说明自己够得着的部分：小显示器整个都编得动，说明不了大显示器的情况，
    /// 不得改动上限。
    pub fn judge(
        &mut self,
        m: Measured,
        pixels: usize,
        full: usize,
        now: Instant,
    ) -> Option<&'static str> {
        let typical = m.typical;
        let fits = |aim: Duration| {
            (pixels as f64 * aim.as_secs_f64() / typical.as_secs_f64().max(1e-6)) as usize
        };
        let since = |t: Option<Instant>| t.map(|t| now.saturating_duration_since(t));
        let may_change = since(self.changed).map_or(true, |t| t >= SPACING);
        if typical > SLOW {
            // Slow, but nobody waits for it.
            // 慢，但没有谁在等它。
            if m.busy < BUSY {
                return None;
            }
            self.trouble = Some(now);
            self.good = 0;
            if let Some(before) = self.before.take() {
                if pixels < before.pixels && !before.helped(typical, pixels) {
                    if !may_change {
                        self.before = Some(before);
                        return None;
                    }
                    let last = self.useless.map_or(CALM, |u| u.1);
                    self.useless = Some((now, (last * 2).min(CALM_MAX)));
                    self.pixels = before.limit;
                    self.changed = Some(now);
                    return Some("smaller pictures are no faster");
                }
                if pixels < before.pixels {
                    self.useless = None;
                } else {
                    // Still of the old size.
                    // 还是原来的尺寸。
                    self.before = Some(before);
                }
            }
            let next = fits(AIM).max(FLOOR);
            // Nearly the same again: the pictures did not get smaller, and will not now.
            // 又算出差不多的结果：说明画面并没有变小，这次也不会。
            let known = self.pixels.map_or(false, |p| next > p - p / 20);
            let useless = self
                .useless
                .map_or(false, |(t, wait)| now.saturating_duration_since(t) < wait);
            if !may_change || pixels <= FLOOR || known || useless {
                return None;
            }
            if let Some(held) = since(self.raised.take()) {
                self.calm = (held < PROVED).then(|| (self.calm() * 2).min(CALM_MAX));
            }
            self.before = Some(Before {
                typical,
                pixels,
                limit: self.pixels,
            });
            self.pixels = Some(next);
            self.changed = Some(now);
            return Some("too slow");
        }
        if self.before.as_ref().map_or(false, |b| pixels < b.pixels) {
            self.before = None;
            self.useless = None;
        }
        let limit = self.pixels?;
        let next = fits(FAST);
        let whole = share(limit, full) >= 1.0;
        // A gain that nobody sees is not worth a restart.
        // 放大得看不出来，就不值得重启一次。
        if next < full && (whole || next < limit + limit / 8) {
            self.trouble = Some(now);
            self.good = 0;
            return None;
        }
        if whole {
            return None;
        }
        self.good += 1;
        let calm = since(self.trouble).map_or(true, |t| t >= self.calm());
        if !may_change || !calm || self.good < GOOD {
            return None;
        }
        // Also if all of this display fits: that is no proof for a larger one.
        // 即使这个显示器整个都编得动，也留着数字：更大的显示器行不行，这里证明不了。
        self.pixels = Some(next);
        self.changed = Some(now);
        self.raised = Some(now);
        self.good = 0;
        Some("fast enough for more")
    }

    fn calm(&self) -> Duration {
        self.calm.unwrap_or(CALM)
    }

    /// How much of the size of a `w` x `h` display fits, see `share`.
    ///
    /// `w` x `h` 的显示器能用原尺寸的多少，见 `share`。
    pub fn scale(&self, w: usize, h: usize) -> f32 {
        self.pixels.map_or(1.0, |limit| share(limit, w * h))
    }
}

/// How much of the size of a display of `full` pixels fits into `limit`. In steps of 1/40, so that small
/// differences do not make another size; the nearest, as `SLOW` leaves more room than half a step.
///
/// 共 `full` 像素的显示器，在上限 `limit` 之内能用原尺寸的多少。按 1/40 一档，免得差一点就换尺寸；取最接近的一档
/// 即可，`SLOW` 留的余量比半档大。
fn share(limit: usize, full: usize) -> f32 {
    const STEPS: f32 = 40.0;
    if limit >= full {
        return 1.0;
    }
    let full = full as f32;
    let least = ((FLOOR as f32 / full).sqrt() * STEPS).ceil();
    let steps = ((limit as f32 / full).sqrt() * STEPS).round().max(least);
    if steps >= 0.95 * STEPS {
        1.0
    } else {
        steps / STEPS
    }
}

#[cfg(windows)]
mod known {
    use super::*;
    use hbb_common::log;
    use std::{collections::HashMap, sync::Mutex};

    lazy_static::lazy_static! {
        static ref LIMITS: Mutex<HashMap<String, Limit>> = Default::default();
    }

    /// See `Limit::scale`; `encoder` names the card and the codec.
    /// 见 `Limit::scale`；`encoder` 标明显卡和编码格式。
    pub fn scale(encoder: &str, w: usize, h: usize) -> f32 {
        let limits = LIMITS.lock().unwrap();
        limits.get(encoder).map_or(1.0, |l| l.scale(w, h))
    }

    /// See `Limit::judge`.
    /// 见 `Limit::judge`。
    pub fn judge(encoder: &str, m: Measured, pixels: usize, full: usize, now: Instant) {
        let mut limits = LIMITS.lock().unwrap();
        let limit = limits.entry(encoder.to_owned()).or_default();
        let old = limit.pixels;
        if let Some(why) = limit.judge(m, pixels, full, now) {
            log::info!(
                "{encoder}: {:?} for a picture of {pixels} pixels, busy for {:.0} % of the time: {why}; at most {old:?} -> {:?} pixels from now on, up again after {:?} at the earliest",
                m.typical,
                m.busy * 100.0,
                limit.pixels,
                limit.calm()
            );
        }
    }
}
#[cfg(windows)]
pub use known::{judge, scale};

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);
    const FULL: (usize, usize) = (5120, 2880);

    /// Milliseconds for a picture by its pixels, from doc 97 §4.
    type Card = &'static [(usize, f64)];
    const AMD_H264: Card = &[
        (1920 * 1080, 16.7),
        (2560 * 1440, 27.9),
        (3840 * 2160, 58.9),
        (4096 * 2304, 84.8),
    ];
    const AMD_H265: Card = &[
        (1920 * 1080, 12.2),
        (2560 * 1440, 21.8),
        (3840 * 2160, 45.3),
        (4096 * 2304, 57.3),
    ];
    const NVIDIA_H265: Card = &[
        (1920 * 1080, 2.8),
        (2560 * 1440, 4.3),
        (3840 * 2160, 8.2),
        (5120 * 2880, 14.1),
    ];

    fn ms(card: Card, pixels: usize) -> f64 {
        let p = pixels as f64;
        let i = card.iter().skip(1).position(|x| p <= x.0 as f64);
        let i = i.unwrap_or(card.len() - 2);
        let (a, b) = (card[i], card[i + 1]);
        a.1 + (p - a.0 as f64) * (b.1 - a.1) / (b.0 as f64 - a.0 as f64)
    }

    /// Of an encoder that does nothing else.
    fn measured(ms: f64) -> Measured {
        Measured {
            typical: Duration::from_secs_f64(ms / 1000.0),
            busy: 1.0,
        }
    }

    /// The card behind the video service, with a clock of its own.
    struct Sim {
        card: Card,
        /// The largest that the encoder takes, in pixels.
        most: usize,
        window: f32,
        display: (usize, usize),
        /// From one picture to the next.
        every: Duration,
        /// Milliseconds that every picture takes on top, whatever its size.
        extra: f64,
        limit: Limit,
        meter: Meter,
        now: Instant,
        begin: Instant,
        rand: u32,
        /// The seconds of the changes, and the size after each.
        changes: Vec<(u64, usize)>,
    }

    impl Sim {
        fn new(card: Card, most: usize) -> Self {
            let now = Instant::now();
            Sim {
                card,
                most,
                window: 1.0,
                display: FULL,
                every: Duration::from_millis(33),
                extra: 0.0,
                limit: Limit::default(),
                meter: Meter::default(),
                now,
                begin: now,
                rand: 1,
                changes: vec![],
            }
        }

        fn pixels(&self) -> usize {
            let (w, h) = self.display;
            let s = self.limit.scale(w, h).min(self.window);
            let p = (w * h) as f32 * s * s;
            (p as usize).min(self.most)
        }

        /// Between -1 and 1.
        fn noise(&mut self) -> f64 {
            self.rand = self.rand.wrapping_mul(1664525).wrapping_add(1013904223);
            (self.rand >> 8) as f64 / (1 << 23) as f64 - 1.0
        }

        /// Pictures at up to 30 a second for `time`, each `load` (of the seconds so far) times as slow
        /// as measured, 15 % more or less.
        fn run(&mut self, time: Duration, load: impl Fn(f64) -> f64) {
            let end = self.now + time;
            while self.now < end {
                let pixels = self.pixels();
                let at = (self.now - self.begin).as_secs_f64();
                let t =
                    (ms(self.card, pixels) * load(at) + self.extra) * (1.0 + 0.15 * self.noise());
                let took = Duration::from_secs_f64(t / 1000.0);
                self.now += took;
                if let Some(m) = self.meter.on_picture(took, self.now) {
                    let full = self.display.0 * self.display.1;
                    if self.limit.judge(m, pixels, full, self.now).is_some() {
                        self.meter = Meter::default();
                        let at = (self.now - self.begin).as_secs();
                        self.changes.push((at, self.pixels()));
                        self.now += Duration::from_millis(200);
                    }
                }
                self.now += self.every.saturating_sub(took);
            }
        }
    }

    #[test]
    fn qrd_speed_a_slow_card_is_right_after_one_change() {
        for (card, scale) in [(AMD_H264, 0.5), (AMD_H265, 0.6)] {
            let mut s = Sim::new(card, 4096 * 2304);
            s.run(SEC * 600, |_| 1.0);
            assert_eq!(s.changes.len(), 1, "{:?}", s.changes);
            assert!(s.changes[0].0 <= 5, "{:?}", s.changes);
            assert_eq!(s.limit.scale(FULL.0, FULL.1), scale);
            assert!(ms(card, s.pixels()) < 34.0);
        }
    }

    #[test]
    fn qrd_speed_a_fast_card_is_left_alone() {
        let mut s = Sim::new(NVIDIA_H265, usize::MAX);
        // Another program may even double the time.
        s.run(SEC * 600, |at| if at > 60.0 { 2.0 } else { 1.0 });
        assert!(s.changes.is_empty());
    }

    #[test]
    fn qrd_speed_a_few_slow_pictures_change_nothing() {
        let mut s = Sim::new(NVIDIA_H265, usize::MAX);
        // Half a second in every ten: some pictures of 280 ms.
        // 每十秒里有半秒特别慢：几张用时 280 毫秒。
        s.run(SEC * 600, |at| if at % 10.0 < 0.5 { 20.0 } else { 1.0 });
        assert!(s.changes.is_empty(), "{:?}", s.changes);
    }

    #[test]
    fn qrd_speed_load_of_another_program_comes_and_goes() {
        let mut s = Sim::new(NVIDIA_H265, usize::MAX);
        s.run(SEC * 60, |_| 5.0);
        assert_eq!(s.changes.len(), 1, "{:?}", s.changes);
        let small = s.pixels();
        assert!(small < FULL.0 * FULL.1 * 3 / 4);
        // Not at once afterwards, but after a minute, and at one go.
        s.run(SEC * 50, |_| 1.0);
        assert_eq!(s.pixels(), small);
        s.run(SEC * 500, |_| 1.0);
        assert_eq!(s.changes.len(), 2, "{:?}", s.changes);
        assert_eq!(s.pixels(), FULL.0 * FULL.1);
    }

    #[test]
    fn qrd_speed_does_not_oscillate() {
        // Pictures that are easy and hard for the card in turn, in all kinds of rhythms.
        // 画面一阵好编、一阵难编，各种节奏。
        for period in [7.0, 30.0, 90.0, 150.0, 400.0] {
            let mut s = Sim::new(AMD_H265, 4096 * 2304);
            s.run(SEC * 3600, |at| {
                if at % period < period / 2.0 {
                    0.6
                } else {
                    1.4
                }
            });
            assert!(s.changes.len() <= 14, "{period}: {:?}", s.changes);
            for w in s.changes.windows(2) {
                assert!(w[1].0 - w[0].0 >= 19, "{period}: {:?}", s.changes);
            }
            // Less and less often: a step up is tried ever later.
            // 越来越少：每次升档都等得更久。
            let late = s.changes.iter().filter(|c| c.0 > 1800).count();
            assert!(late <= 4, "{period}: {:?}", s.changes);
        }
    }

    #[test]
    fn qrd_speed_a_small_window_does_not_lift_the_limit() {
        let mut s = Sim::new(AMD_H265, 4096 * 2304);
        s.run(SEC * 30, |_| 1.0);
        let large = s.pixels();
        s.window = 0.35;
        s.meter = Meter::default();
        s.run(SEC * 300, |_| 1.0);
        s.window = 1.0;
        s.meter = Meter::default();
        assert_eq!(s.pixels(), large);
        s.run(SEC * 60, |_| 1.0);
        assert_eq!(s.changes.len(), 1, "{:?}", s.changes);
    }

    /// Another display, or another resolution of the same one: the video starts anew.
    /// 换一个显示器，或同一个显示器换了分辨率：视频重新开始。
    fn show(s: &mut Sim, display: (usize, usize)) {
        s.display = display;
        s.meter = Meter::default();
    }

    #[test]
    fn qrd_speed_a_small_display_does_not_touch_the_limit() {
        for (card, large) in [(AMD_H264, 0.5), (AMD_H265, 0.6)] {
            let mut s = Sim::new(card, 4096 * 2304);
            s.run(SEC * 30, |_| 1.0);
            // The remote resolution is set lower and back, or the other display is shown.
            // 把远程分辨率调低再调回，或切到另一个显示器。
            for small in [(1920, 1080), (2560, 1440), (1280, 720)] {
                show(&mut s, small);
                s.run(SEC * 400, |_| 1.0);
                assert_eq!(s.limit.scale(small.0, small.1), 1.0, "{small:?}");
                show(&mut s, FULL);
                assert_eq!(s.limit.scale(FULL.0, FULL.1), large, "{small:?}");
                s.run(SEC * 30, |_| 1.0);
            }
            assert_eq!(s.changes.len(), 1, "{:?}", s.changes);
        }
    }

    #[test]
    fn qrd_speed_two_displays_at_the_same_time() {
        // Both on one card, in turn: only the large one is made smaller, and it stays so.
        // 两个显示器共用一块显卡，轮流测量：只缩小大的那个，并且一直保持。
        let (mut l, mut now, mut n) = (Limit::default(), Instant::now(), 0);
        for _ in 0..500 {
            for (w, h) in [FULL, (1920, 1080)] {
                now += SEC * 3;
                let scale = l.scale(w, h);
                let pixels = (((w * h) as f32 * scale * scale) as usize).min(4096 * 2304);
                let m = measured(ms(AMD_H265, pixels));
                n += l.judge(m, pixels, w * h, now).is_some() as u32;
            }
        }
        assert_eq!(n, 1);
        assert_eq!(l.scale(FULL.0, FULL.1), 0.6);
    }

    #[test]
    fn qrd_speed_a_smaller_display_that_fits_again_is_no_proof_for_a_larger_one() {
        let mut s = Sim::new(AMD_H265, usize::MAX);
        show(&mut s, (2560, 1440));
        s.run(SEC * 30, |_| 3.0);
        assert!(s.pixels() < 2560 * 1440);
        s.run(SEC * 300, |_| 1.0);
        assert_eq!(s.pixels(), 2560 * 1440);
        show(&mut s, FULL);
        assert!(s.limit.scale(FULL.0, FULL.1) < 0.7);
    }

    #[test]
    fn qrd_speed_time_that_does_not_go_by_the_size() {
        // A game keeps the card busy: 50 ms, whatever the size.
        // 游戏占着显卡：无论多大的画面都要 50 毫秒。
        const GAME: Card = &[(1920 * 1080, 50.0), (3840 * 2160, 50.0)];
        let mut s = Sim::new(GAME, usize::MAX);
        show(&mut s, (3840, 2160));
        s.run(SEC * 3600, |_| 1.0);
        let full = 3840 * 2160;
        // Never more than one step down, then back, and ever longer until the next try.
        // 每次最多降一档就恢复，离下次再试的时间越来越长。
        assert!(s.changes.iter().all(|c| c.1 > full / 2), "{:?}", s.changes);
        assert!(s.changes.len() <= 14, "{:?}", s.changes);
        let (mut small, mut last) = (0, None);
        for w in s.changes.chunks(2) {
            assert!(w[0].1 < full, "{:?}", s.changes);
            if let Some(back) = w.get(1) {
                assert_eq!(back.1, full);
                small += back.0 - w[0].0;
                if let Some((end, wait)) = last {
                    assert!(w[0].0 - end + 5 >= wait, "{:?}", s.changes);
                    last = Some((back.0, w[0].0 - end));
                } else {
                    last = Some((back.0, 120));
                }
            }
        }
        assert!(small <= 200, "{small}");
    }

    #[test]
    fn qrd_speed_a_slow_card_with_a_game_goes_back_to_its_own_size() {
        let mut s = Sim::new(AMD_H265, 4096 * 2304);
        s.run(SEC * 60, |_| 1.0);
        let own = s.pixels();
        s.extra = 40.0;
        s.run(SEC * 1200, |_| 1.0);
        s.extra = 0.0;
        s.run(SEC * 1200, |_| 1.0);
        assert_eq!(s.pixels(), own, "{:?}", s.changes);
        // Each try is undone before the next one.
        // 每次试降都先恢复，再试下一次。
        assert!(s.changes.len() <= 11, "{:?}", s.changes);
        assert!(s.changes.iter().step_by(2).all(|c| c.1 == own));
    }

    #[test]
    fn qrd_speed_an_idle_card_with_few_pictures() {
        // Five a second at low clocks hold up nobody ...
        // 每秒五张、频率很低，没有拖住谁……
        let mut s = Sim::new(NVIDIA_H265, usize::MAX);
        s.every = Duration::from_millis(200);
        s.run(SEC * 600, |_| 4.0);
        assert!(s.changes.is_empty(), "{:?}", s.changes);
        // ... and a slow card is still found out as soon as there is more to do.
        // ……而真正慢的显卡，一忙起来照样测得出。
        let mut s = Sim::new(AMD_H265, 4096 * 2304);
        s.every = Duration::from_millis(200);
        s.run(SEC * 60, |_| 1.0);
        assert!(s.changes.is_empty(), "{:?}", s.changes);
        s.every = Duration::from_millis(33);
        s.run(SEC * 60, |_| 1.0);
        assert_eq!(s.limit.scale(FULL.0, FULL.1), 0.6);
    }

    #[test]
    fn qrd_speed_not_below_1080p() {
        let mut s = Sim::new(AMD_H264, 4096 * 2304);
        s.run(SEC * 300, |_| 8.0);
        assert_eq!(s.limit.pixels, Some(FLOOR));
        assert!(s.pixels() >= FLOOR);
        assert!(s.changes.len() <= 2, "{:?}", s.changes);
        // Displays of that size or less keep theirs.
        for (w, h) in [(1920, 1080), (1080, 1920), (1920, 1200), (1280, 720)] {
            let scale = s.limit.scale(w, h);
            assert!((w * h) as f32 * scale * scale >= (w * h).min(FLOOR) as f32);
        }
        assert_eq!(s.limit.scale(1920, 1080), 1.0);
    }

    #[test]
    fn qrd_speed_pauses_and_first_pictures_do_not_count() {
        let (slow, mut now) = (Duration::from_millis(80), Instant::now());
        let mut m = Meter::default();
        // Somebody types now and then: a picture, then nothing.
        for _ in 0..200 {
            now += Duration::from_millis(400);
            assert_eq!(m.on_picture(slow, now), None);
        }
        // The first ones after a rebuild are slow, then all is well.
        let mut m = Meter::default();
        let mut got = None;
        for i in 0..200 {
            now += Duration::from_millis(33);
            let took = if i < SKIP_NEW { 900 } else { 10 };
            got = got.or(m.on_picture(Duration::from_millis(took), now));
        }
        let got = got.unwrap();
        assert_eq!(got.typical, Duration::from_millis(10));
        assert!((0.25..0.35).contains(&got.busy), "{got:?}");
    }

    #[test]
    fn qrd_speed_an_unchanged_size_is_not_judged_again_and_again() {
        // GDI cannot make the pictures smaller, so nothing helps; the limit must come to rest.
        // GDI 不能缩小画面，降了也没用；上限必须稳定下来。
        let (mut l, mut now, mut n) = (Limit::default(), Instant::now(), 0);
        for i in 0..1000 {
            now += SEC * 3;
            let m = measured((60 + i % 7) as f64);
            n += l.judge(m, FULL.0 * FULL.1, FULL.0 * FULL.1, now).is_some() as u32;
        }
        assert!(n <= 3, "{n}");
    }
}
