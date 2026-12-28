//! Sharpen the picture once it stops changing (design 63, item 9).
//!
//! The last picture of a drag or a scroll goes out at the quality of a moving one, and a still
//! screen sends no other. So the kept picture is encoded again at a higher bitrate, `ROUNDS`
//! times at most, and then nothing until the screen changes. These extra pictures do not count as
//! a moving screen: the caller must leave its picture counters alone.
//!
//! One of the extra pictures is large, and nothing holds it down: the encoder answers a hard rate
//! limit of 60 KB a second with one picture of 228 KB. It is the one that makes text clear, and it
//! ends the series. So it is only sent where the link takes that in a moment (`rounds`), and not
//! too often; elsewhere, or while the link is not known yet, there is only the first round. And
//! not while somebody types or moves the mouse: what they do next would have to wait behind it.
//!
//! That is VideoToolbox, and VP9 much the same, only that the large picture may come first there.
//! NVENC is different (doc 89d §3.2): no picture is large, but it takes up to `STEPS` of them, and
//! after a new page the first dozen may bring next to nothing. So a series goes on until it has
//! had its bytes, each picture waits for the one before to arrive, and one that takes long ends
//! the series: the link need not be known beforehand.
//!
//! 画面静止后把最后一帧再编几次，让它变清楚。VideoToolbox 和 VP9 会给出一张很大的，出现后就结束，所以线路
//! 要够快才补。NVENC 不同（文档 89d §3.2）：每张都小，但要很多张，换页后开头十几张可能几乎为空，所以不能
//! 因为小就停，而是补到字节用完为止；前一张到了才发下一张，哪张到得慢就停，因此不必事先知道线路快慢。
//! 补编不计入活动画面计数；最多 `ROUNDS` 轮且大图一出就结束，链路未知、不够快、过于频繁或正在键鼠输入时
//! 不补或只补第一轮，免得对方接下来的操作排在大图后面等。

use hbb_common::{allow_err, log, ResultType};
use scrap::{codec::Encoder, still::StillCost};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const STILL_FOR: Duration = Duration::from_millis(250);
const INTERVAL: Duration = Duration::from_millis(100);
/// At most so many, and none after the large one. Measured with H.265 after scrolling through
/// text: which one is large differs, mostly the third or fourth (50 to 110 KB up to 1440 lines,
/// 170 KB at 4K, +3 to +5 dB), once the second (417 KB at 4K); the others have 1 to 40 KB and
/// give 2 dB at most. Going on would gain more, but every step costs another large one. A key
/// frame takes three to six times as much for less.
const ROUNDS: u32 = 5;
/// Quality factor of the extra pictures, and the quality ratio they stop at.
const BOOST: f32 = 2.0;
const ENOUGH: f32 = 2.0;
/// A blinking cursor or a clock changes the screen all the time; so much rest between two series.
const REST: Duration = Duration::from_secs(1);
/// Hands off keyboard and mouse for so long.
const INPUT_REST: Duration = Duration::from_millis(400);
/// The longest the large picture may keep the link busy. It only goes out when nobody touches
/// anything, so at worst the next movement comes this much later.
const ON_THE_LINK_MS: usize = 250;
/// Large pictures are this far apart, and together they may keep the link busy this long in a
/// minute: a clock or a cursor would call for one again and again.
const LARGE_GAP: Duration = Duration::from_secs(5);
const PER_MINUTE_MS: usize = 2000;
const MINUTE: Duration = Duration::from_secs(60);
/// Longer than this: the link was taken for a faster one than it is. None for a while.
const TOO_LONG: Duration = Duration::from_millis(400);
const SLOW_REST: Duration = Duration::from_secs(5 * 60);

/// NVENC: so many pictures a series at most.
const STEPS: u32 = 60;
/// NVENC: one that takes longer than this to arrive is the last of its series.
const STEP_TOO_LONG: Duration = Duration::from_millis(250);
/// The user changed the picture if there was input so shortly before.
const BY_USER: Duration = Duration::from_secs(2);
/// NVENC: a picture of pixels / `PAGE` bytes or more, so shortly before the screen stood still,
/// leaves more to make good.
const PAGE: usize = 32;
const PAGE_BEFORE: Duration = Duration::from_secs(2);
/// NVENC: a change of less than pixels / `SMALL` bytes does not take away what the user has coming.
/// Measured at 1080 lines, where this is 32 KB: the pictures after a series, at the bitrate of the
/// stream, have 6 to 15 KB, as a cursor or a clock has at most; a new page has 184 to 372 KB. A slow
/// scroll has 8 to 14 KB, so it cannot be told apart by this. It need not be: with input it is the
/// user's, and without it is an animation, which gets what is left of the one series and no more.
///
/// NVENC：变化小于像素数 / `SMALL` 字节时，用户那一轮不收回。1080p 上这是 32 KB，实测：补完之后按正常
/// 码率编出的画面每张 6–15 KB，光标、时钟最多也就这样；换一页是 184–372 KB。慢慢滚动每张 8–14 KB，靠大小
/// 分不出来，也不用分：有输入就是用户的；没有输入就是动画，只能用完这一轮剩下的，不会更多。
const SMALL: usize = 64;
/// NVENC: but not on a link that is known to be slower than this, where the next page would wait.
const SLOW_LINK_KBPS: u32 = 5_000;
/// NVENC: a picture that changes by itself has one share in so long.
const OWN_SHARE: Duration = Duration::from_secs(5);
/// VP9: an encoder that takes longer than this for one picture rests for `SLOW_REST`.
const SLOW_ENCODER: Duration = Duration::from_millis(150);

/// So many pictures: the series is over.
const OVER: u32 = u32::MAX;

static LAST_INPUT: Mutex<Option<Instant>> = Mutex::new(None);

/// A viewer typed, clicked or moved the mouse.
pub fn on_input() {
    *LAST_INPUT.lock().unwrap() = Some(Instant::now());
}

pub fn last_input() -> Option<Instant> {
    *LAST_INPUT.lock().unwrap()
}

/// What the large pictures cost the link. Displays share it, and a stream goes to all its viewers.
#[derive(Default)]
struct Budget {
    /// Those of the last minute.
    sent: VecDeque<(Instant, usize)>,
    /// Connections that took too long over one.
    slow: HashMap<i32, Instant>,
    /// NVENC: those of the last minute for pictures that changed by themselves.
    own: VecDeque<(Instant, usize)>,
    /// VP9: when the encoder took too long.
    slow_encoder: Option<Instant>,
}

impl Budget {
    /// How many extra pictures a series may have now, on a link that was seen to carry `kbps`. The
    /// large one, the last, has about `bytes`.
    fn rounds(&mut self, bytes: usize, kbps: u32, viewers: &[i32], now: Instant) -> u32 {
        let since = |t: Instant| now.saturating_duration_since(t);
        self.sent.retain(|(t, _)| since(*t) < MINUTE);
        self.slow.retain(|_, t| since(*t) < SLOW_REST);
        let in_ms = |ms: usize| kbps as usize * ms / 8;
        let used: usize = self.sent.iter().map(|x| x.1).sum();
        // Now and then the first one is large as well (110 KB at 4K).
        if viewers.iter().any(|id| self.slow.contains_key(id))
            || used > 0 && used > in_ms(PER_MINUTE_MS)
        {
            return 0;
        }
        let large = bytes <= in_ms(ON_THE_LINK_MS)
            && used + bytes <= in_ms(PER_MINUTE_MS)
            && self
                .sent
                .back()
                .map_or(true, |(t, _)| since(*t) >= LARGE_GAP);
        if large {
            ROUNDS
        } else {
            1
        }
    }

    /// As `rounds`, for an encoder whose first extra picture may be the large one: all or none.
    fn rounds_or_none(&mut self, bytes: usize, kbps: u32, viewers: &[i32], now: Instant) -> u32 {
        let rests = self
            .slow_encoder
            .map_or(false, |t| now.saturating_duration_since(t) < SLOW_REST);
        match self.rounds(bytes, kbps, viewers, now) {
            ROUNDS if !rests => ROUNDS,
            _ => 0,
        }
    }

    fn any_slow(&mut self, viewers: &[i32], now: Instant) -> bool {
        self.slow
            .retain(|_, t| now.saturating_duration_since(*t) < SLOW_REST);
        viewers.iter().any(|id| self.slow.contains_key(id))
    }

    /// Whether a picture that changes by itself has something left of this minute.
    fn own_left(&mut self, kbps: u32, now: Instant) -> bool {
        self.own
            .retain(|(t, _)| now.saturating_duration_since(*t) < MINUTE);
        self.own.iter().map(|x| x.1).sum::<usize>() < kbps as usize * PER_MINUTE_MS / 8
    }

    fn took(&mut self, id: i32, time: Duration, now: Instant) {
        if time > TOO_LONG && self.slow.insert(id, now).is_none() {
            log::info!("an extra picture took {time:?} to #{id}; none for a while");
        }
    }
}

lazy_static::lazy_static! {
    static ref BUDGET: Arc<Mutex<Budget>> = Default::default();
}

/// Whether an extra picture was the large one.
fn is_large(size: (usize, usize), bytes: usize) -> bool {
    bytes >= size.0 * size.1 / 64
}

/// It took connection `id` that much longer to receive one than a small frame takes.
pub fn took(id: i32, time: Duration, now: Instant) {
    BUDGET.lock().unwrap().took(id, time, now);
}

/// The hidden option `qrd-still`: with `N`, only VideoToolbox gets extra pictures, as before doc
/// 89d.
///
/// 隐藏选项 `qrd-still`：为 `N` 时只有 VideoToolbox 补，与文档 89d 之前相同。
pub fn chosen(cost: Option<StillCost>, videotoolbox: bool, option: &str) -> Option<StillCost> {
    cost.filter(|_| videotoolbox || option.trim() != "N")
}

/// What has to be so before a still picture is encoded again.
///
/// 静止画面再编一次之前要满足的条件。
#[derive(Clone, Debug)]
pub struct Now {
    /// It is a screen, not a camera.
    pub screen: bool,
    /// The first picture went out.
    pub started: bool,
    /// The last picture was kept.
    pub kept: bool,
    /// Somebody is watching. Without anybody, `arrived` is true as well.
    pub viewers: bool,
    /// All of them say when a picture has arrived, or need not (VideoToolbox).
    pub acks: bool,
    /// All that was sent has arrived.
    pub arrived: bool,
    /// The link takes some more than the stream needs.
    pub room: bool,
    /// Somebody still waits for a first picture.
    pub waiting: bool,
    /// A key frame, or a picture that was left out, is still to come.
    pub owed: bool,
}

/// The error is why not.
///
/// 集中判断当前是否允许补发留住的画面，返回 `Err` 时是拒绝原因（供调用方暂缓并写日志）。关键是 `!n.waiting`
/// 与 `n.acks`：还在等第一张画面的新观看者、或还没确认收齐的观看者，不能直接收到一张补编旧图；另要求目标确是屏幕、
/// 已有留住画面、链路有余量且无别的关键帧欠账。调用者保证 `Now` 各字段在同一采集编码线程、同一时刻采集。
pub fn may_refine(n: &Now) -> Result<(), &'static str> {
    for (ok, why) in [
        (n.screen, "not a screen"),
        (n.started, "no first picture yet"),
        (n.kept, "the last picture was not kept"),
        (n.viewers, "nobody is watching"),
        (n.acks, "a viewer does not say when a picture arrives"),
        (!n.waiting, "somebody waits for the first picture"),
        (!n.owed, "another picture is still to come"),
        (n.arrived, "not everything has arrived"),
        (n.room, "the link has no room"),
    ] {
        if !ok {
            return Err(why);
        }
    }
    Ok(())
}

/// Whether each of `viewers` is one of `acks`, who say when a picture has arrived.
pub fn all_say(viewers: &HashSet<i32>, acks: &HashSet<i32>) -> bool {
    viewers.is_subset(acks)
}

/// Encode the kept picture once more, with quality `boosted` instead of `quality`, and say how long
/// that took. The quality is as before afterwards, whatever came of it.
///
/// First `privacy` must find that privacy mode has not changed, or the old picture would show what
/// it hides. `None`: the session is not `live`.
///
/// 把留住的画面用 `boosted` 再编一次，并返回用时。无论结果如何，之后画质都还原。编之前先由 `privacy`
/// 确认隐私模式没有变，否则旧画面会露出它要遮住的内容。返回 `None`：会话已经不在（`live`）。
pub fn encode_again<T>(
    encoder: &mut Encoder,
    (boosted, quality): (f32, f32),
    privacy: impl FnOnce() -> ResultType<()>,
    live: impl FnOnce() -> bool,
    encode: impl FnOnce(&mut Encoder) -> ResultType<T>,
) -> ResultType<Option<(T, Duration)>> {
    privacy()?;
    if !live() {
        return Ok(None);
    }
    allow_err!(encoder.set_quality(boosted));
    let begin = Instant::now();
    let sent = encode(encoder);
    let time = begin.elapsed();
    allow_err!(encoder.set_quality(quality));
    Ok(Some((sent?, time)))
}

pub struct Link<'a> {
    /// The most it was seen to carry, 0 if nothing is known.
    pub kbps: u32,
    /// Bitrate of the stream.
    pub target_kbps: u32,
    pub viewers: &'a [i32],
}

/// What was sent since the screen stands still.
#[derive(Default)]
struct Series {
    pictures: u32,
    bytes: usize,
    largest: usize,
    /// The longest that one took to arrive.
    slowest: Duration,
}

#[derive(Default)]
pub struct StaticRefine {
    last_change: Option<Instant>,
    last_round: Option<Instant>,
    rounds: u32,
    /// For the log.
    name: String,
    cost: Option<StillCost>,
    size: (usize, usize),
    budget: Arc<Mutex<Budget>>,
    /// The user made the last change, not the screen by itself.
    by_user: bool,
    /// When the last series began.
    began: Option<Instant>,
    /// When a large picture last went out that was no extra one.
    page: Option<Instant>,
    /// That was shortly before this series.
    after_page: bool,
    /// The last change was a small one that did not end the series.
    small_change: bool,
    /// The series began anew after a key frame.
    after_key: bool,
    /// Extra pictures within `OWN_SHARE`.
    recent: VecDeque<(Instant, usize)>,
    series: Series,
    /// How many bytes it may have.
    limit: usize,
    /// Why it ended.
    over: Option<&'static str>,
    /// What the log said last about why there are none.
    refused: Option<&'static str>,
    kbps: u32,
}

impl StaticRefine {
    pub fn new(name: String, cost: Option<StillCost>, size: (usize, usize)) -> Self {
        log::debug!("{name}: extra pictures of a still screen: {cost:?}");
        Self {
            name,
            cost,
            size,
            budget: BUDGET.clone(),
            ..Default::default()
        }
    }

    pub fn used(&self) -> bool {
        self.cost.is_some()
    }

    /// The screen changed, or a key frame of the still one was wanted, and a picture of `bytes`
    /// went out.
    ///
    /// Each time the user stops gets a series of its own; a cursor or a clock does not. One input
    /// is good for one series: what changes after that began, without a new one, does so by itself.
    /// So does everything but the very first picture, before anybody has touched anything.
    /// But a small change leaves NVENC the series of the user until that is over: it goes on where
    /// it was, or a cursor that blinks in a text field would leave the page blurred.
    ///
    /// 用户每次停下都是新的一轮；光标、时钟自己在变的不是。一次输入只换来一轮：一轮开始之后没有新的输入，
    /// 再有变化就算画面自己在变。最开始那张例外，那时还没有人碰过。但 NVENC 的这一轮没补完时，很小的变化不
    /// 收回它，从原来的地方接着补，否则光标在文本框里闪时，整页会一直糊着。
    pub fn changed(&mut self, bytes: usize, input: Option<Instant>, now: Instant) {
        let by_user = self.began.map_or(true, |began| {
            input.map_or(false, |t| {
                t > began && now.saturating_duration_since(t) <= BY_USER
            })
        });
        if !by_user
            && self.by_user
            && self.rounds != OVER
            && matches!(self.cost, Some(StillCost::SmallSteps { .. }))
            && bytes * SMALL < self.pixels()
        {
            self.last_change = Some(now);
            self.small_change = true;
            return;
        }
        self.by_user = by_user;
        self.over.get_or_insert(if self.by_user {
            "the user changed the picture"
        } else {
            "the picture changed by itself"
        });
        self.report();
        if bytes * PAGE >= self.pixels() {
            self.page = Some(now);
        }
        self.after_page = self
            .page
            .map_or(false, |t| now.saturating_duration_since(t) <= PAGE_BEFORE);
        self.after_key = false;
        self.on_change(now);
    }

    fn on_change(&mut self, now: Instant) {
        self.last_change = Some(now);
        self.rounds = 0;
        self.small_change = false;
    }

    fn pixels(&self) -> usize {
        self.size.0 * self.size.1
    }

    /// The slowest of the extra pictures that arrived since the last call, and whether everything
    /// has arrived.
    pub fn arrived(&mut self, slowest: Option<Duration>, all: bool) {
        // One of the series before says nothing about this one.
        if let Some(took) = slowest.filter(|_| self.series.pictures > 0) {
            self.series.slowest = self.series.slowest.max(took);
            if took > STEP_TOO_LONG && matches!(self.cost, Some(StillCost::SmallSteps { .. })) {
                self.end("one arrived too slowly");
            }
        }
        if all && self.over.is_some() {
            self.report();
        }
    }

    /// Whether to encode the kept picture again now.
    ///
    /// 现在是否该把留住的画面再编一次。前置条件包括：已知编码器的 `StillCost`、满足 `due` 的静止时长/间隔与
    /// 无键鼠输入要求、`may_refine` 全部通过，再按编码器类型（`OneLarge` 的大图链路码率门槛与间隔、`SmallSteps`
    /// 的字节预算与逐张确认节奏）决定。返回 `true` 只表示本轮可以做，轮次推进由调用方另调 `on_round` 记录。
    pub fn wants(&mut self, n: &Now, link: &Link, input: Option<Instant>, now: Instant) -> bool {
        let Some(cost) = self.cost else {
            return false;
        };
        if !self.due(true, u32::MAX, input, now) {
            return false;
        }
        self.kbps = link.kbps;
        let refused = may_refine(n).err().or_else(|| match cost {
            StillCost::OneLarge {
                per_byte,
                may_be_first,
            } => {
                let bytes = self.pixels() / per_byte;
                let mut b = self.budget.lock().unwrap();
                let rounds = if may_be_first {
                    b.rounds_or_none(bytes, link.kbps, link.viewers, now)
                } else {
                    b.rounds(bytes, link.kbps, link.viewers, now)
                };
                (self.rounds >= rounds).then_some("too much for this link or encoder now")
            }
            StillCost::SmallSteps { series, after_page } => {
                self.no_step(series, after_page, link, now)
            }
        });
        if let Some(why) = refused {
            if self.series.pictures == 0 && self.refused != refused {
                log::debug!(
                    "{}: no extra pictures: {why}, link {} kbps",
                    self.name,
                    self.kbps
                );
                self.refused = refused;
            }
            return false;
        }
        self.refused = None;
        true
    }

    /// NVENC: why there is no further step now.
    fn no_step(
        &mut self,
        series: usize,
        after_page: usize,
        link: &Link,
        now: Instant,
    ) -> Option<&'static str> {
        let since = |t: Instant| now.saturating_duration_since(t);
        let share = self.pixels() / series;
        let slow_link = link.kbps > 0 && link.kbps < SLOW_LINK_KBPS;
        self.limit = if self.by_user && self.after_page && !slow_link {
            self.pixels() / after_page
        } else {
            share
        };
        if self.series.bytes >= self.limit {
            // The link was found to be slow meanwhile.
            self.end("it had its bytes");
            return Some("it had its bytes");
        }
        let mut b = self.budget.lock().unwrap();
        if b.any_slow(link.viewers, now) {
            return Some("they took too long to arrive a while ago");
        }
        if !self.by_user {
            self.recent.retain(|(t, _)| since(*t) < OWN_SHARE);
            if self.recent.iter().map(|x| x.1).sum::<usize>() >= share {
                return Some("it had its share for now");
            }
            if !b.own_left(link.kbps.max(link.target_kbps), now) {
                return Some("it had its share of this minute");
            }
        }
        None
    }

    /// An extra picture of `bytes` went out, 0 if the encoder left it out; making it took `time`.
    ///
    /// Every 240th picture of a recorded session is a key frame (`key`), and every 300th that
    /// VideoToolbox makes. That may be an extra one: large, and less clear than what was there.
    /// Then the series begins anew, as after any key frame of a still screen. Only once until the
    /// screen changes: a series is much shorter than 240 pictures, so a second one means an encoder
    /// that gives nothing else.
    ///
    /// 录像时每 240 张有一个关键帧（`key`），VideoToolbox 自己每 300 张一个，补的那张也可能是：又大，又比原来
    /// 的糊。这时重新开始一轮，与静止时出了别的关键帧一样。画面变化之前只重来一次：一轮远不到 240 张，
    /// 再出现说明这个编码器只会给关键帧。
    pub fn sent(&mut self, bytes: usize, key: bool, time: Duration, now: Instant) {
        self.series.pictures += 1;
        self.series.bytes += bytes;
        self.series.largest = self.series.largest.max(bytes);
        let anew = key && !self.after_key;
        let mut b = self.budget.lock().unwrap();
        let over = match self.cost {
            Some(StillCost::OneLarge { may_be_first, .. }) => {
                let large = is_large(self.size, bytes);
                if large {
                    b.sent.push_back((now, bytes));
                }
                if may_be_first && time > SLOW_ENCODER {
                    b.slow_encoder = Some(now);
                    Some("the encoder is too slow")
                } else if large {
                    Some("the large one went out")
                } else {
                    (self.rounds >= ROUNDS).then_some("it had its number")
                }
            }
            // As any key frame, it is not taken from the share of the extra pictures.
            Some(StillCost::SmallSteps { .. }) if anew => None,
            Some(StillCost::SmallSteps { .. }) => {
                self.recent
                    .retain(|(t, _)| now.saturating_duration_since(*t) < OWN_SHARE);
                self.recent.push_back((now, bytes));
                if !self.by_user {
                    b.own.push_back((now, bytes));
                }
                if self.series.bytes >= self.limit {
                    Some("it had its bytes")
                } else {
                    (self.rounds >= STEPS).then_some("it had its number")
                }
            }
            None => None,
        };
        drop(b);
        if anew {
            self.over = Some("a key frame came out");
            self.report();
            self.after_key = true;
            self.after_page = bytes * PAGE >= self.pixels();
            self.on_change(now);
        } else if let Some(why) = over {
            self.end(why);
        }
    }

    /// No more until the screen changes.
    pub fn end(&mut self, why: &'static str) {
        self.over.get_or_insert(why);
        self.finish();
    }

    fn report(&mut self) {
        let s = std::mem::take(&mut self.series);
        if let Some(why) = self.over.take().filter(|_| s.pictures > 0) {
            log::debug!(
                "{}: {} extra pictures, {} bytes, the largest {}, the slowest arrived after {:?}, link {} kbps; {why}",
                self.name,
                s.pictures,
                s.bytes,
                s.largest,
                s.slowest,
                self.kbps
            );
        }
    }

    /// Whether to encode the kept picture again now. `room`: the link has some to spare. `rounds`:
    /// how many pictures it takes.
    fn due(&self, room: bool, rounds: u32, input: Option<Instant>, now: Instant) -> bool {
        let Some(change) = self.last_change else {
            return false;
        };
        let since = |t: Instant| now.saturating_duration_since(t);
        room && self.rounds < rounds
            && input.map_or(true, |t| since(t) >= INPUT_REST)
            && since(change)
                >= if self.small_change {
                    INTERVAL
                } else {
                    STILL_FOR
                }
            && self.last_round.map_or(true, |t| {
                since(t) >= if self.rounds == 0 { REST } else { INTERVAL }
            })
    }

    /// Advances the round counter and timestamps for a new refine round; `rounds` is `OVER` once finished.
    ///
    /// 推进一轮补编的轮次与时间戳：首轮记下 `began`，累加 `rounds` 并更新 `last_round`；补编结束（`finish`）后
    /// `rounds` 为 `OVER`，直到画面再次变化由外层重置状态。调用方只在真正开始一轮补编时调用。
    pub fn on_round(&mut self, now: Instant) {
        if self.rounds == 0 {
            self.began = Some(now);
        }
        self.rounds += 1;
        self.last_round = Some(now);
    }

    /// That is all until the screen changes.
    fn finish(&mut self) {
        self.rounds = OVER;
    }

    /// Quality ratio for the extra pictures of a stream at `ratio`; `None`: good enough already.
    pub fn ratio(ratio: f32) -> Option<f32> {
        (ratio < ENOUGH).then(|| (ratio * BOOST).min(ENOUGH))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Of VideoToolbox.
    fn large_bytes(size: (usize, usize)) -> usize {
        size.0 * size.1 / 16
    }

    #[test]
    fn qrd_a_still_picture_is_refined_until_the_large_one_and_then_left_alone() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut r = StaticRefine::default();
        assert!(
            !r.due(true, ROUNDS, None, at(5000)),
            "nothing was ever sent"
        );
        r.on_change(at(5000));
        assert!(!r.due(true, ROUNDS, None, at(5200)));
        assert!(!r.due(false, ROUNDS, None, at(5300)), "no room on the link");
        // The sizes measured at 1080 lines, and an encoder that never gives a large one.
        for (sizes, want) in [([10, 1, 1, 70, 1], 4), ([10, 70, 1, 1, 1], 2), ([1; 5], 5)] {
            r.on_change(at(5000));
            r.last_round = None;
            let mut rounds = vec![];
            for ms in (5000..65_000).step_by(33) {
                if r.due(true, ROUNDS, None, at(ms)) {
                    r.on_round(at(ms));
                    if is_large((1920, 1080), sizes[rounds.len()] * 1000) {
                        r.finish();
                    }
                    rounds.push(ms);
                }
            }
            assert_eq!(rounds.len(), want);
            // Clear within a second.
            assert!(rounds[want - 1] <= 5900, "{rounds:?}");
        }
    }

    #[test]
    fn qrd_the_large_picture_goes_only_where_the_link_takes_it() {
        let now = Instant::now();
        let fits =
            |w, h, kbps| Budget::default().rounds(large_bytes((w, h)), kbps, &[1], now) == ROUNDS;
        // Nothing measured yet: no.
        assert!(!fits(1920, 1080, 0));
        assert!(fits(1920, 1080, 5_000) && !fits(1920, 1080, 4_000));
        assert!(fits(2560, 1440, 8_000) && !fits(2560, 1440, 7_000));
        assert!(fits(3840, 2160, 17_000) && !fits(3840, 2160, 16_000));
    }

    #[test]
    fn qrd_large_pictures_leave_the_link_to_others() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        // A screen that changes a little all the time, on a link that just takes one.
        let mut b = Budget::default();
        let mut times = vec![];
        for ms in (0..60_000).step_by(100) {
            if b.rounds(125_000, 4_000, &[1], at(ms)) == ROUNDS {
                b.sent.push_back((at(ms), 125_000));
                times.push(ms);
            }
        }
        assert_eq!(times.len(), 8, "{times:?}");
        assert!(times.windows(2).all(|w| w[1] - w[0] >= 5000), "{times:?}");
        // A minute later there is room again.
        assert_eq!(b.rounds(125_000, 4_000, &[1], at(60_100)), ROUNDS);
    }

    #[test]
    fn qrd_a_link_that_took_too_long_gets_none_for_a_while() {
        let t0 = Instant::now();
        let mut b = Budget::default();
        let rounds = |b: &mut Budget, viewers: &[i32], t| b.rounds(1000, 20_000, viewers, t);
        b.took(1, Duration::from_millis(390), t0);
        assert_eq!(rounds(&mut b, &[1], t0), ROUNDS);
        b.took(1, Duration::from_millis(410), t0);
        assert_eq!(rounds(&mut b, &[1], t0), 0);
        assert_eq!(rounds(&mut b, &[1, 2], t0), 0);
        assert_eq!(rounds(&mut b, &[2], t0), ROUNDS);
        assert_eq!(rounds(&mut b, &[1], t0 + SLOW_REST - INTERVAL), 0);
        assert_eq!(rounds(&mut b, &[1], t0 + SLOW_REST), ROUNDS);
        // First pictures that were large use up the minute as well.
        b.sent.push_back((t0 + SLOW_REST, 6_000_000));
        assert_eq!(rounds(&mut b, &[1], t0 + SLOW_REST + LARGE_GAP), 0);
    }

    #[test]
    fn qrd_without_the_large_one_there_is_one_round() {
        let t0 = Instant::now();
        let mut r = StaticRefine::default();
        r.on_change(t0);
        let mut rounds = 0;
        for ms in (0..10_000u64).step_by(33) {
            let now = t0 + Duration::from_millis(ms);
            if r.due(true, 1, None, now) {
                r.on_round(now);
                rounds += 1;
            }
        }
        assert_eq!(rounds, 1);
    }

    #[test]
    fn qrd_no_extra_picture_while_somebody_works() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut r = StaticRefine::default();
        r.on_change(t0);
        assert!(!r.due(true, ROUNDS, Some(at(200)), at(500)));
        assert!(r.due(true, ROUNDS, Some(at(200)), at(600)));
    }

    #[test]
    fn qrd_small_changes_do_not_keep_the_encoder_busy() {
        let t0 = Instant::now();
        let mut r = StaticRefine::default();
        let mut rounds = 0;
        for ms in (0..60_000u64).step_by(33) {
            let now = t0 + Duration::from_millis(ms);
            // A cursor that blinks twice a second.
            if ms / 500 != (ms + 33) / 500 {
                r.on_change(now);
            } else if r.due(true, ROUNDS, None, now) {
                r.on_round(now);
                rounds += 1;
            }
        }
        assert!(rounds <= 120, "{rounds}");
        assert_eq!(StaticRefine::ratio(0.5), Some(1.0));
        assert_eq!(StaticRefine::ratio(1.5), Some(2.0));
        assert_eq!(StaticRefine::ratio(2.0), None);
    }

    const HD: (usize, usize) = (1920, 1080);
    const UHD: (usize, usize) = (3840, 2160);
    const NVENC: StillCost = StillCost::SmallSteps {
        series: 16,
        after_page: 8,
    };
    const NVENC_4K: StillCost = StillCost::SmallSteps {
        series: 16,
        after_page: 12,
    };
    const VP9: StillCost = StillCost::OneLarge {
        per_byte: 5,
        may_be_first: true,
    };
    const VT: StillCost = StillCost::OneLarge {
        per_byte: 16,
        may_be_first: false,
    };
    const LINK: Link = Link {
        kbps: 0,
        target_kbps: 2083,
        viewers: &[1],
    };
    /// KB, measured with NVENC H.265 at 1080 lines (doc 89d §2.4): a screen that stood still from
    /// the beginning, and five new pages in a row.
    const START: [usize; 36] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 4, 6, 9, 11, 2, 18, 9, 11, 14, 11, 8, 9, 13, 11, 9, 13, 9,
        11, 9, 12, 11, 11, 8, 11, 11,
    ];
    const PAGES: [usize; 34] = [
        5, 1, 0, 0, 0, 0, 8, 14, 3, 13, 3, 1, 0, 15, 18, 19, 5, 0, 0, 1, 17, 20, 19, 1, 0, 0, 4,
        16, 20, 3, 1, 0, 16, 22,
    ];

    fn bytes(kb: usize) -> usize {
        // Printed without the fraction; the shortest ones have some dozens of bytes.
        if kb == 0 {
            50
        } else {
            kb * 1000 + 600
        }
    }

    /// A budget of its own, as the tests run at the same time.
    fn refine(cost: StillCost, size: (usize, usize)) -> StaticRefine {
        StaticRefine {
            cost: Some(cost),
            size,
            ..Default::default()
        }
    }

    fn fine() -> Now {
        Now {
            screen: true,
            started: true,
            kept: true,
            viewers: true,
            acks: true,
            arrived: true,
            room: true,
            waiting: false,
            owed: false,
        }
    }

    /// The bytes of the extra pictures from `from` to `to`, on a link that takes them at once.
    fn play(
        r: &mut StaticRefine,
        link: &Link,
        input: Option<Instant>,
        (from, to): (Instant, Instant),
        mut next: impl FnMut() -> usize,
    ) -> Vec<(Instant, usize)> {
        let mut sent = vec![];
        let mut now = from;
        while now < to {
            if r.wants(&fine(), link, input, now) {
                r.on_round(now);
                let bytes = next();
                r.sent(bytes, false, Duration::from_millis(5), now);
                r.arrived(Some(Duration::from_millis(5)), true);
                sent.push((now, bytes));
            }
            now += Duration::from_millis(33);
        }
        sent
    }

    fn sum(sent: &[(Instant, usize)]) -> usize {
        sent.iter().map(|x| x.1).sum()
    }

    /// T2
    #[test]
    fn qrd_nvenc_goes_on_after_empty_pictures_until_it_had_its_bytes() {
        let t0 = Instant::now();
        let minute = (t0, t0 + MINUTE);
        let link = |kbps| Link { kbps, ..LINK };
        let of = |cost, size: (usize, usize), kb: &[usize], page: bool, link: &Link| {
            let mut r = refine(cost, size);
            r.changed(if page { size.0 * size.1 / PAGE } else { 5000 }, None, t0);
            let mut kb = kb.iter().cycle();
            let sent = play(&mut r, link, None, minute, || bytes(*kb.next().unwrap()));
            (sent.len(), sum(&sent))
        };
        for (kb, normal, after_page) in [(&START[..], 24, 36), (&PAGES[..], 21, 34)] {
            for (cost, size, page, kbps, per_byte) in [
                (NVENC, HD, false, 0, 16),
                (NVENC, HD, true, 0, 8),
                (NVENC, HD, true, 5000, 8),
                // Known to be slow: the next page would have to wait.
                (NVENC, HD, true, 4999, 16),
            ] {
                let (n, sum) = of(cost, size, kb, page, &link(kbps));
                assert_eq!(n, if per_byte == 8 { after_page } else { normal });
                let limit = size.0 * size.1 / per_byte;
                assert!((limit..limit + 23_000).contains(&sum), "{sum}");
            }
        }
        // 60 pictures and no more: nothing gets large, and 4K has room for more bytes.
        assert_eq!(of(NVENC, HD, &[0], true, &LINK).0, 60);
        assert_eq!(of(NVENC_4K, UHD, &[3], true, &LINK).0, 60);
        // 4K after a page.
        let (n, sum) = of(NVENC_4K, UHD, &[30], true, &LINK);
        assert_eq!(n, (3840 * 2160 / 12 + 30_499) / 30_500);
        assert!(sum >= 3840 * 2160 / 12);
    }

    /// T2: only a page shortly before the screen stood still counts.
    #[test]
    fn qrd_an_old_page_does_not_lengthen_the_series() {
        let t0 = Instant::now();
        for (later, want) in [(2000, 1920 * 1080 / 8), (2100, 1920 * 1080 / 16)] {
            let mut r = refine(NVENC, HD);
            let still = t0 + Duration::from_millis(later);
            r.changed(100_000, None, t0);
            r.changed(5000, None, still);
            let sent = play(&mut r, &LINK, None, (still, still + MINUTE), || 10_000);
            assert_eq!(sum(&sent), want / 10_000 * 10_000 + 10_000);
        }
    }

    /// T3
    #[test]
    fn qrd_on_an_unknown_link_nvenc_tries_and_vp9_does_not() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let first = |cost| {
            let mut r = refine(cost, HD);
            r.changed(5000, None, t0);
            play(&mut r, &LINK, None, (t0, at(3000)), || 1000).len()
        };
        assert!(first(NVENC) > 20);
        assert_eq!(first(VP9), 0);
        assert_eq!(first(VT), 1);
        // VP9 on a link that takes it, and ends with the large one.
        let fast = Link {
            kbps: 14_000,
            ..LINK
        };
        let mut r = refine(VP9, HD);
        r.changed(5000, None, t0);
        let mut kb = [0, 0, 135, 100, 100].iter();
        let sent = play(&mut r, &fast, None, (t0, at(3000)), || {
            *kb.next().unwrap() * 1000
        });
        assert_eq!(sent.len(), 3);
        let slower = Link {
            kbps: 13_000,
            ..LINK
        };
        r.changed(5000, None, at(20_000));
        assert!(!r.wants(&fine(), &slower, None, at(21_000)));
        assert!(r.wants(&fine(), &fast, None, at(21_000)));

        // One that took longer than 250 ms was the last of its series.
        for (took, goes_on) in [(250, true), (251, false)] {
            let mut r = refine(NVENC, HD);
            r.changed(5000, None, t0);
            assert!(r.wants(&fine(), &LINK, None, at(300)));
            r.on_round(at(300));
            r.sent(9000, false, Duration::ZERO, at(300));
            r.arrived(Some(Duration::from_millis(took)), true);
            assert_eq!(r.wants(&fine(), &LINK, None, at(1000)), goes_on);
            // The next one is not affected.
            r.arrived(Some(Duration::from_millis(took)), true);
            r.changed(5000, None, at(2000));
            r.arrived(Some(Duration::from_millis(took)), true);
            assert!(r.wants(&fine(), &LINK, None, at(4000)));
        }
        // More than 400 ms: that viewer gets none for five minutes.
        let mut r = refine(NVENC, HD);
        r.budget
            .lock()
            .unwrap()
            .took(1, Duration::from_millis(401), t0);
        r.changed(5000, None, t0);
        assert!(!r.wants(&fine(), &LINK, None, at(1000)));
        assert!(!r.wants(&fine(), &LINK, None, t0 + SLOW_REST - INTERVAL));
        assert!(r.wants(&fine(), &LINK, None, t0 + SLOW_REST));
    }

    #[test]
    fn qrd_a_slow_vp9_encoder_rests_for_a_while() {
        let t0 = Instant::now();
        let fast = Link {
            kbps: 50_000,
            ..LINK
        };
        for (cost, rests) in [(VP9, true), (VT, false)] {
            let mut r = refine(cost, HD);
            r.changed(5000, None, t0);
            assert!(r.wants(&fine(), &fast, None, t0 + STILL_FOR));
            r.on_round(t0);
            r.sent(100, false, Duration::from_millis(151), t0);
            r.changed(5000, None, t0 + LARGE_GAP);
            let later = |t: Duration| t0 + t;
            assert_eq!(r.wants(&fine(), &fast, None, later(MINUTE)), !rests);
            assert!(r.wants(&fine(), &fast, None, later(SLOW_REST)));
        }
    }

    /// T4: a cursor that blinks for a minute.
    #[test]
    fn qrd_a_picture_that_changes_by_itself_gets_its_share_and_no_more() {
        let t0 = Instant::now();
        let hd_share = 1920 * 1080 / 16;
        // The share of five seconds is less first, then that of the minute.
        for (target_kbps, full) in [(20_000, false), (1_000, true)] {
            let link = Link {
                target_kbps,
                ..LINK
            };
            let mut r = refine(NVENC, HD);
            let mut kb = PAGES.iter().cycle();
            let mut next = || bytes(*kb.next().unwrap());
            // Somebody clicked, long before.
            let input = Some(t0);
            r.changed(5000, input, t0);
            play(&mut r, &link, input, (t0, t0 + LARGE_GAP * 2), &mut next);
            let mut sent = vec![];
            let mut interrupted = false;
            for n in 20..140 {
                let from = t0 + Duration::from_millis(n * 500);
                interrupted |= (1..60).contains(&r.rounds);
                r.changed(300, input, from);
                assert_eq!(r.rounds, 0);
                let to = from + Duration::from_millis(500);
                sent.extend(play(&mut r, &link, input, (from, to), &mut next));
            }
            assert!(interrupted);
            // At most one picture more, as its size is not known before.
            let within = |span: Duration, limit: usize| {
                sent.iter().all(|(t, _)| {
                    let in_it = sent.iter().filter(|x| x.0 >= *t && x.0 < *t + span);
                    in_it.map(|x| x.1).sum::<usize>() <= limit + 22_500
                })
            };
            let minute = target_kbps as usize * PER_MINUTE_MS / 8;
            assert!(within(OWN_SHARE, hd_share));
            assert!(within(MINUTE, minute));
            assert_eq!(sum(&sent) >= minute, full, "{}", sum(&sent));
            // It is not left blurred either.
            assert!(sum(&sent) >= minute.min(hd_share * 3), "{}", sum(&sent));
        }
        // The number begins anew with each change; the bytes do not before five seconds are over.
        let mut r = refine(NVENC, HD);
        r.changed(5000, None, t0);
        play(&mut r, &LINK, None, (t0, t0 + MINUTE), || 60_000);
        let t = t0 + MINUTE * 2;
        r.changed(300, None, t);
        assert_eq!(
            play(&mut r, &LINK, None, (t, t + OWN_SHARE / 2), || 65_000).len(),
            2
        );
        r.changed(300, None, t + OWN_SHARE / 2);
        let second = (t + OWN_SHARE / 2, t + MINUTE);
        let sent = play(&mut r, &LINK, None, second, || 65_000);
        assert!(sent[0].0 >= t + OWN_SHARE && sent.len() == 2, "{sent:?}");
        // And 60 pictures are all, whatever they had.
        r.changed(300, None, t + MINUTE);
        let third = (t + MINUTE, t + MINUTE * 2);
        assert_eq!(play(&mut r, &LINK, None, third, || 50).len(), 60);
    }

    /// T4b: 4K, nothing known about the link, and somebody who scrolls and stops to read.
    #[test]
    fn qrd_every_stop_of_the_user_gets_a_whole_series() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let link = Link {
            target_kbps: 5000,
            ..LINK
        };
        let share = 3840 * 2160 / 16;
        let mut r = refine(NVENC_4K, UHD);
        for n in 0..8u64 {
            let stop = n * 7500 + 1500;
            for ms in (stop - 1500..=stop).step_by(33) {
                r.changed(20_000, Some(at(ms)), at(ms));
            }
            let input = Some(at(stop));
            let sent = play(&mut r, &link, input, (at(stop), at(stop + 5900)), || 30_000);
            assert!(sum(&sent) >= share, "{n}: {}", sum(&sent));
        }

        // A clock ticks after that series, and nobody has touched anything.
        let mut r = refine(NVENC_4K, UHD);
        let input = Some(at(1000));
        r.changed(20_000, input, at(1000));
        assert!(r.by_user);
        let sent = play(&mut r, &link, input, (at(1000), at(4000)), || 60_000);
        assert!(sum(&sent) >= share);
        r.changed(300, input, at(4000));
        assert!(!r.by_user);
        // Input without a change after it began is good for the next change, for two seconds.
        r.changed(300, Some(at(4100)), at(6100));
        assert!(r.by_user);
        r.end("for the test");
        r.changed(300, Some(at(4100)), at(6101));
        assert!(!r.by_user);
        // One within two seconds, but before the last series began, is used up.
        let input = Some(at(7000));
        r.changed(300, input, at(7000));
        r.on_round(at(7100));
        r.end("for the test");
        r.changed(300, input, at(7200));
        assert!(!r.by_user);
    }

    /// T5
    #[test]
    fn qrd_every_condition_for_an_extra_picture_counts() {
        assert_eq!(may_refine(&fine()), Ok(()));
        let mut seen = std::collections::HashSet::new();
        for (n, spoil) in [
            |n: &mut Now| n.screen = false,
            |n: &mut Now| n.started = false,
            |n: &mut Now| n.kept = false,
            |n: &mut Now| n.viewers = false,
            |n: &mut Now| n.acks = false,
            |n: &mut Now| n.arrived = false,
            |n: &mut Now| n.room = false,
            |n: &mut Now| n.waiting = true,
            |n: &mut Now| n.owed = true,
        ]
        .into_iter()
        .enumerate()
        {
            let mut now = fine();
            spoil(&mut now);
            assert!(seen.insert(may_refine(&now).unwrap_err()), "{n}");
            let t = Instant::now();
            let mut r = refine(NVENC, HD);
            r.changed(5000, None, t);
            assert!(!r.wants(&now, &LINK, None, t + STILL_FOR));
            assert!(r.wants(&fine(), &LINK, None, t + STILL_FOR));
        }
    }

    /// T6: a key frame of a still picture is less clear than what was there.
    #[test]
    fn qrd_after_a_key_frame_the_still_picture_is_refined_again() {
        let t0 = Instant::now();
        let link = Link {
            kbps: 50_000,
            ..LINK
        };
        for cost in [VP9, VT, NVENC] {
            let mut r = refine(cost, HD);
            r.changed(5000, None, t0);
            let to = t0 + MINUTE;
            assert!(!play(&mut r, &link, None, (t0, to), || 100_000).is_empty());
            let more = play(&mut r, &link, None, (to, to + MINUTE), || 100_000);
            assert!(more.is_empty());
            let t = to + MINUTE;
            r.changed(200_000, None, t);
            assert!(!play(&mut r, &link, None, (t, t + MINUTE), || 100_000).is_empty());
        }
    }

    #[test]
    fn qrd_the_option_turns_off_all_but_videotoolbox() {
        for cost in [VP9, NVENC] {
            assert_eq!(chosen(Some(cost), false, ""), Some(cost));
            assert_eq!(chosen(Some(cost), false, "N"), None);
        }
        assert_eq!(chosen(Some(VT), true, "N"), Some(VT));
        assert_eq!(chosen(None, false, ""), None);
    }

    #[test]
    fn qrd_a_failure_ends_the_series() {
        let t0 = Instant::now();
        let mut r = refine(NVENC, HD);
        r.changed(5000, None, t0);
        assert!(r.wants(&fine(), &LINK, None, t0 + STILL_FOR));
        r.on_round(t0 + STILL_FOR);
        r.end("the encoder failed");
        assert!(!r.wants(&fine(), &LINK, None, t0 + MINUTE));
        r.changed(5000, None, t0 + MINUTE);
        assert!(r.wants(&fine(), &LINK, None, t0 + MINUTE * 2));
    }

    /// Someone turns or scrolls to another place each `every`, `times` times, while the picture
    /// changes a little by itself each `tick`. How long each series took, and its bytes.
    fn stops(
        (times, every): (u64, u64),
        turned: usize,
        tick: Option<u64>,
        small: usize,
        kb: &[usize],
    ) -> Vec<(Duration, usize)> {
        let t0 = Instant::now();
        let mut r = refine(NVENC, HD);
        let mut all = vec![];
        for n in 0..times {
            let begin = t0 + Duration::from_millis(n * every);
            r.changed(turned, Some(begin), begin);
            let mut kb = kb.iter().cycle();
            let (mut sent, mut last) = (0, Duration::ZERO);
            for ms in 1..every {
                let now = begin + Duration::from_millis(ms);
                if tick.map_or(false, |t| (n * every + ms) % t == 0) {
                    r.changed(small, Some(begin), now);
                }
                // 30 pictures a second.
                if ms % 33 == 0 && r.wants(&fine(), &LINK, Some(begin), now) {
                    r.on_round(now);
                    let bytes = bytes(*kb.next().unwrap());
                    r.sent(bytes, false, Duration::ZERO, now);
                    r.arrived(Some(Duration::ZERO), true);
                    // Only the series of the user.
                    if r.by_user {
                        (sent, last) = (sent + bytes, Duration::from_millis(ms));
                    }
                }
            }
            all.push((last, sent));
        }
        all
    }

    /// A cursor in a text field, or a clock, does not keep the page blurred.
    #[test]
    fn qrd_a_blinking_cursor_does_not_take_the_series_away() {
        let page = 200_000;
        let alone = stops((1, 60_000), page, None, 0, &PAGES)[0];
        assert!(alone.1 >= 1920 * 1080 / 8);
        for tick in [530, 1000] {
            // As large as such a change may be.
            for small in [300, 1920 * 1080 / SMALL - 1] {
                let with = stops((1, 60_000), page, Some(tick), small, &PAGES)[0];
                println!("{tick} {small}: {with:?}, without {alone:?}");
                assert!(with.0 <= alone.0 * 5 / 4, "{with:?} {alone:?}");
                // The series is not longer either.
                assert_eq!(with.1, alone.1);
            }
        }
    }

    #[test]
    fn qrd_scrolling_every_three_seconds_gets_clear_each_time_with_a_cursor() {
        // Measured like those above, after scrolling.
        let kb = [7, 20, 22, 11, 7, 9, 12, 12, 8, 13, 12];
        let alone = stops((10, 3000), 20_000, None, 0, &kb);
        let with = stops((10, 3000), 20_000, Some(530), 300, &kb);
        println!("{with:?}, without {alone:?}");
        for sent in with.iter().chain(&alone) {
            assert!(sent.1 >= 1920 * 1080 / 16, "{sent:?}");
        }
    }

    /// What the user has coming is one series, however long something small moves.
    #[test]
    fn qrd_a_small_animation_gets_no_more_than_the_rest_of_the_series() {
        let t0 = Instant::now();
        for period in [150, 300, 600] {
            let mut r = refine(NVENC, HD);
            let link = Link {
                target_kbps: 1000,
                ..LINK
            };
            r.changed(200_000, Some(t0), t0);
            // Still for a moment, so that the series begins.
            let start = t0 + STILL_FOR * 2;
            let mut sent = sum(&play(&mut r, &link, Some(t0), (t0, start), || 11_000));
            let mut ended = None;
            for n in 0..60_000 / period {
                let from = start + Duration::from_millis(n * period);
                r.changed(10_000, Some(t0), from);
                if !r.by_user {
                    ended.get_or_insert(sent);
                }
                let to = from + Duration::from_millis(period);
                sent += sum(&play(&mut r, &link, Some(t0), (from, to), || 11_000));
            }
            let series = 1920 * 1080 / 8;
            let ended = ended.expect("the series never ended");
            assert!((series..series + 11_000).contains(&ended), "{ended}");
            // And then what the link gives in a minute to a picture that changes by itself.
            assert!(sent <= ended + 1000 * PER_MINUTE_MS / 8 + 11_000, "{sent}");
            // Larger ones do take it away.
            let mut r = refine(NVENC, HD);
            r.changed(200_000, Some(t0), t0);
            let still = (t0, t0 + STILL_FOR * 3);
            assert!(!play(&mut r, &link, Some(t0), still, || 100).is_empty());
            r.changed(1920 * 1080 / SMALL, Some(t0), still.1);
            assert!(!r.by_user);
        }
    }

    /// VideoToolbox and VP9 go by the rules they had.
    #[test]
    fn qrd_a_small_change_begins_a_new_series_of_a_large_picture() {
        let t0 = Instant::now();
        for cost in [VT, VP9] {
            let mut r = refine(cost, HD);
            r.changed(5000, None, t0);
            r.on_round(t0);
            r.changed(300, None, t0 + STILL_FOR);
            assert_eq!((r.rounds, r.small_change), (0, false));
        }
    }

    /// A page of the user does not give the cursor afterwards more than its share.
    #[test]
    fn qrd_a_page_counts_only_for_the_user() {
        let t0 = Instant::now();
        let mut r = refine(NVENC, HD);
        r.changed(5000, Some(t0), t0);
        play(&mut r, &LINK, Some(t0), (t0, t0 + MINUTE), || 20_000);
        // A page that came by itself, such as a slow web page.
        let t = t0 + MINUTE;
        r.changed(200_000, Some(t0), t);
        assert!(r.after_page && !r.by_user);
        let sent = play(&mut r, &LINK, Some(t0), (t, t + MINUTE), || 20_000);
        assert_eq!(sum(&sent), 140_000);
    }

    #[test]
    fn qrd_after_the_large_picture_there_is_none_until_the_screen_changes() {
        let t0 = Instant::now();
        let link = Link {
            kbps: 100_000,
            ..LINK
        };
        for cost in [VT, VP9] {
            let mut r = refine(cost, HD);
            r.changed(5000, None, t0);
            let sent = play(&mut r, &link, None, (t0, t0 + MINUTE), || 100_000);
            assert_eq!(sent.len(), 1, "{cost:?}");
        }
    }

    /// While a session is recorded an extra picture may be a key frame.
    #[test]
    fn qrd_an_extra_key_frame_begins_the_series_anew_and_only_once() {
        let t0 = Instant::now();
        let link = Link {
            kbps: 100_000,
            target_kbps: 2083,
            viewers: &[1],
        };
        // Bytes of the extra pictures, of which some are key frames.
        let run = |cost, by_user: bool, key: &dyn Fn(usize) -> bool| {
            let mut r = refine(cost, HD);
            r.changed(5000, None, t0);
            r.by_user = by_user;
            let mut sent = vec![];
            for ms in (0..120_000).step_by(33) {
                let now = t0 + Duration::from_millis(ms);
                if r.wants(&fine(), &link, None, now) {
                    r.on_round(now);
                    let k = key(sent.len());
                    let bytes = match cost {
                        _ if k => 200_000,
                        StillCost::OneLarge { .. } => 100_000,
                        _ => 10_000,
                    };
                    r.sent(bytes, k, Duration::ZERO, now);
                    sent.push(bytes);
                }
            }
            sent
        };
        let after = |sent: &[usize], n: usize| sent[n + 1..].iter().sum::<usize>();
        for by_user in [true, false] {
            for n in [0, 5, 12] {
                let sent = run(NVENC, by_user, &|i| i == n);
                assert_eq!(sent[n], 200_000);
                let want = 1920 * 1080 / if by_user { 8 } else { 16 };
                assert!(after(&sent, n) >= want, "{by_user} {n}: {sent:?}");
            }
            // An encoder that gives nothing else.
            assert!(run(NVENC, by_user, &|_| true).len() <= 3);
            for cost in [VP9, VT] {
                assert_eq!(run(cost, by_user, &|i| i == 0), [200_000, 100_000]);
                assert_eq!(run(cost, by_user, &|_| true).len(), 2);
            }
        }
    }

    #[test]
    fn qrd_every_viewer_has_to_say_when_a_picture_arrives() {
        let ids = |x: &[i32]| x.iter().copied().collect::<HashSet<i32>>();
        assert!(all_say(&ids(&[1, 2]), &ids(&[1, 2, 3])));
        assert!(!all_say(&ids(&[1, 2]), &ids(&[1, 3])));
    }
}
