//! Files that this computer sends make way for the picture of the same controller (doc 74, A4).
//!
//! Only while that controller gets a moving picture here and a lack of bandwidth forces it down
//! (`VideoQoS::picture_of`); otherwise nothing is held back at all. [`Yield`] decides how much, on the
//! common rule of `qrd_valve`; a [`Lane`] is what all file connections of one controller share. The
//! connection's loop asks for its [`Turn`] before every block and never sleeps in here, so that the
//! heartbeat, keys and messages of that connection go on.
//!
//! Which connections are of the same controller is known only for a device of the same account, whose key
//! has been checked. Any other one, let in by a password or by a click, has the full speed for its files as
//! long as its picture is another connection.
//!
//! A late answer looks the same whatever its reason: a controller that is too busy to answer, or a way that
//! has become longer, also slows down that controller's files. Never below the floor, and for the longer
//! way for a minute at most, until `VideoQoS` takes it for the usual one.
//!
//! What this cannot see: files the controller sends to this computer. The picture suffers from those as
//! well when they delay its acks, but nothing at the sending side says so reliably.
//!
//! 本机发出的文件给同一控制端的画面让路（文档 74 的 A4）。
//!
//! 只有该控制端正在看活动的画面、而且画面确实因带宽不足被迫降低（`VideoQoS::picture_of`）时才限速，其余
//! 时候完全不限。限多少由 [`Yield`] 按 `qrd_valve` 的共同规则决定；同一控制端的所有文件连接共用一条
//! [`Lane`]。连接的主循环每发一块之前来问一次 [`Turn`]，这里从不睡眠，所以该连接的心跳、按键和消息照常。
//!
//! 只有同账号、设备公钥已验证的控制端，才知道哪些连接属于它。凭密码或本机点击进来的，画面与文件是两条连接
//! 时，文件一律全速。
//!
//! 确认来得晚，看不出原因：控制端太忙、或线路换成了更远的，也会让该控制端的文件变慢。但不会低于下限；线路
//! 变远的情况最多一分钟后 `VideoQoS` 就会把它当作平常的延迟。
//!
//! 管不到的：控制端发往本机的文件。它们拖慢确认时画面同样受影响，但发送的一侧没有可靠的信号。

use super::{qrd_valve::Valve, video_qos::PictureState, video_service::VIDEO_QOS};
use hbb_common::{config::Config, log};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

const KB: u64 = 1024;
/// Never less than this a second: the file goes on, whatever happens to the picture. Files that are no
/// faster are left alone altogether, and so are links of up to a megabit. Little would be left for the
/// picture there anyway, and a file held to less would hardly end.
///
/// 每秒不低于这么多：不管画面怎样，文件都要能传下去。本来就不比这快的文件完全不限，所以 1 Mbps 以内的链路
/// 上不让路：那里本就腾不出多少给画面，再压低，文件几乎传不完。
const LEAST: u64 = 128 * KB;
/// Nor than this part of what the files had: they share the network, they do not leave it.
const SHARE: u64 = 4;
/// Trouble older than this is over; it does not concern a file that starts now.
const FRESH: u64 = 1000;
/// The rate is measured over this time.
const MEASURED: u64 = 2000;
/// And what is usual over this.
const USUAL: u64 = 5000;
/// Before the files try again what was too much once; after that twice as long.
const HOLD: u64 = 15_000;
/// Trouble twice within this is not only a bad moment.
const SOON: u64 = 10_000;
/// After this long at full speed beside a moving picture the next trouble is the first again: files that
/// take too much show it sooner. Were it longer, a link that is bad for a second every ten would pass for
/// one that is too narrow.
///
/// 在画面活动时全速传了这么久，下一次拥塞就重新算第一次：文件若真的占得太多，不用这么久就会出问题。再长
/// 的话，每十来秒卡一秒的链路会被当成带宽不够。
const FORGET: u64 = 4000;
/// The same without a picture, or with a still one, which shows nothing.
const FORGET_UNSEEN: u64 = 15_000;
/// A network that takes less for this long is not only bad for a moment.
const SHORT: u64 = 3000;
/// A link that lets less than a [`STALL`]th of the limit through for a [`MOMENT`] was itself bad. Files
/// that take too much are slowed down by a full queue, but not like this. Nothing hangs on the exact
/// values: 3 to 10 and 300 to 800 ms do nearly the same in the simulation.
///
/// 有 [`MOMENT`] 这么久连限额的 [`STALL`] 分之一都过不去，说明是链路自己卡住。文件占得太多时队列会满，会变慢，
/// 但不会这样。数值不敏感：模拟里 3 到 10、300 到 800 毫秒结果几乎一样。
const MOMENT: u64 = 500;
const STALL: u64 = 4;
/// How often the picture is looked at, and so the longest wait before a limit can end.
const LOOK: u64 = 100;
/// How late a timer may be.
const LATE: u64 = 20;
/// Without files a lane is kept this long.
const KEPT: u64 = 5000;
/// Blocks of a limited file, so that none of them holds the picture up for long by itself.
const SMALL: u64 = 16 * KB;
pub const BLOCK: usize = 128 * 1024;

/// What there is to know about the picture; times in milliseconds of the lane.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(super) struct Sight {
    pub forced: Option<u64>,
    pub moving: bool,
}

#[derive(Debug, PartialEq)]
pub(super) enum Change {
    /// Limited from now on, to this many bytes a second.
    On(u64),
    Off(&'static str),
}

/// How much a second. No clock, no network, no locks.
///
/// The first trouble may be over in a moment, so when it is, the files soon get back what they had. Only
/// if there is trouble again as soon as they do, picture and files are in each other's way: then they stay
/// a little below that rate, and try again after a while. That the picture's own bitrate is still low
/// says nothing: it takes half a minute to come back on a link that has long been fine.
///
/// 每秒可以发多少。不读时钟、不碰网络、不加锁。
///
/// 第一次拥塞可能只是一时的，过去之后就让文件很快回到原来的速度。只有文件一加快又出现拥塞，才说明画面与
/// 文件真的在争带宽：这时停在略低于该速度处，隔一阵再试。画面自己的码率还低
/// 不能说明什么：链路早已正常时，它也要半分钟才能升回来。
#[derive(Debug, Default)]
pub(super) struct Yield {
    valve: Valve,
    limit: Option<u64>,
    /// What the files take when nothing is wrong, averaged over [`USUAL`].
    usual: u64,
    looks: u64,
    /// What they took before the first trouble, or half of it if the network got that much slower.
    before: u64,
    /// That; or, once more has been tried in vain, what was too much.
    top: u64,
    /// No less than this: a quarter of `before`, or, when the network has not taken that for [`SHORT`], of
    /// what it did take; [`LEAST`] in any case.
    least: u64,
    /// Since when the network takes less than the limit.
    short: Option<u64>,
    /// There was more since the last trouble.
    more: bool,
    /// So many times that was too much.
    again: u32,
    /// The last trouble.
    last: u64,
    /// Trouble from then on is the first again.
    forget: u64,
    /// Not beyond `top` before this.
    until: u64,
    /// Steps beyond `top`, or nearly, since then.
    tries: u32,
    /// The trouble that was answered last.
    seen: Option<u64>,
    /// Hardly anything got through for a [`MOMENT`] in this trouble.
    stalled: bool,
    /// `again`, `top` and `until` from before it: the link's own bad moment does not count.
    kept: Option<(u32, u64, u64)>,
    /// The last limit ended because all was well, and there was no trouble since.
    well: bool,
}

impl Yield {
    pub fn limit(&self) -> Option<u64> {
        self.limit
    }

    /// `rate`: what the files take now; `moment`: the same over the last [`MOMENT`], if the network was why
    /// it was no more. `None` for `sight`: this controller gets no picture.
    pub fn step(
        &mut self,
        now: u64,
        sight: Option<Sight>,
        rate: u64,
        moment: Option<u64>,
    ) -> Option<Change> {
        if self.limit.is_none() {
            self.looks = if rate == 0 { 0 } else { self.looks + 1 };
            let n = self.looks.clamp(1, USUAL / LOOK);
            self.usual = (self.usual * (n - 1) + rate) / n;
        }
        let Some(sight) = sight else {
            return self.lift(now + FORGET_UNSEEN, "no picture");
        };
        if !sight.moving {
            return self.lift(now + FORGET_UNSEEN, "the picture is still");
        }
        let fresh = |t: &u64| now.saturating_sub(*t) < FRESH && Some(*t) > self.seen;
        if let Some(t) = sight.forced.filter(fresh) {
            // Too slow to be the cause.
            if self.limit.is_none() && rate <= LEAST {
                return None;
            }
            // What comes soon after a step was still on its way then.
            self.seen = Some(t);
            let change = self.less(now, rate);
            self.stalled |= self
                .limit
                .is_some_and(|l| moment.is_some_and(|m| m < l / STALL));
            return change;
        }
        let limit = self.limit?;
        self.stalled |= !self.more && moment.is_some_and(|m| m < limit / STALL);
        if self.valve.calm(now) {
            // The link itself had stopped: that says nothing about how much the files may take.
            // 是链路自己停了，说明不了文件能占多少，不计入。
            if let Some(kept) = self.kept.take().filter(|_| self.stalled) {
                (self.again, self.top, self.until) = kept;
            }
            self.short = None;
            self.more = true;
            let near = self.top / 4 * 3;
            let more = if self.again == 0 {
                (limit * 2).max(self.top / 2)
            } else if limit < near {
                (limit + limit / 2).max(self.top / 2).min(near)
            } else if now < self.until {
                limit
            } else {
                // Carefully at first, then faster and faster.
                self.tries += 1;
                limit + limit * (1 << self.tries.min(5)) / 64
            };
            let enough = if self.again == 0 {
                self.top
            } else {
                self.top * 2
            };
            if more >= enough {
                self.well = true;
                return self.lift(now + FORGET, "the picture has what it needs");
            }
            self.limit = Some(more);
        }
        None
    }

    /// The files show that there is room beside them. At full speed: more than twice what was once too much
    /// goes through, so the link has become wider. Less says nothing: the same link lets a little more
    /// through at times. Limited: all of the limit goes through without trouble, so nothing waits any more.
    ///
    /// The second one is for links with a short queue. Without a limit that queue is always full, and its
    /// delay soon passes for the usual one. With a limit it is empty, so each try for more counts as
    /// trouble; the frame rate went down then and was not back before the next one.
    ///
    /// 文件证明旁边还有余量。全速时：现在通过的，是曾经“太快”的两倍以上，说明链路变宽了；不到两倍不算，同一条
    /// 链路偶尔也会多过一点。限速时：限额全部发满而没有拥塞，说明已经没有排队。
    ///
    /// 第二条是为排队短的链路加的：不限速时队列一直满着，这个延迟很快被当成平常值；限速后队列是空的，每次试着
    /// 加快都算一次拥塞，帧率降下去，还没回来就到了下一次。
    pub fn room(&self, rate: u64) -> bool {
        match self.limit {
            None => self.well && rate > self.top * 2,
            Some(l) => self.again > 0 && self.more && rate >= l / 10 * 9,
        }
    }

    /// The picture is in trouble.
    fn less(&mut self, now: u64, rate: u64) -> Option<Change> {
        let first = self.limit.is_none();
        if first {
            self.valve = Valve::new(now);
            (self.short, self.well) = (None, false);
        }
        if !self.valve.trouble(now) {
            return None;
        }
        let took = self.limit.map_or(rate, |l| l.min(rate));
        if first {
            self.before = self.usual.max(LEAST);
            self.top = self.before;
        }
        // The network does not even take what the limit allows. That may be a bad moment, or its new
        // speed, and is not the files' fault.
        // 网络连限额都发不满：可能只是一时变差，也可能是新的速度，不是文件的问题。
        // Nine tenths: held by the limit alone they reach nearly all of it. At four fifths a floor just
        // above what the network takes went unnoticed, and the files kept it full.
        // 九成：只受限额约束时几乎能发满。原来用八成，下限略高于网络能力时发现不了，文件就一直占满它。
        let short = self.limit.is_some_and(|l| rate < l / 10 * 9);
        let since = *self.short.get_or_insert(now);
        if !short {
            self.short = None;
            self.least = self.before / SHARE;
        } else if now >= since + SHORT {
            self.short = None;
            self.before = took.max(self.before / 2);
            self.top = self.top.min(self.before);
            self.least = took / SHARE;
        }
        // All was well at this rate until now: then it is not that the files take too much.
        // 在这个速度上一直正常，说明不是文件占得太多。
        let held = !first && self.again > 0 && now < self.until && now >= self.last + SOON / 2;
        if first && now >= self.forget {
            (self.again, self.kept) = (0, None);
        } else if (first || self.more) && !held {
            self.kept = Some((self.again, self.top, self.until));
            let (part, hold) = if now < self.last + SOON {
                self.again = self.again.max(1);
                (self.top / 3 * 2, HOLD / 2)
            } else {
                self.again += 1;
                (self.top / 4 * 3, HOLD << (self.again - 1).min(1))
            };
            // Not at once down to what a bad moment lets through, and never to less than half: the
            // picture may take more and more, too.
            // 不因一时变差就降到当时的速度；也不低于一半，因为画面自己也会越占越多。
            self.top = took.max(part).max(self.before / 2);
            self.until = now + hold;
        }
        if first || self.more {
            self.stalled = false;
        }
        (self.last, self.more, self.tries) = (now, false, 0);
        self.limit = Some((took / 2).max(self.least).max(LEAST));
        if first {
            return self.limit.map(Change::On);
        }
        None
    }

    fn lift(&mut self, forget: u64, why: &'static str) -> Option<Change> {
        self.limit.take().map(|_| {
            self.forget = forget;
            Change::Off(why)
        })
    }
}

/// What a file connection may do now.
#[derive(Debug, PartialEq)]
pub enum Turn {
    /// Send a block of no more than this, and tell with [`Lane::sent`].
    Send(usize),
    /// Ask again after this.
    Wait(Duration),
}

/// The files of one controller, over however many connections. Times are milliseconds from any
/// beginning.
#[derive(Debug, Default)]
pub(super) struct Lane {
    by: Yield,
    moved: VecDeque<(u64, u64)>,
    /// When the network was waited for lately, until when and for how long.
    waited: VecDeque<(u64, u64)>,
    last: u64,
    looked: Option<u64>,
    /// When the next block may go while there is a limit, in microseconds.
    next: u64,
}

impl Lane {
    /// `look` is told whether the files show [`Yield::room`].
    pub fn turn(
        &mut self,
        now: u64,
        look: impl FnOnce(bool) -> Option<Sight>,
    ) -> (Turn, Option<Change>) {
        let mut change = None;
        if self.looked.map_or(true, |t| now >= t + LOOK) {
            self.looked = Some(now);
            let rate = self.rate(now);
            let from = self
                .moved
                .iter()
                .rev()
                .take_while(|(t, _)| t + MOMENT > now);
            let moment = from.map(|x| x.1).sum::<u64>() * 1000 / MOMENT;
            let moment = self.waits(now).then_some(moment);
            change = self.by.step(now, look(self.by.room(rate)), rate, moment);
        }
        let Some(limit) = self.by.limit() else {
            self.next = now * 1000;
            return (Turn::Send(BLOCK), change);
        };
        if now * 1000 < self.next {
            let wait = self.next.div_ceil(1000).saturating_sub(now).min(LOOK);
            return (Turn::Wait(Duration::from_millis(wait)), change);
        }
        // A late timer is made up for, a pause is not, or it would come as a burst.
        self.next = self.next.max(now.saturating_sub(LATE) * 1000);
        // About twenty a second.
        let most = (limit / 20).clamp(SMALL, BLOCK as u64);
        (Turn::Send(most as usize), change)
    }

    pub fn sent(&mut self, now: u64, bytes: usize) {
        self.last = now;
        self.moved.push_back((now, bytes as u64));
        if let Some(limit) = self.by.limit() {
            self.next += bytes as u64 * 1_000_000 / limit;
        }
    }

    /// Sending took `ms` until now, without the time it took to read the file.
    pub fn waited(&mut self, now: u64, ms: u64) {
        if ms > 0 {
            self.waited.push_back((now, ms));
        }
    }

    /// Whether the network was what the files waited for in most of the last [`MOMENT`]. If it was not,
    /// nothing came from the disk, and that says nothing about the link.
    ///
    /// 最近 [`MOMENT`] 里，文件是否大半时间在等网络。不是的话，就是磁盘没给出数据，说明不了链路怎样。
    fn waits(&mut self, now: u64) -> bool {
        while self.waited.front().is_some_and(|(t, _)| t + MOMENT <= now) {
            self.waited.pop_front();
        }
        let from = now.saturating_sub(MOMENT);
        let in_it = |(t, ms): &(u64, u64)| t.saturating_sub(t.saturating_sub(*ms).max(from));
        self.waited.iter().map(in_it).sum::<u64>() > MOMENT / 2
    }

    fn rate(&mut self, now: u64) -> u64 {
        while self.moved.front().is_some_and(|(t, _)| t + MEASURED <= now) {
            self.moved.pop_front();
        }
        let Some((first, _)) = self.moved.front() else {
            return 0;
        };
        let bytes: u64 = self.moved.iter().map(|x| x.1).sum();
        bytes * 1000 / (now - first).max(MEASURED / 4)
    }
}

struct Shared {
    began: Instant,
    lane: Mutex<Lane>,
}

lazy_static::lazy_static! {
    /// By the key of the controlling device, and only one this computer has checked
    /// (`Connection::qrd_verified_device`): whoever shares a lane can slow down the others in it, so an ID
    /// that a controller only claims must not lead here.
    ///
    /// 按控制端设备的公钥，而且只用本机验证过的（`Connection::qrd_verified_device`）：同一条通道里的连接能
    /// 互相拖慢，所以控制端自报的 ID 不能作为依据。
    static ref LANES: Mutex<HashMap<Vec<u8>, Weak<Shared>>> = Default::default();
}

/// Held by a connection while it has files to send.
pub struct Pass {
    conn_id: i32,
    shared: Arc<Shared>,
}

impl Pass {
    /// `device`: its verified key. Without one the connection has a lane of its own.
    pub fn new(conn_id: i32, device: Option<Vec<u8>>) -> Self {
        let own = || {
            Arc::new(Shared {
                began: Instant::now(),
                lane: Default::default(),
            })
        };
        let Some(device) = device else {
            let shared = own();
            return Self { conn_id, shared };
        };
        let mut lanes = LANES.lock().unwrap();
        lanes.retain(|_, l| l.strong_count() > 0);
        let shared = lanes
            .get(&device)
            .and_then(Weak::upgrade)
            .unwrap_or_else(own);
        lanes.insert(device, Arc::downgrade(&shared));
        Self { conn_id, shared }
    }

    /// `pictures`: the connections of the same controller that may get one.
    pub fn turn(&self, pictures: impl FnOnce() -> Vec<i32>) -> Turn {
        let look = |room| {
            if Config::get_option("qrd-file-yield") == "N" {
                return None;
            }
            let ids = pictures();
            let mut qos = VIDEO_QOS.lock().unwrap();
            if room {
                let now = Instant::now();
                ids.iter().for_each(|id| qos.files_have_room(*id, now));
            }
            worst(ids.iter().filter_map(|id| qos.picture_of(*id)), |t| {
                t.checked_duration_since(self.shared.began)
                    .map(|d| d.as_millis() as u64)
            })
        };
        let (turn, change) = self.shared.lane.lock().unwrap().turn(self.now(), look);
        match change {
            Some(Change::On(limit)) => log::info!(
                "#{} files make way for the picture: {} KB/s",
                self.conn_id,
                limit / KB
            ),
            Some(Change::Off(why)) => log::info!("#{} files at full speed: {why}", self.conn_id),
            None => {}
        }
        turn
    }

    pub fn sent(&self, bytes: usize) {
        self.shared.lane.lock().unwrap().sent(self.now(), bytes);
    }

    /// Sending took this long, without the time it took to read the file.
    pub fn waited(&self, d: Duration) {
        let mut lane = self.shared.lane.lock().unwrap();
        lane.waited(self.now(), d.as_millis() as u64);
    }

    /// Nothing to send: how long to keep this for the next file, `None` if it was long enough.
    pub fn keep_for(&self) -> Option<Duration> {
        let last = self.shared.lane.lock().unwrap().last;
        let left = (last + KEPT).checked_sub(self.now())?;
        (left > 0).then(|| Duration::from_millis(left))
    }

    fn now(&self) -> u64 {
        self.shared.began.elapsed().as_millis() as u64
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let limited = self.lane.get_mut().is_ok_and(|l| l.by.limit().is_some());
        if limited {
            log::info!("files at full speed: none left");
        }
    }
}

/// Of several pictures the one that is worst off counts.
pub(super) fn worst(
    pictures: impl Iterator<Item = PictureState>,
    ms: impl Fn(Instant) -> Option<u64>,
) -> Option<Sight> {
    pictures
        .map(|p| Sight {
            forced: p.forced.and_then(&ms),
            moving: p.moving,
        })
        .reduce(|a, b| Sight {
            forced: a.forced.max(b.forced),
            moving: a.moving || b.moving,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FINE: Option<Sight> = Some(Sight {
        forced: None,
        moving: true,
    });
    const STILL: Option<Sight> = Some(Sight {
        forced: Some(5000),
        moving: false,
    });

    fn trouble(at: u64) -> Option<Sight> {
        Some(Sight {
            forced: Some(at),
            moving: true,
        })
    }

    /// A lane whose network takes `rate` bytes a second, from `from` to `to`. Returns how much went out.
    fn drive(
        lane: &mut Lane,
        from: u64,
        to: u64,
        rate: u64,
        sight: impl Fn(u64) -> Option<Sight>,
    ) -> (u64, Vec<Change>) {
        let (mut t, mut sent, mut changes) = (from, 0, vec![]);
        while t < to {
            let (turn, change) = lane.turn(t, |_| sight(t));
            changes.extend(change);
            t += match turn {
                Turn::Send(n) => {
                    lane.sent(t, n);
                    sent += n as u64;
                    let ms = (n as u64 * 1000 / rate).max(1);
                    lane.waited(t + ms, ms);
                    ms
                }
                Turn::Wait(d) => {
                    assert!(d <= Duration::from_millis(LOOK) && !d.is_zero());
                    d.as_millis() as u64
                }
            };
        }
        (sent, changes)
    }

    const MB: u64 = 1024 * KB;

    #[test]
    fn qrd_yield_not_without_need() {
        // No picture, a picture that is fine or still, and one whose trouble is long over: as fast as the
        // network goes, block by block.
        for sight in [None, FINE, STILL, trouble(1)] {
            let mut lane = Lane::default();
            let mut t = 5000;
            while t < 15_000 {
                assert_eq!(lane.turn(t, |_| sight), (Turn::Send(BLOCK), None));
                lane.sent(t, BLOCK);
                t += 1;
            }
        }
        // So slow that it cannot be the cause.
        let mut lane = Lane::default();
        let (_, changes) = drive(&mut lane, 0, 20_000, 100 * KB, |t| trouble(t));
        assert_eq!(changes, []);
    }

    #[test]
    fn qrd_yield_drop_and_recovery() {
        let mut lane = Lane::default();
        // The bandwidth drops at 5 s, for 10 s.
        let sight = |t: u64| match t {
            0..=4999 => FINE,
            5000..=14_999 => trouble(t),
            _ => FINE,
        };
        assert_eq!(drive(&mut lane, 0, 5000, 4 * MB, sight).1, []);
        let (_, on) = drive(&mut lane, 5000, 5200, 4 * MB, sight);
        assert!(
            matches!(on[..], [Change::On(l)] if l > MB && l < 3 * MB),
            "{on:?}"
        );
        // One log line, and never less than a quarter of what the files had; once it is clear that the
        // network does not even take that, less.
        for (to, least) in [(8000, MB), (13_000, 200 * KB)] {
            let (_, more) = drive(&mut lane, to - 2800, to, 800 * KB, sight);
            let limit = lane.by.limit().unwrap();
            assert!(more.is_empty() && limit >= least * 9 / 10, "{limit}");
        }
        let least = lane.by.limit().unwrap();
        assert!(least < 600 * KB, "{least}");
        let (sent, more) = drive(&mut lane, 13_000, 15_000, 800 * KB, sight);
        assert!(more.is_empty() && sent <= 2 * least + 40 * KB, "{sent}");
        // Full speed again within a few seconds.
        let (_, off) = drive(&mut lane, 15_000, 20_000, 4 * MB, sight);
        assert!(matches!(off[..], [Change::Off(_)]), "{off:?}");
        let (sent, _) = drive(&mut lane, 20_000, 21_000, 4 * MB, sight);
        assert!(sent > 7 * MB / 2);
        // A slow network: the least.
        let mut lane = Lane::default();
        drive(&mut lane, 0, 9000, 300 * KB, trouble);
        assert_eq!(lane.by.limit(), Some(LEAST));
    }

    #[test]
    fn qrd_yield_a_bad_moment_is_soon_over() {
        // The network takes next to nothing for a while; the trouble shows half a second later.
        for ms in [500, 1000, 3000, 5000] {
            let mut lane = Lane::default();
            let end = 10_000 + ms;
            let sight = |t: u64| match t {
                10_500.. if t < end + 300 => trouble(t),
                _ => FINE,
            };
            drive(&mut lane, 0, 10_000, 6 * MB, sight);
            drive(&mut lane, 10_000, end, 200 * KB, sight);
            if ms <= 3000 {
                assert!(lane.by.limit().map_or(true, |l| l >= 3 * MB / 2), "{ms}");
            }
            drive(&mut lane, end, end + 4500, 6 * MB, sight);
            assert_eq!(lane.by.limit(), None, "{ms}");
        }
    }

    #[test]
    fn qrd_yield_a_link_that_stops_now_and_then() {
        // For a second next to nothing gets through, over and over: the files go on in between.
        for (every, first, least) in [
            (5000, 0, 40),
            (5000, 700, 40),
            (7000, 0, 60),
            (8000, 900, 65),
        ] {
            let mut lane = Lane::default();
            drive(&mut lane, 0, 10_000, 6 * MB, |_| FINE);
            let (mut sent, mut good) = (0, 0);
            for i in 0..8 {
                let t = 10_000 + first + i * every;
                let bad = |x: u64| {
                    if x < t + 1300 && x >= t + 300 {
                        trouble(x)
                    } else {
                        FINE
                    }
                };
                drive(&mut lane, t, t + 1000, 50 * KB, bad);
                sent += drive(&mut lane, t + 1000, t + every, 6 * MB, bad).0;
                good += every - 1000;
            }
            assert_eq!(lane.by.again, 0, "{every}");
            let part = sent * 1000 / good * 100 / (6 * MB);
            // Two seconds of calm, and a step on the way, are the price each time. If it counted, that
            // would leave 32 to 38 %.
            assert!(part >= least, "{every} {first}: {part} %");
        }
    }

    #[test]
    fn qrd_yield_a_floor_the_network_does_not_take() {
        // A quarter of 5 MB/s is a little more than the network has now, and the picture gets nothing.
        let mut lane = Lane::default();
        drive(&mut lane, 0, 10_000, 5 * MB, |_| FINE);
        let now = 5 * MB / 4 * 83 / 100;
        drive(&mut lane, 10_000, 20_000, now, trouble);
        let limit = lane.by.limit().unwrap();
        assert!(limit < now * 3 / 4, "{limit} of {now}");
    }

    #[test]
    fn qrd_yield_shows_room_while_it_holds_back_enough() {
        let mut lane = Lane::default();
        let shows = |lane: &Lane, rate| lane.by.room(rate);
        // The first trouble may be only a bad moment.
        drive(&mut lane, 0, 5000, 2 * MB, |_| FINE);
        drive(&mut lane, 5000, 5200, 2 * MB, trouble);
        drive(&mut lane, 5200, 8000, 2 * MB, |_| FINE);
        assert!(!shows(&lane, lane.by.limit().unwrap_or(0)));
        // Trouble again: both want more than there is.
        drive(&mut lane, 8000, 11_000, 2 * MB, |_| FINE);
        drive(&mut lane, 11_000, 11_200, 2 * MB, trouble);
        assert!(!shows(&lane, lane.by.limit().unwrap()));
        drive(&mut lane, 11_200, 15_000, 2 * MB, |_| FINE);
        let limit = lane.by.limit().unwrap();
        assert!(shows(&lane, limit));
        // Not if they get less than they may, or as soon as there is trouble.
        assert!(!shows(&lane, limit / 2));
        drive(&mut lane, 15_000, 15_200, 2 * MB, trouble);
        assert!(!shows(&lane, lane.by.limit().unwrap()));
    }

    /// Nothing to send is no sign of a bad link, whatever the picture is like.
    #[test]
    fn qrd_yield_a_disk_that_stops_is_no_link_that_does() {
        for (waits, stalled) in [(true, true), (false, false)] {
            let mut lane = Lane::default();
            drive(&mut lane, 0, 5000, 2 * MB, |_| FINE);
            drive(&mut lane, 5000, 5200, 2 * MB, trouble);
            assert!(!lane.by.stalled);
            // One small block that took 700 ms, to read or to send.
            lane.turn(5300, |_| trouble(5290));
            lane.sent(5300, 1000);
            if waits {
                lane.waited(6000, 700);
            }
            lane.turn(6000, |_| trouble(5990));
            assert_eq!(lane.by.stalled, stalled);
        }
    }

    #[test]
    fn qrd_yield_shows_room_only_after_trouble() {
        let mut lane = Lane::default();
        let shows = |lane: &Lane, rate| lane.by.room(rate);
        // Never in trouble: nothing is known.
        drive(&mut lane, 0, 5000, 6 * MB, |_| FINE);
        assert!(!shows(&lane, 6 * MB));
        drive(&mut lane, 5000, 5200, 6 * MB, trouble);
        assert!(lane.by.limit().is_some() && !shows(&lane, 13 * MB));
        drive(&mut lane, 5200, 12_000, 9 * MB, |_| FINE);
        assert!(lane.by.limit().is_none());
        assert!(shows(&lane, 13 * MB));
        // Not much faster than what was too much, or in trouble again.
        assert!(!shows(&lane, 9 * MB));
        drive(&mut lane, 12_000, 12_200, 9 * MB, trouble);
        assert!(!shows(&lane, 13 * MB));
        // That the picture is gone shows nothing.
        drive(&mut lane, 12_200, 12_500, 9 * MB, |_| None);
        assert!(lane.by.limit().is_none() && !shows(&lane, 13 * MB));
    }

    #[test]
    fn qrd_yield_in_each_others_way() {
        // Whenever the files take more than 5 MB/s, the picture suffers.
        let mut y = Yield::default();
        let (mut bad, mut sum) = (0, 0);
        for t in (0..120_000).step_by(LOOK as usize) {
            let rate = y.limit().map_or(6 * MB, |l| l.min(6 * MB));
            let sight = if rate > 5 * MB { trouble(t) } else { FINE };
            y.step(t, sight, rate, Some(rate));
            bad += (rate > 5 * MB) as u64 * LOOK;
            sum += rate * LOOK / 1000;
        }
        // It has its peace nearly always, and the files most of the rest.
        assert!(bad < 6000, "{bad}");
        assert!(sum > 120 * 7 * MB / 2, "{}", sum / MB);
    }

    #[test]
    fn qrd_yield_jitter() {
        let mut y = Yield::default();
        // One bad moment: a step, not a fall, whatever else is still on its way in that second.
        assert_eq!(
            y.step(1000, trouble(990), 2 * MB, None),
            Some(Change::On(MB))
        );
        for t in (1100..2000).step_by(100) {
            assert_eq!(y.step(t, trouble(t - 10), 2 * MB, None), None);
        }
        assert_eq!(y.limit(), Some(MB));
        // The same trouble is not answered twice.
        for t in (2000..3900).step_by(100) {
            assert_eq!(y.step(t, trouble(1890), MB, None), None);
        }
        assert_eq!(y.limit(), Some(MB));
        let off = (3900..11_000)
            .step_by(100)
            .find(|t| y.step(*t, FINE, MB, None).is_some());
        assert!(matches!(off, Some(3900..=10_000)), "{off:?}");
    }

    #[test]
    fn qrd_yield_picture_ends_or_comes_later() {
        let mut lane = Lane::default();
        // The file is first; the picture comes at 3 s and is in trouble at once; at 6 s it ends.
        let sight = |t: u64| match t {
            0..=2999 => None,
            3000..=5999 => trouble(t),
            _ => None,
        };
        assert_eq!(drive(&mut lane, 0, 3000, MB, sight).1, []);
        let (_, on) = drive(&mut lane, 3000, 6000, MB, sight);
        assert!(matches!(on[..], [Change::On(_)]));
        let (_, off) = drive(&mut lane, 6000, 6000 + LOOK + 2, MB, sight);
        assert_eq!(off, [Change::Off("no picture")]);
        assert_eq!(lane.turn(6500, |_| None).0, Turn::Send(BLOCK));
    }

    #[test]
    fn qrd_yield_connections_share_and_controllers_do_not() {
        let new = |id, key: &str| Pass::new(id, Some(key.as_bytes().to_vec()));
        let (a, b) = (new(101, "test-a"), new(102, "test-a"));
        let other = new(103, "test-b");
        // Two that nobody vouches for have nothing in common.
        let (x, y) = (Pass::new(105, None), Pass::new(106, None));
        assert!(!Arc::ptr_eq(&x.shared, &y.shared));
        assert!(Arc::ptr_eq(&a.shared, &b.shared));
        assert!(!Arc::ptr_eq(&a.shared, &other.shared));
        a.shared.lane.lock().unwrap().by.limit = Some(LEAST);
        assert_eq!(other.turn(Vec::new), Turn::Send(BLOCK));
        a.shared.lane.lock().unwrap().looked = Some(a.now() + 60_000);
        assert_eq!(b.turn(Vec::new), Turn::Send(SMALL as usize));
        b.sent(BLOCK);
        assert!(matches!(a.turn(Vec::new), Turn::Wait(_)));
        assert!(b.keep_for().is_some_and(|d| d.as_millis() <= KEPT as u128));
        drop((a, b));
        assert_eq!(new(104, "test-a").turn(Vec::new), Turn::Send(BLOCK));
    }

    #[test]
    fn qrd_yield_two_connections_take_no_more_than_one() {
        let mut lane = Lane::default();
        lane.by.limit = Some(MB);
        lane.by.top = 100 * MB;
        lane.looked = Some(60_000);
        lane.next = 1_000_000;
        let mut sent = 0;
        for t in 1000..11_000 {
            for _ in 0..2 {
                // Never to be looked at.
                if let (Turn::Send(n), _) = lane.turn(t, |_| None) {
                    lane.sent(t, n);
                    sent += n as u64;
                }
            }
        }
        assert!(sent <= 10 * MB + MB / 10 && sent > 9 * MB, "{sent}");
    }
}
