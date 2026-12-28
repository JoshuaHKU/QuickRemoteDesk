//! When to start the Mac's screen capture again after it failed, and what viewers are told.
//!
//! The system can end a capture at any time: the display went away, the capture service restarted,
//! or the permission was taken away. The picture comes back by itself, but every new try waits
//! longer.
//!
//! Only "Stop sharing" in the menu bar is different: it ends all connections (`server::new`), and
//! those who were there are taken off the service at once (`qrd_drop_ended`), so nothing starts
//! again for them. Whoever connects after that sees the screen, also while an old connection is
//! still closing.
//!
//! And a capture can run without delivering a first picture. Then it is replaced, also less and
//! less often: a display that sleeps has nothing to show however often we ask.
//!
//! Neither wait is for somebody who has just joined or asks to refresh: then the next try comes at
//! once, though never less than `AT_LEAST` after the last one.

use super::video_service::OPTION_REFRESH;
use super::*;
use scrap::sck::StopReason;
use std::{
    collections::HashSet,
    time::{Duration, Instant, SystemTime},
};

const LONGEST: Duration = Duration::from_secs(30);
/// A capture that ran this long was fine, so its end starts a new count.
const FINE: Duration = Duration::from_secs(10);

/// Between two tries, however much somebody asks.
const AT_LEAST: Duration = Duration::from_secs(2);
/// Viewers without a picture for so long are told that we are trying.
const TELL_AFTER: Duration = Duration::from_secs(3);

/// Longer than `qrd_stop_guard` takes.
const UNDECIDED: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Health {
    stops: u32,
    not_before: Option<Instant>,
    last_try: Option<Instant>,
    /// Who was there at the last try.
    seen: HashSet<i32>,
    /// Captures in a row without a first picture.
    empty: u32,
    told: HashSet<i32>,
    told_paused: HashSet<i32>,
}

/// 1, 2, 4 ... seconds, up to `LONGEST`.
fn doubled(n: u32) -> Duration {
    LONGEST.min(Duration::from_secs(1u64 << n.min(5)))
}

impl Health {
    /// The system ended a capture that had run for `ran`. The first time the next one may start
    /// at once.
    pub fn stopped(&mut self, ran: Duration, now: Instant) {
        if ran >= FINE {
            self.stops = 0;
        }
        self.not_before = (self.stops > 0).then(|| now + doubled(self.stops - 1));
        self.stops = self.stops.saturating_add(1);
    }

    /// Whether the next capture still has to wait. `viewers` are there now; `asked`: one of them
    /// wants a refresh.
    pub fn waits(&mut self, viewers: &HashSet<i32>, asked: bool, now: Instant) -> bool {
        let rested = self.last_try.map_or(now, |t| t + AT_LEAST);
        if !self.seen.is_empty() && self.seen.is_disjoint(viewers) {
            // They all went: what they went through is nothing to those who are here now.
            self.stops = 0;
            self.empty = 0;
            self.seen.clear();
            self.not_before = self.not_before.map(|t| t.min(rested));
        }
        let hurry = asked || self.newcomer(viewers);
        self.not_before
            .map_or(false, |t| now < if hurry { t.min(rested) } else { t })
    }

    /// Whether somebody came since the last try.
    pub fn newcomer(&self, viewers: &HashSet<i32>) -> bool {
        !viewers.is_subset(&self.seen)
    }

    fn tries(&mut self, viewers: HashSet<i32>, now: Instant) {
        self.seen = viewers;
        self.last_try = Some(now);
    }

    /// Whether to give up on a capture that has brought nothing for `waited`. `hurry`: somebody
    /// came or asked since it started.
    pub fn overdue(&self, waited: Duration, asleep: bool, hurry: bool) -> bool {
        !asleep && (waited >= doubled(self.empty) || hurry && waited >= AT_LEAST)
    }

    pub fn no_first_picture(&mut self) {
        self.empty = self.empty.saturating_add(1);
    }

    pub fn first_picture(&mut self) {
        self.empty = 0;
        self.told.clear();
        self.told_paused.clear();
    }
}

lazy_static::lazy_static! {
    static ref HEALTH: Mutex<HashMap<usize, Health>> = Default::default();
}

/// Of display `idx`.
pub fn with<T>(idx: usize, f: impl FnOnce(&mut Health) -> T) -> T {
    f(HEALTH.lock().unwrap().entry(idx).or_default())
}

/// Nobody watches any more.
pub fn forget(idx: usize) {
    HEALTH.lock().unwrap().remove(&idx);
}

/// Why a capture ended, which began as `why`. The stopped sample may come before the error that
/// says why, and finding out whether a person did it takes a moment.
pub fn why_stopped(mut why: StopReason, now: impl Fn() -> Option<StopReason>) -> StopReason {
    if why == StopReason::System {
        std::thread::sleep(Duration::from_millis(200));
        why = now().unwrap_or(why);
    }
    let since = Instant::now();
    while why == StopReason::Undecided && since.elapsed() < UNDECIDED {
        std::thread::sleep(Duration::from_millis(50));
        why = now().unwrap_or(why);
    }
    why
}

/// Hold the next capture back as long as it has to wait, or until nobody watches.
pub fn wait(sp: &GenericService, idx: usize) {
    let since = Instant::now();
    while sp.ok() {
        let (viewers, now) = (sp.subscriber_ids(), Instant::now());
        let asked = sp.is_option_true(OPTION_REFRESH);
        if !with(idx, |h| h.waits(&viewers, asked, now)) {
            with(idx, |h| h.tries(viewers, now));
            return;
        }
        tell_paused(sp, idx, since.elapsed());
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// After a failure: tell each viewer once if the cause is the permission.
pub fn tell(sp: &GenericService, idx: usize, why: Option<StopReason>) {
    if why != Some(StopReason::NoPermission) && permitted() {
        return;
    }
    let msg = notice(NO_SCREEN_PERMISSION);
    let n = with(idx, |h| sp.send_once_per_conn(msg, &mut h.told));
    if n > 0 {
        log::error!("no permission to record the screen; told {n} viewer(s)");
    }
}

/// There has been no picture for `since`: tell each viewer once that we are trying.
pub fn tell_paused(sp: &GenericService, idx: usize, since: Duration) {
    if since < TELL_AFTER {
        return;
    }
    let viewers = sp.subscriber_ids();
    // Who knows about the permission knows more than this.
    if with(idx, |h| {
        viewers
            .iter()
            .all(|id| h.told_paused.contains(id) || h.told.contains(id))
    }) || !permitted()
    {
        return;
    }
    let n = with(idx, |h| {
        sp.send_once_per_conn(notice(SCREEN_PAUSED), &mut h.told_paused)
    });
    if n > 0 {
        log::info!("no picture for {since:?}; told {n} viewer(s)");
    }
}

/// The screen went to sleep and woke up while a capture was running. That should bring a picture;
/// if none has come `WOKEN` later, the stream may have died without a word.
///
/// 采集期间屏幕睡眠后又醒来，这时应该有新画面；过了 `WOKEN` 还没有，流可能已经悄悄失效。
#[derive(Default)]
pub struct WakeWatch {
    looked: Option<(Instant, SystemTime)>,
    /// When it was last seen asleep, and awake after that.
    slept: Option<Instant>,
    woke: Option<Instant>,
}

const WOKEN: Duration = Duration::from_secs(5);

impl WakeWatch {
    /// Whether to replace the capture, once after each sleep. To be asked often while no picture
    /// comes; `asleep` is only asked now and then.
    pub fn overdue(
        &mut self,
        asleep: impl FnOnce() -> bool,
        last_picture: Instant,
        now: Instant,
        wall: SystemTime,
    ) -> bool {
        const LOOK: Duration = Duration::from_millis(500);
        if let Some((t, w)) = self.looked {
            let ran = now.saturating_duration_since(t);
            if ran < LOOK {
                return false;
            }
            // `Instant` stands still while the whole Mac sleeps, and we may never see the display
            // asleep then.
            // 整机睡眠时 `Instant` 停走，那时可能根本没机会看到显示器睡着。
            if wall.duration_since(w).unwrap_or_default() > ran + Duration::from_secs(2) {
                self.slept = Some(t);
                self.woke = None;
            }
        }
        self.looked = Some((now, wall));
        if asleep() {
            self.slept = Some(now);
            self.woke = None;
            return false;
        }
        let Some(slept) = self.slept else {
            return false;
        };
        let late = now.saturating_duration_since(*self.woke.get_or_insert(now)) >= WOKEN;
        if late || last_picture > slept {
            self.slept = None;
            self.woke = None;
        }
        late && last_picture <= slept
    }
}

fn permitted() -> bool {
    !scrap::sck::denied() && crate::platform::macos::is_can_screen_recording(false)
}

fn notice(text: &str) -> Message {
    let mut mb = MessageBox::new();
    mb.msgtype = "custom-nocancel-nook-hasclose".to_owned();
    mb.title = "Screen Recording".to_owned();
    mb.text = text.to_owned();
    let mut msg = Message::new();
    msg.set_message_box(mb);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn qrd_a_stopped_capture_comes_back_ever_more_slowly() {
        let none = HashSet::new();
        let mut now = Instant::now();
        let mut h = Health::default();
        let mut waits = vec![];
        for _ in 0..8 {
            h.stopped(5 * S, now);
            let mut n = 0;
            while h.waits(&none, false, now + n * S) {
                n += 1;
            }
            waits.push(n);
            now += n * S;
        }
        assert_eq!(waits, [0, 1, 2, 4, 8, 16, 30, 30]);
        // After running well for a while it starts over.
        h.stopped(30 * S, now);
        assert!(!h.waits(&none, false, now));
    }

    #[test]
    fn qrd_a_capture_without_a_first_picture_is_replaced_but_not_all_the_time() {
        let mut h = Health::default();
        assert!(!h.overdue(S / 2, false, false));
        assert!(h.overdue(S, false, false));
        // Asleep: nothing to wait for, and nothing to gain.
        assert!(!h.overdue(100 * S, true, true));
        // An hour without any picture.
        let (mut t, mut restarts) = (Duration::ZERO, 0);
        while t < 3600 * S {
            let mut w = Duration::ZERO;
            while !h.overdue(w, false, false) {
                w += S;
            }
            h.no_first_picture();
            t += w;
            restarts += 1;
        }
        assert!(restarts < 130, "{restarts}");
        h.first_picture();
        assert!(h.overdue(S, false, false));
    }

    fn stopped_often(now: Instant) -> Health {
        let mut h = Health::default();
        for _ in 0..8 {
            h.stopped(S, now);
        }
        h.tries([1].into(), now);
        h
    }

    #[test]
    fn qrd_who_joins_or_refreshes_does_not_wait_half_a_minute() {
        let t0 = Instant::now();
        let mut h = stopped_often(t0);
        let (old, both) = ([1].into(), [1, 2].into());
        assert!(h.waits(&old, false, t0 + 29 * S));
        assert!(h.waits(&both, true, t0 + S), "at least two seconds");
        assert!(!h.waits(&both, false, t0 + 2 * S));
        assert!(!h.waits(&old, true, t0 + 2 * S));
        // That try failed as well: nobody new, so the long wait again.
        h.tries([1, 2].into(), t0 + 2 * S);
        h.stopped(S, t0 + 3 * S);
        assert!(h.waits(&both, false, t0 + 32 * S));
        assert!(!h.waits(&both, false, t0 + 33 * S));
        // Asking all the time gives a try every two seconds.
        let mut tries = 0;
        let mut now = t0 + 40 * S;
        for _ in 0..600 {
            now += S / 10;
            if !h.waits(&both, true, now) {
                h.tries([1, 2].into(), now);
                h.stopped(S / 10, now);
                tries += 1;
            }
        }
        assert!((28..=31).contains(&tries), "{tries}");
    }

    /// Looks every 100 ms from 0 to `until`; when it wants a new capture.
    fn rebuilds(until: u64, asleep: impl Fn(u64) -> bool, pictures: &[u64]) -> Vec<u64> {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        let ms = Duration::from_millis;
        let mut w = WakeWatch::default();
        (0..until)
            .step_by(100)
            .filter(|t| {
                let last = pictures.iter().rfind(|p| *p <= t).unwrap_or(&0);
                w.overdue(|| asleep(*t), t0 + ms(*last), t0 + ms(*t), w0 + ms(*t))
            })
            .collect()
    }

    #[test]
    fn qrd_a_capture_that_stays_silent_after_waking_is_replaced_once() {
        let slept = |t: u64| (10_000..20_000).contains(&t);
        // Never asleep, and a screen that stands still: nothing to do.
        assert!(rebuilds(3_600_000, |_| false, &[]).is_empty());
        let got = rebuilds(600_000, slept, &[]);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!((25_000..=25_600).contains(&got[0]), "{got:?}");
        // A picture came, while it woke up or a little later. Then it may stand still.
        for p in [19_950, 20_100, 24_000] {
            assert!(rebuilds(600_000, slept, &[p]).is_empty(), "{p}");
        }
        // One from before does not count, and it may stay asleep.
        assert_eq!(rebuilds(600_000, slept, &[9_000]).len(), 1);
        assert!(rebuilds(600_000, |t| t >= 10_000, &[]).is_empty());
        // Again after the next sleep.
        let twice = |t: u64| t % 100_000 < 1_000;
        assert_eq!(rebuilds(200_000, twice, &[]).len(), 2);
    }

    #[test]
    fn qrd_a_capture_that_slept_with_the_mac_is_watched_too() {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        let mut w = WakeWatch::default();
        assert!(!w.overdue(|| false, t0, t0, w0));
        // An hour passed, of which the Mac ran one second.
        let gap = 3600 * S;
        assert!(!w.overdue(|| false, t0, t0 + S, w0 + gap));
        assert!(!w.overdue(|| false, t0, t0 + 5 * S, w0 + gap + 4 * S));
        assert!(w.overdue(|| false, t0, t0 + 6 * S, w0 + gap + 5 * S));
        assert!(!w.overdue(|| false, t0, t0 + 20 * S, w0 + gap + 19 * S));
    }

    #[test]
    fn qrd_the_reason_is_waited_for() {
        use std::cell::RefCell;
        let run = |answers: &[StopReason]| {
            let left = RefCell::new(answers.iter().copied());
            why_stopped(StopReason::System, || left.borrow_mut().next())
        };
        let (wait, user, system) = (StopReason::Undecided, StopReason::User, StopReason::System);
        assert_eq!(run(&[system]), system);
        assert_eq!(run(&[user]), user);
        assert_eq!(run(&[wait, wait, user]), user);
        assert_eq!(run(&[wait, wait, system]), system);
    }

    #[test]
    fn qrd_new_viewers_do_not_inherit_the_waiting() {
        let t0 = Instant::now();
        let mut h = stopped_often(t0);
        h.empty = 5;
        assert!(!h.waits(&[2].into(), false, t0 + 2 * S));
        h.tries([2].into(), t0 + 2 * S);
        assert!(h.overdue(S, false, false));
        h.stopped(S, t0 + 3 * S);
        assert!(!h.waits(&[2].into(), false, t0 + 3 * S));
    }

    #[test]
    fn qrd_a_newcomer_has_an_empty_capture_replaced_sooner() {
        let mut h = Health::default();
        h.empty = 5;
        h.tries([1].into(), Instant::now());
        assert!(!h.newcomer(&[1].into()) && h.newcomer(&[1, 2].into()));
        assert!(!h.overdue(29 * S, false, false));
        assert!(!h.overdue(S, false, true) && h.overdue(2 * S, false, true));
    }
}
