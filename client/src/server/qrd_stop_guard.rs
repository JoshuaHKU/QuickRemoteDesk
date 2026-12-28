//! Did somebody at this Mac really choose "Stop sharing"?
//!
//! If so, all remote connections end (doc 45, section 6), and the controllers do not come back by
//! themselves. The system has a code of its own for it, but we cannot rule out that it sends the
//! same one when the screen gets locked, the screen saver starts, another user takes the console,
//! the Mac wakes up or a display changes. A Mac that nobody looks after must not be cut off by
//! that. So the code only counts if a person can have clicked just now: nothing of the kind is
//! going on or was in the last `QUIET`, nor follows within `AFTER`. What cannot be found out
//! counts against it. Whoever really clicked at such a moment has to click again.
//!
//! 只有确实可能有人刚点了“停止共享”，才断开所有连接。锁屏、屏保、切换用户、唤醒、显示器变化时，
//! 系统是否也报同一个错误码无法排除，所以这些情况之中、刚过去的 `QUIET` 之内和随后的 `AFTER`
//! 之内都按系统故障处理；取不到状态也一样。真有人恰好在这时点了，再点一次即可。

use super::*;
use core_foundation::{
    base::TCFType,
    boolean::CFBoolean,
    dictionary::{CFDictionary, CFDictionaryRef},
    string::{CFString, CFStringRef},
};
use std::{
    os::raw::c_void,
    sync::Once,
    time::{Duration, Instant, SystemTime},
};

/// After a change.
const QUIET: Duration = Duration::from_secs(5);
/// The system may end the capture first and lock the screen then.
const AFTER: Duration = Duration::from_millis(1500);
/// How often the state is looked at.
const TICK: Duration = Duration::from_millis(500);
/// Somebody touched keyboard or mouse so recently. No screen saver runs then, unless we were told
/// that one does.
const INPUT: Duration = Duration::from_secs(10);

/// `None`: cannot be found out.
#[derive(Clone, Debug, PartialEq, Default)]
struct State {
    asleep: Option<bool>,
    locked: Option<bool>,
    saver: Option<bool>,
    /// Our session is the one at the console, and somebody is logged in there.
    console: Option<bool>,
    /// Number, position and size.
    displays: Option<Vec<(u32, [i32; 4])>>,
}

/// One look at the system.
struct Look {
    state: State,
    /// Since the system last told of a display change.
    display_change: Option<Duration>,
    /// Stands still while the Mac sleeps.
    at: Instant,
    /// Does not.
    wall: SystemTime,
}

/// What was seen last, and when something last changed.
#[derive(Default)]
struct Watch {
    last: Option<Look>,
    /// Also when we began to look: what was before is not known.
    changed: Option<(Instant, &'static str)>,
}

impl Watch {
    /// Notes a look, and the reason if it differs from the one before. Time that passed without looks
    /// counts as a change too: nobody knows what happened in it.
    fn see(&mut self, new: Look) {
        let at = new.at;
        let what = match &self.last {
            None => Some("the start"),
            Some(old) => {
                let ran = at.saturating_duration_since(old.at);
                let passed = new.wall.duration_since(old.wall).unwrap_or_default();
                let (a, b) = (&old.state, &new.state);
                if passed > ran + Duration::from_secs(2) {
                    Some("waking up")
                } else if ran > QUIET {
                    Some("a gap")
                } else if a.asleep != b.asleep {
                    Some("display sleep")
                } else if a.locked != b.locked {
                    Some("the lock")
                } else if (a.saver == Some(true)) != (b.saver == Some(true)) {
                    Some("the screen saver")
                } else if a.console != b.console {
                    Some("the console user")
                } else if a.displays != b.displays {
                    Some("the displays")
                } else {
                    None
                }
            }
        };
        if let Some(what) = what {
            self.changed = Some((at, what));
        }
        if let Some(t) = new.display_change.and_then(|d| at.checked_sub(d)) {
            if self.changed.map_or(true, |(c, _)| t > c) {
                self.changed = Some((t, "the displays"));
            }
        }
        self.last = Some(new);
    }

    /// Whether a person can have clicked, or why not.
    fn verdict(&self) -> Result<(), &'static str> {
        let Some(Look { state: s, at, .. }) = &self.last else {
            return Err("nothing known");
        };
        if s.asleep == Some(true) {
            return Err("the display sleeps");
        }
        if s.locked == Some(true) {
            return Err("the screen is locked");
        }
        if s.saver == Some(true) {
            return Err("the screen saver runs");
        }
        if s.console == Some(false) {
            return Err("this session is not at the console");
        }
        if [s.asleep, s.locked, s.saver, s.console].contains(&None) || s.displays.is_none() {
            return Err("not everything is known");
        }
        match self.changed {
            Some((t, _)) if at.saturating_duration_since(t) >= QUIET => Ok(()),
            _ => Err("something has just changed"),
        }
    }

    /// For the log.
    fn describe(&self) -> String {
        let Some(Look { state: s, at, .. }) = &self.last else {
            return "nothing known".to_owned();
        };
        let yes = |v: Option<bool>| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let changed = self.changed.map_or("never".to_owned(), |(t, what)| {
            let ago = at.saturating_duration_since(t).as_secs_f32();
            format!("{ago:.1} s ago ({what})")
        });
        format!(
            "asleep {}, locked {}, screen saver {}, at the console {}, {} display(s), last change {changed}",
            yes(s.asleep),
            yes(s.locked),
            yes(s.saver),
            yes(s.console),
            s.displays
                .as_ref()
                .map_or("unknown".to_owned(), |d| d.len().to_string()),
        )
    }
}

lazy_static::lazy_static! {
    static ref WATCH: Mutex<Watch> = Default::default();
}

/// Since when the screen saver runs, as told by the system.
static SAVER: Mutex<Option<Instant>> = Mutex::new(None);
/// The movement that a saver starts with (a hot corner) is no sign of its end.
const STARTING: Duration = Duration::from_secs(2);

/// Whether the screen saver is over although nobody told us: the screen is not locked, and
/// somebody has touched keyboard or mouse since it began (`ran` ago, `idle` seconds without input).
///
/// 屏保是否其实已经结束而我们没收到通知：没有锁屏，并且屏保开始（`ran` 之前）以后有人动过键盘或鼠标
/// （`idle` 秒没有输入）。
fn saver_is_over(ran: Duration, locked: Option<bool>, idle: f64) -> bool {
    locked == Some(false) && idle >= 0.0 && ran.as_secs_f64() > idle + STARTING.as_secs_f64()
}

/// Begin to look, and decide from now on.
pub fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // The notifications only come through the event loop of the main thread.
        // SAFETY: a constant queue of the system, no context, and a function that needs none.
        unsafe { dispatch_async_f(&_dispatch_main_q, std::ptr::null(), observe) };
        let looks = std::thread::Builder::new()
            .name("stop-guard".into())
            .spawn(|| loop {
                let new = look();
                WATCH.lock().unwrap().see(new);
                std::thread::sleep(TICK);
            });
        if let Err(e) = looks {
            // Then nothing is known, and nobody is cut off.
            log::error!("cannot watch the state of the screen: {e}");
        }
        scrap::sck::judge_user_stop(stopped);
    });
}

/// The system says that somebody stopped a stream of ours: end all connections if that is true.
fn stopped() -> bool {
    let by_hand = judge(&WATCH, look, || std::thread::sleep(AFTER));
    if by_hand {
        // Picture and sound may end together.
        lazy_static::lazy_static! {
            static ref LAST: Mutex<Option<Instant>> = Default::default();
        }
        let mut last = LAST.lock().unwrap();
        if last.map_or(true, |t| t.elapsed() > Duration::from_secs(1)) {
            let n = qrd_close_stopped_locally();
            log::info!("sharing was stopped at this Mac, closed {n} connection(s)");
        }
        *last = Some(Instant::now());
    }
    by_hand
}

/// Asks twice, `wait` apart: the system may report the end of a capture just before the lock or the
/// display change that caused it. Any doubt means no, and the connections stay.
///
/// 前后问两次，中间隔 `wait`：系统可能先报告采集结束，随后才锁屏或变更显示器。有任何疑问都判“否”，连接保留。
fn judge(watch: &Mutex<Watch>, look: impl Fn() -> Look, wait: impl FnOnce()) -> bool {
    let ask = || {
        let new = look();
        let mut w = watch.lock().unwrap();
        w.see(new);
        (w.verdict(), w.describe())
    };
    let (mut verdict, mut state) = ask();
    if verdict.is_ok() {
        wait();
        (verdict, state) = ask();
    }
    let action = match verdict {
        Ok(()) => "by a person, ending all connections".to_owned(),
        Err(why) => format!("not taken for a person ({why}), going on"),
    };
    log::warn!("the system reports \"stopped by the user\" (-3817): {state}: {action}");
    verdict.is_ok()
}

/// The state of the system now. What cannot be found out stays `None`.
fn look() -> Look {
    let (locked, console) = session();
    // SAFETY: plain questions without pointers.
    let idle = unsafe { CGEventSourceSecondsSinceLastEventType(COMBINED_SESSION, ANY_INPUT) };
    let mut since = SAVER.lock().unwrap();
    if let Some(t) = *since {
        // Only what was done at this Mac, not by a controller.
        // SAFETY: as above.
        let idle = unsafe { CGEventSourceSecondsSinceLastEventType(HARDWARE, ANY_INPUT) };
        if saver_is_over(t.elapsed(), locked, idle) {
            log::warn!("the end of the screen saver was not reported");
            *since = None;
        }
    }
    let saver = if since.is_some() {
        Some(true)
    } else {
        (idle >= 0.0 && idle < INPUT.as_secs_f64()).then_some(false)
    };
    drop(since);
    // SAFETY: as above.
    let told = unsafe { fr_vd_last_reconfig_ms() };
    let wall = SystemTime::now();
    let ms = wall
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64() * 1000.0);
    Look {
        state: State {
            asleep: Some(scrap::quartz::Display::primary().is_asleep()),
            locked,
            saver,
            console,
            displays: displays(),
        },
        display_change: (told > 0.0 && ms >= told)
            .then(|| Duration::from_millis((ms - told) as u64)),
        at: Instant::now(),
        wall,
    }
}

fn displays() -> Option<Vec<(u32, [i32; 4])>> {
    let list = scrap::quartz::Display::online().ok()?;
    let one = |d: scrap::quartz::Display| {
        let b = d.bounds();
        let numbers = [b.origin.x, b.origin.y, b.size.width, b.size.height];
        (d.id(), numbers.map(|v| v as i32))
    };
    Some(list.into_iter().map(one).collect())
}

/// Whether the screen is locked, and whether our session is at the console with somebody logged in.
pub(super) fn session() -> (Option<bool>, Option<bool>) {
    // SAFETY: returns null or a dictionary that is ours to release.
    let dict = unsafe {
        let d = CGSessionCopyCurrentDictionary();
        if d.is_null() {
            return (None, None);
        }
        CFDictionary::<CFString, core_foundation::base::CFType>::wrap_under_create_rule(d)
    };
    let flag = |key: &'static str| {
        dict.find(&CFString::from_static_string(key))
            .and_then(|v| v.downcast::<CFBoolean>())
            .map(bool::from)
    };
    from_session(
        flag("CGSSessionScreenIsLocked"),
        flag("kCGSSessionOnConsoleKey"),
        flag("kCGSessionLoginDoneKey"),
    )
}

/// The key of the lock is only there while the screen is locked.
fn from_session(
    locked: Option<bool>,
    console: Option<bool>,
    login_done: Option<bool>,
) -> (Option<bool>, Option<bool>) {
    let at_console = match (console, login_done) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    };
    // Without the others the dictionary does not say anything.
    let locked = locked.or(console.map(|_| false));
    (locked, at_console)
}

/// On the main thread.
extern "C" fn observe(_: *const c_void) {
    for name in [
        "com.apple.screensaver.didstart",
        "com.apple.screensaver.didstop",
    ] {
        // SAFETY: the centre lives as long as the process, and so does the observer: it is only a
        // number that is never followed. The centre keeps the name itself.
        unsafe {
            CFNotificationCenterAddObserver(
                CFNotificationCenterGetDistributedCenter(),
                1 as *const c_void,
                on_saver,
                CFString::from_static_string(name).as_concrete_TypeRef(),
                std::ptr::null(),
                DELIVER_IMMEDIATELY,
            );
        }
    }
}

extern "C" fn on_saver(
    _: *const c_void,
    _: *const c_void,
    name: CFStringRef,
    _: *const c_void,
    _: CFDictionaryRef,
) {
    if name.is_null() {
        return;
    }
    // SAFETY: not null, and valid during the call.
    let name = unsafe { CFString::wrap_under_get_rule(name) }.to_string();
    let runs = name.ends_with("didstart");
    log::info!(
        "the screen saver {}",
        if runs { "started" } else { "stopped" }
    );
    *SAVER.lock().unwrap() = runs.then(Instant::now);
}

/// `kCGEventSourceStateCombinedSessionState`, `kCGEventSourceStateHIDSystemState`,
/// `kCGAnyInputEventType`, `CFNotificationSuspensionBehaviorDeliverImmediately`.
const COMBINED_SESSION: i32 = 0;
const HARDWARE: i32 = 1;
const ANY_INPUT: u32 = !0;
const DELIVER_IMMEDIATELY: isize = 4;

type OnNotification =
    extern "C" fn(*const c_void, *const c_void, CFStringRef, *const c_void, CFDictionaryRef);

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(
        queue: *const c_void,
        context: *const c_void,
        f: extern "C" fn(*const c_void),
    );
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    fn CGEventSourceSecondsSinceLastEventType(state: i32, kind: u32) -> f64;
    fn CFNotificationCenterGetDistributedCenter() -> *const c_void;
    fn CFNotificationCenterAddObserver(
        center: *const c_void,
        observer: *const c_void,
        callback: OnNotification,
        name: CFStringRef,
        object: *const c_void,
        suspended: isize,
    );
    /// In macos_vdisplay.m: milliseconds since 1970, 0 for never.
    fn fr_vd_last_reconfig_ms() -> f64;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const S: Duration = Duration::from_secs(1);

    fn at_work() -> State {
        State {
            asleep: Some(false),
            locked: Some(false),
            saver: Some(false),
            console: Some(true),
            displays: Some(vec![(1, [0, 0, 1920, 1080])]),
        }
    }

    /// `before` for a minute, then `now` for `since`, then the report, and `after` a moment later.
    fn ends_all(before: &State, now: &State, since: Duration, after: &State) -> bool {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        let see = |state: &State, t: Duration| Look {
            state: state.clone(),
            display_change: None,
            at: t0 + t,
            wall: w0 + t,
        };
        let watch = Mutex::new(Watch::default());
        let end = 60 * S + since;
        let mut t = Duration::ZERO;
        while t < end {
            let state = if t < 60 * S { before } else { now };
            watch.lock().unwrap().see(see(state, t));
            t += TICK;
        }
        let waited = Cell::new(false);
        let look = || {
            if waited.get() {
                see(after, end + AFTER)
            } else {
                see(now, end)
            }
        };
        judge(&watch, look, || waited.set(true))
    }

    fn all_the_time(s: &State) -> bool {
        ends_all(s, s, 10 * S, s)
    }

    fn others() -> Vec<State> {
        let with = |f: fn(&mut State)| {
            let mut s = at_work();
            f(&mut s);
            s
        };
        vec![
            with(|s| s.asleep = Some(true)),
            with(|s| s.locked = Some(true)),
            with(|s| s.saver = Some(true)),
            with(|s| s.console = Some(false)),
        ]
    }

    #[test]
    fn qrd_a_person_at_work_ends_all_connections() {
        assert!(all_the_time(&at_work()));
    }

    #[test]
    fn qrd_nobody_clicks_on_a_locked_or_sleeping_screen() {
        for s in others() {
            assert!(!all_the_time(&s), "{s:?}");
        }
    }

    #[test]
    fn qrd_what_is_not_known_ends_nothing() {
        for i in 0..5 {
            let mut s = at_work();
            match i {
                0 => s.asleep = None,
                1 => s.locked = None,
                2 => s.saver = None,
                3 => s.console = None,
                _ => s.displays = None,
            }
            assert!(!all_the_time(&s), "{s:?}");
        }
        assert!(Watch::default().verdict().is_err());
    }

    #[test]
    fn qrd_a_change_just_before_or_after_ends_nothing() {
        let work = at_work();
        let mut changed = others();
        for d in [
            vec![(1, [0, 0, 1280, 720])],
            vec![(1, [0, 0, 1920, 1080]), (2, [1920, 0, 1920, 1080])],
        ] {
            changed.push(State {
                displays: Some(d),
                ..at_work()
            });
        }
        for s in &changed {
            // Back at work for a while.
            assert!(!ends_all(s, &work, S, &work), "{s:?}");
            assert!(!ends_all(s, &work, 4 * S, &work), "{s:?}");
            assert!(ends_all(s, &work, 6 * S, &work), "{s:?}");
            // The report came first.
            assert!(!ends_all(&work, &work, 10 * S, s), "{s:?}");
        }
        // Nobody touching the Mac for a while is no change by itself.
        let idle = State {
            saver: None,
            ..at_work()
        };
        assert!(ends_all(&idle, &work, S, &work));
    }

    #[test]
    fn qrd_waking_up_and_what_was_missed_end_nothing() {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        // Seconds that the Mac ran, and that passed.
        let see = |ran: u64, passed: u64, told: Option<Duration>| Look {
            state: at_work(),
            display_change: told,
            at: t0 + ran as u32 * S,
            wall: w0 + passed as u32 * S,
        };
        let mut w = Watch::default();
        w.see(see(0, 0, None));
        assert!(w.verdict().is_err(), "nothing known of the time before");
        for n in 1..=5 {
            w.see(see(n, n, None));
        }
        assert!(w.verdict().is_ok());
        // Asleep for an hour, and no other look in between.
        w.see(see(6, 3606, None));
        assert!(w.verdict().is_err());
        for n in 7..=11 {
            w.see(see(n, 3600 + n, None));
        }
        assert!(w.verdict().is_ok());
        // A display change that was over before the next look, but the system told of it.
        w.see(see(12, 3612, Some(S / 2)));
        assert!(w.verdict().is_err());
        w.see(see(16, 3616, Some(9 * S / 2)));
        assert!(w.verdict().is_err());
        w.see(see(17, 3617, Some(11 * S / 2)));
        assert!(w.verdict().is_ok());
        // Not looked for a while.
        w.see(see(30, 3630, None));
        assert!(w.verdict().is_err());
    }

    #[test]
    fn qrd_a_screen_saver_whose_end_was_missed_does_not_last_for_ever() {
        let minute = 60 * S;
        assert!(saver_is_over(minute, Some(false), 1.0));
        // Nobody touched anything since it began, or only just when it began.
        assert!(!saver_is_over(minute, Some(false), 100.0));
        assert!(!saver_is_over(minute, Some(false), 59.0));
        assert!(!saver_is_over(S, Some(false), 0.0));
        // Locked (the password is being typed), or not known.
        assert!(!saver_is_over(minute, Some(true), 1.0));
        assert!(!saver_is_over(minute, None, 1.0));
        assert!(!saver_is_over(minute, Some(false), -1.0));
    }

    #[test]
    fn qrd_the_session_dictionary_is_understood() {
        let (y, n) = (Some(true), Some(false));
        assert_eq!(from_session(None, y, y), (n, y));
        assert_eq!(from_session(y, y, y), (y, y));
        // Another user is at the console; the login window.
        assert_eq!(from_session(None, n, y), (n, n));
        assert_eq!(from_session(None, y, n), (n, n));
        // No session at all, or a system that calls it something else.
        assert_eq!(from_session(None, None, None), (None, None));
        // The real questions can be asked.
        assert!(look().state.asleep.is_some());
    }
}
