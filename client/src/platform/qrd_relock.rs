//! Doc 36 A.10: a locked desktop is unlocked for a remote session, and must be locked again: when the
//! last one ends, when `--server` exits, and by the next `--server` if this one was killed.
//!
//! 文档 36 A.10：为远程会话解锁的桌面必须重新锁上：最后一个会话结束时、`--server` 退出时；若进程被强行结束，则由
//! 下一个 `--server` 补锁。

use hbb_common::log;
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard,
    },
};

/// The desktop, as far as this needs it. A test has its own.
pub trait Screen {
    /// The login session this process shows.
    fn session(&self) -> Option<String>;
    /// None: it could not be found out. That must never be taken for either answer.
    ///
    /// None：没查到。绝不能当成“已锁”或“未锁”。
    fn is_locked(&self, session: &str) -> Option<bool>;
    /// False if that failed.
    fn lock(&self, session: &str) -> bool;
    fn unlock(&self, session: &str) -> bool;
    /// Whether somebody controls the screen from outside.
    fn is_controlled(&self) -> bool;
    /// The session to lock again, on disk: whoever comes next finds it if this process is killed.
    fn marker(&self) -> &Path;
    fn wait(&self, ms: u64);
}

/// A login session that was unlocked for a remote one, to lock again.
#[derive(Clone, Debug, PartialEq)]
pub struct Owed {
    session: String,
    /// It was unlocked, and the desktop had the time to get over that. If not, a desktop that is told to
    /// lock may pass over it, so that has to be checked.
    ///
    /// 已经解锁，而且桌面有时间处理完。否则桌面可能不理会随后的锁屏命令，必须核对。
    settled: bool,
    /// `is_locked` has said since that it is unlocked. If it says "locked" after that, this is no old
    /// value.
    ///
    /// 解锁之后 `is_locked` 已经报告过“未锁”。此后它再报告“已锁”，就不是旧值。
    open: bool,
}

const UNSETTLED: &str = "unsettled";
const OPEN: &str = "open";

impl Owed {
    /// From the marker's text. Up to b83 that was the session only.
    pub fn read(text: &str) -> Option<Self> {
        let mut words = text.split_whitespace();
        let session = words.next()?.to_owned();
        let rest: Vec<_> = words.collect();
        let settled = !rest.contains(&UNSETTLED);
        Some(Self {
            session,
            settled,
            open: settled || rest.contains(&OPEN),
        })
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    pub fn is_settled(&self) -> bool {
        self.settled
    }

    fn write(&self, d: &impl Screen) {
        let mut text = self.session.clone();
        if !self.settled {
            text = format!("{text} {UNSETTLED}");
            if self.open {
                text = format!("{text} {OPEN}");
            }
        }
        if let Err(e) = std::fs::write(d.marker(), text) {
            log::warn!("remote session: {}: {e}", d.marker().display());
        }
    }
}

#[derive(Default)]
pub struct Relock {
    /// Unlocked for a remote session, to lock again.
    session: Mutex<Option<Owed>>,
    /// Told to lock when it was not settled, and not known to have done it. The marker is there.
    unsure: Mutex<Option<Owed>>,
    /// Held while unlocking or locking, so that a login and the end of the last session do not undo
    /// each other. Never taken with `session` held.
    ///
    /// 解锁或锁屏期间持有，避免登录与最后一个会话的结束互相抵消。持有 `session` 时绝不能再取它。
    change: Mutex<()>,
    /// This process exits: nothing is unlocked any more, and nobody waits for the desktop.
    leaving: AtomicBool,
    /// Held for the whole of [`Relock::exit`]. Taken before `change` and `session`, never after.
    /// [`Relock::exit`] 全程持有。必须先于 `change` 和 `session` 取，不能反过来。
    exiting: Mutex<()>,
}

/// [`Relock::check_adopted`]: how often it looks, in ms, how many times at least and at most, and how
/// many times in a row it must see the same.
const CHECK_EVERY: u64 = 500;
const CHECK_MIN: u32 = 10;
const CHECK_MAX: u32 = 60;
const CHECK_SAME: u32 = 6;
/// The same, once that many looks have failed: it goes on, but not so often.
const CHECK_BLIND: u64 = 5000;
/// [`Relock::unlock`]: how often it looks if that fails.
const LOOKS: u32 = 3;
/// [`Relock::lock_and_see`]: looks so many times, 100 ms apart, and after a command that failed tells
/// the desktop again at every one of these.
const SEE_MAX: u32 = 20;
const SEE_AGAIN: u32 = 5;
/// [`Relock::lock_until_seen`]: how often it looks, in ms, and after how many looks it tells the desktop
/// again. The caller sets the limit; the last one is only there so that it ends at all.
const EXIT_EVERY: u64 = 50;
const EXIT_AGAIN: u32 = 8;
const EXIT_MAX: u32 = 200;

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Relock {
    /// Unlocks the desktop if it is locked; whether it did. Only for a session that was let in.
    ///
    /// 桌面锁着就解锁，返回是否真的解了锁。只能用于已通过认证的会话。
    pub fn unlock(&self, d: &impl Screen) -> bool {
        let _change = held(&self.change);
        if self.leaving.load(Ordering::SeqCst) {
            return false;
        }
        let Some(sid) = d.session() else {
            return false;
        };
        let mut locked = d.is_locked(&sid);
        for _ in 1..LOOKS {
            if locked.is_some() {
                break;
            }
            d.wait(100);
            locked = d.is_locked(&sid);
        }
        if locked != Some(true) {
            // Not known: it may be the user who has it open, and then it must not be locked afterwards.
            // 没查到：可能是用户自己开着，那样事后就不能锁，所以不当作由我们解锁。
            log::info!("remote session: session {sid} not locked, as far as known: {locked:?}");
            return false;
        }
        // Before it is unlocked: this process may be killed at any point from there on.
        // 必须在解锁之前写：从解锁那一刻起，本进程随时可能被结束。
        let owed = Owed {
            session: sid.clone(),
            settled: true,
            open: false,
        };
        owed.write(d);
        if !d.unlock(&sid) {
            log::warn!("remote session: unlocking session {sid} failed; the screen stays locked");
            // Unless it is still owed from before.
            match held(&self.session).as_ref() {
                Some(before) => before.write(d),
                None => {
                    std::fs::remove_file(d.marker()).ok();
                }
            }
            return false;
        }
        *held(&self.session) = Some(Owed {
            settled: false,
            ..owed
        });
        self.wait_until(d, 30, || {
            let open = d.is_locked(&sid) == Some(false);
            if let Some(owed) = held(&self.session).as_mut().filter(|_| open) {
                owed.open = true;
            }
            open
        });
        // The shield's unlock animation ends before Mutter lifts its inhibition of new sessions.
        self.wait_until(d, 5, || false);
        if !self.leaving.load(Ordering::SeqCst) {
            // `before_exit` may have taken it meanwhile.
            if let Some(owed) = held(&self.session).as_mut() {
                owed.settled = true;
            }
        }
        log::info!("remote session: unlocked session {sid}; it is locked again when the last remote session ends");
        true
    }

    /// A session that the process before this one unlocked and did not lock again.
    pub fn adopt(&self, owed: Owed) {
        held(&self.session).get_or_insert(owed);
    }

    /// After [`Relock::adopt`] of one that is not settled: the process before this one told the desktop to
    /// lock while it was being unlocked, and could not see whether it did. Waits until the state no
    /// longer changes. If it is locked, nothing is owed. If it is not, it is locked now, or by the end of
    /// the remote session that is there; but not if it had been locked in between, as then the user has
    /// unlocked it.
    ///
    /// 在 [`Relock::adopt`] 接管“未稳定”的会话之后调用：上一个进程在桌面正被解锁时要求锁屏，没能看到是否锁上。先等状态不再
    /// 变化：锁着就什么都不欠；没锁就现在锁上，有远程会话时留给它结束时再锁。但如果期间曾经锁上，说明是用户自己
    /// 解的锁，不再锁回去。
    pub fn check_adopted(&self, d: &impl Screen) {
        let unsettled = || {
            let owed = held(&self.session).clone();
            owed.filter(|o| !o.settled)
        };
        let Some(first) = unsettled() else { return };
        let sid = first.session();
        let mut open = first.open;
        let mut was_locked = false;
        let mut last = None;
        let mut same = 0;
        let (mut looks, mut failed) = (0, 0);
        while looks < CHECK_MAX {
            // A login has unlocked it, or the end of a session locked it, or this process exits.
            if self.leaving.load(Ordering::SeqCst) || unsettled().is_none() {
                return;
            }
            let Some(locked) = d.is_locked(sid) else {
                // Nothing is concluded from that. Locking it now might lock out the user who has opened it
                // himself, and giving up might leave it open.
                // 查询失败不作任何判断：现在就锁，可能锁住用户自己解开的桌面；放弃，可能让它一直开着。
                failed += 1;
                if failed >= CHECK_MAX && d.session().is_some_and(|s| s != sid) {
                    return;
                }
                d.wait(if failed < CHECK_MAX {
                    CHECK_EVERY
                } else {
                    CHECK_BLIND
                });
                continue;
            };
            looks += 1;
            open |= !locked;
            was_locked |= open && locked;
            same = if last == Some(locked) { same + 1 } else { 1 };
            last = Some(locked);
            if looks >= CHECK_MIN && same >= CHECK_SAME {
                break;
            }
            d.wait(CHECK_EVERY);
        }
        let _change = held(&self.change);
        if self.leaving.load(Ordering::SeqCst) || unsettled().is_none() {
            return;
        }
        if was_locked || d.is_locked(sid).or(last) == Some(true) {
            log::info!(
                "remote session: session {sid} was locked by the previous process after all"
            );
            held(&self.session).take();
            std::fs::remove_file(d.marker()).ok();
            return;
        }
        log::info!("remote session: session {sid} did not lock when the previous process exited");
        if d.is_controlled() {
            let owed = Owed {
                settled: true,
                open: true,
                ..first
            };
            owed.write(d);
            *held(&self.session) = Some(owed);
            return;
        }
        self.lock_and_see(d);
    }

    /// Locks what is owed and waits until the desktop says so. `change` must be held. A command that
    /// fails is given again; if that does not help either, it stays owed.
    ///
    /// 把欠着的锁屏补上，并等桌面报告已锁。调用时必须持有 `change`。命令失败会再发；仍不成功就继续欠着。
    fn lock_and_see(&self, d: &impl Screen) {
        let Some((mut owed, mut ok)) = self.lock_again(d, false) else {
            return;
        };
        // The last answer counts if a look fails.
        let seen = std::cell::Cell::new(false);
        let is_locked = |owed: &Owed| {
            if let Some(locked) = d.is_locked(owed.session()) {
                seen.set(locked);
            }
            seen.get()
        };
        // It says so a moment later; a login must not see the old value.
        for n in 1..=SEE_MAX {
            if self.leaving.load(Ordering::SeqCst) || is_locked(&owed) {
                break;
            }
            d.wait(100);
            if !ok && n % SEE_AGAIN == 0 {
                // None: `before_exit` has taken it.
                let Some(again) = self.lock_again(d, false) else {
                    return;
                };
                (owed, ok) = again;
            }
        }
        if self.leaving.load(Ordering::SeqCst) {
            // The rest is up to `before_exit` and `lock_until_seen`.
            return;
        }
        if !ok {
            // It may have locked all the same. Not believed of one that is not settled: that may be an
            // old value.
            // 也可能其实已经锁上。未稳定的不能这样认为：那可能是旧值。
            if owed.settled && owed.open && is_locked(&owed) && held(&self.session).take().is_some()
            {
                std::fs::remove_file(d.marker()).ok();
            }
            return;
        }
        if owed.settled {
            return;
        }
        // One that passed over it before may do so again.
        for _ in 0..2 {
            if self.leaving.load(Ordering::SeqCst) || is_locked(&owed) {
                break;
            }
            d.lock(owed.session());
            self.wait_until(d, 20, || is_locked(&owed));
        }
        // The marker is left to the next process if it still did not; `lock_until_seen` is for an exit
        // only, and that may begin just now.
        if self.leaving.load(Ordering::SeqCst) {
            return;
        }
        if held(&self.unsure).take().is_some() && is_locked(&owed) {
            std::fs::remove_file(d.marker()).ok();
        }
    }

    /// The last remote session has ended. If somebody has connected meanwhile, the end of that session
    /// locks it.
    ///
    /// 最后一个远程会话已结束。期间又有人连上时，留给那个会话结束时再锁。
    pub fn after_sessions(&self, d: &impl Screen) {
        let _change = held(&self.change);
        if d.is_controlled() {
            return;
        }
        self.lock_and_see(d);
    }

    /// All there is to do before this process exits. `told` is called once the desktop was told to lock.
    ///
    /// Two ways out of the process may be taken at once. Whoever comes second waits until the first is
    /// done: it finds nothing to do, and returning early would end the process under the first. The caller
    /// sets the limit for both, so neither waits longer than that, whatever is stuck here.
    ///
    /// 退出前要做的全部事情。要求锁屏之后调用一次 `told`。
    ///
    /// 可能有两条退出路径同时走。后到的一直等到先到的做完：它自己已无事可做，提前返回就会让进程结束，打断先到的。时限由
    /// 调用方控制，所以这里无论卡在哪里，两边都不会等得更久。
    pub fn exit(&self, d: &impl Screen, told: impl FnOnce()) {
        // Before the wait: nothing may be unlocked from here on.
        self.leaving.store(true, Ordering::SeqCst);
        let _exiting = held(&self.exiting);
        self.before_exit(d);
        told();
        self.lock_until_seen(d);
    }

    /// This process exits next: locks what is owed, also if it is being unlocked just now. May wait for
    /// that; the caller sets the limit, and past it the marker is left to the next process. Whether the
    /// desktop does lock is for [`Relock::lock_until_seen`] to see.
    ///
    /// 本进程随后退出：把欠着的锁屏补上，正在解锁的也算在内。可能要等解锁做完，时限由调用方控制；超时则留下标记文件，
    /// 由下一个进程补锁。桌面是否真的锁上，由 [`Relock::lock_until_seen`] 去看。
    fn before_exit(&self, d: &impl Screen) {
        self.leaving.store(true, Ordering::SeqCst);
        // Not after the wait: whoever holds `change` may be stuck.
        self.lock_again(d, true);
        // Whoever was unlocking or locking is done now. Also a second try, if the command failed.
        // 到这里，正在解锁或锁屏的一方已经做完。如果刚才命令失败，这里会再试一次。
        let _change = held(&self.change);
        self.lock_again(d, true);
    }

    /// After [`Relock::before_exit`], with the time that is left; the process may end at any point. Looks
    /// whether the desktop locks, and tells it again if the command failed or nothing comes of it. Only
    /// when it is seen to lock does the marker go; otherwise the next process checks.
    ///
    /// 在 [`Relock::before_exit`] 之后用剩余的时间调用，进程随时可能结束。看桌面是否真的锁上；命令失败或迟迟没有锁上就
    /// 再要求。只有亲眼看到它锁上才删除标记，否则由下一个进程核对。
    fn lock_until_seen(&self, d: &impl Screen) {
        // Still in `session`: the command has failed so far.
        let told = held(&self.unsure).take();
        let mut since = if told.is_some() { 0 } else { EXIT_AGAIN };
        let Some(mut owed) = told.or_else(|| held(&self.session).take()) else {
            return;
        };
        for _ in 0..EXIT_MAX {
            let locked = d.is_locked(owed.session());
            if locked == Some(true) && owed.open {
                std::fs::remove_file(d.marker()).ok();
                return;
            }
            if locked == Some(false) && !owed.open {
                owed.open = true;
                owed.write(d);
            }
            // Also if it is not known: being told twice does no harm to a locked desktop.
            // 没查到时也再要求一次：对已锁的桌面没有影响。
            if locked != Some(true) && since >= EXIT_AGAIN && d.lock(owed.session()) {
                since = 0;
            }
            since += 1;
            d.wait(EXIT_EVERY);
        }
    }

    /// What the desktop was told to lock, and whether the command went through. If it did not, that is
    /// owed as before.
    ///
    /// When it goes through the marker goes, unless it was not settled: then the desktop may have passed
    /// over it. `leaving`: this process exits and cannot wait to see it, so the marker is left in any
    /// case, for the next one to check. That must not be done at other times: nobody would take the
    /// marker away, and the next process would lock a desktop that the user has unlocked himself.
    ///
    /// 返回要求锁屏的会话，以及命令是否成功。不成功时照旧欠着。
    ///
    /// 成功就删除标记；未稳定的除外，因为桌面可能没有理会。`leaving` 表示本进程正在退出，来不及看结果，所以一律保留
    /// 标记，由下一个进程核对。平时不能这样做：没有人会再删标记，下一个进程会把用户自己解锁的桌面又锁上。
    fn lock_again(&self, d: &impl Screen, leaving: bool) -> Option<(Owed, bool)> {
        let mut owed = held(&self.session).take()?;
        if leaving && owed.settled {
            // Seen open since it was unlocked, "locked" will be no old value. `unlock` may have failed to
            // see that.
            // 解锁后确实看到它开着，之后的“已锁”才不会是旧值；`unlock` 当时可能没查到。
            owed.settled = false;
            owed.open = owed.open || d.is_locked(owed.session()) == Some(false);
        }
        if !owed.settled {
            // Before it is told: this process may be killed at any point from there on.
            // 必须在要求锁屏之前写：此后本进程随时可能被结束。
            owed.write(d);
        }
        let ok = d.lock(owed.session());
        log::info!(
            "remote session: locking session {} again: {}",
            owed.session(),
            if ok { "ok" } else { "failed" }
        );
        if !ok {
            held(&self.session).get_or_insert_with(|| owed.clone());
        } else if !owed.settled {
            *held(&self.unsure) = Some(owed.clone());
        } else {
            std::fs::remove_file(d.marker()).ok();
        }
        Some((owed, ok))
    }

    /// `steps` times 100 ms at most, and no longer once this process exits.
    fn wait_until(&self, d: &impl Screen, steps: u32, done: impl Fn() -> bool) {
        for _ in 0..steps {
            if self.leaving.load(Ordering::SeqCst) || done() {
                break;
            }
            d.wait(100);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::{
            atomic::{AtomicU32, AtomicU64},
            mpsc::{channel, Receiver, Sender},
        },
    };

    /// Nothing here sleeps: `wait` only moves the clock on, so no result depends on how fast the
    /// computer is.
    ///
    /// 这里没有真正的等待：`wait` 只推进假时钟，结果与机器快慢无关。
    struct Fake {
        clock: AtomicU64,
        locked: AtomicBool,
        /// When it locks or unlocks by itself, and what it is then.
        later: Mutex<Vec<(u64, bool)>>,
        /// So many of the next looks fail.
        blind: AtomicU32,
        /// The same, once it was unlocked.
        after_unlock: AtomicU32,
        /// So many looks go well before `.1` of them fail.
        good: Mutex<Option<(u32, u32)>>,
        controlled: AtomicBool,
        unlocks: bool,
        /// The command to lock fails so many times.
        fails: AtomicU32,
        /// It passes over so many times of being told to lock.
        ignores: AtomicU32,
        /// How long it takes to lock, in ms.
        takes: u64,
        /// The marker's text each time it was told, also when that failed.
        told: Mutex<Vec<String>>,
        marker: PathBuf,
        /// Unlocking says that it began, with whether the marker was there, and goes on when told to.
        stops: Option<(Mutex<Sender<bool>>, Mutex<Receiver<()>>)>,
        /// The same for locking; it goes on for good once the other end is dropped.
        stops_lock: Option<(Mutex<Sender<()>>, Mutex<Receiver<()>>)>,
    }

    fn less(n: &AtomicU32) -> bool {
        n.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }

    impl Fake {
        fn new(name: &str) -> Self {
            let name = format!("qrd-relock-{name}-{}", std::process::id());
            Self {
                clock: AtomicU64::new(0),
                locked: AtomicBool::new(true),
                later: Default::default(),
                blind: AtomicU32::new(0),
                after_unlock: AtomicU32::new(0),
                good: Default::default(),
                controlled: AtomicBool::new(false),
                unlocks: true,
                fails: AtomicU32::new(0),
                ignores: AtomicU32::new(0),
                takes: 0,
                told: Default::default(),
                marker: std::env::temp_dir().join(name),
                stops: None,
                stops_lock: None,
            }
        }

        fn is(&self) -> (bool, bool) {
            (self.locked.load(Ordering::SeqCst), self.marker.exists())
        }

        fn set(&self, locked: bool) {
            self.locked.store(locked, Ordering::SeqCst);
        }

        fn told(&self) -> usize {
            self.told.lock().unwrap().len()
        }

        fn now(&self) -> u64 {
            self.clock.load(Ordering::SeqCst)
        }

        /// It becomes that in `ms`.
        fn becomes(&self, ms: u64, locked: bool) {
            self.later.lock().unwrap().push((self.now() + ms, locked));
        }

        fn blind_from(&self, good: u32, fail: u32) {
            *self.good.lock().unwrap() = Some((good, fail));
        }

        fn text(&self) -> String {
            std::fs::read_to_string(&self.marker).unwrap_or_default()
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            std::fs::remove_file(&self.marker).ok();
        }
    }

    impl Screen for Fake {
        fn session(&self) -> Option<String> {
            Some("7".to_owned())
        }
        fn is_locked(&self, _: &str) -> Option<bool> {
            let mut good = self.good.lock().unwrap();
            if let Some((n, fail)) = good.as_mut() {
                if *n == 0 {
                    self.blind.store(*fail, Ordering::SeqCst);
                    *good = None;
                } else {
                    *n -= 1;
                }
            }
            (!less(&self.blind)).then(|| self.locked.load(Ordering::SeqCst))
        }
        fn lock(&self, session: &str) -> bool {
            assert_eq!(session, "7");
            self.told.lock().unwrap().push(self.text());
            if let Some((began, go_on)) = &self.stops_lock {
                began.lock().unwrap().send(()).ok();
                go_on.lock().unwrap().recv().ok();
            }
            if less(&self.fails) {
                return false;
            }
            if !less(&self.ignores) {
                if self.takes == 0 {
                    self.set(true);
                } else {
                    self.becomes(self.takes, true);
                }
            }
            true
        }
        fn unlock(&self, _: &str) -> bool {
            if let Some((began, go_on)) = &self.stops {
                began.lock().unwrap().send(self.marker.exists()).unwrap();
                go_on.lock().unwrap().recv().unwrap();
            }
            if self.unlocks {
                self.set(false);
                self.blind
                    .fetch_max(self.after_unlock.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            self.unlocks
        }
        fn is_controlled(&self) -> bool {
            self.controlled.load(Ordering::SeqCst)
        }
        fn marker(&self) -> &Path {
            &self.marker
        }
        fn wait(&self, ms: u64) {
            let now = self.clock.fetch_add(ms, Ordering::SeqCst) + ms;
            self.later.lock().unwrap().retain(|(at, locked)| {
                let due = *at <= now;
                if due {
                    self.set(*locked);
                }
                !due
            });
        }
    }

    const LOCKED: (bool, bool) = (true, false);
    /// And the next process will know.
    const UNLOCKED: (bool, bool) = (false, true);
    /// It locked, but nobody has seen that yet.
    const ASKED: (bool, bool) = (true, true);

    #[test]
    fn qrd_relock_after_the_last_session() {
        let (d, r) = (Fake::new("last"), Relock::default());
        assert!(r.unlock(&d));
        assert_eq!(d.is(), UNLOCKED);
        d.controlled.store(true, Ordering::SeqCst);
        r.after_sessions(&d);
        assert_eq!(d.is(), UNLOCKED);
        d.controlled.store(false, Ordering::SeqCst);
        r.after_sessions(&d);
        assert_eq!(d.is(), LOCKED);
        // Unlocked by the user since: that is left alone, by this process and, as there is no marker, by
        // the next one.
        d.set(false);
        assert!(!r.unlock(&d));
        r.after_sessions(&d);
        r.before_exit(&d);
        r.lock_until_seen(&d);
        assert_eq!((d.is(), d.told()), ((false, false), 1));
    }

    #[test]
    fn qrd_relock_a_desktop_that_stays_locked_is_not_owed() {
        let (mut d, r) = (Fake::new("fails"), Relock::default());
        d.unlocks = false;
        assert!(!r.unlock(&d));
        assert_eq!(d.is(), LOCKED);
        // Owed by the process before: still so.
        std::fs::write(&d.marker, "7").unwrap();
        r.adopt(Owed::read("7").unwrap());
        assert!(!r.unlock(&d));
        assert_eq!(d.is(), ASKED);
        r.before_exit(&d);
        r.lock_until_seen(&d);
        assert_eq!(d.is(), LOCKED);
    }

    /// The process exits while the desktop is being unlocked: it waits for that and locks it, and does
    /// not sit out the pauses for the desktop. A session let in even later unlocks nothing.
    ///
    /// 正在解锁时进程退出：等解锁完成后锁上，不等完为桌面留的停顿。更晚放行的会话不再解锁。
    #[test]
    fn qrd_relock_exit_while_it_is_unlocked() {
        let mut d = Fake::new("exit");
        let r = exit_in_an_unlock(&mut d);
        assert_eq!(d.now(), 0);
        // Whether it really did is for `lock_until_seen` or the next process to see.
        assert_eq!((d.is(), d.told()), (ASKED, 1));
        assert!(!r.unlock(&d));
        assert_eq!(d.is(), ASKED);
    }

    /// The process exits right after the desktop was unlocked for a remote session.
    fn exit_in_an_unlock(d: &mut Fake) -> Relock {
        let r = Relock::default();
        let (began_tx, began) = channel();
        let (go_on, go_on_rx) = channel();
        d.stops = Some((Mutex::new(began_tx), Mutex::new(go_on_rx)));
        std::thread::scope(|s| {
            let unlocks = s.spawn(|| r.unlock(d));
            // If the process were killed now, the next one would know.
            assert!(began.recv().unwrap());
            let exits = s.spawn(|| r.before_exit(d));
            while !r.leaving.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            assert_eq!(d.told(), 0);
            go_on.send(()).unwrap();
            exits.join().unwrap();
            assert!(unlocks.join().unwrap());
        });
        d.stops = None;
        r
    }

    /// The next process, up to the end of its check.
    fn next_process(d: &Fake) -> Relock {
        let r = Relock::default();
        let owed = Owed::read(&d.text()).unwrap();
        assert!(!owed.is_settled());
        r.adopt(owed);
        r.check_adopted(d);
        r
    }

    /// The desktop passes over being locked, as it is still being unlocked.
    ///
    /// 桌面还在解锁，没有理会锁屏命令。
    #[test]
    fn qrd_relock_a_desktop_that_did_not_lock_is_locked_later() {
        // This process has the time to see it.
        let mut d = Fake::new("ignored");
        d.ignores = AtomicU32::new(1);
        let r = exit_in_an_unlock(&mut d);
        assert_eq!(d.is(), UNLOCKED);
        r.lock_until_seen(&d);
        assert_eq!(d.is(), LOCKED);

        // It has not; the desktop passes over it once more.
        let mut d = Fake::new("ignored-twice");
        d.ignores = AtomicU32::new(2);
        exit_in_an_unlock(&mut d);
        assert_eq!(d.is(), UNLOCKED);
        next_process(&d);
        assert_eq!(d.is(), LOCKED);

        // Somebody controls it by then: the end of that session locks it.
        let mut d = Fake::new("ignored-used");
        d.ignores = AtomicU32::new(1);
        exit_in_an_unlock(&mut d);
        d.controlled.store(true, Ordering::SeqCst);
        let r = next_process(&d);
        assert_eq!(d.is(), UNLOCKED);
        d.controlled.store(false, Ordering::SeqCst);
        r.after_sessions(&d);
        assert_eq!(d.is(), LOCKED);
    }

    /// It did lock: the next process only takes the marker away.
    #[test]
    fn qrd_relock_a_desktop_that_did_lock_is_left_alone() {
        let mut d = Fake::new("locked");
        exit_in_an_unlock(&mut d);
        assert_eq!((d.is(), d.told()), (ASKED, 1));
        let r = next_process(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 1));
        // The user comes back.
        d.set(false);
        r.after_sessions(&d);
        r.before_exit(&d);
        r.lock_until_seen(&d);
        assert_eq!(d.is(), (false, false));
    }

    /// `is_locked` still says "locked" from before, while the desktop is open: one look is not enough.
    ///
    /// 桌面开着，`is_locked` 却还是解锁之前的旧值：只看一次是不够的。
    #[test]
    fn qrd_relock_an_old_value_is_not_believed() {
        let d = Fake::new("old");
        std::fs::write(&d.marker, "7 unsettled").unwrap();
        d.becomes(3 * CHECK_EVERY, false);
        next_process(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 1));

        // The same at an exit: the marker stays until it has been seen open.
        let mut d = Fake::new("old-exit");
        d.ignores = AtomicU32::new(1);
        let r = exit_in_an_unlock(&mut d);
        d.set(true);
        d.becomes(3 * EXIT_EVERY, false);
        assert_eq!(d.text(), "7 unsettled");
        r.lock_until_seen(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 2));
    }

    /// The user unlocks it himself: it is not locked again.
    #[test]
    fn qrd_relock_the_user_who_unlocks_is_left_alone() {
        // Before the next process looks.
        let mut d = Fake::new("user");
        d.ignores = AtomicU32::new(1);
        let r = exit_in_an_unlock(&mut d);
        r.lock_until_seen(&d);
        assert_eq!(d.is(), LOCKED);

        // While it looks. The process before had seen it open, so "locked" is new.
        let d = Fake::new("user-later");
        std::fs::write(&d.marker, "7 unsettled open").unwrap();
        d.becomes(3 * CHECK_EVERY, false);
        next_process(&d);
        assert_eq!((d.is(), d.told()), ((false, false), 0));
    }

    /// Doc 89a T22: the service is stopped right after the last session ended, and the command to lock
    /// is ended with everything else of the service.
    ///
    /// 文档 89a T22：最后一个会话刚结束就停服务，正在执行的锁屏命令也一起被结束。
    #[test]
    fn qrd_relock_a_command_that_failed_is_given_again() {
        // At the exit, by its second look and after it.
        for fails in [1, 2, 4] {
            let (d, r) = (Fake::new(&format!("cmd-exit-{fails}")), Relock::default());
            assert!(r.unlock(&d));
            d.fails.store(fails, Ordering::SeqCst);
            r.before_exit(&d);
            let start = d.now();
            r.lock_until_seen(&d);
            assert_eq!((d.is(), d.told()), (LOCKED, fails as usize + 1));
            assert!(d.now() - start < 1000);
        }
        // At the end of a session. The exit comes when that has failed for good.
        let (d, r) = (Fake::new("cmd-end"), Relock::default());
        assert!(r.unlock(&d));
        d.fails.store(1, Ordering::SeqCst);
        r.after_sessions(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 2));
        d.set(false);
        assert!(!r.unlock(&d));
        d.set(true);
        assert!(r.unlock(&d));
        d.fails.store(100, Ordering::SeqCst);
        r.after_sessions(&d);
        assert_eq!((d.is(), d.text().as_str()), (UNLOCKED, "7"));
        d.fails.store(0, Ordering::SeqCst);
        r.before_exit(&d);
        r.lock_until_seen(&d);
        assert_eq!(d.is(), LOCKED);
    }

    /// The command failed, but the desktop has locked: nothing is owed any more.
    #[test]
    fn qrd_relock_a_failed_command_that_worked() {
        let (d, r) = (Fake::new("cmd-worked"), Relock::default());
        assert!(r.unlock(&d));
        d.fails.store(1, Ordering::SeqCst);
        d.becomes(200, true);
        r.after_sessions(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 1));
        d.set(false);
        r.before_exit(&d);
        r.lock_until_seen(&d);
        assert_eq!((d.is(), d.told()), ((false, false), 1));
    }

    /// Doc 89a T23: at an exit the marker goes only when the desktop is seen to lock, however long it
    /// had been open.
    #[test]
    fn qrd_relock_a_slow_desktop_is_waited_for() {
        let mut d = Fake::new("slow");
        d.takes = 300;
        let r = Relock::default();
        assert!(r.unlock(&d));
        assert_eq!(d.text(), "7");
        r.before_exit(&d);
        // From before the command on, the next process would check.
        assert_eq!(*d.told.lock().unwrap(), ["7 unsettled open"]);
        assert_eq!(d.is(), UNLOCKED);
        r.lock_until_seen(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 1));

        // The process ends before it is seen. It has locked by the time the next one looks, or the user
        // has even opened it again: that is left alone. It passed over it: that is made up for.
        // 还没看到结果进程就结束了。下一个进程来看时已经锁上，或者用户又自己打开：都不再锁。没有理会：补锁。
        for (n, ignores, user, end, told) in [
            (0, 0, false, LOCKED, 1),
            (1, 0, true, (false, false), 1),
            (2, 1, false, LOCKED, 2),
        ] {
            let mut d = Fake::new(&format!("slow-{n}"));
            d.takes = 300;
            d.ignores = AtomicU32::new(ignores);
            let r = Relock::default();
            assert!(r.unlock(&d));
            r.before_exit(&d);
            assert_eq!(d.is(), UNLOCKED);
            if user {
                d.becomes(3 * CHECK_EVERY, false);
            }
            next_process(&d);
            d.wait(d.takes);
            assert_eq!((d.is(), d.told()), (end, told), "{n}");
        }
    }

    /// The service is stopped during an unlock, and the looks end with everything else of the service.
    /// The answer after that is still the old "locked".
    ///
    /// 解锁时停服务，正在执行的查询也一起被结束；再查到的还是解锁之前的“已锁”。
    #[test]
    fn qrd_relock_a_look_that_failed_at_an_exit_is_no_answer() {
        for blind in [1, 3] {
            let mut d = Fake::new(&format!("blind-exit-{blind}"));
            d.ignores = AtomicU32::new(1);
            let r = exit_in_an_unlock(&mut d);
            // The old value, and the desktop shows that it is open after the failed looks.
            d.set(true);
            d.becomes(6 * EXIT_EVERY, false);
            d.blind.store(blind, Ordering::SeqCst);
            r.lock_until_seen(&d);
            assert_eq!((d.is(), d.told()), (LOCKED, 2), "{blind}");
        }
        // It never gets an answer: the marker stays for the next process.
        let d = Fake::new("blind-to-the-end");
        let r = Relock::default();
        assert!(r.unlock(&d));
        r.before_exit(&d);
        d.blind.store(u32::MAX, Ordering::SeqCst);
        r.lock_until_seen(&d);
        assert_eq!(d.is(), ASKED);
        d.blind.store(0, Ordering::SeqCst);
        next_process(&d);
        assert_eq!(d.is(), LOCKED);
    }

    /// The next process cannot look at first.
    #[test]
    fn qrd_relock_the_next_process_waits_for_an_answer() {
        for blind in [CHECK_MIN, 3 * CHECK_MAX] {
            // Still open: locked, but not before that is known.
            let d = Fake::new(&format!("blind-open-{blind}"));
            d.set(false);
            std::fs::write(&d.marker, "7 unsettled").unwrap();
            d.blind.store(blind, Ordering::SeqCst);
            next_process(&d);
            assert_eq!((d.is(), d.told()), (LOCKED, 1));
            assert!(d.now() >= u64::from(blind + CHECK_MIN - 1) * CHECK_EVERY);

            // Locked, and the user opens it once that has been seen: left alone.
            let d = Fake::new(&format!("blind-user-{blind}"));
            std::fs::write(&d.marker, "7 unsettled open").unwrap();
            d.blind.store(blind, Ordering::SeqCst);
            next_process(&d);
            assert_eq!((d.is(), d.told()), (LOCKED, 0));
            d.set(false);
            assert_eq!(d.is(), (false, false));
        }
        // Only the last look fails: what was seen all the time before still holds.
        let d = Fake::new("blind-last");
        std::fs::write(&d.marker, "7 unsettled").unwrap();
        let r = Relock::default();
        r.adopt(Owed::read(&d.text()).unwrap());
        d.blind_from(CHECK_MIN, 1);
        r.check_adopted(&d);
        assert_eq!((d.is(), d.told()), (LOCKED, 0));
    }

    /// Seen to lock, and only the look after that fails: nothing is owed, or the next process would lock
    /// the desktop that the user has opened himself.
    ///
    /// 已看到锁上，只是随后那次查询失败：不再欠着。否则下一个进程会锁住用户自己解开的桌面。
    #[test]
    fn qrd_relock_a_look_that_fails_does_not_undo_the_one_before() {
        for blind in 1..=3 {
            let d = Fake::new(&format!("blind-after-{blind}"));
            d.set(false);
            std::fs::write(&d.marker, "7 unsettled").unwrap();
            // The looks of the check, one more of it, and the one that sees it locked.
            d.blind_from(CHECK_MIN + 2, blind);
            next_process(&d);
            assert_eq!((d.is(), d.told()), (LOCKED, 1), "{blind}");
        }
    }

    /// Whether it is locked is not known when a remote session begins. The user may have it open.
    #[test]
    fn qrd_relock_what_is_not_known_to_be_locked_is_not_owed() {
        let (d, r) = (Fake::new("blind-user"), Relock::default());
        d.set(false);
        d.blind.store(u32::MAX, Ordering::SeqCst);
        assert!(!r.unlock(&d));
        d.blind.store(0, Ordering::SeqCst);
        r.after_sessions(&d);
        r.before_exit(&d);
        r.lock_until_seen(&d);
        assert_eq!((d.is(), d.told()), ((false, false), 0));

        // One look that fails does not keep a remote session out.
        let (d, r) = (Fake::new("blind-once"), Relock::default());
        d.blind.store(1, Ordering::SeqCst);
        assert!(r.unlock(&d));
        assert_eq!(d.is(), UNLOCKED);
    }

    /// `unlock` never saw it open. An exit then does not claim that it did.
    #[test]
    fn qrd_relock_open_is_only_claimed_when_it_was_seen() {
        let (d, r) = (Fake::new("blind-unlock"), Relock::default());
        d.after_unlock.store(u32::MAX, Ordering::SeqCst);
        assert!(r.unlock(&d));
        r.before_exit(&d);
        assert_eq!(*d.told.lock().unwrap(), ["7 unsettled"]);
    }

    /// Two ways out of the process at once, and the first is still at the command to lock: the second does
    /// not end the process under it. That command fails, so somebody has to give it again.
    ///
    /// 两条退出路径同时走，先到的还停在锁屏命令里：后到的不能先返回、让进程结束。这次命令会失败，必须有人再发。
    #[test]
    fn qrd_relock_the_second_exit_waits_for_the_first() {
        let (mut d, r) = (Fake::new("two-exits"), Relock::default());
        assert!(r.unlock(&d));
        d.fails.store(1, Ordering::SeqCst);
        let (began_tx, began) = channel();
        let (go_on, go_on_rx) = channel();
        d.stops_lock = Some((Mutex::new(began_tx), Mutex::new(go_on_rx)));
        let (done, is_done) = channel();
        std::thread::scope(|s| {
            s.spawn(|| r.exit(&d, || ()));
            began.recv().unwrap();
            s.spawn(|| {
                r.exit(&d, || ());
                done.send(d.is()).unwrap();
            });
            let early = is_done.recv_timeout(std::time::Duration::from_millis(200));
            // The first goes on in any case, or a failure would hang.
            drop(go_on);
            assert!(early.is_err(), "{early:?}");
            assert_eq!(is_done.recv().unwrap(), LOCKED);
        });
    }

    #[test]
    fn qrd_relock_reads_what_it_writes() {
        let d = Fake::new("text");
        for (settled, open) in [(true, true), (false, false), (false, true)] {
            let owed = Owed {
                session: "c2".to_owned(),
                settled,
                open,
            };
            owed.write(&d);
            assert_eq!(Owed::read(&d.text()), Some(owed));
        }
        // From b83.
        assert!(Owed::read("7\n").unwrap().is_settled());
        assert_eq!(Owed::read(" "), None);
    }
}
