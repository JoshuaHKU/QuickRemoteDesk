//! "Disconnect and lock" from a browser (doc 71 §3.2): the page is told that the screen is locked
//! only when this computer has looked and it is.
//!
//! The page cannot find that out: pressing the keys says nothing about what the system did with
//! them. It leaves in the belief that the screen is locked, so whatever is in doubt is `UNKNOWN`,
//! never `LOCKED`.
//!
//! 浏览器的“断开并锁屏”（文档 71 §3.2）：只有本机查过、屏幕确实锁着，才告诉网页“已锁屏”。
//!
//! 网页自己无从得知：按了快捷键不等于系统照做了。用户会以为已经锁上而离开，所以凡有疑问一律答
//! `UNKNOWN`，绝不答 `LOCKED`。

use super::qrd_lock_state::LockState;
use hbb_common::{
    message_proto::qrd_web_lock::State as Answer,
    tokio::time::{sleep, Instant},
};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// The screen is locked at most this often for one session.
const AGAIN: Duration = Duration::from_secs(5);

/// How long the system may take to lock the screen, and how often to look meanwhile.
#[derive(Clone, Copy)]
pub(super) struct Patience {
    within: Duration,
    every: Duration,
}

pub(super) const PATIENCE: Patience = Patience {
    within: Duration::from_secs(3),
    every: Duration::from_millis(300),
};

/// What to do about a request.
#[derive(Debug, PartialEq)]
pub(super) enum Step {
    /// One is being answered already, and its answer is this one's as well.
    Ignore,
    /// Locked a moment ago: say how it is, but press nothing.
    ///
    /// 刚锁过：只报告现状，不再按键。
    Look(Busy),
    Lock(Busy),
}

/// Whether a request is taken at all.
#[derive(Debug, PartialEq)]
pub(super) enum Admit {
    /// No browser session, or not let in yet: no answer either.
    Drop,
    /// Without the right to type, the page cannot lock the screen by itself.
    Denied,
    Go,
}

pub(super) fn admit(browser_session: bool, keyboard: bool) -> Admit {
    match (browser_session, keyboard) {
        (false, _) => Admit::Drop,
        (true, false) => Admit::Denied,
        (true, true) => Admit::Go,
    }
}

/// Held while a request is being answered.
#[derive(Debug)]
pub(super) struct Busy(Arc<AtomicBool>);

impl PartialEq for Busy {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The requests of one session.
#[derive(Default)]
pub(super) struct WebLock {
    busy: Arc<AtomicBool>,
    locked: Option<Instant>,
}

impl WebLock {
    pub fn ask(&mut self, now: Instant) -> Step {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Step::Ignore;
        }
        let busy = Busy(self.busy.clone());
        if self.locked.map_or(false, |t| now.duration_since(t) < AGAIN) {
            return Step::Look(busy);
        }
        self.locked = Some(now);
        Step::Lock(busy)
    }
}

/// Locks the screen with `lock` unless it is locked, and says what became of it. `None` for `lock`:
/// only looks.
///
/// 屏幕没锁就用 `lock` 锁上，再说明结果。`lock` 为 `None` 时只查看。
pub(super) async fn result<L, F>(look: impl Fn() -> L, lock: Option<F>, wait: Patience) -> Answer
where
    L: Future<Output = LockState>,
    F: Future<Output = ()>,
{
    let mut state = look().await;
    if let (false, Some(lock)) = (is_locked(state), lock) {
        lock.await;
        let start = Instant::now();
        loop {
            state = look().await;
            if is_locked(state) || start.elapsed() >= wait.within {
                break;
            }
            sleep(wait.every).await;
        }
    }
    match state {
        LockState::Locked | LockState::LoginScreen => Answer::LOCKED,
        LockState::Unlocked => Answer::NOT_LOCKED,
        LockState::SecurePrompt | LockState::Unknown => Answer::UNKNOWN,
    }
}

/// Nobody can get at the session without a password.
fn is_locked(state: LockState) -> bool {
    matches!(state, LockState::Locked | LockState::LoginScreen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::{cell::Cell, future::Ready};
    use LockState::*;

    type NoLock = Ready<()>;

    const QUICK: Patience = Patience {
        within: Duration::from_millis(200),
        every: Duration::from_millis(5),
    };

    /// The screen shows `before`; from the `after_looks`th look after the lock on, `after`.
    async fn try_lock(before: LockState, after_looks: usize, after: LockState) -> (Answer, usize) {
        let pressed = Cell::new(0);
        let looks = Cell::new(0);
        let answer = result(
            || {
                let state = if pressed.get() == 0 {
                    before
                } else {
                    looks.set(looks.get() + 1);
                    if looks.get() > after_looks {
                        after
                    } else {
                        before
                    }
                };
                std::future::ready(state)
            },
            Some(async { pressed.set(pressed.get() + 1) }),
            QUICK,
        )
        .await;
        (answer, pressed.get())
    }

    #[tokio::test]
    async fn qrd_web_lock_is_reported_only_when_seen() {
        // At once, and after a moment.
        assert_eq!(try_lock(Unlocked, 0, Locked).await, (Answer::LOCKED, 1));
        assert_eq!(try_lock(Unlocked, 5, Locked).await, (Answer::LOCKED, 1));
        assert_eq!(try_lock(Unknown, 1, LoginScreen).await, (Answer::LOCKED, 1));
        // Locking is switched off in the system: it stays as it was.
        let never = usize::MAX;
        assert_eq!(
            try_lock(Unlocked, never, Locked).await,
            (Answer::NOT_LOCKED, 1)
        );
        // Not to be found out, or a prompt is in the way.
        for state in [Unknown, SecurePrompt] {
            assert_eq!(try_lock(state, never, Locked).await, (Answer::UNKNOWN, 1));
            assert_eq!(try_lock(Unlocked, 0, state).await, (Answer::UNKNOWN, 1));
        }
        // Locked already: no keys, which would go into the password field.
        for state in [Locked, LoginScreen] {
            assert_eq!(try_lock(state, never, Unlocked).await, (Answer::LOCKED, 0));
        }
    }

    #[test]
    fn qrd_web_lock_needs_a_browser_and_the_keyboard() {
        assert_eq!(admit(true, true), Admit::Go);
        assert_eq!(admit(true, false), Admit::Denied);
        assert_eq!(admit(false, true), Admit::Drop);
        assert_eq!(admit(false, false), Admit::Drop);
    }

    #[tokio::test]
    async fn qrd_web_lock_gives_up_in_time() {
        let start = Instant::now();
        try_lock(Unlocked, usize::MAX, Locked).await;
        let took = start.elapsed();
        assert!(took >= QUICK.within && took < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn qrd_web_lock_once_in_five_seconds() {
        let mut lock = WebLock::default();
        let start = Instant::now();
        let Step::Lock(first) = lock.ask(start) else {
            panic!("the first one locks");
        };
        assert_eq!(lock.ask(start), Step::Ignore);
        assert_eq!(lock.ask(start + AGAIN * 2), Step::Ignore);
        drop(first);
        // Answered, but too soon to press the keys again.
        let soon = start + AGAIN - Duration::from_millis(1);
        let Step::Look(second) = lock.ask(soon) else {
            panic!("only looks");
        };
        assert_eq!(lock.ask(soon), Step::Ignore);
        drop(second);
        assert!(matches!(lock.ask(start + AGAIN), Step::Lock(_)));

        // Looking reports what is there, and never that it was locked in between.
        for (state, answer) in [
            (Locked, Answer::LOCKED),
            (Unlocked, Answer::NOT_LOCKED),
            (Unknown, Answer::UNKNOWN),
        ] {
            let look = || std::future::ready(state);
            assert_eq!(result(look, None::<NoLock>, QUICK).await, answer);
        }
    }
}
