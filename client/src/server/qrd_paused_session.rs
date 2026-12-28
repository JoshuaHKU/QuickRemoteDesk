//! Looks at Mutter's session while nobody captures it (doc 70 item 5, Linux with GNOME on Wayland).
//!
//! Mutter ends the session when the screen is locked and does not say why it ended; a lock can only
//! be told from the "stop sharing" button while it lasts. The video service looks every two seconds,
//! but it rests while every controller has paused the picture. Then this looks instead, so that a
//! lock is remembered, and the button still ends every connection. Before capture starts again, an
//! ended session is closed: its streams would give an error or no picture for ever.
//!
//! 没有人采集时照看 Mutter 的会话（文档 70 第 5 项，Linux GNOME Wayland）。
//!
//! 锁屏时 Mutter 会结束会话，又不说明原因；只有锁屏还在持续时，才分得清是锁屏还是有人按了“停止共享”。
//! 视频服务每两秒查一次，但所有控制端都暂停画面后它就停下了。这时改由这里来查：记下锁屏；真按了“停止共享”
//! 仍然断开所有连接。重新采集之前先关掉已结束的会话：用它的旧流只会报错，或者一直没有画面。

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    Alive,
    /// Ended, and the screen is locked now: no new session yet.
    Locked,
    /// Ended by the desktop itself.
    Ended,
    /// Ended by the local user's "stop sharing".
    Stopped,
}

/// The session and what can be done about it. The real one is in `wayland.rs`.
pub(super) trait Desktop {
    /// A name of the session we hold, if it is Mutter's.
    fn session(&self) -> Option<String>;
    /// Also notes a lock, for the next time it is asked.
    fn state(&self) -> State;
    /// A video service runs, which looks itself.
    fn watched(&self) -> bool;
    /// Ends every connection there is; only the first time for a session.
    fn end_connections(&self);
    fn close(&self);
}

/// For the thread that looks every few seconds.
#[derive(Default)]
pub(super) struct Watch {
    /// A session whose end is known. There is nothing more to learn about it.
    settled: Option<String>,
}

impl Watch {
    pub fn look(&mut self, d: &impl Desktop) {
        if d.watched() {
            return;
        }
        let Some(session) = d.session() else {
            return;
        };
        if self.settled.as_ref() == Some(&session) {
            return;
        }
        match d.state() {
            // While locked, keep looking: it ends.
            State::Alive | State::Locked => return,
            State::Ended => {}
            State::Stopped => d.end_connections(),
        }
        self.settled = Some(session);
    }
}

/// Before capture starts. False while the screen is locked: ask again later. Otherwise the session is
/// alive, or closed so that a new one will be made.
///
/// 开始采集之前调用。锁屏时返回 false，过一会儿再问；否则会话是好的，或者已经关掉，接下来会新建。
pub(super) fn ready_to_capture(d: &impl Desktop) -> bool {
    if d.watched() || d.session().is_none() {
        return true;
    }
    match d.state() {
        State::Alive => return true,
        State::Locked => return false,
        State::Ended => {}
        // Before the session is closed: that would forget the stop.
        State::Stopped => d.end_connections(),
    }
    d.close();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// Behaves like Mutter and `scrap::wayland::mutter::session_state`: the reason for the end of a
    /// session is not told, and a lock is known only if somebody asked while it lasted.
    #[derive(Default)]
    struct Fake {
        /// The one we hold, and whether it is over.
        held: RefCell<Option<u32>>,
        over: Cell<bool>,
        locked: Cell<bool>,
        lock_seen: Cell<bool>,
        made: Cell<u32>,
        capturing: Cell<bool>,
        connections: Cell<usize>,
        stop_taken: Cell<bool>,
        asked: Cell<usize>,
    }

    impl Desktop for Fake {
        fn session(&self) -> Option<String> {
            self.held.borrow().map(|n| format!("u{n}"))
        }
        fn state(&self) -> State {
            self.asked.set(self.asked.get() + 1);
            if !self.over.get() {
                return State::Alive;
            }
            if self.locked.get() {
                self.lock_seen.set(true);
                State::Locked
            } else if self.lock_seen.get() {
                State::Ended
            } else {
                State::Stopped
            }
        }
        fn watched(&self) -> bool {
            self.capturing.get()
        }
        fn end_connections(&self) {
            if !self.stop_taken.replace(true) {
                self.connections.set(0);
            }
        }
        fn close(&self) {
            assert!(self.over.get(), "never a session that is alive");
            *self.held.borrow_mut() = None;
        }
    }

    impl Fake {
        /// Two controllers, all paused.
        fn paused() -> Self {
            let f = Self::default();
            f.connections.set(2);
            assert!(f.resume());
            f.capturing.set(false);
            f
        }
        fn lock(&self) {
            self.locked.set(true);
            self.over.set(true);
        }
        fn unlock(&self) {
            self.locked.set(false);
        }
        /// What the video service does: whether there is a picture.
        fn resume(&self) -> bool {
            if !ready_to_capture(self) {
                return false;
            }
            if self.held.borrow().is_none() {
                assert!(!self.locked.get(), "Mutter refuses");
                self.made.set(self.made.get() + 1);
                *self.held.borrow_mut() = Some(self.made.get());
                self.over.set(false);
                self.lock_seen.set(false);
                self.stop_taken.set(false);
            }
            self.capturing.set(true);
            !self.over.get()
        }
    }

    #[test]
    fn qrd_paused_locked_and_unlocked_goes_on() {
        let f = Fake::paused();
        let mut watch = Watch::default();
        watch.look(&f);
        f.lock();
        watch.look(&f);
        f.unlock();
        watch.look(&f);
        assert!(f.resume());
        assert_eq!((f.connections.get(), f.made.get()), (2, 2));
        // The next one is looked at as well.
        f.capturing.set(false);
        f.lock();
        watch.look(&f);
        f.unlock();
        assert!(f.resume());
        assert_eq!((f.connections.get(), f.made.get()), (2, 3));
    }

    /// Why somebody has to look during the pause.
    #[test]
    fn qrd_a_lock_nobody_saw_looks_like_a_stop() {
        let f = Fake::paused();
        f.lock();
        f.unlock();
        assert_eq!(f.state(), State::Stopped);
    }

    #[test]
    fn qrd_resumed_while_locked_waits() {
        let f = Fake::paused();
        f.lock();
        // Also without the thread: this look notes the lock.
        assert!(!f.resume() && !f.resume());
        assert_eq!(f.made.get(), 1);
        f.unlock();
        assert!(f.resume());
        assert_eq!((f.connections.get(), f.made.get()), (2, 2));
    }

    #[test]
    fn qrd_stopped_while_paused_ends_all() {
        let f = Fake::paused();
        let mut watch = Watch::default();
        f.over.set(true);
        watch.look(&f);
        assert_eq!(f.connections.get(), 0);
        // Somebody new came since: not ended, and gets a session of their own.
        f.connections.set(1);
        watch.look(&f);
        assert!(f.resume());
        assert_eq!((f.connections.get(), f.made.get()), (1, 2));
        // Resumed before the thread looked: the stop counts all the same.
        let f = Fake::paused();
        f.over.set(true);
        f.resume();
        assert_eq!(f.connections.get(), 0);
    }

    #[test]
    fn qrd_nothing_to_do_for_a_running_or_settled_session() {
        let f = Fake::paused();
        let mut watch = Watch::default();
        f.capturing.set(true);
        let asked = f.asked.get();
        watch.look(&f);
        assert!(ready_to_capture(&f));
        assert_eq!(f.asked.get(), asked, "the video service looks");
        f.capturing.set(false);
        f.lock();
        watch.look(&f);
        f.unlock();
        watch.look(&f);
        let asked = f.asked.get();
        watch.look(&f);
        assert_eq!(f.asked.get(), asked, "its end is known");
        *f.held.borrow_mut() = None;
        Watch::default().look(&f);
        assert_eq!(f.asked.get(), asked, "none, or the portal's");
    }
}
