//! What was copied here goes out before the input that may paste it (design 63 item 3).
//!
//! The local clipboard is watched, read and sent by threads of their own, while keys and clicks
//! are sent at once: Cmd+C here and Cmd+V in the session a moment later pasted what the other
//! side had before. Now the session's task looks, before it sends a key press or a click, whether
//! the clipboard changed and is not sent yet. If so it keeps that input and all input after it,
//! in order, until the clipboard is in the session's queue or the wait gets too long. Neither the
//! keyboard hook nor the main thread ever waits.
//!
//! 本机刚复制的内容，要先于可能用来粘贴它的输入发出去（设计 63 第 3 项）。
//!
//! 剪贴板由单独的线程监视、读取和发送，按键和点击则立即发出：在本机按 Cmd+C，紧接着在会话里按 Cmd+V，
//! 贴出的是对方原有的内容。现在会话的任务在发送按下或点击之前，先看剪贴板是否变了而还没发出；是的话就按
//! 顺序留下这个输入和之后的所有输入，直到剪贴板进入会话的队列，或者等得太久。键盘钩子和主线程都不会等待。

use crate::qrd_paste::Shortcuts;
use clipboard_master::CallbackResult;
use hbb_common::{
    config::LocalConfig,
    log,
    message_proto::*,
    tokio::{sync::watch, time::Instant},
    ResultType,
};
use std::{collections::VecDeque, sync::Mutex, time::Duration};

/// Local option: "N" = send input at once, whatever is on the clipboard.
const OPT_COPY_FIRST: &str = "qrd-copy-first";
/// How long a paste shortcut waits at most, and any other key press or click. A large image takes
/// a while to read and compress; typing should not stand still for it.
const PASTE_LIMIT: Duration = Duration::from_secs(5);
const OTHER_LIMIT: Duration = Duration::from_secs(1);

lazy_static::lazy_static! {
    pub static ref LOCAL_COPY: CopyGate = CopyGate::new(change_count);
}

/// A number that moves with every change of the clipboard, where it is cheap to read and the
/// listener would notice too late: on macOS. On Windows and Linux the system tells it at once.
fn change_count() -> Option<i64> {
    #[cfg(target_os = "macos")]
    return Some(crate::platform::macos::clipboard_change_count());
    #[cfg(not(target_os = "macos"))]
    None
}

/// Changes of the local clipboard: how many there were, and how many are sent.
pub struct CopyGate {
    count: fn() -> Option<i64>,
    inner: Mutex<Inner>,
    done: watch::Sender<u64>,
}

#[derive(Default)]
struct Inner {
    /// Wakes the thread that sends the clipboard. None: it does not run.
    wake: Option<Box<dyn Fn(CallbackResult) + Send>>,
    /// Which run of that thread this is.
    run: u64,
    noticed: u64,
    done: u64,
    /// `count` at the last change noticed, and at the last one sent.
    noticed_count: Option<i64>,
    done_count: Option<i64>,
    /// The counts, first to last, that a write of ours stands for. See [`CopyGate::write_own`].
    own: Option<(i64, i64)>,
}

impl Inner {
    /// What is on the clipboard came from another computer, through us.
    fn is_own(&self, count: Option<i64>) -> bool {
        matches!((self.own, count), (Some((first, last)), Some(n)) if first <= n && n <= last)
    }
}

/// A change that is being read. See [`CopyGate::begin`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Reading {
    change: u64,
    count: Option<i64>,
}

impl CopyGate {
    fn new(count: fn() -> Option<i64>) -> Self {
        Self {
            count,
            inner: Default::default(),
            done: watch::channel(0).0,
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The thread that sends the clipboard starts. What is on the clipboard now was copied before
    /// and does not count. Returns the run, for [`Self::stop`].
    pub fn start(&self, wake: impl Fn(CallbackResult) + Send + 'static) -> u64 {
        let (run, done) = {
            let mut i = self.inner();
            let count = (self.count)();
            i.wake = Some(Box::new(wake));
            i.run += 1;
            i.done = i.noticed;
            i.noticed_count = count;
            i.done_count = count;
            (i.run, i.done)
        };
        self.done.send_replace(done);
        run
    }

    /// It ended; nobody has to wait for it any more.
    pub fn stop(&self, run: u64) {
        let done = {
            let mut i = self.inner();
            if i.run != run {
                return;
            }
            i.wake = None;
            i.done = i.noticed;
            i.done
        };
        self.done.send_replace(done);
    }

    /// The listener saw a change. To be called before the thread is told.
    pub fn noticed(&self) {
        let mut i = self.inner();
        let count = (self.count)();
        if i.is_own(count) {
            return;
        }
        // The change a key press has already asked for.
        if count.is_none() || count != i.noticed_count {
            i.noticed += 1;
            i.noticed_count = count;
        }
    }

    /// The thread is about to read the clipboard. None: this change was sent already.
    pub fn begin(&self) -> Option<Reading> {
        let (r, own) = {
            let i = self.inner();
            let r = Reading {
                change: i.noticed,
                count: (self.count)(),
            };
            let own = i.is_own(r.count);
            if !own && (r.count.is_none() || r.count != i.done_count) {
                return Some(r);
            }
            (r, own)
        };
        // Not "sent" if it is ours: should that write fail, there has to be another look.
        self.finish(r, !own);
        None
    }

    /// What was read is in the queue of every session that takes it. `there` = false: there was
    /// nothing yet. Nobody waits any more, but the listener's word leads to another look.
    pub fn finish(&self, r: Reading, there: bool) {
        let done = {
            let mut i = self.inner();
            i.done = i.done.max(r.change);
            i.done_count = r.count.filter(|_| there);
            i.done
        };
        self.done.send_replace(done);
    }

    /// The change that is not sent yet, if any; makes sure that somebody is at it.
    fn pending(&self) -> Option<u64> {
        let mut i = self.inner();
        let wake = i.wake.as_ref()?;
        let count = (self.count)();
        let news = count != i.done_count && count != i.noticed_count && !i.is_own(count);
        if count.is_some() && news {
            wake(CallbackResult::Next);
            i.noticed += 1;
            i.noticed_count = count;
        }
        (i.noticed > i.done).then_some(i.noticed)
    }

    fn is_done(&self, change: u64) -> bool {
        self.inner().done >= change
    }

    /// Writes what another computer sent, so that no input waits for it: only reading it back
    /// would tell that it is ours, and a large picture takes long to read.
    ///
    /// `clear` empties the clipboard and returns the count after that; `write` empties it once
    /// more and fills it, which is one more change. A third one is somebody else's copy, and is
    /// read as usual. One that came before `clear` is gone from this clipboard in any case.
    pub fn write_own<T>(
        &self,
        clear: impl FnOnce() -> i64,
        write: impl FnOnce() -> ResultType<T>,
    ) -> ResultType<T> {
        /// Also when `write` panics.
        struct Written<'a>(&'a CopyGate, i64, bool);
        impl Drop for Written<'_> {
            fn drop(&mut self) {
                let mut i = self.0.inner();
                if self.2 && (self.0.count)() == Some(self.1) {
                    i.own = Some((self.1, self.1));
                    return;
                }
                // It failed, or there is a new copy already. The listener may have asked while
                // that still looked like ours.
                i.own = None;
                if let Some(wake) = &i.wake {
                    wake(CallbackResult::Next);
                }
            }
        }
        let mut written = {
            // Nobody sees the new count before it is known as ours.
            let mut i = self.inner();
            let first = clear();
            i.own = Some((first, first + 1));
            Written(self, first + 1, false)
        };
        let res = write();
        written.2 = res.is_ok();
        res
    }
}

/// One per session, in the task that sends its input.
pub struct InputHold {
    gate: &'static CopyGate,
    done: watch::Receiver<u64>,
    shortcuts: Shortcuts,
    /// With each, whether it is a paste shortcut.
    queue: VecDeque<(Message, bool)>,
    /// The change the queue waits for, since when, and for how long at most.
    waiting: Option<(u64, Instant, Duration)>,
    /// Waited for in vain up to here, by a paste and by other input: not again.
    paste_gave_up: u64,
    other_gave_up: u64,
    paste_limit: Duration,
    other_limit: Duration,
}

impl Default for InputHold {
    fn default() -> Self {
        Self::new(&LOCAL_COPY)
    }
}

impl InputHold {
    fn new(gate: &'static CopyGate) -> Self {
        Self {
            gate,
            done: gate.done.subscribe(),
            shortcuts: Default::default(),
            queue: Default::default(),
            waiting: None,
            paste_gave_up: 0,
            other_gave_up: 0,
            paste_limit: PASTE_LIMIT,
            other_limit: OTHER_LIMIT,
        }
    }

    pub fn enabled() -> bool {
        LocalConfig::get_option(OPT_COPY_FIRST) != "N"
    }

    /// `msg` is about to be sent. Returns it if it may go now, else it is kept. `platform`: of the
    /// other side, whose key codes these are. `synced`: this session gets the local clipboard.
    pub fn pass(
        &mut self,
        msg: Message,
        platform: impl FnOnce() -> String,
        synced: impl FnOnce() -> bool,
    ) -> Option<Message> {
        // (may paste, is a paste shortcut)
        let (presses, paste) = match &msg.union {
            Some(message::Union::KeyEvent(e)) => {
                let key = crate::qrd_held::position_on(e, &platform());
                let presses = e.down || e.press;
                let paste = presses && self.shortcuts.is_paste(e, key);
                if self.shortcuts.note(e, key) {
                    // Pastes nothing by itself, but often comes right before the key that does.
                    if presses && self.waiting.is_none() && synced() {
                        self.gate.pending();
                    }
                    return self.keep_if_waiting(msg, false);
                }
                (presses, paste)
            }
            Some(message::Union::MouseEvent(e)) => (
                e.mask & crate::input::MOUSE_TYPE_MASK == crate::input::MOUSE_TYPE_DOWN,
                false,
            ),
            Some(message::Union::PointerDeviceEvent(_)) => (false, false),
            _ => return Some(msg),
        };
        self.press(msg, presses, paste, synced)
    }

    fn press(
        &mut self,
        msg: Message,
        presses: bool,
        paste: bool,
        synced: impl FnOnce() -> bool,
    ) -> Option<Message> {
        if let Some((_, _, limit)) = &mut self.waiting {
            if paste {
                *limit = self.paste_limit;
            }
        } else if presses && synced() {
            if let Some(change) = self.gate.pending() {
                let (gave_up, limit) = if paste {
                    (self.paste_gave_up, self.paste_limit)
                } else {
                    (self.other_gave_up, self.other_limit)
                };
                if change > gave_up {
                    self.waiting = Some((change, Instant::now(), limit));
                }
            }
        }
        self.keep_if_waiting(msg, paste)
    }

    fn keep_if_waiting(&mut self, msg: Message, paste: bool) -> Option<Message> {
        if self.waiting.is_none() {
            return Some(msg);
        }
        self.queue.push_back((msg, paste));
        None
    }

    pub fn is_waiting(&self) -> bool {
        self.waiting.is_some()
    }

    /// Until what is kept may go. Nothing is lost if the future is dropped.
    pub async fn ready(&mut self) {
        while let Some((change, since, limit)) = self.waiting {
            if self.gate.is_done(change) {
                return;
            }
            let changed = self.done.changed();
            if hbb_common::tokio::time::timeout_at(since + limit, changed)
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// After [`Self::ready`], and after the clipboard was taken from the session's queue: what may
    /// go now. The first goes as it is; before a later paste there may be a newer clipboard, and
    /// then it is kept, with all that follows.
    pub fn release(&mut self, synced: impl Fn() -> bool) -> Vec<Message> {
        if let Some((change, since, limit)) = self.waiting.take() {
            if !self.gate.is_done(change) {
                log::warn!("Input goes on without the local clipboard, not read in {limit:?}");
                self.other_gave_up = self.other_gave_up.max(change);
                if limit == self.paste_limit {
                    self.paste_gave_up = self.paste_gave_up.max(change);
                }
            } else if since.elapsed() > Duration::from_millis(300) {
                log::info!("Input waited {:?} for the local clipboard", since.elapsed());
            }
        }
        let mut out = vec![];
        for (n, (msg, paste)) in std::mem::take(&mut self.queue).into_iter().enumerate() {
            out.extend(self.press(msg, paste && n > 0, paste, &synced));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::sync::{
        atomic::{AtomicI64, Ordering},
        mpsc::{channel, Receiver},
    };

    /// A gate with a counter of its own; `$count` moves when something is copied.
    macro_rules! gate {
        ($count:ident, $gate:ident, $wake:ident) => {
            static $count: AtomicI64 = AtomicI64::new(7);
            let $gate: &'static CopyGate = Box::leak(Box::new(CopyGate::new(|| {
                Some($count.load(Ordering::SeqCst))
            })));
            let (tx, $wake) = channel();
            $gate.start(move |r| drop(tx.send(r)));
        };
    }

    fn key(k: rdev::Key, down: bool) -> Message {
        let mut e = KeyEvent {
            down,
            mode: KeyboardMode::Map.into(),
            ..Default::default()
        };
        e.set_chr(rdev::win_scancode_from_key(k).unwrap());
        let mut m = Message::new();
        m.set_key_event(e);
        m
    }

    fn mouse(mask: i32) -> Message {
        let mut m = Message::new();
        m.set_mouse_event(MouseEvent {
            mask,
            ..Default::default()
        });
        m
    }

    fn pass(h: &mut InputHold, m: &Message) -> bool {
        h.pass(m.clone(), || "Windows".to_owned(), || true)
            .is_some()
    }

    fn woken(wake: &Receiver<CallbackResult>) -> usize {
        wake.try_iter().count()
    }

    #[test]
    fn qrd_nothing_waits_while_the_clipboard_is_the_same() {
        gate!(COUNT, gate, wake);
        let mut h = InputHold::new(gate);
        for m in [
            key(rdev::Key::ControlLeft, true),
            key(rdev::Key::KeyV, true),
            key(rdev::Key::KeyV, false),
            mouse(1 << 3 | 1),
            mouse(1 << 3 | 2),
        ] {
            assert!(pass(&mut h, &m));
        }
        assert_eq!(woken(&wake), 0);
    }

    #[tokio::test]
    async fn qrd_a_paste_right_after_a_copy_waits_and_the_order_stays() {
        gate!(COUNT, gate, wake);
        let mut h = InputHold::new(gate);
        COUNT.store(8, Ordering::SeqCst);
        // The modifier goes out at once, and already gets the clipboard read.
        assert!(pass(&mut h, &key(rdev::Key::ControlLeft, true)));
        assert_eq!(woken(&wake), 1);
        let kept = [
            key(rdev::Key::KeyV, true),
            mouse(0),
            key(rdev::Key::KeyV, false),
            key(rdev::Key::ControlLeft, false),
        ];
        for m in &kept {
            assert!(!pass(&mut h, m));
        }
        // Anything else is not input and goes past, the clipboard above all.
        let mut clip = Message::new();
        clip.set_multi_clipboards(Default::default());
        assert!(pass(&mut h, &clip));

        let still = tokio::time::timeout(Duration::from_millis(30), h.ready()).await;
        assert!(still.is_err());
        let r = gate.begin().unwrap();
        gate.finish(r, true);
        tokio::time::timeout(Duration::from_secs(1), h.ready())
            .await
            .unwrap();
        assert_eq!(h.release(|| true), kept);
        assert!(!h.is_waiting());
        // The listener is late: the same change is not sent twice.
        gate.noticed();
        assert_eq!(gate.begin(), None);
        assert!(pass(&mut h, &key(rdev::Key::KeyV, true)));
    }

    /// Fifty times: copied, and pasted before the listener noticed. The thread that sends and the
    /// session are the real ones except for the clipboard itself, which takes a while to read.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_fifty_pastes_right_after_a_copy_all_get_the_new_clipboard() {
        gate!(COUNT, gate, wake);
        let (out, mut queue) = tokio::sync::mpsc::unbounded_channel::<Message>();
        let to_session = out.clone();
        let sender = std::thread::spawn(move || {
            while let Ok(CallbackResult::Next) = wake.recv() {
                let Some(r) = gate.begin() else { continue };
                std::thread::sleep(Duration::from_millis(5));
                let mut m = Message::new();
                m.set_clipboard(Clipboard {
                    width: r.count.unwrap() as i32,
                    ..Default::default()
                });
                to_session.send(m).ok();
                gate.finish(r, true);
            }
        });
        let mut h = InputHold::new(gate);
        let mut sent = vec![];
        for n in 0..50 {
            COUNT.store(100 + n, Ordering::SeqCst);
            for m in [
                key(rdev::Key::ControlLeft, true),
                key(rdev::Key::KeyV, true),
                key(rdev::Key::KeyV, false),
                key(rdev::Key::ControlLeft, false),
            ] {
                out.send(m).ok();
            }
            loop {
                let mut m = tokio::select! {
                    Some(m) = queue.recv() => vec![m],
                    _ = h.ready(), if h.is_waiting() => vec![],
                };
                if m.is_empty() {
                    while let Ok(m) = queue.try_recv() {
                        if let Some(m) = h.pass(m, || "Windows".to_owned(), || true) {
                            sent.push(m);
                        }
                    }
                    sent.extend(h.release(|| true));
                }
                for m in m.drain(..) {
                    if let Some(m) = h.pass(m, || "Windows".to_owned(), || true) {
                        sent.push(m);
                    }
                }
                if sent.last() == Some(&key(rdev::Key::ControlLeft, false)) {
                    break;
                }
            }
            let of_v = sent
                .iter()
                .position(|m| *m == key(rdev::Key::KeyV, true))
                .unwrap();
            let clip = sent[..of_v].iter().rev().find(|m| m.has_clipboard());
            assert_eq!(clip.unwrap().clipboard().width, 100 + n as i32);
            sent.clear();
        }
        gate.stop(1);
        drop(out);
        sender.join().unwrap();
    }

    #[tokio::test]
    async fn qrd_the_wait_ends_and_is_not_repeated() {
        gate!(COUNT, gate, _wake);
        let mut h = InputHold::new(gate);
        h.other_limit = Duration::from_millis(40);
        h.paste_limit = Duration::from_millis(120);
        COUNT.store(8, Ordering::SeqCst);
        // A right click: the menu it opens may paste.
        let t = Instant::now();
        assert!(!pass(&mut h, &mouse(2 << 3 | 1)));
        h.ready().await;
        assert!(t.elapsed() >= h.other_limit && t.elapsed() < h.paste_limit);
        assert_eq!(h.release(|| true).len(), 1);
        assert!(pass(&mut h, &mouse(1 << 3 | 1)));
        // A paste has more patience, also when it comes while something else waits.
        pass(&mut h, &key(rdev::Key::ControlLeft, true));
        let t = Instant::now();
        assert!(!pass(&mut h, &key(rdev::Key::KeyV, true)));
        h.ready().await;
        assert!(t.elapsed() >= h.paste_limit);
        h.release(|| true);
        assert!(pass(&mut h, &key(rdev::Key::KeyV, true)));
    }

    #[test]
    fn qrd_sessions_without_the_clipboard_do_not_wait() {
        gate!(COUNT, gate, wake);
        let mut h = InputHold::new(gate);
        COUNT.store(8, Ordering::SeqCst);
        let click = mouse(1 << 3 | 1);
        assert!(h.pass(click.clone(), String::new, || false).is_some());
        assert_eq!(woken(&wake), 0);
        // Nobody sends the clipboard any more.
        assert!(!pass(&mut h, &click));
        gate.stop(1);
        assert!(gate.is_done(h.waiting.unwrap().0));
        h.release(|| true);
        assert!(pass(&mut h, &click));
    }

    /// Copied again while the first one is still being read.
    #[test]
    fn qrd_a_copy_during_the_reading_counts() {
        gate!(COUNT, gate, _wake);
        gate.noticed();
        COUNT.store(8, Ordering::SeqCst);
        gate.noticed();
        let first = gate.begin().unwrap();
        COUNT.store(9, Ordering::SeqCst);
        let second = gate.pending().unwrap();
        gate.finish(first, true);
        assert!(!gate.is_done(second));
        assert_eq!(gate.pending(), Some(second));
        gate.finish(gate.begin().unwrap(), true);
        assert!(gate.is_done(second));
        assert_eq!(gate.pending(), None);
    }

    /// Two pastes are kept, and another copy came before the second.
    #[test]
    fn qrd_a_kept_paste_waits_for_a_newer_copy() {
        gate!(COUNT, gate, _wake);
        let mut h = InputHold::new(gate);
        pass(&mut h, &key(rdev::Key::ControlLeft, true));
        COUNT.store(8, Ordering::SeqCst);
        let (down, up) = (key(rdev::Key::KeyV, true), key(rdev::Key::KeyV, false));
        let ctrl_up = key(rdev::Key::ControlLeft, false);
        for m in [&down, &up, &down, &up, &ctrl_up] {
            assert!(!pass(&mut h, m));
        }
        gate.finish(gate.begin().unwrap(), true);
        COUNT.store(9, Ordering::SeqCst);
        assert_eq!(h.release(|| true), [down.clone(), up.clone()]);
        assert_eq!(h.waiting.unwrap().2, PASTE_LIMIT);
        gate.finish(gate.begin().unwrap(), true);
        assert_eq!(h.release(|| true), [down.clone(), up, ctrl_up]);

        // The same behind a click.
        COUNT.store(10, Ordering::SeqCst);
        let click = mouse(1 << 3 | 1);
        assert!(!pass(&mut h, &click));
        pass(&mut h, &key(rdev::Key::ControlLeft, true));
        assert!(!pass(&mut h, &down));
        gate.finish(gate.begin().unwrap(), true);
        COUNT.store(11, Ordering::SeqCst);
        assert_eq!(h.release(|| true).len(), 2);
        assert!(h.is_waiting());
    }

    /// The app cleared the clipboard and is slow to fill it.
    #[test]
    fn qrd_an_empty_read_is_looked_at_again() {
        gate!(COUNT, gate, _wake);
        let mut h = InputHold::new(gate);
        COUNT.store(8, Ordering::SeqCst);
        let click = mouse(1 << 3 | 1);
        assert!(!pass(&mut h, &click));
        gate.finish(gate.begin().unwrap(), false);
        h.release(|| true);
        assert!(pass(&mut h, &click));
        // Now the listener says so.
        gate.noticed();
        gate.finish(gate.begin().unwrap(), true);
        assert_eq!(gate.begin(), None);
    }

    /// A picture that the other side sent: neither while it is written nor after that.
    #[test]
    fn qrd_what_we_write_ourselves_holds_nothing_back() {
        gate!(COUNT, gate, wake);
        let add = || COUNT.fetch_add(1, Ordering::SeqCst) + 1;
        let mut h = InputHold::new(gate);
        let paste = key(rdev::Key::KeyV, true);
        pass(&mut h, &key(rdev::Key::ControlLeft, true));
        let mut free = |gate: &CopyGate| {
            gate.noticed();
            let free = pass(&mut h, &paste) && pass(&mut h, &mouse(1 << 3 | 1));
            free && gate.begin().is_none()
        };
        for _ in 0..3 {
            gate.write_own(add, || {
                assert!(free(gate));
                add();
                assert!(free(gate));
                Ok(())
            })
            .unwrap();
            assert!(free(gate));
        }
        assert_eq!(woken(&wake), 0);
        // The next copy made here counts.
        add();
        assert!(!pass(&mut h, &paste));
        assert_eq!(woken(&wake), 1);
        assert!(gate.begin().is_some());
    }

    /// Copied here before, during or right after such a write, or the write failed.
    #[test]
    fn qrd_a_copy_around_our_own_write_is_not_missed() {
        gate!(COUNT, gate, wake);
        let add = || COUNT.fetch_add(1, Ordering::SeqCst) + 1;
        let paste = key(rdev::Key::KeyV, true);
        let ctrl = key(rdev::Key::ControlLeft, true);
        // A paste waits for a copy that is overwritten: it goes on, with what is there now.
        let mut h = InputHold::new(gate);
        pass(&mut h, &ctrl);
        add();
        assert!(!pass(&mut h, &paste));
        let own = || {
            add();
            Ok(())
        };
        gate.write_own(add, own).unwrap();
        assert_eq!(gate.begin(), None);
        assert_eq!(h.release(|| true).len(), 1);

        // While it was written, and the listener asked at the wrong moment.
        let during = || {
            add();
            gate.noticed();
            assert_eq!(gate.begin(), None);
            add();
            Ok(())
        };
        gate.write_own(add, during).unwrap();
        woken(&wake);
        let r = gate.begin().expect("the copy made meanwhile");
        gate.finish(r, true);

        // Refused before it emptied the clipboard: the one more change is a copy made here.
        let failed = || -> ResultType<()> {
            add();
            assert_eq!(gate.begin(), None);
            hbb_common::bail!("refused")
        };
        gate.write_own(add, failed).unwrap_err();
        assert_eq!(woken(&wake), 1);
        assert!(!pass(&mut h, &paste));
        assert!(gate.begin().is_some());
    }

    /// Windows and Linux: no counter, the listener says so at once.
    #[test]
    fn qrd_without_a_counter_the_listener_decides() {
        let gate: &'static CopyGate = Box::leak(Box::new(CopyGate::new(|| None)));
        let (tx, wake) = channel();
        gate.start(move |r| drop(tx.send(r)));
        let mut h = InputHold::new(gate);
        assert!(pass(&mut h, &mouse(1 << 3 | 1)));
        gate.noticed();
        let r = gate.begin().unwrap();
        assert!(!pass(&mut h, &mouse(1 << 3 | 1)));
        gate.finish(r, true);
        h.release(|| true);
        assert!(pass(&mut h, &mouse(1 << 3 | 1)));
        assert_eq!(woken(&wake), 0);
    }
}
