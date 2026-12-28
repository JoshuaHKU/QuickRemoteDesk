//! Types an OS password here when a controller asks for it (doc 70 §1), and only where it belongs.
//!
//! This device decides, not the controller: only it can see whether the screen is locked at the very
//! moment. The connection's loop calls [`OsPassword::ask`] and, for each look at the screen,
//! [`OsPassword::seen`]; both are quick, the waiting happens in a task that sends a [`Seen`]. Any doubt
//! means that nothing is typed. The password is in no log, audit or answer, and wiped after use.
//!
//! 控制端请求时在本机输入系统密码（文档 70 §1），并且只输在该输的地方。
//!
//! 由本机而不是控制端决定：只有本机看得到这一刻是否锁屏。连接的主循环调用 [`OsPassword::ask`]，每查一次
//! 屏幕状态再调用 [`OsPassword::seen`]；两者都很快，等待放在另一个任务里，由它发来 [`Seen`]。有任何疑问都
//! 不输入。密码不进日志、审计和应答，用完清零。

use super::qrd_lock_state::{look, LockState};
use hbb_common::{
    log,
    message_proto::{qrd_os_password_result::Result as Answer, *},
    tokio::{self, sync::mpsc, task::JoinHandle, time::Instant},
};
use std::{future::Future, time::Duration};
use zeroize::Zeroizing;

pub(super) type Secret = Zeroizing<String>;

/// After typing once, the next one has to wait this long: a second password would go wherever the
/// first one led.
const AGAIN: Duration = Duration::from_secs(5);
/// From waking the lock screen until its password field is there.
pub(super) const WAKE: Duration = Duration::from_millis(1200);
/// A look at the screen is worth nothing after this. The loop or the input thread may have been
/// busy meanwhile.
const FRESH: Duration = Duration::from_millis(500);

/// What was found, and when.
pub(super) struct Seen {
    pub state: LockState,
    pub at: Instant,
}

/// What the connection may do at this moment. Asked again before each step, since a permission can
/// be taken away in between.
///
/// 连接此刻的权限。每一步之前都重新取，因为中途可能被收回。
#[derive(Clone, Copy)]
pub(super) struct Rights {
    pub authorized: bool,
    /// Remote control, not files, terminal, camera or a tunnel.
    pub remote_control: bool,
    pub keyboard: bool,
    pub view_only: bool,
    pub browser: bool,
    /// An AI assistant operates the session, and this device does not allow that.
    pub agent_refused: bool,
}

impl Rights {
    fn allow(&self) -> bool {
        self.authorized
            && self.remote_control
            && self.keyboard
            && !self.view_only
            && !self.browser
            && !self.agent_refused
    }
}

/// What the loop has to do after a look.
#[derive(PartialEq)]
pub(super) enum Next {
    Reply(Reply),
    /// Bring up the password field with the mouse, wait `WAKE` and look again.
    Wake,
    /// Hand it to the input thread, together with the time of the look.
    Type(Typing),
}

/// An answer, and whether the request was made by hand.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Reply(pub Answer, pub bool);

/// A password on its way to the keyboard.
#[derive(PartialEq)]
pub(super) struct Typing {
    pub password: Secret,
    pub by_hand: bool,
}

impl std::fmt::Debug for Next {
    /// Never the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reply(answer) => write!(f, "{answer:?}"),
            Self::Wake => f.write_str("Wake"),
            Self::Type(_) => f.write_str("Type"),
        }
    }
}

struct Job {
    password: Secret,
    by_hand: bool,
    anyway: bool,
    woken: bool,
}

/// The requests of one connection, one at a time.
pub(super) struct OsPassword {
    job: Option<Job>,
    typed: Option<Instant>,
    /// The state the last request by hand was refused for: after one made by itself nobody was asked
    /// anything. A confirmation holds for this one only: who
    /// agreed to type at the login screen did not agree to type into the desktop behind it.
    ///
    /// 上一次手动请求因为哪种状态没有输入（自动请求被拒时没有问过用户，不算）。用户的确认只对这一种有效：同意在登录界面输入，不等于同意输进登录后的桌面。
    refused: Option<LockState>,
    task: Option<JoinHandle<()>>,
    tx: mpsc::UnboundedSender<Seen>,
}

impl OsPassword {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Seen>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let new = Self {
            job: None,
            typed: None,
            refused: None,
            task: None,
            tx,
        };
        (new, rx)
    }

    /// Takes a request, or says why not. After `Ok` the caller has to call [`Self::look_after`].
    ///
    /// 接受一次请求，或说明为什么不接受。返回 `Ok` 后调用者要调用 [`Self::look_after`]。
    pub fn ask(
        &mut self,
        mut request: QrdOsPassword,
        rights: Rights,
        now: Instant,
    ) -> Result<(), Reply> {
        let by_hand = request.by_hand;
        let password = Secret::new(std::mem::take(&mut request.password));
        if !rights.allow() || password.is_empty() || request.anyway && !request.by_hand {
            return Err(Reply(Answer::NOT_ALLOWED, by_hand));
        }
        let just_typed = |t: Instant| now.saturating_duration_since(t) < AGAIN;
        if self.job.is_some() || self.typed.map_or(false, just_typed) {
            return Err(Reply(Answer::BUSY, by_hand));
        }
        self.job = Some(Job {
            password,
            by_hand,
            anyway: request.anyway,
            woken: false,
        });
        Ok(())
    }

    /// Looks at the screen once `first` is done, without holding up anybody. A look still under way
    /// is given up: each request has one at a time, and its result would be taken for the new one's.
    ///
    /// 等 `first` 完成后查一次屏幕状态，不占用任何人。还没查完的旧任务会被取消：每个请求同一时刻只查一次，
    /// 否则旧结果会被当成新的。
    pub fn look_after(&mut self, first: impl Future<Output = ()> + Send + 'static) {
        let tx = self.tx.clone();
        let task = tokio::spawn(async move {
            first.await;
            let state = look().await;
            let at = Instant::now();
            tx.send(Seen { state, at }).ok();
        });
        if let Some(old) = self.task.replace(task) {
            old.abort();
        }
    }

    /// Decides after a look. Only on a lock screen is the mouse moved: anywhere else the click could
    /// hit something, or take the cursor out of the field the user chose. Then the screen is looked at
    /// once more, for somebody may have unlocked it while we waited.
    ///
    /// 每查一次状态后决定下一步。只有锁屏时才动鼠标：在别处点击可能误点东西，或把光标移出用户选好的输入框。
    /// 动过之后再查一次，因为等待期间可能有人解了锁。
    pub fn seen(&mut self, state: LockState, rights: Rights, now: Instant) -> Option<Next> {
        let mut job = self.job.take()?;
        let by_hand = job.by_hand;
        let reply = |answer| Some(Next::Reply(Reply(answer, by_hand)));
        if !rights.allow() {
            return reply(Answer::NOT_ALLOWED);
        }
        let refusal = match state {
            LockState::Locked if job.woken => return Some(self.type_it(job, now)),
            LockState::Locked => {
                job.woken = true;
                self.job = Some(job);
                return Some(Next::Wake);
            }
            // Its field is for the password of an administrator, and Return would mean consent.
            // 那里要的是管理员密码，而回车等于同意提权。
            LockState::SecurePrompt => return reply(Answer::SECURE_PROMPT),
            LockState::LoginScreen => Answer::LOGIN_SCREEN,
            LockState::Unlocked => Answer::NOT_LOCKED,
            LockState::Unknown => Answer::UNKNOWN,
        };
        if job.anyway && self.refused == Some(state) {
            return Some(self.type_it(job, now));
        }
        if by_hand {
            self.refused = Some(state);
        }
        reply(refusal)
    }

    fn type_it(&mut self, job: Job, now: Instant) -> Next {
        self.typed = Some(now);
        self.refused = None;
        Next::Type(Typing {
            password: job.password,
            by_hand: job.by_hand,
        })
    }
}

impl Drop for OsPassword {
    /// The connection is over: no more clicks from it.
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// A piece of work for the thread that injects input.
pub(super) type Work = Box<dyn FnOnce() + Send>;

/// Whether a look at the screen still counts.
fn fresh(seen: Instant, now: Instant) -> bool {
    let age = now.saturating_duration_since(seen);
    if age > FRESH {
        log::warn!("OS password: the screen was looked at {age:?} ago, too long");
    }
    age <= FRESH
}

/// Types with `type_it` where `run` takes the work, unless the look at the screen is too old by then.
/// On macOS that is the main thread, which may have been busy while somebody unlocked the screen; so
/// the time is checked there, right before the first key, and the answer comes from there too.
/// `type_it` says whether the system took the keys.
///
/// 由 `run` 把活交给真正输入的线程，用 `type_it` 输入；到那时如果查状态已是太久以前的事，就不输入。在 macOS
/// 上那是主线程，它堵着的时候可能有人解了锁，所以要在那里、按第一个键之前核对时间，应答也由那里给出。
/// `type_it` 返回系统是否收下了按键。
pub(super) fn type_if_fresh(
    password: Secret,
    seen: Instant,
    clock: impl Fn() -> Instant + Send + 'static,
    run: impl FnOnce(Work),
    type_it: impl FnOnce(Secret) -> bool + Send + 'static,
    tell: impl FnOnce(Answer) + Send + 'static,
) {
    // Do not queue what is hopeless.
    if !fresh(seen, clock()) {
        return tell(Answer::UNKNOWN);
    }
    run(Box::new(move || {
        tell(if !fresh(seen, clock()) {
            Answer::UNKNOWN
        } else if type_it(password) {
            Answer::TYPED
        } else {
            log::warn!("OS password: the system did not take the keys");
            Answer::NOT_ALLOWED
        })
    }));
}

/// The same for the clicks that wake a lock screen: late ones would hit the desktop behind it.
///
/// 唤醒锁屏的点击也一样：来晚了会点到解锁后的桌面上。
pub(super) fn click_if_fresh(
    seen: Instant,
    clock: impl Fn() -> Instant + Send + 'static,
    run: impl FnOnce(Work),
    click: impl FnOnce() + Send + 'static,
) {
    run(Box::new(move || {
        if fresh(seen, clock()) {
            click();
        }
    }));
}

/// Wayland has no keys for other characters: they would go through the clipboard, stay there, and be
/// read by any program.
///
/// Wayland 上其他字符没有对应按键，只能经剪贴板粘贴；密码会留在剪贴板里，任何程序都读得到。
#[cfg(any(target_os = "linux", test))]
pub(super) fn needs_the_clipboard(password: &str) -> bool {
    !password.chars().all(|c| (' '..='~').contains(&c))
}

pub(super) fn answer(Reply(result, by_hand): Reply) -> Message {
    let mut misc = Misc::new();
    misc.set_qrd_os_password_result(QrdOsPasswordResult {
        result: result.into(),
        by_hand,
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_misc(misc);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use LockState::*;

    /// Not a real password.
    const FAKE: &str = "not-a-real-password";
    const MAY: Rights = Rights {
        authorized: true,
        remote_control: true,
        keyboard: true,
        view_only: false,
        browser: false,
        agent_refused: false,
    };

    fn request(by_hand: bool, anyway: bool) -> QrdOsPassword {
        QrdOsPassword {
            password: FAKE.into(),
            by_hand,
            anyway,
            ..Default::default()
        }
    }

    /// What the device did: whether it moved the mouse, whether it typed, and what it said.
    #[derive(Debug, PartialEq)]
    struct Did(bool, bool, Answer);

    /// Runs one request against the screen states given, one for each look.
    fn run(o: &mut OsPassword, r: QrdOsPassword, states: &[LockState], now: Instant) -> Did {
        let by_hand = r.by_hand;
        if let Err(Reply(e, hand)) = o.ask(r, MAY, now) {
            assert_eq!(hand, by_hand);
            assert!(states.is_empty(), "not even looked");
            return Did(false, false, e);
        }
        let mut mouse = false;
        for (i, state) in states.iter().enumerate() {
            let last = i + 1 == states.len();
            match o.seen(*state, MAY, now).unwrap() {
                Next::Wake => mouse = true,
                Next::Reply(Reply(e, hand)) => {
                    assert!(last && hand == by_hand);
                    return Did(mouse, false, e);
                }
                Next::Type(p) => {
                    assert!(last && *p.password == FAKE && p.by_hand == by_hand);
                    return Did(mouse, true, Answer::TYPED);
                }
            }
        }
        panic!("no answer after {states:?}");
    }

    /// Doc 70 §1.3, the whole table, each cell with the mouse.
    #[test]
    fn qrd_os_password_in_every_state() {
        let now = Instant::now();
        let looks = |s: LockState| if s == Locked { vec![s, s] } else { vec![s] };
        let refusals = [
            (LoginScreen, Answer::LOGIN_SCREEN),
            (SecurePrompt, Answer::SECURE_PROMPT),
            (Unlocked, Answer::NOT_LOCKED),
            (Unknown, Answer::UNKNOWN),
        ];
        for by_hand in [false, true] {
            let mut o = OsPassword::new().0;
            let did = run(&mut o, request(by_hand, false), &looks(Locked), now);
            assert_eq!(did, Did(true, true, Answer::TYPED));
            for (state, answer) in refusals {
                let mut o = OsPassword::new().0;
                let did = run(&mut o, request(by_hand, false), &looks(state), now);
                assert_eq!(did, Did(false, false, answer), "{state:?} {by_hand}");
            }
        }
        // Confirmed: at once after the question, not after typing.
        for (state, answer) in refusals {
            let mut o = OsPassword::new().0;
            run(&mut o, request(true, false), &[state], now);
            let did = run(&mut o, request(true, true), &[state], now);
            let typed = state != SecurePrompt;
            let answer = if typed { Answer::TYPED } else { answer };
            assert_eq!(did, Did(false, typed, answer), "{state:?}");
        }
        let mut o = OsPassword::new().0;
        run(&mut o, request(true, false), &[Unknown], now);
        let did = run(&mut o, request(true, true), &[Locked, Locked], now);
        assert_eq!(did, Did(true, true, Answer::TYPED));
    }

    /// A confirmation is for what the user was told, on this connection.
    #[test]
    fn qrd_os_password_confirmed_for_another_state() {
        let now = Instant::now();
        let mut o = OsPassword::new().0;
        let anyway = || request(true, true);
        let did = run(&mut o, anyway(), &[Unlocked], now);
        assert_eq!(did, Did(false, false, Answer::NOT_LOCKED));
        let did = run(&mut o, anyway(), &[LoginScreen], now);
        assert_eq!(did, Did(false, false, Answer::LOGIN_SCREEN));
        // Somebody logged in while the question was open.
        let did = run(&mut o, anyway(), &[Unlocked], now);
        assert_eq!(did, Did(false, false, Answer::NOT_LOCKED));
        let did = run(&mut o, anyway(), &[Unlocked], now);
        assert_eq!(did, Did(false, true, Answer::TYPED));
    }

    #[test]
    fn qrd_os_password_unlocked_while_waiting() {
        let now = Instant::now();
        for (state, answer) in [
            (Unlocked, Answer::NOT_LOCKED),
            (Unknown, Answer::UNKNOWN),
            (LoginScreen, Answer::LOGIN_SCREEN),
            (SecurePrompt, Answer::SECURE_PROMPT),
        ] {
            for anyway in [false, true] {
                let mut o = OsPassword::new().0;
                let did = run(&mut o, request(true, anyway), &[Locked, state], now);
                assert_eq!(did, Did(true, false, answer));
            }
        }
    }

    #[test]
    fn qrd_os_password_needs_every_right() {
        let now = Instant::now();
        let without: [fn(&mut Rights); 6] = [
            |r| r.authorized = false,
            |r| r.remote_control = false,
            |r| r.keyboard = false,
            |r| r.view_only = true,
            |r| r.browser = true,
            |r| r.agent_refused = true,
        ];
        for take in without {
            let mut rights = MAY;
            take(&mut rights);
            let mut o = OsPassword::new().0;
            for r in [
                request(false, false),
                request(true, false),
                request(true, true),
            ] {
                let refused = Reply(Answer::NOT_ALLOWED, r.by_hand);
                assert_eq!(o.ask(r, rights, now), Err(refused));
            }
            assert!(o.seen(Locked, MAY, now).is_none(), "nothing was kept");
            // Taken away before the first look, and while waiting for the second.
            let refused = Some(Next::Reply(Reply(Answer::NOT_ALLOWED, true)));
            o.ask(request(true, false), MAY, now).unwrap();
            assert_eq!(o.seen(Locked, rights, now), refused);
            o.ask(request(true, false), MAY, now).unwrap();
            assert_eq!(o.seen(Locked, MAY, now), Some(Next::Wake));
            assert_eq!(o.seen(Locked, rights, now), refused);
        }
    }

    #[test]
    fn qrd_os_password_malformed_requests() {
        let now = Instant::now();
        let mut o = OsPassword::new().0;
        let refused = Did(false, false, Answer::NOT_ALLOWED);
        // Nobody can have confirmed what nobody clicked.
        assert_eq!(run(&mut o, request(false, true), &[], now), refused);
        for (by_hand, anyway) in [(false, false), (true, false), (true, true)] {
            let mut r = request(by_hand, anyway);
            r.password.clear();
            assert_eq!(run(&mut o, r, &[], now), refused);
        }
    }

    #[test]
    fn qrd_os_password_one_at_a_time() {
        let now = Instant::now();
        let busy = Did(false, false, Answer::BUSY);
        let mut o = OsPassword::new().0;
        o.ask(request(false, false), MAY, now).unwrap();
        assert_eq!(run(&mut o, request(true, false), &[], now), busy);
        assert_eq!(o.seen(Locked, MAY, now), Some(Next::Wake));
        assert_eq!(run(&mut o, request(true, true), &[], now), busy);
        assert!(matches!(o.seen(Locked, MAY, now), Some(Next::Type(_))));
        // Typed; nothing more within five seconds, not even confirmed.
        for r in [request(false, false), request(true, true)] {
            let soon = now + AGAIN - Duration::from_millis(1);
            assert_eq!(run(&mut o, r, &[], soon), busy);
        }
        let did = run(&mut o, request(true, false), &[Locked, Locked], now + AGAIN);
        assert_eq!(did, Did(true, true, Answer::TYPED));
    }

    /// Nobody was asked anything after a login, so there is nothing to confirm.
    #[test]
    fn qrd_os_password_refused_by_itself_is_no_question() {
        let now = Instant::now();
        let mut o = OsPassword::new().0;
        run(&mut o, request(false, false), &[Unlocked], now);
        let did = run(&mut o, request(true, true), &[Unlocked], now);
        assert_eq!(did, Did(false, false, Answer::NOT_LOCKED));
        // Nor does it undo a question that was asked.
        run(&mut o, request(false, false), &[LoginScreen], now);
        let did = run(&mut o, request(true, true), &[Unlocked], now);
        assert_eq!(did, Did(false, true, Answer::TYPED));
    }

    /// Hands the work over `queued` after the look and runs it `done` after it: what was typed, and
    /// the answers.
    fn type_at(queued: Duration, done: Duration, takes: bool) -> (usize, Vec<Answer>) {
        use std::sync::{Arc, Mutex};
        let seen = Instant::now();
        let clock = Arc::new(Mutex::new(seen + queued));
        let typed = Arc::new(Mutex::new(0));
        let answers = Arc::new(Mutex::new(Vec::new()));
        let mut work: Option<Work> = None;
        type_if_fresh(
            Secret::new(FAKE.into()),
            seen,
            {
                let clock = clock.clone();
                move || *clock.lock().unwrap()
            },
            |w| work = Some(w),
            {
                let typed = typed.clone();
                move |p| {
                    assert_eq!(*p, FAKE);
                    *typed.lock().unwrap() += 1;
                    takes
                }
            },
            {
                let answers = answers.clone();
                move |a| answers.lock().unwrap().push(a)
            },
        );
        if let Some(work) = work {
            assert!(answers.lock().unwrap().is_empty(), "not before it is done");
            *clock.lock().unwrap() = seen + done;
            work();
        }
        let result = (*typed.lock().unwrap(), answers.lock().unwrap().clone());
        result
    }

    /// The input thread was in time, but the main thread was busy: nothing is typed, and the answer
    /// does not say so.
    #[test]
    fn qrd_os_password_not_after_an_old_look() {
        let late = FRESH + Duration::from_millis(1);
        let zero = Duration::ZERO;
        assert_eq!(type_at(zero, zero, true), (1, vec![Answer::TYPED]));
        assert_eq!(type_at(zero, FRESH, true), (1, vec![Answer::TYPED]));
        assert_eq!(type_at(zero, late, true), (0, vec![Answer::UNKNOWN]));
        assert_eq!(type_at(late, late, true), (0, vec![Answer::UNKNOWN]));
        // The system refused the keys.
        assert_eq!(type_at(zero, zero, false), (1, vec![Answer::NOT_ALLOWED]));
    }

    #[test]
    fn qrd_os_password_no_late_click() {
        let seen = Instant::now();
        for (age, clicks) in [(FRESH, 1), (FRESH + Duration::from_millis(1), 0)] {
            let (tx, rx) = std::sync::mpsc::channel();
            let click = move || tx.send(()).unwrap();
            click_if_fresh(seen, move || seen + age, |work| work(), click);
            assert_eq!(rx.iter().count(), clicks);
        }
    }

    #[test]
    fn qrd_os_password_never_through_the_clipboard() {
        assert!(!needs_the_clipboard(" Az09~!\"\\"));
        for p in ["pässword", "密码", "tab\t", "line\n"] {
            assert!(needs_the_clipboard(p));
        }
    }

    /// The task tells the loop, and ends with the connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_os_password_looks_in_a_task() {
        let (mut o, mut rx) = OsPassword::new();
        let before = Instant::now();
        o.look_after(async {});
        assert!(rx.recv().await.unwrap().at >= before);
        let (tx, first) = tokio::sync::oneshot::channel::<()>();
        o.look_after(async move {
            let _tx = tx;
            std::future::pending::<()>().await;
        });
        drop(o);
        assert!(first.await.is_err());
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn qrd_os_password_answer_says_nothing_else() {
        for by_hand in [false, true] {
            let m = answer(Reply(Answer::NOT_LOCKED, by_hand));
            assert_eq!(m.misc().qrd_os_password_result().by_hand, by_hand);
        }
        let m = answer(Reply(Answer::NOT_LOCKED, true));
        let r = m.misc().qrd_os_password_result();
        assert_eq!(r.result.enum_value(), Ok(Answer::NOT_LOCKED));
        assert_eq!(
            format!(
                "{:?}",
                Next::Type(Typing {
                    password: Secret::new(FAKE.into()),
                    by_hand: true
                })
            ),
            "Type"
        );
    }
}
