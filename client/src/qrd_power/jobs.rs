//! The countdown before a restart or shutdown (doc 72 §7.4, §7.5). One at a time for the whole
//! computer. It does not belong to the connection that asked: that one often breaks while the
//! computer goes down, so its end stops nothing. The user at the computer can stop it, and so
//! can the device that asked, with the same request id.
//!
//! 重启、关机之前的倒计时（文档 72 §7.4、§7.5）。整台电脑同一时刻只有一个。它不属于发起它的连接：重启
//! 过程中断线很常见，所以断线不取消。电脑前的人可以取消，发起的设备用同一个 `request_id` 也可以取消。

use super::{error, exec};
use hbb_common::{
    log,
    tokio::{self, sync::watch, time::sleep},
};
use std::{
    collections::HashMap,
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};

/// A request id is good for one restart in this time; the same one again gets the answer it got.
const REMEMBER: Duration = Duration::from_secs(600);
/// Remembered requests; more only when a device of the account sends nonsense.
const MOST: usize = 200;
/// Once handed to the system the computer goes down within this time, or it does not.
const GOING_DOWN: Duration = Duration::from_secs(120);

/// Who or what cancelled a countdown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum By {
    /// The device that asked.
    Device(String),
    /// Somebody at the computer pressed "cancel".
    Here,
    /// Sharing or the service was stopped, with all that comes from outside.
    Stopped,
    /// This process is being replaced, and the countdown would end unnoticed with it.
    Restarting,
}

impl By {
    /// For the log and the alarm record.
    pub fn text(&self) -> &str {
        match self {
            Self::Device(id) => id,
            Self::Here => "at the computer",
            Self::Stopped => "sharing was stopped",
            Self::Restarting => "QRDesk was restarting",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Counting {
        until: Instant,
    },
    Cancelled(By),
    /// The system took the order.
    Handed(Instant),
    /// A code of `error`.
    Failed(&'static str),
}

/// What became of a wish to cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// It is not carried out, now or later.
    Yes,
    TooLate,
    /// It had failed anyway.
    Failed(&'static str),
    /// Another device's, or nothing is known of it.
    No,
}

/// Who asked, and for what: shown at the computer and written to the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub request_id: Vec<u8>,
    pub restart: bool,
    /// Verified: the device in the server's signed word.
    pub from: String,
    pub name: String,
    pub ip: String,
}

struct Job {
    order: Order,
    at: Instant,
    state: watch::Sender<State>,
}

#[derive(Default)]
struct Table {
    jobs: HashMap<Vec<u8>, Job>,
    /// This process exits next, see [`Jobs::leave`]. Under the same lock as the countdowns: one is
    /// either there to be cancelled, or not begun any more.
    ///
    /// 本进程随后退出，见 [`Jobs::leave`]。与倒计时在同一把锁里：一个倒计时要么已经登记、会被取消，要么不再开始。
    leaving: bool,
}

#[derive(Default)]
pub struct Jobs(Mutex<Table>);

lazy_static::lazy_static! {
    pub static ref JOBS: Jobs = Default::default();
}

pub enum Begin {
    /// To be counted down by `count_down`.
    New(watch::Receiver<State>),
    /// This id was used already: its state, and nothing is started.
    Known(watch::Receiver<State>),
    /// This process exits next, and the countdown would end with it: nothing is started.
    Leaving,
}

impl Jobs {
    /// Between two tests that share `JOBS`.
    #[cfg(test)]
    pub fn clear(&self) {
        *self.0.lock().unwrap() = Default::default();
    }

    /// Takes the only place. The same id from another device is refused like any other.
    pub fn begin(&self, order: Order, wait: Duration) -> Result<Begin, &'static str> {
        let mut table = self.0.lock().unwrap();
        let leaving = table.leaving;
        let jobs = &mut table.jobs;
        let now = Instant::now();
        jobs.retain(|_, j| now.duration_since(j.at) < REMEMBER);
        if let Some(j) = jobs.get(&order.request_id) {
            let same = j.order.restart == order.restart
                || matches!(&*j.state.borrow(), State::Cancelled(_));
            return if j.order.from == order.from && same {
                Ok(Begin::Known(j.state.subscribe()))
            } else {
                Err(error::IN_PROGRESS)
            };
        }
        if leaving {
            return Ok(Begin::Leaving);
        }
        let busy = jobs.values().any(|j| match &*j.state.borrow() {
            State::Counting { .. } => true,
            State::Handed(at) => now.duration_since(*at) < GOING_DOWN,
            State::Cancelled(_) | State::Failed(_) => false,
        });
        if busy {
            return Err(error::IN_PROGRESS);
        }
        let (state, rx) = watch::channel(State::Counting { until: now + wait });
        jobs.insert(
            order.request_id.clone(),
            Job {
                order,
                at: now,
                state,
            },
        );
        Ok(Begin::New(rx))
    }

    /// `by`: the device that asks for it, None: at the computer. Asked twice the answer is the
    /// same. A device may be ahead of its own order, which came by a slower connection: then that
    /// is not begun any more when it arrives.
    ///
    /// `by` 是要求取消的设备，None 表示在电脑前取消。重复要求时答复相同。取消可能比命令先到（命令走的是较慢的
    /// 连接）：那么命令到达后也不再执行。
    pub fn cancel(&self, request_id: &[u8], by: Option<&str>) -> Stopped {
        let jobs = &mut self.0.lock().unwrap().jobs;
        let Some(j) = jobs.get(request_id) else {
            let now = Instant::now();
            jobs.retain(|_, j| now.duration_since(j.at) < REMEMBER);
            let Some(by) = by.filter(|_| jobs.len() < MOST) else {
                return Stopped::No;
            };
            let order = Order {
                request_id: request_id.to_vec(),
                restart: false,
                from: by.to_owned(),
                name: String::new(),
                ip: String::new(),
            };
            let state = watch::channel(State::Cancelled(By::Device(by.to_owned()))).0;
            jobs.insert(
                request_id.to_vec(),
                Job {
                    order,
                    at: now,
                    state,
                },
            );
            return Stopped::Yes;
        };
        if by.is_some_and(|by| by != j.order.from) {
            return Stopped::No;
        }
        j.state.send_if_modified(|s| {
            let counting = matches!(s, State::Counting { .. });
            if counting {
                *s = State::Cancelled(by.map_or(By::Here, |by| By::Device(by.to_owned())));
            }
            counting
        });
        let stopped = match &*j.state.borrow() {
            State::Cancelled(_) => Stopped::Yes,
            State::Failed(why) => Stopped::Failed(why),
            State::Handed(_) | State::Counting { .. } => Stopped::TooLate,
        };
        stopped
    }

    /// The state of this device's own request.
    pub fn follow(&self, request_id: &[u8], from: &str) -> Option<watch::Receiver<State>> {
        let table = self.0.lock().unwrap();
        let j = table.jobs.get(request_id);
        let j = j.filter(|j| j.order.from == from)?;
        Some(j.state.subscribe())
    }

    /// All sessions are ended, for the reason `by`. What the system has already is not stopped by this
    /// either.
    ///
    /// 所有会话都被结束，原因是 `by`。已经交给系统的，这样也停不下来。
    pub fn cancel_all(&self, by: By) {
        Self::cancel_each(&self.0.lock().unwrap().jobs, by);
    }

    /// How many were cancelled.
    fn cancel_each(jobs: &HashMap<Vec<u8>, Job>, by: By) -> usize {
        let to = || State::Cancelled(by.clone());
        let n = jobs
            .keys()
            .filter(|id| Self::settle(jobs, id, to()))
            .count();
        if n > 0 {
            log::info!("qrd_power: cancelled: {}", by.text());
        }
        n
    }

    /// This process exits next, or another one takes over from it. The countdowns would end unnoticed
    /// with it: they are cancelled, and none is begun any more. Returns how many were. Before the exit
    /// wait for [`Self::untold`].
    ///
    /// 本进程随后退出，或由另一个进程接手。倒计时会随它无声地消失，所以全部取消，此后也不再开始新的。返回取消了几个。
    /// 退出之前要等 [`Self::untold`]。
    pub fn leave(&self) -> usize {
        let mut table = self.0.lock().unwrap();
        table.leaving = true;
        Self::cancel_each(&table.jobs, By::Restarting)
    }

    /// How many were cancelled by [`Self::leave`] and are still followed: a connection stops following
    /// once it has told its device.
    ///
    /// 被 [`Self::leave`] 取消、但仍有人关注的有几个：连接把结果告诉对方之后就不再关注。
    pub fn untold(&self) -> usize {
        let table = self.0.lock().unwrap();
        let untold = |j: &&Job| {
            j.state.receiver_count() > 0
                && matches!(&*j.state.borrow(), State::Cancelled(By::Restarting))
        };
        table.jobs.values().filter(untold).count()
    }

    /// From counting to `to`, unless it was stopped or handed over a moment before. Once it is
    /// `Handed`, `cancel` says no.
    ///
    /// 从倒计时转为 `to`；若刚好在此之前已被取消或已交出则返回 `false`。转为 `Handed` 之后 `cancel` 不再有效。
    fn settle(jobs: &HashMap<Vec<u8>, Job>, request_id: &[u8], to: State) -> bool {
        jobs.get(request_id).is_some_and(|j| {
            j.state.send_if_modified(|s| {
                let counting = matches!(s, State::Counting { .. });
                if counting {
                    *s = to;
                }
                counting
            })
        })
    }

    fn counted(&self, request_id: &[u8], to: State) -> bool {
        Self::settle(&self.0.lock().unwrap().jobs, request_id, to)
    }

    fn failed(&self, request_id: &[u8], why: &'static str) {
        if let Some(j) = self.0.lock().unwrap().jobs.get(request_id) {
            j.state.send_replace(State::Failed(why));
        }
    }
}

/// How a countdown ended.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Cancelled(By),
    Handed,
    Failed(String),
}

/// Waits, then has it done, unless somebody stops it or `check` finds that it is not allowed any
/// more. Until the check is through it can still be stopped. The login data is overwritten on
/// every way out of here.
///
/// 等到时间后执行，除非有人取消，或 `check` 发现已不再允许。核对完成之前仍可取消。不论怎样结束，登录信息都会
/// 被覆写。
pub async fn count_down(
    jobs: &Jobs,
    order: &Order,
    mut rx: watch::Receiver<State>,
    creds: Option<exec::Credentials>,
    check: impl Future<Output = Result<(), &'static str>>,
) -> End {
    let until = match &*rx.borrow_and_update() {
        State::Counting { until } => *until,
        State::Cancelled(by) => return End::Cancelled(by.clone()),
        _ => return End::Cancelled(By::Here),
    };
    let allowed = tokio::select! {
        biased;
        _ = rx.changed() => Ok(()),
        r = async {
            sleep(until.saturating_duration_since(Instant::now())).await;
            check.await
        } => r,
    };
    let to = match allowed {
        Ok(()) => State::Handed(Instant::now()),
        Err(why) => State::Failed(why),
    };
    if !jobs.counted(&order.request_id, to) {
        return match &*rx.borrow() {
            State::Cancelled(by) => End::Cancelled(by.clone()),
            _ => End::Cancelled(By::Here),
        };
    }
    if let Err(why) = allowed {
        log::warn!("qrd_power: not carried out: {why}");
        return End::Failed(why.to_owned());
    }
    // An update may have begun during the countdown.
    // 倒计时期间可能开始安装更新。
    if updating() {
        log::error!("qrd_power: not carried out: an update is being installed");
        jobs.failed(&order.request_id, error::UPDATING);
        return End::Failed(error::UPDATING.to_owned());
    }
    match exec::run(order.restart, &order.request_id, creds).await {
        Ok(()) => End::Handed,
        Err(e) => {
            log::error!("qrd_power: not carried out: {e}");
            jobs.failed(&order.request_id, error::SYSTEM);
            End::Failed(e)
        }
    }
}

fn updating() -> bool {
    #[cfg(test)]
    return tests::UPDATING.with(|u| u.get());
    #[cfg(not(test))]
    crate::qrd_update::is_installing()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    thread_local! {
        pub static UPDATING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    const SHORT: Duration = Duration::from_millis(50);

    fn order(id: u8, from: &str) -> Order {
        Order {
            request_id: [&[id; 16][..], uuid::Uuid::new_v4().as_bytes()].concat(),
            restart: true,
            from: from.to_owned(),
            name: String::new(),
            ip: String::new(),
        }
    }

    fn new(b: Result<Begin, &'static str>) -> watch::Receiver<State> {
        match b {
            Ok(Begin::New(rx)) => rx,
            _ => panic!("not a new one"),
        }
    }

    async fn ok() -> Result<(), &'static str> {
        Ok(())
    }

    fn times(o: &Order) -> usize {
        let done = exec::DONE.lock().unwrap();
        done.iter().filter(|d| d.0 == o.request_id).count()
    }

    #[tokio::test]
    async fn qrd_power_a_request_id_is_good_once() {
        let jobs = Jobs::default();
        let o = order(1, "a");
        let rx = new(jobs.begin(o.clone(), SHORT));
        assert_eq!(count_down(&jobs, &o, rx, None, ok()).await, End::Handed);
        assert_eq!(times(&o), 1);
        // The same again: only told what came of it.
        match jobs.begin(o.clone(), SHORT) {
            Ok(Begin::Known(rx)) => assert!(matches!(*rx.borrow(), State::Handed(_))),
            _ => panic!(),
        }
        // Another device with that id, or the other action.
        let mut other = o.clone();
        other.from = "b".into();
        assert!(jobs.begin(other, SHORT).is_err());
        let mut other = o.clone();
        other.restart = false;
        assert!(jobs.begin(other, SHORT).is_err());
        // And a new one while the computer goes down.
        assert!(jobs.begin(order(2, "a"), SHORT).is_err());
        assert_eq!(times(&o), 1);
    }

    #[tokio::test]
    async fn qrd_power_only_who_asked_or_the_user_here_stops_it() {
        let jobs = Jobs::default();
        let o = order(1, "a");
        let long = Duration::from_secs(60);
        let rx = new(jobs.begin(o.clone(), long));
        assert_eq!(
            jobs.begin(order(2, "b"), long).err(),
            Some(error::IN_PROGRESS)
        );
        assert_eq!(jobs.cancel(&o.request_id, Some("b")), Stopped::No);
        assert_eq!(jobs.cancel(&[9; 16], None), Stopped::No);
        assert!(matches!(*rx.borrow(), State::Counting { .. }));
        let (end, stopped) = tokio::join!(count_down(&jobs, &o, rx, None, ok()), async {
            sleep(SHORT).await;
            jobs.cancel(&o.request_id, Some("a"))
        });
        assert_eq!(stopped, Stopped::Yes);
        assert_eq!(end, End::Cancelled(By::Device("a".into())));
        assert_eq!(times(&o), 0);
        assert_eq!(jobs.cancel(&o.request_id, Some("a")), Stopped::Yes);
        // It frees the place, and its id still starts nothing.
        assert!(matches!(jobs.begin(o.clone(), long), Ok(Begin::Known(_))));
        let o = order(3, "a");
        let rx = new(jobs.begin(o.clone(), long));
        assert_eq!(jobs.cancel(&o.request_id, None), Stopped::Yes);
        assert_eq!(
            count_down(&jobs, &o, rx, None, ok()).await,
            End::Cancelled(By::Here)
        );
        assert_eq!(times(&o), 0);
    }

    #[tokio::test]
    async fn qrd_power_too_late_to_stop_and_failed() {
        let jobs = Jobs::default();
        let o = order(1, "a");
        let rx = new(jobs.begin(o.clone(), SHORT));
        let creds = (
            crate::ipc::Secret("u".into()),
            crate::ipc::Secret("wrong".into()),
        );
        let end = count_down(&jobs, &o, rx, Some(creds), ok()).await;
        assert_eq!(end, End::Failed("auth_failed".into()));
        assert_eq!(
            jobs.cancel(&o.request_id, None),
            Stopped::Failed(error::SYSTEM)
        );
        // A failure does not keep the place.
        let o = order(2, "a");
        let rx = new(jobs.begin(o.clone(), SHORT));
        assert_eq!(count_down(&jobs, &o, rx, None, ok()).await, End::Handed);
        assert_eq!(jobs.cancel(&o.request_id, Some("a")), Stopped::TooLate);
    }

    /// The check comes when the time is up, not before, and is no way around a cancel.
    #[tokio::test]
    async fn qrd_power_looked_at_again_at_the_end() {
        let jobs = Jobs::default();
        let o = order(1, "a");
        let begun = Instant::now();
        let rx = new(jobs.begin(o.clone(), SHORT));
        let check = async {
            assert!(begun.elapsed() >= SHORT);
            Err(error::BUSY_USER)
        };
        let end = count_down(&jobs, &o, rx, None, check).await;
        assert_eq!(end, End::Failed(error::BUSY_USER.into()));
        assert_eq!(
            jobs.cancel(&o.request_id, Some("a")),
            Stopped::Failed(error::BUSY_USER)
        );
        // Stopped while it looks, by the device and with "stop sharing".
        for by in [By::Device("a".into()), By::Stopped, By::Restarting] {
            let o = order(2, "a");
            let rx = new(jobs.begin(o.clone(), SHORT));
            let check = async {
                if let By::Device(id) = &by {
                    assert_eq!(jobs.cancel(&o.request_id, Some(id)), Stopped::Yes);
                } else {
                    jobs.cancel_all(by.clone());
                    // The first reason stays.
                    jobs.cancel_all(By::Here);
                }
                Ok(())
            };
            let end = count_down(&jobs, &o, rx, None, check).await;
            assert_eq!(end, End::Cancelled(by));
            assert_eq!(times(&o), 0);
        }
        // Too late for that one too.
        let o = order(3, "a");
        let rx = new(jobs.begin(o.clone(), SHORT));
        assert_eq!(count_down(&jobs, &o, rx, None, ok()).await, End::Handed);
        jobs.cancel_all(By::Stopped);
        assert_eq!(jobs.cancel(&o.request_id, None), Stopped::TooLate);
    }

    /// A cancel that is ahead of its order. Another device cannot take it up, and a device that
    /// makes up ids does not fill the memory.
    #[test]
    fn qrd_power_a_cancel_is_remembered() {
        let jobs = Jobs::default();
        let o = order(1, "a");
        assert_eq!(jobs.cancel(&o.request_id, Some("a")), Stopped::Yes);
        assert!(matches!(
            jobs.begin(o.clone(), SHORT),
            Ok(Begin::Known(rx)) if matches!(*rx.borrow(), State::Cancelled(_))
        ));
        let mut other = o.clone();
        other.from = "b".into();
        assert!(jobs.begin(other, SHORT).is_err());
        for i in 0..2 * MOST {
            jobs.cancel(&(i as u128).to_be_bytes(), Some("a"));
        }
        assert_eq!(jobs.0.lock().unwrap().jobs.len(), MOST);
        assert_eq!(jobs.cancel(&[9; 16], Some("a")), Stopped::No);
    }

    /// Doc 89a T21: no countdown gets through between "this process exits" and the exit.
    #[test]
    fn qrd_power_none_begins_once_the_process_leaves() {
        let long = Duration::from_secs(60);
        for round in 0..200 {
            let jobs = Jobs::default();
            let (cancelled, begun) = std::thread::scope(|s| {
                let begin = |id| {
                    let jobs = &jobs;
                    move || match jobs.begin(order(id, "a"), long) {
                        Ok(Begin::New(rx)) => Some(rx),
                        Ok(Begin::Leaving) | Err(error::IN_PROGRESS) => None,
                        _ => panic!("{round}"),
                    }
                };
                let threads: Vec<_> = (1..4).map(|id| s.spawn(begin(id))).collect();
                let cancelled = jobs.leave();
                let begun = threads.into_iter().filter_map(|t| t.join().unwrap());
                (cancelled, begun.collect::<Vec<_>>())
            });
            // One at a time: at most one was there to cancel.
            assert_eq!(begun.len(), cancelled, "{round}");
            for rx in &begun {
                assert_eq!(*rx.borrow(), State::Cancelled(By::Restarting), "{round}");
            }
            assert_eq!(jobs.untold(), cancelled);
            drop(begun);
            assert_eq!(jobs.untold(), 0);
            // What was asked for before is known as ever. Between two tests all of it is forgotten.
            assert!(matches!(
                jobs.begin(order(5, "a"), long),
                Ok(Begin::Leaving)
            ));
            jobs.clear();
            new(jobs.begin(order(6, "a"), long));
        }
    }

    /// One that somebody stopped before is not waited for.
    #[test]
    fn qrd_power_only_what_the_exit_cancelled_is_waited_for() {
        let jobs = Jobs::default();
        let o = order(1, "a");
        let _rx = new(jobs.begin(o.clone(), SHORT));
        assert_eq!(jobs.cancel(&o.request_id, Some("a")), Stopped::Yes);
        assert_eq!((jobs.leave(), jobs.untold()), (0, 0));
    }
}
