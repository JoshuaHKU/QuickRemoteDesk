//! Streams that are kept after their session has ended, until the other end has taken the last of
//! what was sent.
//!
//! Each may take up to two minutes, if the other end's program reads slowly or not at all. So their
//! number is limited: above [`MAX`] those are given up where nothing has got through for a while,
//! and one that still delivers only above [`HARD_MAX`]. Sessions in use are not counted and never
//! touched. The other end can tell that a tunnel given up was not finished.
//!
//! 会话已结束、但流还要保留到对方收完最后内容的情况。对方的程序读得慢或不读时，每条最多保留两分钟，所以数量
//! 有上限：超过 [`MAX`] 时，放弃一段时间内没有任何进展的；仍在送达的，超过 [`HARD_MAX`] 才放弃。正在使用的会话
//! 不计入，也绝不受影响。被放弃的隧道，对方看得出没有传完。

use hbb_common::tokio::{
    self,
    sync::Notify,
    time::{Duration, Instant},
};
use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// So many may wait whatever they do: some dozens of tunnels whose programs do not read. Normally
/// each is gone in milliseconds.
///
/// 不论有没有进展都可以等待的数量：足够几十条隧道的程序同时不读。正常情况下每条几毫秒就结束。
pub const MAX: usize = 64;
/// All together. A browser opens some dozens of connections, a program that fetches many files some
/// hundred, and they may all end at once. One over KCP holds up to 1.5 MB that is not delivered (its
/// window of 1024 datagrams), one over TCP what the system keeps, up to some MB: a few hundred MB if
/// all of them are full.
///
/// 总数上限。浏览器会开几十条连接，同时取很多文件的程序会开上百条，它们可能一起结束。KCP 上每条最多占用
/// 1.5 MB 未送达的数据（窗口 1024 个数据报），TCP 上是系统缓冲，最多几 MB；全部占满时共几百 MB。
pub const HARD_MAX: usize = 256;
/// No progress for so long. Over TCP this side does not see what the system still delivers.
///
/// 这么久没有进展算停住。TCP 上本端看不到系统还在送达的部分，所以不能太短。
const STALLED: Duration = Duration::from_secs(10);
/// The streams of this program that wait.
pub static STREAMS: Kept = Kept::new(MAX, HARD_MAX, STALLED);

/// When something last got through to the other end or came from it.
#[derive(Clone)]
pub struct Progress(Arc<Mutex<Instant>>);

impl Default for Progress {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }
}

impl Progress {
    pub fn moved(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    pub fn last(&self) -> Instant {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A limited number of things that wait.
pub struct Kept {
    max: usize,
    hard_max: usize,
    stalled: Duration,
    /// Oldest first.
    waiting: Mutex<Vec<(Arc<Notify>, Progress)>>,
}

impl Kept {
    pub const fn new(max: usize, hard_max: usize, stalled: Duration) -> Self {
        Self {
            max,
            hard_max,
            stalled,
            waiting: Mutex::new(Vec::new()),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Vec<(Arc<Notify>, Progress)>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `work`, which tells `progress` of what gets through, but may give it up when later ones
    /// come. False: given up.
    ///
    /// 执行 `work`，由它把进展告诉 `progress`；之后又来了更多时可能放弃它。返回 false：已放弃。
    pub async fn keep(&self, progress: &Progress, work: impl Future<Output = ()>) -> bool {
        struct Place<'a>(&'a Kept, Arc<Notify>);
        impl Drop for Place<'_> {
            fn drop(&mut self) {
                self.0.waiting().retain(|w| !Arc::ptr_eq(&w.0, &self.1));
            }
        }
        progress.moved();
        let place = Place(self, Default::default());
        {
            let mut waiting = self.waiting();
            waiting.push((place.1.clone(), progress.clone()));
            while waiting.len() > self.max {
                let by_last = waiting.iter().map(|w| w.1.last()).enumerate();
                let Some((i, last)) = by_last.min_by_key(|(_, last)| *last) else {
                    break;
                };
                if waiting.len() <= self.hard_max && last.elapsed() < self.stalled {
                    break;
                }
                waiting.remove(i).0.notify_one();
            }
        }
        tokio::select! {
            _ = work => true,
            _ = place.1.notified() => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio::{
        sync::{mpsc, oneshot},
        time::{interval, sleep},
    };

    const SOON: Duration = Duration::from_millis(1_500);

    struct Waits {
        kept: Arc<Kept>,
        done: mpsc::UnboundedSender<(usize, bool)>,
        dones: mpsc::UnboundedReceiver<(usize, bool)>,
        n: usize,
    }

    impl Waits {
        fn new(max: usize, hard_max: usize) -> Self {
            let (done, dones) = mpsc::unbounded_channel();
            Self {
                kept: Arc::new(Kept::new(max, hard_max, SOON)),
                done,
                dones,
                n: 0,
            }
        }

        /// One more that waits until the sender is dropped.
        async fn add(&mut self, moves: bool) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
            let (tx, mut rx) = oneshot::channel::<()>();
            let (done, kept, i) = (self.done.clone(), self.kept.clone(), self.n);
            self.n += 1;
            let task = tokio::spawn(async move {
                let progress = Progress::default();
                let mut tick = interval(SOON / 10);
                let work = async {
                    loop {
                        tokio::select! {
                            _ = &mut rx => return,
                            _ = tick.tick(), if moves => progress.moved(),
                        }
                    }
                };
                let whole = kept.keep(&progress, work).await;
                done.send((i, whole)).unwrap();
            });
            sleep(Duration::from_millis(50)).await;
            (tx, task)
        }

        fn gone(&mut self) -> Vec<(usize, bool)> {
            std::iter::from_fn(|| self.dones.try_recv().ok()).collect()
        }
    }

    /// Too many wait: those where nothing gets through go, the others stay, and a place is free
    /// again when one is done or cancelled.
    #[tokio::test]
    async fn qrd_kept_the_stalled_go_when_there_are_too_many() {
        let mut w = Waits::new(3, 6);
        let mut all = Vec::new();
        for moves in [true, false, true, false] {
            all.push(w.add(moves).await);
        }
        // One too many, but nobody has stood still for long.
        assert_eq!(w.gone(), []);
        sleep(SOON).await;
        assert_eq!(w.gone(), [], "nobody needs the place");
        all.push(w.add(true).await);
        // Only as many as needed.
        assert_eq!(w.gone(), [(1, false), (3, false)]);
        // Now there are only such that move.
        for _ in 0..3 {
            all.push(w.add(true).await);
            sleep(SOON).await;
        }
        assert_eq!(w.gone(), []);
        assert_eq!(w.kept.waiting().len(), 6);
        // But not without end.
        all.push(w.add(true).await);
        assert_eq!(w.gone().len(), 1);
        drop(all.remove(8));
        sleep(Duration::from_millis(50)).await;
        assert_eq!(w.gone(), [(8, true)]);
        for (_, task) in &all {
            task.abort();
        }
        sleep(Duration::from_millis(50)).await;
        assert!(w.kept.waiting().is_empty());
    }
}
