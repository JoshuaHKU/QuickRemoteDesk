//! b29: the local network interfaces, without blocking the caller.
//!
//! `default_net::get_interfaces()` resolves each interface's gateway MAC on
//! Windows with a synchronous `SendARP`. A gateway that never answers ARP (a
//! VPN or virtual adapter, as on one of the b28 test laptops) costs about 4 s per
//! call, and the calls sat on async paths: the host listing its private
//! candidates before answering a punch request (the controller then saw no
//! answer to its first requests), the controller judging its candidates
//! before starting the relay leg (every relayed connection 4 s late), and the
//! Network-change check in the session loop every 2 s.
//!
//! Here the list is kept as a snapshot. A caller gets the last snapshot at
//! once; when it is older than `MAX_AGE` a background thread refreshes it for
//! the next caller. A call made before the first listing has finished waits
//! for that listing (`prime()` starts it at process start) -- up to
//! `FIRST_WAIT`, then it lists by itself. QRD (doc 29c C-13): callers that
//! came early each ran their own (4 s) listing at the same time.
//!
//! 不阻塞调用者的本机网卡列表（b29 起）。Windows 上 `default_net` 取网关 MAC 要同步发 ARP，
//! 网关不应答（VPN、虚拟网卡）时每次约 4 秒，而调用者都在异步路径上：被控端来不及回应打洞请求，
//! 控制端的中继腿也要晚 4 秒才开始。
//!
//! 所以这里保存一份快照：调用者立即拿到上一份，过旧时由后台线程刷新，给下一个调用者用。
//! 第一次列举完成前的调用者等正在进行的那一次，超过 `FIRST_WAIT` 才自己列举。

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

pub use default_net::Interface;

/// A snapshot older than this triggers a refresh (the caller still gets it).
const MAX_AGE: Duration = Duration::from_secs(2);
/// A listing slower than this is logged (once per process).
const SLOW: Duration = Duration::from_millis(500);
/// How long a first caller waits for a listing already running.
const FIRST_WAIT: Duration = Duration::from_secs(5);

/// The slow-listing note is logged only once per process.
static SLOW_LOGGED: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
struct State {
    snap: Option<(Arc<Vec<Interface>>, Instant)>,
    /// A listing that will store a snapshot is running.
    refreshing: bool,
}

/// The snapshot, with the lister as a parameter (tests count listings).
struct Cache {
    state: Mutex<State>,
    done: Condvar,
    lister: fn() -> Vec<Interface>,
    first_wait: Duration,
}

lazy_static::lazy_static! {
    static ref CACHE: Cache = Cache::new(default_net::get_interfaces, FIRST_WAIT);
}

impl Cache {
    /// A cache with no snapshot yet.
    fn new(lister: fn() -> Vec<Interface>, first_wait: Duration) -> Self {
        Self {
            state: Mutex::new(State::default()),
            done: Condvar::new(),
            lister,
            first_wait,
        }
    }

    /// Lists, stores the snapshot and wakes the waiters; `owner` clears the
    /// `refreshing` mark it set.
    fn list(&self, owner: bool) -> Arc<Vec<Interface>> {
        let tm = Instant::now();
        let v = Arc::new((self.lister)());
        let took = tm.elapsed();
        if took >= SLOW && !SLOW_LOGGED.swap(true, Ordering::SeqCst) {
            hbb_common::log::info!(
                "listing network interfaces took {:?} (gateway ARP); served from a cache",
                took
            );
        }
        let mut st = self.state.lock().unwrap();
        st.snap = Some((v.clone(), Instant::now()));
        if owner {
            st.refreshing = false;
        }
        drop(st);
        self.done.notify_all();
        v
    }

    /// Starts a background listing unless one is running (`st` is held).
    fn refresh_in_background(&'static self, st: &mut State) {
        if st.refreshing {
            return;
        }
        st.refreshing = true;
        std::thread::spawn(move || {
            self.list(true);
        });
    }

    /// The snapshot (refreshed in the background when stale); before the first
    /// listing, waits up to `first_wait` for one already running, else lists itself.
    ///
    /// 返回快照，过旧时后台刷新；还没有快照时，有人在列举就最多等 `first_wait`，否则自己列举。
    /// 锁只保护状态，列举网卡时不持有。
    fn get(&'static self) -> Arc<Vec<Interface>> {
        let mut st = self.state.lock().unwrap();
        if let Some((v, at)) = st.snap.clone() {
            if at.elapsed() >= MAX_AGE {
                self.refresh_in_background(&mut st);
            }
            return v;
        }
        if !st.refreshing {
            // Nobody is listing: this caller does, the others wait for it.
            st.refreshing = true;
            drop(st);
            return self.list(true);
        }
        let (st, _) = self
            .done
            .wait_timeout_while(st, self.first_wait, |s| s.snap.is_none())
            .unwrap();
        if let Some((v, _)) = st.snap.clone() {
            return v;
        }
        drop(st);
        // The running listing is stuck: list without waiting for it.
        self.list(false)
    }

    /// Starts the first listing in the background (see [`prime`]).
    fn prime(&'static self) {
        let mut st = self.state.lock().unwrap();
        if st.snap.is_none() {
            self.refresh_in_background(&mut st);
        }
    }
}

/// The interfaces as of the last listing (at most a couple of seconds old
/// while the network is being watched). Never waits on ARP except before
/// the first listing of the process has finished.
///
/// 上次列举得到的网卡。可能略旧；除进程内第一次列举完成之前，不会因 ARP 而等待。
pub fn get() -> Arc<Vec<Interface>> {
    CACHE.get()
}

/// Start the first listing in the background (process start).
pub fn prime() {
    CACHE.prime()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn qrd_ifaces_snapshot_is_served_and_refreshed() {
        // Other tests share CACHE: wait out a refresh they started, then take
        // a fresh listing so the snapshot cannot be stale under us (b42 saw
        // `a` stale on a slow Windows host, where one listing takes seconds).
        let wait_refresh = || {
            let t = Instant::now();
            while CACHE.state.lock().unwrap().refreshing && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait_refresh();
        CACHE.list(false);
        let a = get();
        // A second call within MAX_AGE returns the same snapshot, no listing.
        let b = get();
        assert!(Arc::ptr_eq(&a, &b));
        // Age it: the caller still gets the old one at once, a refresh follows.
        {
            let mut g = CACHE.state.lock().unwrap();
            let (v, _) = g.snap.clone().unwrap();
            g.snap = Some((v, Instant::now() - MAX_AGE - Duration::from_millis(1)));
        }
        let c = get();
        assert!(Arc::ptr_eq(&a, &c));
        wait_refresh();
        let d = get();
        assert!(
            !Arc::ptr_eq(&a, &d),
            "the background refresh replaced the snapshot"
        );
    }

    static SLOW_LISTINGS: AtomicUsize = AtomicUsize::new(0);
    fn slow_lister() -> Vec<Interface> {
        SLOW_LISTINGS.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(300));
        Vec::new()
    }

    /// QRD (doc 29c C-13): callers that all come before the first listing
    /// share one listing, with or without `prime()`.
    #[test]
    fn qrd_ifaces_first_callers_share_one_listing() {
        let cache: &'static Cache = Box::leak(Box::new(Cache::new(slow_lister, FIRST_WAIT)));
        let threads: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(move || cache.get()))
            .collect();
        let got: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(SLOW_LISTINGS.load(Ordering::SeqCst), 1);
        assert!(got.iter().all(|v| Arc::ptr_eq(v, &got[0])));
        // After prime(): get() waits for the background listing.
        let cache: &'static Cache = Box::leak(Box::new(Cache::new(slow_lister, FIRST_WAIT)));
        cache.prime();
        cache.get();
        cache.get();
        assert_eq!(SLOW_LISTINGS.load(Ordering::SeqCst), 2);
    }

    static STUCK_LISTINGS: AtomicUsize = AtomicUsize::new(0);
    fn stuck_lister() -> Vec<Interface> {
        STUCK_LISTINGS.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(400));
        Vec::new()
    }

    /// A first listing that takes longer than the wait: the caller lists by
    /// itself rather than waiting on.
    #[test]
    fn qrd_ifaces_stuck_first_listing_is_not_waited_out() {
        let cache: &'static Cache = Box::leak(Box::new(Cache::new(
            stuck_lister,
            Duration::from_millis(50),
        )));
        cache.prime();
        let t = Instant::now();
        cache.get();
        assert_eq!(STUCK_LISTINGS.load(Ordering::SeqCst), 2);
        assert!(t.elapsed() < Duration::from_millis(1000));
    }
}
