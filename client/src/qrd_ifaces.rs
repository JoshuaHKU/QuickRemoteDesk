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
//! the next caller. Only the very first call of the process waits for a
//! listing (`prime()` at startup takes that wait off the connection path).

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub use default_net::Interface;

/// A snapshot older than this triggers a refresh (the caller still gets it).
const MAX_AGE: Duration = Duration::from_secs(2);
/// A listing slower than this is logged (once per process).
const SLOW: Duration = Duration::from_millis(500);

lazy_static::lazy_static! {
    static ref SNAP: Mutex<Option<(Arc<Vec<Interface>>, Instant)>> = Mutex::new(None);
}
static REFRESHING: AtomicBool = AtomicBool::new(false);
static SLOW_LOGGED: AtomicBool = AtomicBool::new(false);

fn list() -> Arc<Vec<Interface>> {
    let tm = Instant::now();
    let v = Arc::new(default_net::get_interfaces());
    let took = tm.elapsed();
    if took >= SLOW && !SLOW_LOGGED.swap(true, Ordering::SeqCst) {
        hbb_common::log::info!(
            "listing network interfaces took {:?} (gateway ARP); served from a cache",
            took
        );
    }
    *SNAP.lock().unwrap() = Some((v.clone(), Instant::now()));
    v
}

fn refresh_in_background() {
    if REFRESHING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        list();
        REFRESHING.store(false, Ordering::SeqCst);
    });
}

/// The interfaces as of the last listing (at most a couple of seconds old
/// while the network is being watched). Never waits on ARP except on the
/// first call of the process.
pub fn get() -> Arc<Vec<Interface>> {
    let snap = SNAP.lock().unwrap().clone();
    match snap {
        Some((v, at)) => {
            if at.elapsed() >= MAX_AGE {
                refresh_in_background();
            }
            v
        }
        None => list(),
    }
}

/// Start the first listing in the background (process start).
pub fn prime() {
    if SNAP.lock().unwrap().is_none() {
        refresh_in_background();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_ifaces_snapshot_is_served_and_refreshed() {
        // Other tests share SNAP: wait out a refresh they started, then take
        // a fresh listing so the snapshot cannot be stale under us (b42 saw
        // `a` stale on a slow Windows host, where one listing takes seconds).
        let wait_refresh = || {
            let t = Instant::now();
            while REFRESHING.load(Ordering::SeqCst) && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait_refresh();
        list();
        let a = get();
        // A second call within MAX_AGE returns the same snapshot, no listing.
        let b = get();
        assert!(Arc::ptr_eq(&a, &b));
        // Age it: the caller still gets the old one at once, a refresh follows.
        {
            let mut g = SNAP.lock().unwrap();
            let (v, _) = g.clone().unwrap();
            *g = Some((v, Instant::now() - MAX_AGE - Duration::from_millis(1)));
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
}
