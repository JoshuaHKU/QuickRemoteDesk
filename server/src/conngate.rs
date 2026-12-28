//! Doc 29 (29b A1/A2): limits on what an unauthenticated TCP peer can hold.
//!
//! The signalling ports (41115/41116/41118) and the relay (41117/41119) accept
//! anyone: the relay's licence key is the server's public key, which every
//! client carries. Without limits a single host could open connections until
//! the process runs out of file descriptors, or send frame headers announcing
//! a gigabyte each. This module holds:
//!
//! - [`ConnGate`]: a cap on concurrent connections (a semaphore; the permit
//!   travels with the connection task and is returned when it ends) and on new
//!   connections per source per minute (IPv6 counted by /64), and (doc 43
//!   SC-02) on the connections one source holds at a time;
//! - the frame and WebSocket message limits used before a peer has proven
//!   anything.
//!
//! Loopback (the runtime console, local tools) is never gated.
//!
//! Self-contained: QRDeskRelay compiles this file into its own binary, which
//! has no database and so cannot use `ratelimit`.
//!
//! 限制未验证身份的 TCP 对端能占用多少资源。
//! 信令端口和中继端口谁都能连（中继密钥就是公开的服务器公钥），不限制的话，
//! 一台主机就能耗尽文件描述符，或声明超大的帧。这里限制总连接数、每个来源
//! 每分钟的新连接数和同时连接数，以及验证之前的帧长。回环地址不受限。

use hbb_common::{
    log,
    tokio::sync::{OwnedSemaphorePermit, Semaphore},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Largest signalling frame (RegisterPk, PunchHoleRequest, ListPeersRequest
/// with 500 IDs, OnlineRequest...): all are far below this.
pub const SIGNAL_MAX_FRAME: usize = 64 * 1024;
/// Largest frame a relay leg may send before it is paired (its RequestRelay).
pub const RELAY_PREPAIR_MAX_FRAME: usize = 64 * 1024;
/// Largest frame of a paired leg that is not raw (a WebSocket is involved):
/// one video frame per message, so room for large key frames.
pub const RELAY_PAIRED_MAX_FRAME: usize = 16 * 1024 * 1024;

/// WebSocket limits for the signalling port.
pub fn ws_config_signal() -> tungstenite::protocol::WebSocketConfig {
    ws_config(SIGNAL_MAX_FRAME)
}

/// WebSocket limits for relay legs (fixed at the handshake, so already the
/// paired size).
pub fn ws_config_relay() -> tungstenite::protocol::WebSocketConfig {
    ws_config(RELAY_PAIRED_MAX_FRAME)
}

/// Room in the write buffer beyond one message of the largest size. More than
/// tungstenite's `write_buffer_size` (128 KiB), as it demands.
const WS_WRITE_SLACK: usize = 256 * 1024;

/// WebSocket limits with both message and frame size capped at `max`, and the
/// write buffer at one such message and a little more. That buffer has no limit
/// by default, and every ping is answered into it: a client that sends pings and
/// reads nothing would fill the server's memory, without signing in. Once it is
/// full, only the newest pong is kept, which RFC 6455 (5.5.3) allows.
///
/// WebSocket 上限：消息和帧不超过 `max`，写缓冲不超过一条这样的消息再加少许。写缓冲默认没有上限，
/// 而每个 Ping 的应答都先放进去：只发 Ping 不读的客户端不用登录就能占满服务器内存。缓冲满后只保留
/// 最新一个 Pong，这是 RFC 6455（5.5.3）允许的。
pub(crate) fn ws_config(max: usize) -> tungstenite::protocol::WebSocketConfig {
    tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(max))
        .max_frame_size(Some(max))
        .max_write_buffer_size(max + WS_WRITE_SLACK)
}

/// Time a client has to finish the WebSocket handshake (doc 43 SC-01).
pub const WS_HANDSHAKE_MS: u64 = 10_000;

/// The source of a connection for per-source limits: an IPv4 address (also
/// written `::ffff:a.b.c.d`) as itself, an IPv6 address by its /64. Same
/// result as `ratelimit::ip_key`.
pub fn source_key(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{net}/64")
        }
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as plain IPv4, so both
/// spellings count against the same key.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

/// `cap` events per key per minute, as a token bucket.
struct PerMinute {
    cap: f64,
    map: Mutex<HashMap<String, (f64, Instant)>>,
}

impl PerMinute {
    fn new(cap: u32) -> Self {
        Self {
            cap: cap.max(1) as f64,
            map: Default::default(),
        }
    }

    /// Takes one token from `key`'s bucket (refilled at `cap` per minute, up to
    /// `cap`); `false` when the bucket is empty.
    fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let b = m.entry(key.to_owned()).or_insert((self.cap, now));
        let dt = now.saturating_duration_since(b.1).as_secs_f64();
        b.0 = (b.0 + dt * self.cap / 60.0).min(self.cap);
        b.1 = now;
        if b.0 >= 1.0 {
            b.0 -= 1.0;
            true
        } else {
            false
        }
    }

    /// Drops buckets that are full again: they carry no state.
    fn prune(&self) {
        let now = Instant::now();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, b| now.saturating_duration_since(b.1) < Duration::from_secs(60));
    }
}

/// Why a connection was turned away.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The source opened too many connections in the last minute.
    Rate,
    /// The process holds its maximum of connections.
    Full,
    /// The source holds its maximum of connections.
    SourceFull,
}

type Held = Arc<Mutex<HashMap<String, usize>>>;

/// A connection's place in a [`ConnGate`], given back when dropped.
#[derive(Debug)]
pub struct Permit {
    _total: OwnedSemaphorePermit,
    source: String,
    held: Held,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut m = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.source);
            }
        }
    }
}

/// A cap on concurrent connections and on the rate of new ones per source.
pub struct ConnGate {
    name: &'static str,
    sem: Arc<Semaphore>,
    max: usize,
    per_min: u32,
    per_source: usize,
    held: Held,
    rate: PerMinute,
    calls: AtomicU64,
    last_log: AtomicU64,
    /// Loopback counts towards `max` (but has no limit of its own).
    count_loopback: bool,
}

impl ConnGate {
    /// At most `max` connections at once, and `per_min` new ones per source
    /// per minute, of which it may hold `per_source`.
    pub fn new(name: &'static str, max: usize, per_min: u32, per_source: usize) -> Self {
        Self {
            name,
            sem: Arc::new(Semaphore::new(max.max(1))),
            max: max.max(1),
            per_min: per_min.max(1),
            per_source: per_source.max(1),
            held: Default::default(),
            rate: PerMinute::new(per_min),
            calls: AtomicU64::new(0),
            last_log: AtomicU64::new(0),
            count_loopback: false,
        }
    }

    /// For connections that come through a reverse proxy on this host.
    pub fn counting_loopback(mut self) -> Self {
        self.count_loopback = true;
        self
    }

    /// Reads the limits from `max_var` / `rate_var` / `source_var` (see
    /// `common::get_arg_or`), falling back to the defaults given.
    pub fn from_env(
        name: &'static str,
        max_var: &str,
        max_default: usize,
        rate_var: &str,
        rate_default: u32,
        source_var: &str,
        source_default: usize,
    ) -> Self {
        let num = |var: &str, d: u64| {
            let v = crate::common::get_arg_or(var, d.to_string());
            match v.trim().parse::<u64>() {
                Ok(n) if n > 0 => n,
                _ => {
                    log::warn!("{var}={v:?} is not a positive number, using {d}");
                    d
                }
            }
        };
        let g = Self::new(
            name,
            num(max_var, max_default as u64) as usize,
            num(rate_var, rate_default as u64).min(u32::MAX as u64) as u32,
            num(source_var, source_default as u64) as usize,
        );
        log::info!(
            "{name}: at most {} connections, per source {} and {} new per minute",
            g.max,
            g.per_source,
            g.per_min
        );
        g
    }

    /// Admits a connection from `ip`: `Ok(Some(permit))` to hold for the
    /// connection's life, `Ok(None)` for loopback (not counted, unless
    /// `counting_loopback`), `Err` when it must be closed at once.
    ///
    /// 返回的许可必须随连接一直持有，丢弃即归还名额；返回 `Err` 时应立即关闭连接。
    pub fn try_admit(&self, ip: IpAddr) -> Result<Option<Permit>, Refused> {
        let ip = canonical(ip);
        let local = ip.is_loopback();
        if local && !self.count_loopback {
            return Ok(None);
        }
        if self.calls.fetch_add(1, Ordering::Relaxed) % 4096 == 4095 {
            self.rate.prune();
        }
        let source = source_key(ip);
        if !local && !self.rate.allow(&source) {
            self.note(ip, Refused::Rate);
            return Err(Refused::Rate);
        }
        let Ok(total) = self.sem.clone().try_acquire_owned() else {
            self.note(ip, Refused::Full);
            return Err(Refused::Full);
        };
        // A reverse proxy carries everybody's WebSocket connections.
        let shared = || {
            crate::common::trusted_proxies()
                .iter()
                .any(|n| n.contains(ip))
        };
        {
            let mut m = self.held.lock().unwrap_or_else(|e| e.into_inner());
            let n = m.entry(source.clone()).or_insert(0);
            if local || *n < self.per_source || shared() {
                *n += 1;
                drop(m);
                return Ok(Some(Permit {
                    _total: total,
                    source,
                    held: self.held.clone(),
                }));
            }
        }
        self.note(ip, Refused::SourceFull);
        Err(Refused::SourceFull)
    }

    /// Connections currently held.
    pub fn in_use(&self) -> usize {
        self.max - self.sem.available_permits()
    }

    /// One log line per gate per minute at most.
    fn note(&self, ip: IpAddr, why: Refused) {
        let now = hbb_common::get_time() as u64 / 1000;
        let last = self.last_log.load(Ordering::Relaxed);
        if now >= last + 60
            && self
                .last_log
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            match why {
                Refused::Rate => log::warn!(
                    "{}: connections from {} refused, over the per-source rate (logged once a minute)",
                    self.name,
                    source_key(ip)
                ),
                Refused::SourceFull => log::warn!(
                    "{}: connection from {} refused, it holds {} already (logged once a minute)",
                    self.name,
                    source_key(ip),
                    self.per_source
                ),
                Refused::Full => log::warn!(
                    "{}: connection from {} refused, {} connections held (logged once a minute)",
                    self.name,
                    ip,
                    self.max
                ),
            }
        }
    }
}

/// Doc 29 (29b C7): whether an `accept` error concerns only the connection
/// being accepted or a momentary shortage (out of descriptors or memory, a
/// peer that reset before we took it), so the listener should go on after a
/// short pause rather than be torn down with everything it serves.
pub fn accept_error_is_transient(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    if matches!(
        e.kind(),
        K::ConnectionAborted | K::ConnectionReset | K::Interrupted | K::WouldBlock | K::TimedOut
    ) {
        return true;
    }
    // EMFILE, ENFILE, ENOBUFS, ENOMEM, EPROTO, EPERM (Linux numbering; on
    // other systems an unknown code just means "not transient").
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        return matches!(code, 24 | 23 | 105 | 12 | 71 | 1);
    }
    #[cfg(target_os = "macos")]
    if let Some(code) = e.raw_os_error() {
        return matches!(code, 24 | 23 | 55 | 12 | 100 | 1);
    }
    false
}

/// Pause after a transient accept error, logging at most once a minute.
pub async fn accept_pause(what: &str, e: &std::io::Error) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = hbb_common::get_time() as u64 / 1000;
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60 {
        LAST.store(now, Ordering::Relaxed);
        log::warn!("{what}.accept: {e} (transient; going on, logged once a minute)");
    }
    hbb_common::tokio::time::sleep(Duration::from_millis(100)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn caps_concurrent_connections_and_returns_permits() {
        let g = ConnGate::new("test", 2, 1000, 10);
        let a = g.try_admit(ip("198.51.100.1")).unwrap();
        let b = g.try_admit(ip("198.51.100.2")).unwrap();
        assert!(a.is_some() && b.is_some());
        assert_eq!(g.in_use(), 2);
        assert_eq!(g.try_admit(ip("198.51.100.3")).unwrap_err(), Refused::Full);
        drop(a);
        assert_eq!(g.in_use(), 1);
        assert!(g.try_admit(ip("198.51.100.3")).is_ok());
    }

    #[test]
    fn caps_what_one_source_holds() {
        let g = ConnGate::new("test", 100, 1000, 2);
        let a = g.try_admit(ip("2001:db8:1:2::1")).unwrap();
        let _b = g.try_admit(ip("2001:db8:1:2::2")).unwrap();
        assert_eq!(
            g.try_admit(ip("2001:db8:1:2::3")).unwrap_err(),
            Refused::SourceFull
        );
        // A refusal takes no place, neither in total nor for the source.
        assert_eq!(g.in_use(), 2);
        assert!(g.try_admit(ip("198.51.100.1")).is_ok());
        drop(a);
        assert!(g.try_admit(ip("2001:db8:1:2::3")).is_ok());
        assert_eq!(
            g.held.lock().unwrap().len(),
            1,
            "empty sources are forgotten"
        );
    }

    #[test]
    fn rate_per_source_counts_ipv6_by_64() {
        let g = ConnGate::new("test", 100, 3, 100);
        let mut held = vec![];
        for i in 1..=3 {
            held.push(g.try_admit(ip(&format!("2001:db8:1:2::{i}"))).unwrap());
        }
        // Another address in the same /64 is the same source.
        assert_eq!(
            g.try_admit(ip("2001:db8:1:2:ffff::9")).unwrap_err(),
            Refused::Rate
        );
        // Another /64 is not.
        assert!(g.try_admit(ip("2001:db8:1:3::1")).is_ok());
        // IPv4 and its mapped form are one source.
        let g = ConnGate::new("test", 100, 1, 100);
        assert!(g.try_admit(ip("203.0.113.5")).is_ok());
        assert_eq!(
            g.try_admit(ip("::ffff:203.0.113.5")).unwrap_err(),
            Refused::Rate
        );
    }

    #[test]
    fn transient_accept_errors() {
        use std::io::{Error, ErrorKind};
        assert!(accept_error_is_transient(&Error::from(
            ErrorKind::ConnectionAborted
        )));
        assert!(accept_error_is_transient(&Error::from_raw_os_error(24)));
        assert!(!accept_error_is_transient(&Error::from(
            ErrorKind::InvalidInput
        )));
    }

    #[test]
    fn loopback_is_not_gated() {
        let g = ConnGate::new("test", 1, 1, 1);
        let _a = g.try_admit(ip("198.51.100.1")).unwrap();
        for _ in 0..10 {
            assert!(g.try_admit(ip("127.0.0.1")).unwrap().is_none());
            assert!(g.try_admit(ip("::1")).unwrap().is_none());
        }
    }

    #[test]
    fn loopback_can_count_towards_the_total() {
        let g = ConnGate::new("test", 3, 1, 1).counting_loopback();
        let held: Vec<_> = (0..3)
            .map(|_| g.try_admit(ip("127.0.0.1")).unwrap().unwrap())
            .collect();
        assert_eq!(g.try_admit(ip("127.0.0.1")).unwrap_err(), Refused::Full);
        assert_eq!(g.try_admit(ip("198.51.100.1")).unwrap_err(), Refused::Full);
        drop(held);
        assert!(g.try_admit(ip("127.0.0.1")).unwrap().is_some());
    }
}
