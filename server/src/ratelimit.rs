//! In-memory rate limits and the
//! password-hash gate.
//!
//! Since legacy server 1.8.0 (before 1.0); current as of 1.0 b77.
//!
//! Everything here is per process and forgotten on restart, which is fine: the
//! point is to make online guessing and request floods expensive, not to keep a
//! permanent record. `prune` (every 10 minutes from the maintenance task) keeps
//! the maps from growing without bound when keys are attacker-chosen.
//!
//! Keys for the non-login limits are *credentials* (token, device id), not IPs:
//! devices at home reach the server's domain through the router's hairpin NAT,
//! so many of them share one source IP and an IP limit would hit them together.
//!
//! Where a limit is keyed by address, it is [`ip_key`]: the full IPv4 address,
//! but an IPv6 client's /64 (1.0 b31) -- one subscriber line gets a whole
//! /64, so keying by the full address would hand it unlimited buckets.
//!
//! 内存里的限速、登录锁定与密码散列闸门，重启即清空。
//! 目的只是让在线猜密码和刷请求变得昂贵，不是永久记录。
//! 非登录类限制按凭证（令牌、设备 ID）计数而不按 IP：家里的设备经路由器
//! 回环访问，会共用同一个来源 IP。按地址计数时，IPv6 以 /64 为一个来源。

use hbb_common::tokio::{
    self,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// The rate-limit key of a client address: an IPv4 address (also written as
/// `::ffff:a.b.c.d`) as itself, an IPv6 address by its /64 (`2001:db8:1:2::/64`).
///
/// IPv6 按 /64 归为一个来源：一条宽带就有整个 /64，按单个地址限速等于没有。
pub fn ip_key(ip: IpAddr) -> String {
    match crate::switches::canonical_ip(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("{net}/64")
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding one of these maps leaves only counters behind;
    // carrying on with them is better than taking the API down.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Most keys one counting table holds. Keys can be chosen by a stranger (a
/// user name, an IPv6 /64), so the tables must not grow with the requests.
pub const TABLE_MAX: usize = 20_000;

/// Makes room for `key` in a full table: first drops entries that carry no
/// state any more (`live` false), then an eighth of the rest, lowest `rank`
/// first. Entries ranked `None` (locked, or out of budget) are never dropped,
/// so filling a table does not lift anybody's lock. False when nothing could
/// go; the new key is then not stored.
///
/// 表满时为新键腾位置：先删已无状态的，再按 `rank` 从低到高删八分之一。`rank` 为 `None` 的
/// （已锁定或额度用尽）绝不删，所以把表塞满并不能解除任何锁定。一个都删不掉时返回 false，
/// 新键不存。
fn make_room<V, K: Ord>(
    m: &mut HashMap<String, V>,
    max: usize,
    key: &str,
    live: impl Fn(&V) -> bool,
    rank: impl Fn(&V) -> Option<K>,
) -> bool {
    if m.len() < max || m.contains_key(key) {
        return true;
    }
    m.retain(|_, v| live(v));
    if m.len() < max {
        return true;
    }
    let mut order: Vec<(K, String)> = m
        .iter()
        .filter_map(|(k, v)| rank(v).map(|r| (r, k.clone())))
        .collect();
    order.sort_unstable();
    for (_, k) in order.iter().take((max / 8).max(1)) {
        m.remove(k);
    }
    m.len() < max
}

// ------------------------------------------------------------------ token bucket

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// `cap` requests, refilled evenly over `per`.
pub struct RateLimiter {
    cap: f64,
    per: Duration,
    max: usize,
    map: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    /// A limiter allowing `cap` requests per key every `per`.
    pub fn new(cap: u32, per: Duration) -> Self {
        Self {
            cap: cap.max(1) as f64,
            per,
            max: TABLE_MAX,
            map: Default::default(),
        }
    }

    /// Room for `key` (see [`make_room`]): buckets that refilled carry no state,
    /// empty ones stay. When every bucket is empty a new key is refused.
    ///
    /// 给 `key` 腾位置（见 [`make_room`]）：已回满的桶不含状态，可以丢；用空的要留着。所有桶都空时
    /// 拒绝新的 key。
    fn room(&self, m: &mut HashMap<String, Bucket>, key: &str, now: Instant) -> bool {
        let rate = self.cap / self.per.as_secs_f64().max(0.001);
        let left = |b: &Bucket| {
            let dt = now.saturating_duration_since(b.last).as_secs_f64();
            (b.tokens + dt * rate).min(self.cap)
        };
        make_room(
            m,
            self.max,
            key,
            |b| left(b) < self.cap,
            |b| (left(b) >= 1.0).then(|| ((self.cap - left(b)) as u64, b.last)),
        )
    }

    /// Adds the tokens earned since `b.last` (a full bucket per `per`), capped
    /// at `cap`.
    fn refill(&self, b: &mut Bucket, now: Instant) {
        let dt = now.saturating_duration_since(b.last).as_secs_f64();
        let rate = self.cap / self.per.as_secs_f64().max(0.001);
        b.tokens = (b.tokens + dt * rate).min(self.cap);
        b.last = now;
    }

    /// Take one token for `key`; false when the bucket is empty.
    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    /// Take `n` tokens for `key` at once; false (taking none) when fewer are
    /// left. `n` above the cap never passes.
    pub fn allow_n(&self, key: &str, n: u32) -> bool {
        let now = Instant::now();
        let mut m = lock(&self.map);
        if !self.room(&mut m, key, now) {
            return false;
        }
        let b = m.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.cap,
            last: now,
        });
        self.refill(b, now);
        if b.tokens >= n as f64 {
            b.tokens -= n as f64;
            true
        } else {
            false
        }
    }

    /// Until the next request `key` earns nothing, however slow the machine is.
    #[cfg(test)]
    pub(crate) fn hold(&self, key: &str) {
        if let Some(b) = lock(&self.map).get_mut(key) {
            b.last = Instant::now() + Duration::from_secs(3600);
        }
    }

    /// [`Self::allow`] at a given instant (testable).
    fn allow_at(&self, key: &str, now: Instant) -> bool {
        let mut m = lock(&self.map);
        if !self.room(&mut m, key, now) {
            return false;
        }
        let b = m.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.cap,
            last: now,
        });
        self.refill(b, now);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether `key` could take a token now, without taking it.
    pub fn has_budget(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut m = lock(&self.map);
        match m.get_mut(key) {
            None => true,
            Some(b) => {
                self.refill(b, now);
                b.tokens >= 1.0
            }
        }
    }

    /// Drop buckets that have refilled completely: they carry no state.
    pub fn prune(&self) {
        let now = Instant::now();
        let mut m = lock(&self.map);
        m.retain(|_, b| now.saturating_duration_since(b.last) < self.per);
    }

    /// Number of keys currently tracked.
    pub fn len(&self) -> usize {
        lock(&self.map).len()
    }

    /// True if no key is tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ------------------------------------------------------------------ logins

/// Failed logins per (name, IP) before that pair is locked out.
pub const PAIR_MAX_FAILS: u32 = 5;
/// Window in which the (name, IP) failures are counted.
pub const PAIR_WINDOW: Duration = Duration::from_secs(300);
/// How long a (name, IP) pair stays locked out.
pub const PAIR_LOCK: Duration = Duration::from_secs(300);
/// Login requests per IP (any outcome).
pub const IP_MAX_LOGINS: u32 = 20;
/// Window for the per-IP login request count.
pub const IP_WINDOW: Duration = Duration::from_secs(300);
/// Failures per name, from anywhere, before every further attempt is slowed.
pub const NAME_MAX_FAILS: u32 = 30;
/// Window for the per-name failure count.
pub const NAME_WINDOW: Duration = Duration::from_secs(3600);
/// Delay added to every attempt on a name past `NAME_MAX_FAILS`.
pub const NAME_DELAY: Duration = Duration::from_secs(2);
/// Account lockout (1.0 b31), independent of the source address:
/// `ACCOUNT_MAX_FAILS` failures within `ACCOUNT_WINDOW` lock the name for
/// `ACCOUNT_LOCK_BASE`, doubling with each further lockout up to
/// `ACCOUNT_LOCK_MAX`. Attempts while locked are refused without being
/// counted, so an attacker cannot extend a lock beyond the cap; the doubling
/// starts over after `ACCOUNT_CALM` without failures or after a successful
/// login. Addresses that signed in to the name successfully before
/// (`TRUSTED_TTL`, per process) are not subject to the account lock, so a
/// stranger flooding the name does not lock its owner out.
pub const ACCOUNT_MAX_FAILS: u32 = 10;
/// See [`ACCOUNT_MAX_FAILS`]: window in which failures are counted.
pub const ACCOUNT_WINDOW: Duration = Duration::from_secs(900);
/// See [`ACCOUNT_MAX_FAILS`]: the first lockout's length.
pub const ACCOUNT_LOCK_BASE: Duration = Duration::from_secs(60);
/// See [`ACCOUNT_MAX_FAILS`]: the longest lockout.
pub const ACCOUNT_LOCK_MAX: Duration = Duration::from_secs(900);
/// See [`ACCOUNT_MAX_FAILS`]: quiet time after which the doubling starts over.
pub const ACCOUNT_CALM: Duration = Duration::from_secs(3600);
/// See [`ACCOUNT_MAX_FAILS`]: how long a successful sign-in keeps its address
/// exempt from the account lock.
pub const TRUSTED_TTL: Duration = Duration::from_secs(30 * 86400);
/// Trusted addresses remembered per name at most.
const TRUSTED_PER_NAME: usize = 16;

#[derive(Clone, Copy)]
struct Window {
    count: u32,
    start: Instant,
    locked_until: Option<Instant>,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            count: 0,
            start: now,
            locked_until: None,
        }
    }
}

/// Progressive lockout state of one account name.
#[derive(Clone, Copy)]
struct AccountLock {
    count: u32,
    start: Instant,
    last_fail: Instant,
    /// Lockouts so far in this streak (the next one lasts BASE * 2^level).
    level: u32,
    locked_until: Option<Instant>,
}

/// The length of the `level`-th lockout in a streak (0-based), capped.
///
/// 连续被锁时，锁定时间逐次加倍，到上限为止。
pub fn account_lock_for(level: u32) -> Duration {
    let mult = 1u32.checked_shl(level.min(16)).unwrap_or(u32::MAX);
    ACCOUNT_LOCK_BASE
        .checked_mul(mult)
        .unwrap_or(ACCOUNT_LOCK_MAX)
        .min(ACCOUNT_LOCK_MAX)
}

/// Login brute-force protection: per-IP rate, per (name, IP) lockout,
/// per-account progressive lockout, per-name slowdown.
///
/// 登录防穷举：按 IP 限速、按（账号, IP）锁定、按账号递增锁定、按账号减速。
///
/// Every table is capped at [`TABLE_MAX`]; callers refuse over-long names
/// (`account::name_too_long`) before counting them.
pub struct LoginGuard {
    max: usize,
    per_ip: RateLimiter,
    pairs: Mutex<HashMap<String, Window>>,
    names: Mutex<HashMap<String, Window>>,
    accounts: Mutex<HashMap<String, AccountLock>>,
    /// name -> (ip_key -> last successful sign-in from there).
    trusted: Mutex<HashMap<String, HashMap<String, Instant>>>,
    /// Failure log throttle: last line per IP key and how many were folded into it.
    logged: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self {
            max: TABLE_MAX,
            per_ip: RateLimiter::new(IP_MAX_LOGINS, IP_WINDOW),
            pairs: Default::default(),
            names: Default::default(),
            accounts: Default::default(),
            trusted: Default::default(),
            logged: Default::default(),
        }
    }
}

/// Map key of a (name, IP) pair; the IP as [`ip_key`] groups it.
fn pair_key(name: &str, ip: IpAddr) -> String {
    format!("{name}|{}", ip_key(ip))
}

impl LoginGuard {
    /// Counts this request against the IP. False -> answer 429.
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.per_ip.allow(&ip_key(ip))
    }

    /// True while the (name, IP) pair is locked out, or the account is
    /// locked and `ip` has not signed in to it before.
    ///
    /// （账号，IP）组合被锁，或账号被锁且此 IP 近期没有成功登录过。
    /// 账号被锁时放过近期登录成功过的 IP，免得别人靠猜密码把本人锁在外面。
    pub fn locked(&self, name: &str, ip: IpAddr) -> bool {
        self.locked_at(name, ip, Instant::now())
    }

    /// [`Self::locked`] at a given instant: the pair is locked, or the account is
    /// locked and `ip` is not a trusted address for `name`.
    ///
    /// 该（账号, IP）已锁定；或账号已锁定，且此 IP 不是该账号的可信地址。
    fn locked_at(&self, name: &str, ip: IpAddr, now: Instant) -> bool {
        let pair = lock(&self.pairs)
            .get(&pair_key(name, ip))
            .and_then(|w| w.locked_until)
            .map(|t| now < t)
            .unwrap_or(false);
        pair || (self.account_locked_at(name, now) && !self.trusted_at(name, ip, now))
    }

    /// When the account lock of `name` ends, if it is locked now.
    pub fn account_locked_until(&self, name: &str) -> Option<Instant> {
        let now = Instant::now();
        lock(&self.accounts)
            .get(name)
            .and_then(|a| a.locked_until)
            .filter(|t| now < *t)
    }

    /// Whether `name`'s account lock is in force at `now`.
    fn account_locked_at(&self, name: &str, now: Instant) -> bool {
        lock(&self.accounts)
            .get(name)
            .and_then(|a| a.locked_until)
            .map(|t| now < t)
            .unwrap_or(false)
    }

    /// Whether `ip` signed in to `name` here successfully before.
    pub fn trusted(&self, name: &str, ip: IpAddr) -> bool {
        self.trusted_at(name, ip, Instant::now())
    }

    /// Whether `ip` signed in to `name` successfully within `TRUSTED_TTL`.
    fn trusted_at(&self, name: &str, ip: IpAddr, now: Instant) -> bool {
        lock(&self.trusted)
            .get(name)
            .and_then(|m| m.get(&ip_key(ip)))
            .map(|t| now.saturating_duration_since(*t) < TRUSTED_TTL)
            .unwrap_or(false)
    }

    /// Records a failed login for the pair and the name.
    pub fn note_failure(&self, name: &str, ip: IpAddr) {
        self.note_failure_at(name, ip, Instant::now())
    }

    /// [`Self::note_failure`] at a given instant (testable).
    fn note_failure_at(&self, name: &str, ip: IpAddr, now: Instant) {
        let locked = |t: Option<Instant>| t.map(|t| now < t).unwrap_or(false);
        let key = pair_key(name, ip);
        let mut m = lock(&self.pairs);
        if make_room(
            &mut m,
            self.max,
            &key,
            |w| now.saturating_duration_since(w.start) <= PAIR_WINDOW || locked(w.locked_until),
            |w| (!locked(w.locked_until)).then_some((w.count, w.start)),
        ) {
            let w = m.entry(key).or_insert(Window::new(now));
            if now.saturating_duration_since(w.start) > PAIR_WINDOW {
                *w = Window {
                    locked_until: w.locked_until,
                    ..Window::new(now)
                };
            }
            w.count += 1;
            if w.count >= PAIR_MAX_FAILS {
                w.locked_until = Some(now + PAIR_LOCK);
                w.count = 0;
                w.start = now;
            }
        }
        drop(m);
        let mut m = lock(&self.names);
        if make_room(
            &mut m,
            self.max,
            name,
            |w| now.saturating_duration_since(w.start) <= NAME_WINDOW,
            |w| (w.count < NAME_MAX_FAILS).then_some((w.count, w.start)),
        ) {
            let w = m.entry(name.to_owned()).or_insert(Window::new(now));
            if now.saturating_duration_since(w.start) > NAME_WINDOW {
                *w = Window::new(now);
            }
            w.count += 1;
        }
        drop(m);
        let mut m = lock(&self.accounts);
        if !make_room(
            &mut m,
            self.max,
            name,
            |a| {
                now.saturating_duration_since(a.last_fail) <= ACCOUNT_CALM || locked(a.locked_until)
            },
            |a| (a.level == 0 && !locked(a.locked_until)).then_some((a.count, a.last_fail)),
        ) {
            return;
        }
        let a = m.entry(name.to_owned()).or_insert(AccountLock {
            count: 0,
            start: now,
            last_fail: now,
            level: 0,
            locked_until: None,
        });
        if a.locked_until.map(|t| now < t).unwrap_or(false) {
            // A failure from a trusted address while the account is locked:
            // it does not extend or deepen the lock.
            return;
        }
        if now.saturating_duration_since(a.last_fail) > ACCOUNT_CALM {
            a.level = 0;
        }
        if now.saturating_duration_since(a.start) > ACCOUNT_WINDOW {
            a.count = 0;
            a.start = now;
        }
        a.last_fail = now;
        a.count += 1;
        if a.count >= ACCOUNT_MAX_FAILS {
            a.locked_until = Some(now + account_lock_for(a.level));
            a.level = a.level.saturating_add(1);
            a.count = 0;
            a.start = now;
        }
    }

    /// After a successful login: forgets the pair's and the account's
    /// failures, and remembers `ip` as one the owner signs in from.
    pub fn clear(&self, name: &str, ip: IpAddr) {
        self.clear_at(name, ip, Instant::now())
    }

    /// [`Self::clear`] at a given time (tests pass their own clock). Keeps at most
    /// `TRUSTED_PER_NAME` trusted sources per account, dropping the oldest.
    fn clear_at(&self, name: &str, ip: IpAddr, now: Instant) {
        lock(&self.pairs).remove(&pair_key(name, ip));
        lock(&self.accounts).remove(name);
        let mut t = lock(&self.trusted);
        let m = t.entry(name.to_owned()).or_default();
        m.insert(ip_key(ip), now);
        if m.len() > TRUSTED_PER_NAME {
            if let Some(oldest) = m.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) {
                m.remove(&oldest);
            }
        }
    }

    /// Extra wait for a name under sustained attack. Applied *before* taking a
    /// hash permit, so slowed attempts do not occupy the hash workers.
    ///
    /// 在排队取散列名额之前就先等待，被减速的请求不会占住散列线程。
    pub fn name_delay(&self, name: &str) -> Option<Duration> {
        self.name_delay_at(name, Instant::now())
    }

    fn name_delay_at(&self, name: &str, now: Instant) -> Option<Duration> {
        let m = lock(&self.names);
        let w = m.get(name)?;
        (now.saturating_duration_since(w.start) <= NAME_WINDOW && w.count >= NAME_MAX_FAILS)
            .then_some(NAME_DELAY)
    }

    /// `Some(n)`: log this failure now, mentioning `n` folded since the last
    /// line. `None`: stay quiet (at most one line per IP per minute).
    pub fn should_log(&self, ip: IpAddr) -> Option<u32> {
        let now = Instant::now();
        let key = ip_key(ip);
        let mut m = lock(&self.logged);
        make_room(
            &mut m,
            self.max,
            &key,
            |(at, _)| now.saturating_duration_since(*at) < Duration::from_secs(60),
            |(at, _)| Some(*at),
        );
        match m.get_mut(&key) {
            Some((at, folded)) if now.saturating_duration_since(*at) < Duration::from_secs(60) => {
                *folded += 1;
                None
            }
            Some((at, folded)) => {
                let n = *folded;
                *at = now;
                *folded = 0;
                Some(n)
            }
            None => {
                m.insert(key, (now, 0));
                Some(0)
            }
        }
    }

    /// Entries in the failure tables together (tests).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        lock(&self.pairs).len() + lock(&self.names).len() + lock(&self.accounts).len()
    }

    /// Drops expired windows.
    pub fn prune(&self) {
        let now = Instant::now();
        self.per_ip.prune();
        lock(&self.pairs).retain(|_, w| {
            now.saturating_duration_since(w.start) <= PAIR_WINDOW
                || w.locked_until.map(|t| now < t).unwrap_or(false)
        });
        lock(&self.names).retain(|_, w| now.saturating_duration_since(w.start) <= NAME_WINDOW);
        lock(&self.accounts).retain(|_, a| {
            now.saturating_duration_since(a.last_fail) <= ACCOUNT_CALM
                || a.locked_until.map(|t| now < t).unwrap_or(false)
        });
        lock(&self.trusted).retain(|_, m| {
            m.retain(|_, at| now.saturating_duration_since(*at) < TRUSTED_TTL);
            !m.is_empty()
        });
        lock(&self.logged)
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < Duration::from_secs(600));
    }
}

// ------------------------------------------------------------------ hash gate

/// Argon2 is deliberately slow (~64 MB, a few hundred ms). Run it off the async
/// workers, at most `HASH_WORKERS` at a time; a request that cannot get a permit
/// within `HASH_WAIT` is answered 429 rather than queued indefinitely.
pub const HASH_WORKERS: usize = 2;
/// How long a request waits for a hash worker before it is answered 429.
pub const HASH_WAIT: Duration = Duration::from_secs(3);

/// Of those, how many browser sign-ins may use (doc 63 item 25): a flood of
/// them must leave a worker for the native clients.
pub const WEB_HASH_WORKERS: usize = 1;

/// No hash worker became free within the wait.
#[derive(Debug, PartialEq, Eq)]
pub struct HashBusy;

/// Bounds concurrent password hashing (see `HASH_WORKERS`).
#[derive(Clone)]
pub struct HashGate {
    sem: Arc<Semaphore>,
    wait: Duration,
    /// Of a [`HashGate::group`]: its own permits, taken before a shared one.
    group: Option<Arc<Semaphore>>,
}

/// Permits a [`HashGate`] hands out for one run; all are returned on drop.
pub struct HashPermit {
    _group: Option<OwnedSemaphorePermit>,
    _shared: OwnedSemaphorePermit,
}

impl Default for HashGate {
    fn default() -> Self {
        Self::new(HASH_WORKERS, HASH_WAIT)
    }
}

impl HashGate {
    /// A gate with `workers` permits; callers wait at most `wait`.
    pub fn new(workers: usize, wait: Duration) -> Self {
        Self {
            sem: Arc::new(Semaphore::new(workers.max(1))),
            wait,
            group: None,
        }
    }

    /// A gate that shares this one's workers but uses at most `workers` of
    /// them itself. Its callers queue for the group's own permit first, so
    /// however many wait there, at most `workers` compete for a shared one.
    ///
    /// 与本闸门共用名额、但自己最多占 `workers` 个的子闸门。调用者先排子闸门自己的队，
    /// 所以排队的再多，争抢共用名额的也不超过 `workers` 个。
    pub fn group(&self, workers: usize) -> Self {
        Self {
            sem: self.sem.clone(),
            wait: self.wait,
            group: Some(Arc::new(Semaphore::new(workers.max(1)))),
        }
    }

    /// Waits for a permit, or gives up with [`HashBusy`].
    ///
    /// 等待名额；等太久就放弃，返回 [`HashBusy`]。
    pub async fn permit(&self) -> Result<HashPermit, HashBusy> {
        let both = async {
            let group = match &self.group {
                Some(g) => Some(g.clone().acquire_owned().await?),
                None => None,
            };
            let shared = self.sem.clone().acquire_owned().await?;
            Ok::<_, tokio::sync::AcquireError>(HashPermit {
                _group: group,
                _shared: shared,
            })
        };
        match tokio::time::timeout(self.wait, both).await {
            Ok(Ok(p)) => Ok(p),
            _ => Err(HashBusy),
        }
    }

    /// Run `f` on the blocking pool while holding a permit.
    ///
    /// Argon2 很耗内存和 CPU：占到名额才在阻塞线程池里算，免得登录请求压垮服务。
    pub async fn run<T, F>(&self, f: F) -> Result<T, HashBusy>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.permit().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|_| HashBusy)
    }
}

// ------------------------------------------------------------------ two-step codes

/// Wrong two-step codes per account within [`TOTP_WINDOW`]; after that only
/// recovery codes are accepted (doc 63 §3.7).
pub const TOTP_MAX_FAILS: usize = 10;
/// See [`TOTP_MAX_FAILS`].
pub const TOTP_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// Counts wrong authenticator codes per enrolment.
///
/// An attempt is counted before the code is checked and taken back when it was
/// right, so parallel guesses cannot all slip in under the limit. A successful
/// sign-in does not clear earlier failures: someone who knows the password
/// must not get ten more guesses each time the owner signs in.
///
/// 按每次绑定统计错误的验证码。先计数、再核对，对了才退还，所以并发猜测不能一起挤过上限。
/// 登录成功不清掉之前的错误：否则知道密码的人可以在机主每次登录后再猜十次。
#[derive(Default)]
pub struct TotpGuard {
    fails: Mutex<HashMap<String, Vec<Instant>>>,
}

impl TotpGuard {
    /// Counts one attempt; false when the account is over the limit (the code
    /// must then not be checked at all).
    ///
    /// 计一次尝试；账号已超限时返回 false，这时绝不能再核对验证码。
    pub fn begin(&self, key: &str) -> bool {
        self.begin_at(key, Instant::now())
    }

    fn begin_at(&self, key: &str, now: Instant) -> bool {
        let mut m = lock(&self.fails);
        let v = m.entry(key.to_owned()).or_default();
        v.retain(|t| now.saturating_duration_since(*t) < TOTP_WINDOW);
        if v.len() >= TOTP_MAX_FAILS {
            return false;
        }
        v.push(now);
        true
    }

    /// Takes one counted attempt back: the code was right, or was not judged.
    ///
    /// 退回一次计数：码是对的，或没有真正核对。
    pub fn undo(&self, key: &str) {
        let mut m = lock(&self.fails);
        if let Some(v) = m.get_mut(key) {
            v.pop();
            if v.is_empty() {
                m.remove(key);
            }
        }
    }

    /// How long the account stays over the limit; `None` when it is not. Counts nothing.
    ///
    /// 账号还要多久才不再超限；没有超限则为 `None`。不计数。
    pub fn locked(&self, key: &str) -> Option<Duration> {
        self.locked_at(key, Instant::now())
    }

    fn locked_at(&self, key: &str, now: Instant) -> Option<Duration> {
        let m = lock(&self.fails);
        let live: Vec<Duration> = m
            .get(key)?
            .iter()
            .map(|t| now.saturating_duration_since(*t))
            .filter(|age| *age < TOTP_WINDOW)
            .collect();
        // It opens when the oldest one is too old to count.
        let oldest = live.iter().max()?;
        (live.len() >= TOTP_MAX_FAILS).then(|| TOTP_WINDOW - *oldest)
    }

    /// Forgets the wrong codes of the account: an admin unlocked it.
    ///
    /// 清除该账号的错误计数：由管理员解除锁定。
    pub fn forget(&self, key: &str) {
        lock(&self.fails).remove(key);
    }

    /// Drops attempts older than the window.
    pub fn prune(&self) {
        let now = Instant::now();
        lock(&self.fails).retain(|_, v| {
            v.retain(|t| now.saturating_duration_since(*t) < TOTP_WINDOW);
            !v.is_empty()
        });
    }
}

// ------------------------------------------------------------------ replay cache

/// Sealed login payloads seen in the last `REPLAY_TTL` (240 s). The timestamp
/// check alone leaves a window in which the same box can be sent again.
/// Twice the accepted clock skew: a box is accepted for MAX_SKEW either side
/// of its stamp, so it must be remembered for the whole span.
pub const REPLAY_TTL: Duration = Duration::from_secs(2 * hbb_common::sealed::MAX_SKEW_SECS as u64);

/// Nonces of signed device requests: their timestamps are accepted for the
/// device-API skew either side, so they are remembered for twice that.
pub const DEVICE_NONCE_TTL: Duration = Duration::from_secs(2 * crate::qrd::MAX_SKEW_SECS as u64);
/// Most device nonces remembered at once. A device fills at most
/// `DEVICE_PER_MIN` x TTL of them (nonces are only stored once the per-device
/// limit has passed); past the cap new requests are refused, never forgotten
/// early, which would reopen the replay window.
pub const DEVICE_NONCE_MAX: usize = 200_000;

/// Most one-time signalling proofs remembered at once (doc 29 P2-B).
pub const RDV_PROOFS_MAX: usize = 200_000;
/// Accepted signalling proofs per credential per minute (each connection
/// attempt and roster refresh uses one; a device needs a few a minute).
pub const RDV_PROOFS_PER_KID_PER_MIN: u32 = 600;

/// Remembers sealed payloads to reject replays.
#[derive(Default)]
pub struct ReplayCache {
    seen: Mutex<HashMap<String, Instant>>,
    /// `None`: `REPLAY_TTL`.
    ttl: Option<Duration>,
    /// Most keys held; `None`: no cap.
    max: Option<usize>,
}

impl ReplayCache {
    /// A cache that remembers keys for `ttl` instead of `REPLAY_TTL`.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            seen: Default::default(),
            ttl: Some(ttl),
            max: None,
        }
    }

    /// `with_ttl`, holding at most `max` keys (see `try_first_use`).
    pub fn with_ttl_and_cap(ttl: Duration, max: usize) -> Self {
        Self {
            seen: Default::default(),
            ttl: Some(ttl),
            max: Some(max),
        }
    }

    /// Keys currently held (expired ones included until pruned).
    pub fn len(&self) -> usize {
        lock(&self.seen).len()
    }

    /// Whether the cache holds no key.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn ttl(&self) -> Duration {
        self.ttl.unwrap_or(REPLAY_TTL)
    }

    /// True the first time `key` is seen within the TTL. A full cache counts
    /// as "seen" (refused).
    ///
    /// 有效期内第一次见到才返回 true。缓存满了按“见过”处理（拒绝），
    /// 绝不提前遗忘旧记录，否则重放窗口会重新打开。
    pub fn first_use(&self, key: &str) -> bool {
        self.try_first_use(key) == Some(true)
    }

    /// `Some(true)` the first time `key` is seen within the TTL, `Some(false)`
    /// for a replay, `None` when the cache is full of live keys (the key is
    /// not stored; the caller should refuse the request).
    pub fn try_first_use(&self, key: &str) -> Option<bool> {
        let now = Instant::now();
        let ttl = self.ttl();
        let mut m = lock(&self.seen);
        if let Some(t) = m.get(key) {
            if now.saturating_duration_since(*t) < ttl {
                return Some(false);
            }
        }
        if let Some(max) = self.max {
            if m.len() >= max && !m.contains_key(key) {
                m.retain(|_, t| now.saturating_duration_since(*t) < ttl);
                if m.len() >= max {
                    return None;
                }
            }
        }
        m.insert(key.to_owned(), now);
        Some(true)
    }

    /// Records `key` as used without asking (a cluster peer accepted it).
    /// A full cache skips it rather than forgetting live keys.
    pub fn mark_used(&self, key: &str) {
        let mut m = lock(&self.seen);
        if let Some(max) = self.max {
            if m.len() >= max && !m.contains_key(key) {
                return;
            }
        }
        m.entry(key.to_owned()).or_insert_with(Instant::now);
    }

    /// Drops entries older than the TTL.
    pub fn prune(&self) {
        let now = Instant::now();
        let ttl = self.ttl();
        lock(&self.seen).retain(|_, t| now.saturating_duration_since(*t) < ttl);
    }
}

// ------------------------------------------------------------------ all of it

/// Alarms 2007 stored and pushed per account and reason in an hour; the log has
/// every one.
pub const WEB_ALARMS_PER_HOUR: u32 = 20;
/// The same over all accounts.
pub const WEB_ALARMS_ALL_PER_HOUR: u32 = 200;
/// Bearer calls per token per minute.
pub const BEARER_PER_MIN: u32 = 120;
/// Device-signed calls per device per minute.
pub const DEVICE_PER_MIN: u32 = 60;
/// ListPeers per credential per minute (rendezvous side).
pub const LISTPEERS_PER_MIN: u32 = 20;
/// legacy 1.8 (webhook SSRF guard): notify/test sends to every channel; per account per minute.
pub const NOTIFY_TEST_PER_MIN: u32 = 3;
/// Doc 46 S-08: notifications pushed per device per minute. The merge window
/// is keyed by the controller's self-reported ID, so a controller that changes
/// it every time would otherwise get every attempt pushed.
pub const NOTIFY_PER_DEVICE_PER_MIN: u32 = 20;
/// Requests per IP per minute that present a token which does not resolve
/// (Bearer and ListPeers alike); counted before the database is asked.
pub const BAD_TOKEN_PER_MIN: u32 = 20;

/// API tokens given out for a password and a two-step code, for as long as such a sign-in may
/// release a device key (`rekey::self_release`). Only in memory: a token it does not know, from
/// before a restart or an older program, counts as signed in with the password alone.
///
/// 凭密码加动态码换得的 API 令牌，保留到这次登录还能放行设备密钥为止（`rekey::self_release`）。只在内存里：
/// 不认识的令牌（重启之前的，或旧程序发的）都按只用密码登录算。
#[derive(Default)]
pub struct CodedTokens(Mutex<HashMap<String, Instant>>);

impl CodedTokens {
    const KEEP: Duration = Duration::from_secs(crate::rekey::SIGNED_IN_SECS as u64);

    pub fn add(&self, token: &str) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, at| at.elapsed() < Self::KEEP);
        m.insert(crate::database::token_hash(token), Instant::now());
    }

    pub fn has(&self, token: &str) -> bool {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.get(&crate::database::token_hash(token))
            .is_some_and(|at| at.elapsed() <= Self::KEEP)
    }
}

/// All rate limiters of the API, shared by its handlers.
pub struct Limits {
    pub login: LoginGuard,
    /// Failed browser sign-ins, counted apart from `login`: a stranger at the
    /// browser entrance must not lock an account's native sign-in.
    /// 网页登录的失败单独计数：陌生人不能借网页入口锁住账号的原生登录。
    pub web_login: LoginGuard,
    /// Unknown browser sessions, keyed by client IP; apart from `bearer_fail`.
    pub web_fail: RateLimiter,
    /// Alarms about browser sign-ins refused after the right password: per
    /// account and reason, and altogether (key "").
    pub web_alarm: RateLimiter,
    pub web_alarm_all: RateLimiter,
    pub bearer: RateLimiter,
    /// Unknown Bearer tokens, keyed by client IP.
    pub bearer_fail: RateLimiter,
    pub device: RateLimiter,
    pub hash: HashGate,
    /// Browser sign-ins: at most `WEB_HASH_WORKERS` of the workers of `hash`.
    pub web_hash: HashGate,
    /// Wrong two-step codes per enrolment.
    pub totp: TotpGuard,
    pub coded: CodedTokens,
    pub replay: ReplayCache,
    /// (device id, nonce) of accepted QRD2Q requests.
    pub device_nonce: ReplayCache,
}

impl Default for Limits {
    fn default() -> Self {
        let hash = HashGate::default();
        Self {
            login: LoginGuard::default(),
            web_login: LoginGuard::default(),
            web_fail: RateLimiter::new(BAD_TOKEN_PER_MIN, Duration::from_secs(60)),
            web_alarm: RateLimiter::new(WEB_ALARMS_PER_HOUR, Duration::from_secs(3600)),
            web_alarm_all: RateLimiter::new(WEB_ALARMS_ALL_PER_HOUR, Duration::from_secs(3600)),
            bearer: RateLimiter::new(BEARER_PER_MIN, Duration::from_secs(60)),
            bearer_fail: RateLimiter::new(BAD_TOKEN_PER_MIN, Duration::from_secs(60)),
            device: RateLimiter::new(DEVICE_PER_MIN, Duration::from_secs(60)),
            web_hash: hash.group(WEB_HASH_WORKERS),
            hash,
            totp: TotpGuard::default(),
            coded: CodedTokens::default(),
            replay: ReplayCache::default(),
            device_nonce: ReplayCache::with_ttl_and_cap(DEVICE_NONCE_TTL, DEVICE_NONCE_MAX),
        }
    }
}

impl Limits {
    /// Drops expired entries from every limiter (called periodically).
    pub fn prune(&self) {
        self.login.prune();
        self.web_login.prune();
        self.web_fail.prune();
        self.web_alarm.prune();
        self.web_alarm_all.prune();
        self.bearer.prune();
        self.bearer_fail.prune();
        self.device.prune();
        self.totp.prune();
        self.replay.prune();
        self.device_nonce.prune();
        LISTPEERS.prune();
        LISTPEERS_FAIL.prune();
        NOTIFY_TEST.prune();
        NOTIFY_CHANGED.prune();
        NOTIFY_PER_DEVICE.prune();
        RDV_PROOFS.prune();
        RDV_PROOFS_PER_KID.prune();
    }
}

lazy_static::lazy_static! {
    /// The rendezvous server has no handle on the API's `Limits`.
    pub static ref LISTPEERS: RateLimiter =
        RateLimiter::new(LISTPEERS_PER_MIN, Duration::from_secs(60));
    /// (kid, nonce) of accepted one-time signalling proofs, for 240 s; at
    /// most `RDV_PROOFS_MAX` held (doc 29 P2-B): when full of live entries a
    /// new proof is refused, never an old one forgotten early.
    pub static ref RDV_PROOFS: ReplayCache =
        ReplayCache::with_ttl_and_cap(REPLAY_TTL, RDV_PROOFS_MAX);
    /// Doc 29 P2-B: accepted proofs per credential (key id) per minute, so
    /// one token cannot fill `RDV_PROOFS` on its own.
    pub static ref RDV_PROOFS_PER_KID: RateLimiter =
        RateLimiter::new(RDV_PROOFS_PER_KID_PER_MIN, Duration::from_secs(60));
    /// legacy 1.8 (webhook SSRF guard): notify/test, keyed by account.
    pub static ref NOTIFY_TEST: RateLimiter =
        RateLimiter::new(NOTIFY_TEST_PER_MIN, Duration::from_secs(60));
    /// "Settings changed" messages to the previous channels, keyed by account.
    pub static ref NOTIFY_CHANGED: RateLimiter =
        RateLimiter::new(NOTIFY_TEST_PER_MIN, Duration::from_secs(60));
    /// Doc 46 S-08: pushed notifications, keyed by device ID.
    pub static ref NOTIFY_PER_DEVICE: RateLimiter =
        RateLimiter::new(NOTIFY_PER_DEVICE_PER_MIN, Duration::from_secs(60));
    /// Doc 29 (29b B5): same-account grants per credential (key id).
    pub static ref SAME_ACCOUNT_GRANTS: RateLimiter =
        RateLimiter::new(60, Duration::from_secs(60));
    /// Doc 29 (29b B4): OnlineRequest per source, in requests and in IDs
    /// asked about; over either, the answer says nobody is online.
    pub static ref ONLINE_REQS: RateLimiter =
        RateLimiter::new(ONLINE_REQS_PER_MIN, Duration::from_secs(60));
    /// Doc 29 (29b B4): IDs asked about in OnlineRequest, per source.
    pub static ref ONLINE_IDS: RateLimiter =
        RateLimiter::new(ONLINE_IDS_PER_MIN, Duration::from_secs(60));
    /// ListPeers with a token that does not resolve, keyed by source IP.
    pub static ref LISTPEERS_FAIL: RateLimiter =
        RateLimiter::new(BAD_TOKEN_PER_MIN, Duration::from_secs(60));
}

/// OnlineRequest IDs answered per request; the rest are reported offline.
pub const ONLINE_MAX_IDS: usize = 500;
const ONLINE_REQS_PER_MIN: u32 = 240;
const ONLINE_IDS_PER_MIN: u32 = 6000;

/// Whether an OnlineRequest from `ip` asking about `n` IDs (after the
/// per-request cap) gets real answers.
pub fn online_allowed(ip: IpAddr, n: usize) -> bool {
    let k = ip_key(ip);
    ONLINE_REQS.allow(&k) && ONLINE_IDS.allow_n(&k, n.min(ONLINE_MAX_IDS) as u32)
}

/// ListPeers, before the token lookup: without a token the request counts
/// against its IP; with one, an IP that has run out of bad-token budget is
/// refused without a lookup.
pub fn listpeers_pre(token: &str, ip: IpAddr) -> bool {
    let ip = ip_key(ip);
    if token.is_empty() {
        LISTPEERS.allow(&format!("ip:{ip}"))
    } else {
        LISTPEERS_FAIL.has_budget(&ip)
    }
}

/// A same-account credential in PunchHoleRequest / RequestRelay, before its
/// lookup: refused (no lookup) once the source has spent its bad-token budget.
pub fn signalling_proof_pre(ip: IpAddr) -> bool {
    LISTPEERS_FAIL.has_budget(&ip_key(ip))
}

/// A same-account credential that did not resolve: counts against the source.
pub fn signalling_proof_failed(ip: IpAddr) {
    LISTPEERS_FAIL.allow(&ip_key(ip));
}

/// ListPeers, after the lookup of a non-empty token.
pub fn listpeers_post(token: &str, resolved: bool, ip: IpAddr) -> bool {
    if resolved {
        LISTPEERS.allow(&format!("tok:{}", crate::database::token_hash(token)))
    } else {
        LISTPEERS_FAIL.allow(&ip_key(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// conngate (compiled into QRDeskRelay too) keeps its own copy.
    #[test]
    fn conngate_source_key_is_ip_key() {
        for a in [
            "203.0.113.5",
            "::ffff:203.0.113.5",
            "2001:db8:1:2:3:4:5:6",
            "fe80::1",
        ] {
            assert_eq!(crate::conngate::source_key(ip(a)), ip_key(ip(a)), "{a}");
        }
    }

    /// Doc 46 S-08: a device's pushed notifications are capped per minute,
    /// whatever controller IDs they name; other devices are not affected.
    #[test]
    fn notifications_capped_per_device() {
        for _ in 0..NOTIFY_PER_DEVICE_PER_MIN {
            assert!(NOTIFY_PER_DEVICE.allow("s08-dev-a"));
        }
        assert!(!NOTIFY_PER_DEVICE.allow("s08-dev-a"));
        assert!(NOTIFY_PER_DEVICE.allow("s08-dev-b"));
    }

    #[test]
    fn bucket_refills() {
        let r = RateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(r.allow_at("k", t0));
        assert!(r.allow_at("k", t0));
        assert!(r.allow_at("k", t0));
        assert!(!r.allow_at("k", t0));
        // Another key is independent.
        assert!(r.allow_at("other", t0));
        // One token per 20 s.
        assert!(r.allow_at("k", t0 + Duration::from_secs(21)));
        assert!(!r.allow_at("k", t0 + Duration::from_secs(22)));
    }

    #[test]
    fn per_token_counting() {
        let r = RateLimiter::new(BEARER_PER_MIN, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..BEARER_PER_MIN {
            assert!(r.allow_at("tokA", t0));
        }
        assert!(!r.allow_at("tokA", t0));
        assert!(
            r.allow_at("tokB", t0),
            "a different token has its own budget"
        );
    }

    #[test]
    fn pair_lockout() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        for _ in 0..PAIR_MAX_FAILS - 1 {
            g.note_failure_at("u", a, t0);
        }
        assert!(!g.locked_at("u", a, t0));
        g.note_failure_at("u", a, t0);
        assert!(g.locked_at("u", a, t0));
        // Same name from elsewhere is not locked; same IP other name neither.
        assert!(!g.locked_at("u", ip("192.0.2.2"), t0));
        assert!(!g.locked_at("v", a, t0));
        assert!(!g.locked_at("u", a, t0 + PAIR_LOCK + Duration::from_secs(1)));
    }

    #[test]
    fn ipv6_keyed_by_slash_64() {
        assert_eq!(ip_key(ip("192.0.2.7")), "192.0.2.7");
        assert_eq!(ip_key(ip("::ffff:192.0.2.7")), "192.0.2.7");
        assert_eq!(ip_key(ip("2001:db8:1:2:aaaa::1")), "2001:db8:1:2::/64");
        assert_eq!(
            ip_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")),
            ip_key(ip("2001:db8:1:2::9"))
        );
        assert_ne!(ip_key(ip("2001:db8:1:2::1")), ip_key(ip("2001:db8:1:3::1")));
        // The per-IP login cap: rotating addresses inside one /64 shares a bucket.
        let g = LoginGuard::default();
        for i in 0..IP_MAX_LOGINS {
            assert!(g.ip_allowed(ip(&format!("2001:db8:5:6::{:x}", i + 1))));
        }
        assert!(!g.ip_allowed(ip("2001:db8:5:6:dead:beef::1")));
        assert!(g.ip_allowed(ip("2001:db8:5:7::1")));
        // The (name, IP) lockout as well.
        let t0 = Instant::now();
        for i in 0..PAIR_MAX_FAILS {
            g.note_failure_at("u6", ip(&format!("2001:db8:9:9::{:x}", i + 1)), t0);
        }
        assert!(g.locked_at("u6", ip("2001:db8:9:9::abcd"), t0));
        assert!(!g.locked_at("u6", ip("2001:db8:9:a::1"), t0));
        // ListPeers' bad-token bucket.
        for i in 0..BAD_TOKEN_PER_MIN {
            assert!(listpeers_post(
                "x",
                false,
                ip(&format!("2001:db8:77:1::{:x}", i + 1))
            ));
        }
        assert!(!listpeers_pre("y", ip("2001:db8:77:1::ffff")));
    }

    #[test]
    fn account_lockout_is_progressive_and_capped() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        // Failures from many addresses (each below the pair limit).
        let from = |i: u32| ip(&format!("198.51.100.{}", i % 250 + 1));
        for i in 0..ACCOUNT_MAX_FAILS - 1 {
            g.note_failure_at("bob", from(i), t0);
        }
        assert!(!g.locked_at("bob", ip("203.0.113.50"), t0));
        g.note_failure_at("bob", from(99), t0);
        // Locked from anywhere, including a fresh address.
        assert!(g.locked_at("bob", ip("203.0.113.50"), t0));
        assert!(!g.locked_at("carol", ip("203.0.113.50"), t0));
        let first = account_lock_for(0);
        assert_eq!(first, ACCOUNT_LOCK_BASE);
        assert!(!g.locked_at(
            "bob",
            ip("203.0.113.50"),
            t0 + first + Duration::from_secs(1)
        ));
        // The next lockout lasts twice as long.
        let t1 = t0 + first + Duration::from_secs(2);
        for i in 0..ACCOUNT_MAX_FAILS {
            g.note_failure_at("bob", from(i + 100), t1);
        }
        assert!(g.locked_at(
            "bob",
            ip("203.0.113.50"),
            t1 + first + Duration::from_secs(1)
        ));
        assert!(!g.locked_at(
            "bob",
            ip("203.0.113.50"),
            t1 + 2 * first + Duration::from_secs(1)
        ));
        // Never longer than the cap, however many streaks.
        for l in 0..40 {
            assert!(account_lock_for(l) <= ACCOUNT_LOCK_MAX);
        }
        assert_eq!(account_lock_for(30), ACCOUNT_LOCK_MAX);
        // Failures while locked do not extend the lock.
        let t2 = t1 + 2 * first + Duration::from_secs(5);
        for i in 0..ACCOUNT_MAX_FAILS {
            g.note_failure_at("bob", from(i + 200), t2);
        }
        let until = lock(&g.accounts)["bob"].locked_until.unwrap();
        g.note_failure_at("bob", from(7), t2 + Duration::from_secs(1));
        assert_eq!(lock(&g.accounts)["bob"].locked_until.unwrap(), until);
        // A successful login resets the streak.
        g.clear_at("bob", ip("192.0.2.33"), t2);
        assert!(!g.locked_at("bob", ip("203.0.113.50"), t2));
        assert!(!lock(&g.accounts).contains_key("bob"));
    }

    #[test]
    fn trusted_address_is_not_locked_out_by_strangers() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        let home = ip("192.0.2.10");
        g.clear_at("eve", home, t0);
        for i in 0..ACCOUNT_MAX_FAILS {
            g.note_failure_at("eve", ip(&format!("198.51.100.{}", i + 1)), t0);
        }
        assert!(g.locked_at("eve", ip("203.0.113.1"), t0));
        assert!(!g.locked_at("eve", home, t0), "the owner's usual address");
    }

    #[test]
    fn name_delay_after_many_failures() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        for i in 0..NAME_MAX_FAILS {
            assert!(g.name_delay_at("admin", t0).is_none());
            g.note_failure_at("admin", ip(&format!("198.51.100.{}", i % 250 + 1)), t0);
        }
        assert_eq!(g.name_delay_at("admin", t0), Some(NAME_DELAY));
        assert!(g
            .name_delay_at("admin", t0 + NAME_WINDOW + Duration::from_secs(1))
            .is_none());
    }

    #[test]
    fn per_ip_login_cap() {
        let g = LoginGuard::default();
        let a = ip("203.0.113.9");
        for _ in 0..IP_MAX_LOGINS {
            assert!(g.ip_allowed(a));
        }
        assert!(!g.ip_allowed(a));
        assert!(g.ip_allowed(ip("203.0.113.10")));
    }

    #[test]
    fn failure_log_is_throttled() {
        let g = LoginGuard::default();
        let a = ip("192.0.2.77");
        assert_eq!(g.should_log(a), Some(0));
        assert_eq!(g.should_log(a), None);
        assert_eq!(g.should_log(a), None);
        assert_eq!(g.should_log(ip("192.0.2.78")), Some(0));
    }

    #[test]
    fn replay_cache_cap_refuses_instead_of_forgetting() {
        let c = ReplayCache::with_ttl_and_cap(Duration::from_secs(600), 3);
        assert_eq!(c.try_first_use("a"), Some(true));
        assert_eq!(c.try_first_use("b"), Some(true));
        assert_eq!(c.try_first_use("c"), Some(true));
        // Full of live keys: refused, and the old keys still count as seen.
        assert_eq!(c.try_first_use("d"), None);
        assert!(!c.first_use("d"));
        assert_eq!(c.try_first_use("a"), Some(false));
        assert_eq!(c.len(), 3);
        // Expired keys make room.
        let c = ReplayCache::with_ttl_and_cap(Duration::from_millis(1), 2);
        assert!(c.first_use("a"));
        assert!(c.first_use("b"));
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(c.try_first_use("c"), Some(true));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn has_budget_does_not_consume() {
        let r = RateLimiter::new(1, Duration::from_secs(60));
        assert!(r.has_budget("k"));
        assert!(r.has_budget("k"));
        assert!(r.allow("k"));
        assert!(!r.has_budget("k"));
    }

    /// Unresolvable tokens: random tokens from one IP share that IP's bucket.
    #[test]
    fn allow_n_takes_all_or_nothing() {
        let r = RateLimiter::new(10, Duration::from_secs(60));
        assert!(r.allow_n("a", 6));
        assert!(!r.allow_n("a", 5), "only 4 left");
        assert!(r.allow_n("a", 4));
        assert!(!r.allow("a"));
        assert!(!r.allow_n("b", 11), "above the cap never passes");
        assert!(r.allow_n("b", 10));
    }

    #[test]
    fn online_requests_are_budgeted_per_source() {
        // 6000 IDs a minute: twelve full requests, then nothing.
        let a = ip("198.51.100.77");
        for _ in 0..12 {
            assert!(online_allowed(a, 600));
        }
        assert!(!online_allowed(a, 1));
        // Same /64, same budget; another source is unaffected.
        let v6 = ip("2001:db8:9:9::1");
        for _ in 0..12 {
            assert!(online_allowed(v6, ONLINE_MAX_IDS));
        }
        assert!(!online_allowed(ip("2001:db8:9:9::2"), 1));
        assert!(online_allowed(ip("198.51.100.78"), 10));
    }

    #[test]
    fn listpeers_bad_tokens_keyed_by_ip() {
        let a = ip("192.0.2.201");
        for i in 0..BAD_TOKEN_PER_MIN {
            let t = format!("random{i}");
            assert!(listpeers_pre(&t, a));
            assert!(listpeers_post(&t, false, a));
        }
        assert!(
            !listpeers_pre("yet-another", a),
            "no lookup once the IP is out of budget"
        );
        assert!(listpeers_pre("x", ip("192.0.2.202")));
        // A resolving token from elsewhere uses its own bucket.
        assert!(listpeers_post("good", true, ip("192.0.2.203")));
    }

    #[test]
    fn replay_ttl_covers_both_skews() {
        assert_eq!(
            REPLAY_TTL.as_secs(),
            2 * hbb_common::sealed::MAX_SKEW_SECS as u64
        );
    }

    #[test]
    fn replay_cache() {
        let c = ReplayCache::default();
        assert!(c.first_use("a"));
        assert!(!c.first_use("a"));
        assert!(c.first_use("b"));
    }

    #[test]
    fn replay_cache_with_ttl_forgets_after_it() {
        let c = ReplayCache::with_ttl(Duration::from_millis(20));
        assert!(c.first_use("a"));
        assert!(!c.first_use("a"));
        std::thread::sleep(Duration::from_millis(30));
        assert!(c.first_use("a"));
        std::thread::sleep(Duration::from_millis(30));
        c.prune();
        assert!(lock(&c.seen).is_empty());
        assert_eq!(DEVICE_NONCE_TTL.as_secs(), 600);
    }

    #[test]
    fn prune_drops_idle() {
        let r = RateLimiter::new(2, Duration::from_millis(1));
        r.allow("x");
        std::thread::sleep(Duration::from_millis(5));
        r.prune();
        assert!(r.is_empty());
    }

    #[hbb_common::tokio::test]
    async fn hash_gate_times_out_when_full() {
        let g = HashGate::new(1, Duration::from_millis(100));
        let held = g.permit().await.unwrap();
        assert_eq!(g.permit().await.err(), Some(HashBusy));
        drop(held);
        assert_eq!(g.run(|| 7).await, Ok(7));
    }

    /// Doc 63 item 25: a group uses one worker however many wait in it.
    #[hbb_common::tokio::test]
    async fn hash_group_leaves_a_worker() {
        let g = HashGate::new(2, Duration::from_millis(100));
        let web = g.group(1);
        let held = web.permit().await.unwrap();
        assert_eq!(web.permit().await.err(), Some(HashBusy));
        let other = g.permit().await.unwrap();
        // The total stays 2.
        assert_eq!(g.permit().await.err(), Some(HashBusy));
        drop(held);
        // Both workers taken by others: the group waits, and gives its own
        // permit back when it gives up.
        let third = g.permit().await.unwrap();
        assert_eq!(web.permit().await.err(), Some(HashBusy));
        drop((other, third));
        assert_eq!(web.run(|| 7).await, Ok(7));
    }

    #[test]
    fn totp_guard_window() {
        let g = TotpGuard::default();
        let t0 = Instant::now();
        for _ in 0..TOTP_MAX_FAILS {
            assert!(g.begin_at("a", t0));
        }
        assert!(!g.begin_at("a", t0 + TOTP_WINDOW - Duration::from_secs(1)));
        assert!(g.begin_at("b", t0));
        // A right code does not count.
        g.undo("a");
        assert!(g.begin_at("a", t0));
        assert!(!g.begin_at("a", t0));
        assert!(g.begin_at("a", t0 + TOTP_WINDOW));
    }

    /// The same with the real cap: one lock among more names than fit.
    #[test]
    fn the_real_cap_keeps_a_lock() {
        let g = LoginGuard::default();
        let t0 = Instant::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..ACCOUNT_MAX_FAILS {
            g.note_failure_at("alice", ip, t0);
        }
        for i in 0..TABLE_MAX + 5000 {
            g.note_failure_at(&format!("x{i}"), ip, t0);
        }
        assert!(lock(&g.pairs).len() <= TABLE_MAX && lock(&g.accounts).len() <= TABLE_MAX);
        assert!(g.locked_at("alice", "198.51.100.1".parse().unwrap(), t0));
        assert!(lock(&g.pairs)[&pair_key("alice", ip)]
            .locked_until
            .is_some());
    }

    /// A flood of failures from many IPv6 networks fills no table beyond its
    /// cap and lifts no lock that is in force.
    #[test]
    fn a_full_table_keeps_its_locks() {
        let g = LoginGuard {
            max: 64,
            ..Default::default()
        };
        let t0 = Instant::now();
        let victim: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..ACCOUNT_MAX_FAILS {
            g.note_failure_at("alice", victim, t0);
        }
        // Nine of ten: not locked yet, but worth more than a single failure.
        for i in 0..ACCOUNT_MAX_FAILS - 1 {
            let ip = format!("192.0.2.{}", 10 + i).parse().unwrap();
            g.note_failure_at("bob", ip, t0);
        }
        let later = t0 + Duration::from_secs(30);
        for i in 0..5000u32 {
            let ip = format!("2001:db8:{:x}:{:x}::1", i >> 8, i & 0xff);
            g.note_failure_at(&format!("x{i}"), ip.parse().unwrap(), later);
        }
        for n in [
            lock(&g.pairs).len(),
            lock(&g.names).len(),
            lock(&g.accounts).len(),
        ] {
            assert!(n <= 64, "{n}");
        }
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(g.locked_at("alice", other, later));
        assert!(lock(&g.pairs)[&pair_key("alice", victim)]
            .locked_until
            .is_some());
        g.note_failure_at("bob", other, later);
        assert!(g.locked_at("bob", other, later));
        // Filled with locks alone, it still drops none of them.
        for i in 0..200 {
            for _ in 0..ACCOUNT_MAX_FAILS {
                g.note_failure_at(&format!("y{i}"), other, later);
            }
        }
        assert!(lock(&g.accounts).len() <= 64);
        assert!(g.locked_at("alice", other, later));
    }

    #[test]
    fn a_full_limiter_keeps_the_exhausted() {
        let mut l = RateLimiter::new(2, Duration::from_secs(60));
        l.max = 16;
        let t0 = Instant::now();
        assert!(l.allow_at("spent", t0) && l.allow_at("spent", t0));
        for i in 0..500 {
            assert!(l.allow_at(&format!("k{i}"), t0));
        }
        assert!(l.len() <= 16);
        assert!(!l.allow_at("spent", t0));
        // Nothing but exhausted keys: a new one is refused, none is forgotten.
        for i in 0..40 {
            for _ in 0..2 {
                l.allow_at(&format!("z{i}"), t0);
            }
        }
        assert!(l.len() <= 16 && !l.allow_at("spent", t0));
        assert!(!l.allow_at("new", t0));
        // They refill with time and make room.
        assert!(l.allow_at("new", t0 + Duration::from_secs(61)));
    }
}
