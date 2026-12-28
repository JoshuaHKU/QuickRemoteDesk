//! Temporary limits (doc 66 §4): an address or a device that may not start anything through
//! this server for a while. Rows live in `qrd_temp_limit`, set on the primary and mirrored.
//!
//! What is asked on every request is a copy in memory, and each entry carries its own end: a
//! limit is over at its time even if nothing cleaned up. A limit is an extra: when the table
//! cannot be read the server goes on without it (or with what it had) and tries every minute.
//!
//! Not covered: connections on one LAN straight to an address never ask this server, and a
//! source gets around its limit with another address. A device is recognised as the one that is
//! connected to, and as the one that connects while it is signed in to an account; not when it
//! connects without an account, nor after its ID has been changed. Registration, heartbeats, updates, the
//! web console and sessions that already run are left alone on purpose.
//!
//! 临时限制（设计 66 §4）：某个来源地址或设备在一段时间内不能通过本服务器发起连接。记录在
//! `qrd_temp_limit` 表，在主服务器上设置，同步到备用服务器。
//!
//! 每次请求只查内存里的副本，每条自带到期时间：到点就失效，不依赖清理。限制只是附加手段：读不到
//! 表时照常服务（或沿用已有的内容），每分钟重试。
//!
//! 管不到的：同一局域网内直接按地址连接不经过服务器；换一个 IP 可以绕过来源限制。设备在被连接时、以及登录
//! 了账号去连接别人时认得出来；没登录账号去连接、或者改了 ID 以后就认不出来。设备注册、心跳、
//! 更新、网页管理台和已在进行的会话有意不受影响。

use crate::database::{finish_tx, Database};
use crate::ratelimit::RateLimiter;
use hbb_common::{log, tokio, ResultType};
use ipnetwork::IpNetwork;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::DerefMut;
use std::str::FromStr;
use std::sync::RwLock;
use std::time::Duration;

/// Limits in force at the same time.
pub const MAX_ACTIVE: i64 = 500;
/// Longest reason, in characters.
pub const REASON_MAX: usize = 200;
/// Longest limit.
pub const HOURS_MAX: i64 = 90 * 24;
/// The widest networks one limit may cover.
const V4_WIDEST: u8 = 16;
const V6_WIDEST: u8 = 48;
/// Ended limits are listed this long, and deleted after [`KEEP_SECS`].
const LIST_SECS: i64 = 30 * 86400;
const KEEP_SECS: i64 = 90 * 86400;
/// A limit is written down as expired this long after its end. Until then a clock that jumped
/// ahead and is put right again does not cost it anything.
const EXPIRE_GRACE_SECS: i64 = 600;
/// What the other side is told. Neither the reason nor the end of a limit is given away.
/// "not allowed" keeps a client from connecting again and again by itself (`check_if_retry` in
/// client/src/client.rs, all versions).
///
/// 给对方看的话，不透露原因和期限。其中的 “not allowed” 让各版本客户端不再自动重连。
pub const REFUSED: &str = "This connection is not allowed by the server";

/// What a limit is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Source(IpNetwork),
    Device(String),
}

impl Target {
    fn kind(&self) -> &'static str {
        match self {
            Target::Source(_) => "source",
            Target::Device(_) => "device",
        }
    }

    pub fn value(&self) -> String {
        match self {
            Target::Source(n) => n.to_string(),
            Target::Device(id) => id.clone(),
        }
    }

    fn from_row(kind: &str, value: &str) -> Option<Target> {
        match kind {
            "source" => value.parse().ok().map(Target::Source),
            "device" => Some(Target::Device(value.to_owned())),
            _ => None,
        }
    }
}

/// An address or network as typed, as it will be limited: host bits cleared, `::ffff:a.b.c.d`
/// as IPv4, and a bare IPv6 address as its /64, since one device has many of those.
///
/// 把输入的地址或网段变成实际限制的范围：清掉主机位，`::ffff:a.b.c.d` 按 IPv4，单个 IPv6 地址按 /64，
/// 因为一台设备在里面有许多地址。
pub fn parse_source(s: &str) -> Result<IpNetwork, &'static str> {
    let s = s.trim();
    let bare = !s.contains('/');
    let n = IpNetwork::from_str(s).map_err(|_| "limit_bad_source")?;
    let (ip, prefix) = match n {
        IpNetwork::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) if v6.prefix() >= 96 => (IpAddr::V4(v4), v6.prefix() - 96),
            _ if bare => (IpAddr::V6(v6.ip()), 64),
            _ => (IpAddr::V6(v6.ip()), v6.prefix()),
        },
        IpNetwork::V4(v4) => (IpAddr::V4(v4.ip()), v4.prefix()),
    };
    let widest = if ip.is_ipv4() { V4_WIDEST } else { V6_WIDEST };
    if prefix < widest {
        return Err("limit_too_wide");
    }
    let n = IpNetwork::new(ip, prefix).map_err(|_| "limit_bad_source")?;
    IpNetwork::new(n.network(), prefix).map_err(|_| "limit_bad_source")
}

fn overlap(a: &IpNetwork, b: &IpNetwork) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

/// The first of `keep` that `n` would hit; its code says what that is.
///
/// `n` 会碰到 `keep` 里的哪一项（取第一个）；返回的代码说明那是什么。
fn hits(n: &IpNetwork, keep: &[(IpNetwork, &'static str)]) -> Option<&'static str> {
    keep.iter().find(|(k, _)| overlap(n, k)).map(|(_, c)| *c)
}

/// Whether limiting `n` would hit something this deployment needs: this host, the administrator
/// who asks, a trusted proxy (behind which everybody has its address), a relay, or the other
/// server of a pair. A relay whose name cannot be resolved right now is not covered.
///
/// 限制 `n` 会不会误伤：本机、正在操作的管理员、可信代理（其后的所有人都是它的地址）、中继、主备的
/// 另一台。此刻解析不出地址的中继查不到。
pub async fn protected(n: &IpNetwork, admin: IpAddr) -> Option<&'static str> {
    let one = |ip: IpAddr| IpNetwork::from(crate::switches::canonical_ip(ip));
    let mut keep: Vec<(IpNetwork, &'static str)> = vec![(one(admin), "limit_is_you")];
    let loopback = [
        IpNetwork::new(IpAddr::from([127, 0, 0, 0]), 8),
        IpNetwork::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    ];
    keep.extend(
        loopback
            .into_iter()
            .flatten()
            .map(|n| (n, "limit_is_local")),
    );
    let own = tokio::task::spawn_blocking(|| {
        let v4 = crate::ddns::addr::list_v4().into_iter();
        let v6 = crate::ddns::addr::list_v6().into_iter();
        v4.map(|(_, ip)| IpAddr::from(ip))
            .chain(v6.map(|a| IpAddr::from(a.ip)))
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    keep.extend(own.into_iter().map(|ip| (one(ip), "limit_is_local")));
    let proxies = crate::switches::trusted_proxies();
    keep.extend(proxies.into_iter().map(|p| (p, "limit_is_proxy")));
    if let Some(c) = hits(n, &keep) {
        return Some(c);
    }
    let peer = crate::cluster::peer_addrs(false).await;
    let peer: Vec<_> = peer
        .into_iter()
        .map(|ip| (one(ip), "limit_is_peer"))
        .collect();
    if let Some(c) = hits(n, &peer) {
        return Some(c);
    }
    let mut names = Vec::new();
    for e in crate::relays::entries() {
        if let Some(hb) = &e.hb {
            let ips = hb.addrs.iter().copied().chain(hb.seen);
            let ips: Vec<_> = ips.map(|ip| (one(ip), "limit_is_relay")).collect();
            if let Some(c) = hits(n, &ips) {
                return Some(c);
            }
        }
        names.extend(e.addr.or(Some(e.relay.addr)).filter(|a| a != "auto"));
    }
    let found = hbb_common::futures::future::join_all(names.iter().map(|a| async move {
        let (host, port) = crate::rendezvous_server::WebMatch::endpoint(a)?;
        let look = tokio::net::lookup_host((host.clone(), port));
        match tokio::time::timeout(Duration::from_secs(3), look).await {
            Ok(Ok(it)) => Some(it.map(|a| a.ip()).collect::<Vec<_>>()),
            _ => {
                log::warn!("temporary limits: the relay {host} cannot be resolved, so not checked");
                None
            }
        }
    }))
    .await;
    let relays = found.into_iter().flatten().flatten();
    let relays: Vec<_> = relays.map(|ip| (one(ip), "limit_is_relay")).collect();
    hits(n, &relays)
}

// ------------------------------------------------------------------ in memory

/// Which limit refused something, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: i64,
    pub reason: String,
}

#[derive(Default)]
struct Active {
    sources: Vec<(IpNetwork, i64, Hit)>,
    devices: HashMap<String, (i64, Hit)>,
}

impl Active {
    fn source(&self, ip: IpAddr, now: i64) -> Option<Hit> {
        let ip = crate::switches::canonical_ip(ip);
        // Everything on this host has these addresses, a proxy's clients included.
        if ip.is_loopback() {
            return None;
        }
        let live = |e: &&(IpNetwork, i64, Hit)| now < e.1 && e.0.contains(ip);
        self.sources.iter().find(live).map(|e| e.2.clone())
    }

    fn device(&self, id: &str, now: i64) -> Option<Hit> {
        self.devices
            .get(id)
            .filter(|(end, _)| now < *end)
            .map(|e| e.1.clone())
    }
}

lazy_static::lazy_static! {
    static ref ACTIVE: RwLock<Active> = Default::default();
    /// Refusals written to the log, per source or device.
    static ref LOGGED: RateLimiter = RateLimiter::new(1, Duration::from_secs(60));
}

fn active() -> std::sync::RwLockReadGuard<'static, Active> {
    // A poisoned lock must not turn every request into a panic.
    ACTIVE.read().unwrap_or_else(|e| e.into_inner())
}

/// The limit on source `ip` that is in force now.
pub fn source(ip: IpAddr) -> Option<Hit> {
    active().source(ip, crate::qrd::now_secs())
}

/// The limit on device `id` that is in force now.
pub fn device(id: &str) -> Option<Hit> {
    active().device(id, crate::qrd::now_secs())
}

/// When the limit on exactly `t` ends, if one is in force now. One that is over stays in memory
/// until the next reload, beside the one that followed it: the later end counts.
///
/// 正好针对 `t` 的限制何时结束（此刻有效时才返回）。已到期的会留到下次重新读取，与接替它的并存，所
/// 以取较晚的那个。
pub fn ends_at(t: &Target) -> Option<i64> {
    let a = active();
    let end = match t {
        Target::Source(n) => {
            let same = a.sources.iter().filter(|e| e.0 == *n);
            same.map(|e| e.1).max()
        }
        Target::Device(id) => a.devices.get(id).map(|e| e.0),
    };
    end.filter(|end| crate::qrd::now_secs() < *end)
}

/// Whether limit `id` is still at work in memory.
///
/// 内存里是否还在执行编号为 `id` 的限制。
pub fn knows(id: i64) -> bool {
    let a = active();
    a.sources.iter().any(|e| e.2.id == id) || a.devices.values().any(|e| e.1.id == id)
}

/// Writes down why something was refused: the only place the reason is told. Once a minute per
/// source or device, as anybody can cause it.
///
/// 记下拒绝的原因，只写在这里。同一来源或设备每分钟一行，因为谁都能触发。
pub fn note(hit: &Hit, who: &str, what: &str) {
    if LOGGED.allow(who) {
        log::warn!(
            "{what} from {} refused: temporary limit #{} ({})",
            crate::qrd::log_safe(who, 64),
            hit.id,
            crate::qrd::log_safe(&hit.reason, REASON_MAX * 4)
        );
    }
}

/// Whether source `ip` is limited; notes it if so.
///
/// 来源 `ip` 是否受限；受限就记日志。
pub fn refuse_source(ip: IpAddr, what: &str) -> bool {
    let Some(h) = source(ip) else { return false };
    note(&h, &crate::ratelimit::ip_key(ip), what);
    true
}

/// Drops idle entries of the log limiter.
pub fn prune() {
    LOGGED.prune();
}

/// [`reload`] for whoever changed something else. A test that is about limits is not disturbed.
///
/// 改了别的内容之后调用的 [`reload`]；正在测试限制的用例不受影响。
pub async fn refresh(db: &Database) {
    #[cfg(test)]
    let Ok(_one) = TEST.try_lock() else {
        return;
    };
    reload(db).await;
}

/// Reads the limits into memory. When that fails the previous ones stay in force.
///
/// 把限制读进内存；读取失败时沿用原来的。
pub async fn reload(db: &Database) -> bool {
    let rows = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select id, kind, value, reason, expires_at from qrd_temp_limit
                 where ended_at is null",
            )
            .fetch_all(c.deref_mut())
            .await?)
        })
        .await;
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            log::error!("temporary limits could not be read, trying again in a minute: {e}");
            return false;
        }
    };
    let mut a = Active::default();
    for r in &rows {
        let text = |k: &str| r.try_get::<String, _>(k).unwrap_or_default();
        let end: i64 = r.try_get("expires_at").unwrap_or(0);
        let hit = Hit {
            id: r.try_get("id").unwrap_or(0),
            reason: text("reason"),
        };
        match Target::from_row(&text("kind"), &text("value")) {
            Some(Target::Source(n)) => a.sources.push((n, end, hit)),
            Some(Target::Device(id)) => {
                // Two rows for one device can only come from the mirror; the later end counts.
                let e = a.devices.entry(id).or_insert((end, hit.clone()));
                if e.0 < end {
                    *e = (end, hit);
                }
            }
            None => log::warn!("temporary limit #{} is not understood; ignored", hit.id),
        }
    }
    *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = a;
    true
}

// ------------------------------------------------------------------ the table

/// Puts `t` under a limit until `until`, or moves the end and the reason of the one it has.
/// `Ok(false)`: [`MAX_ACTIVE`] are in force already.
///
/// 对 `t` 设置限制到 `until`；已有限制就改它的期限和原因。返回 `Ok(false)` 表示有效的限制已达
/// [`MAX_ACTIVE`] 条。
pub async fn set(
    db: &Database,
    t: &Target,
    reason: &str,
    by: &str,
    now: i64,
    until: i64,
) -> ResultType<bool> {
    let (kind, value) = (t.kind(), t.value());
    let (reason, by) = (reason.to_owned(), by.to_owned());
    let done = db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                let n = sqlx::query(
                    "update qrd_temp_limit set reason=?, expires_at=?
                     where kind=? and value=? and ended_at is null and expires_at > ?",
                )
                .bind(&reason)
                .bind(until)
                .bind(kind)
                .bind(&value)
                .bind(now)
                .execute(c.deref_mut())
                .await?
                .rows_affected();
                if n > 0 {
                    return Ok(true);
                }
                let live: i64 = sqlx::query_scalar(
                    "select count(*) from qrd_temp_limit where ended_at is null and expires_at > ?",
                )
                .bind(now)
                .fetch_one(c.deref_mut())
                .await?;
                if live >= MAX_ACTIVE {
                    return Ok(false);
                }
                sqlx::query(
                    "insert into qrd_temp_limit(kind, value, reason, created_by, created_at, expires_at)
                     values(?, ?, ?, ?, ?, ?)",
                )
                .bind(kind)
                .bind(&value)
                .bind(&reason)
                .bind(&by)
                .bind(now)
                .bind(until)
                .execute(c.deref_mut())
                .await?;
                Ok::<_, sqlx::Error>(true)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await?;
    reload(db).await;
    Ok(done)
}

/// Ends limit `id` now; what it was about, or `None` when it is not in force.
///
/// 立即结束限制 `id`；返回它针对的对象，已不在执行时返回 `None`。
pub async fn end(db: &Database, id: i64, by: &str, now: i64) -> ResultType<Option<String>> {
    let by = by.to_owned();
    let what = db
        .with_conn(|mut c| async move {
            let done = sqlx::query_scalar::<_, String>(
                "update qrd_temp_limit set ended_at=?, ended_by=?
                 where id=? and ended_at is null and expires_at > ? returning value",
            )
            .bind(now)
            .bind(&by)
            .bind(id)
            .bind(now)
            .fetch_all(c.deref_mut())
            .await?;
            Ok(done.into_iter().next())
        })
        .await?;
    reload(db).await;
    Ok(what)
}

/// Every minute: reads the limits again (the mirror and other programs write them too), writes
/// down which have run out, and deletes old ones. A backup only reads: its rows are the primary's.
///
/// 每分钟一次：重新读取限制（镜像和其他程序也会写），记下哪些已到期，删掉旧记录。备用服务器只读，
/// 它的记录由主服务器决定。
pub async fn upkeep(db: &Database, now: i64) {
    reload(db).await;
    if crate::cluster::is_backup() {
        return;
    }
    let r = db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                let done: Vec<(i64, String)> = sqlx::query_as(
                    "update qrd_temp_limit set ended_at=expires_at, ended_by=''
                     where ended_at is null and expires_at <= ? returning id, value",
                )
                .bind(now - EXPIRE_GRACE_SECS)
                .fetch_all(c.deref_mut())
                .await?;
                for (id, value) in &done {
                    sqlx::query(
                        "insert into qrd_admin_oplog(admin, ip, session8, action, level, target, result)
                         values('', '', '', 'limit_expired', 0, ?, 'ok')",
                    )
                    .bind(format!("#{id} {value}"))
                    .execute(c.deref_mut())
                    .await?;
                }
                sqlx::query("delete from qrd_temp_limit where ended_at < ?")
                    .bind(now - KEEP_SECS)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, sqlx::Error>(done)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await;
    match r {
        Ok(done) => {
            for (id, value) in done {
                log::info!("temporary limit #{id} on {value} has run out");
            }
        }
        Err(e) => log::warn!("temporary limits: upkeep failed: {e}"),
    }
}

/// The limits in force and those that ended in the last 30 days, newest end first.
pub async fn list(db: &Database, now: i64) -> ResultType<(Vec<Value>, Vec<Value>)> {
    let rows = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select id, kind, value, reason, created_by, created_at, expires_at, ended_at, ended_by
                 from qrd_temp_limit where coalesce(ended_at, expires_at) > ?
                 order by coalesce(ended_at, expires_at) desc, id desc",
            )
            .bind(now - LIST_SECS)
            .fetch_all(c.deref_mut())
            .await?)
        })
        .await?;
    let (mut live, mut over) = (vec![], vec![]);
    for r in &rows {
        let text = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
        let num = |k: &str| r.try_get::<Option<i64>, _>(k).ok().flatten();
        let time = |t: Option<i64>| {
            t.and_then(|t| chrono::DateTime::<chrono::Utc>::from_timestamp(t, 0))
                .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        };
        let (expires, ended) = (num("expires_at"), num("ended_at"));
        let running = ended.is_none() && expires > Some(now);
        let v = json!({
            "id": num("id"), "kind": text("kind"), "value": text("value"),
            "reason": text("reason"), "by": text("created_by"),
            "created": time(num("created_at")), "expires": time(expires),
            "ended": if running { None } else { time(ended.or(expires)) },
            // Empty: it ran out by itself.
            "ended_by": text("ended_by").unwrap_or_default(),
        });
        if running { &mut live } else { &mut over }.push(v);
    }
    Ok((live, over))
}

/// Tests share the copy in memory; whoever fills it holds this, and limits addresses from
/// 192.0.2.224/27 only, which no other test uses.
#[cfg(test)]
pub(crate) static TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) fn clear_for_test() {
    *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = Active::default();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::tests::temp_db;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn sources_as_typed_and_as_limited() {
        for (typed, limited) in [
            ("198.51.100.7", "198.51.100.7/32"),
            (" 198.51.100.7/24 ", "198.51.100.0/24"),
            ("::ffff:198.51.100.7", "198.51.100.7/32"),
            ("::ffff:198.51.100.7/120", "198.51.100.0/24"),
            ("2001:db8:1:2::3", "2001:db8:1:2::/64"),
            ("2001:db8:1:2::3/128", "2001:db8:1:2::3/128"),
            ("2001:db8:1:2::/48", "2001:db8:1::/48"),
            ("198.51.7.7/16", "198.51.0.0/16"),
        ] {
            assert_eq!(parse_source(typed).unwrap().to_string(), limited, "{typed}");
        }
        for wide in [
            "0.0.0.0/0",
            "198.51.0.0/15",
            "2001:db8::/47",
            "::/0",
            "::ffff:0:0/96",
        ] {
            assert_eq!(parse_source(wide), Err("limit_too_wide"), "{wide}");
        }
        for bad in ["", "x", "198.51.100", "198.51.100.0/33", "example.com"] {
            assert_eq!(parse_source(bad), Err("limit_bad_source"), "{bad}");
        }
    }

    #[tokio::test]
    async fn never_this_host_or_the_admin() {
        let me = ip("203.0.113.9");
        let p = |s: &'static str| async move { protected(&parse_source(s).unwrap(), me).await };
        assert_eq!(p("127.0.0.1").await, Some("limit_is_local"));
        assert_eq!(p("127.1.0.0/16").await, Some("limit_is_local"));
        assert_eq!(p("::1").await, Some("limit_is_local"));
        assert_eq!(p("203.0.113.9").await, Some("limit_is_you"));
        assert_eq!(p("203.0.113.0/24").await, Some("limit_is_you"));
        assert_eq!(p("::ffff:203.0.113.9").await, Some("limit_is_you"));
        assert_eq!(p("198.51.100.0/24").await, None);
        // The whole /64 of an administrator's IPv6 address.
        let v6 = ip("2001:db8:5:6::9");
        let near = parse_source("2001:db8:5:6::1").unwrap();
        assert_eq!(protected(&near, v6).await, Some("limit_is_you"));
    }

    #[tokio::test]
    async fn from_the_first_second_to_the_last() {
        let (_d, db) = temp_db().await;
        let _t = TEST.lock().await;
        let now = crate::qrd::now_secs();
        let net = Target::Source(parse_source("192.0.2.224/27").unwrap());
        let dev = Target::Device("900000101".to_owned());
        assert!(set(&db, &net, "why", "boss", now, now + 3600)
            .await
            .unwrap());
        assert!(set(&db, &dev, "why", "boss", now, now + 60).await.unwrap());
        // The edges of the network, and one address in two spellings.
        for inside in ["192.0.2.224", "192.0.2.255", "::ffff:192.0.2.240"] {
            assert!(source(ip(inside)).is_some(), "{inside}");
        }
        for outside in ["192.0.2.223", "198.51.100.1", "2001:db8::1", "127.0.0.1"] {
            assert!(source(ip(outside)).is_none(), "{outside}");
        }
        assert_eq!(device("900000101").unwrap().reason, "why");
        assert!(device("900000102").is_none());
        assert_eq!(ends_at(&dev), Some(now + 60));
        assert_eq!(ends_at(&net), Some(now + 3600));
        let part = parse_source("192.0.2.224").unwrap();
        assert_eq!(ends_at(&Target::Source(part)), None, "not itself");
        // The end is judged by the clock, whichever way it moves.
        assert!(active().device("900000101", now + 59).is_some());
        assert!(active().device("900000101", now + 60).is_none());
        assert!(active().source(ip("192.0.2.240"), now + 60).is_some());
        assert!(active().device("900000101", now - 5000).is_some());

        // Again: one row, with the new end and reason.
        assert!(set(&db, &dev, "other", "eve", now, now + 7200)
            .await
            .unwrap());
        assert_eq!(device("900000101").unwrap().reason, "other");
        assert!(active().device("900000101", now + 7199).is_some());
        let (live, over) = list(&db, now).await.unwrap();
        assert_eq!((live.len(), over.len()), (2, 0));

        // As after a restart.
        let id = live[0]["id"].as_i64().unwrap();
        assert!(knows(id));
        clear_for_test();
        assert!(!knows(id) && ends_at(&dev).is_none() && ends_at(&net).is_none());
        assert!(device("900000101").is_none());
        assert!(reload(&db).await);
        assert!(device("900000101").is_some());

        // Ended early: at once, once, and by whom.
        let id = live
            .iter()
            .find(|v| v["kind"] == "device")
            .and_then(|v| v["id"].as_i64())
            .unwrap();
        let ended = end(&db, id, "boss", now + 1).await.unwrap();
        assert_eq!(ended.as_deref(), Some("900000101"));
        assert!(device("900000101").is_none());
        assert_eq!(end(&db, id, "boss", now + 1).await.unwrap(), None);
        let (live, over) = list(&db, now + 1).await.unwrap();
        assert_eq!((live.len(), over.len()), (1, 1));
        assert_eq!(over[0]["ended_by"], "boss");

        // One that ran out, still in memory, does not hide the one that followed it.
        let again = Target::Source(parse_source("192.0.2.225").unwrap());
        assert!(set(&db, &again, "old", "boss", now - 99, now - 9)
            .await
            .unwrap());
        assert_eq!(ends_at(&again), None);
        assert!(set(&db, &again, "new", "boss", now, now + 3600)
            .await
            .unwrap());
        assert_eq!(active().sources.len(), 3, "both are in memory");
        assert_eq!(ends_at(&again), Some(now + 3600));
        clear_for_test();
    }

    #[tokio::test]
    async fn running_out_is_recorded_and_old_ones_go() {
        let (_d, db) = temp_db().await;
        let _t = TEST.lock().await;
        let now = crate::qrd::now_secs();
        let dev = Target::Device("900000103".to_owned());
        set(&db, &dev, "r", "boss", now, now + 60).await.unwrap();
        // Over, but a clock that jumped is given time to come back.
        upkeep(&db, now + 61).await;
        let (live, over) = list(&db, now + 61).await.unwrap();
        assert_eq!((live.len(), over.len()), (0, 1));
        assert!(device("900000103").is_some(), "the clock is right again");
        upkeep(&db, now + 60 + EXPIRE_GRACE_SECS).await;
        reload(&db).await;
        assert!(device("900000103").is_none());
        let n = |sql: &'static str| {
            let db = db.clone();
            async move {
                db.with_conn(|mut c| async move {
                    Ok(sqlx::query_scalar::<_, i64>(sql)
                        .fetch_one(c.deref_mut())
                        .await?)
                })
                .await
                .unwrap()
            }
        };
        let logged = "select count(*) from qrd_admin_oplog where action = 'limit_expired'";
        assert_eq!(n(logged).await, 1);
        assert_eq!(list(&db, now + 700).await.unwrap().1[0]["ended_by"], "");
        assert_eq!(list(&db, now + LIST_SECS + 700).await.unwrap().1.len(), 0);
        upkeep(&db, now + KEEP_SECS + 59).await;
        assert_eq!(n("select count(*) from qrd_temp_limit").await, 1);
        upkeep(&db, now + KEEP_SECS + 61).await;
        assert_eq!(n("select count(*) from qrd_temp_limit").await, 0);
        assert_eq!(n(logged).await, 1);
        clear_for_test();
    }

    #[tokio::test]
    async fn no_more_than_the_maximum() {
        let (_d, db) = temp_db().await;
        let _t = TEST.lock().await;
        let now = crate::qrd::now_secs();
        db.with_conn(move |mut c| async move {
            sqlx::query(
                "with recursive n(i) as (select 1 union all select i + 1 from n where i < ?)
                 insert into qrd_temp_limit(kind, value, reason, created_by, created_at, expires_at)
                 select 'device', 'd' || i, 'r', 'b', ?, ? from n",
            )
            .bind(MAX_ACTIVE)
            .bind(now)
            .bind(now + 100)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await
        .unwrap();
        let t = |s: &str| Target::Device(s.to_owned());
        assert!(!set(&db, &t("new"), "r", "b", now, now + 9).await.unwrap());
        assert!(set(&db, &t("d1"), "r", "b", now, now + 9).await.unwrap());
        // One has run out: there is room.
        assert!(set(&db, &t("new"), "r", "b", now + 10, now + 99)
            .await
            .unwrap());
        clear_for_test();
    }

    /// A table that cannot be read stops nobody, and does not lift what is known.
    #[tokio::test]
    async fn an_unreadable_table_changes_nothing() {
        let (_d, db) = temp_db().await;
        let _t = TEST.lock().await;
        clear_for_test();
        let now = crate::qrd::now_secs();
        let sql = |q: &'static str| {
            let db = db.clone();
            async move {
                db.with_conn(|mut c| async move {
                    sqlx::query(q).execute(c.deref_mut()).await?;
                    Ok(())
                })
                .await
                .unwrap()
            }
        };
        sql("alter table qrd_temp_limit rename to away").await;
        assert!(!reload(&db).await);
        assert!(source(ip("192.0.2.240")).is_none() && device("900000104").is_none());
        sql("alter table away rename to qrd_temp_limit").await;
        let dev = Target::Device("900000104".to_owned());
        set(&db, &dev, "r", "b", now, now + 99).await.unwrap();
        sql("alter table qrd_temp_limit rename to away").await;
        upkeep(&db, now).await;
        assert!(device("900000104").is_some());
        sql("alter table away rename to qrd_temp_limit").await;
        clear_for_test();
    }
}
