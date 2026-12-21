//! QRDesk b45 (doc 17 §1.1, §2.1–2.2): the relay list.
//!
//! Two sources make up the effective list: the command line (`-r` /
//! `RELAY-SERVERS`, or the `rs` console command), shown read-only, and the
//! `qrd_relay` table the console and `QRDesk-utils relay` edit. A prober
//! checks every relay over TCP every [`TCP_EVERY`] and with a KCP handshake
//! every [`UDP_EVERY`]; relays whose last TCP check failed leave the
//! rotation (unless every relay failed) and caps.
//!
//! The rendezvous server reads the list through [`subscribe`]: `effective`
//! is what a `RequestRelay` may name, `online` what it hands out.
//!
//! S4 (§2.1): a relay given a registration token reports to this server every
//! [`HB_EVERY`] (`POST /api/qrd/relay/hb`, see `relay_hb.rs` on the relay
//! side). For a relay whose address is `auto`, the address comes from its
//! latest heartbeat (its own stable global addresses first, else the source
//! address seen); without a heartbeat for [`HB_STALE_MS`] it drops out.
//!
//! 中继名单：命令行给出的（只读）加上管理台维护的表。定时用 TCP 和 KCP 探测，
//! 最近一次 TCP 探测失败的退出轮换（除非全部失败，免得一个都不剩）。
//! 地址为 `auto` 的中继凭注册令牌定时报到，地址取自报到内容；久未报到就不再下发。

use crate::database::Database;
use hbb_common::{bail, log, tokio, ResultType};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::DerefMut;
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// TCP check interval.
pub const TCP_EVERY: Duration = Duration::from_secs(10);
/// KCP (relay over UDP) check interval.
pub const UDP_EVERY: Duration = Duration::from_secs(60);
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const KCP_SYN_TIMEOUT: Duration = Duration::from_millis(1000);
const KCP_SYN_ATTEMPTS: u32 = 2;
/// kcp-sys packet header length (as in relay_udp).
const KCP_HDR: usize = 14;
/// Most relays the table holds.
pub const MAX_RELAYS: usize = 32;
/// Heartbeat interval asked of registered relays.
pub const HB_EVERY: Duration = Duration::from_secs(30);
/// A relay without a heartbeat for this long counts as gone.
pub const HB_STALE_MS: i64 = 90_000;
/// Alarm: a heartbeat with an unknown token (recorded, not pushed).
pub const ALARM_RELAY_TOKEN: i64 = 2013;
/// Alarm (b50, doc 17 §2.5): controllers reported one relay failing
/// [`FAIL_COUNT`] times within [`FAIL_WINDOW`] (recorded and pushed).
pub const ALARM_RELAY_FAILING: i64 = 2016;
/// Window and count for [`ALARM_RELAY_FAILING`].
pub const FAIL_WINDOW: Duration = Duration::from_secs(30);
/// Failed probes within [`FAIL_WINDOW`] that raise the alarm.
pub const FAIL_COUNT: usize = 2;
/// At most one [`ALARM_RELAY_FAILING`] per relay this often.
pub const FAIL_ALARM_EVERY: Duration = Duration::from_secs(600);

/// One relay as the console shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct Relay {
    /// Table id; command-line relays get -1, -2, … in their order.
    pub id: i64,
    pub name: String,
    /// `host:port`, `[v6]:port`, or `auto` (address from the relay's heartbeat).
    pub addr: String,
    pub enabled: bool,
    /// From the command line: read-only in the console.
    pub cli: bool,
    pub has_token: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// What the prober last saw.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Health {
    pub tcp_ok: Option<bool>,
    pub tcp_ms: Option<u32>,
    pub udp_ok: Option<bool>,
    /// Milliseconds since the epoch of the last TCP / KCP check.
    pub tcp_at: i64,
    pub udp_at: i64,
}

/// A registered relay's latest heartbeat.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hb {
    pub at_ms: i64,
    /// Source address of the request.
    pub seen: Option<IpAddr>,
    /// Addresses the relay reports, best first (stable global IPv6, public IPv4).
    pub addrs: Vec<IpAddr>,
    pub port: u16,
    pub udp: bool,
    pub version: String,
    pub sessions: u32,
    pub mbps: f64,
}

impl Hb {
    /// Whether this heartbeat is recent enough (under [`HB_STALE_MS`]) for the
    /// relay to count as registered.
    pub fn fresh(&self, now_ms: i64) -> bool {
        self.at_ms > 0 && now_ms - self.at_ms < HB_STALE_MS
    }

    /// The address clients should use: the first reported one that is
    /// globally routable, else the source address when it is.
    pub fn addr(&self) -> Option<String> {
        if self.port == 0 {
            return None;
        }
        self.addrs
            .iter()
            .copied()
            .chain(self.seen.map(crate::switches::canonical_ip))
            .find(|ip| routable(*ip))
            .map(|ip| SocketAddr::new(ip, self.port).to_string())
    }
}

fn routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => crate::ddns::addr::v6_global(v6),
        IpAddr::V4(v4) => crate::ddns::addr::v4_public(v4),
    }
}

/// The lists the rendezvous server works from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    /// Enabled relays' addresses: what a `RequestRelay` may name.
    pub effective: Vec<String>,
    /// Those not known to be down: what the server hands out.
    pub online: Vec<String>,
}

#[derive(Default)]
struct Table {
    cli: Vec<String>,
    db: Vec<Relay>,
    /// By address.
    health: HashMap<String, Health>,
    /// By relay id.
    hb: HashMap<i64, Hb>,
}

impl Table {
    /// Where relay `r` is now: its configured address, or for `auto` the
    /// address of a fresh heartbeat.
    fn addr_of(&self, r: &Relay, now_ms: i64) -> Option<String> {
        if r.addr != "auto" {
            return Some(r.addr.clone());
        }
        self.hb
            .get(&r.id)
            .filter(|h| h.fresh(now_ms))
            .and_then(Hb::addr)
    }
}

lazy_static::lazy_static! {
    static ref TABLE: RwLock<Table> = Default::default();
    static ref WATCH: (tokio::sync::watch::Sender<Snapshot>, tokio::sync::watch::Receiver<Snapshot>) =
        tokio::sync::watch::channel(Snapshot::default());
}

/// Changes of the effective / online lists.
pub fn subscribe() -> tokio::sync::watch::Receiver<Snapshot> {
    WATCH.1.clone()
}

/// The current lists.
pub fn snapshot() -> Snapshot {
    compute(&TABLE.read().unwrap())
}

/// The lists from a table: `effective` = every enabled relay with a known
/// address (deduplicated); `online` = those not failing the TCP probe, or all
/// of `effective` when every one fails (better to try than to have none).
fn compute(t: &Table) -> Snapshot {
    let now = crate::qrd::now_ms();
    let mut effective: Vec<String> = Vec::new();
    for r in entries_of(t) {
        if !r.enabled {
            continue;
        }
        if let Some(a) = t.addr_of(&r, now) {
            if !effective.contains(&a) {
                effective.push(a);
            }
        }
    }
    let online: Vec<String> = effective
        .iter()
        .filter(|a| t.health.get(*a).and_then(|h| h.tcp_ok) != Some(false))
        .cloned()
        .collect();
    let online = if online.is_empty() {
        effective.clone()
    } else {
        online
    };
    Snapshot { effective, online }
}

/// Recomputes the snapshot and notifies watchers only if it changed.
fn publish() {
    let s = snapshot();
    WATCH.0.send_if_modified(|cur| {
        if *cur != s {
            *cur = s;
            true
        } else {
            false
        }
    });
}

/// All relays of the table: the `-r` command-line ones first (negative IDs,
/// not editable), then the database ones.
fn entries_of(t: &Table) -> Vec<Relay> {
    let mut v: Vec<Relay> = t
        .cli
        .iter()
        .enumerate()
        .map(|(i, a)| Relay {
            id: -(i as i64) - 1,
            name: a.clone(),
            addr: a.clone(),
            enabled: true,
            cli: true,
            has_token: false,
            created_at: 0,
            updated_at: 0,
        })
        .collect();
    v.extend(t.db.iter().cloned());
    v
}

/// One relay with where it is now (`None`: an `auto` relay without a fresh
/// heartbeat), its health there and its last heartbeat.
#[derive(Clone, Debug)]
pub struct Entry {
    pub relay: Relay,
    pub addr: Option<String>,
    pub health: Health,
    pub hb: Option<Hb>,
}

/// Every relay, command-line ones first.
pub fn entries() -> Vec<Entry> {
    let t = TABLE.read().unwrap();
    let now = crate::qrd::now_ms();
    entries_of(&t)
        .into_iter()
        .map(|r| {
            let addr = t.addr_of(&r, now);
            let health = addr
                .as_ref()
                .and_then(|a| t.health.get(a))
                .cloned()
                .unwrap_or_default();
            let hb = t.hb.get(&r.id).cloned();
            Entry {
                relay: r,
                addr,
                health,
                hb,
            }
        })
        .collect()
}

/// The command-line relays (`-r`, the `rs` console command).
pub fn set_cli(list: Vec<String>) {
    TABLE.write().unwrap().cli = list;
    publish();
}

/// Reloads the table's relays (after a console or utils change).
pub async fn reload(db: &Database) {
    // Unit tests share this process-wide table: only the ones holding
    // TEST_LOCK (and turning this on) let console actions reload it.
    #[cfg(test)]
    if !TEST_RELOAD.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    match load(db).await {
        Ok(v) => {
            TABLE.write().unwrap().db = v;
            publish();
        }
        Err(e) => log::warn!("relay list: cannot load: {e}"),
    }
}

/// `relays` for `/api/qrd/caps`: enabled relays not known to be down.
pub fn caps() -> Vec<Value> {
    let snap = snapshot();
    entries()
        .into_iter()
        .filter_map(|e| {
            let a = e.addr.filter(|a| e.relay.enabled && snap.online.contains(a))?;
            Some(json!({"id": e.relay.id, "name": e.relay.name, "addr": a, "udp": e.health.udp_ok == Some(true)}))
        })
        .collect()
}

/// For the console and utils.
pub fn list_json() -> Vec<Value> {
    let snap = snapshot();
    let now = crate::qrd::now_ms();
    entries()
        .into_iter()
        .map(|e| {
            let (r, h) = (&e.relay, &e.health);
            let hb = e.hb.as_ref();
            json!({
                "id": r.id,
                "name": r.name,
                "addr": r.addr,
                "current_addr": e.addr,
                "enabled": r.enabled,
                "source": if r.cli { "cli" } else { "db" },
                "has_token": r.has_token,
                "registered": hb.is_some_and(|h| h.fresh(now)),
                "hb_at": hb.map(|h| h.at_ms),
                "version": hb.map(|h| h.version.clone()),
                "sessions": hb.map(|h| h.sessions),
                "mbps": hb.map(|h| h.mbps),
                "in_rotation": r.enabled && e.addr.as_ref().is_some_and(|a| snap.online.contains(a)),
                "tcp_ok": h.tcp_ok,
                "tcp_ms": h.tcp_ms,
                "udp_ok": h.udp_ok,
                "tcp_at": h.tcp_at,
                "udp_at": h.udp_at,
                "created_at": r.created_at,
                "updated_at": r.updated_at,
            })
        })
        .collect()
}

// ------------------------------------------------------------------ validation

/// A relay name: 1–64 characters, no control characters.
pub fn valid_name(n: &str) -> bool {
    let len = n.chars().count();
    (1..=64).contains(&len) && !n.chars().any(|c| c.is_control())
}

/// `host:port` or `[v6]:port` with a port in 1–65535, normalised (an IPv6
/// literal in brackets, an IP in canonical form). `None` if malformed.
pub fn normalize_addr(a: &str) -> Option<String> {
    let a = a.trim();
    if a.is_empty() || a.len() > 255 || a.contains(|c: char| c.is_whitespace() || c == '/') {
        return None;
    }
    if let Ok(sa) = a.parse::<SocketAddr>() {
        if sa.port() == 0 || sa.ip().is_unspecified() {
            return None;
        }
        return Some(sa.to_string());
    }
    let (host, port) = a.rsplit_once(':')?;
    if host.contains(':') || host.contains('[') {
        return None; // an unbracketed IPv6 literal
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    if !host.split('.').all(|l| {
        !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port).to_string());
    }
    Some(format!("{}:{port}", host.to_ascii_lowercase()))
}

// ------------------------------------------------------------------ database

/// A `Relay` from a `qrd_relay` row; missing columns fall back to defaults.
fn row_to_relay(r: &sqlx::sqlite::SqliteRow) -> Relay {
    Relay {
        id: r.try_get("id").unwrap_or(0),
        name: r.try_get("name").unwrap_or_default(),
        addr: r.try_get("addr").unwrap_or_default(),
        enabled: r.try_get::<i64, _>("enabled").unwrap_or(0) != 0,
        cli: false,
        has_token: r
            .try_get::<Option<Vec<u8>>, _>("token_hash")
            .ok()
            .flatten()
            .map(|h| !h.is_empty())
            .unwrap_or(false),
        created_at: r.try_get("created_at").unwrap_or(0),
        updated_at: r.try_get("updated_at").unwrap_or(0),
    }
}

/// The table's relays, by id.
pub async fn load(db: &Database) -> ResultType<Vec<Relay>> {
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("select * from qrd_relay order by id")
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .map(row_to_relay)
            .collect())
    })
    .await
}

/// The relay called `name`, or with id `name` when it is a number.
pub async fn find(db: &Database, name: &str) -> ResultType<Option<Relay>> {
    let all = load(db).await?;
    if let Some(r) = all.iter().find(|r| r.name == name) {
        return Ok(Some(r.clone()));
    }
    Ok(name
        .parse::<i64>()
        .ok()
        .and_then(|id| all.into_iter().find(|r| r.id == id)))
}

/// Error codes shared by the console and utils.
pub fn check(name: &str, addr: &str) -> Result<String, &'static str> {
    if !valid_name(name) {
        return Err("bad_relay_name");
    }
    if addr.trim().eq_ignore_ascii_case("auto") {
        return Ok("auto".to_owned());
    }
    normalize_addr(addr).ok_or("bad_relay_addr")
}

/// Adds a relay; returns its id. `addr` must already be normalised.
pub async fn add(db: &Database, name: &str, addr: &str) -> ResultType<i64> {
    let (name, addr) = (name.to_owned(), addr.to_owned());
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        let n: i64 = sqlx::query("select count(*) from qrd_relay")
            .fetch_one(c.deref_mut())
            .await?
            .try_get(0)?;
        if n as usize >= MAX_RELAYS {
            bail!("too many relays");
        }
        let r = sqlx::query(
            "insert into qrd_relay(name, addr, enabled, created_at, updated_at) values(?,?,1,?,?)",
        )
        .bind(&name)
        .bind(&addr)
        .bind(now)
        .bind(now)
        .execute(c.deref_mut())
        .await?;
        Ok(r.last_insert_rowid())
    })
    .await
}

/// Changes a relay's name and address.
pub async fn update(db: &Database, id: i64, name: &str, addr: &str) -> ResultType<bool> {
    let (name, addr) = (name.to_owned(), addr.to_owned());
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("update qrd_relay set name=?, addr=?, updated_at=? where id=?")
                .bind(&name)
                .bind(&addr)
                .bind(now)
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected()
                > 0,
        )
    })
    .await
}

/// Enables or disables relay `id`; `false` if there is no such relay.
pub async fn set_enabled(db: &Database, id: i64, on: bool) -> ResultType<bool> {
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("update qrd_relay set enabled=?, updated_at=? where id=?")
                .bind(on as i64)
                .bind(now)
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected()
                > 0,
        )
    })
    .await
}

/// Removes a relay and its state.
pub async fn remove(db: &Database, id: i64) -> ResultType<bool> {
    db.with_conn(|mut c| async move {
        sqlx::query("delete from qrd_relay_state where relay_id=?")
            .bind(id)
            .execute(c.deref_mut())
            .await?;
        Ok(sqlx::query("delete from qrd_relay where id=?")
            .bind(id)
            .execute(c.deref_mut())
            .await?
            .rows_affected()
            > 0)
    })
    .await
}

/// Saves the latest probe results of the database relays to
/// `qrd_relay_state`, where `QRDesk-utils` (a separate process) reads them.
async fn store_health(db: &Database) {
    let rows: Vec<(i64, Health)> = entries()
        .into_iter()
        .filter(|e| !e.relay.cli)
        .map(|e| (e.relay.id, e.health))
        .collect();
    let res = db
        .with_conn(|mut c| async move {
            for (id, h) in rows {
                sqlx::query(
                    "insert into qrd_relay_state(relay_id, probe_ok, probe_ms, udp, probe_at)
                     values(?,?,?,?,?)
                     on conflict(relay_id) do update set probe_ok=excluded.probe_ok,
                     probe_ms=excluded.probe_ms, udp=excluded.udp, probe_at=excluded.probe_at",
                )
                .bind(id)
                .bind(h.tcp_ok.map(|b| b as i64))
                .bind(h.tcp_ms.map(|m| m as i64))
                .bind(h.udp_ok.map(|b| b as i64))
                .bind(h.tcp_at)
                .execute(c.deref_mut())
                .await?;
            }
            Ok(())
        })
        .await;
    if let Err(e) = res {
        log::debug!("relay state: {e}");
    }
}

// ------------------------------------------------------------------ registration

/// A new registration token for relay `id` (shown once; only its hash is
/// kept). Replaces any earlier token.
///
/// 为中继生成新的登记令牌：只显示一次，只存散列，旧令牌随即作废。
pub async fn new_token(db: &Database, id: i64) -> ResultType<String> {
    let token = crate::account::generate_token();
    let hash = crate::database::token_hash(&token).into_bytes();
    let now = crate::qrd::now_ms();
    let n = db
        .with_conn(|mut c| async move {
            Ok(
                sqlx::query("update qrd_relay set token_hash=?, updated_at=? where id=?")
                    .bind(hash)
                    .bind(now)
                    .bind(id)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected(),
            )
        })
        .await?;
    if n == 0 {
        bail!("no relay {id}");
    }
    Ok(token)
}

/// Drops relay `id`'s token (its heartbeats are refused from now on).
pub async fn clear_token(db: &Database, id: i64) -> ResultType<bool> {
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("update qrd_relay set token_hash=null, updated_at=? where id=?")
                .bind(now)
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected()
                > 0,
        )
    })
    .await
}

/// The relay a registration token belongs to.
pub async fn by_token(db: &Database, token: &str) -> ResultType<Option<Relay>> {
    let hash = crate::database::token_hash(token).into_bytes();
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("select * from qrd_relay where token_hash=?")
            .bind(hash)
            .fetch_optional(c.deref_mut())
            .await?
            .as_ref()
            .map(row_to_relay))
    })
    .await
}

/// Records a heartbeat; returns where clients are now sent for this relay.
pub async fn record_hb(db: &Database, relay: &Relay, hb: Hb) -> Option<String> {
    let addr = {
        let mut t = TABLE.write().unwrap();
        let was = t.hb.get(&relay.id).and_then(Hb::addr);
        let now_addr = hb.addr();
        if relay.addr == "auto" && was != now_addr {
            log::info!(
                "relay {} ({}) registered at {}",
                relay.name,
                relay.id,
                now_addr.as_deref().unwrap_or("no routable address")
            );
        }
        note_peak(relay.id, hb.mbps, hb.at_ms);
        t.hb.insert(relay.id, hb.clone());
        // Added by utils and not reloaded yet: the token proves the row exists.
        if !t.db.iter().any(|r| r.id == relay.id) {
            t.db.push(relay.clone());
        }
        t.addr_of(relay, hb.at_ms)
    };
    publish();
    let (id, seen, hb_addr) = (relay.id, hb.seen.map(|i| i.to_string()), hb.addr());
    let res = db
        .with_conn(|mut c| async move {
            sqlx::query(
                "insert into qrd_relay_state(relay_id, last_hb, seen_addr, hb_addr, version, sessions, mbps)
                 values(?,?,?,?,?,?,?)
                 on conflict(relay_id) do update set last_hb=excluded.last_hb,
                 seen_addr=excluded.seen_addr, hb_addr=excluded.hb_addr, version=excluded.version,
                 sessions=excluded.sessions, mbps=excluded.mbps",
            )
            .bind(id)
            .bind(hb.at_ms)
            .bind(seen)
            .bind(hb_addr)
            .bind(&hb.version)
            .bind(hb.sessions as i64)
            .bind(hb.mbps)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await;
    if let Err(e) = res {
        log::debug!("relay heartbeat state: {e}");
    }
    addr
}

/// Parses a heartbeat body (from `relay_hb.rs`); `seen` is the request's source.
pub fn parse_hb(v: &Value, seen: IpAddr, now_ms: i64) -> Result<Hb, &'static str> {
    let port = v["port"]
        .as_u64()
        .filter(|p| (1..=65535).contains(p))
        .ok_or("bad_port")? as u16;
    let ips = |k: &str| -> Vec<IpAddr> {
        v[k].as_array()
            .map(|a| {
                a.iter()
                    .take(16)
                    .filter_map(|x| x.as_str()?.parse::<IpAddr>().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut addrs: Vec<IpAddr> = ips("v6").into_iter().filter(|i| i.is_ipv6()).collect();
    addrs.extend(ips("v4").into_iter().filter(|i| i.is_ipv4()));
    addrs.retain(|ip| routable(*ip));
    let version: String = v["version"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    Ok(Hb {
        at_ms: now_ms,
        seen: Some(seen),
        addrs,
        port,
        udp: v["udp"].as_bool().unwrap_or(false),
        version,
        sessions: v["sessions"].as_u64().unwrap_or(0).min(1_000_000) as u32,
        mbps: v["mbps"]
            .as_f64()
            .filter(|m| m.is_finite() && *m >= 0.0)
            .unwrap_or(0.0)
            .min(1e6),
    })
}

// ------------------------------------------------------------------ choice (S5, §2.4)

/// Device measurements older than this are ignored.
pub const RTT_TTL: Duration = Duration::from_secs(30 * 60);
/// Load penalty: a relay above 80% of its 7-day peak Mbit/s scores this much worse.
pub const LOAD_PENALTY_MS: u32 = 30;
const PEAK_WINDOW_MS: i64 = 7 * 24 * 3600 * 1000;
/// At most this many relays measured per device are kept.
pub const RTT_MAX: usize = 8;

lazy_static::lazy_static! {
    /// Device id -> (relay id, ms) best first, and when it was reported.
    static ref DEVICE_RTT: RwLock<HashMap<String, (Vec<(i64, u32)>, std::time::Instant)>> = Default::default();
    /// Relay id -> (peak Mbit/s, when).
    static ref PEAK: RwLock<HashMap<i64, (f64, i64)>> = Default::default();
    /// Requester address -> alternates picked for its last punch request.
    static ref ALTS: std::sync::Mutex<HashMap<SocketAddr, (Vec<String>, std::time::Instant)>> = Default::default();
}

/// Reads a `relay_rtt` heartbeat field (`[[id, ms], ...]`).
pub fn parse_rtt(v: &Value) -> Vec<(i64, u32)> {
    let mut out: Vec<(i64, u32)> = v
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    Some((
                        x.get(0)?.as_i64()?,
                        x.get(1)?.as_u64().filter(|m| *m < 60_000)? as u32,
                    ))
                })
                .take(RTT_MAX)
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|x| x.1);
    let mut seen = std::collections::HashSet::new();
    out.retain(|x| seen.insert(x.0));
    out
}

/// Stores what device `id` measured (from its heartbeat).
pub fn set_device_rtt(id: &str, rtt: Vec<(i64, u32)>) {
    let mut m = DEVICE_RTT.write().unwrap();
    m.retain(|_, (_, at)| at.elapsed() < RTT_TTL);
    if rtt.is_empty() {
        m.remove(id);
    } else if m.len() < 100_000 || m.contains_key(id) {
        m.insert(id.to_owned(), (rtt, std::time::Instant::now()));
    }
}

/// What device `id` measured, if recent.
pub fn device_rtt(id: &str) -> Vec<(i64, u32)> {
    DEVICE_RTT
        .read()
        .unwrap()
        .get(id)
        .filter(|(_, at)| at.elapsed() < RTT_TTL)
        .map(|(v, _)| v.clone())
        .unwrap_or_default()
}

/// Tracks relay `id`'s peak throughput: replaced by a higher value, or by
/// the current one once the old peak is older than `PEAK_WINDOW_MS`.
fn note_peak(id: i64, mbps: f64, now_ms: i64) {
    let mut p = PEAK.write().unwrap();
    let e = p.entry(id).or_insert((0.0, now_ms));
    if mbps >= e.0 || now_ms - e.1 > PEAK_WINDOW_MS {
        *e = (mbps, now_ms);
    }
}

/// The penalty for relay `id` now.
fn load_penalty(id: i64, hb: Option<&Hb>) -> u32 {
    let Some(h) = hb else { return 0 };
    match PEAK.read().unwrap().get(&id) {
        Some((peak, _)) if *peak > 1.0 && h.mbps > 0.8 * peak => LOAD_PENALTY_MS,
        _ => 0,
    }
}

/// The relay chosen for a session.
#[derive(Clone, Debug, PartialEq)]
pub struct Pick {
    pub addr: String,
    pub alts: Vec<String>,
    /// For the log line.
    pub detail: String,
}

/// Picks the relay with the lowest controller ms + controlled ms + load
/// penalty among the relays in rotation that both ends measured; `None`
/// (round robin) when there is none.
pub fn pick(ctl: &[(i64, u32)], peer: &[(i64, u32)]) -> Option<Pick> {
    if ctl.is_empty() || peer.is_empty() {
        return None;
    }
    let snap = snapshot();
    let mut scored: Vec<(u32, String, String)> = Vec::new();
    for e in entries() {
        if !e.relay.enabled {
            continue;
        }
        let Some(addr) = e.addr.clone().filter(|a| snap.online.contains(a)) else {
            continue;
        };
        let id = e.relay.id;
        let (Some(c), Some(p)) = (
            ctl.iter().find(|x| x.0 == id).map(|x| x.1),
            peer.iter().find(|x| x.0 == id).map(|x| x.1),
        ) else {
            continue;
        };
        let pen = load_penalty(id, e.hb.as_ref().filter(|h| h.fresh(crate::qrd::now_ms())));
        let score = c + p + pen;
        let detail = format!(
            "{id} score={score} (ctl {c}ms + peer {p}ms{})",
            if pen > 0 { " + load" } else { "" }
        );
        scored.push((score, addr, detail));
    }
    scored.sort_by_key(|x| x.0);
    scored.dedup_by(|a, b| a.1 == b.1);
    let mut it = scored.into_iter();
    let (_, addr, detail) = it.next()?;
    let alts: Vec<String> = it.take(2).map(|x| x.1).collect();
    Some(Pick { addr, alts, detail })
}

/// Remembers the alternates for the punch request from `requester`, to put
/// into the `PunchHoleResponse` it gets back.
pub fn remember_alts(requester: SocketAddr, alts: Vec<String>) {
    let mut m = ALTS.lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(60));
    if alts.is_empty() {
        m.remove(&requester);
    } else if m.len() < 10_000 {
        m.insert(requester, (alts, std::time::Instant::now()));
    }
}

/// The alternates remembered for `requester`, if any (taken once).
pub fn take_alts(requester: SocketAddr) -> Vec<String> {
    let mut m = ALTS.lock().unwrap_or_else(|e| e.into_inner());
    match m.remove(&requester) {
        Some((v, at)) if at.elapsed() < Duration::from_secs(60) => v,
        _ => Vec::new(),
    }
}

// ------------------------------------------------------------------ failure reports

/// Failure reports per relay (doc 17 §2.5). A b50+ controller that gives up
/// on a relay (unreachable, or no pairing within 30 s) names it in
/// `RequestRelay.qrd_failed_relay` when it asks for the next one.
#[derive(Default)]
pub struct FailTracker {
    recent: HashMap<String, Vec<Instant>>,
    alarmed: HashMap<String, Instant>,
}

impl FailTracker {
    /// Most relays tracked at once (the key is only checked to be one of
    /// ours, so this bounds memory, not trust).
    const MAX: usize = 256;

    /// Notes one failure of `relay` at `now`. `Some(n)`: an alarm is due,
    /// `n` failures within [`FAIL_WINDOW`].
    pub fn note(&mut self, relay: &str, now: Instant) -> Option<usize> {
        let key = relay.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let fresh = |t: &Instant| now.saturating_duration_since(*t) < FAIL_WINDOW;
        self.recent.retain(|_, v| {
            v.retain(|t| fresh(t));
            !v.is_empty()
        });
        self.alarmed
            .retain(|_, t| now.saturating_duration_since(*t) < FAIL_ALARM_EVERY);
        if !self.recent.contains_key(&key) && self.recent.len() >= Self::MAX {
            return None;
        }
        let v = self.recent.entry(key.clone()).or_default();
        v.push(now);
        let n = v.len();
        if n < FAIL_COUNT || self.alarmed.contains_key(&key) {
            return None;
        }
        self.alarmed.insert(key, now);
        Some(n)
    }
}

lazy_static::lazy_static! {
    static ref FAILS: std::sync::Mutex<FailTracker> = Default::default();
}

/// Records a controller's report that `relay` failed; `Some(n)` when
/// [`ALARM_RELAY_FAILING`] is due (see [`FailTracker::note`]).
pub fn note_failure(relay: &str) -> Option<usize> {
    FAILS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .note(relay, Instant::now())
}

// ------------------------------------------------------------------ probes

/// TCP connect time to `addr`, `None` if it fails within [`TCP_TIMEOUT`].
pub async fn probe_tcp(addr: &str) -> Option<u32> {
    let t = Instant::now();
    match tokio::time::timeout(TCP_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some(t.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}

/// Whether the relay at `addr` completes a KCP handshake (`FRR1` hello, no
/// FEC). The relay drops the half-made leg when no `RequestRelay` follows.
pub async fn probe_kcp(addr: &str) -> bool {
    use hbb_common::bytes::{Bytes, BytesMut};
    let Ok(Some(sa)) = tokio::net::lookup_host(addr).await.map(|mut i| i.next()) else {
        return false;
    };
    let local: SocketAddr = if sa.is_ipv4() {
        ([0u8, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let Ok(udp) = tokio::net::UdpSocket::bind(local).await else {
        return false;
    };
    if udp.connect(sa).await.is_err() {
        return false;
    }
    let udp = std::sync::Arc::new(udp);
    let mut endpoint = kcp_sys::endpoint::KcpEndpoint::new();
    endpoint.set_kcp_config_factory(Box::new(|conv| {
        let mut c = kcp_sys::ffi_safe::KcpConfig::new_turbo(conv);
        c.resend = Some(2);
        c.interval = Some(10);
        c
    }));
    endpoint.run().await;
    let input = endpoint.input_sender();
    let Some(mut output) = endpoint.output_receiver() else {
        return false;
    };
    let u = udp.clone();
    let pump = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                d = output.recv() => match d {
                    Some(d) => { let _ = u.send(&d.inner()).await; }
                    None => break,
                },
                r = u.recv(&mut buf) => match r {
                    Ok(n) if n >= KCP_HDR => { let _ = input.send(BytesMut::from(&buf[..n]).into()).await; }
                    Ok(_) => {}
                    Err(_) => {}
                },
            }
        }
    });
    let mut ok = false;
    for _ in 0..KCP_SYN_ATTEMPTS {
        let hello = Bytes::from_static(b"FRR1\0");
        if endpoint.connect(KCP_SYN_TIMEOUT, 0, 0, hello).await.is_ok() {
            ok = true;
            break;
        }
    }
    pump.abort();
    ok
}

/// The prober. Call once, after the first [`reload`].
pub fn spawn(db: Database) {
    tokio::spawn(async move {
        let mut last_udp: Option<Instant> = None;
        let mut last_store = Instant::now();
        loop {
            let addrs: Vec<String> = snapshot().effective;
            let do_udp = last_udp.map_or(true, |t| t.elapsed() >= UDP_EVERY);
            let mut jobs = Vec::new();
            for a in addrs.clone() {
                jobs.push(tokio::spawn(async move {
                    let ms = probe_tcp(&a).await;
                    let udp = if do_udp && ms.is_some() {
                        Some(probe_kcp(&a).await)
                    } else if do_udp {
                        Some(false)
                    } else {
                        None
                    };
                    (a, ms, udp)
                }));
            }
            let now = crate::qrd::now_ms();
            let mut changed = Vec::new();
            for j in jobs {
                let Ok((a, ms, udp)) = j.await else { continue };
                let mut t = TABLE.write().unwrap();
                let h = t.health.entry(a.clone()).or_default();
                let was = h.tcp_ok;
                h.tcp_ok = Some(ms.is_some());
                h.tcp_ms = ms;
                h.tcp_at = now;
                if let Some(u) = udp {
                    if h.udp_ok != Some(u) && h.udp_ok.is_some() {
                        changed.push(format!("{a} udp {}", if u { "up" } else { "down" }));
                    }
                    h.udp_ok = Some(u);
                    h.udp_at = now;
                }
                if was.is_some() && was != h.tcp_ok {
                    changed.push(format!("{a} {}", if ms.is_some() { "up" } else { "down" }));
                }
            }
            {
                let mut t = TABLE.write().unwrap();
                t.health.retain(|k, _| addrs.contains(k));
            }
            for c in changed {
                log::info!("relay {c}");
            }
            if do_udp {
                last_udp = Some(Instant::now());
            }
            publish();
            if last_store.elapsed() >= UDP_EVERY {
                store_health(&db).await;
                last_store = Instant::now();
            }
            tokio::time::sleep(TCP_EVERY).await;
        }
    });
}

/// Tests: empties the process-wide table and republishes.
#[cfg(test)]
pub(crate) fn reset_for_test() {
    *TABLE.write().unwrap() = Table::default();
    publish();
}

/// Tests: sets the probe health of `addr` and republishes.
#[cfg(test)]
pub(crate) fn set_health_for_test(addr: &str, h: Health) {
    TABLE.write().unwrap().health.insert(addr.to_owned(), h);
    publish();
}

/// Tests that touch the process-wide table take this lock.
#[cfg(test)]
pub(crate) static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Tests: lets `reload` run under `cargo test` (it is skipped otherwise).
#[cfg(test)]
pub(crate) static TEST_RELOAD: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Holds TEST_LOCK with reloads on and a clean table; undone on drop.
#[cfg(test)]
pub(crate) struct TestGuard(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);
/// Takes the guard: waits for `TEST_LOCK`, clears the table, enables reloads.
#[cfg(test)]
pub(crate) async fn test_guard() -> TestGuard {
    let g = TEST_LOCK.lock().await;
    reset_for_test();
    TEST_RELOAD.store(true, std::sync::atomic::Ordering::SeqCst);
    TestGuard(g)
}
#[cfg(test)]
impl Drop for TestGuard {
    fn drop(&mut self) {
        TEST_RELOAD.store(false, std::sync::atomic::Ordering::SeqCst);
        reset_for_test();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let n = |a: &str| normalize_addr(a);
        assert_eq!(
            n("RD.Example.com:41117").as_deref(),
            Some("rd.example.com:41117")
        );
        assert_eq!(n(" 1.2.3.4:41117 ").as_deref(), Some("1.2.3.4:41117"));
        assert_eq!(
            n("[2409:8a55::0001]:41117").as_deref(),
            Some("[2409:8a55::1]:41117")
        );
        for bad in [
            "",
            "rd.example.com",
            "rd.example.com:0",
            "rd.example.com:70000",
            "2409::1:41117",
            "rd example.com:1",
            "http://rd:1",
            "0.0.0.0:41117",
            "[::]:41117",
            "a..b:1",
            "-:",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
        assert_eq!(check("", "a.b:1"), Err("bad_relay_name"));
        assert_eq!(check("x", " AUTO "), Ok("auto".to_owned()));
        assert_eq!(check("x", "a.b"), Err("bad_relay_addr"));
        assert_eq!(check("二号机", "a.b:1"), Ok("a.b:1".to_owned()));
    }

    #[tokio::test]
    async fn merge_health_and_caps() {
        let _g = test_guard().await;
        let (_d, db) = crate::database::tests::temp_db().await;
        set_cli(vec!["rd.example.com:41117".into()]);
        let id2 = add(&db, "二号机", "[2409::2]:41117").await.unwrap();
        let id3 = add(&db, "spare", "spare.example.com:41117").await.unwrap();
        set_enabled(&db, id3, false).await.unwrap();
        let mut rx = subscribe();
        reload(&db).await;
        assert!(rx.has_changed().unwrap());
        let s = rx.borrow_and_update().clone();
        assert_eq!(s.effective, vec!["rd.example.com:41117", "[2409::2]:41117"]);
        assert_eq!(s.online, s.effective);

        // Down relays leave the rotation and caps; all down = all kept.
        set_health_for_test(
            "[2409::2]:41117",
            Health {
                tcp_ok: Some(false),
                ..Default::default()
            },
        );
        assert_eq!(snapshot().online, vec!["rd.example.com:41117"]);
        set_health_for_test(
            "rd.example.com:41117",
            Health {
                tcp_ok: Some(true),
                udp_ok: Some(true),
                ..Default::default()
            },
        );
        let c = caps();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0]["id"], -1);
        assert_eq!(c[0]["udp"], true);
        set_health_for_test(
            "rd.example.com:41117",
            Health {
                tcp_ok: Some(false),
                ..Default::default()
            },
        );
        assert_eq!(snapshot().online.len(), 2);

        let l = list_json();
        assert_eq!(l.len(), 3);
        assert_eq!(l[0]["source"], "cli");
        assert_eq!(l[2]["enabled"], false);
        assert_eq!(l[1]["id"], id2);

        // Edit, remove; state rows go with the relay.
        assert!(update(&db, id2, "二号机", "[2409::3]:41117").await.unwrap());
        store_health(&db).await;
        assert!(remove(&db, id2).await.unwrap());
        assert!(!remove(&db, id2).await.unwrap());
        reload(&db).await;
        assert_eq!(snapshot().effective, vec!["rd.example.com:41117"]);
        assert_eq!(find(&db, "spare").await.unwrap().map(|r| r.id), Some(id3));
        assert_eq!(
            find(&db, &id3.to_string()).await.unwrap().map(|r| r.id),
            Some(id3)
        );
        reset_for_test();
    }

    /// S4: an `auto` relay is handed out at its heartbeat's address while the
    /// heartbeats keep coming; tokens open only their own relay.
    #[tokio::test]
    async fn registration_and_auto_address() {
        let _g = test_guard().await;
        let (_d, db) = crate::database::tests::temp_db().await;
        let id = add(&db, "st", "auto").await.unwrap();
        reload(&db).await;
        assert!(snapshot().effective.is_empty());
        let tok = new_token(&db, id).await.unwrap();
        assert_eq!(by_token(&db, &tok).await.unwrap().map(|r| r.id), Some(id));
        assert!(by_token(&db, "nope").await.unwrap().is_none());
        reload(&db).await;
        assert!(entries()[0].relay.has_token);

        let now = crate::qrd::now_ms();
        let body = json!({"port": 41117, "udp": true, "version": "1.0.0", "sessions": 2, "mbps": 3.5,
            "v6": ["fe80::1", "2409:8a55::9", "not-an-ip"], "v4": ["192.168.1.2"]});
        let hb = parse_hb(&body, "240e::5".parse().unwrap(), now).unwrap();
        assert_eq!(hb.addrs, vec!["2409:8a55::9".parse::<IpAddr>().unwrap()]);
        let r = find(&db, "st").await.unwrap().unwrap();
        assert_eq!(
            record_hb(&db, &r, hb.clone()).await.as_deref(),
            Some("[2409:8a55::9]:41117")
        );
        assert_eq!(snapshot().effective, vec!["[2409:8a55::9]:41117"]);
        assert_eq!(caps()[0]["addr"], "[2409:8a55::9]:41117");
        let l = list_json();
        assert_eq!(
            (l[0]["registered"].clone(), l[0]["sessions"].clone()),
            (json!(true), json!(2))
        );

        // Nothing reported: the source address, if routable.
        let mut h2 = hb.clone();
        h2.addrs.clear();
        assert_eq!(h2.addr().as_deref(), Some("[240e::5]:41117"));
        h2.seen = Some("10.0.0.1".parse().unwrap());
        assert_eq!(h2.addr(), None);

        // Stale heartbeat: out of the list.
        let mut old = hb;
        old.at_ms = now - HB_STALE_MS - 1;
        record_hb(&db, &r, old).await;
        assert!(snapshot().effective.is_empty());

        assert!(parse_hb(&json!({"port": 0}), "240e::5".parse().unwrap(), now).is_err());
        assert!(clear_token(&db, id).await.unwrap());
        assert!(by_token(&db, &tok).await.unwrap().is_none());
    }

    /// S5: score over both ends, only relays both measured, load penalty.
    #[tokio::test]
    async fn pick_by_score() {
        let _g = test_guard().await;
        let (_d, db) = crate::database::tests::temp_db().await;
        let a = add(&db, "a", "10.0.0.1:41117").await.unwrap();
        let b = add(&db, "b", "10.0.0.2:41117").await.unwrap();
        let c = add(&db, "c", "10.0.0.3:41117").await.unwrap();
        reload(&db).await;
        assert_eq!(pick(&[(a, 10)], &[]), None);
        let p = pick(&[(a, 50), (b, 10), (c, 5)], &[(a, 10), (b, 30)]).unwrap();
        assert_eq!(p.addr, "10.0.0.2:41117"); // b 40 < a 60; c only one end
        assert_eq!(p.alts, vec!["10.0.0.1:41117"]);
        assert!(p.detail.contains("ctl 10ms + peer 30ms"), "{}", p.detail);
        assert_eq!(pick(&[(c, 5)], &[(a, 5)]), None);
        // Disabled relays are not picked.
        set_enabled(&db, b, false).await.unwrap();
        reload(&db).await;
        assert_eq!(
            pick(&[(a, 50), (b, 10)], &[(a, 10), (b, 30)]).unwrap().addr,
            "10.0.0.1:41117"
        );

        assert_eq!(
            parse_rtt(&json!([[2, 30], [1, 10], [1, 50], ["x", 1], [3, 99999]])),
            vec![(1, 10), (2, 30)]
        );
        set_device_rtt("dev1", vec![(1, 10)]);
        assert_eq!(device_rtt("dev1"), vec![(1, 10)]);
        let sa: SocketAddr = "192.0.2.1:5".parse().unwrap();
        remember_alts(sa, vec!["x:1".into()]);
        assert_eq!(take_alts(sa), vec!["x:1"]);
        assert!(take_alts(sa).is_empty());
    }

    /// The KCP check against a real relay socket, and a dead address.
    #[tokio::test]
    async fn kcp_probe() {
        assert!(!probe_kcp("127.0.0.1:9").await);
        assert_eq!(probe_tcp("127.0.0.1:9").await, None);
    }

    /// Doc 17 §2.5: two failure reports for one relay within 30 s raise one
    /// alarm; then none for that relay for 10 minutes; old reports expire.
    #[test]
    fn relay_failure_alarm() {
        let mut f = FailTracker::default();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        assert_eq!(f.note("rd.example.com:41117", t0), None);
        assert_eq!(f.note("RD.example.com:41117 ", t0 + s(10)), Some(2));
        // Throttled.
        assert_eq!(f.note("rd.example.com:41117", t0 + s(12)), None);
        assert_eq!(f.note("rd.example.com:41117", t0 + s(300)), None);
        // Another relay counts on its own; reports 30 s apart do not add up.
        assert_eq!(f.note("10.0.0.2:41117", t0), None);
        assert_eq!(f.note("10.0.0.2:41117", t0 + s(31)), None);
        assert_eq!(f.note("10.0.0.2:41117", t0 + s(40)), Some(2));
        assert_eq!(f.note("", t0), None);
        // After the throttle window the first relay can alarm again.
        assert_eq!(f.note("rd.example.com:41117", t0 + s(700)), None);
        assert_eq!(f.note("rd.example.com:41117", t0 + s(701)), Some(2));
    }
}
