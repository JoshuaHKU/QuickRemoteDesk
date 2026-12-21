//! Built-in DDNS (doc 17 §4), modelled on ddns-go.
//!
//! Any number of configurations (`qrd_ddns`), each one provider account with
//! an IPv4 part and an IPv6 part. A part with no domain names updates
//! nothing; no configuration at all means the task idles. Every `interval_s`
//! the task works out the address to publish (`addr`), and when it changed --
//! or every `compare_every` checks, or on "update now" -- compares it with
//! the provider's records and creates or updates them. Failures back off
//! 1, 2, 4 ... 30 minutes; the third failure in a row raises server alarm
//! 2010, a written change raises 2011.
//!
//! Provider secrets are write-only (`crate::secret`, slot `ddns:<id>`).
//!
//! 内置 DDNS：定时算出应发布的地址，有变化时更新服务商的解析记录。
//! 失败后按 1、2、4……30 分钟退避，连续三次失败告警；没有配置时任务空转。
//! 服务商密钥只写不读（见 `crate::secret`）。

pub mod addr;
pub mod aliyun;
pub mod cloudflare;
pub mod dnspod;
pub mod huawei;
pub mod provider;

use crate::database::Database;
use crate::qrd::{self, QrdState};
use hbb_common::{bail, log, tokio, ResultType};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::ops::DerefMut;
use std::sync::Mutex;
use std::time::Duration;

/// Server alarm: DDNS failed three times in a row (warning).
pub const ALARM_DDNS_FAILED: i64 = 2010;
/// Server alarm: DDNS wrote a record, or recovered (info).
pub const ALARM_DDNS_UPDATED: i64 = 2011;
/// Log lines kept in memory (ddns-go keeps 50 too).
pub const LOG_MAX: usize = 50;
/// Configurations at most.
pub const CONFIGS_MAX: usize = 20;
/// Domain lines per address family at most.
pub const DOMAINS_MAX: usize = 50;
/// TTL choices (seconds; 0 = provider default).
pub const TTLS: [i64; 5] = [0, 60, 120, 600, 3600];
/// Failures in a row before alarm 2010.
const FAIL_ALARM_AT: i64 = 3;
/// Longest back-off.
const BACKOFF_MAX_S: i64 = 1800;

lazy_static::lazy_static! {
    static ref WAKE: tokio::sync::Notify = tokio::sync::Notify::new();
    static ref LOGS: Mutex<VecDeque<Value>> = Mutex::new(VecDeque::new());
}

/// Wakes the task now (configuration changed, "update now").
pub fn wake() {
    WAKE.notify_one();
}

/// Logs a DDNS event to the server log and to the in-memory ring the console
/// shows (`logs`), dropping the oldest past `LOG_MAX`.
fn log_line(name: &str, family: u8, level: &str, msg: &str) {
    match level {
        "error" => log::warn!("ddns {name} v{family}: {msg}"),
        _ => log::info!("ddns {name} v{family}: {msg}"),
    }
    let mut l = LOGS.lock().unwrap();
    if l.len() >= LOG_MAX {
        l.pop_front();
    }
    l.push_back(json!({
        "at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "name": name, "family": family, "level": level, "msg": msg,
    }));
}

/// The recent log lines, newest last.
pub fn logs() -> Vec<Value> {
    LOGS.lock().unwrap().iter().cloned().collect()
}

// ------------------------------------------------------------------ configuration

/// One address family of a configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Family {
    pub enable: bool,
    /// `iface` or `url`.
    pub get: String,
    /// Interface name ("" = any).
    pub iface: String,
    pub urls: Vec<String>,
    /// IPv6 only: "" (auto), `@N` or a regex.
    pub select: String,
    pub domains: Vec<String>,
}

impl Family {
    /// One family from the console's JSON, with defaults: IPv6 on and read from
    /// the interfaces, IPv4 off and read from echo URLs; lists may be arrays or
    /// comma / newline separated text.
    fn from_json(v: &Value, v6: bool) -> Self {
        let strs = |k: &str| -> Vec<String> {
            match &v[k] {
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
                Value::String(s) => s
                    .split([',', '\n', '\r'])
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
                _ => vec![],
            }
        };
        let get = v["get"].as_str().unwrap_or("").trim().to_owned();
        let mut urls = strs("urls");
        if urls.is_empty() {
            urls = if v6 {
                addr::DEFAULT_V6_URLS
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            } else {
                addr::DEFAULT_V4_URLS
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            };
        }
        Family {
            enable: v["enable"].as_bool().unwrap_or(v6),
            get: if get.is_empty() {
                if v6 { "iface" } else { "url" }.to_owned()
            } else {
                get
            },
            iface: v["iface"].as_str().unwrap_or("").trim().to_owned(),
            urls,
            select: if v6 {
                v["select"].as_str().unwrap_or("").trim().to_owned()
            } else {
                String::new()
            },
            domains: strs("domains")
                .into_iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Stored / console form (the inverse of `from_json`).
    fn to_json(&self) -> Value {
        json!({"enable": self.enable, "get": self.get, "iface": self.iface,
               "urls": self.urls, "select": self.select, "domains": self.domains})
    }

    /// Whether this part has anything to do.
    pub fn active(&self) -> bool {
        self.enable && !self.domains.is_empty()
    }
}

/// One DDNS configuration (a row of `qrd_ddns`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub provider: String,
    pub access_id: String,
    pub ttl: i64,
    pub v4: Family,
    pub v6: Family,
    pub interval_s: i64,
    pub compare_every: i64,
}

impl Config {
    /// From the console's JSON (`ddns_save`); `id` 0 = new.
    pub fn from_json(b: &Value) -> Self {
        let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_owned();
        let num = |k: &str, d: i64| -> i64 {
            b[k].as_i64()
                .or_else(|| b[k].as_str().and_then(|x| x.trim().parse().ok()))
                .unwrap_or(d)
        };
        Config {
            id: num("id", 0),
            name: s("name"),
            enabled: b["enabled"].as_bool().unwrap_or(true),
            provider: s("provider"),
            access_id: s("access_id"),
            ttl: num("ttl", 0),
            v4: Family::from_json(&b["v4"], false),
            v6: Family::from_json(&b["v6"], true),
            interval_s: num("interval_s", 60),
            compare_every: num("compare_every", 30),
        }
    }

    /// Console form of the configuration; the secret is never part of it.
    pub fn to_json(&self) -> Value {
        json!({"id": self.id, "name": self.name, "enabled": self.enabled,
               "provider": self.provider, "access_id": self.access_id, "ttl": self.ttl,
               "v4": self.v4.to_json(), "v6": self.v6.to_json(),
               "interval_s": self.interval_s, "compare_every": self.compare_every})
    }

    /// The part for address family `f` (6, else 4).
    fn family(&self, f: u8) -> &Family {
        if f == 6 {
            &self.v6
        } else {
            &self.v4
        }
    }

    /// The secret's slot in `qrd_secret`.
    pub fn secret_kind(&self) -> String {
        secret_kind(self.id)
    }
}

/// The secret slot of configuration `id`.
pub fn secret_kind(id: i64) -> String {
    format!("ddns:{id}")
}

/// A configuration name: 1..=64 characters, no control characters.
pub fn valid_name(n: &str) -> bool {
    let len = n.chars().count();
    (1..=64).contains(&len) && !n.chars().any(|c| c.is_control())
}

/// A domain line, as in ddns-go: `sub.example.com` (zone found from the
/// account's zones), `sub:example.com` (explicit) or `example.com`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Domain {
    Auto(String),
    Split { rr: String, zone: String },
}

/// One DNS label: 1-63 letters, digits, `-` or `_`, not starting or ending
/// with `-`; `*` too where a wildcard is allowed.
fn valid_label(l: &str, wildcard_ok: bool) -> bool {
    if wildcard_ok && l == "*" {
        return true;
    }
    (1..=63).contains(&l.len())
        && l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !l.starts_with('-')
        && !l.ends_with('-')
}

/// A host name of at least `min_labels` valid labels, 253 bytes at most; only
/// the first label may be the wildcard `*`.
fn valid_host(h: &str, min_labels: usize) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    h.len() <= 253
        && labels.len() >= min_labels
        && labels
            .iter()
            .enumerate()
            .all(|(i, l)| valid_label(l, i == 0))
}

/// Parses one domain line.
pub fn parse_domain(line: &str) -> Result<Domain, String> {
    let l = line.trim().trim_end_matches('.').to_ascii_lowercase();
    if l.contains('?') {
        return Err(format!("{line}: ?TTL= is not supported, use the TTL field"));
    }
    match l.split_once(':') {
        Some((rr, zone)) => {
            let rr = if rr.is_empty() { "@" } else { rr };
            if zone.contains(':')
                || !valid_host(zone, 2)
                || zone.contains('*')
                || (rr != "@" && !valid_host(rr, 1))
            {
                return Err(format!("{line}: not a valid host:zone"));
            }
            Ok(Domain::Split {
                rr: rr.to_owned(),
                zone: zone.to_owned(),
            })
        }
        None => {
            if !valid_host(&l, 2) {
                return Err(format!("{line}: not a valid domain name"));
            }
            Ok(Domain::Auto(l))
        }
    }
}

/// The record name and zone of a domain, using the account's zones for the
/// automatic form (longest matching zone).
pub fn resolve_domain(d: &Domain, zones: &[String]) -> Result<(String, String), String> {
    match d {
        Domain::Split { rr, zone } => Ok((rr.clone(), zone.clone())),
        Domain::Auto(f) => {
            let z = zones
                .iter()
                .filter(|z| f == *z || f.ends_with(&format!(".{z}")))
                .max_by_key(|z| z.len())
                .ok_or_else(|| {
                    format!("{f}: no zone of this account matches; write it as host:zone")
                })?;
            let rr = if f == z {
                "@".to_owned()
            } else {
                f[..f.len() - z.len() - 1].to_owned()
            };
            Ok((rr, z.clone()))
        }
    }
}

/// The full name a domain line stands for (for duplicate checks).
fn domain_key(d: &Domain) -> String {
    match d {
        Domain::Auto(f) => f.clone(),
        Domain::Split { rr, zone } if rr == "@" => zone.clone(),
        Domain::Split { rr, zone } => format!("{rr}.{zone}"),
    }
}

/// Checks a configuration; `others` are the other saved configurations (the
/// same name in the same family may not appear twice). Returns an error code
/// for the console and a detail.
pub fn validate(c: &Config, others: &[Config]) -> Result<(), (&'static str, String)> {
    if !valid_name(&c.name) {
        return Err(("bad_ddns_name", String::new()));
    }
    if others.iter().any(|o| o.name == c.name) {
        return Err(("name_exists", c.name.clone()));
    }
    if provider::kind(&c.provider).is_none() {
        return Err(("bad_provider", c.provider.clone()));
    }
    if c.access_id.chars().count() > 256 || c.access_id.chars().any(|ch| ch.is_control()) {
        return Err(("bad_access_id", String::new()));
    }
    if !TTLS.contains(&c.ttl) {
        return Err(("bad_ttl", c.ttl.to_string()));
    }
    if !(30..=600).contains(&c.interval_s) {
        return Err(("bad_interval", c.interval_s.to_string()));
    }
    if !(1..=1000).contains(&c.compare_every) {
        return Err(("bad_compare_every", c.compare_every.to_string()));
    }
    for (f, fam) in [(4u8, &c.v4), (6u8, &c.v6)] {
        if fam.get != "iface" && fam.get != "url" {
            return Err(("bad_get", format!("v{f}: {}", fam.get)));
        }
        if fam.iface.len() > 32 || fam.iface.chars().any(|ch| ch.is_control() || ch == '/') {
            return Err(("bad_iface", fam.iface.clone()));
        }
        addr::valid_urls(&fam.urls).map_err(|e| ("bad_url", e))?;
        if f == 6 {
            addr::valid_rule(&fam.select).map_err(|e| ("bad_select", e))?;
        }
        if fam.domains.len() > DOMAINS_MAX {
            return Err(("too_many_domains", format!("v{f}")));
        }
        let mut seen = std::collections::HashSet::new();
        for line in &fam.domains {
            let d = parse_domain(line).map_err(|e| ("bad_domain", e))?;
            let k = domain_key(&d);
            if !seen.insert(k.clone()) {
                return Err(("duplicate_domain", k));
            }
            for o in others {
                let of = o.family(f);
                if of
                    .domains
                    .iter()
                    .filter_map(|x| parse_domain(x).ok())
                    .any(|od| domain_key(&od) == k)
                {
                    return Err(("duplicate_domain", format!("{k} ({})", o.name)));
                }
            }
        }
    }
    Ok(())
}

/// Maps a `qrd_ddns` row; the v4 / v6 columns hold `Family` JSON.
fn row_to_config(r: &sqlx::sqlite::SqliteRow) -> Config {
    let j = |k: &str| -> Value {
        r.try_get::<String, _>(k)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(json!({}))
    };
    Config {
        id: r.try_get("id").unwrap_or(0),
        name: r.try_get("name").unwrap_or_default(),
        enabled: r.try_get::<i64, _>("enabled").unwrap_or(0) != 0,
        provider: r.try_get("provider").unwrap_or_default(),
        access_id: r.try_get("access_id").unwrap_or_default(),
        ttl: r.try_get("ttl").unwrap_or(0),
        v4: Family::from_json(&j("v4"), false),
        v6: Family::from_json(&j("v6"), true),
        interval_s: r.try_get("interval_s").unwrap_or(60),
        compare_every: r.try_get("compare_every").unwrap_or(30),
    }
}

/// Every configuration, by name.
pub async fn load_all(db: &Database) -> ResultType<Vec<Config>> {
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("select * from qrd_ddns order by name")
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .map(row_to_config)
            .collect())
    })
    .await
}

/// The configuration called `name`.
pub async fn by_name(db: &Database, name: &str) -> ResultType<Option<Config>> {
    Ok(load_all(db).await?.into_iter().find(|c| c.name == name))
}

/// Inserts (`id` 0) or updates a configuration after `validate`. Returns its id.
pub async fn save(db: &Database, c: &Config) -> ResultType<i64> {
    let c = c.clone();
    let now = qrd::now_ms();
    db.with_conn(|mut conn| async move {
        let v4 = c.v4.to_json().to_string();
        let v6 = c.v6.to_json().to_string();
        if c.id == 0 {
            let r = sqlx::query(
                "insert into qrd_ddns(name, enabled, provider, access_id, ttl, v4, v6, interval_s,
                 compare_every, created_at, updated_at) values(?,?,?,?,?,?,?,?,?,?,?)",
            )
            .bind(&c.name)
            .bind(c.enabled as i64)
            .bind(&c.provider)
            .bind(&c.access_id)
            .bind(c.ttl)
            .bind(&v4)
            .bind(&v6)
            .bind(c.interval_s)
            .bind(c.compare_every)
            .bind(now)
            .bind(now)
            .execute(conn.deref_mut())
            .await?;
            Ok(r.last_insert_rowid())
        } else {
            let r = sqlx::query(
                "update qrd_ddns set name=?, enabled=?, provider=?, access_id=?, ttl=?, v4=?, v6=?,
                 interval_s=?, compare_every=?, updated_at=? where id=?",
            )
            .bind(&c.name)
            .bind(c.enabled as i64)
            .bind(&c.provider)
            .bind(&c.access_id)
            .bind(c.ttl)
            .bind(&v4)
            .bind(&v6)
            .bind(c.interval_s)
            .bind(c.compare_every)
            .bind(now)
            .bind(c.id)
            .execute(conn.deref_mut())
            .await?;
            if r.rows_affected() == 0 {
                bail!("no DDNS configuration {}", c.id);
            }
            // A changed configuration is compared with DNS at the next check.
            sqlx::query("update qrd_ddns_state set next_try=0, fail_count=0 where ddns_id=?")
                .bind(c.id)
                .execute(conn.deref_mut())
                .await?;
            Ok(c.id)
        }
    })
    .await
}

/// Removes a configuration, its state and its secret.
pub async fn remove(db: &Database, id: i64) -> ResultType<bool> {
    let n = db
        .with_conn(|mut c| async move {
            sqlx::query("delete from qrd_ddns_state where ddns_id=?")
                .bind(id)
                .execute(c.deref_mut())
                .await?;
            Ok(sqlx::query("delete from qrd_ddns where id=?")
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected())
        })
        .await?;
    crate::secret::remove(db, &secret_kind(id)).await?;
    Ok(n > 0)
}

/// Turns a configuration on or off.
pub async fn set_enabled(db: &Database, id: i64, on: bool) -> ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query("update qrd_ddns set enabled=?, updated_at=? where id=?")
            .bind(on as i64)
            .bind(qrd::now_ms())
            .bind(id)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

/// Asks for a comparison with DNS at the next wake-up ("update now").
pub async fn request_update(db: &Database, id: i64) -> ResultType<()> {
    db.with_conn(|mut c| async move {
        for f in [4i64, 6] {
            sqlx::query(
                "insert into qrd_ddns_state(ddns_id, family, next_try) values(?,?,0)
                 on conflict(ddns_id, family) do update set next_try=0",
            )
            .bind(id)
            .bind(f)
            .execute(c.deref_mut())
            .await?;
        }
        Ok(())
    })
    .await
}

// ------------------------------------------------------------------ state

/// Run state of one family of one configuration (`qrd_ddns_state`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub last_ip: Option<String>,
    pub last_check: Option<i64>,
    pub last_update: Option<i64>,
    /// JSON: `{"ok": bool, "msg": "...", "domains": [{domain, dns, status}]}`.
    pub last_result: Option<String>,
    pub fail_count: i64,
    pub since_compare: i64,
    /// 0 = run now; in back-off: when to retry.
    pub next_try: Option<i64>,
    pub out_ok: Option<bool>,
    pub in_ok: Option<bool>,
}

/// When this family is next due (ms).
pub fn due_at(s: &State, interval_s: i64) -> i64 {
    match s.next_try {
        Some(0) => 0,
        Some(t) if s.fail_count > 0 => t,
        _ => s.last_check.unwrap_or(0) + interval_s * 1000,
    }
}

/// Back-off after `fails` failures in a row: 1, 2, 4 ... 30 minutes.
pub fn backoff_s(fails: i64) -> i64 {
    let n = (fails.max(1) - 1).min(10) as u32;
    (60i64 << n).min(BACKOFF_MAX_S)
}

/// Whether a check must ask the provider: the address changed, an update was
/// requested, the last round failed, or it is time to compare again.
pub fn needs_sync(s: &State, ip: &str, compare_every: i64) -> bool {
    s.last_ip.as_deref() != Some(ip)
        || s.next_try == Some(0)
        || s.fail_count > 0
        || s.since_compare + 1 >= compare_every
}

/// The saved check state of configuration `id`, family `family`; the
/// default (never checked) when there is no row yet.
pub async fn load_state(db: &Database, id: i64, family: u8) -> ResultType<State> {
    db.with_conn(|mut c| async move {
        let r = sqlx::query("select * from qrd_ddns_state where ddns_id=? and family=?")
            .bind(id)
            .bind(family as i64)
            .fetch_optional(c.deref_mut())
            .await?;
        Ok(match r {
            None => State::default(),
            Some(r) => State {
                last_ip: r.try_get("last_ip").ok().flatten(),
                last_check: r.try_get("last_check").ok().flatten(),
                last_update: r.try_get("last_update").ok().flatten(),
                last_result: r.try_get("last_result").ok().flatten(),
                fail_count: r.try_get("fail_count").unwrap_or(0),
                since_compare: r.try_get("since_compare").unwrap_or(0),
                next_try: r.try_get("next_try").ok().flatten(),
                out_ok: r
                    .try_get::<Option<i64>, _>("out_ok")
                    .ok()
                    .flatten()
                    .map(|x| x != 0),
                in_ok: r
                    .try_get::<Option<i64>, _>("in_ok")
                    .ok()
                    .flatten()
                    .map(|x| x != 0),
            },
        })
    })
    .await
}

/// Saves the check state (upsert by configuration and family), so the next
/// round and the console see it after a restart.
async fn store_state(db: &Database, id: i64, family: u8, s: &State) -> ResultType<()> {
    let s = s.clone();
    db.with_conn(|mut c| async move {
        sqlx::query(
            "insert into qrd_ddns_state(ddns_id, family, last_ip, last_check, last_update,
             last_result, fail_count, since_compare, next_try, out_ok, in_ok)
             values(?,?,?,?,?,?,?,?,?,?,?)
             on conflict(ddns_id, family) do update set last_ip=excluded.last_ip,
             last_check=excluded.last_check, last_update=excluded.last_update,
             last_result=excluded.last_result, fail_count=excluded.fail_count,
             since_compare=excluded.since_compare,
             next_try=excluded.next_try,
             out_ok=excluded.out_ok, in_ok=excluded.in_ok",
        )
        .bind(id)
        .bind(family as i64)
        .bind(&s.last_ip)
        .bind(s.last_check)
        .bind(s.last_update)
        .bind(&s.last_result)
        .bind(s.fail_count)
        .bind(s.since_compare)
        .bind(s.next_try)
        .bind(s.out_ok.map(|b| b as i64))
        .bind(s.in_ok.map(|b| b as i64))
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

// ------------------------------------------------------------------ one check

/// The address to publish and what is known about it.
#[derive(Debug, Clone)]
pub struct Pick {
    pub ip: IpAddr,
    /// IPv6 from an interface: outbound check passed (`None` = not checked).
    pub out_ok: Option<bool>,
    pub note: Option<String>,
}

/// Works out the address of one family.
pub async fn pick_address(f: &Family, family: u8) -> Result<Pick, String> {
    if family == 4 {
        let ip = if f.get == "url" {
            addr::echo(&f.urls, false, None).await?
        } else {
            let v = addr::list_v4();
            let found = v
                .iter()
                .filter(|(n, _)| f.iface.is_empty() || *n == f.iface)
                .map(|(_, ip)| *ip)
                .find(|ip| addr::v4_public(*ip));
            match found {
                Some(ip) => IpAddr::V4(ip),
                None => {
                    let any: Vec<String> = v
                        .iter()
                        .filter(|(n, _)| f.iface.is_empty() || *n == f.iface)
                        .map(|(_, ip)| ip.to_string())
                        .collect();
                    return Err(format!(
                        "no public IPv4 address on {} (found: {})",
                        if f.iface.is_empty() {
                            "any interface"
                        } else {
                            &f.iface
                        },
                        if any.is_empty() {
                            "none".to_owned()
                        } else {
                            any.join(", ")
                        }
                    ));
                }
            }
        };
        return match ip {
            IpAddr::V4(v4) if addr::v4_public(v4) => Ok(Pick {
                ip,
                out_ok: None,
                note: None,
            }),
            other => Err(format!(
                "{other} is not a public IPv4 address; not published"
            )),
        };
    }
    if f.get == "url" {
        return match addr::echo(&f.urls, true, None).await? {
            IpAddr::V6(v6) if addr::v6_global(v6) => Ok(Pick {
                ip: IpAddr::V6(v6),
                out_ok: Some(true),
                note: None,
            }),
            other => Err(format!("{other} is not a global IPv6 address")),
        };
    }
    let all = addr::list_v6_async().await;
    let cands = addr::candidates(&all, &f.iface);
    if cands.is_empty() {
        return Err(format!(
            "no usable IPv6 address on {} (temporary and deprecated ones are skipped)",
            if f.iface.is_empty() {
                "any interface"
            } else {
                &f.iface
            }
        ));
    }
    let first = addr::select(&cands, &f.select)?
        .ok_or_else(|| format!("selection {} matches no candidate", f.select))?;
    // With the automatic rule, a candidate that cannot get out is skipped for
    // the next one; an explicit rule names exactly one address.
    let order: Vec<std::net::Ipv6Addr> = if f.select.is_empty() {
        cands.iter().map(|c| c.ip).collect()
    } else {
        vec![first]
    };
    let mut errs = vec![];
    for ip in order {
        match addr::verify_outbound(ip, &f.urls).await {
            addr::Outbound::Same => {
                return Ok(Pick {
                    ip: IpAddr::V6(ip),
                    out_ok: Some(true),
                    note: None,
                })
            }
            addr::Outbound::Translated(seen) => {
                return Ok(Pick {
                    ip: IpAddr::V6(seen),
                    out_ok: Some(true),
                    note: Some(format!(
                        "{ip} is seen outside as {seen} (prefix translation upstream); publishing {seen}"
                    )),
                })
            }
            addr::Outbound::Unreachable(e) => errs.push(format!("{ip}: {e}")),
        }
    }
    Err(format!(
        "no candidate reaches the internet: {}",
        errs.join("; ")
    ))
}

/// What happened to one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Unchanged,
    Updated,
    Created,
}

impl Outcome {
    /// The word used in the log and the console result.
    fn name(&self) -> &'static str {
        match self {
            Outcome::Unchanged => "unchanged",
            Outcome::Updated => "updated",
            Outcome::Created => "created",
        }
    }
}

/// Makes one domain point at `value`. With several records of the same name
/// only the first is changed (and a warning returned).
pub async fn sync_domain(
    p: &dyn provider::Provider,
    rr: &str,
    zone: &str,
    rtype: &str,
    value: &str,
    ttl: i64,
) -> ResultType<(Outcome, Option<String>, Option<String>)> {
    let recs = p.get(zone, rr, rtype).await?;
    let warn = (recs.len() > 1).then(|| {
        format!(
            "{} {rtype} records named {rr}.{zone}; only the first is changed",
            recs.len()
        )
    });
    match recs.first() {
        None => {
            p.create(zone, rr, rtype, value, ttl).await?;
            Ok((Outcome::Created, None, warn))
        }
        Some(r) if r.value == value => Ok((Outcome::Unchanged, Some(r.value.clone()), warn)),
        Some(r) => {
            p.update(zone, rr, rtype, r, value, ttl).await?;
            Ok((Outcome::Updated, Some(r.value.clone()), warn))
        }
    }
}

/// Points every domain of `fam` at `ip`. Returns per-domain results and
/// whether all succeeded.
async fn sync_all(
    p: &dyn provider::Provider,
    c: &Config,
    fam: &Family,
    ip: &str,
    rtype: &str,
    family: u8,
) -> (Vec<Value>, bool, bool) {
    let mut zones: Option<Vec<String>> = None;
    let mut zones_err: Option<String> = None;
    let mut out = vec![];
    let (mut ok, mut wrote) = (true, false);
    for line in &fam.domains {
        let d = match parse_domain(line) {
            Ok(d) => d,
            Err(e) => {
                ok = false;
                out.push(json!({"domain": line, "status": "error", "msg": e}));
                continue;
            }
        };
        if matches!(d, Domain::Auto(_)) && zones.is_none() {
            match p.zones().await {
                Ok(z) => zones = Some(z),
                Err(e) => {
                    zones = Some(vec![]);
                    zones_err = Some(format!(
                        "listing the account's zones failed: {}",
                        provider::scrub(&e.to_string(), &c.access_id)
                    ));
                }
            }
        }
        let (rr, zone) = match resolve_domain(&d, zones.as_deref().unwrap_or(&[])) {
            Ok(x) => x,
            Err(e) => {
                ok = false;
                // A failed zone listing explains the miss better than "no zone matches".
                let msg = match (&d, &zones_err) {
                    (Domain::Auto(_), Some(z)) => z.clone(),
                    _ => e,
                };
                out.push(json!({"domain": line, "status": "error", "msg": msg}));
                continue;
            }
        };
        match sync_domain(p, &rr, &zone, rtype, ip, c.ttl).await {
            Ok((o, old, warn)) => {
                if let Some(w) = warn {
                    log_line(&c.name, family, "warn", &w);
                }
                if o != Outcome::Unchanged {
                    wrote = true;
                    log_line(
                        &c.name,
                        family,
                        "info",
                        &format!(
                            "{line}: {} {} -> {ip}",
                            o.name(),
                            old.as_deref().unwrap_or("(none)")
                        ),
                    );
                }
                out.push(json!({"domain": line, "status": o.name(), "dns": ip}));
            }
            Err(e) => {
                ok = false;
                let msg = provider::scrub(&e.to_string(), &c.access_id);
                log_line(&c.name, family, "error", &format!("{line}: {msg}"));
                out.push(json!({"domain": line, "status": "error", "msg": msg}));
            }
        }
    }
    (out, ok, wrote)
}

/// The provider client for `c`, with its secret read from `qrd_secret`;
/// an error when no secret was saved.
pub async fn provider_for(
    db: &Database,
    c: &Config,
) -> Result<Box<dyn provider::Provider>, String> {
    let secret = crate::secret::get(db, &c.secret_kind())
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no secret set".to_owned())?;
    provider::build(&c.provider, &c.access_id, &secret).map_err(|e| e.to_string())
}

/// One check of one family. Updates `s`; returns an alarm to raise, if any.
async fn check_family(
    db: &Database,
    c: &Config,
    family: u8,
    s: &mut State,
) -> Option<(i64, Value, String)> {
    let fam = c.family(family);
    let now = qrd::now_ms();
    s.last_check = Some(now);
    let pick = pick_address(fam, family).await;
    let mut domains_failed = false;
    let result: Result<(String, Vec<Value>, bool), String> = match pick {
        Err(e) => Err(e),
        Ok(p) => {
            s.out_ok = p.out_ok;
            if let Some(n) = &p.note {
                log_line(&c.name, family, "warn", n);
            }
            let ip = p.ip.to_string();
            // Inbound check (§4.4, step three): the cluster peer connects to
            // the address from outside. Again when the address changed, when
            // it was never checked, and every 10th check after a failure.
            let port = crate::cluster::net::probe_port();
            let changed = s.last_ip.as_deref() != Some(ip.as_str());
            let due = changed
                || s.in_ok.is_none()
                || (s.in_ok == Some(false) && s.since_compare % 10 == 0);
            if crate::cluster::enabled() && port > 0 && due {
                let before = s.in_ok;
                if changed {
                    s.in_ok = None;
                }
                if let Some(ok) = crate::cluster::probe_inbound(p.ip, port).await {
                    s.in_ok = Some(ok);
                    if !ok && before != Some(false) {
                        log_line(
                            &c.name,
                            family,
                            "warn",
                            &format!("the cluster peer cannot connect to {ip}:{port}; the firewall may not let it in"),
                        );
                    }
                }
            }
            if !needs_sync(s, &ip, c.compare_every) {
                s.since_compare += 1;
                s.next_try = None;
                return None;
            }
            match provider_for(db, c).await {
                Err(e) => Err(e),
                Ok(pv) => {
                    let rtype = if family == 6 { "AAAA" } else { "A" };
                    let (doms, ok, wrote) = sync_all(pv.as_ref(), c, fam, &ip, rtype, family).await;
                    if ok {
                        Ok((ip, doms, wrote))
                    } else {
                        let bad: Vec<String> = doms
                            .iter()
                            .filter(|d| d["status"] == "error")
                            .map(|d| {
                                format!(
                                    "{}: {}",
                                    d["domain"].as_str().unwrap_or(""),
                                    d["msg"].as_str().unwrap_or("")
                                )
                            })
                            .collect();
                        s.last_result =
                            Some(json!({"ok": false, "msg": "", "domains": doms}).to_string());
                        domains_failed = true;
                        Err(bad.join("; "))
                    }
                }
            }
        }
    };
    match result {
        Ok((ip, doms, wrote)) => {
            let recovered = s.fail_count >= FAIL_ALARM_AT;
            let changed_ip = s.last_ip.as_deref() != Some(ip.as_str());
            s.fail_count = 0;
            s.since_compare = 0;
            s.next_try = None;
            s.last_ip = Some(ip.clone());
            if wrote {
                s.last_update = Some(now);
            }
            s.last_result = Some(json!({"ok": true, "msg": "", "domains": doms}).to_string());
            if changed_ip && !wrote {
                log_line(
                    &c.name,
                    family,
                    "info",
                    &format!("address {ip}; DNS already up to date"),
                );
            }
            if wrote || recovered {
                let names: Vec<String> = c.family(family).domains.clone();
                let text = if wrote {
                    format!(
                        "【QRDesk】DDNS 已更新：{} → {ip}（配置 {}）",
                        names.join("、"),
                        c.name
                    )
                } else {
                    format!(
                        "【QRDesk】DDNS 已恢复：{}（配置 {}）",
                        names.join("、"),
                        c.name
                    )
                };
                return Some((
                    ALARM_DDNS_UPDATED,
                    json!({"config": c.name, "family": family, "ip": ip, "domains": names, "recovered": recovered && !wrote}),
                    text,
                ));
            }
            None
        }
        Err(e) => {
            s.fail_count += 1;
            s.next_try = Some(now + backoff_s(s.fail_count) * 1000);
            let msg = provider::scrub(&e, &c.access_id);
            if !domains_failed {
                s.last_result = Some(json!({"ok": false, "msg": msg, "domains": []}).to_string());
            }
            log_line(
                &c.name,
                family,
                "error",
                &format!("failed ({}): {msg}", s.fail_count),
            );
            if s.fail_count == FAIL_ALARM_AT {
                return Some((
                    ALARM_DDNS_FAILED,
                    json!({"config": c.name, "family": family, "fails": s.fail_count, "error": msg}),
                    format!("【QRDesk】DDNS 连续 {FAIL_ALARM_AT} 次更新失败（配置 {}，IPv{family}）：{msg}", c.name),
                ));
            }
            None
        }
    }
}

/// Runs every due check; returns how long to sleep.
async fn run_due(st: &QrdState) -> ResultType<Duration> {
    let cfgs = load_all(&st.db).await?;
    let mut next_in = 300_000i64;
    for c in cfgs.iter().filter(|c| c.enabled) {
        for family in [4u8, 6] {
            if !c.family(family).active() {
                continue;
            }
            let mut s = load_state(&st.db, c.id, family).await?;
            let now = qrd::now_ms();
            let mut due = due_at(&s, c.interval_s);
            if now >= due {
                let alarm = check_family(&st.db, c, family, &mut s).await;
                store_state(&st.db, c.id, family, &s).await?;
                if let Some((typ, info, text)) = alarm {
                    qrd::record_server_alarm(
                        st,
                        typ,
                        info,
                        text,
                        format!("ddns|{}|{family}", c.name),
                    )
                    .await;
                }
                due = due_at(&s, c.interval_s);
            }
            next_in = next_in.min(due - qrd::now_ms());
        }
    }
    Ok(Duration::from_millis(next_in.clamp(1000, 300_000) as u64))
}

/// Starts the DDNS task.
pub fn spawn(st: QrdState) {
    tokio::spawn(async move {
        // Let the rest of start-up settle first.
        tokio::time::sleep(Duration::from_secs(5)).await;
        loop {
            let wait = match run_due(&st).await {
                Ok(w) => w,
                Err(e) => {
                    log::error!("ddns: {e}");
                    Duration::from_secs(60)
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = WAKE.notified() => {}
            }
        }
    });
}

// ------------------------------------------------------------------ test, report

/// Read-only test of a configuration: sign in, list zones, read every
/// domain's record. Writes nothing. Returns (all ok, lines).
pub async fn test(db: &Database, c: &Config) -> (bool, Vec<String>) {
    let mut lines = vec![];
    let p = match provider_for(db, c).await {
        Ok(p) => p,
        Err(e) => return (false, vec![format!("✗ {e}")]),
    };
    let zones = match p.zones().await {
        Ok(z) => {
            lines.push(format!(
                "✓ signed in; zones: {}",
                if z.is_empty() {
                    "(none)".to_owned()
                } else {
                    z.join(", ")
                }
            ));
            z
        }
        Err(e) => {
            return (
                false,
                vec![format!(
                    "✗ {}",
                    provider::scrub(&e.to_string(), &c.access_id)
                )],
            );
        }
    };
    let mut ok = true;
    for (family, rtype) in [(4u8, "A"), (6u8, "AAAA")] {
        let fam = c.family(family);
        if !fam.enable {
            continue;
        }
        for line in &fam.domains {
            let r = match parse_domain(line).and_then(|d| resolve_domain(&d, &zones)) {
                Ok((rr, zone)) => match p.get(&zone, &rr, rtype).await {
                    Ok(v) if v.is_empty() => {
                        format!("✓ {line} {rtype}: no record yet (will be created)")
                    }
                    Ok(v) => format!(
                        "✓ {line} {rtype}: {}",
                        v.iter()
                            .map(|r| r.value.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Err(e) => {
                        ok = false;
                        format!(
                            "✗ {line}: {}",
                            provider::scrub(&e.to_string(), &c.access_id)
                        )
                    }
                },
                Err(e) => {
                    ok = false;
                    format!("✗ {e}")
                }
            };
            lines.push(r);
        }
    }
    (ok, lines)
}

/// Remembers configurations that passed `test` recently (experimental
/// providers must pass one before they can be enabled).
pub mod tested {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const VALID: Duration = Duration::from_secs(1800);

    lazy_static::lazy_static! {
        static ref OK: Mutex<HashMap<(i64, String, String), Instant>> = Default::default();
    }

    /// Notes that configuration `id` passed a test with this provider and key.
    pub fn mark(id: i64, provider: &str, access_id: &str) {
        OK.lock().unwrap().insert(
            (id, provider.to_owned(), access_id.to_owned()),
            Instant::now(),
        );
    }

    /// Whether that test passed within the last 30 minutes (a changed provider
    /// or key id needs a new one).
    pub fn recent(id: i64, provider: &str, access_id: &str) -> bool {
        OK.lock()
            .unwrap()
            .get(&(id, provider.to_owned(), access_id.to_owned()))
            .is_some_and(|t| t.elapsed() < VALID)
    }
}

/// Interfaces and their addresses with labels, plus what "auto" would pick
/// per interface (no network traffic).
pub fn ifaces_report() -> Value {
    let v6 = addr::list_v6();
    let mut by_if: HashMap<String, Vec<Value>> = HashMap::new();
    for a in &v6 {
        by_if.entry(a.iface.clone()).or_default().push(json!({
            "ip": a.ip.to_string(), "prefix": a.prefix, "kind": a.kind().name(),
            "usable": a.kind().usable(),
            "preferred": if a.preferred == addr::FOREVER { Value::Null } else { json!(a.preferred) },
            "valid": if a.valid == addr::FOREVER { Value::Null } else { json!(a.valid) },
        }));
    }
    let mut auto = serde_json::Map::new();
    let mut ranked = serde_json::Map::new();
    for name in by_if.keys() {
        let c = addr::candidates(&v6, name);
        if let Some(first) = c.first() {
            auto.insert(name.clone(), json!(first.ip.to_string()));
        }
        ranked.insert(
            name.clone(),
            json!(c.iter().map(|a| a.ip.to_string()).collect::<Vec<_>>()),
        );
    }
    let v4: Vec<Value> = addr::list_v4()
        .into_iter()
        .map(|(n, ip)| json!({"iface": n, "ip": ip.to_string(), "public": addr::v4_public(ip)}))
        .collect();
    let mut names: Vec<&String> = by_if.keys().collect();
    names.sort();
    json!({
        "v6": names.iter().map(|n| json!({"iface": n, "addrs": by_if[*n]})).collect::<Vec<_>>(),
        "auto": auto,
        // Usable candidates per interface, best first ("" = any interface):
        // the order `@N` and the regex rule apply to.
        "ranked": ranked,
        "ranked_any": addr::candidates(&v6, "").iter().map(|a| a.ip.to_string()).collect::<Vec<_>>(),
        "auto_any": addr::candidates(&v6, "").first().map(|c| c.ip.to_string()),
        "v4": v4,
    })
}

/// Everything the console's DDNS page shows (no secrets: hints only).
pub async fn overview(db: &Database) -> ResultType<Value> {
    let mut items = vec![];
    for c in load_all(db).await? {
        let mut st = serde_json::Map::new();
        for f in [4u8, 6] {
            let s = load_state(db, c.id, f).await?;
            st.insert(
                format!("v{f}"),
                json!({
                    "last_ip": s.last_ip, "last_check": s.last_check, "last_update": s.last_update,
                    "result": s.last_result.and_then(|r| serde_json::from_str::<Value>(&r).ok()),
                    "fail_count": s.fail_count, "next_try": s.next_try,
                    "out_ok": s.out_ok, "in_ok": s.in_ok,
                }),
            );
        }
        let mut j = c.to_json();
        j["secret_hint"] = json!(crate::secret::hint_of(db, &c.secret_kind()).await?);
        j["state"] = Value::Object(st);
        items.push(j);
    }
    Ok(json!({
        "items": items,
        "providers": provider::KINDS.iter().map(|k| json!({"id": k.id, "name": k.name, "experimental": k.experimental})).collect::<Vec<_>>(),
        "ttls": TTLS,
        "default_urls": {"v4": addr::DEFAULT_V4_URLS, "v6": addr::DEFAULT_V6_URLS},
    }))
}

#[cfg(test)]
mod tests;
