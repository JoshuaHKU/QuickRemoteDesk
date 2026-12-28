//! The device API.
//!
//! Since legacy server 1.6.0 (before 1.0); current as of 1.0 b77.
//!
//! Everything here rides the account API: plain HTTP on `<port>-2` and, from
//! legacy 1.8.0, HTTPS on `QRD_TLS_PORT` (see listener.rs):
//!
//! * **Device endpoints** (`/api/heartbeat`, `/api/sysinfo`, `/api/audit/*`) are the
//!   ones the upstream client already calls. Requests carry an ed25519 signature
//!   made with the device's own key (the one it registered through `RegisterPk`),
//!   verified against `peer.pk`. Heartbeat answers are signed with the server key,
//!   which the client already holds as its `key` option -- that is what lets a
//!   heartbeat answer carry commands (disconnect, wake, blacklist) over plain HTTP
//!   without a man in the middle being able to forge them.
//! * **User endpoints** (`/api/qrd/*`) use the same bearer token as `/api/ab` and
//!   only ever touch devices bound to the caller's account.
//!
//! Device API: accounts, signed device requests, audit, notifications, wake.
//!
//! New tables are created with runtime queries rather than `sqlx::query!`, so the
//! compile-time database (`db_v2.sqlite3`, beside `Cargo.toml`) does not need them.
//!
//! legacy 1.8.0: device binding moves onto the signed heartbeat and `/api/qrd/bind`
//! instead of the token in the registration message; signed answers bind to the
//! request's nonce when it sends one (QRD2R); queued commands survive a restart
//! (`qrd_pending`); caps is signed.
//!
//! 设备 API：心跳、系统信息、访问审计、通知、唤醒与账号绑定。
//! 设备接口用设备自己注册过的密钥签名，服务器按 `peer.pk` 验证；回应再由
//! 服务器密钥签名，所以心跳里带的命令（断开、更新、唤醒）即使走明文 HTTP 也
//! 无法伪造。用户接口用 Bearer 令牌，只能操作绑定在自己账号下的设备。

use crate::api::{bearer, DEVICE_LIMIT, JSON_LIMIT};
use crate::database::{Binding, Database, TokenKind, TokenLookup, User};
use crate::listener::ClientIp;
use crate::peer::PeerMap;
use crate::ratelimit::Limits;
use axum::{
    body::Bytes,
    extract::{ContentLengthLimit, Extension, Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{log, tokio};
use ipnetwork::IpNetwork;
use serde_json::{json, Value};
use sodiumoxide::crypto::{hash::sha256, sign};
use sqlx::Row;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    ops::DerefMut,
    str::FromStr,
    sync::{Arc, RwLock as StdRwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Same freshness window the rendezvous server uses for "online".
pub(crate) const REG_TIMEOUT_MS: i64 = 30_000;
/// Accepted clock skew for signed device requests.
pub(crate) const MAX_SKEW_SECS: i64 = 300;
/// Pending commands not picked up within this time are dropped.
const PENDING_TTL: Duration = Duration::from_secs(120);
/// A wake task is reported as timed out after this long.
const WAKE_TIMEOUT_SECS: i64 = 180;
/// Same device, same event kind (and, for logins, same controller): one
/// notification per window.
const NOTIFY_MERGE: Duration = Duration::from_secs(10);
/// 3: legacy server 1.7.0 adds release distribution (`update` feature).
/// 4: legacy 1.8.0 -- signed caps, QRD2R (`sig2`), device-signed binding (`bind`),
/// rdv tokens (`rdv`), HTTPS listener (`tls`).
pub const API_LEVEL: i64 = 4;

// ------------------------------------------------------------------ state

/// Queued command: close one connection on the device. The payload is its number, or
/// `{conn, auth_id}` to close it only while that sign-in record is the number's latest.
pub const CMD_DISCONNECT: &str = "disconnect";
/// Queued command: send Wake-on-LAN packets for another device.
pub const CMD_WAKE: &str = "wake";
/// Queued command: install the offered client update.
pub const CMD_UPDATE: &str = "update";

/// Queue a command for the device's next heartbeat. Persisted (`qrd_pending`),
/// so a restart between queueing and pickup no longer loses it. `replace`
/// drops earlier commands of the same kind first (one outstanding update push
/// per device is enough).
pub(crate) async fn queue_cmd(
    state: &QrdState,
    id: &str,
    kind: &str,
    payload: &Value,
    replace: bool,
) -> hbb_common::ResultType<()> {
    queue_cmds(state, id, kind, std::slice::from_ref(payload), replace).await
}

/// [`queue_cmd`] for several of a kind, in one transaction: all of them or none.
pub(crate) async fn queue_cmds(
    state: &QrdState,
    id: &str,
    kind: &str,
    payloads: &[Value],
    replace: bool,
) -> hbb_common::ResultType<()> {
    if payloads.is_empty() {
        return Ok(());
    }
    let exp = now_secs() + PENDING_TTL.as_secs() as i64;
    let (id2, kind2) = (id.to_owned(), kind.to_owned());
    let bodies: Vec<String> = payloads.iter().map(Value::to_string).collect();
    state
        .db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if replace {
                    sqlx::query("delete from qrd_pending where device_id=? and kind=?")
                        .bind(&id2)
                        .bind(&kind2)
                        .execute(c.deref_mut())
                        .await?;
                }
                for body in &bodies {
                    sqlx::query(
                        "insert into qrd_pending(device_id, kind, payload, expires_at) values(?,?,?,?)",
                    )
                    .bind(&id2)
                    .bind(&kind2)
                    .bind(body)
                    .bind(exp)
                    .execute(c.deref_mut())
                    .await?;
                }
                Ok::<_, sqlx::Error>(())
            }
            .await;
            tx_end(&mut c, r).await
        })
        .await?;
    state.has_pending.lock().await.insert(id.to_owned());
    Ok(())
}

/// Commits on `Ok`, rolls back on `Err`, and passes the result through.
async fn tx_end<T>(
    c: &mut crate::database::DbConn,
    r: Result<T, sqlx::Error>,
) -> hbb_common::ResultType<T> {
    match r {
        Ok(v) => {
            sqlx::query("commit").execute(c.deref_mut()).await?;
            Ok(v)
        }
        Err(e) => {
            let _ = sqlx::query("rollback").execute(c.deref_mut()).await;
            Err(e.into())
        }
    }
}

/// Take (select + delete, one transaction) the live commands for a device.
/// Only devices in the in-memory `has_pending` set touch the table, so an idle
/// heartbeat costs no query.
async fn take_cmds(state: &QrdState, id: &str) -> Vec<(String, Value)> {
    if !state.has_pending.lock().await.contains(id) {
        return Vec::new();
    }
    let id2 = id.to_owned();
    let now = now_secs();
    let r = state
        .db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let rows = sqlx::query(
                    "select kind, payload from qrd_pending where device_id=? and expires_at>? order by id",
                )
                .bind(&id2)
                .bind(now)
                .fetch_all(c.deref_mut())
                .await?;
                sqlx::query("delete from qrd_pending where device_id=?")
                    .bind(&id2)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, sqlx::Error>(
                    rows.iter()
                        .map(|r| {
                            let k: String = r.try_get(0).unwrap_or_default();
                            let p: String = r.try_get(1).unwrap_or_default();
                            (k, serde_json::from_str(&p).unwrap_or(Value::Null))
                        })
                        .collect::<Vec<_>>(),
                )
            }
            .await;
            tx_end(&mut c, r).await
        })
        .await;
    match r {
        Ok(v) => {
            state.has_pending.lock().await.remove(id);
            v
        }
        Err(e) => {
            log::error!("qrd: reading queued commands for {id} failed: {e}");
            Vec::new()
        }
    }
}

/// Queue an update command for the device's next heartbeat (legacy 1.7.0).
pub(crate) async fn queue_update(
    state: &QrdState,
    id: &str,
    cmd: Value,
) -> hbb_common::ResultType<()> {
    queue_cmd(state, id, CMD_UPDATE, &cmd, true).await
}

/// Shared state of the device API (heartbeat, audit, binding, wake, notifications).
#[derive(Clone)]
pub struct QrdState {
    pub db: Database,
    pub(crate) pm: PeerMap,
    sk: Option<sign::SecretKey>,
    pub(crate) limits: Arc<Limits>,
    /// "http" or "https": which listener this copy serves (API inventory).
    pub(crate) scheme: &'static str,
    /// Devices that may have rows in `qrd_pending`.
    has_pending: Arc<tokio::sync::Mutex<HashSet<String>>>,
    pub(crate) notified: Arc<tokio::sync::Mutex<HashMap<String, Instant>>>,
    sysinfo_asked: Arc<tokio::sync::Mutex<HashSet<String>>>,
    /// Which connections devices say they have (doc 70 §8).
    pub(crate) live: Arc<crate::live::Live>,
    /// Whether this server is stuck (doc 72 §3).
    pub(crate) selfcheck: Arc<crate::selfcheck::SelfCheck>,
}

impl QrdState {
    /// S6b: the rendezvous peer cache (reloaded after mirrored changes).
    pub(crate) fn peer_map(&self) -> &PeerMap {
        &self.pm
    }

    /// Shared state of the device API: database, peer map, server signing key and rate limits.
    pub(crate) async fn new(
        db: Database,
        pm: PeerMap,
        sk: Option<sign::SecretKey>,
        limits: Arc<Limits>,
    ) -> Self {
        let pending: HashSet<String> = db
            .with_conn(|mut c| async move {
                Ok(
                    sqlx::query("select distinct device_id from qrd_pending where expires_at>?")
                        .bind(now_secs())
                        .fetch_all(c.deref_mut())
                        .await?
                        .iter()
                        .filter_map(|r| r.try_get::<String, _>(0).ok())
                        .collect(),
                )
            })
            .await
            .unwrap_or_default();
        let s = Self {
            db,
            pm,
            sk,
            limits,
            scheme: "http",
            has_pending: Arc::new(tokio::sync::Mutex::new(pending)),
            notified: Default::default(),
            sysinfo_asked: Default::default(),
            live: Default::default(),
            selfcheck: Default::default(),
        };
        let _ = PUSH_STATE.set(s.clone());
        s
    }

    /// A copy that records which listener (`http` / `https`) serves the requests.
    pub(crate) fn with_scheme(&self, scheme: &'static str) -> Self {
        let mut s = self.clone();
        s.scheme = scheme;
        s
    }

    /// The server's signing key (the cluster signs with it too).
    pub(crate) fn sk(&self) -> Option<&sign::SecretKey> {
        self.sk.as_ref()
    }

    /// Console health: whether the server runs with a signing key.
    pub(crate) fn has_key(&self) -> bool {
        self.sk.is_some()
    }

    /// b47: the server's public key in the clients' `key` form (base64), if
    /// it runs with one.
    pub(crate) fn public_key_b64(&self) -> Option<String> {
        self.sk
            .as_ref()
            .map(|sk| base64::encode(crate::tls_pinned::public_key(sk)))
    }

    /// Console device list: online now, and how long ago the device
    /// last registered, if it has since this process started.
    pub(crate) async fn last_reg(&self, id: &str) -> (bool, Option<Duration>) {
        match self.pm.get_in_memory(id).await {
            Some(p) => {
                let (t, addr) = {
                    let g = p.read().await;
                    (g.last_reg_time, g.socket_addr)
                };
                // A peer loaded from the table or looked up by someone else, but
                // not registered since start-up, has no address and only a
                // placeholder stamp; that is not a sighting.
                let registered = addr.port() != 0;
                (
                    registered && is_online(Some(t)),
                    registered.then(|| t.elapsed()),
                )
            }
            None => (false, None),
        }
    }
}

/// Kill switch: `QRD_HEARTBEAT=N` stops advertising the command channel, and the
/// client behaves as it would against a server without one.
fn heartbeat_enabled() -> bool {
    crate::common::get_arg_or("QRD_HEARTBEAT", "Y".to_owned()).to_uppercase() != "N"
}

pub(crate) fn now_secs() -> i64 {
    #[cfg(test)]
    if let Some(t) = test_clock::held() {
        return t;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// A clock that stands still for one test, so that a code and the check of it never fall on two
/// sides of a 30-second step by chance. Only for the thread of the test, where a handler runs that
/// the test awaits; the other tests and their time are not touched. SQLite's own `'now'` goes on:
/// a test that lets something expire sets a time long past. Not in the program itself.
///
/// 让一个测试里的时钟停住，这样动态码和对它的核对不会碰巧落在 30 秒边界的两侧。只影响该测试所在的线程，
/// 测试等待的处理函数也在这个线程上运行；其他测试的时间不受影响。SQLite
/// 自己的 `'now'` 照常走，所以测试要让某样东西过期时，写一个很早的时刻。正式程序里没有这一段。
#[cfg(test)]
pub(crate) mod test_clock {
    use std::{cell::Cell, marker::PhantomData};

    thread_local!(static HELD: Cell<Option<i64>> = const { Cell::new(None) });

    pub(super) fn held() -> Option<i64> {
        HELD.with(Cell::get)
    }

    /// The clock goes on when this is dropped, on the thread that stopped it.
    pub(crate) struct Held(PhantomData<*const ()>);

    /// Stops the clock at this second.
    pub(crate) fn hold() -> Held {
        set(super::now_secs());
        Held(PhantomData)
    }

    /// Puts the stopped clock at `t`.
    pub(crate) fn set(t: i64) {
        HELD.with(|h| h.set(Some(t)));
    }

    impl Drop for Held {
        fn drop(&mut self) {
            HELD.with(|h| h.set(None));
        }
    }
}

/// Wall-clock time in milliseconds since the Unix epoch (0 if the clock is
/// before it).
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

// ------------------------------------------------------------------ schema

/// The v1 baseline's QRDesk tables (see `Database::migrate`). Idempotent; runs
/// at startup.
///
/// Schema v3 replaced the baseline's global `idx_audit_*_nonce` unique
/// indexes with per-device `idx_audit_*_dev_nonce` ones. The old statements are
/// gone from here (they would come back on every start); step 3 drops the old
/// indexes from databases that have them.
pub async fn migrate(db: &Database) -> hbb_common::ResultType<()> {
    let stmts = [
        "create table if not exists audit_conn (
            id integer primary key autoincrement,
            device_id varchar(100) not null, conn_id integer, session_id text,
            action varchar(16) not null, peer_id varchar(100), peer_name text, ip varchar(64),
            conn_type integer, primary_auth integer, two_factor integer, same_account boolean,
            extra text, nonce varchar(64) not null,
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_audit_conn_dev_nonce on audit_conn(device_id, nonce)",
        "create index if not exists idx_audit_conn_dev on audit_conn(device_id, created_at)",
        "create table if not exists audit_file (
            id integer primary key autoincrement,
            device_id varchar(100) not null, conn_id integer, peer_id varchar(100),
            typ integer, path text, is_file boolean, info text, nonce varchar(64) not null,
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_audit_file_dev_nonce on audit_file(device_id, nonce)",
        "create index if not exists idx_audit_file_dev on audit_file(device_id, created_at)",
        "create table if not exists audit_alarm (
            id integer primary key autoincrement,
            device_id varchar(100) not null, conn_id integer, typ integer, info text,
            nonce varchar(64) not null,
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_audit_alarm_dev_nonce on audit_alarm(device_id, nonce)",
        "create index if not exists idx_audit_alarm_dev on audit_alarm(device_id, created_at)",
        "create table if not exists qrd_pending (
            id integer primary key autoincrement,
            device_id varchar(100) not null, kind varchar(16) not null, payload text not null,
            created_at datetime not null default(current_timestamp), expires_at integer not null)",
        "create index if not exists idx_qrd_pending_dev on qrd_pending(device_id)",
        "create table if not exists wake_task (
            task varchar(36) primary key not null, user_guid blob not null,
            target_id varchar(100) not null, proxies text not null, status varchar(16) not null,
            detail text, created_at datetime not null default(current_timestamp), done_at datetime)",
    ];
    let mut conn = db.conn().await?;
    for s in stmts {
        sqlx::query(s).execute(conn.deref_mut()).await?;
    }
    // Release tables. The pool may hold a single connection: release ours
    // first, or this waits for itself forever.
    drop(conn);
    crate::qrd_update::migrate(db).await?;
    Ok(())
}

/// Hourly: purge old records (`AUDIT_RETENTION_DAYS`, default 180), expired
/// tokens and stale queued commands. Every minute: the device -> account
/// map. Every 10 minutes: rate-limit tables.
pub fn spawn_maintenance(state: QrdState) {
    let db2 = state.db.clone();
    let limits = state.limits.clone();
    tokio::spawn(async move {
        loop {
            let days: i64 = crate::common::get_arg_or("AUDIT_RETENTION_DAYS", "180".to_owned())
                .parse()
                .unwrap_or(180)
                .max(1);
            match purge(&state.db, days).await {
                Ok(n) if n > 0 => log::info!("qrd: purged {n} audit rows older than {days} days"),
                Ok(_) => {}
                Err(e) => log::error!("qrd: purge failed: {e}"),
            }
            match state.db.purge_expired_tokens().await {
                Ok(n) if n > 0 => log::info!("qrd: purged {n} expired tokens"),
                Ok(_) => {}
                Err(e) => log::error!("qrd: token purge failed: {e}"),
            }
            if let Err(e) = crate::totp::purge(&state.db, now_secs()).await {
                log::error!("qrd: two-step purge failed: {e}");
            }
            if let Err(e) = crate::rekey::purge(&state.db, now_secs()).await {
                log::error!("qrd: purge of requests for new device keys failed: {e}");
            }
            crate::pathstat::purge(&state.db).await;
            refresh_device_users(&state.db).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    // The device -> account map feeds the punch-hole IP blacklist; keep it fresher
    // than the hourly purge.
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            refresh_device_users(&db2).await;
            crate::templimit::upkeep(&db2, now_secs()).await;
        }
    });
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            limits.prune();
            crate::templimit::prune();
            crate::pathstat::prune();
        }
    });
}

/// SIGUSR1 from the CLI: account, binding or release changes take effect now.
pub(crate) async fn refresh_now(state: &QrdState) {
    refresh_device_users(&state.db).await;
    crate::templimit::refresh(&state.db).await;
    crate::qrd_update::clear_caches();
    crate::admin::reload_allow(&state.db).await;
    crate::relays::reload(&state.db).await;
    crate::ddns::wake();
    crate::web::relay::recheck();
}

/// Set a device's account and refresh the in-memory map the punch-hole
/// blacklist reads, so a new binding applies immediately. Says what changed.
pub(crate) async fn apply_binding(
    db: &Database,
    id: &str,
    owner: Option<&[u8]>,
) -> hbb_common::ResultType<Binding> {
    let changed = db.set_peer_user(id, owner).await?;
    if changed != Binding::Same {
        refresh_device_users(db).await;
        crate::web::relay::recheck();
    }
    Ok(changed)
}

/// Days the TLS certificate has left as of the last daily check, -1 when
/// unknown. Reported in `/api/qrd/caps` (`cert_days`) for the client's
/// network page (11 #9).
pub(crate) static CERT_DAYS_LEFT: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(-1);

fn note_cert_days(r: &Result<i64, String>) {
    CERT_DAYS_LEFT.store(
        *r.as_ref().unwrap_or(&-1),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Records the TLS certificate's remaining days now, then checks every
/// certificate daily (first a minute after start; `certmgr::daily_check`):
/// alarm `cert_expiring` (typ 2001, device "") pushed to every enabled
/// admin's channels. Let's Encrypt no longer mails expiry reminders.
pub(crate) fn spawn_cert_check(state: QrdState, cert: std::path::PathBuf) {
    if cert.exists() {
        note_cert_days(&crate::listener::cert_days_left(&cert));
    }
    tokio::spawn(async move {
        // Give the listener a moment; the first check runs a minute after start.
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            // b51 (doc 34 §4.2): every certificate the console shows, one
            // alarm per certificate and threshold. The API pair is resolved
            // again each day (the console may have published a new one).
            let (c, k) = crate::listener::tls_paths();
            let c = if c.exists() { c } else { cert.clone() };
            crate::certrenew::sweep_pending();
            crate::certmgr::daily_check(&state, &c, &k).await;
            tokio::time::sleep(Duration::from_secs(86400)).await;
        }
    });
}

/// [`spawn_cert_check`] for the browser entrance's certificate alone.
pub(crate) fn spawn_web_cert_check(state: QrdState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            crate::certmgr::daily_check_web(&state).await;
            tokio::time::sleep(Duration::from_secs(86400)).await;
        }
    });
}

/// Server alarm: the TLS certificate expires soon.
pub const ALARM_TLS_EXPIRING: i64 = 2001;
/// Alarm types from this value up are recorded by the server only; the
/// device endpoint refuses them.
pub const ALARM_SERVER_MIN: i64 = 2000;

/// Web-console sign-in, server alarms (device "").
pub const ALARM_ADMIN_LOGIN_OK: i64 = 2002;
/// Web-console sign-in failed.
pub const ALARM_ADMIN_LOGIN_FAIL: i64 = 2003;
/// Web console: a change made from the console (who, what, target).
pub const ALARM_ADMIN_ACTION: i64 = 2004;
/// Browser controller (doc 63 §3.12): an account signed in.
pub const ALARM_WEB_LOGIN_OK: i64 = 2006;
/// Browser controller: a sign-in or binding attempt failed.
pub const ALARM_WEB_LOGIN_FAIL: i64 = 2007;
/// Doc 63 item 23: a device was added to an account. Recorded under the device
/// and pushed to that account.
pub const ALARM_DEVICE_BOUND: i64 = 2008;
/// An account turned two-step verification on.
pub const ALARM_TOTP_ON: i64 = 2009;
/// An admin issued a bind code for an account.
pub const ALARM_TOTP_BIND_CODE: i64 = 2024;
/// A browser session was started, refused or ended (doc 63 §3.11). A record:
/// the pushes come from the device's own report, marked as from a browser.
pub const ALARM_WEB_SESSION: i64 = 2025;
/// The data disk is nearly full (doc 63 item 26).
pub const ALARM_DISK_LOW: i64 = 2026;
/// Backups are set up, but there has been no new one for 50 hours, or as long as
/// `QRD_BACKUP_MAX_AGE_HOURS` says (`backupwatch`).
pub const ALARM_BACKUP_STOPPED: i64 = 2027;
/// The database does not answer, or does again (`selfcheck`).
pub const ALARM_SELF_STUCK: i64 = 2028;
/// Memory or open files over the line for five minutes (`selfcheck`, `load`).
pub const ALARM_RESOURCE_HIGH: i64 = 2029;
/// Doc 72 §6.4: a device that proved its key is asked for by another key, which waits for a release.
pub const ALARM_REKEY_ASKED: i64 = 2030;
/// Doc 72 §6.3: a device's key was replaced, signed for by the old one; the binding stays.
pub const ALARM_KEY_ROTATED: i64 = 2031;
/// Doc 72 §6.5: the backup server changed or deleted a proven device; the primary kept its own.
pub const ALARM_BACKUP_KEY: i64 = 2032;
/// Doc 83: an account's two-step verification was changed: turned off, the phone replaced or
/// reported lost, new recovery codes, unlocked, a setup link withdrawn.
pub const ALARM_TOTP_CHANGED: i64 = 2033;

/// Alarm types that are records, not something to act on (sign-ins that
/// succeeded, console changes): left out of the open-alarm counts and not
/// markable as handled. As an SQL list; mirrored by `UNHANDLEABLE` in app.js.
pub(crate) const RECORD_ONLY_SQL: &str = "2002, 2004, 2006, 2009, 2024, 2025, 2033";

/// A server alarm (device ""), recorded and pushed to every enabled
/// admin whose channels take alarms. `merge` keys the notification merge window.
pub(crate) async fn record_server_alarm(
    state: &QrdState,
    typ: i64,
    info: Value,
    text: String,
    merge: String,
) {
    record_account_alarm(state, typ, None, info, text, merge).await;
}

/// [`record_server_alarm`] about account `owner`, who is told too even when
/// not an admin.
///
/// 关于账号 `owner` 的 [`record_server_alarm`]；该账号即使不是管理员也会收到通知。
pub(crate) async fn record_account_alarm(
    state: &QrdState,
    typ: i64,
    owner: Option<Vec<u8>>,
    info: Value,
    text: String,
    merge: String,
) {
    if insert_server_alarm(state, typ, &info).await {
        push_alarm(state, typ, owner, info, text, merge).await;
    }
}

/// The pushing half of [`record_account_alarm`], for an alarm that must get out even when it
/// cannot be written down.
///
/// [`record_account_alarm`] 的通知部分，用于写不进数据库也必须发出去的告警。
pub(crate) async fn push_alarm(
    state: &QrdState,
    typ: i64,
    owner: Option<Vec<u8>>,
    info: Value,
    text: String,
    merge: String,
) {
    let admins: Vec<User> = state
        .db
        .list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.status == 1 && (u.is_admin || Some(&u.guid) == owner.as_ref()))
        .collect();
    for a in admins {
        let cfg = load_notify(&state.db, &a.guid).await;
        if !notify_on(&cfg, "on_alarm") {
            continue;
        }
        deliver(
            state,
            &a.guid,
            None,
            format!("server|alarm{typ}|{merge}|{}", a.name),
            "on_alarm",
            text.clone(),
            json!({"typ": typ, "info": info}),
        )
        .await;
    }
}

/// Record a server alarm (device "") without pushing it. False if the insert failed.
pub(crate) async fn insert_server_alarm(state: &QrdState, typ: i64, info: &Value) -> bool {
    let nonce = format!("server:{typ}:{}", crate::account::generate_token());
    let info_s = info.to_string();
    let r = state
        .db
        .with_conn(|mut c| async move {
            sqlx::query("insert into audit_alarm(device_id, conn_id, typ, info, nonce) values('', NULL, ?, ?, ?)")
                .bind(typ)
                .bind(&info_s)
                .bind(&nonce)
                .execute(c.deref_mut())
                .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::error!("qrd: recording server alarm {typ} failed: {e}");
        return false;
    }
    true
}

/// Server alarm 2001 for one certificate (doc 34 §4.2): once per
/// certificate, fingerprint and threshold, pushed to admins.
pub(crate) async fn record_cert_expiring(
    state: &QrdState,
    cert: &str,
    days_left: i64,
    threshold: i64,
    fp: &str,
    not_after: &str,
) {
    let info = json!({"days_left": days_left, "cert": cert, "fp": fp, "not_after": not_after, "threshold": threshold});
    let fp8: String = fp.chars().filter(|c| *c != ':').take(16).collect();
    let nonce = format!("cert_expiring:{cert}:{fp8}:{threshold}");
    let info_s = info.to_string();
    let fresh = state
        .db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "insert or ignore into audit_alarm(device_id, conn_id, typ, info, nonce) values('', NULL, ?, ?, ?)",
            )
            .bind(ALARM_TLS_EXPIRING)
            .bind(&info_s)
            .bind(&nonce)
            .execute(c.deref_mut())
            .await?
            .rows_affected()
                == 1)
        })
        .await
        .unwrap_or(false);
    if !fresh {
        return;
    }
    let what = match cert {
        "pinned" => "Key 绑定证书",
        "ca" => "私有 CA 根证书",
        "web" => "浏览器控制证书",
        _ => "账号接口（TLS）证书",
    };
    let text = if days_left < 0 {
        format!("【QRDesk】服务器{what}已过期，请尽快续签")
    } else {
        format!("【QRDesk】服务器{what}将在 {days_left} 天后到期，请续签")
    };
    let admins: Vec<User> = state
        .db
        .list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.is_admin && u.status == 1)
        .collect();
    for a in admins {
        let cfg = load_notify(&state.db, &a.guid).await;
        if !notify_on(&cfg, "on_alarm") {
            continue;
        }
        deliver(
            state,
            &a.guid,
            None,
            format!("server|alarm{ALARM_TLS_EXPIRING}|{cert}|{}", a.name),
            "on_alarm",
            text.clone(),
            json!({"typ": ALARM_TLS_EXPIRING, "info": info}),
        )
        .await;
    }
}

/// Delete access records (connections, files, alarms) older than `days`; returns the row count.
pub async fn purge(db: &Database, days: i64) -> hbb_common::ResultType<u64> {
    let cut = format!("-{days} days");
    let now = now_secs();
    db.with_conn(|mut c| async move {
        let mut n = 0;
        for t in ["audit_conn", "audit_file", "audit_alarm"] {
            n += sqlx::query(&format!(
                "delete from {t} where created_at < datetime('now', ?)"
            ))
            .bind(&cut)
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        }
        n += sqlx::query("delete from wake_task where created_at < datetime('now', '-30 days')")
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        // Not counted: queued commands nobody picked up are not records.
        sqlx::query("delete from qrd_pending where expires_at <= ?")
            .bind(now)
            .execute(c.deref_mut())
            .await?;
        Ok(n)
    })
    .await
}

// ------------------------------------------------------------------ signatures

/// Lower-case hex of `b`.
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The bytes a device signs for a request: `QRD1Q`, method, path, timestamp and body hash.
/// Must stay byte-identical to the client (`hbbs_http/qrd_api.rs`).
pub fn request_message(method: &str, path: &str, ts: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "QRD1Q\n{}\n{}\n{}\n{}",
        method,
        path,
        ts,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// Since 1.0 b35: the request message with the `X-Qrd-Nonce` inside the
/// signature (`X-Qrd-Sig2`), so a request cannot be replayed with the nonce
/// stripped or changed. Byte-identical to the client.
///
/// b35 起：把 `X-Qrd-Nonce` 也签进去，去掉或改换随机数后请求不能重放。必须与客户端逐字节一致。
pub fn request_message_v2(method: &str, path: &str, ts: &str, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "QRD2Q\n{}\n{}\n{}\n{}\n{}",
        method,
        path,
        ts,
        nonce,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// The bytes the server signs for an answer: `QRD1R`, path, timestamp and body hash.
pub fn response_message(path: &str, ts: &str, body: &[u8]) -> Vec<u8> {
    format!("QRD1R\n{}\n{}\n{}", path, ts, hex(&sha256::hash(body).0)).into_bytes()
}

/// legacy 1.8.0 (against downgrade by a man in the middle): the answer to a request that sent `X-Qrd-Nonce` is bound to
/// that request -- device id and nonce are signed with it, so an answer cannot
/// be replayed to another device or to a later request.
///
/// 带随机数的请求，其应答把设备 ID 和随机数一并签名，不能重放给别的设备或以后的请求（防中间人降
/// 级）。
pub fn response_message_v2(
    path: &str,
    ts: &str,
    device_id: &str,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    format!(
        "QRD2R\n{}\n{}\n{}\n{}\n{}",
        path,
        ts,
        device_id,
        nonce,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// `X-Qrd-Nonce`: exactly 32 lowercase hex characters (16 random bytes).
pub fn valid_nonce(n: &str) -> bool {
    n.len() == 32
        && n.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn header<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// A device whose request signature checked out.
pub(crate) struct Device {
    pub(crate) id: String,
    user: Option<Vec<u8>>,
    info: Value,
    /// The request's valid `X-Qrd-Nonce`, if any (QRD2R answer).
    pub(crate) nonce: Option<String>,
}

/// Whether `sig_b64` is a valid detached Ed25519 signature of `msg` by the
/// raw public key `pk`; any malformed input is simply `false`.
///
/// `sig_b64` 是否为 `pk` 对 `msg` 的有效 Ed25519 签名；格式不对一律为否。
fn verify_sig(pk: &[u8], sig_b64: &str, msg: &[u8]) -> bool {
    let Some(pk) = sign::PublicKey::from_slice(pk) else {
        return false;
    };
    let Ok(sig) = base64::decode(sig_b64) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, msg, &pk)
}

/// Check a device-signed request (headers `X-Qrd-Id`, `-Ts`, and `-Sig2`
/// with `-Nonce`, or the legacy `-Sig`): known device, fresh timestamp, valid
/// signature with its registered key, per-device rate limit, unused nonce.
/// With `X-Qrd-Sig2` the QRD2Q signature counts (the legacy `X-Qrd-Sig` is
/// then not needed) and its nonce must be unused; without it the QRD1Q one
/// does, unless `QRD_SIG_NONCE` (the default) requires a nonce.
///
/// Order: signature, then the per-device limit, then the nonce cache -- a
/// request refused by the limit never takes a slot in the cache.
///
/// 校验设备签名请求：设备已注册、时间新鲜、签名正确、未超限速、随机数没用过。
/// 顺序不能换：先验签再计限速，最后才占用随机数缓存，被拒的请求因此
/// 既耗不掉别人的额度，也占不满缓存。
pub(crate) async fn verify_device(
    state: &QrdState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Device, (StatusCode, &'static str)> {
    let id = header(headers, "x-qrd-id");
    let ts = header(headers, "x-qrd-ts");
    let sig = header(headers, "x-qrd-sig");
    let sig2 = header(headers, "x-qrd-sig2");
    if id.is_empty() || ts.is_empty() || (sig.is_empty() && sig2.is_empty()) {
        return Err((StatusCode::UNAUTHORIZED, "unsigned"));
    }
    let Ok(t) = ts.parse::<i64>() else {
        return Err((StatusCode::UNAUTHORIZED, "bad ts"));
    };
    if (now_secs() - t).abs() > MAX_SKEW_SECS {
        return Err((StatusCode::UNAUTHORIZED, "stale"));
    }
    let row = match state.db.get_peer(id).await {
        Ok(Some(r)) => r,
        Ok(None) => return Err((StatusCode::UNAUTHORIZED, "unknown device")),
        // Doc 72 §1.5: whatever the fault, it does not make the device unknown; a 401 would have
        // every device register again.
        // 设计 72 §1.5：查库出错不等于没有这台设备；回 401 会让所有设备都来重新登记。
        Err(e) => {
            if !crate::database::is_busy(&e) {
                log::error!("qrd: looking up a device failed: {e}");
            }
            return Err((StatusCode::SERVICE_UNAVAILABLE, "server_busy"));
        }
    };
    let nonce = header(headers, "x-qrd-nonce");
    if !sig2.is_empty() {
        // QRD2Q: the nonce is signed, so it may be remembered against replay.
        if !valid_nonce(nonce) {
            return Err((StatusCode::UNAUTHORIZED, "bad nonce"));
        }
        if !verify_sig(
            &row.pk,
            sig2,
            &request_message_v2(method, path, ts, nonce, body),
        ) {
            log::warn!("qrd: bad signature from device {id} on {path}");
            return Err((StatusCode::UNAUTHORIZED, "bad signature"));
        }
    } else {
        if crate::switches::sig_nonce() {
            return Err((StatusCode::UNAUTHORIZED, "nonce required"));
        }
        if !verify_sig(&row.pk, sig, &request_message(method, path, ts, body)) {
            log::warn!("qrd: bad signature from device {id} on {path}");
            return Err((StatusCode::UNAUTHORIZED, "bad signature"));
        }
    }
    // Rate limit per device, after verification -- a forged id cannot spend someone
    // else's budget.
    if !state.limits.device.allow(&row.id) {
        log::warn!(
            "qrd: device {id} over {} signed requests/min ({path})",
            crate::ratelimit::DEVICE_PER_MIN
        );
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    if !sig2.is_empty() {
        match state
            .limits
            .device_nonce
            .try_first_use(&format!("{}\n{nonce}", row.id))
        {
            Some(true) => crate::cluster::note_nonce(
                crate::cluster::NonceKind::Device,
                &format!("{}\n{nonce}", row.id),
            ),
            Some(false) => {
                log::warn!("qrd: replayed request from device {id} on {path}");
                return Err((StatusCode::UNAUTHORIZED, "replay"));
            }
            None => {
                log::warn!("qrd: device nonce cache full; refusing {path} from {id}");
                return Err((StatusCode::SERVICE_UNAVAILABLE, "server_busy"));
            }
        }
    }
    note_api_origin(state, &row.id, header(headers, "host")).await;
    let nonce = Some(header(headers, "x-qrd-nonce"))
        .filter(|n| valid_nonce(n))
        .map(|n| n.to_owned());
    Ok(Device {
        id: row.id,
        user: row.user,
        info: serde_json::from_str(&row.info).unwrap_or(json!({})),
        nonce,
    })
}

lazy_static::lazy_static! {
    /// Last (scheme, Host) recorded per device, so only changes are written.
    static ref API_ORIGIN: std::sync::Mutex<HashMap<String, (String, String)>> = Default::default();
}

/// API inventory: which scheme and Host each device uses for the API, so
/// `doctor devices` can say which devices still talk plain HTTP or use an IP.
async fn note_api_origin(state: &QrdState, id: &str, host: &str) {
    let host: String = host.chars().take(255).collect();
    let cur = (state.scheme.to_owned(), host.clone());
    {
        let mut m = API_ORIGIN.lock().unwrap_or_else(|e| e.into_inner());
        if m.get(id) == Some(&cur) {
            return;
        }
        m.insert(id.to_owned(), cur);
    }
    let (id2, scheme) = (id.to_owned(), state.scheme);
    let r = state
        .db
        .with_conn(|mut c| async move {
            sqlx::query(
                "insert into qrd_update_status(device_id, scheme, host, api_at) values(?,?,?,current_timestamp)
                 on conflict(device_id) do update set scheme=excluded.scheme, host=excluded.host, api_at=excluded.api_at",
            )
            .bind(&id2)
            .bind(scheme)
            .bind(&host)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::warn!("qrd: recording API origin of {id} failed: {e}");
        API_ORIGIN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }
}

/// Body plus `X-Qrd-Ts` / `X-Qrd-Sig`. Unsigned when the server runs keyless,
/// in which case the client ignores any commands in it. With a device that sent
/// a valid nonce the signature is QRD2R and `X-Qrd-Sig-V: 2` is set; without
/// one it is QRD1R, which is what legacy 1.7 clients verify.
///
/// 应答体加签名头。服务端没有密钥时不签，客户端会忽略其中的命令；设备带了有效随机数时用 QRD2R，
/// 否则 QRD1R。
pub(crate) fn signed(state: &QrdState, path: &str, body: String, dev: Option<&Device>) -> Response {
    let mut resp = (StatusCode::OK, body.clone()).into_response();
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    if let Some(sk) = &state.sk {
        let ts = now_secs().to_string();
        let v2 = dev.and_then(|d| d.nonce.as_deref().map(|n| (d.id.as_str(), n)));
        let msg = match v2 {
            Some((id, nonce)) => response_message_v2(path, &ts, id, nonce, body.as_bytes()),
            None => response_message(path, &ts, body.as_bytes()),
        };
        let sig = sign::sign_detached(&msg, sk);
        if let (Ok(t), Ok(s)) = (
            HeaderValue::from_str(&ts),
            HeaderValue::from_str(&base64::encode(sig.to_bytes())),
        ) {
            resp.headers_mut().insert("x-qrd-ts", t);
            resp.headers_mut().insert("x-qrd-sig", s);
            if v2.is_some() {
                resp.headers_mut()
                    .insert("x-qrd-sig-v", HeaderValue::from_static("2"));
            }
        }
    }
    resp
}

/// JSON error answer `{"error": msg}` with `code`.
pub(crate) fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

/// Bearer user for the `/api/qrd/*` user endpoints (see `api::bearer`).
pub(crate) async fn user_from(
    state: &QrdState,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<User, Response> {
    bearer(&state.db, &state.limits, headers, ip).await
}

/// The device row, if the caller may act on it (bound to them, or they are admin).
///
/// 只有设备绑定的账号本人或管理员能操作这台设备；查不到和无权都返回 `None`。
pub(crate) async fn owned_peer(
    state: &QrdState,
    user: &User,
    id: &str,
) -> Option<crate::database::Peer> {
    let p = state.db.get_peer(id).await.ok().flatten()?;
    if user.is_admin || p.user.as_deref() == Some(user.guid.as_slice()) {
        Some(p)
    } else {
        None
    }
}

/// Whether a registration at `last` is within `REG_TIMEOUT_MS` of now.
fn is_online(last: Option<Instant>) -> bool {
    last.map(|t| (t.elapsed().as_millis() as i64) < REG_TIMEOUT_MS)
        .unwrap_or(false)
}

/// Whether the device registered with the rendezvous server recently enough to count as online.
pub(crate) async fn online(state: &QrdState, id: &str) -> bool {
    is_online(last_reg_time(state, id).await)
}

/// When the device last registered; `None` when it is not in memory.
async fn last_reg_time(state: &QrdState, id: &str) -> Option<Instant> {
    match state.pm.get_in_memory(id).await {
        Some(p) => Some(p.read().await.last_reg_time),
        None => None,
    }
}

/// Whether a registration `since` ago is certainly later than a wake task created `age` seconds
/// ago. Only such a one shows that the device woke up: one that fell asleep just before still
/// counts as online for a while (doc 70 §3). `age` comes from whole seconds, hence the second of
/// margin; the next registration follows within seconds anyway.
///
/// `since` 之前的注册，是否肯定晚于 `age` 秒前建立的唤醒任务。只有这样才说明设备醒了：刚睡着的设备
/// 还会有一阵算在线（文档 70 §3）。`age` 只精确到秒，所以留一秒余量，反正几秒内会再注册。
fn woke_after(since: Duration, age: i64) -> bool {
    since.as_secs_f64() + 1.0 < age as f64
}

/// legacy 1.9.3: the most readable name the device row has: the name the device set
/// for itself, else its hostname, else empty.
pub(crate) fn display_name(info: &Value) -> String {
    for k in ["name", "hostname"] {
        if let Some(s) = info[k].as_str() {
            if !s.is_empty() {
                return s.to_owned();
            }
        }
    }
    String::new()
}

/// legacy 1.9.3: a device name as stored and shown: control characters dropped,
/// surrounding whitespace trimmed, at most [`DEVICE_NAME_MAX`] characters. The
/// value comes from a signed request, but it is still shown to other users.
pub(crate) const DEVICE_NAME_MAX: usize = 32;
/// A device name as stored and shown: control characters removed, trimmed, at most
/// `DEVICE_NAME_MAX` characters.
pub(crate) fn clean_device_name(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    s.trim()
        .chars()
        .take(DEVICE_NAME_MAX)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// "Name（ID）" for messages, or just the ID when the device has no name.
fn device_label(id: &str, info: &Value) -> String {
    let n = display_name(info);
    if n.is_empty() {
        id.to_owned()
    } else {
        format!("{n}（{id}）")
    }
}

// ------------------------------------------------------------------ caps

/// Signed with QRD1R: a legacy 1.8 client accepts caps only with a valid
/// signature from the configured server key, so a man in the middle cannot
/// strip features to force a downgrade.
///
/// The relays and backup ID servers in it name this deployment's hosts to anybody
/// who asks. With `QRD_CAPS_PRIVATE=Y` they go only to a device bound to an account
/// (its signature, `verify_device`) or a signed-in user (Bearer token); everybody else
/// gets the rest, with `"partial": true`. Being registered is not enough: one
/// `RegisterPk` does that, with any key. The answer to a device with a nonce is QRD2R.
///
/// 用 QRD1R 签名：客户端只认配置的服务器密钥签过的能力表，中间人不能删减功能来迫使降级。
///
/// 其中的中继和备用 ID 服务器会把本部署的主机名告诉任何来访者。`QRD_CAPS_PRIVATE=Y` 时，只给
/// 已绑定账号的设备（凭设备签名）或已登录的用户（凭登录令牌）；其他人拿到其余部分，并带
/// `"partial": true`。只登记过不算：谁都能用自己的密钥发一个 `RegisterPk` 完成登记。
/// 对带随机数的设备用 QRD2R 应答。
pub async fn caps(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let mut dev = None;
    let known = if !crate::switches::caps_private() {
        true
    } else if !header(&headers, "x-qrd-id").is_empty() {
        dev = verify_device(&state, &headers, "GET", uri.path(), b"")
            .await
            .ok();
        dev.as_ref().is_some_and(|d| d.user.is_some())
    } else {
        crate::api::token_from_headers(&headers).is_some()
            && bearer(&state.db, &state.limits, &headers, ip).await.is_ok()
    };
    let mut f = vec![
        "audit",
        "wake",
        "notify",
        "blacklist",
        "sig2",
        "bind",
        "rdv",
        "p1",
        // One-time proofs naming the requesting device (rdvproof.rs).
        "p2",
    ];
    if heartbeat_enabled() {
        f.push("heartbeat");
    }
    if crate::qrd_update::enabled() {
        f.push("update");
    }
    // Doc 66 §3.2: a client sends nothing about its sessions unless asked here.
    if crate::switches::path_stats() {
        f.push("path_stats");
    }
    let tls_port = crate::listener::TLS_PORT.load(std::sync::atomic::Ordering::Relaxed);
    if tls_port != 0 {
        f.push("tls");
    }
    if crate::rendezvous_server::udp_punch_enabled() {
        f.push("udp");
    }
    if crate::rendezvous_server::ipv6_punch_enabled() {
        f.push("ipv6");
    }
    let mut body = json!({
        "server": "QRDeskServer",
        "version": crate::version::VERSION,
        "api": API_LEVEL,
        "features": f,
        "tls_port": tls_port,
    });
    // b45 (doc 17 §2.2): the relays a client may measure and be given.
    let relays = if known {
        crate::relays::caps()
    } else {
        Vec::new()
    };
    if !relays.is_empty() {
        body["relays"] = json!(relays);
    }
    // S6b (doc 17 §2.2, §3.3): backup ID servers, primary first on the
    // client side (the client's own configured server). The same list on
    // the backup (mirrored), so a client that reaches only the backup keeps it.
    let ids = if known {
        crate::cluster::idsrv::caps(&state.db).await
    } else {
        body["partial"] = json!(true);
        Vec::new()
    };
    if !ids.is_empty() {
        body["id_servers"] = json!(ids);
    }
    if crate::cluster::is_backup() {
        body["role"] = json!("backup");
    }
    let days = CERT_DAYS_LEFT.load(std::sync::atomic::Ordering::Relaxed);
    if tls_port != 0 && days >= 0 {
        body["cert_days"] = json!(days);
    }
    // b47 (doc 22): the key-bound certificate clients accept by server key,
    // with its fingerprint for people checking a browser warning.
    let fp = crate::tls_pinned::fingerprint();
    if tls_port != 0 && !fp.is_empty() {
        if let Some(a) = body["features"].as_array_mut() {
            a.push(json!("tls_pinned"));
        }
        body["tls_fp"] = json!(fp);
    }
    signed(&state, uri.path(), body.to_string(), dev.as_ref())
}

// ------------------------------------------------------------------ relay heartbeat

/// `POST /api/qrd/relay/hb` (b45, doc 17 §2.1): a registered relay reports
/// in with `Authorization: Bearer <registration token>`. HTTPS only (the
/// plain listener never routes it). Unknown tokens count against the
/// client IP like unknown account tokens and are recorded as alarm 2013 (at
/// most once per IP per 10 minutes).
///
/// 已登记的中继凭登记令牌报到，只走 HTTPS；未知令牌计入来源 IP 的限速并记告警 2013（每 IP 10 分
/// 钟最多一次）。
pub async fn relay_hb(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, 4096>,
) -> Response {
    let Some(token) = crate::api::token_from_headers(&headers) else {
        return err(StatusCode::UNAUTHORIZED, "Not authenticated");
    };
    let ip_key = crate::ratelimit::ip_key(ip);
    if !state.limits.bearer_fail.has_budget(&ip_key) {
        return crate::api::rate_limited();
    }
    let relay = match crate::relays::by_token(&state.db, &token).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            state.limits.bearer_fail.allow(&ip_key);
            if relay_token_alarm_due(&ip_key) {
                log::warn!("relay heartbeat from {ip} with an unknown token");
                insert_server_alarm(
                    &state,
                    crate::relays::ALARM_RELAY_TOKEN,
                    &json!({"ip": ip.to_string()}),
                )
                .await;
            }
            return err(StatusCode::UNAUTHORIZED, "Not authenticated");
        }
        Err(e) => return crate::api::db_error(&e),
    };
    if !relay.enabled {
        return err(StatusCode::FORBIDDEN, "relay disabled");
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let hb = match crate::relays::parse_hb(&v, ip, now_ms()) {
        Ok(h) => h,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let addr = crate::relays::record_hb(&state.db, &relay, hb).await;
    Json(json!({
        "ok": true,
        "name": relay.name,
        "addr": addr,
        "interval": crate::relays::HB_EVERY.as_secs(),
    }))
    .into_response()
}

/// Throttle for the unknown-relay-token alarm: `true` at most once per source
/// key per 10 minutes (and never while 10,000 keys are already tracked).
fn relay_token_alarm_due(ip_key: &str) -> bool {
    lazy_static::lazy_static! {
        static ref LAST: std::sync::Mutex<HashMap<String, Instant>> = Default::default();
    }
    let mut m = LAST.lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|_, t| t.elapsed() < Duration::from_secs(600));
    if m.contains_key(ip_key) || m.len() > 10_000 {
        return false;
    }
    m.insert(ip_key.to_owned(), Instant::now());
    true
}

// ------------------------------------------------------------------ sysinfo

/// Locally administered MACs (second-lowest bit of the first octet) are virtual
/// adapters, VPN taps and randomised Wi-Fi addresses -- useless for WOL.
pub fn usable_mac(mac: &str) -> bool {
    let hexs: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hexs.len() != 12 || hexs.chars().all(|c| c == '0') {
        return false;
    }
    u8::from_str_radix(&hexs[0..2], 16)
        .map(|b| b & 0x02 == 0)
        .unwrap_or(false)
}

/// `POST /api/sysinfo` (device-signed): store platform, version, NICs and device name.
pub async fn sysinfo(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nics: Vec<Value> = v["nics"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|n| usable_mac(n["mac"].as_str().unwrap_or("")))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let caps = v["qrd_caps"].clone();
    let wol_hint = v["wol_hint"].clone();
    let name = v["qrd_name"].as_str().map(clean_device_name);
    if let Err(e) = state
        .pm
        .set_qrd_info(&dev.id, nics, now_secs(), wol_hint, caps, name)
        .await
    {
        log::error!("qrd: store sysinfo for {} failed: {e}", dev.id);
    }
    state.sysinfo_asked.lock().await.remove(&dev.id);
    // The upstream client expects exactly this literal.
    (StatusCode::OK, "SYSINFO_UPDATED").into_response()
}

/// The upstream client asks this (with an empty body, so no device identity)
/// before re-uploading unchanged sysinfo. A constant keeps its skip logic working;
/// the heartbeat's `sysinfo: true` forces a re-upload when we lack the data.
pub async fn sysinfo_ver() -> &'static str {
    ""
}

// ------------------------------------------------------------------ heartbeat

/// `POST /api/heartbeat` (device-signed): mark the device alive, apply account binding
/// changes and hand back queued commands (update, disconnect, wake results).
pub async fn heartbeat(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    if !heartbeat_enabled() {
        return err(StatusCode::NOT_FOUND, "disabled");
    }
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));

    // b45 (doc 17 §2.3): the device's measured round trips to the relays.
    if v.get("relay_rtt").is_some() {
        crate::relays::set_device_rtt(&dev.id, crate::relays::parse_rtt(&v["relay_rtt"]));
    }
    // Whether the device takes browser sessions (doc 63 §3.6).
    crate::web::relay::note_capability(&dev.id, &v["qrd_web"]);
    // When it was started (doc 72 §7.6).
    crate::uptime::note(&dev.id, &v["boot"], &v["uptime"], now_secs());
    // The connections it has at this moment.
    let conns = crate::live::Report::parse(&v["conns"]);
    if let Some(r) = &conns {
        state.live.note(&dev.id, r);
    }

    // Results of wake commands this device ran as a proxy.
    // At most WAKE_RESULTS_MAX per heartbeat (each costs a database update).
    if let Some(rs) = v["wake_results"].as_array() {
        for r in rs.iter().take(WAKE_RESULTS_MAX) {
            let task = r["task"].as_str().unwrap_or("");
            let sent = r["sent"].as_i64().unwrap_or(0);
            let e = r["error"].as_str().unwrap_or("");
            let (status, detail) = if sent > 0 {
                ("sent", json!({"by": dev.id, "sent": sent}).to_string())
            } else {
                ("failed", json!({"by": dev.id, "error": e}).to_string())
            };
            match set_wake_status(&state.db, task, &dev.id, status, &detail, status == "sent").await
            {
                Ok(true) => log::info!(
                    "qrd: wake {} via {}: {status} {}",
                    log_safe(task, 64),
                    dev.id,
                    log_safe(&detail, 512)
                ),
                // Not one of the task's proxies, an unknown task, or one already settled.
                Ok(false) => log::info!(
                    "qrd: wake result for {} from {} ignored",
                    log_safe(task, 64),
                    dev.id
                ),
                Err(e) => log::warn!("qrd: wake result from {} not stored: {e}", dev.id),
            }
        }
    }

    // Binding rides the signed heartbeat (legacy 1.8 clients send `bind_seq`;
    // a client with a pending intent also sends `bind_action`).
    if let Some(seq) = v["bind_seq"].as_u64() {
        let action = match v["bind_action"].as_str() {
            None => Some(BindAction::Bind),
            Some("bind") => Some(BindAction::Bind),
            Some("unbind") => Some(BindAction::Unbind),
            Some(_) => None,
        };
        let token = v["account_token"].as_str().unwrap_or("");
        match action {
            Some(action) if seq_plausible(seq) => {
                match bind_with_seq(&state, &dev, seq, action, token, ip).await {
                    Ok(_) | Err(BindError::Stale) => {}
                    Err(BindError::Db(e)) => {
                        log::warn!("qrd: heartbeat binding of {} failed: {e}", dev.id)
                    }
                }
            }
            Some(_) => log::warn!(
                "qrd: {} sent an implausible bind_seq {seq}; ignored",
                dev.id
            ),
            None => log::warn!("qrd: {} sent an unknown bind_action; ignored", dev.id),
        }
    }

    let mut out = json!({});
    // Always tell the device what the server holds, so it can clear its
    // pending bind intent.
    out["bind_seq_stored"] = json!(stored_seq(&state.db, &dev.id).await);
    // Commands queued for this device.
    let mut disconnect = Vec::new();
    let mut wake = Vec::new();
    for (kind, cmd) in take_cmds(&state, &dev.id).await {
        match kind.as_str() {
            CMD_DISCONNECT => disconnect.push(cmd),
            CMD_WAKE => wake.push(cmd),
            CMD_UPDATE => out["update"] = cmd,
            _ => {}
        }
    }
    let disconnect = state
        .live
        .to_end(&state.db, &dev.id, conns.as_ref(), disconnect)
        .await;
    if !disconnect.is_empty() {
        out["disconnect"] = json!(disconnect);
    }
    if !wake.is_empty() {
        out["wake"] = json!(wake);
    }
    // Account blacklist, via upstream's strategy mechanism. `modified_at` is the
    // revision the client last applied.
    if let Some(guid) = &dev.user {
        let bl = load_blacklist(&state.db, guid).await;
        let rev = bl["rev"].as_i64().unwrap_or(0);
        out["modified_at"] = json!(rev);
        if v["modified_at"].as_i64().unwrap_or(-1) != rev {
            out["strategy"] = json!({"config_options": {
                "qrd-blacklist-ids": join(&bl["ids"]),
                "qrd-blacklist-ips": join(&bl["ips"]),
            }});
        }
    }
    // legacy 1.7.0: the client reports its build; tell it when a newer one is published.
    if let Some(hint) = crate::qrd_update::on_heartbeat(&state, &dev.id, &v["qrd_update"]).await {
        out["update_hint"] = hint;
    }
    // We have never stored this device's NICs: ask once per server run.
    if dev.info["nics_at"].as_i64().unwrap_or(0) == 0 {
        let mut asked = state.sysinfo_asked.lock().await;
        if asked.insert(dev.id.clone()) {
            out["sysinfo"] = json!(true);
        }
    }
    signed(&state, uri.path(), out.to_string(), Some(&dev))
}

// ------------------------------------------------------------------ binding

/// What a signed heartbeat asks for the device's account binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindAction {
    Bind,
    Unbind,
}

/// Why a bind request was not applied.
pub enum BindError {
    /// `seq` not above the stored maximum: a late or replayed request.
    Stale,
    Db(hbb_common::anyhow::Error),
}

/// What a bind request does to the device's account, given the token's state.
/// `None` = leave it; `Some(None)` = clear; `Some(Some(g))` = bind to `g`.
///
/// 绑定请求按令牌状态得出的结果：`None` 不变，`Some(None)` 解绑，`Some(Some(g))` 绑定到 `g`。
pub fn binding_outcome(
    action: BindAction,
    token_empty: bool,
    lookup: Option<&TokenLookup>,
) -> Option<Option<Vec<u8>>> {
    match action {
        BindAction::Unbind => Some(None),
        BindAction::Bind if token_empty => None,
        BindAction::Bind => match lookup {
            Some(TokenLookup::Valid(u)) => Some(Some(u.guid.clone())),
            // Expired: the device was signed in and has not refreshed; keeping
            // the binding also keeps a CLI `user bind` intact.
            Some(TokenLookup::Expired) => None,
            Some(TokenLookup::Invalid) | None => Some(None),
        },
    }
}

/// A bind seq may not run ahead of the clock by more than a day.
/// Without this one request carrying a huge seq would lock the device out of
/// every later bind.
pub const MAX_SEQ_AHEAD: u64 = 86400;

/// A bind sequence number is accepted only if it is not further in the future than `MAX_SEQ_AHEAD`.
///
/// 太超前的序号要拒绝，否则设备时钟错一次，之后的正常绑定都会被当成过期。
pub fn seq_plausible(seq: u64) -> bool {
    seq <= (now_secs().max(0) as u64).saturating_add(MAX_SEQ_AHEAD)
}

/// The stored maximum bind seq (0 when none).
pub(crate) async fn stored_seq(db: &Database, id: &str) -> i64 {
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("select bind_seq from qrd_update_status where device_id=?")
                .bind(id)
                .fetch_optional(c.deref_mut())
                .await?
                .and_then(|r| r.try_get::<Option<i64>, _>(0).ok().flatten())
                .unwrap_or(0),
        )
    })
    .await
    .unwrap_or(0)
}

/// Raise the device's stored `bind_seq` to `seq` if it is higher; false when
/// it is not (the request is stale). One statement, so two racing requests
/// cannot both win.
///
/// 用一条 SQL 完成比较和更新，两个并发请求不可能同时成功。
async fn advance_seq(db: &Database, id: &str, seq: u64) -> hbb_common::ResultType<bool> {
    // Callers check seq_plausible(); the clamp only keeps the cast lossless.
    let seq = seq.min(i64::MAX as u64) as i64;
    let id = id.to_owned();
    db.with_conn(|mut c| async move {
        sqlx::query("insert or ignore into qrd_update_status(device_id) values(?)")
            .bind(&id)
            .execute(c.deref_mut())
            .await?;
        Ok(sqlx::query(
            "update qrd_update_status set bind_seq=? where device_id=? and (bind_seq is null or bind_seq < ?)",
        )
        .bind(seq)
        .bind(&id)
        .bind(seq)
        .execute(c.deref_mut())
        .await?
        .rows_affected()
            == 1)
    })
    .await
}

/// Returns whether the device is bound afterwards.
async fn bind_with_seq(
    state: &QrdState,
    dev: &Device,
    seq: u64,
    action: BindAction,
    token: &str,
    ip: std::net::IpAddr,
) -> Result<bool, BindError> {
    if !advance_seq(&state.db, &dev.id, seq)
        .await
        .map_err(BindError::Db)?
    {
        return Err(BindError::Stale);
    }
    let lookup = if action == BindAction::Bind && !token.is_empty() {
        Some(
            state
                .db
                .lookup_token(token, &[TokenKind::Api])
                .await
                .map_err(BindError::Db)?,
        )
    } else {
        None
    };
    match binding_outcome(action, token.is_empty(), lookup.as_ref()) {
        None => Ok(dev.user.is_some()),
        Some(owner) => {
            // Not compared with `dev.user`, which was read before: `bind` and
            // the heartbeat arrive together after a sign-in.
            let changed = apply_binding(&state.db, &dev.id, owner.as_deref())
                .await
                .map_err(BindError::Db)?;
            if changed != Binding::Same {
                log::info!(
                    "qrd: {} {} (seq {seq})",
                    dev.id,
                    if owner.is_some() {
                        "bound to an account"
                    } else {
                        "unbound"
                    }
                );
                if let Some(owner) = owner.clone() {
                    let (st, id) = (state.clone(), dev.id.clone());
                    tokio::spawn(async move {
                        let ip = ip.to_string();
                        let n = note_device_bound(&st.db, &id, &owner, changed, None, &ip).await;
                        push(&st, n).await;
                    });
                }
            }
            Ok(owner.is_some())
        }
    }
}

/// A message about an account, and whom it goes to.
pub struct Notice {
    to: Vec<User>,
    /// Same key and account within the merge window: sent once.
    key: String,
    text: String,
    extra: Value,
}

/// Enabled accounts to tell about something concerning account `owner`: the
/// account itself and, with `admins`, every admin.
///
/// 与账号 `owner` 有关的事要通知哪些启用中的账号：账号本人，`admins` 为真时再加上所有管理员。
async fn recipients(db: &Database, owner: &[u8], admins: bool) -> Vec<User> {
    db.list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.status == 1 && (u.guid == owner || (admins && u.is_admin)))
        .collect()
}

/// Stores one alarm the server raises itself; `device` is "" for the server.
async fn insert_alarm(db: &Database, device: &str, typ: i64, info: &Value) {
    let nonce = format!("server:{typ}:{}", crate::account::generate_token());
    let nonce: String = nonce.chars().take(AUDIT_NONCE_MAX).collect();
    let info = info.to_string();
    let r = db
        .with_conn(|mut c| async move {
            sqlx::query("insert into audit_alarm(device_id, typ, info, nonce) values(?, ?, ?, ?)")
                .bind(device)
                .bind(typ)
                .bind(&info)
                .bind(&nonce)
                .execute(c.deref_mut())
                .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::error!("qrd: alarm {typ} not stored: {e}");
    }
}

/// Doc 63 item 23: device `id` joined account `owner` (`changed` is `New` or
/// `Again`). Records alarm 2008 under the device and returns the message: for a
/// new device to the account and the admins, for one that signed out and in
/// again to the account only, worded differently. `by` names the admin who bound
/// it, `from` the address (or tool) it came from. `skip_same_account` is about
/// connections and plays no part here. Call it only for the call that changed
/// the binding, so repeated heartbeats and devices bound before stay quiet.
///
/// 设备加入账号：在该设备名下记告警 2008，并返回要发的通知。新设备通知账号本人和管理员；
/// 退出后又登录同一账号的，只通知本人，文案也不同。`by` 是手工绑定的管理员，`from` 是来源。
/// “跳过同账号”只管连接，与此无关。只由真正改动了归属的那次调用。
pub async fn note_device_bound(
    db: &Database,
    id: &str,
    owner: &[u8],
    changed: Binding,
    by: Option<&str>,
    from: &str,
) -> Notice {
    let again = changed == Binding::Again;
    let info = match db.get_peer(id).await {
        Ok(Some(p)) => serde_json::from_str(&p.info).unwrap_or(Value::Null),
        _ => Value::Null,
    };
    let label = log_safe(&device_label(id, &info), 128);
    let to = recipients(db, owner, !again).await;
    let name = to
        .iter()
        .find(|u| u.guid == owner)
        .map(|u| log_safe(&u.name, 64))
        .unwrap_or_default();
    let mut info = json!({"user": name, "ip": from, "again": again});
    let mut text = if again {
        format!("【QRDesk】设备 {label} 重新登录账号 {name}，来自 {from}")
    } else {
        format!("【QRDesk】账号 {name} 新增设备 {label}，来自 {from}")
    };
    if let Some(by) = by {
        let by = log_safe(by, 64);
        text.push_str(&format!("（由管理员 {by} 绑定）"));
        info["by"] = json!(by);
    }
    insert_alarm(db, id, ALARM_DEVICE_BOUND, &info).await;
    Notice {
        to,
        key: format!("{id}|bound|{}", base64::encode(owner)),
        text,
        extra: json!({"device": id, "typ": ALARM_DEVICE_BOUND, "info": info}),
    }
}

/// Doc 63 §3.7: a bind code was issued for `user`. Records alarm 2024 (never the
/// code) and returns the message: to the account and, with `admins`, to every
/// admin (the console already tells them about its own writes).
///
/// 已给 `user` 签发绑定码：记 2024（不含绑定码本身），并返回通知。管理台的写操作本来就会通知
/// 管理员，所以只有命令行签发时才带 `admins`。
pub async fn note_bind_code(
    db: &Database,
    user: &User,
    by: &str,
    from: &str,
    admins: bool,
) -> Notice {
    let (name, by) = (log_safe(&user.name, 64), log_safe(by, 64));
    let info = json!({"user": name, "by": by, "ip": from});
    insert_alarm(db, "", ALARM_TOTP_BIND_CODE, &info).await;
    Notice {
        to: recipients(db, &user.guid, admins).await,
        key: format!("bindcode|{}", base64::encode(&user.guid)),
        text: format!(
            "【QRDesk】{by} 为账号 {name} 签发了两步验证绑定码，来自 {from}。如果不是你要求的，请立即改密码并联系管理员"
        ),
        extra: json!({"typ": ALARM_TOTP_BIND_CODE, "info": info}),
    }
}

/// Doc 83 §6: the two-step verification of `user` was changed by `by`. `what` is one of the words
/// below. Records alarm 2033 (2009 when it was turned on) and returns the message, to the
/// account and, with `admins`, to every admin. Nothing secret is in either.
///
/// `by` 改了账号 `user` 的两步验证，`what` 是下面几个词之一。记告警 2033（开启时为 2009），并返回要发的
/// 通知：发给本人，带 `admins` 时也发给所有管理员。两者都不含密钥或任何码。
pub async fn note_totp_change(
    db: &Database,
    user: &User,
    by: &str,
    from: &str,
    what: &str,
    admins: bool,
) -> Notice {
    let (name, by) = (log_safe(&user.name, 64), log_safe(by, 64));
    let words = match what {
        "on" => "开启了两步验证",
        "replaced" => "更换了两步验证的手机，旧手机已失效",
        "lost" => "作废了旧手机和旧恢复码；重新绑定之前不能登录管理台和浏览器控制",
        "off" => "关闭了两步验证",
        "recovery" => "换了一批恢复码，旧的已作废",
        "unlocked" => "解除了验证码的锁定",
        "cancelled" => "撤销了两步验证的绑定链接",
        "temp" => "签发了临时登录码（1 小时内可登录一次）",
        "temp_cancelled" => "撤销了临时登录码",
        _ => "修改了两步验证",
    };
    let typ = if what == "on" {
        ALARM_TOTP_ON
    } else {
        ALARM_TOTP_CHANGED
    };
    let info = json!({"user": name, "by": by, "ip": from, "what": what});
    insert_alarm(db, "", typ, &info).await;
    Notice {
        to: recipients(db, &user.guid, admins).await,
        key: format!("totp|{what}|{}", base64::encode(&user.guid)),
        text: format!(
            "【QRDesk】{by} 为账号 {name} {words}，来自 {from}。如果不是你要求的，请立即改密码并联系管理员"
        ),
        extra: json!({"typ": typ, "info": info}),
    }
}

/// Sends a notice from the running server. No per-device budget: a device must
/// not be able to use it up beforehand and join unseen.
///
/// 由服务进程发出通知。不计设备的通知额度：否则设备可以先把额度用完，再悄悄加入。
pub(crate) async fn push(state: &QrdState, n: Notice) {
    for u in &n.to {
        if !notify_on(&load_notify(&state.db, &u.guid).await, "on_alarm") {
            continue;
        }
        let key = format!("{}|{}", n.key, u.name);
        let (text, extra) = (n.text.clone(), n.extra.clone());
        deliver(state, &u.guid, None, key, "on_alarm", text, extra).await;
    }
}

/// Sends a notice from a command-line tool, which has no server state: every
/// channel at once, 20 seconds at most. Returns (sent, failed) channels.
///
/// 由命令行工具直接发出通知（没有服务进程的状态）：所有渠道同时发，最多等 20 秒。
pub async fn push_now(db: &Database, n: Notice) -> (usize, usize) {
    let mut channels = Vec::new();
    for u in &n.to {
        let cfg = load_notify(db, &u.guid).await;
        if notify_on(&cfg, "on_alarm") {
            channels.extend(cfg["channels"].as_array().cloned().unwrap_or_default());
        }
    }
    let send = channels.iter().map(|ch| async {
        let one = send_channel(ch, "on_alarm", &n.text, &n.extra);
        tokio::time::timeout(Duration::from_secs(20), one)
            .await
            .unwrap_or(false)
    });
    let ok = hbb_common::futures::future::join_all(send).await;
    let sent = ok.iter().filter(|x| **x).count();
    (sent, ok.len() - sent)
}

/// `POST /api/qrd/bind` (device-signed): `{"account_token", "action": "bind"|"unbind", "seq"}`.
/// Sent by a legacy 1.8 client right after sign-in / sign-out, so grouping follows
/// immediately instead of on the next heartbeat.
///
/// 绑定要同时满足：设备自己签名、账号令牌有效、序号比上次新。
/// 旧请求即使被截获重放，也改不了归属。
pub async fn bind(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let action = match v["action"].as_str() {
        Some("bind") => BindAction::Bind,
        Some("unbind") => BindAction::Unbind,
        _ => return err(StatusCode::BAD_REQUEST, "bad action"),
    };
    let Some(seq) = v["seq"].as_u64().filter(|s| seq_plausible(*s)) else {
        return err(StatusCode::BAD_REQUEST, "bad_seq");
    };
    let token = v["account_token"].as_str().unwrap_or("");
    match bind_with_seq(&state, &dev, seq, action, token, ip).await {
        Ok(bound) => {
            let stored = stored_seq(&state.db, &dev.id).await;
            signed(
                &state,
                uri.path(),
                json!({"ok": true, "bound": bound, "bind_seq_stored": stored}).to_string(),
                Some(&dev),
            )
        }
        Err(BindError::Stale) => {
            let stored = stored_seq(&state.db, &dev.id).await;
            // The current binding, read fresh: a newer intent (e.g. an unbind
            // carried by a heartbeat) may have won the race against this call.
            let bound = matches!(state.db.get_peer(&dev.id).await, Ok(Some(p)) if p.user.is_some());
            let mut r = signed(
                &state,
                uri.path(),
                json!({"error": "stale_seq", "bind_seq_stored": stored, "bound": bound})
                    .to_string(),
                Some(&dev),
            );
            *r.status_mut() = StatusCode::CONFLICT;
            r
        }
        Err(BindError::Db(e)) => crate::api::db_error(&e),
    }
}

/// The string items of a JSON array joined with commas ("" if not an array).
fn join(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------------ audit (device)

/// A JSON string (non-empty) or number as text; `None` for anything else.
fn s(v: &Value) -> Option<String> {
    match v {
        Value::String(x) if !x.is_empty() => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Wake results one heartbeat may report; the rest are ignored (a device
/// proxies only a few wakes at a time).
pub const WAKE_RESULTS_MAX: usize = 16;

/// Longest text a device may store in one audit field, in bytes.
pub const AUDIT_FIELD_MAX: usize = 4096;
/// Audit rows one device may add per UTC day, the three tables together.
pub const AUDIT_DAILY_CAP: i64 = 20_000;
/// Longest device-chosen record nonce (the column is varchar(64)).
const AUDIT_NONCE_MAX: usize = 64;

/// `s` (truncated to `AUDIT_FIELD_MAX` bytes).
fn s_clip(v: &Value) -> Option<String> {
    s(v).map(|x| clip(x, AUDIT_FIELD_MAX))
}

/// Cut `x` to at most `max` bytes, on a character boundary.
pub fn clip(mut x: String, max: usize) -> String {
    if x.len() > max {
        let mut i = max;
        while !x.is_char_boundary(i) {
            i -= 1;
        }
        x.truncate(i);
    }
    x
}

/// Device- or user-supplied text made safe for one log line: control
/// characters (newlines included) become spaces, and it is cut to `max` characters.
///
/// 外部传入的文字写日志前必须经过这里：去掉换行等控制字符，防止伪造日志行。
pub fn log_safe(x: &str, max: usize) -> String {
    let mut out: String = x
        .chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if x.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// Device-controlled text made safe for a terminal (CLI output): every
/// control character, ESC included, becomes a space. Nothing is cut.
pub fn cli_safe(x: &str) -> String {
    x.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// A record nonce a device may choose. Never one with `:` -- server
/// alarms (device "") use `kind:...` nonces, and a device must not be able to
/// pre-empt one (the unique index is also per device since schema v3).
///
/// 设备自选的记录随机数不得含 `:`——服务器告警用 `kind:...`，设备不能抢占。
pub fn valid_audit_nonce(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= AUDIT_NONCE_MAX
        && !n.contains(':')
        && !n.chars().any(|c| c.is_control())
}

/// Rows the device added to the three audit tables since 00:00 UTC.
async fn audit_rows_today(db: &Database, id: &str) -> hbb_common::ResultType<i64> {
    let id = id.to_owned();
    db.with_conn(|mut c| async move {
        let n: i64 = sqlx::query(
            "select (select count(*) from audit_conn where device_id=?1 and created_at >= date('now'))
                  + (select count(*) from audit_file where device_id=?1 and created_at >= date('now'))
                  + (select count(*) from audit_alarm where device_id=?1 and created_at >= date('now'))",
        )
        .bind(&id)
        .fetch_one(c.deref_mut())
        .await?
        .get(0);
        Ok(n)
    })
    .await
}

lazy_static::lazy_static! {
    /// Devices already warned about today's audit cap (id -> UTC date), so the
    /// log gets one line per device and day.
    static ref AUDIT_CAP_WARNED: std::sync::Mutex<HashMap<String, String>> = Default::default();
}

/// Checks shared by the device audit endpoints; on success, the record's nonce.
///
/// * a device bound to no account only heartbeats, uploads sysinfo and
///   updates -- its records would reach nobody, and free device ids would
///   otherwise be free disk space.
/// * at most `AUDIT_DAILY_CAP` rows per device and UTC day.
/// * a device-chosen nonce must pass `valid_audit_nonce`.
///
/// Refusals are 4xx, which the client does not retry.
///
/// 未绑定账号的设备不收审计记录：没人看得到，还会成为免费的磁盘空间。
/// 每台设备每天有条数上限；拒绝一律用 4xx，客户端不会重试。
async fn audit_admit(state: &QrdState, dev: &Device, v: &Value) -> Result<String, Response> {
    if dev.user.is_none() {
        return Err(err(StatusCode::FORBIDDEN, "unbound"));
    }
    let nonce = match s(&v["nonce"]) {
        Some(n) if valid_audit_nonce(&n) => n,
        Some(_) => return Err(err(StatusCode::BAD_REQUEST, "bad_nonce")),
        None => uuid::Uuid::new_v4().to_string(),
    };
    match audit_rows_today(&state.db, &dev.id).await {
        Ok(n) if n >= AUDIT_DAILY_CAP => {
            let day = chrono::Utc::now().format("%Y-%m-%d").to_string();
            let mut w = AUDIT_CAP_WARNED.lock().unwrap_or_else(|e| e.into_inner());
            if w.get(&dev.id) != Some(&day) {
                log::warn!(
                    "qrd: device {} reached {AUDIT_DAILY_CAP} audit records today; refusing more until 00:00 UTC",
                    dev.id
                );
                w.retain(|_, d| *d == day);
                w.insert(dev.id.clone(), day);
            }
            Err(err(StatusCode::TOO_MANY_REQUESTS, "audit_quota"))
        }
        Ok(_) => Ok(nonce),
        Err(e) if crate::database::is_busy(&e) => {
            Err(err(StatusCode::SERVICE_UNAVAILABLE, "server_busy"))
        }
        Err(e) => {
            log::error!("qrd: counting audit rows of {} failed: {e}", dev.id);
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, "db"))
        }
    }
}

/// `POST /api/audit/conn`: record a connection start / end reported by the controlled device.
pub async fn audit_conn(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nonce = match audit_admit(&state, &dev, &v).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    // Upstream sends three shapes: {action:new, ip}, {peer:[id,name], type, ...}
    // on successful auth, and {action:close}.
    let action = match v["action"].as_str() {
        Some(a) if !a.is_empty() => clip(a.to_owned(), 16),
        _ if v["peer"].is_array() => "auth".to_owned(),
        _ => "other".to_owned(),
    };
    let conn_id = v["conn_id"].as_i64();
    let session_id = s_clip(&v["session_id"]);
    let peer_id = s_clip(&v["peer"][0]);
    let peer_name = s_clip(&v["peer"][1]);
    // The report names the controller; this server knows its own sessions (doc 63 §3.7).
    let known = peer_id
        .as_deref()
        .and_then(|p| crate::web::relay::browser_session(&dev.id, p));
    let mut browser = known.is_some();
    // Both have to say so: the server's word on the kind is the page's, the type is the device's.
    let mut web_files = known == Some(crate::web::relay::Kind::Files) && v["type"] == 1;
    let mut ip = s_clip(&v["ip"]);
    let same_account = v["same_account"].as_bool().unwrap_or(false);
    let mut conn = match state.db.conn().await {
        Ok(c) => c,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "db"),
    };
    if ip.is_none() {
        // The auth and close records carry no IP; take it from this connection's
        // `new` record so the list and the notification can show it.
        ip = sqlx::query(
            "select ip from audit_conn where device_id=? and conn_id=? and action='new' order by id desc limit 1",
        )
        .bind(&dev.id)
        .bind(conn_id)
        .fetch_optional(conn.deref_mut())
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<Option<String>, _>("ip").ok().flatten());
    }
    // Only the auth record names the controller. The close record takes the mark from this
    // connection's latest one, and `new`, which came first, gets it below.
    if action == "close" {
        let last = sqlx::query_as::<_, (String, Option<i64>)>(
            "select source, conn_type from audit_conn where device_id=? and conn_id=? and action in ('new', 'auth')
             order by id desc limit 1",
        )
        .bind(&dev.id)
        .bind(conn_id)
        .fetch_optional(conn.deref_mut())
        .await
        .ok()
        .flatten();
        browser = last.as_ref().is_some_and(|(s, _)| s == "browser");
        web_files = browser && last.is_some_and(|(_, t)| t == Some(1));
    }
    let r = sqlx::query(
        "insert or ignore into audit_conn(device_id, conn_id, session_id, action, peer_id,
         peer_name, ip, conn_type, primary_auth, two_factor, same_account, extra, nonce, source)
         values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(&dev.id)
    .bind(conn_id)
    .bind(&session_id)
    .bind(&action)
    .bind(&peer_id)
    .bind(&peer_name)
    .bind(&ip)
    .bind(v["type"].as_i64())
    .bind(v["primary_auth"].as_i64())
    .bind(v["two_factor"].as_i64())
    .bind(same_account)
    .bind(s_clip(&v["conn_audit_ref"]))
    .bind(&nonce)
    .bind(if browser { "browser" } else { "" })
    .execute(conn.deref_mut())
    .await;
    let fresh = matches!(&r, Ok(x) if x.rows_affected() == 1);
    if let Err(e) = r {
        log::error!("qrd: audit_conn insert failed: {e}");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    }
    if fresh && browser && action == "auth" {
        // Connection numbers begin again when a device restarts, so an old `new` with this number
        // is another connection's: only a recent one is marked.
        let r = sqlx::query(
            "update audit_conn set source='browser' where id =
             (select max(id) from audit_conn where device_id=? and conn_id=? and action='new')
             and created_at >= datetime('now', '-1 hour')",
        )
        .bind(&dev.id)
        .bind(conn_id)
        .execute(conn.deref_mut())
        .await;
        if let Err(e) = r {
            log::warn!("qrd: marking a browser connection failed: {e}");
        }
    }
    drop(conn);
    if fresh {
        let ev = ConnEvent {
            action,
            peer_id,
            peer_name,
            ip,
            conn_type: v["type"].as_i64().unwrap_or(0),
            primary_auth: v["primary_auth"].as_i64(),
            same_account,
            conn_id,
            browser,
            web_files,
        };
        let st = state.clone();
        tokio::spawn(async move { notify_conn(st, dev, ev).await });
    }
    // Empty body: the client's audit poster treats anything else as a failure
    // and retries it (connection.rs::post_audit_async).
    (StatusCode::OK, "").into_response()
}

/// `POST /api/audit/file`: record a file transfer.
pub async fn audit_file(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let nonce = match audit_admit(&state, &dev, &v).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let info = s_clip(&v["info"]).unwrap_or_default();
    let r = match state.db.conn().await {
        Ok(mut c) => sqlx::query(
            "insert or ignore into audit_file(device_id, conn_id, peer_id, typ, path, is_file, info, nonce) values(?,?,?,?,?,?,?,?)",
        )
        .bind(&dev.id)
        .bind(v["conn_id"].as_i64())
        .bind(s_clip(&v["peer_id"]))
        .bind(v["type"].as_i64())
        .bind(s_clip(&v["path"]))
        .bind(v["is_file"].as_bool().unwrap_or(false))
        .bind(&info)
        .bind(&nonce)
        .execute(c.deref_mut())
        .await
        .map(|x| x.rows_affected() == 1),
        Err(e) => Err(sqlx::Error::Protocol(e.to_string())),
    };
    match r {
        Ok(true) => {
            let st = state.clone();
            let peer = s_clip(&v["peer_id"]).unwrap_or_default();
            let typ = v["type"].as_i64().unwrap_or(0);
            tokio::spawn(async move { notify_file(st, dev, peer, typ, info).await });
        }
        Ok(false) => {}
        Err(e) => {
            log::error!("qrd: audit_file insert failed: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
        }
    }
    // Empty body: the client's audit poster treats anything else as a failure
    // and retries it (connection.rs::post_audit_async).
    (StatusCode::OK, "").into_response()
}

/// `POST /api/audit/alarm`: record a security alarm and notify the account owner (except
/// info-only types such as 1005 permission change).
pub async fn audit_alarm(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let typ = v["typ"].as_i64().unwrap_or(-1);
    // 2000 and up are the server's own alarms (TLS expiry, console sign-in,
    // key change, ...): a device cannot raise them.
    if typ >= ALARM_SERVER_MIN {
        return err(StatusCode::BAD_REQUEST, "reserved alarm type");
    }
    let nonce = match audit_admit(&state, &dev, &v).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let info = s_clip(&v["info"]).unwrap_or_default();
    let r = match state.db.conn().await {
        Ok(mut c) => sqlx::query(
            "insert or ignore into audit_alarm(device_id, conn_id, typ, info, nonce) values(?,?,?,?,?)",
        )
        .bind(&dev.id)
        .bind(v["conn_id"].as_i64())
        .bind(typ)
        .bind(&info)
        .bind(&nonce)
        .execute(c.deref_mut())
        .await
        .map(|x| x.rows_affected() == 1),
        Err(e) => Err(sqlx::Error::Protocol(e.to_string())),
    };
    match r {
        Ok(true) => {
            let st = state.clone();
            tokio::spawn(async move { notify_alarm(st, dev, typ, info).await });
        }
        Ok(false) => {}
        Err(e) => {
            log::error!("qrd: audit_alarm insert failed: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
        }
    }
    // Empty body: the client's audit poster treats anything else as a failure
    // and retries it (connection.rs::post_audit_async).
    (StatusCode::OK, "").into_response()
}

// ------------------------------------------------------------------ notifications

struct ConnEvent {
    action: String,
    peer_id: Option<String>,
    peer_name: Option<String>,
    ip: Option<String>,
    conn_type: i64,
    primary_auth: Option<i64>,
    same_account: bool,
    conn_id: Option<i64>,
    browser: bool,
    /// The file connection beside a browser's screen session.
    web_files: bool,
}

/// Chinese name of an audit connection type for alarm/notification text
/// (0 and unknown values are remote desktop).
fn conn_type_name(t: i64) -> &'static str {
    match t {
        1 => "文件传输",
        2 => "端口转发",
        3 => "查看摄像头",
        4 => "远程终端",
        _ => "远程桌面",
    }
}

/// How a connection was authorised, as the (Chinese) label the audit views
/// and notifications show.
pub(crate) fn auth_name(primary: Option<i64>, same_account: bool) -> &'static str {
    if same_account {
        return "同账号免密";
    }
    // ConnAuditPrimaryAuth in the client (connection.rs): 1 click (approved on the
    // controlled side), 2 temporary password, 3 permanent password, 4 switch sides.
    // 0/absent covers paths upstream does not classify (e.g. a recent session).
    match primary {
        Some(1) => "被控端确认",
        Some(2) => "临时密码",
        Some(3) => "固定密码",
        Some(4) => "切换控制方向",
        _ => "已认证",
    }
}

/// Human-readable (Chinese) name of an alarm type, for notifications and the console.
pub fn alarm_name(typ: i64) -> &'static str {
    match typ {
        0 => "IP 白名单拒绝",
        1 => "密码错误超过 30 次",
        2 => "1 分钟内 6 次密码错误",
        6 => "同一 IPv6 前缀尝试过多",
        7 | 8 => "终端登录尝试受限",
        9 => "会话越权操作",
        10 => "ID 白名单拒绝",
        1001 => "安全重启",
        1002 => "远程断开",
        1003 => "黑名单拒绝",
        1004 => "安全重启认证失败或已锁定",
        ALARM_PERM_CHANGE => "权限变更",
        ALARM_REMOTE_LOGOUT => "远程退出登录",
        ALARM_AGENT => "AI 自动化操作",
        ALARM_POWER => "远程重启 / 关机",
        2001 => "服务器 TLS 证书即将到期",
        2002 => "网页管理台登录成功",
        2003 => "网页管理台登录失败",
        ALARM_ADMIN_ACTION => "网页管理台操作",
        ALARM_WEB_LOGIN_OK => "浏览器登录成功",
        ALARM_WEB_LOGIN_FAIL => "浏览器登录失败",
        ALARM_DEVICE_BOUND => "账号新增设备",
        ALARM_TOTP_ON => "账号已绑定两步验证",
        ALARM_TOTP_BIND_CODE => "已签发两步验证绑定码",
        ALARM_WEB_SESSION => "浏览器远程控制",
        ALARM_DISK_LOW => "服务器磁盘空间不足",
        ALARM_BACKUP_STOPPED => "服务器自动备份已停止",
        ALARM_SELF_STUCK => "服务器卡住或已恢复",
        ALARM_RESOURCE_HIGH => "服务器资源占用偏高",
        ALARM_REKEY_ASKED => "设备请求更换密钥，等待放行",
        ALARM_KEY_ROTATED => "设备密钥已更换（由旧密钥签名），账号绑定不变",
        ALARM_TOTP_CHANGED => "账号的两步验证有变更",
        ALARM_BACKUP_KEY => "拒绝了备用服务器对设备密钥的改动，已保留主服务器的记录",
        crate::ddns::ALARM_DDNS_FAILED => "DDNS 更新失败",
        crate::ddns::ALARM_DDNS_UPDATED => "DDNS 已更新",
        crate::relays::ALARM_RELAY_TOKEN => "中继报到令牌错误",
        crate::relays::ALARM_RELAY_FAILING => "中继 30 秒内连续连接失败",
        crate::cluster::ALARM_PEER_DOWN => "集群对端不可达或已恢复",
        crate::cluster::ALARM_REFUSED => "集群请求被拒绝",
        crate::cluster::ALARM_CONFLICT => "集群镜像：同一设备 ID 在两台服务器上是不同的安装",
        ALARM_PEERS_FULL => "设备数达到上限，新设备无法注册",
        ALARM_KEY_CHANGED => "设备公钥被更换，已解除账号绑定（如是重装，请在该设备上重新登录）",
        _ => "安全告警",
    }
}

/// An account's notification channels (JSON), or an empty object.
pub(crate) async fn load_notify(db: &Database, guid: &[u8]) -> Value {
    try_load_notify(db, guid).await.unwrap_or(json!({}))
}

/// The user's notification settings; a database error is kept apart from "none saved", so
/// that saving never overwrites settings that could not be read.
async fn try_load_notify(db: &Database, guid: &[u8]) -> hbb_common::ResultType<Value> {
    let raw = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query("select notify from user where guid=?")
                .bind(guid)
                .fetch_optional(c.deref_mut())
                .await?
                .and_then(|r| r.try_get::<Option<String>, _>("notify").ok().flatten()))
        })
        .await?;
    Ok(raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!({})))
}

/// The channels of every enabled admin who takes alarms, for alarms that must go out while the
/// database does not answer (`selfcheck`).
///
/// 所有接收告警的在用管理员的渠道，供数据库不应答时也要发出的告警使用（`selfcheck`）。
pub(crate) async fn admin_alarm_channels(db: &Database) -> hbb_common::ResultType<Vec<Value>> {
    let mut all = Vec::new();
    for u in db.list_users().await? {
        if !u.is_admin || u.status != 1 {
            continue;
        }
        let cfg = try_load_notify(db, &u.guid).await?;
        if notify_on(&cfg, "on_alarm") {
            all.extend(cfg["channels"].as_array().cloned().unwrap_or_default());
        }
    }
    Ok(all)
}

/// Whether notification setting `key` is on; unset keys take the defaults
/// (same-account connections stay quiet).
pub(crate) fn notify_on(cfg: &Value, key: &str) -> bool {
    let default = matches!(key, "on_auth" | "on_alarm" | "skip_same_account");
    cfg[key].as_bool().unwrap_or(default)
}

/// Pushes one notification to the account's channels, unless an identical one went out within the merge window
/// or (doc 46 S-08) `device` used up its notifications for this minute.
async fn deliver(
    state: &QrdState,
    guid: &[u8],
    device: Option<&str>,
    merge_key: String,
    event: &str,
    text: String,
    extra: Value,
) {
    let cfg = load_notify(&state.db, guid).await;
    let channels = cfg["channels"].as_array().cloned().unwrap_or_default();
    if channels.is_empty() {
        return;
    }
    {
        let mut m = state.notified.lock().await;
        m.retain(|_, t| t.elapsed() < NOTIFY_MERGE);
        if m.contains_key(&merge_key) {
            log::debug!("qrd: notification merged: {merge_key}");
            return;
        }
        m.insert(merge_key, Instant::now());
    }
    // After the merge window, so merged repeats do not use up the budget.
    if let Some(d) = device {
        if !crate::ratelimit::NOTIFY_PER_DEVICE.allow(d) {
            log::debug!(
                "qrd: notification dropped, over the per-device rate: {}",
                log_safe(d, 64)
            );
            return;
        }
    }
    for ch in channels {
        send_channel(&ch, event, &text, &extra).await;
    }
}

/// One channel, two retries. Never logs the URL: for WeCom and Bark the key is in it.
///
/// 发往一个通知渠道，失败重试两次。绝不把 URL 写进日志：企业微信和 Bark 的密钥就在里面。
pub(crate) async fn send_channel(ch: &Value, event: &str, text: &str, extra: &Value) -> bool {
    let kind = ch["kind"].as_str().unwrap_or("");
    let url = ch["url"].as_str().unwrap_or("");
    // legacy 1.8 (SSRF guard): checked again at send time (DNS may have changed since the
    // channel was saved); the request goes only to the addresses just checked.
    let checked = match crate::netguard::check(url).await {
        Ok(c) => c,
        Err(r) => {
            crate::netguard::log_refused(kind, &r);
            return false;
        }
    };
    let client = match crate::netguard::client_for(&checked) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("qrd: notify via {kind}: no client: {}", e.without_url());
            return false;
        }
    };
    let body = match kind {
        "wecom" => json!({"msgtype": "text", "text": {"content": text}}),
        "bark" => json!({"title": "QRDesk", "body": text, "group": "QRDesk"}),
        _ => json!({"source": "QRDesk", "event": event, "text": text, "data": extra}),
    };
    let secret = ch["secret"].as_str().filter(|_| kind == "webhook");
    post_notification(&client, checked.url.as_str(), kind, secret, &body).await
}

/// Up to three tries. A signed message keeps its id over them, so the receiver can drop
/// repeats; the signature covers the exact bytes sent.
async fn post_notification(
    client: &reqwest::Client,
    url: &str,
    kind: &str,
    secret: Option<&str>,
    body: &Value,
) -> bool {
    let bytes = match serde_json::to_vec(body) {
        Ok(b) => b,
        Err(e) => {
            log::error!("qrd: notify via {kind}: {e}");
            return false;
        }
    };
    let id = crate::webhook::new_message_id();
    for attempt in 0..3 {
        let mut req = client
            .post(url)
            .header("content-type", "application/json")
            .header(
                "user-agent",
                format!("QRDeskServer/{}", crate::version::VERSION),
            );
        if let Some(secret) = secret {
            let ts = chrono::Utc::now().timestamp();
            let Some(sig) = crate::webhook::sign(secret, &id, ts, &bytes) else {
                log::error!("qrd: notify via {kind}: the stored secret is unusable");
                return false;
            };
            req = req
                .header("webhook-id", &id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", sig);
        }
        match req.body(bytes.clone()).send().await {
            Ok(r) if r.status().is_success() => return true,
            Ok(r) => log::warn!(
                "qrd: notify via {kind} got HTTP {} (attempt {})",
                r.status(),
                attempt + 1
            ),
            Err(e) => log::warn!(
                "qrd: notify via {kind} failed (attempt {}): {}",
                attempt + 1,
                e.without_url()
            ),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    false
}

/// Notification for a connection event on a bound device, per the owner's settings.
async fn notify_conn(state: QrdState, dev: Device, ev: ConnEvent) {
    // Its screen session has been reported; the files are, by `notify_file`.
    if ev.web_files {
        return;
    }
    let Some(guid) = dev.user.clone() else { return };
    let cfg = load_notify(&state.db, &guid).await;
    let name = device_label(&dev.id, &dev.info);
    let who = match (&ev.peer_name, &ev.peer_id) {
        (Some(n), Some(i)) if !n.is_empty() => format!("{n}（{i}）"),
        (_, Some(i)) => i.clone(),
        _ => "未知设备".to_owned(),
    };
    let who = if ev.browser {
        format!("浏览器 {who}")
    } else {
        who
    };
    let from = ev
        .ip
        .clone()
        .map(|i| format!("从 {i} "))
        .unwrap_or_default();
    let (key, text) = match ev.action.as_str() {
        "auth" => {
            // The setting is about one's own devices. A browser session is always of the same
            // account, so it would silence every one of them, a stranger's with it.
            let own = ev.same_account && !ev.browser;
            if !notify_on(&cfg, "on_auth") || (own && notify_on(&cfg, "skip_same_account")) {
                return;
            }
            (
                "on_auth",
                format!(
                    "【QRDesk】{name} 被 {who} {from}远程连接：{}，{}",
                    conn_type_name(ev.conn_type),
                    auth_name(ev.primary_auth, ev.same_account)
                ),
            )
        }
        "close" => {
            if !notify_on(&cfg, "on_close") {
                return;
            }
            let mins = session_minutes(&state.db, &dev.id, ev.conn_id).await;
            (
                "on_close",
                format!(
                    "【QRDesk】{name} 的远程会话已结束{}",
                    mins.map(|m| format!("，时长 {m} 分钟")).unwrap_or_default()
                ),
            )
        }
        _ => return,
    };
    let extra = json!({"device": dev.id, "peer_id": ev.peer_id, "ip": ev.ip, "type": ev.conn_type});
    // Merge per controller: a reconnect storm from one peer is one message, but a
    // second, different controller within the window must still be reported.
    let merge = format!(
        "{}|{key}|{}",
        dev.id,
        ev.peer_id.clone().unwrap_or_default()
    );
    deliver(&state, &guid, Some(&dev.id), merge, key, text, extra).await;
}

/// Minutes since the connection's first audit event, if known.
async fn session_minutes(db: &Database, device: &str, conn_id: Option<i64>) -> Option<i64> {
    db.with_conn(|mut c| async move {
        let r = sqlx::query(
            "select cast((julianday('now') - julianday(min(created_at))) * 1440 as integer) as m from audit_conn where device_id=? and conn_id=?",
        )
        .bind(device)
        .bind(conn_id)
        .fetch_one(c.deref_mut())
        .await?;
        Ok(r.try_get::<Option<i64>, _>("m").ok().flatten())
    })
    .await
    .ok()
    .flatten()
}

/// Client alarm 1005: the host user changed a permission in the
/// prompt window. Kept in the access log as a record, but not pushed: it is
/// routine, and every toggle would otherwise notify the admin.
pub(crate) const ALARM_PERM_CHANGE: i64 = 1005;
/// Client alarm 1006 (`QRD_ALARM_REMOTE_LOGOUT`, 1.0 b31): the device's account
/// login was signed out remotely; info carries `by` and `ip`, like 1001.
/// Pushed like the other security alarms.
pub(crate) const ALARM_REMOTE_LOGOUT: i64 = 1006;
/// Client alarm 1007 (doc 38 B.7): the controller's AI assistant started or
/// stopped operating the device. Recorded only, like 1005.
pub(crate) const ALARM_AGENT: i64 = 1007;
/// Client alarm 1008 (doc 72 §7.9): a restart or shutdown without a session; info carries
/// `event` (accepted, refused, cancelled, failed), `action`, `id`, `name`, `ip` and `error`.
/// `verified` false: id and name are only what the other side calls itself.
pub(crate) const ALARM_POWER: i64 = 1008;

/// Server alarm 2005: a device's public key was replaced (same uuid and
/// source IP), so its account binding was removed. Recorded under the device
/// and pushed to the account it was bound to.
pub(crate) const ALARM_KEY_CHANGED: i64 = 2005;

/// The device API state notifications are sent with; set by the first
/// `QrdState::new` (production builds exactly one, tests several -- they
/// configure no channels, so nothing is delivered).
static PUSH_STATE: std::sync::OnceLock<QrdState> = std::sync::OnceLock::new();

/// Server alarm 2016 (doc 17 §2.5): controllers reported `relay` failing
/// `count` times within 30 s (see `relays::note_failure`, which throttles it).
/// Recorded and pushed to admins; `reporter` is the last controller's IP.
pub(crate) async fn relay_failing_alarm(relay: String, count: usize, reporter: std::net::IpAddr) {
    log::warn!("relay {relay}: {count} failure reports within 30 s");
    let Some(state) = PUSH_STATE.get() else {
        return;
    };
    let info = json!({"relay": relay, "count": count, "ip": reporter.to_string()});
    let text = format!(
        "【QRDesk】{}：{relay}（30 秒内 {count} 次，最近一次来自 {reporter}）",
        alarm_name(crate::relays::ALARM_RELAY_FAILING)
    );
    record_server_alarm(
        state,
        crate::relays::ALARM_RELAY_FAILING,
        info,
        text,
        format!("relay|{relay}"),
    )
    .await;
}

/// Doc 48 H-1: server alarm 2023, the device table reached `QRD_MAX_PEERS`
/// and new IDs are refused (raised at most once an hour). Recorded and
/// pushed to admins.
pub(crate) const ALARM_PEERS_FULL: i64 = 2023;

pub(crate) async fn peers_full_alarm(rows: i64, max: u32) {
    let Some(state) = PUSH_STATE.get() else {
        return;
    };
    let info = json!({"rows": rows, "max": max});
    let text = format!(
        "【QRDesk】{}：{rows} 台（上限 QRD_MAX_PEERS={max}），新设备暂时无法注册",
        alarm_name(ALARM_PEERS_FULL)
    );
    record_server_alarm(state, ALARM_PEERS_FULL, info, text, "peers-full".to_owned()).await;
}

/// Records alarm 2005 for `id` and notifies `user`, the account it was bound to.
///
/// 记录告警 2005（设备公钥变了），并通知原先绑定的账号。
pub(crate) async fn device_key_changed(
    db: &Database,
    id: &str,
    user: Vec<u8>,
    peer_info: &str,
    ip: std::net::IpAddr,
) {
    let info = json!({"ip": ip.to_string()}).to_string();
    // Server-made rows use a nonce devices cannot send (they may not contain ':').
    // Random part: two key changes within one second are two alarms.
    let nonce = format!(
        "srv:key:{}:{}",
        now_secs(),
        hbb_common::sodiumoxide::randombytes::randombytes(8)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let (id_owned, info_owned) = (id.to_owned(), info.clone());
    let r = db
        .with_conn(|mut c| async move {
            sqlx::query(
                "insert or ignore into audit_alarm(device_id, typ, info, nonce) values(?,?,?,?)",
            )
            .bind(&id_owned)
            .bind(ALARM_KEY_CHANGED)
            .bind(&info_owned)
            .bind(&nonce)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::error!("qrd: alarm {ALARM_KEY_CHANGED} for {id} not stored: {e}");
    }
    if let Some(state) = PUSH_STATE.get() {
        let dev = Device {
            id: id.to_owned(),
            user: Some(user),
            info: serde_json::from_str(peer_info).unwrap_or(json!({})),
            nonce: None,
        };
        let st = state.clone();
        tokio::spawn(async move { notify_alarm(st, dev, ALARM_KEY_CHANGED, info).await });
    }
}

/// Alarm 2031: the key of `id` (row `guid`) was replaced with the old key's signature. For the
/// account it stays bound to and the admins.
pub(crate) async fn device_key_rotated(db: &Database, id: &str, guid: &[u8], ip: std::net::IpAddr) {
    let guid = guid.to_vec();
    let owner = db
        .with_conn(|mut c| async move {
            Ok(
                sqlx::query_scalar::<_, Option<Vec<u8>>>("select user from peer where guid = ?")
                    .bind(&guid)
                    .fetch_optional(c.deref_mut())
                    .await?,
            )
        })
        .await
        .ok()
        .flatten()
        .flatten();
    let text = format!(
        "【QRDesk】{}：{}（来自 {ip}）",
        alarm_name(ALARM_KEY_ROTATED),
        log_safe(id, 64)
    );
    let info = json!({"ip": ip.to_string()});
    device_alarm(db, id, ALARM_KEY_ROTATED, owner, info, text).await;
}

/// Alarm 2005 after a release (doc 72 §6.4), whether or not the device was bound to `user`.
pub(crate) async fn key_released(
    db: &Database,
    id: &str,
    user: Option<Vec<u8>>,
    peer_info: &str,
    ip: &str,
) {
    if let (Some(user), Ok(ip)) = (user.clone(), ip.parse()) {
        return device_key_changed(db, id, user, peer_info, ip).await;
    }
    let text = format!(
        "【QRDesk】{}：{}",
        alarm_name(ALARM_KEY_CHANGED),
        log_safe(id, 64)
    );
    device_alarm(db, id, ALARM_KEY_CHANGED, user, json!({"ip": ip}), text).await;
}

/// An alarm the server itself raises about device `id`, recorded under the device and pushed to
/// `owner` and the admins.
///
/// 服务端自己发的、关于设备 `id` 的告警：记在该设备名下，并通知 `owner` 和管理员。
pub(crate) async fn device_alarm(
    db: &Database,
    id: &str,
    typ: i64,
    owner: Option<Vec<u8>>,
    info: Value,
    text: String,
) {
    // Devices cannot send a nonce with ':' in it.
    let nonce = format!("srv:{typ}:{}", crate::account::generate_token());
    let (id2, info_s) = (id.to_owned(), info.to_string());
    let r = db
        .with_conn(|mut c| async move {
            sqlx::query("insert into audit_alarm(device_id, typ, info, nonce) values(?,?,?,?)")
                .bind(&id2)
                .bind(typ)
                .bind(&info_s)
                .bind(&nonce)
                .execute(c.deref_mut())
                .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::error!("qrd: alarm {typ} for {} not stored: {e}", log_safe(id, 64));
    }
    if let Some(state) = PUSH_STATE.get() {
        let (st, merge) = (state.clone(), format!("device|{id}"));
        tokio::spawn(async move { push_alarm(&st, typ, owner, info, text, merge).await });
    }
}

/// Whether a client alarm of type `typ` is sent to notification channels
/// (permission changes and AI sessions are recorded only).
fn alarm_is_pushed(typ: i64) -> bool {
    !matches!(typ, ALARM_PERM_CHANGE | ALARM_AGENT)
}

/// Notification for a client alarm, if that alarm type is pushed and the owner wants alarms.
async fn notify_alarm(state: QrdState, dev: Device, typ: i64, info: String) {
    if !alarm_is_pushed(typ) {
        return;
    }
    let Some(guid) = dev.user.clone() else { return };
    let cfg = load_notify(&state.db, &guid).await;
    if !notify_on(&cfg, "on_alarm") {
        return;
    }
    let iv: Value = serde_json::from_str(&info).unwrap_or(json!({}));
    let ip = iv["ip"]
        .as_str()
        .map(|i| format!("，来源 {i}"))
        .unwrap_or_default();
    let text = format!(
        "【QRDesk】{}：{}{}",
        device_label(&dev.id, &dev.info),
        alarm_name(typ),
        ip
    );
    deliver(
        &state,
        &guid,
        Some(&dev.id),
        format!("{}|alarm{typ}", dev.id),
        "on_alarm",
        text,
        json!({"device": dev.id, "typ": typ, "info": iv}),
    )
    .await;
}

/// Notification for a file transfer, if the owner wants them.
async fn notify_file(state: QrdState, dev: Device, peer: String, typ: i64, info: String) {
    let Some(guid) = dev.user.clone() else { return };
    let cfg = load_notify(&state.db, &guid).await;
    if !notify_on(&cfg, "on_file") {
        return;
    }
    let iv: Value = serde_json::from_str(&info).unwrap_or(json!({}));
    let num = iv["num"].as_i64().unwrap_or(0);
    // A browser's record covers several files after the fact, and `num` counts those that arrived
    // (doc 71 §6.11). Its peer is a random name, so the account is named instead.
    let browser = iv["via"] == "browser";
    if browser && num <= 0 {
        return;
    }
    let peer = match iv["name"].as_str().filter(|n| browser && !n.is_empty()) {
        Some(n) => format!("浏览器（{}）", log_safe(n, 64)),
        None if browser => "浏览器".to_owned(),
        None => peer,
    };
    let dir = if typ == 0 { "向" } else { "从" };
    let verb = if typ == 0 { "发送" } else { "接收" };
    let text = format!(
        "【QRDesk】{} {dir} {peer} {verb} {num} 个文件",
        device_label(&dev.id, &dev.info)
    );
    deliver(
        &state,
        &guid,
        Some(&dev.id),
        format!("{}|file", dev.id),
        "on_file",
        text,
        json!({"device": dev.id, "peer": peer, "info": iv}),
    )
    .await;
}

// ------------------------------------------------------------------ wake

/// A network interface reported in a device's sysinfo.
#[derive(Debug, Clone, PartialEq)]
pub struct Nic {
    pub mac: String,
    pub ip: Option<std::net::Ipv4Addr>,
    pub prefix: u8,
    pub wired: bool,
}

/// NICs (MAC, IPv4, mask) from a sysinfo JSON array; malformed entries are skipped.
pub fn parse_nics(v: &Value) -> Vec<Nic> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|n| {
                    let mac = n["mac"].as_str()?.to_owned();
                    Some(Nic {
                        mac,
                        ip: n["ipv4"].as_str().and_then(|s| s.parse().ok()),
                        prefix: n["prefix"].as_u64().unwrap_or(24).min(32) as u8,
                        wired: n["wired"].as_bool().unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Whether two NICs' IPv4 addresses share a subnet, using the shorter of the
/// two prefixes; `false` if either has no address or a zero prefix.
fn same_subnet(a: &Nic, b: &Nic) -> bool {
    let (Some(x), Some(y)) = (a.ip, b.ip) else {
        return false;
    };
    let p = a.prefix.min(b.prefix);
    if p == 0 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - p as u32).unwrap_or(0);
    (u32::from(x) & mask) == (u32::from(y) & mask)
}

/// A device that might relay a Wake-on-LAN packet for the target.
pub struct Candidate {
    pub id: String,
    pub public_ip: String,
    pub nics: Vec<Nic>,
    pub can_proxy: bool,
}

/// Proxy scoring: +3 shares a subnet with the target, +2 same public IP, +1 wired.
/// Below 2 means "not on that LAN". Best two win.
pub fn select_proxies(
    target_nics: &[Nic],
    target_ip: &str,
    cands: &[Candidate],
) -> Vec<(String, i32)> {
    let mut scored: Vec<(String, i32)> = cands
        .iter()
        .filter(|c| c.can_proxy)
        .filter_map(|c| {
            let mut s = 0;
            if c.nics
                .iter()
                .any(|n| target_nics.iter().any(|t| same_subnet(n, t)))
            {
                s += 3;
            }
            if !target_ip.is_empty() && c.public_ip == target_ip {
                s += 2;
            }
            if s < 2 {
                return None;
            }
            if c.nics.iter().any(|n| n.wired) {
                s += 1;
            }
            Some((c.id.clone(), s))
        })
        .collect();
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    scored.truncate(2);
    scored
}

/// Record a proxy's result. A success may replace an earlier failure (the other
/// proxy may still get through); a failure never overwrites a success.
///
/// Only a device the task was sent to (one of its `proxies`) may report
/// on it. Returns whether a row changed.
pub(crate) async fn set_wake_status(
    db: &Database,
    task: &str,
    by: &str,
    status: &str,
    detail: &str,
    allow_from_failed: bool,
) -> hbb_common::ResultType<bool> {
    let q = if allow_from_failed {
        "update wake_task set status=?, detail=? where task=? and status in ('queued','failed')
         and exists (select 1 from json_each(wake_task.proxies) where json_extract(value, '$.id') = ?)"
    } else {
        "update wake_task set status=?, detail=? where task=? and status in ('queued')
         and exists (select 1 from json_each(wake_task.proxies) where json_extract(value, '$.id') = ?)"
    };
    db.with_conn(|mut c| async move {
        let n = sqlx::query(q)
            .bind(status)
            .bind(detail)
            .bind(task)
            .bind(by)
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        Ok(n == 1)
    })
    .await
}

/// `POST /api/qrd/wake`: wake a device of the same account through a proxy device on its LAN.
///
/// 只能唤醒自己账号下的设备，并由同账号、同一局域网内在线的设备代发唤醒包。
pub async fn wake(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = body["id"].as_str().unwrap_or("").trim().to_owned();
    let Some(target) = owned_peer(&state, &user, &id).await else {
        return err(StatusCode::OK, "not_found");
    };
    // One that did not answer a moment ago and has not registered since is most likely asleep:
    // the 30 seconds until it counts as offline are not to be waited out (doc 70 §3).
    // 刚才没有应答、此后也没再注册过的，多半已经睡着：不必等满 30 秒算离线再唤醒（文档 70 §3）。
    let last = last_reg_time(&state, &id).await;
    if is_online(last) && !last.is_some_and(|t| crate::noanswer::is_silent(&id, t)) {
        return (StatusCode::OK, Json(json!({"error": "already_online"}))).into_response();
    }
    let tinfo: Value = serde_json::from_str(&target.info).unwrap_or(json!({}));
    let tnics = parse_nics(&tinfo["nics"]);
    if tnics.is_empty() {
        return (StatusCode::OK, Json(json!({"error": "no_mac"}))).into_response();
    }
    let tip = tinfo["ip"].as_str().unwrap_or("").to_owned();
    // Candidates: online devices in the target's account.
    let owner = target.user.clone().unwrap_or_default();
    let rows = state
        .db
        .list_peers_of_user(&owner, 1000)
        .await
        .unwrap_or_default();
    let mut cands = Vec::new();
    let mut names = HashMap::new();
    for r in rows {
        if r.id == id {
            continue;
        }
        let Some(p) = state.pm.get_in_memory(&r.id).await else {
            continue;
        };
        let (fresh, ip) = {
            let p = p.read().await;
            (is_online(Some(p.last_reg_time)), p.info.ip.clone())
        };
        if !fresh {
            continue;
        }
        let info: Value = serde_json::from_str(&r.info).unwrap_or(json!({}));
        let can_proxy = info["caps"]
            .as_array()
            .map(|a| a.iter().any(|x| x.as_str() == Some("wake_proxy")))
            .unwrap_or(false);
        names.insert(r.id.clone(), device_label(&r.id, &info));
        cands.push(Candidate {
            id: r.id,
            public_ip: ip,
            nics: parse_nics(&info["nics"]),
            can_proxy,
        });
    }
    let chosen = select_proxies(&tnics, &tip, &cands);
    if chosen.is_empty() {
        return (StatusCode::OK, Json(json!({"error": "no_proxy"}))).into_response();
    }
    let task = uuid::Uuid::new_v4().to_string();
    let macs: Vec<&str> = tnics.iter().map(|n| n.mac.as_str()).collect();
    let subnets: Vec<Value> = tnics
        .iter()
        .filter_map(|n| {
            n.ip.map(|ip| json!({"ip": ip.to_string(), "prefix": n.prefix}))
        })
        .collect();
    let cmd = json!({"task": task, "macs": macs, "subnets": subnets});
    let proxies: Vec<Value> = chosen
        .iter()
        .map(|(pid, _)| json!({"id": pid, "name": names.get(pid).cloned().unwrap_or_default()}))
        .collect();
    // Doc 29 (29b C5): without its task row no command goes out -- the
    // proxies would report on a task nobody can follow.
    let inserted = async {
        let mut c = state.db.conn().await?;
        sqlx::query("insert into wake_task(task, user_guid, target_id, proxies, status) values(?,?,?,?, 'queued')")
            .bind(&task)
            .bind(&user.guid)
            .bind(&id)
            .bind(json!(proxies).to_string())
            .execute(c.deref_mut())
            .await?;
        Ok::<_, hbb_common::anyhow::Error>(())
    }
    .await;
    if let Err(e) = inserted {
        return crate::api::db_error(&e);
    }
    for (pid, _) in &chosen {
        if let Err(e) = queue_cmd(&state, pid, CMD_WAKE, &cmd, false).await {
            // Some proxies may already have it; the task shows as failed.
            if let Ok(mut c) = state.db.conn().await {
                sqlx::query("update wake_task set status='failed' where task=?")
                    .bind(&task)
                    .execute(c.deref_mut())
                    .await
                    .ok();
            }
            return crate::api::db_error(&e);
        }
    }
    log::info!(
        "qrd: wake {task} for {id} by {} via {:?}",
        user.name,
        chosen
    );
    (
        StatusCode::OK,
        Json(json!({"task": task, "proxies": proxies, "eta": 15})),
    )
        .into_response()
}

/// `GET /api/qrd/wake/:task`: progress of a wake request.
pub async fn wake_status(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(task): Path<String>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Ok(mut c) = state.db.conn().await else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    };
    let row = sqlx::query(
        "select target_id, proxies, status, detail, user_guid,
         cast(strftime('%s','now') - strftime('%s', created_at) as integer) as age
         from wake_task where task=?",
    )
    .bind(&task)
    .fetch_optional(c.deref_mut())
    .await
    .ok()
    .flatten();
    drop(c);
    let Some(row) = row else {
        return err(StatusCode::OK, "not_found");
    };
    let owner: Vec<u8> = row.try_get("user_guid").unwrap_or_default();
    if owner != user.guid && !user.is_admin {
        return err(StatusCode::OK, "not_found");
    }
    let target: String = row.try_get("target_id").unwrap_or_default();
    let mut status: String = row.try_get("status").unwrap_or_default();
    let age: i64 = row.try_get("age").unwrap_or(0);
    let last = last_reg_time(&state, &target).await;
    let woke = is_online(last) && last.is_some_and(|t| woke_after(t.elapsed(), age));
    if status != "online" && woke {
        status = "online".to_owned();
        let _ = set_wake_status_any(&state.db, &task, "online").await;
    } else if matches!(status.as_str(), "queued" | "sent") && age > WAKE_TIMEOUT_SECS {
        status = "timeout".to_owned();
        let _ = set_wake_status_any(&state.db, &task, "timeout").await;
    }
    let detail: Option<String> = row.try_get("detail").ok().flatten();
    let proxies: String = row.try_get("proxies").unwrap_or_default();
    Json(json!({
        "task": task, "target": target, "status": status, "age": age,
        "detail": detail.and_then(|d| serde_json::from_str::<Value>(&d).ok()),
        "proxies": serde_json::from_str::<Value>(&proxies).unwrap_or(json!([])),
    }))
    .into_response()
}

/// Sets a wake task's status whatever its current state.
async fn set_wake_status_any(
    db: &Database,
    task: &str,
    status: &str,
) -> hbb_common::ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query("update wake_task set status=?, done_at=current_timestamp where task=?")
            .bind(status)
            .bind(task)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

// ------------------------------------------------------------------ audit (user)

/// One connection in the user's access log, folded from its audit events.
#[derive(Debug, PartialEq)]
pub struct ConnRow {
    pub id: i64,
    pub device_id: String,
    pub conn_id: Option<i64>,
    pub session_id: Option<String>,
    pub action: String,
    pub peer_id: Option<String>,
    pub peer_name: Option<String>,
    pub ip: Option<String>,
    pub conn_type: Option<i64>,
    pub primary_auth: Option<i64>,
    pub same_account: bool,
    /// "" or "browser"; filled in by the server, never by a device's report.
    pub source: String,
    pub at: String,
}

/// Fold new/auth/close events into one row per connection. Input is
/// newest first; output keeps that order by the connection's latest event.
pub fn fold_sessions(rows: &[ConnRow]) -> Vec<Value> {
    let mut order: Vec<(String, Option<i64>)> = Vec::new();
    let mut map: HashMap<(String, Option<i64>), Value> = HashMap::new();
    for r in rows {
        let k = (r.device_id.clone(), r.conn_id);
        let e = map.entry(k.clone()).or_insert_with(|| {
            order.push(k.clone());
            json!({"device": r.device_id, "conn_id": r.conn_id, "cursor": r.id, "source": ""})
        });
        if !r.source.is_empty() {
            e["source"] = json!(r.source);
        }
        match r.action.as_str() {
            "new" => {
                e["start"] = json!(r.at);
                if e["ip"].is_null() {
                    e["ip"] = json!(r.ip);
                }
            }
            "auth" => {
                e["auth_at"] = json!(r.at);
                e["peer_id"] = json!(r.peer_id);
                e["peer_name"] = json!(r.peer_name);
                e["type"] = json!(r.conn_type.unwrap_or(0));
                e["auth"] = json!(auth_name(r.primary_auth, r.same_account));
                e["session_id"] = json!(r.session_id);
                if e["ip"].is_null() {
                    e["ip"] = json!(r.ip);
                }
            }
            "close" => e["end"] = json!(r.at),
            _ => {}
        }
        if r.id < e["cursor"].as_i64().unwrap_or(i64::MAX) {
            e["cursor"] = json!(r.id);
        }
    }
    order
        .into_iter()
        .filter_map(|k| map.remove(&k))
        // A bare `new` with no auth is a refused or abandoned attempt; keep it, the
        // list marks it as such.
        .collect()
}

/// One `audit_conn` row (columns as `audit_list` selects them).
pub(crate) fn conn_row(r: &sqlx::sqlite::SqliteRow) -> ConnRow {
    ConnRow {
        id: r.try_get("id").unwrap_or(0),
        device_id: r.try_get("device_id").unwrap_or_default(),
        conn_id: r.try_get("conn_id").ok().flatten(),
        session_id: r.try_get("session_id").ok().flatten(),
        action: r.try_get("action").unwrap_or_default(),
        peer_id: r.try_get("peer_id").ok().flatten(),
        peer_name: r.try_get("peer_name").ok().flatten(),
        ip: r.try_get("ip").ok().flatten(),
        conn_type: r.try_get("conn_type").ok().flatten(),
        primary_auth: r.try_get("primary_auth").ok().flatten(),
        same_account: r
            .try_get::<Option<bool>, _>("same_account")
            .ok()
            .flatten()
            .unwrap_or(false),
        source: r.try_get("source").unwrap_or_default(),
        at: r
            .try_get::<chrono::NaiveDateTime, _>("created_at")
            .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_default(),
    }
}

/// Columns and table of the `file` / `alarm` record lists.
pub(crate) fn record_query(kind: &str) -> (&'static str, &'static str) {
    if kind == "file" {
        (
            "id, device_id, conn_id, peer_id, typ, path, is_file, info, created_at",
            "audit_file",
        )
    } else {
        (
            "id, device_id, conn_id, typ, info, created_at, handled_at, handled_by",
            "audit_alarm",
        )
    }
}

/// One `file` / `alarm` record as the lists return it.
pub(crate) fn record_row(
    kind: &str,
    r: &sqlx::sqlite::SqliteRow,
    names: &HashMap<String, String>,
) -> Value {
    let dev: String = r.try_get("device_id").unwrap_or_default();
    let typ: i64 = r
        .try_get::<Option<i64>, _>("typ")
        .ok()
        .flatten()
        .unwrap_or(-1);
    let info: String = r
        .try_get::<Option<String>, _>("info")
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut x = json!({
        "id": r.try_get::<i64, _>("id").unwrap_or(0),
        "device": dev,
        "device_name": names.get(&dev).cloned().unwrap_or_default(),
        "conn_id": r.try_get::<Option<i64>, _>("conn_id").ok().flatten(),
        "typ": typ,
        "info": serde_json::from_str::<Value>(&info).unwrap_or(json!(info)),
        "at": r.try_get::<chrono::NaiveDateTime, _>("created_at").map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_default(),
    });
    if kind == "file" {
        x["peer_id"] = json!(r.try_get::<Option<String>, _>("peer_id").ok().flatten());
        x["path"] = json!(r.try_get::<Option<String>, _>("path").ok().flatten());
    } else {
        x["name"] = json!(alarm_name(typ));
        x["handled_at"] = json!(r
            .try_get::<Option<chrono::NaiveDateTime>, _>("handled_at")
            .ok()
            .flatten()
            .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()));
        x["handled_by"] = json!(r.try_get::<Option<String>, _>("handled_by").ok().flatten());
    }
    x
}

/// `GET /api/qrd/audit`: access records of the caller's devices, newest first.
pub async fn audit_list(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let kind = q.get("kind").map(|s| s.as_str()).unwrap_or("conn");
    let limit: i64 = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let before: i64 = q
        .get("before")
        .and_then(|s| s.parse().ok())
        .unwrap_or(i64::MAX);
    // Devices the caller may see.
    // Doc 29 (29b B3): a database error is an error, not an empty list.
    let devices: Vec<(String, Value)> = {
        let rows = if user.is_admin {
            state.db.list_peers(5000).await
        } else {
            state.db.list_peers_of_user(&user.guid, 5000).await
        };
        let rows = match rows {
            Ok(r) => r,
            Err(e) => return crate::api::db_error(&e),
        };
        rows.into_iter()
            .map(|r| (r.id, serde_json::from_str(&r.info).unwrap_or(json!({}))))
            .collect()
    };
    let wanted: Vec<String> = match q.get("device") {
        Some(d) if !d.is_empty() => devices
            .iter()
            .filter(|x| &x.0 == d)
            .map(|x| x.0.clone())
            .collect(),
        _ => devices.iter().map(|x| x.0.clone()).collect(),
    };
    let names: HashMap<String, String> = devices
        .iter()
        .map(|(id, info)| (id.clone(), display_name(info)))
        .collect();
    // An administrator without a device filter sees every record, also those
    // of devices no longer (or not yet) in the device table, and is not cut
    // at the 5000 devices listed above.
    let all = user.is_admin && q.get("device").map_or(true, |d| d.is_empty());
    if wanted.is_empty() && !all {
        return Json(json!({"kind": kind, "items": [], "next": null})).into_response();
    }
    let scope = if all {
        String::new()
    } else {
        format!("device_id in ({}) and ", vec!["?"; wanted.len()].join(","))
    };
    let wanted: &[String] = if all { &[] } else { &wanted };
    let mut c = match state.db.conn().await {
        Ok(c) => c,
        Err(e) => return crate::api::db_error(&e),
    };
    let mut items: Vec<Value> = Vec::new();
    let mut next: Option<i64> = None;
    match kind {
        "conn" => {
            // Fetch enough events to fill `limit` sessions (about three each).
            let sql = format!(
                "select id, device_id, conn_id, session_id, action, peer_id, peer_name, ip,
                 conn_type, primary_auth, same_account, source, created_at
                 from audit_conn where {scope}id < ? order by id desc limit ?"
            );
            let mut qq = sqlx::query(&sql);
            for w in wanted {
                qq = qq.bind(w);
            }
            let rows = match qq
                .bind(before)
                .bind(limit * 3)
                .fetch_all(c.deref_mut())
                .await
            {
                Ok(r) => r,
                Err(e) => return crate::api::db_error(&e.into()),
            };
            let full = rows.len() as i64 == limit * 3;
            let cr: Vec<ConnRow> = rows.iter().map(conn_row).collect();
            let mut sess = fold_sessions(&cr);
            drop(c);
            for x in sess.iter_mut() {
                let dev = x["device"].as_str().unwrap_or("").to_owned();
                x["device_name"] = json!(names.get(&dev).cloned().unwrap_or_default());
                let live =
                    x["end"].is_null() && !x["auth_at"].is_null() && online(&state, &dev).await;
                x["live"] = json!(live);
            }
            if full {
                // The last session may be cut; resume from its oldest event.
                next = sess.last().and_then(|x| x["cursor"].as_i64());
                sess.pop();
            }
            items = sess;
        }
        "file" | "alarm" => {
            let (cols, table) = record_query(kind);
            let sql =
                format!("select {cols} from {table} where {scope}id < ? order by id desc limit ?");
            let mut qq = sqlx::query(&sql);
            for w in wanted {
                qq = qq.bind(w);
            }
            let rows = match qq.bind(before).bind(limit).fetch_all(c.deref_mut()).await {
                Ok(r) => r,
                Err(e) => return crate::api::db_error(&e.into()),
            };
            for r in &rows {
                items.push(record_row(kind, r, &names));
            }
            if rows.len() as i64 == limit {
                next = items.last().and_then(|x| x["id"].as_i64());
            }
        }
        _ => return err(StatusCode::BAD_REQUEST, "bad kind"),
    }
    Json(json!({"kind": kind, "items": items, "next": next})).into_response()
}

/// `POST /api/qrd/disconnect`: queue a disconnect of one connection on a device of the caller.
pub async fn disconnect(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = body["id"].as_str().unwrap_or("").to_owned();
    let Some(conn_id) = body["conn_id"].as_i64() else {
        return err(StatusCode::BAD_REQUEST, "conn_id");
    };
    if owned_peer(&state, &user, &id).await.is_none() {
        return err(StatusCode::OK, "not_found");
    }
    if !online(&state, &id).await {
        return err(StatusCode::OK, "offline");
    }
    if let Err(e) = queue_cmd(&state, &id, CMD_DISCONNECT, &json!(conn_id), false).await {
        return crate::api::db_error(&e);
    }
    log::info!("qrd: disconnect #{conn_id} on {id} queued by {}", user.name);
    Json(json!({"ok": true, "eta": 3})).into_response()
}

// ------------------------------------------------------------------ notify settings

/// The notification settings as stored: at most 8 channels of a known kind
/// with an http(s) URL, plus the boolean event switches. Unknown keys are
/// dropped. (URL safety is checked separately, see netguard.rs.)
fn sanitize_notify(v: &Value) -> Value {
    let channels: Vec<Value> = v["channels"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|c| {
                    let k = c["kind"].as_str().unwrap_or("");
                    let u = c["url"].as_str().unwrap_or("");
                    matches!(k, "wecom" | "bark" | "webhook")
                        && (u.starts_with("https://") || u.starts_with("http://"))
                })
                .take(8)
                .map(|c| {
                    let mut o = json!({"kind": c["kind"], "url": c["url"]});
                    if c["kind"] == "webhook" {
                        let s = c["secret"].as_str();
                        if let Some(s) = s.filter(|s| crate::webhook::valid_secret(s)) {
                            o["secret"] = json!(s);
                        }
                        // Only in a request; `webhook::assign_secrets` consumes it.
                        if c["rotate"] == true {
                            o["rotate"] = json!(true);
                        }
                    }
                    o
                })
                .collect()
        })
        .unwrap_or_default();
    let mut out = json!({ "channels": channels });
    for k in [
        "on_auth",
        "on_alarm",
        "on_close",
        "on_file",
        "skip_same_account",
    ] {
        out[k] = json!(notify_on(v, k));
    }
    out
}

/// `GET /api/qrd/notify`: the caller's notification channels.
pub async fn notify_get(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    Json(sanitize_notify(&load_notify(&state.db, &user.guid).await)).into_response()
}

/// `POST /api/qrd/notify`: replace the caller's notification channels (destinations are
/// checked by `netguard`).
pub async fn notify_set(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let mut v = sanitize_notify(&body);
    // legacy 1.8 (SSRF guard): refuse the whole save if any channel points somewhere private.
    for (i, ch) in v["channels"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        if let Err(r) = crate::netguard::check(ch["url"].as_str().unwrap_or("")).await {
            crate::netguard::log_refused(ch["kind"].as_str().unwrap_or(""), &r);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": r.code(), "detail": r.reason(), "index": i})),
            )
                .into_response();
        }
    }
    // Without the stored secrets every webhook would silently get a new one.
    let old = match try_load_notify(&state.db, &user.guid).await {
        Ok(old) => old,
        Err(e) => {
            log::error!("qrd: load notify failed: {e}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
        }
    };
    crate::webhook::assign_secrets(&mut v, &old);
    match set_user_json(&state.db, &user.guid, "notify", &v).await {
        Ok(_) => {
            log::info!(
                "qrd: notify settings saved for {} ({} channels)",
                user.name,
                v["channels"].as_array().map(|a| a.len()).unwrap_or(0)
            );
            if sanitize_notify(&old) != v {
                notify_changed(&user, &old, ip);
            }
            state.selfcheck.refresh_channels(&state.db).await;
            Json(v).into_response()
        }
        Err(e) => {
            log::error!("qrd: save notify failed: {e}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "db")
        }
    }
}

/// Tells the channels an account had until now that its notification settings
/// were changed, whatever its switches say: whoever took over an account would
/// first turn its alarms off. In the background; per account and minute limited.
///
/// 通知设置被改后，告诉改动之前的渠道，不受各开关影响：盗用账号的人第一步就是关掉告警。
/// 在后台发送，每个账号每分钟有次数限制。
fn notify_changed(user: &User, old: &Value, ip: IpAddr) {
    let channels = old["channels"].as_array().cloned().unwrap_or_default();
    if channels.is_empty() || !crate::ratelimit::NOTIFY_CHANGED.allow(&user.name) {
        return;
    }
    let name = log_safe(&user.name, 64);
    let text = format!(
        "【QRDesk】账号 {name} 的通知设置已被修改，来自 {ip}。如果不是你本人操作，请立即改密码"
    );
    let extra = json!({"user": name, "ip": ip.to_string()});
    tokio::spawn(async move {
        for ch in channels {
            send_channel(&ch, "notify_changed", &text, &extra).await;
        }
    });
}

/// `POST /api/qrd/notify/test`: send a test notification to every channel.
pub async fn notify_test(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    // legacy 1.8 (SSRF guard): each test POSTs to every channel; keep it from being a scanner.
    if !crate::ratelimit::NOTIFY_TEST.allow(&user.name) {
        return err(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let cfg = load_notify(&state.db, &user.guid).await;
    let mut results = Vec::new();
    for ch in cfg["channels"].as_array().cloned().unwrap_or_default() {
        let ok = send_channel(
            &ch,
            "test",
            "【QRDesk】这是一条测试消息，提醒渠道工作正常。",
            &json!({}),
        )
        .await;
        results.push(json!({"kind": ch["kind"], "ok": ok}));
    }
    Json(json!({ "results": results })).into_response()
}

/// Stores a JSON settings column (`notify` or `blacklist`) of an account.
async fn set_user_json(
    db: &Database,
    guid: &[u8],
    col: &str,
    v: &Value,
) -> hbb_common::ResultType<()> {
    // `col` is one of two literals from this file, never user input.
    debug_assert!(col == "notify" || col == "blacklist");
    db.with_conn(|mut c| async move {
        sqlx::query(&format!("update user set {col}=? where guid=?"))
            .bind(v.to_string())
            .bind(guid)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

// ------------------------------------------------------------------ blacklist

lazy_static::lazy_static! {
    /// device id -> account guid, for the punch-hole check.
    static ref DEVICE_USER: StdRwLock<HashMap<String, Vec<u8>>> = Default::default();
    /// account guid -> blocked networks.
    static ref BLOCKED_NETS: StdRwLock<HashMap<Vec<u8>, Vec<IpNetwork>>> = Default::default();
}

/// CIDR networks from a JSON array of strings; invalid entries are skipped.
pub fn parse_nets(list: &Value) -> Vec<IpNetwork> {
    list.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .filter_map(|s| IpNetwork::from_str(s.trim()).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `ip` (IPv4-mapped IPv6 counts as IPv4) lies in any of `nets`.
pub fn ip_in(nets: &[IpNetwork], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    nets.iter().any(|n| n.contains(ip))
}

/// The account's blacklist (`{"ids", "ips", "rev"}`); empty lists if unset, `{}` on a database error.
async fn load_blacklist(db: &Database, guid: &[u8]) -> Value {
    let raw = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query("select blacklist from user where guid=?")
                .bind(guid)
                .fetch_optional(c.deref_mut())
                .await?
                .and_then(|r| r.try_get::<Option<String>, _>("blacklist").ok().flatten()))
        })
        .await;
    match raw {
        Err(_) => json!({}),
        Ok(raw) => raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(json!({"ids": [], "ips": [], "rev": 0})),
    }
}

/// Reload the device -> account map and per-account blacklists into memory.
pub(crate) async fn refresh_device_users(db: &Database) {
    let r = db
        .with_conn(|mut c| async move {
            let rows = sqlx::query("select id, user from peer where user is not null")
                .fetch_all(c.deref_mut())
                .await?;
            let users = sqlx::query("select guid, blacklist from user where blacklist is not null")
                .fetch_all(c.deref_mut())
                .await?;
            Ok((rows, users))
        })
        .await;
    // On error keep the previous map rather than wiping every binding.
    let Ok((rows, users)) = r else { return };
    let mut m = HashMap::new();
    for r in rows {
        if let (Ok(id), Ok(Some(u))) = (
            r.try_get::<String, _>("id"),
            r.try_get::<Option<Vec<u8>>, _>("user"),
        ) {
            m.insert(id, u);
        }
    }
    let mut b = HashMap::new();
    for r in users {
        let guid: Vec<u8> = r.try_get("guid").unwrap_or_default();
        let raw: String = r
            .try_get::<Option<String>, _>("blacklist")
            .ok()
            .flatten()
            .unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or(json!({}));
        let nets = parse_nets(&v["ips"]);
        if !nets.is_empty() {
            b.insert(guid, nets);
        }
    }
    *DEVICE_USER.write().unwrap_or_else(|e| e.into_inner()) = m;
    *BLOCKED_NETS.write().unwrap_or_else(|e| e.into_inner()) = b;
}

/// Hot path (every punch-hole / relay request): memory only.
///
/// 每次打洞 / 中继请求都会走到，只查内存。
pub fn ip_blocked_for(target_id: &str, ip: IpAddr) -> bool {
    // A poisoned lock must not turn every signalling request into a panic.
    let guid = match DEVICE_USER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(target_id)
    {
        Some(g) => g.clone(),
        None => return false,
    };
    BLOCKED_NETS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&guid)
        .map(|n| ip_in(n, ip))
        .unwrap_or(false)
}

/// `GET /api/qrd/blacklist`: the caller's blocked IDs and IPs.
pub async fn blacklist_get(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    Json(load_blacklist(&state.db, &user.guid).await).into_response()
}

/// `POST /api/qrd/blacklist`: replace the caller's blocked IDs and IPs.
pub async fn blacklist_set(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let ids: Vec<String> = body["ids"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_owned())
                .filter(|s| {
                    !s.is_empty()
                        && s.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                })
                .take(500)
                .collect()
        })
        .unwrap_or_default();
    let mut bad = Vec::new();
    let ips: Vec<String> = body["ips"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .filter(|s| {
                    let ok = IpNetwork::from_str(s).is_ok();
                    if !ok {
                        bad.push(s.clone());
                    }
                    ok
                })
                .take(500)
                .collect()
        })
        .unwrap_or_default();
    if !bad.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({"error": "bad_ip", "items": bad})),
        )
            .into_response();
    }
    let v = json!({"ids": ids, "ips": ips, "rev": now_ms()});
    if let Err(e) = set_user_json(&state.db, &user.guid, "blacklist", &v).await {
        log::error!("qrd: save blacklist failed: {e}");
        return err(StatusCode::INTERNAL_SERVER_ERROR, "db");
    }
    refresh_device_users(&state.db).await;
    log::info!(
        "qrd: blacklist saved for {}: {} ids, {} ips",
        user.name,
        ids.len(),
        ips.len()
    );
    Json(v).into_response()
}

// ------------------------------------------------------------------ admin helpers (CLI)

/// `QRDesk-utils peer nics <id> <mac,...>`: register MACs by hand, so a
/// device that predates legacy 1.6.0 can still be woken.
pub async fn set_manual_nics(
    db: &Database,
    id: &str,
    macs: &[String],
) -> hbb_common::ResultType<bool> {
    let Some(p) = db.get_peer(id).await? else {
        return Ok(false);
    };
    let mut info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
    let nics: Vec<Value> = macs
        .iter()
        .map(|m| json!({"mac": m.to_lowercase(), "wired": true, "manual": true}))
        .collect();
    info["nics"] = json!(nics);
    info["nics_at"] = json!(now_secs());
    db.set_peer_info(id, &info.to_string()).await?;
    Ok(true)
}

/// `QRDesk-utils audit list`: formatted access records.
pub async fn list_audit_cli(
    db: &Database,
    device: Option<&str>,
    kind: &str,
    limit: i64,
) -> hbb_common::ResultType<Vec<String>> {
    let mut c = db.conn().await?;
    let (sql, table) = match kind {
        "file" => (
            "select created_at, device_id, conn_id, peer_id, typ, path, '' as x from audit_file",
            "file",
        ),
        "alarm" => (
            "select created_at, device_id, conn_id, typ, info, '' as x, '' as y from audit_alarm",
            "alarm",
        ),
        _ => (
            "select created_at, device_id, conn_id, action, peer_id, peer_name, ip from audit_conn",
            "conn",
        ),
    };
    let sql = match device {
        Some(_) => format!("{sql} where device_id=? order by id desc limit ?"),
        None => format!("{sql} order by id desc limit ?"),
    };
    let mut q = sqlx::query(&sql);
    if let Some(d) = device {
        q = q.bind(d);
    }
    let rows = q.bind(limit).fetch_all(c.deref_mut()).await?;
    let mut out = Vec::new();
    for r in rows {
        let at = r
            .try_get::<chrono::NaiveDateTime, _>(0)
            .map(|t| t.to_string())
            .unwrap_or_default();
        let mut cols = vec![at];
        for i in 1..r.len() {
            let v = r
                .try_get::<Option<String>, _>(i)
                .ok()
                .flatten()
                .or_else(|| {
                    r.try_get::<Option<i64>, _>(i)
                        .ok()
                        .flatten()
                        .map(|n| n.to_string())
                })
                .unwrap_or_default();
            cols.push(v);
        }
        if table == "alarm" {
            let typ = cols[3].parse().unwrap_or(-1);
            cols[3] = format!("{} ({})", cols[3], alarm_name(typ));
        }
        // Device-supplied fields: no terminal escapes on the admin's screen.
        out.push(cli_safe(&cols.join("  ")));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Not for my own devices" does not cover a browser, which is always of the same account.
    #[tokio::test]
    async fn a_browser_connection_is_never_kept_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = Database::open(url.to_str().unwrap(), crate::database::OpenMode::Create)
            .await
            .unwrap();
        db.insert_user("una", "x", false).await.unwrap();
        // A channel that is refused before anything is sent (loopback).
        let cfg = json!({"skip_same_account": true, "channels": [{"kind": "webhook", "url": "http://127.0.0.1:1/x"}]});
        sqlx::query("update user set notify = ?")
            .bind(cfg.to_string())
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        let una = db.get_user_by_name("una").await.unwrap().unwrap();
        let pm = PeerMap::from_db(db.clone());
        let st = QrdState::new(db, pm, None, Arc::new(Limits::default())).await;
        for (browser, peer) in [(false, "123456789"), (true, "web:abc")] {
            let dev = Device {
                id: "100000071".into(),
                user: Some(una.guid.clone()),
                info: json!({}),
                nonce: None,
            };
            let ev = ConnEvent {
                action: "auth".into(),
                peer_id: Some(peer.into()),
                peer_name: Some("una".into()),
                ip: None,
                conn_type: 0,
                primary_auth: None,
                same_account: true,
                conn_id: Some(1),
                browser,
                web_files: false,
            };
            notify_conn(st.clone(), dev, ev).await;
        }
        let m = st.notified.lock().await;
        let told: Vec<&String> = m.keys().collect();
        assert_eq!(told, ["100000071|on_auth|web:abc"]);
    }

    /// Doc 71 §6.11: files moved by a browser are pushed once per record, if any arrived; its file
    /// connection is not pushed as another connection.
    #[tokio::test]
    async fn files_of_a_browser_are_reported_when_some_arrived() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db_v2.sqlite3");
        let mode = crate::database::OpenMode::Create;
        let db = Database::open(file.to_str().unwrap(), mode).await.unwrap();
        db.insert_user("una", "x", false).await.unwrap();
        // Nothing listens there, and the address is refused anyway: only what would be sent counts.
        let cfg = json!({"on_file": true, "on_close": true,
                         "channels": [{"kind": "webhook", "url": "http://127.0.0.1:1/x"}]});
        sqlx::query("update user set notify = ?")
            .bind(cfg.to_string())
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        let una = db.get_user_by_name("una").await.unwrap().unwrap();
        let pm = PeerMap::from_db(db.clone());
        let st = QrdState::new(db, pm, None, Arc::new(Limits::default())).await;
        let dev = || Device {
            id: "100000071".into(),
            user: Some(una.guid.clone()),
            info: json!({}),
            nonce: None,
        };
        for action in ["auth", "close"] {
            let ev = ConnEvent {
                action: action.into(),
                peer_id: Some("web:abc".into()),
                peer_name: Some("una".into()),
                ip: None,
                conn_type: 1,
                primary_auth: None,
                same_account: true,
                conn_id: Some(1),
                browser: true,
                web_files: true,
            };
            notify_conn(st.clone(), dev(), ev).await;
        }
        for (info, told) in [
            (json!({"via": "browser", "num": 0, "total": 3}), 0),
            (json!({"via": "browser"}), 0),
            (json!({"via": "browser", "num": 2, "total": 3}), 1),
        ] {
            notify_file(st.clone(), dev(), "web:abc".into(), 1, info.to_string()).await;
            assert_eq!(st.notified.lock().await.len(), told, "{info}");
        }
        // A native transfer is reported as before.
        st.notified.lock().await.clear();
        notify_file(st.clone(), dev(), "123456789".into(), 0, "{}".into()).await;
        assert_eq!(st.notified.lock().await.len(), 1);
    }

    #[test]
    fn device_names_are_cleaned_and_preferred_over_hostnames() {
        assert_eq!(
            clean_device_name("  办公室 Mac\u{0007}mini\n "),
            "办公室 Macmini"
        );
        assert_eq!(
            clean_device_name(&"名".repeat(40)).chars().count(),
            DEVICE_NAME_MAX
        );
        assert_eq!(clean_device_name("   "), "");
        assert_eq!(
            display_name(&json!({"hostname": "a1b2c3d4e5f6", "name": "OfficeMac"})),
            "OfficeMac"
        );
        assert_eq!(
            display_name(&json!({"hostname": "a1b2c3d4e5f6", "name": ""})),
            "a1b2c3d4e5f6"
        );
        assert_eq!(
            display_name(&json!({"hostname": "a1b2c3d4e5f6"})),
            "a1b2c3d4e5f6"
        );
        assert_eq!(device_label("1", &json!({})), "1");
        // A row written before legacy 1.9.3 has no `name` and must stay readable.
        let old: crate::peer::PeerInfo =
            serde_json::from_str(r#"{"ip":"x","hostname":"h"}"#).unwrap();
        assert!(old.name.is_empty());
        assert!(!serde_json::to_string(&old).unwrap().contains("\"name\""));
    }

    fn nic(mac: &str, ip: &str, prefix: u8, wired: bool) -> Nic {
        Nic {
            mac: mac.into(),
            ip: ip.parse().ok(),
            prefix,
            wired,
        }
    }

    #[test]
    fn device_text_is_clipped_and_log_safe() {
        assert_eq!(clip("abc".to_owned(), 5), "abc");
        assert_eq!(clip("abcdef".to_owned(), 4), "abcd");
        // Never inside a character: "é" is two bytes.
        assert_eq!(clip("aé".to_owned(), 2), "a");
        assert_eq!(
            log_safe("ok\nqrd: forged line\r\t", 100),
            "ok qrd: forged line  "
        );
        assert_eq!(log_safe("abcdef", 3), "abc…");
        assert_eq!(log_safe("名字", 64), "名字");
        assert!(valid_audit_nonce("3f2a7c1e-58b4-4c3e-9a51-0d6c1b2e7f90"));
        assert!(!valid_audit_nonce(""));
        assert!(!valid_audit_nonce("tls_expiring:2026-12-07"));
        assert!(!valid_audit_nonce(&"a".repeat(65)));
        assert!(!valid_audit_nonce("a\u{0}b"));
    }

    #[test]
    fn mac_filter() {
        assert!(usable_mac("d0:00:5e:00:53:01"));
        assert!(usable_mac("A8-00-5E-00-53-02"));
        assert!(!usable_mac("5a:00:5e:00:53:03")); // locally administered
        assert!(!usable_mac("16:00:5e:00:53:04"));
        assert!(!usable_mac("ee:00:5e:00:53:05"));
        assert!(!usable_mac("00:00:00:00:00:00"));
        assert!(!usable_mac("garbage"));
    }

    #[test]
    fn proxy_selection() {
        let target = vec![nic("aa", "192.168.1.80", 24, true)];
        let cands = vec![
            Candidate {
                id: "mac-x".into(),
                public_ip: "1.1.1.1".into(),
                nics: vec![nic("x", "192.168.1.81", 24, true)],
                can_proxy: true,
            },
            Candidate {
                id: "far".into(),
                public_ip: "9.9.9.9".into(),
                nics: vec![nic("y", "192.168.2.240", 24, true)],
                can_proxy: true,
            },
            Candidate {
                id: "nat".into(),
                public_ip: "1.1.1.1".into(),
                nics: vec![nic("z", "10.0.0.5", 24, false)],
                can_proxy: true,
            },
            Candidate {
                id: "off".into(),
                public_ip: "1.1.1.1".into(),
                nics: vec![nic("w", "192.168.1.82", 24, true)],
                can_proxy: false,
            },
        ];
        let r = select_proxies(&target, "1.1.1.1", &cands);
        assert_eq!(r, vec![("mac-x".to_owned(), 6), ("nat".to_owned(), 2)]);
        // Different LAN and different exit: nobody qualifies.
        assert!(select_proxies(&target, "", &cands[1..2]).is_empty());
    }

    #[test]
    fn subnet_math() {
        assert!(same_subnet(
            &nic("", "10.1.2.3", 16, true),
            &nic("", "10.1.9.9", 24, true)
        ));
        assert!(!same_subnet(
            &nic("", "10.1.2.3", 24, true),
            &nic("", "10.1.9.9", 24, true)
        ));
        assert!(!same_subnet(
            &nic("", "", 24, true),
            &nic("", "10.1.9.9", 24, true)
        ));
    }

    #[test]
    fn blacklist_match() {
        let nets = parse_nets(&json!(["1.2.3.4", "5.6.7.0/24", "bogus"]));
        assert_eq!(nets.len(), 2);
        assert!(ip_in(&nets, "1.2.3.4".parse().unwrap()));
        assert!(ip_in(&nets, "5.6.7.200".parse().unwrap()));
        assert!(ip_in(&nets, "::ffff:5.6.7.9".parse().unwrap()));
        assert!(!ip_in(&nets, "1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn signatures() {
        sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        let msg = request_message("POST", "/api/heartbeat", "1700000000", b"{}");
        let sig = base64::encode(sign::sign_detached(&msg, &sk).to_bytes());
        assert!(verify_sig(pk.as_ref(), &sig, &msg));
        let tampered = request_message("POST", "/api/heartbeat", "1700000000", b"{\"x\":1}");
        assert!(!verify_sig(pk.as_ref(), &sig, &tampered));
        let (pk2, _) = sign::gen_keypair();
        assert!(!verify_sig(pk2.as_ref(), &sig, &msg));
        assert!(!verify_sig(pk.as_ref(), "not base64!", &msg));
    }

    #[test]
    fn request_message_v2_matches_the_client() {
        // Same literal as the client's `request_sig_v2_binds_the_nonce`.
        let m = String::from_utf8(request_message_v2("GET", "/api/x", "1", "ab", b"")).unwrap();
        assert_eq!(m, "QRD2Q\nGET\n/api/x\n1\nab\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn session_folding() {
        let row = |id, conn, action: &str, at: &str| ConnRow {
            id,
            device_id: "d".into(),
            conn_id: Some(conn),
            session_id: None,
            action: action.into(),
            peer_id: if action == "auth" {
                Some("p".into())
            } else {
                None
            },
            peer_name: None,
            ip: if action == "new" {
                Some("1.2.3.4".into())
            } else {
                None
            },
            conn_type: Some(0),
            primary_auth: Some(3),
            same_account: false,
            source: if conn == 2 {
                "browser".into()
            } else {
                String::new()
            },
            at: at.into(),
        };
        // Newest first, as the query returns them.
        let rows = vec![
            row(6, 2, "new", "t6"),
            row(5, 1, "close", "t5"),
            row(4, 1, "auth", "t4"),
            row(3, 1, "new", "t3"),
        ];
        let s = fold_sessions(&rows);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0]["conn_id"], 2);
        assert!(s[0]["auth_at"].is_null());
        assert_eq!(s[0]["source"], "browser");
        assert_eq!(s[1]["source"], "");
        assert_eq!(s[1]["start"], "t3");
        assert_eq!(s[1]["end"], "t5");
        assert_eq!(s[1]["ip"], "1.2.3.4");
        assert_eq!(s[1]["auth"], "固定密码");
        assert_eq!(s[1]["cursor"], 3);
    }

    #[test]
    fn notify_defaults() {
        let v = json!({});
        assert!(notify_on(&v, "on_auth"));
        assert!(notify_on(&v, "on_alarm"));
        assert!(!alarm_is_pushed(ALARM_PERM_CHANGE));
        assert!(alarm_is_pushed(1004));
        assert_eq!(alarm_name(ALARM_PERM_CHANGE), "权限变更");
        assert_eq!(ALARM_REMOTE_LOGOUT, 1006);
        assert_eq!(alarm_name(1006), "远程退出登录");
        assert!(alarm_is_pushed(ALARM_REMOTE_LOGOUT));
        assert_eq!(ALARM_AGENT, 1007);
        assert!(!alarm_is_pushed(ALARM_AGENT));
        assert_eq!(alarm_name(1008), "远程重启 / 关机");
        assert!(alarm_is_pushed(ALARM_POWER));
        assert!(notify_on(&v, "skip_same_account"));
        assert!(!notify_on(&v, "on_close"));
        assert!(!notify_on(&v, "on_file"));
        let s = sanitize_notify(
            &json!({"channels": [{"kind": "wecom", "url": "https://x"}, {"kind": "evil", "url": "https://y"}, {"kind": "bark", "url": "file:///etc"}], "on_close": true}),
        );
        assert_eq!(s["channels"].as_array().unwrap().len(), 1);
        assert_eq!(s["on_close"], true);
    }

    /// Answers each request with the next status and returns the raw requests.
    async fn hook_server(
        statuses: Vec<&'static str>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", l.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let mut got = Vec::new();
            for st in statuses {
                let (mut s, _) = l.accept().await.unwrap();
                let (mut req, mut buf) = (String::new(), [0u8; 4096]);
                while !req.contains("}}") {
                    let n = s.read(&mut buf).await.unwrap();
                    req.push_str(std::str::from_utf8(&buf[..n]).unwrap());
                }
                got.push(req);
                let r = format!("HTTP/1.1 {st}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                s.write_all(r.as_bytes()).await.unwrap();
            }
            got
        });
        (url, h)
    }

    fn header<'a>(req: &'a str, name: &str) -> Option<&'a str> {
        req.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
    }

    #[tokio::test]
    async fn signed_webhook_retries() {
        let (url, h) = hook_server(vec!["500 x", "500 x", "200 OK"]).await;
        let secret = crate::webhook::new_secret();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let body = json!({"text": "\u{4f60}\u{597d}", "data": {"a": {"b": 1}}});
        assert!(post_notification(&client, &url, "webhook", Some(&secret), &body).await);
        let got = h.await.unwrap();
        let ids: Vec<_> = got
            .iter()
            .map(|r| header(r, "webhook-id").unwrap())
            .collect();
        assert!(ids[0].starts_with("msg_") && ids[0] == ids[1] && ids[1] == ids[2]);
        let ts: Vec<i64> = got
            .iter()
            .map(|r| header(r, "webhook-timestamp").unwrap().parse().unwrap())
            .collect();
        assert!(ts[0] < ts[1] && ts[1] < ts[2]);
        for (r, ts) in got.iter().zip(&ts) {
            let sent = r.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(serde_json::from_str::<Value>(sent).unwrap(), body);
            let want = crate::webhook::sign(&secret, ids[0], *ts, sent.as_bytes()).unwrap();
            assert_eq!(header(r, "webhook-signature").unwrap(), want);
            assert_eq!(header(r, "content-type").unwrap(), "application/json");
        }
    }

    #[tokio::test]
    async fn other_channels_are_not_signed() {
        let (url, h) = hook_server(vec!["200 OK"]).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let body = json!({"a": {"b": 1}});
        assert!(post_notification(&client, &url, "bark", None, &body).await);
        assert!(header(&h.await.unwrap()[0], "webhook-id").is_none());
    }
}
