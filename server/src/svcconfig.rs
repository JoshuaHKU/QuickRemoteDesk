//! Service settings from the console (doc 33 §9.4, doc 34 phase 3).
//!
//! The server reads its settings from the environment. Where they come from,
//! strongest first:
//!
//! 1. the service file (systemd environment / drop-in, the command line,
//!    `--config`): locked, shown read-only on the console;
//! 2. the console's settings in `qrd_config`, applied at start-up;
//! 3. `data/.env` (b51: only for names the service file does not set --
//!    before b51 it overrode the service file);
//! 4. the built-in default.
//!
//! Only the names in [`KEYS`] can be set on the console, each with its type
//! and range. Switches that would relax security can only be set to their
//! strict value there (or are read-only). Changes take effect when the
//! service restarts; the console offers "save and restart" (L3, at most once
//! in 10 minutes). If the service then fails to come up three times in a
//! row, the settings changed before that restart are put back.
//!
//! 在管理台修改服务设置。优先级从高到低：服务文件与命令行（锁定，只读显示）、
//! 管理台设置、`data/.env`、内置默认值。
//! 会降低安全性的开关，在这里只能设成严格值。修改在重启后生效；如果重启后连续
//! 三次起不来，自动撤回上次重启前改动的设置。

use hbb_common::{log, tokio};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// How a setting may be changed on the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Any valid value.
    Edit,
    /// Only the strict value (a switch that would otherwise relax security).
    StrictOnly(&'static str),
    /// Shown, never set here.
    ReadOnly,
}

/// The value's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    /// Y or N.
    YesNo,
    Int {
        min: i64,
        max: i64,
    },
    Text,
    /// One of these.
    Choice(&'static [&'static str]),
}

/// One setting the console knows.
#[derive(Clone, Copy, Debug)]
pub struct Key {
    pub name: &'static str,
    pub group: &'static str,
    pub typ: Type,
    pub default: &'static str,
    pub policy: Policy,
}

const fn k(
    name: &'static str,
    group: &'static str,
    typ: Type,
    default: &'static str,
    policy: Policy,
) -> Key {
    Key {
        name,
        group,
        typ,
        default,
        policy,
    }
}

/// The console's settings (doc 33 §6.8).
pub const KEYS: &[Key] = &[
    k(
        "QRD_RELAY_REQUIRE_KEY",
        "conn",
        Type::YesNo,
        "N",
        Policy::StrictOnly("Y"),
    ),
    k(
        "QRD_SIGNAL_MAX_CONN",
        "conn",
        Type::Int {
            min: 64,
            max: 1_000_000,
        },
        "8192",
        Policy::Edit,
    ),
    k(
        "QRD_SIGNAL_CONN_PER_MIN",
        "conn",
        Type::Int {
            min: 10,
            max: 100_000,
        },
        "240",
        Policy::Edit,
    ),
    k(
        "QRD_TCP_REG_MAX",
        "conn",
        Type::Int {
            min: 16,
            max: 1_000_000,
        },
        "4096",
        Policy::Edit,
    ),
    k(
        "QRD_TCP_REG_PER_SOURCE",
        "conn",
        Type::Int {
            min: 1,
            max: 100_000,
        },
        "64",
        Policy::Edit,
    ),
    k(
        "QRD_HTTP_MAX_CONN",
        "conn",
        Type::Int {
            min: 64,
            max: 100_000,
        },
        "2048",
        Policy::Edit,
    ),
    k("QRD_IPV6_PUNCH", "conn", Type::YesNo, "Y", Policy::Edit),
    k("QRD_HEARTBEAT", "conn", Type::YesNo, "Y", Policy::Edit),
    k(
        "QRD_SIG_NONCE",
        "security",
        Type::YesNo,
        "Y",
        Policy::StrictOnly("Y"),
    ),
    k(
        "QRD_RDV_ONLY",
        "security",
        Type::YesNo,
        "Y",
        Policy::StrictOnly("Y"),
    ),
    k(
        "QRD_RDV_RAW",
        "security",
        Type::YesNo,
        "N",
        Policy::StrictOnly("N"),
    ),
    k(
        "QRD_RDV_P1",
        "security",
        Type::YesNo,
        "N",
        Policy::StrictOnly("N"),
    ),
    k(
        "QRD_LISTPEERS_TOKEN",
        "security",
        Type::YesNo,
        "Y",
        Policy::StrictOnly("Y"),
    ),
    k(
        "QRD_LOGIN_PLAIN",
        "security",
        Type::Text,
        "N",
        Policy::ReadOnly,
    ),
    k(
        "QRD_PLAIN_API",
        "security",
        Type::Text,
        "off",
        Policy::ReadOnly,
    ),
    k(
        "QRD_RUNTIME_CONSOLE",
        "security",
        Type::Text,
        "N",
        Policy::ReadOnly,
    ),
    k(
        "QRD_CLUSTER_PUBLIC_CA",
        "security",
        Type::Text,
        "N",
        Policy::ReadOnly,
    ),
    k(
        "QRD_ADMIN_WEB_ALLOW",
        "security",
        Type::Text,
        "",
        Policy::ReadOnly,
    ),
    k(
        "QRD_REG_PROOF",
        "security",
        // To `change` only under the conditions of `change_blocked`.
        Type::Choice(&["record", "change"]),
        "record",
        Policy::Edit,
    ),
    k("QRD_UPDATE", "features", Type::YesNo, "Y", Policy::Edit),
    k("QRD_TLS_PINNED", "features", Type::YesNo, "Y", Policy::Edit),
    k(
        "AUDIT_RETENTION_DAYS",
        "records",
        Type::Int { min: 30, max: 3650 },
        "180",
        Policy::Edit,
    ),
];

pub fn key(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name.eq_ignore_ascii_case(name))
}

/// Alarm: settings put back after failed start-ups.
pub const ALARM_REVERTED: i64 = 2022;

/// The restart guard's row in `qrd_config` (not a setting).
pub const RESTART_ROW: &str = "@restart";
/// Fewest seconds between two restarts from the console.
pub const RESTART_MIN_SECS: i64 = 600;
/// Failed start-ups after a console restart before its changes are undone.
const MAX_ATTEMPTS: i64 = 3;
/// Seconds a start-up must last to count as good.
pub const GOOD_AFTER_SECS: u64 = 60;
const MARKER: &str = ".qrd-restart.json";

fn norm(name: &str) -> String {
    name.to_uppercase().replace('-', "_")
}

/// Where each setting came from at start-up.
#[derive(Default, Debug)]
struct Origin {
    /// Set by the service file or the command line.
    service: HashSet<String>,
    /// Set by `data/.env` (and not by the service file).
    env_file: HashSet<String>,
    /// Console settings applied at start-up.
    web: HashMap<String, String>,
    /// Settings put back after failed start-ups (key, value restored).
    reverted: Vec<(String, Option<String>)>,
    started: i64,
}

lazy_static::lazy_static! {
    static ref ORIGIN: std::sync::RwLock<Origin> = Default::default();
}

/// Start of `init_args`: the names the process environment already has
/// (systemd's Environment= and drop-ins).
pub fn note_service_env() {
    let mut o = ORIGIN.write().unwrap_or_else(|e| e.into_inner());
    o.started = chrono::Utc::now().timestamp();
    for (k, _) in std::env::vars() {
        o.service.insert(norm(&k));
    }
}

/// Whether the service file (or command line) set `name`.
pub fn from_service(name: &str) -> bool {
    ORIGIN
        .read()
        .map(|o| o.service.contains(&norm(name)))
        .unwrap_or(false)
}

/// `.env` sets `name` only when the service file does not (b51).
pub fn note_env_file(name: &str) -> bool {
    if from_service(name) {
        return false;
    }
    if let Ok(mut o) = ORIGIN.write() {
        o.env_file.insert(norm(name));
    }
    true
}

/// Names the command line or `--config` set (they belong to the service file).
pub fn note_service(name: &str) {
    if let Ok(mut o) = ORIGIN.write() {
        o.service.insert(norm(name));
    }
}

fn db_path() -> PathBuf {
    let url = crate::peer::db_url();
    PathBuf::from(
        url.trim_start_matches("sqlite://")
            .split('?')
            .next()
            .unwrap_or("")
            .to_owned(),
    )
}

/// End of `init_args` (still one thread): applies the console's settings
/// for names the service file does not set, after undoing the last
/// restart's changes if the service has failed to start since.
pub fn apply_at_startup() {
    let path = db_path();
    if !path.is_file() {
        return;
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log::error!("console settings not applied: {e}");
            return;
        }
    };
    let reverted = rt.block_on(check_marker(&path, &marker_path()));
    let rows = match rt.block_on(read_rows(&path)) {
        Ok(r) => r,
        Err(e) => {
            // Before v7 (or a fresh database) there is no table yet.
            log::debug!("console settings: {e}");
            return;
        }
    };
    let mut o = ORIGIN.write().unwrap_or_else(|e| e.into_inner());
    o.reverted = reverted;
    for (name, value) in rows {
        let Some(k) = key(&name) else { continue };
        if k.policy == Policy::ReadOnly || o.service.contains(&norm(k.name)) {
            continue;
        }
        if validate(k, &value).is_err() {
            log::warn!("console setting {}={value:?} ignored: not valid", k.name);
            continue;
        }
        crate::common::set_arg(k.name, &value);
        o.web.insert(norm(k.name), value);
    }
    if !o.web.is_empty() {
        log::info!("console settings applied: {:?}", o.web);
    }
}

async fn connect(path: &std::path::Path) -> Result<sqlx::SqliteConnection, sqlx::Error> {
    use sqlx::ConnectOptions;
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .disable_statement_logging()
        .connect()
        .await
}

async fn read_rows(path: &std::path::Path) -> Result<Vec<(String, String)>, sqlx::Error> {
    let mut c = connect(path).await?;
    let rows: Vec<(String, String)> =
        sqlx::query_as("select key, value from qrd_config where key not like '@%'")
            .fetch_all(&mut c)
            .await?;
    Ok(rows)
}

/// A start-up after a console restart: count it; on the third failed one,
/// put back the values the restart brought in.
///
/// 管理台重启后的启动计数；第三次失败时退回重启前的设置。
async fn check_marker(
    path: &std::path::Path,
    m: &std::path::Path,
) -> Vec<(String, Option<String>)> {
    let Ok(raw) = std::fs::read(m) else {
        return Vec::new();
    };
    let mut v: Value = serde_json::from_slice(&raw).unwrap_or_default();
    let attempts = v["attempts"].as_i64().unwrap_or(0) + 1;
    if attempts < MAX_ATTEMPTS {
        v["attempts"] = json!(attempts);
        let _ = std::fs::write(m, v.to_string());
        return Vec::new();
    }
    let rows: Vec<(String, Option<String>)> = v["rows"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some((
                        r["key"].as_str()?.to_owned(),
                        r["prev"].as_str().map(str::to_owned),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut done = Vec::new();
    if let Ok(mut c) = connect(path).await {
        for (k, prev) in &rows {
            let r = match prev {
                Some(p) => sqlx::query("update qrd_config set value = ?, prev = null, by_user = 'auto-revert', at = current_timestamp where key = ?")
                    .bind(p)
                    .bind(k)
                    .execute(&mut c)
                    .await,
                None => sqlx::query("delete from qrd_config where key = ?").bind(k).execute(&mut c).await,
            };
            if r.is_ok() {
                done.push((k.clone(), prev.clone()));
            }
        }
    }
    log::error!("the service failed to start {attempts} times after a console restart; settings put back: {done:?}");
    let _ = std::fs::remove_file(m);
    done
}

fn marker_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(MARKER)
}

/// After [`GOOD_AFTER_SECS`] of running: this start-up was good.
pub fn spawn_good_start() {
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(GOOD_AFTER_SECS)).await;
        let _ = std::fs::remove_file(marker_path());
    });
}

/// Settings put back at this start-up (for the alarm).
pub fn reverted() -> Vec<(String, Option<String>)> {
    ORIGIN
        .read()
        .map(|o| o.reverted.clone())
        .unwrap_or_default()
}

/// Checks a value for `k` as the console would store it (Y/N normalised).
///
/// 核对取值；只读项和会放松安全的取值一律拒绝。
pub fn validate(k: &Key, value: &str) -> Result<String, &'static str> {
    let v = value.trim();
    let v = match k.typ {
        Type::YesNo => match v.to_uppercase().as_str() {
            "Y" | "YES" | "1" | "TRUE" | "ON" => "Y".to_owned(),
            "N" | "NO" | "0" | "FALSE" | "OFF" => "N".to_owned(),
            _ => return Err("bad_value"),
        },
        Type::Int { min, max } => match v.parse::<i64>() {
            Ok(n) if (min..=max).contains(&n) => n.to_string(),
            _ => return Err("out_of_range"),
        },
        Type::Text => v.to_owned(),
        Type::Choice(list) => match list.iter().find(|c| c.eq_ignore_ascii_case(v)) {
            Some(c) => (*c).to_owned(),
            None => return Err("bad_value"),
        },
    };
    match k.policy {
        Policy::ReadOnly => Err("read_only"),
        Policy::StrictOnly(s) if v != s => Err("strict_only"),
        _ => Ok(v),
    }
}

/// Doc 72 §6.2: why `QRD_REG_PROOF` may not be set to `change` on this server now; `None` when it
/// may. Asked by the server when the setting is saved, whatever the page showed. Going back to
/// `record` is always allowed. `peer`: the state of the link to the other server of a pair.
///
/// Some device must have proved its key, or nothing would be protected although it looks so. In a
/// pair the other server must know the rules: an older one would replace a key and mirror that.
/// The backup server goes first, then the primary, which therefore needs a backup already on
/// `change`: this way there is no moment when the backup may do what the primary refuses.
///
/// 设计 72 §6.2：本服务器现在为什么不能把 `QRD_REG_PROOF` 设为 `change`；可以时返回 `None`。保存设置时
/// 由服务端判断，不管页面上显示什么。改回 `record` 总是允许。`peer` 是主备中另一台的连接状态。
///
/// 至少要有一台设备证明过密钥，否则看起来生效了、其实什么都没保护。主备的另一台必须认识这套规则，旧版本
/// 会自己换掉密钥再同步过来。次序是先备用、后主服务器，所以主服务器要求备用已经是 `change`：这样不会出现
/// 主服务器拒绝、备用却放行的时段。
pub async fn change_blocked(
    db: &crate::database::Database,
    role: crate::cluster::Role,
    peer: Option<&crate::cluster::Status>,
) -> Option<&'static str> {
    use crate::cluster::Role;
    if let Some(s) = peer {
        if s.state != "ok" {
            return Some("peer_unknown");
        }
        if s.peer_schema.unwrap_or(0) < REG_PROOF_SCHEMA {
            return Some("peer_too_old");
        }
        if role == Role::Primary && s.peer_reg_proof.as_deref() != Some("change") {
            return Some("peer_mode_differs");
        }
    }
    if role == Role::Backup {
        // Devices prove their keys to the primary; here all count as proven.
        return None;
    }
    let proven: Result<i64, _> = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query_scalar(
                "select count(*) from qrd_device_proof d join peer p on p.id = d.device_id
                 where p.pk = d.pk",
            )
            .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
            .await?)
        })
        .await;
    match proven {
        Ok(n) if n > 0 => None,
        Ok(_) => Some("none_proven"),
        Err(_) => Some("db"),
    }
}

/// The schema of the first version that knows `QRD_REG_PROOF=change`.
const REG_PROOF_SCHEMA: i64 = 12;

/// [`change_blocked`] for this server as it runs.
pub async fn change_blocked_here(db: &crate::database::Database) -> Option<&'static str> {
    let st = crate::cluster::status();
    let peer = crate::cluster::enabled().then_some(&st);
    change_blocked(db, crate::cluster::role(), peer).await
}

/// Saves `changes` (name -> value, or null to clear) in `qrd_config`.
/// Nothing is saved unless every change is valid. Returns the names changed.
pub async fn save(
    db: &crate::database::Database,
    changes: &serde_json::Map<String, Value>,
    by: &str,
) -> Result<Vec<String>, (String, &'static str)> {
    let mut plan: Vec<(&'static str, Option<String>)> = Vec::new();
    for (name, v) in changes {
        let k = key(name).ok_or((name.clone(), "unknown_key"))?;
        if from_service(k.name) {
            return Err((k.name.to_owned(), "service_locked"));
        }
        match v {
            Value::Null => {
                if k.policy == Policy::ReadOnly {
                    return Err((k.name.to_owned(), "read_only"));
                }
                plan.push((k.name, None));
            }
            Value::String(s) => plan.push((
                k.name,
                Some(validate(k, s).map_err(|e| (k.name.to_owned(), e))?),
            )),
            Value::Number(n) => plan.push((
                k.name,
                Some(validate(k, &n.to_string()).map_err(|e| (k.name.to_owned(), e))?),
            )),
            Value::Bool(b) => plan.push((
                k.name,
                Some(validate(k, if *b { "Y" } else { "N" }).map_err(|e| (k.name.to_owned(), e))?),
            )),
            _ => return Err((k.name.to_owned(), "bad_value")),
        }
    }
    if plan
        .iter()
        .any(|(n, v)| *n == "QRD_REG_PROOF" && v.as_deref() == Some("change"))
        && crate::switches::reg_proof() != crate::switches::RegProofMode::Change
    {
        if let Some(why) = change_blocked_here(db).await {
            return Err(("QRD_REG_PROOF".to_owned(), why));
        }
    }
    let by = by.to_owned();
    let names: Vec<String> = plan.iter().map(|(n, _)| n.to_string()).collect();
    db.with_conn(|mut c| async move {
        use std::ops::DerefMut;
        sqlx::query("begin immediate").execute(c.deref_mut()).await?;
        let r: Result<(), sqlx::Error> = async {
            for (name, val) in &plan {
                let cur: Option<(String,)> = sqlx::query_as("select value from qrd_config where key = ?")
                    .bind(name)
                    .fetch_optional(c.deref_mut())
                    .await?;
                match val {
                    Some(v) => {
                        sqlx::query(
                            "insert into qrd_config(key, value, prev, by_user) values(?, ?, ?, ?)
                             on conflict(key) do update set prev = qrd_config.value, value = excluded.value,
                               by_user = excluded.by_user, at = current_timestamp",
                        )
                        .bind(name)
                        .bind(v)
                        .bind(cur.as_ref().map(|c| c.0.clone()))
                        .bind(&by)
                        .execute(c.deref_mut())
                        .await?;
                    }
                    None => {
                        sqlx::query("delete from qrd_config where key = ?")
                            .bind(name)
                            .execute(c.deref_mut())
                            .await?;
                    }
                }
            }
            Ok(())
        }
        .await;
        match r {
            Ok(()) => {
                sqlx::query("commit").execute(c.deref_mut()).await?;
                Ok(())
            }
            Err(e) => {
                let _ = sqlx::query("rollback").execute(c.deref_mut()).await;
                Err(e.into())
            }
        }
    })
    .await
    .map_err(|e| (e.to_string(), "db"))?;
    Ok(names)
}

async fn rows(db: &crate::database::Database) -> HashMap<String, (String, String, String)> {
    db.with_conn(|mut c| async move {
        let r: Vec<(String, String, String, chrono::NaiveDateTime)> =
            sqlx::query_as("select key, value, by_user, at from qrd_config")
                .fetch_all(std::ops::DerefMut::deref_mut(&mut c))
                .await?;
        Ok(r.into_iter()
            .map(|(k, v, b, at)| (k, (v, b, at.format("%Y-%m-%dT%H:%M:%SZ").to_string())))
            .collect())
    })
    .await
    .unwrap_or_default()
}

/// The settings page: every known setting with its value, source and
/// whether a saved value waits for a restart.
pub async fn view(db: &crate::database::Database) -> Value {
    let saved = rows(db).await;
    let o = ORIGIN.read().unwrap_or_else(|e| e.into_inner());
    let items: Vec<Value> = KEYS
        .iter()
        .map(|k| {
            let n = norm(k.name);
            let current = crate::common::get_arg_opt(k.name);
            let source = if o.service.contains(&n) {
                "service"
            } else if o.web.contains_key(&n) {
                "web"
            } else if o.env_file.contains(&n) {
                "env_file"
            } else {
                "default"
            };
            let saved_v = saved.get(k.name);
            // A saved value differs from what this process runs with.
            let pending = source != "service"
                && k.policy != Policy::ReadOnly
                && saved_v.map(|s| s.0.clone()) != o.web.get(&n).cloned();
            let (policy, strict) = match k.policy {
                Policy::Edit => ("edit", None),
                Policy::StrictOnly(s) => ("strict_only", Some(s)),
                Policy::ReadOnly => ("read_only", None),
            };
            let (typ, min, max) = match k.typ {
                Type::YesNo => ("yesno", None, None),
                Type::Int { min, max } => ("int", Some(min), Some(max)),
                Type::Text => ("text", None, None),
                Type::Choice(_) => ("choice", None, None),
            };
            let choices = match k.typ {
                Type::Choice(list) => Some(list),
                _ => None,
            };
            json!({
                "name": k.name, "group": k.group, "type": typ, "min": min, "max": max,
                "choices": choices,
                "default": k.default, "policy": policy, "strict": strict,
                "current": current.unwrap_or_else(|| k.default.to_owned()),
                "source": source,
                "saved": saved_v.map(|s| s.0.clone()),
                "saved_by": saved_v.map(|s| s.1.clone()),
                "saved_at": saved_v.map(|s| s.2.clone()),
                "pending": pending,
            })
        })
        .collect();
    let last_restart = saved.get(RESTART_ROW).map(|s| s.2.clone());
    json!({
        "items": items,
        "started": o.started,
        "last_restart": last_restart,
        "reverted": o.reverted.iter().map(|(k, v)| json!({"key": k, "value": v})).collect::<Vec<_>>(),
    })
}

/// The settings changed since `started`, with what they were: what a start-up that keeps
/// failing puts back. Rows that are no settings begin with `@`.
///
/// 从 `started` 起改过的设置及其原值：启动一再失败时据此改回。以 `@` 开头的行不是设置。
pub(crate) async fn changed_since(
    db: &crate::database::Database,
    started: i64,
) -> hbb_common::ResultType<Vec<(String, Option<String>)>> {
    db.with_conn(|mut c| async move {
        let r: Vec<(String, Option<String>, chrono::NaiveDateTime)> =
            sqlx::query_as("select key, prev, at from qrd_config where key not like '@%'")
                .fetch_all(std::ops::DerefMut::deref_mut(&mut c))
                .await?;
        Ok(r.into_iter()
            .filter(|(_, _, at)| at.and_utc().timestamp() >= started)
            .map(|(k, p, _)| (k, p))
            .collect())
    })
    .await
}

/// "Save and restart" (doc 33 D6): refuses within [`RESTART_MIN_SECS`] of
/// the last one, notes the settings changed since this process started (so
/// a start-up that keeps failing puts them back), then exits after the
/// reply; systemd (`Restart=always`) starts the service again.
///
/// “保存并重启”有最短间隔；先记下本次改了哪些设置，起不来时好自动撤回。
pub async fn restart(db: &crate::database::Database, by: &str) -> Result<(), &'static str> {
    let saved = rows(db).await;
    if let Some((_, _, at)) = saved.get(RESTART_ROW) {
        if let Ok(t) = chrono::NaiveDateTime::parse_from_str(at, "%Y-%m-%dT%H:%M:%SZ") {
            if chrono::Utc::now().timestamp() - t.and_utc().timestamp() < RESTART_MIN_SECS {
                return Err("restart_too_soon");
            }
        }
    }
    let started = ORIGIN.read().map(|o| o.started).unwrap_or(0);
    let by2 = by.to_owned();
    let changed = changed_since(db, started).await.map_err(|_| "db")?;
    db.with_conn(|mut c| async move {
        sqlx::query(
            "insert into qrd_config(key, value, by_user) values(?, '', ?)
             on conflict(key) do update set by_user = excluded.by_user, at = current_timestamp",
        )
        .bind(RESTART_ROW)
        .bind(&by2)
        .execute(std::ops::DerefMut::deref_mut(&mut c))
        .await?;
        Ok(())
    })
    .await
    .map_err(|_| "db")?;
    if cfg!(test) {
        // Tests run in the source tree: no marker file, no exit.
        return Ok(());
    }
    let marker = json!({
        "attempts": 0,
        "by": by,
        "rows": changed.iter().map(|(k, p)| json!({"key": k, "prev": p})).collect::<Vec<_>>(),
    });
    std::fs::write(marker_path(), marker.to_string()).map_err(|_| "io")?;
    log::warn!("restart requested from the console by {by}");
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        crate::admin::finish_writes(std::time::Duration::from_secs(10)).await;
        log::warn!("exiting for a restart (systemd starts the service again)");
        std::process::exit(0);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        let k = key("QRD_SIGNAL_MAX_CONN").unwrap();
        assert_eq!(validate(k, " 9000 "), Ok("9000".to_owned()));
        assert_eq!(validate(k, "10"), Err("out_of_range"));
        assert_eq!(validate(k, "x"), Err("out_of_range"));
        let k = key("QRD_RELAY_REQUIRE_KEY").unwrap();
        assert_eq!(validate(k, "yes"), Ok("Y".to_owned()));
        assert_eq!(validate(k, "N"), Err("strict_only"));
        let k = key("QRD_RDV_RAW").unwrap();
        assert_eq!(validate(k, "Y"), Err("strict_only"));
        assert_eq!(validate(k, "n"), Ok("N".to_owned()));
        let k = key("QRD_LOGIN_PLAIN").unwrap();
        assert_eq!(validate(k, "N"), Err("read_only"));
        assert!(
            key("QRD_ADMIN_WEB").is_none(),
            "the console's own switch is not settable"
        );
    }

    #[tokio::test]
    async fn failed_starts_put_settings_back() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite3");
        let marker = dir.path().join(MARKER);
        {
            use sqlx::ConnectOptions;
            let mut c = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db)
                .create_if_missing(true)
                .connect()
                .await
                .unwrap();
            sqlx::query("create table qrd_config(key varchar(64) primary key not null, value text not null, prev text, by_user text not null, at datetime not null default(current_timestamp))")
                .execute(&mut c).await.unwrap();
            sqlx::query("insert into qrd_config(key, value, prev, by_user) values('QRD_SIGNAL_MAX_CONN', '9000', '8000', 'boss'), ('QRD_HEARTBEAT', 'N', null, 'boss')")
                .execute(&mut c).await.unwrap();
        }
        std::fs::write(&marker, json!({"attempts": 0, "rows": [
            {"key": "QRD_SIGNAL_MAX_CONN", "prev": "8000"}, {"key": "QRD_HEARTBEAT", "prev": null}]}).to_string()).unwrap();
        // Two failed starts are counted; the third puts the values back.
        assert!(check_marker(&db, &marker).await.is_empty());
        assert!(check_marker(&db, &marker).await.is_empty());
        let r = check_marker(&db, &marker).await;
        assert_eq!(r.len(), 2);
        assert!(!marker.exists());
        let rows = read_rows(&db).await.unwrap();
        assert_eq!(
            rows,
            vec![("QRD_SIGNAL_MAX_CONN".to_owned(), "8000".to_owned())]
        );
        // No marker: nothing happens.
        assert!(check_marker(&db, &marker).await.is_empty());
    }
}
