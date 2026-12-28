//! Change capture and application for the cluster mirror (doc 17 §3.2).
//!
//! Every mirrored table has insert / update / delete triggers that append
//! "which row changed" to `qrd_changelog`. The log never carries row data:
//! [`collect`] reads the *current* row when it ships an entry, so applying
//! the same entry twice is harmless and an interrupted pull simply resumes.
//!
//! While [`apply`] writes a peer's rows it puts a row in `qrd_repl_ctx`;
//! the triggers see it and stay quiet, so a change never bounces back.
//!
//! Account tables (`user`, `user_token`, `peer`) carry `updated_at` (ms) and
//! `origin` (`P` primary / `B` backup), both filled by the triggers. Conflicts
//! go to the newer `updated_at`; at the same millisecond the primary wins.
//! Deletes leave a tombstone (`qrd_tombstone`, kept 30 days) so a late
//! update from the other side cannot bring the row back.
//!
//! 镜像的变更采集与写入。触发器只记“哪一行变了”，发送时才读该行的当前值，
//! 所以重复应用无害，中断后可以接着拉。
//! 写入对方的数据期间触发器不记录，变更不会来回弹。冲突以修改时间新的为准，
//! 同一毫秒以主服务器为准；删除会留下 30 天的墓碑，迟到的更新不能让它复活。

use crate::database::{Database, DbConn};
use hbb_common::{bail, log, ResultType};
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::ops::DerefMut;

/// Now in unix milliseconds, as SQL.
const NOW: &str = "cast((julianday('now') - 2440587.5) * 86400000 as integer)";
/// How far ahead of our clock a peer's change time may be (doc 29, cluster
/// audit F2/F4); also caps the trigger's `old.updated_at + 1`.
pub(crate) const AT_AHEAD_MS: i64 = 600_000;
/// This node's origin letter, as SQL.
const ORIGIN: &str = "coalesce((select v from qrd_cluster_meta where k='origin'), 'P')";
/// Triggers fire only for local writes.
const GUARD: &str = "not exists (select 1 from qrd_repl_ctx)";

/// Changelog entries are kept this long; a peer further behind takes a snapshot.
pub const LOG_KEEP_MS: i64 = 7 * 24 * 3600 * 1000;
/// Tombstones are kept this long.
pub const TOMB_KEEP_MS: i64 = 30 * 24 * 3600 * 1000;
/// Most entries one `changes` answer carries.
pub const BATCH: i64 = 500;

/// How a mirrored table is keyed and replicated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Account data with `updated_at` / `origin`, both directions.
    Account,
    /// Append-only audit records, deduplicated by `(device_id, nonce)`.
    Audit,
    /// Cluster configuration, primary -> backup only.
    Config,
}

/// One mirrored table.
#[derive(Clone, Copy, Debug)]
pub struct Table {
    pub name: &'static str,
    pub kind: Kind,
    /// SQL for the changelog key of `new.` / `old.` rows; `{r}` is the row alias.
    pk_sql: &'static str,
    /// The conflict target of the upsert.
    conflict: &'static str,
    /// Extra trigger condition on the row (`{r}` alias), e.g. skip web sessions.
    cond: Option<&'static str>,
    /// Delete condition (`old.`), if different from `cond`.
    del_cond: Option<&'static str>,
}

/// The tables mirrored between the two servers, with how each is keyed and
/// which rows stay local (web sessions, expired tokens).
pub const TABLES: [Table; 11] = [
    Table {
        name: "user",
        kind: Kind::Account,
        pk_sql: "hex({r}.guid)",
        conflict: "guid",
        cond: None,
        del_cond: None,
    },
    Table {
        name: "user_token",
        kind: Kind::Account,
        pk_sql: "{r}.token",
        conflict: "token",
        // Browser sessions (console and browser controller) belong to one server.
        cond: Some("{r}.kind not in ('web', 'webctl')"),
        // Expired tokens are purged on each side by itself.
        del_cond: Some("old.kind not in ('web', 'webctl') and old.expires_at > current_timestamp"),
    },
    Table {
        name: "peer",
        kind: Kind::Account,
        // Keyed by device ID: each server gives a new device its own guid.
        pk_sql: "{r}.id",
        conflict: "id",
        cond: None,
        del_cond: None,
    },
    Table {
        name: "audit_conn",
        kind: Kind::Audit,
        pk_sql: "{r}.device_id || char(10) || {r}.nonce",
        conflict: "device_id, nonce",
        cond: None,
        del_cond: None,
    },
    Table {
        name: "audit_file",
        kind: Kind::Audit,
        pk_sql: "{r}.device_id || char(10) || {r}.nonce",
        conflict: "device_id, nonce",
        cond: None,
        del_cond: None,
    },
    Table {
        name: "audit_alarm",
        kind: Kind::Audit,
        pk_sql: "{r}.device_id || char(10) || {r}.nonce",
        conflict: "device_id, nonce",
        cond: None,
        del_cond: None,
    },
    Table {
        name: "qrd_relay",
        kind: Kind::Config,
        pk_sql: "cast({r}.id as text)",
        conflict: "id",
        cond: None,
        del_cond: None,
    },
    Table {
        name: "qrd_idsrv",
        kind: Kind::Config,
        pk_sql: "cast({r}.id as text)",
        conflict: "id",
        cond: None,
        del_cond: None,
    },
    Table {
        // Temporary limits (doc 66 §4): set on the primary, in force on both.
        name: "qrd_temp_limit",
        kind: Kind::Config,
        pk_sql: "cast({r}.id as text)",
        conflict: "id",
        cond: None,
        del_cond: None,
    },
    Table {
        // Which accounts have two-step verification on the primary (doc 70 §7): the fact, never
        // the secret. The primary alone writes it.
        // 哪些账号在主服务器上开启了两步验证（设计 70 §7）：只有这个事实，没有密钥。只由主服务器写。
        name: "qrd_totp_mark",
        kind: Kind::Config,
        pk_sql: "hex({r}.user_guid)",
        conflict: "user_guid",
        cond: None,
        del_cond: None,
    },
    Table {
        // Keys the administrator or the owner released (doc 72 §6.5): without it the backup
        // would take the new key for another machine under the same ID.
        // 管理员或原账号放行过的换密钥（设计 72 §6.5）。没有它，备用服务器会把新密钥当成同一编号的
        // 另一台机器。
        name: "qrd_rekey_ok",
        kind: Kind::Config,
        pk_sql: "cast({r}.id as text)",
        conflict: "id",
        cond: None,
        del_cond: None,
    },
];

/// The mirrored table called `name`; `None` for a table the peer must not
/// write (a change naming it is skipped).
pub fn table(name: &str) -> Option<&'static Table> {
    TABLES.iter().find(|t| t.name == name)
}

impl Table {
    fn pk(&self, r: &str) -> String {
        self.pk_sql.replace("{r}", r)
    }
    fn cond(&self, r: &str) -> String {
        self.cond
            .map(|c| format!(" and {}", c.replace("{r}", r)))
            .unwrap_or_default()
    }
    fn del_cond(&self) -> String {
        match self.del_cond {
            Some(c) => format!(" and {c}"),
            None => self.cond("old"),
        }
    }
    /// The primary-key column of the base table (for the trigger's own update).
    fn key_col(&self) -> &'static str {
        match self.name {
            "user" | "peer" => "guid",
            "user_token" => "token",
            _ => "id",
        }
    }
}

// ------------------------------------------------------------------ schema

/// Schema step 6 (doc 17 §1.1 / §3.2). Run inside the migration transaction.
pub(crate) async fn migrate_step(c: &mut DbConn) -> Result<(), sqlx::Error> {
    for t in ["user", "user_token", "peer"] {
        let have: Vec<String> = sqlx::query(&format!("pragma table_info({t})"))
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .map(|r| r.get::<String, _>("name"))
            .collect();
        for col in [
            "updated_at integer not null default 0",
            "origin varchar(1) not null default 'P'",
        ] {
            // Idempotent: the step may run again on a database whose
            // schema_version was rolled back by hand.
            if have.iter().any(|h| col.starts_with(&format!("{h} "))) {
                continue;
            }
            sqlx::query(&format!("alter table {t} add column {col}"))
                .execute(c.deref_mut())
                .await?;
        }
    }
    for sql in [
        "create table if not exists qrd_changelog (
            seq integer primary key autoincrement,
            tbl varchar(16) not null,
            pk text not null,
            op varchar(1) not null,
            at integer not null,
            origin varchar(1) not null)",
        "create index if not exists idx_qrd_changelog_at on qrd_changelog(at)",
        "create table if not exists qrd_tombstone (
            tbl varchar(16) not null,
            pk text not null,
            at integer not null,
            origin varchar(1) not null,
            primary key(tbl, pk)) without rowid",
        "create table if not exists qrd_repl_ctx (applying integer)",
        "create table if not exists qrd_cluster_meta (
            k varchar(32) primary key not null,
            v text not null) without rowid",
        "create table if not exists qrd_idsrv (
            id integer primary key autoincrement,
            name varchar(64) not null unique,
            addr varchar(255) not null,
            api varchar(255) not null default '',
            enabled integer not null default 1,
            created_at integer not null,
            updated_at integer not null)",
    ] {
        sqlx::query(sql).execute(c.deref_mut()).await?;
    }
    Ok(())
}

/// The trigger statements for every mirrored table.
pub fn trigger_sql() -> Vec<(String, String)> {
    let mut out = vec![];
    for t in TABLES.iter() {
        let n = t.name;
        let log = |op: &str, r: &str| {
            format!(
                "insert into qrd_changelog(tbl, pk, op, at, origin) values('{n}', {}, '{op}', {NOW}, {ORIGIN});",
                t.pk(r)
            )
        };
        let untomb = |r: &str| {
            format!(
                "delete from qrd_tombstone where tbl='{n}' and pk={};",
                t.pk(r)
            )
        };
        let tomb = format!(
            "insert or replace into qrd_tombstone(tbl, pk, at, origin) values('{n}', {}, {NOW}, {ORIGIN});",
            t.pk("old")
        );
        match t.kind {
            Kind::Account => {
                let k = t.key_col();
                out.push((
                    format!("qrd_cl_{n}_i"),
                    format!(
                        "create trigger qrd_cl_{n}_i after insert on {n} when {GUARD}{} begin
                           update {n} set updated_at={NOW}, origin={ORIGIN} where {k}=new.{k};
                           {} {} end",
                        t.cond("new"),
                        untomb("new"),
                        log("U", "new")
                    ),
                ));
                // Fires only when the statement left updated_at alone, so the
                // trigger's own update (and an applied row) never re-logs.
                out.push((
                    format!("qrd_cl_{n}_u"),
                    format!(
                        "create trigger qrd_cl_{n}_u after update on {n}
                         when {GUARD} and new.updated_at = old.updated_at{} begin
                           update {n} set updated_at=max({NOW}, min(coalesce(cast(old.updated_at as integer), 0), {NOW} + {AT_AHEAD_MS}) + 1), origin={ORIGIN}
                             where {k}=new.{k};
                           {} {} end",
                        t.cond("new"),
                        untomb("new"),
                        log("U", "new")
                    ),
                ));
                out.push((
                    format!("qrd_cl_{n}_d"),
                    format!(
                        "create trigger qrd_cl_{n}_d after delete on {n} when {GUARD}{} begin
                           {tomb} {} end",
                        t.del_cond(),
                        log("D", "old")
                    ),
                ));
            }
            Kind::Audit => {
                out.push((
                    format!("qrd_cl_{n}_i"),
                    format!(
                        "create trigger qrd_cl_{n}_i after insert on {n} when {GUARD} begin {} end",
                        log("U", "new")
                    ),
                ));
                if n == "audit_alarm" {
                    out.push((
                        format!("qrd_cl_{n}_u"),
                        format!(
                            "create trigger qrd_cl_{n}_u after update of handled_at, handled_by on {n}
                             when {GUARD} begin {} end",
                            log("U", "new")
                        ),
                    ));
                }
            }
            Kind::Config => {
                out.push((
                    format!("qrd_cl_{n}_i"),
                    format!(
                        "create trigger qrd_cl_{n}_i after insert on {n} when {GUARD} begin {} {} end",
                        untomb("new"),
                        log("U", "new")
                    ),
                ));
                out.push((
                    format!("qrd_cl_{n}_u"),
                    format!(
                        "create trigger qrd_cl_{n}_u after update on {n} when {GUARD} begin {} {} end",
                        untomb("new"),
                        log("U", "new")
                    ),
                ));
                out.push((
                    format!("qrd_cl_{n}_d"),
                    format!(
                        "create trigger qrd_cl_{n}_d after delete on {n} when {GUARD} begin {tomb} {} end",
                        log("D", "old")
                    ),
                ));
            }
        }
    }
    // A device that changes its ID (key replacement under a new ID) leaves
    // the old ID behind on the other side unless it is deleted there too.
    out.push((
        "qrd_cl_peer_rn".to_owned(),
        format!(
            "create trigger qrd_cl_peer_rn after update of id on peer
             when {GUARD} and old.id <> new.id begin
               insert or replace into qrd_tombstone(tbl, pk, at, origin) values('peer', old.id, {NOW}, {ORIGIN});
               insert into qrd_changelog(tbl, pk, op, at, origin) values('peer', old.id, 'D', {NOW}, {ORIGIN});
             end"
        ),
    ));
    out
}

/// (Re)creates the triggers and this database's log id. Idempotent; run at
/// every open once the schema is at step 6 or later.
pub(crate) async fn install_triggers(c: &mut DbConn) -> Result<(), sqlx::Error> {
    let want = trigger_sql();
    let have: HashMap<String, String> = sqlx::query(
        "select name, sql from sqlite_master where type='trigger' and name like 'qrd_cl_%'",
    )
    .fetch_all(c.deref_mut())
    .await?
    .iter()
    .map(|r| {
        (
            r.get::<String, _>(0),
            r.get::<Option<String>, _>(1).unwrap_or_default(),
        )
    })
    .collect();
    let wanted: HashSet<&str> = want.iter().map(|(n, _)| n.as_str()).collect();
    let same = have.len() == want.len()
        && want
            .iter()
            .all(|(n, s)| have.get(n).map(|h| h == s).unwrap_or(false));
    let has_id: i64 = sqlx::query("select count(*) from qrd_cluster_meta where k='log_id'")
        .fetch_one(c.deref_mut())
        .await?
        .get(0);
    if same && has_id > 0 {
        return Ok(());
    }
    sqlx::query("begin immediate")
        .execute(c.deref_mut())
        .await?;
    let r = async {
        for n in have.keys() {
            if !wanted.contains(n.as_str()) || !same {
                sqlx::query(&format!("drop trigger if exists {n}"))
                    .execute(c.deref_mut())
                    .await?;
            }
        }
        if !same {
            for (_, s) in &want {
                sqlx::query(s).execute(c.deref_mut()).await?;
            }
        }
        sqlx::query("insert or ignore into qrd_cluster_meta(k, v) values('log_id', ?)")
            .bind(&crate::account::generate_token()[..16])
            .execute(c.deref_mut())
            .await?;
        Ok::<_, sqlx::Error>(())
    }
    .await;
    crate::database::finish_tx(c, r)
        .await
        .map_err(|e| sqlx::Error::Protocol(e.to_string()))
}

// ------------------------------------------------------------------ meta

/// A value of `qrd_cluster_meta` (cursor, log id, origin letter, ...).
pub async fn meta_get(db: &Database, k: &str) -> ResultType<Option<String>> {
    let k = k.to_owned();
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("select v from qrd_cluster_meta where k=?")
            .bind(&k)
            .fetch_optional(c.deref_mut())
            .await?
            .map(|r| r.get::<String, _>(0)))
    })
    .await
}

/// Whether this database is a backup server's, read inside the caller's transaction. The command
/// line and the migration ask too, which do not know the service's configuration.
///
/// 本库是否属于备用服务器，在调用者的事务里读取。命令行和数据库升级也要问，它们不知道服务的配置。
pub(crate) async fn is_backup_db(c: &mut DbConn) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("select 1 from qrd_cluster_meta where k='origin' and v='B'")
            .fetch_optional(c.deref_mut())
            .await?
            .is_some(),
    )
}

/// Sets a `qrd_cluster_meta` value (insert or replace).
pub async fn meta_set(db: &Database, k: &str, v: &str) -> ResultType<()> {
    let (k, v) = (k.to_owned(), v.to_owned());
    db.with_conn(|mut c| async move {
        sqlx::query("insert into qrd_cluster_meta(k, v) values(?, ?) on conflict(k) do update set v=excluded.v")
            .bind(&k)
            .bind(&v)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

/// Removes these `qrd_cluster_meta` keys (missing ones are fine).
pub async fn meta_del(db: &Database, keys: &[&str]) -> ResultType<()> {
    let keys: Vec<String> = keys.iter().map(|s| s.to_string()).collect();
    db.with_conn(|mut c| async move {
        for k in &keys {
            sqlx::query("delete from qrd_cluster_meta where k=?")
                .bind(k)
                .execute(c.deref_mut())
                .await?;
        }
        Ok(())
    })
    .await
}

/// This database's log id (random, made once): a peer whose stored id differs
/// is looking at a replaced or restored database and must start over.
pub async fn log_id(db: &Database) -> ResultType<String> {
    Ok(meta_get(db, "log_id").await?.unwrap_or_default())
}

// ------------------------------------------------------------------ columns

/// Column names of `t` and whether each is a blob (shipped as hex).
async fn columns(c: &mut DbConn, t: &str) -> Result<Vec<(String, bool)>, sqlx::Error> {
    let rows = sqlx::query(&format!("pragma table_info({t})"))
        .fetch_all(c.deref_mut())
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let name: String = r.get("name");
            let ty: String = r.try_get("type").unwrap_or_default();
            (name, ty.to_ascii_lowercase().contains("blob"))
        })
        .filter(|(n, _)| !(t.starts_with("audit_") && n == "id"))
        .collect())
}

/// `json_object(...)` over the columns, blobs as hex (NULL stays NULL).
fn json_expr(cols: &[(String, bool)]) -> String {
    let parts: Vec<String> = cols
        .iter()
        .map(|(n, blob)| {
            if *blob {
                format!("'{n}', case when \"{n}\" is null then null else hex(\"{n}\") end")
            } else {
                format!("'{n}', \"{n}\"")
            }
        })
        .collect();
    format!("json_object({})", parts.join(", "))
}

/// The WHERE clause and binds that find the row a changelog key names.
fn key_where(t: &Table, pk: &str) -> Option<(String, Vec<KeyBind>)> {
    match t.name {
        "user" => Some(("guid=?".into(), vec![KeyBind::Blob(unhex(pk)?)])),
        "user_token" => Some(("token=?".into(), vec![KeyBind::Text(pk.to_owned())])),
        "qrd_totp_mark" => Some(("user_guid=?".into(), vec![KeyBind::Blob(unhex(pk)?)])),
        "peer" => Some(("id=?".into(), vec![KeyBind::Text(pk.to_owned())])),
        _ if t.kind == Kind::Audit => {
            let (d, n) = pk.split_once('\n')?;
            Some((
                "device_id=? and nonce=?".into(),
                vec![KeyBind::Text(d.to_owned()), KeyBind::Text(n.to_owned())],
            ))
        }
        _ => Some(("id=?".into(), vec![KeyBind::Int(pk.parse().ok()?)])),
    }
}

enum KeyBind {
    Text(String),
    Blob(Vec<u8>),
    Int(i64),
}

type Q<'q> = sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>;

/// Binds the primary-key values of `key_where` to `q`, in order.
fn bind_keys<'q>(mut q: Q<'q>, keys: &'q [KeyBind]) -> Q<'q> {
    for k in keys {
        q = match k {
            KeyBind::Text(s) => q.bind(s.as_str()),
            KeyBind::Blob(b) => q.bind(b.as_slice()),
            KeyBind::Int(i) => q.bind(*i),
        };
    }
    q
}

/// Decodes lower- or upper-case hex (blob keys such as `user.guid`); `None`
/// for odd length or a non-hex digit.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

// ------------------------------------------------------------------ collect

/// One shipped change.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub tbl: String,
    pub pk: String,
    /// `U` (row is the current row) or `D` (deleted at `at`).
    pub op: String,
    pub at: i64,
    pub origin: String,
    pub row: Option<Value>,
}

impl Change {
    /// Wire form of one change in a `changes` answer.
    pub fn to_json(&self) -> Value {
        json!({"tbl": self.tbl, "pk": self.pk, "op": self.op, "at": self.at,
               "origin": self.origin, "row": self.row})
    }
    /// Parses one change from the peer; `None` when a field is missing or has
    /// the wrong type (`row` is kept only when it is an object).
    pub fn from_json(v: &Value) -> Option<Change> {
        Some(Change {
            tbl: v["tbl"].as_str()?.to_owned(),
            pk: v["pk"].as_str()?.to_owned(),
            op: v["op"].as_str()?.to_owned(),
            at: v["at"].as_i64()?,
            origin: v["origin"].as_str()?.to_owned(),
            row: v.get("row").filter(|r| r.is_object()).cloned(),
        })
    }
}

/// What a `changes` request gets.
#[derive(Debug, Default)]
pub struct Batch {
    pub changes: Vec<Change>,
    /// Continue from here.
    pub next: i64,
    /// Highest sequence number ever assigned.
    pub last: i64,
    pub more: bool,
    /// The cursor cannot be served (log purged, or from another database).
    pub reset: bool,
}

/// Highest sequence number ever assigned (survives deleted rows).
async fn last_seq(c: &mut DbConn) -> Result<i64, sqlx::Error> {
    Ok(sqlx::query(
        "select coalesce((select seq from sqlite_sequence where name='qrd_changelog'), 0)",
    )
    .fetch_one(c.deref_mut())
    .await?
    .get(0))
}

/// Entries after `since`, each with its current row, deduplicated.
pub async fn collect(db: &Database, since: i64) -> ResultType<Batch> {
    db.with_conn(|mut c| async move {
        // One read transaction: the rows match the log they are shipped with.
        sqlx::query("begin").execute(c.deref_mut()).await?;
        let r = collect_in(&mut c, since).await;
        let _ = sqlx::query("commit").execute(c.deref_mut()).await;
        Ok(r?)
    })
    .await
}

/// [`collect`] inside its read transaction: a `reset` batch when `since` is
/// older than the oldest kept entry, else up to a page of entries with the
/// rows as they are now.
async fn collect_in(c: &mut DbConn, since: i64) -> Result<Batch, sqlx::Error> {
    let last = last_seq(c).await?;
    let min: Option<i64> = sqlx::query("select min(seq) from qrd_changelog")
        .fetch_one(c.deref_mut())
        .await?
        .get(0);
    let first_kept = min.unwrap_or(last + 1);
    if since > last || since + 1 < first_kept {
        return Ok(Batch {
            next: last,
            last,
            reset: true,
            ..Default::default()
        });
    }
    let rows = sqlx::query(
        "select seq, tbl, pk, op, at, origin from qrd_changelog where seq > ? order by seq limit ?",
    )
    .bind(since)
    .bind(BATCH)
    .fetch_all(c.deref_mut())
    .await?;
    // 29b C9: decoded with try_get, so a log row of the wrong type (a hand
    // edit, a damaged file) is skipped instead of aborting the server.
    let next = rows
        .last()
        .and_then(|r| r.try_get::<i64, _>(0).ok())
        .unwrap_or(since);
    let log: Vec<(String, String, i64, String)> = rows
        .iter()
        .filter_map(|r| {
            let v = (
                r.try_get(1).ok()?,
                r.try_get(2).ok()?,
                r.try_get(4).ok()?,
                r.try_get(5).ok()?,
            );
            Some(v)
        })
        .collect();
    if log.len() != rows.len() {
        log::warn!(
            "cluster: {} changelog row(s) unreadable, skipped",
            rows.len() - log.len()
        );
    }
    // Latest entry per row; each row is shipped once, in log order.
    let mut latest: HashMap<(String, String), usize> = HashMap::new();
    for (i, (tbl, pk, _, _)) in log.iter().enumerate() {
        latest.insert((tbl.clone(), pk.clone()), i);
    }
    let mut picks: Vec<usize> = latest.into_values().collect();
    picks.sort_unstable();
    let mut cols: HashMap<String, String> = HashMap::new();
    let mut changes = vec![];
    for i in picks {
        let (tbl, pk, at, origin) = log[i].clone();
        let Some(t) = table(&tbl) else { continue };
        let Some((wh, keys)) = key_where(t, &pk) else {
            continue;
        };
        if !cols.contains_key(&tbl) {
            let cs = columns(c, &tbl).await?;
            cols.insert(tbl.clone(), json_expr(&cs));
        }
        let sql = format!("select {} from {} where {wh}", cols[&tbl], t.name);
        let row: Option<String> = bind_keys(sqlx::query(&sql), &keys)
            .fetch_optional(c.deref_mut())
            .await?
            .map(|r| r.get(0));
        if let Some(row) = row {
            let row: Value = serde_json::from_str(&row).unwrap_or(Value::Null);
            let (at, origin) = match t.kind {
                Kind::Account => (
                    row["updated_at"].as_i64().unwrap_or(at),
                    row["origin"].as_str().unwrap_or(&origin).to_owned(),
                ),
                _ => (at, origin),
            };
            changes.push(Change {
                tbl,
                pk,
                op: "U".into(),
                at,
                origin,
                row: Some(row),
            });
            continue;
        }
        // Gone: ship the delete only when a tombstone says so (rows removed
        // by a snapshot or expiry have none, and must not delete anything).
        let tomb = sqlx::query("select at, origin from qrd_tombstone where tbl=? and pk=?")
            .bind(&tbl)
            .bind(&pk)
            .fetch_optional(c.deref_mut())
            .await?;
        if let Some(tr) = tomb {
            changes.push(Change {
                tbl,
                pk,
                op: "D".into(),
                at: tr.get(0),
                origin: tr.get(1),
                row: None,
            });
        }
    }
    Ok(Batch {
        more: next < last && rows.len() as i64 >= BATCH,
        changes,
        next,
        last,
        reset: false,
    })
}

// ------------------------------------------------------------------ apply

/// Who this node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Primary,
    Backup,
}

impl Role {
    /// The `origin` letter this role writes into rows and the change log
    /// (`P` / `B`).
    pub fn letter(self) -> &'static str {
        match self {
            Role::Primary => "P",
            Role::Backup => "B",
        }
    }
}

/// What applying a batch did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Applied {
    pub written: usize,
    pub deleted: usize,
    pub skipped: usize,
    pub failed: usize,
    /// Tables whose rows changed (the caller reloads what depends on them).
    pub tables: Vec<String>,
    /// Same device ID, different installation on the two sides.
    pub conflicts: Vec<String>,
    /// Device IDs whose `peer` row was written or deleted (the rendezvous
    /// cache reloads them, doc 29 cluster audit F14).
    pub peers: Vec<String>,
    /// Devices whose key the backup tried to change or which it deleted: kept as they are here,
    /// and sent back to it (doc 72 §6.5).
    pub refused: Vec<Refused>,
    /// Devices whose key was replaced here by a release made on the primary.
    pub released: Vec<String>,
}

/// A change of the backup's that was not taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    pub id: String,
    /// The key the backup has for the device; empty: it deleted the device.
    pub pk: Vec<u8>,
}

/// Doc 72 §6.5: which devices' keys the primary defends against the backup's rows.
///
/// 设计 72 §6.5：主服务器对哪些设备的密钥，不接受备用服务器的改动。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guard {
    /// None (`QRD_REG_PROOF=record`).
    Off,
    /// Those that have proved their key.
    Proven,
    /// All: who has proved its key could not be read.
    All,
}

fn note_peer(t: &Table, ch: &Change, out: &mut Applied) {
    if t.name == "peer" {
        out.peers.push(ch.pk.clone());
    }
}

/// Does the remote version (`r_at`, `r_o`) beat the local one?
///
/// 新的胜出；时间相同则主服务器胜出，两边因此总能得出相同的结果。
pub fn remote_wins(r_at: i64, r_o: &str, l_at: i64, l_o: &str) -> bool {
    r_at > l_at || (r_at == l_at && r_o == "P" && l_o != "P")
}

/// Applies `changes` and stores `cursor` under the meta key `cursor_key`, in
/// one transaction.
///
/// 变更和拉取游标在同一个事务里写入，中断后不会漏掉，也不会跳过。
pub async fn apply(
    db: &Database,
    me: Role,
    guard: Guard,
    mut changes: Vec<Change>,
    cursor: Option<(String, String)>,
) -> ResultType<Applied> {
    // Releases first: they explain the new keys among the rows of the same batch. In the log they
    // come first too; the order among themselves stays.
    // 放行记录先处理，同一批里的新密钥才有依据。它们在日志里本来就在前面；彼此的先后不变。
    changes.sort_by_key(|c| c.tbl != "qrd_rekey_ok");
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate").execute(c.deref_mut()).await?;
        let r = async {
            sqlx::query("insert into qrd_repl_ctx(applying) values(1)")
                .execute(c.deref_mut())
                .await?;
            let mut out = Applied::default();
            let mut cols: HashMap<String, Vec<(String, bool)>> = HashMap::new();
            for ch in &changes {
                let Some(t) = table(&ch.tbl) else {
                    out.skipped += 1;
                    continue;
                };
                if !cols.contains_key(t.name) {
                    cols.insert(t.name.to_owned(), columns(&mut c, t.name).await?);
                }
                match apply_one(&mut c, me, guard, t, ch, &cols[t.name], &mut out).await {
                    Ok(()) => {}
                    Err(e) => {
                        // A constraint failure aborts that statement only.
                        log::warn!("cluster: cannot apply {} {}: {e}", ch.tbl, short(&ch.pk));
                        out.failed += 1;
                    }
                }
            }
            sqlx::query("delete from qrd_repl_ctx").execute(c.deref_mut()).await?;
            if let Some((k, v)) = &cursor {
                sqlx::query("insert into qrd_cluster_meta(k, v) values(?, ?) on conflict(k) do update set v=excluded.v")
                    .bind(k)
                    .bind(v)
                    .execute(c.deref_mut())
                    .await?;
            }
            out.tables.sort();
            out.tables.dedup();
            Ok::<_, sqlx::Error>(out)
        }
        .await;
        crate::database::finish_tx(&mut c, r).await
    })
    .await
}

/// Key for logs: never a whole token hash.
fn short(pk: &str) -> String {
    pk.chars().take(12).collect::<String>().replace('\n', "/")
}

/// Every account's admin flag, to compare after rows from the peer are written.
///
/// 所有账号的管理员标志，用来在写入对端的数据后做对比。
async fn admin_flags(c: &mut DbConn) -> Result<HashMap<Vec<u8>, bool>, sqlx::Error> {
    sqlx::query("select guid, is_admin from user")
        .fetch_all(c.deref_mut())
        .await?
        .iter()
        .map(|r| Ok((r.try_get(0)?, r.try_get(1)?)))
        .collect()
}

/// A mirrored change of the admin flag has the same effect on this server's own
/// two-step data as one made here (`totp::admin_flag_changed`); otherwise what
/// was set up here before a change of roles would outlive a promotion.
///
/// 从对端同步来的管理员标志变化，对本机的两步验证数据与本机修改有同样效果；否则换主备之前在本机
/// 设好的绑定，会在提升为管理员后继续有效。
async fn note_admin_changes(
    c: &mut DbConn,
    before: HashMap<Vec<u8>, bool>,
) -> Result<(), sqlx::Error> {
    for (guid, now) in admin_flags(c).await? {
        if matches!(before.get(&guid), Some(b) if *b != now) {
            crate::totp::admin_flag_changed(c, &guid, now).await?;
        }
    }
    Ok(())
}

/// Applies one change from the peer inside the apply transaction: skips
/// what this role must not take (configuration from the backup, account
/// creation or protected columns from the backup, older versions), and
/// counts what it did in `out`.
///
/// 在应用事务内套用对端的一条变更：跳过本角色不该接受的（备机来的配置、建账号、受保护的列）和较
/// 旧的版本。
async fn apply_one(
    c: &mut DbConn,
    me: Role,
    guard: Guard,
    t: &Table,
    ch: &Change,
    cols: &[(String, bool)],
    out: &mut Applied,
) -> Result<(), sqlx::Error> {
    if t.kind == Kind::Config && (me != Role::Backup || ch.origin != "P") {
        // Cluster configuration only flows from the primary.
        out.skipped += 1;
        return Ok(());
    }
    let Some((wh, keys)) = key_where(t, &ch.pk) else {
        out.skipped += 1;
        return Ok(());
    };
    if let Err(why) = change_sane(t, ch, crate::qrd::now_ms()) {
        log::warn!(
            "cluster: change to {}/{} skipped: {why}",
            t.name,
            short(&ch.pk)
        );
        out.skipped += 1;
        return Ok(());
    }
    // S6b, doc 29 cluster audit F4: the backup never creates or deletes
    // accounts, nor changes their password, name, status or admin flag (it
    // refuses those writes). The primary keeps its own values of those columns
    // whatever a backup row says, and ignores account creation and deletion
    // from the backup: a tampered or confused backup cannot make an admin.
    let filtered;
    let ch = if me == Role::Primary && ch.origin == "B" && t.name == "user" {
        let cols_json = PRIMARY_ONLY_USER_COLS
            .iter()
            .map(|k| format!("'{k}', \"{k}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let local: Option<Value> = bind_keys(
            sqlx::query(&format!(
                "select json_object({cols_json}) from {} where {wh}",
                t.name
            )),
            &keys,
        )
        .fetch_optional(c.deref_mut())
        .await?
        .and_then(|r| r.try_get::<String, _>(0).ok())
        .and_then(|s| serde_json::from_str(&s).ok());
        let exists = local.is_some();
        if ch.op == "D" || !exists {
            log::warn!(
                "cluster: the backup {} account {}; ignored (only the primary does that)",
                if ch.op == "D" { "deleted" } else { "created" },
                short(&ch.pk)
            );
            out.skipped += 1;
            return Ok(());
        }
        let mut c2 = ch.clone();
        // Overwritten with the local values (not left out: the upsert's
        // insert half needs every NOT NULL column).
        if let (Some(Value::Object(m)), Some(Value::Object(l))) = (c2.row.as_mut(), local) {
            for k in PRIMARY_ONLY_USER_COLS {
                match l.get(*k) {
                    Some(v) => m.insert((*k).to_owned(), v.clone()),
                    None => m.remove(*k),
                };
            }
        }
        filtered = c2;
        &filtered
    } else {
        ch
    };
    if t.kind == Kind::Account {
        let local = bind_keys(
            sqlx::query(&format!(
                "select updated_at, origin from {} where {wh}",
                t.name
            )),
            &keys,
        )
        .fetch_optional(c.deref_mut())
        .await?
        .map(|r| at_origin(&r, t.name, &ch.pk));
        let tomb = sqlx::query("select at, origin from qrd_tombstone where tbl=? and pk=?")
            .bind(t.name)
            .bind(&ch.pk)
            .fetch_optional(c.deref_mut())
            .await?
            .map(|r| at_origin(&r, "qrd_tombstone", &ch.pk));
        if ch.op == "D" {
            if let Some((l_at, l_o)) = &local {
                if !remote_wins(ch.at, &ch.origin, *l_at, l_o) {
                    out.skipped += 1;
                    return Ok(());
                }
                if t.name == "peer" && me == Role::Primary && ch.origin == "B" {
                    if own_key(c, guard, ch).await?.is_some() {
                        send_back(c, ch, *l_at, out).await?;
                        out.skipped += 1;
                        return Ok(());
                    }
                }
                bind_keys(
                    sqlx::query(&format!("delete from {} where {wh}", t.name)),
                    &keys,
                )
                .execute(c.deref_mut())
                .await?;
                out.deleted += 1;
                out.tables.push(t.name.to_owned());
                note_peer(t, ch, out);
            }
            if tomb
                .map(|(a, o)| remote_wins(ch.at, &ch.origin, a, &o))
                .unwrap_or(true)
            {
                sqlx::query(
                    "insert or replace into qrd_tombstone(tbl, pk, at, origin) values(?, ?, ?, ?)",
                )
                .bind(t.name)
                .bind(&ch.pk)
                .bind(ch.at)
                .bind(&ch.origin)
                .execute(c.deref_mut())
                .await?;
            }
            return Ok(());
        }
        if let Some((a, o)) = &tomb {
            if !remote_wins(ch.at, &ch.origin, *a, o) {
                out.skipped += 1;
                return Ok(());
            }
        }
        if let Some((l_at, l_o)) = &local {
            if !remote_wins(ch.at, &ch.origin, *l_at, l_o) {
                out.skipped += 1;
                return Ok(());
            }
        }
        if t.name == "peer" && me == Role::Primary && ch.origin == "B" {
            if let Some(own) = own_key(c, guard, ch).await? {
                // The rest of the row (address, name, note) is taken as ever.
                // 该行的其余内容（地址、名称、备注）照常接受。
                let mut row = ch.row.clone().unwrap_or_default();
                if let Some(m) = row.as_object_mut() {
                    m.extend(own);
                    upsert(c, t, m, cols).await?;
                }
                let l_at = local.as_ref().map_or(0, |l| l.0);
                send_back(c, ch, l_at, out).await?;
                out.written += 1;
                out.tables.push(t.name.to_owned());
                note_peer(t, ch, out);
                return Ok(());
            }
        }
        if t.name == "peer" {
            if let Some(skip) = peer_conflict(c, guard, ch, out).await? {
                if skip {
                    out.skipped += 1;
                    return Ok(());
                }
            }
        }
        if t.name == "user_token" && ch.row.as_ref().map(is_local_token).unwrap_or(false) {
            out.skipped += 1;
            return Ok(());
        }
    } else if ch.op == "D" {
        bind_keys(
            sqlx::query(&format!("delete from {} where {wh}", t.name)),
            &keys,
        )
        .execute(c.deref_mut())
        .await?;
        out.deleted += 1;
        out.tables.push(t.name.to_owned());
        note_peer(t, ch, out);
        return Ok(());
    }
    let Some(row) = ch.row.as_ref().and_then(|r| r.as_object()) else {
        out.skipped += 1;
        return Ok(());
    };
    let before = if t.name == "user" {
        admin_flags(c).await?
    } else {
        Default::default()
    };
    upsert(c, t, row, cols).await?;
    if t.name == "user" {
        note_admin_changes(c, before).await?;
    }
    if t.kind != Kind::Audit {
        sqlx::query("delete from qrd_tombstone where tbl=? and pk=?")
            .bind(t.name)
            .bind(&ch.pk)
            .execute(c.deref_mut())
            .await?;
    }
    out.written += 1;
    out.tables.push(t.name.to_owned());
    note_peer(t, ch, out);
    if t.name == "qrd_rekey_ok" {
        follow_release(c, row, out).await?;
    }
    Ok(())
}

/// Doc 72 §6.5, on the primary: the key, uuid and account (as JSON columns) that device `ch.pk`
/// keeps although the backup's change says otherwise; `None` when the change may be applied. Kept
/// are those of a device `guard` covers, and a key that was released here while the backup still
/// had the one before it. For a deletion the columns do not matter.
///
/// 设计 72 §6.5，主服务器上：备用服务器的改动与本地不一致时，设备 `ch.pk` 应保留的公钥、uuid 和账号（JSON
/// 列）；返回 `None` 表示可以照改。保留的有两种：`guard` 覆盖的设备；以及已在本机放行、而备用服务器还停在
/// 上一把密钥的设备。对删除来说列值无所谓。
async fn own_key(
    c: &mut DbConn,
    guard: Guard,
    ch: &Change,
) -> Result<Option<Map<String, Value>>, sqlx::Error> {
    type Row = (String, String, Option<String>, bool, Option<String>);
    let local: Option<Row> = sqlx::query_as(
        "select hex(p.pk), hex(p.uuid), case when p.user is null then null else hex(p.user) end,
           exists(select 1 from qrd_device_proof d where d.device_id = p.id and d.pk = p.pk),
           (select hex(k.old_pk) from qrd_rekey_ok k
             where k.device_id = p.id and k.new_pk = p.pk order by k.id desc limit 1)
         from peer p where p.id = ?",
    )
    .bind(&ch.pk)
    .fetch_optional(c.deref_mut())
    .await?;
    let Some((pk, uuid, user, proven, released_from)) = local else {
        return Ok(None);
    };
    let guarded = match guard {
        Guard::Off => false,
        Guard::Proven => proven,
        Guard::All => !pk.is_empty(),
    };
    let theirs = |k: &str| {
        ch.row
            .as_ref()
            .and_then(|r| r[k].as_str())
            .unwrap_or("")
            .to_ascii_uppercase()
    };
    let keep = if ch.op == "D" {
        guarded || (guard != Guard::Off && released_from.is_some())
    } else if theirs("pk") == pk && theirs("uuid") == uuid {
        false
    } else {
        guarded || released_from.is_some_and(|old| old == theirs("pk"))
    };
    if !keep {
        return Ok(None);
    }
    let mut own = Map::new();
    own.insert("pk".to_owned(), json!(pk));
    own.insert("uuid".to_owned(), json!(uuid));
    own.insert("user".to_owned(), json!(user));
    Ok(Some(own))
}

/// Makes the primary's row of device `ch.pk` newer than the backup's change `ch`, so that it goes
/// back there. The triggers are quiet during [`apply`]: the log entry is made here.
///
/// 让主服务器上设备 `ch.pk` 的记录比备用服务器的改动 `ch` 更新，从而同步回去。[`apply`] 期间触发器不工作，
/// 所以日志在这里写。
async fn send_back(
    c: &mut DbConn,
    ch: &Change,
    l_at: i64,
    out: &mut Applied,
) -> Result<(), sqlx::Error> {
    let at = crate::qrd::now_ms().max(ch.at + 1).max(l_at + 1);
    sqlx::query("update peer set updated_at = ?, origin = 'P' where id = ?")
        .bind(at)
        .bind(&ch.pk)
        .execute(c.deref_mut())
        .await?;
    sqlx::query(
        "insert into qrd_changelog(tbl, pk, op, at, origin) values('peer', ?, 'U', ?, 'P')",
    )
    .bind(&ch.pk)
    .bind(at)
    .execute(c.deref_mut())
    .await?;
    let pk = ch.row.as_ref().and_then(|r| r["pk"].as_str());
    out.refused.push(Refused {
        id: ch.pk.clone(),
        pk: pk.and_then(unhex).unwrap_or_default(),
    });
    Ok(())
}

/// Doc 72 §6.5, on the backup: does what a release did on the primary, if the device still has the
/// key that was replaced. The row then counts as older than the release, so that the primary's
/// row, with the account the device is bound to since, wins whatever was changed here meanwhile.
///
/// 设计 72 §6.5，备用服务器上：设备还是被换下的那把密钥时，照主服务器的放行去做。之后这一行算作早于
/// 放行，所以不管本机期间改过什么，都以主服务器的那一行（包括之后重新绑定的账号）为准。
async fn follow_release(
    c: &mut DbConn,
    row: &Map<String, Value>,
    out: &mut Applied,
) -> Result<(), sqlx::Error> {
    let blob = |k: &str| row.get(k).and_then(|v| v.as_str()).and_then(unhex);
    let (Some(id), Some(old), Some(new), Some(uuid), Some(at)) = (
        row.get("device_id").and_then(|v| v.as_str()),
        blob("old_pk"),
        blob("new_pk"),
        blob("new_uuid"),
        row.get("at").and_then(|v| v.as_i64()),
    ) else {
        return Ok(());
    };
    let n = sqlx::query(
        "update peer set pk = ?, uuid = ?, user = null, updated_at = ?, origin = 'P'
         where id = ? and pk = ?",
    )
    .bind(new)
    .bind(uuid)
    .bind(at.saturating_mul(1000) - 1)
    .bind(id)
    .bind(old)
    .execute(c.deref_mut())
    .await?
    .rows_affected();
    // The device's new row may have come first (read when an earlier change was sent): then only
    // what went with the old key is cleared.
    // 设备的新记录可能先到（发送更早的改动时读到的就是新内容）：这时只清掉跟着旧密钥的那些。
    for sql in [
        "delete from qrd_device_owner where device_id = ?1
           and user_guid is not (select user from peer where id = ?1)",
        "delete from qrd_device_proof where device_id = ?1
           and pk is not (select pk from peer where id = ?1)",
    ] {
        sqlx::query(sql).bind(id).execute(c.deref_mut()).await?;
    }
    if n > 0 {
        sqlx::query("update qrd_update_status set bind_seq = null where device_id = ?")
            .bind(id)
            .execute(c.deref_mut())
            .await?;
        out.tables.push("peer".to_owned());
        out.peers.push(id.to_owned());
        out.released.push(id.to_owned());
    }
    Ok(())
}

/// `user` columns only the primary changes (doc 29 cluster audit F4).
pub const PRIMARY_ONLY_USER_COLS: &[&str] = &[
    "name",
    "password",
    "email",
    "status",
    "is_admin",
    "created_at",
];

/// `(updated_at|at, origin)` of a local row. A value of the wrong type (left
/// by an older build or a bad peer) reads as `(0, "")` -- the remote change
/// wins -- instead of panicking (doc 29, cluster audit F2).
fn at_origin(r: &sqlx::sqlite::SqliteRow, tbl: &str, pk: &str) -> (i64, String) {
    let at = r.try_get::<Option<i64>, _>(0);
    let o = r.try_get::<Option<String>, _>(1);
    if at.is_err() || o.is_err() {
        log::warn!(
            "cluster: {tbl}/{} has a malformed updated_at/origin",
            short(pk)
        );
    }
    (
        at.ok().flatten().unwrap_or(0),
        o.ok().flatten().unwrap_or_default(),
    )
}

/// Whether a peer's change is well-formed enough to apply: a known origin, a
/// time not in the future (beyond [`AT_AHEAD_MS`]), and row values of types
/// our columns hold -- an `updated_at` that is an integer (the change's own
/// time, for account rows), a peer `created_at` that is text, no number SQLite
/// would store as a float or that does not fit an i64.
pub(crate) fn change_sane(t: &Table, ch: &Change, now_ms: i64) -> Result<(), String> {
    if ch.origin != "P" && ch.origin != "B" {
        return Err(format!("origin {:?}", ch.origin));
    }
    if ch.at < 0 || ch.at > now_ms + AT_AHEAD_MS {
        return Err(format!("time {} out of range", ch.at));
    }
    if ch.op != "U" && ch.op != "D" {
        return Err(format!("op {:?}", ch.op));
    }
    let Some(row) = ch.row.as_ref().and_then(|r| r.as_object()) else {
        return Ok(());
    };
    for (k, v) in row {
        match (k.as_str(), v) {
            ("updated_at", Value::Number(n)) => match n.as_i64() {
                Some(a) if t.kind != Kind::Account || a == ch.at => {}
                _ => return Err(format!("updated_at {n}")),
            },
            ("updated_at", Value::Null) if t.kind != Kind::Account => {}
            ("updated_at", other) => return Err(format!("updated_at {other}")),
            // peer.created_at is a datetime text; it decides conflicts.
            ("created_at", Value::String(_) | Value::Null) if t.name == "peer" => {}
            ("created_at", other) if t.name == "peer" => return Err(format!("created_at {other}")),
            ("origin", Value::String(o)) if o == "P" || o == "B" => {}
            ("origin", Value::Null) => {}
            ("origin", other) => return Err(format!("origin {other}")),
            (_, Value::Number(n)) if n.as_i64().is_none() => {
                // Only `mbps` style measurements are floats; none of them
                // is a key or a time.
                if !n.as_f64().is_some_and(f64::is_finite) || k.ends_with("_at") {
                    return Err(format!("{k} {n}"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The same device ID with a different installation (uuid) on the two
/// sides: the one registered first stays. `Some(true)`: keep the local row.
async fn peer_conflict(
    c: &mut DbConn,
    guard: Guard,
    ch: &Change,
    out: &mut Applied,
) -> Result<Option<bool>, sqlx::Error> {
    let Some(row) = &ch.row else { return Ok(None) };
    let local = sqlx::query("select hex(uuid), hex(pk), created_at from peer where id=?")
        .bind(&ch.pk)
        .fetch_optional(c.deref_mut())
        .await?;
    let Some(l) = local else { return Ok(None) };
    let (l_uuid, l_pk, l_created): (String, String, String) = (
        l.try_get::<Option<String>, _>(0)
            .ok()
            .flatten()
            .unwrap_or_default(),
        l.try_get::<Option<String>, _>(1)
            .ok()
            .flatten()
            .unwrap_or_default(),
        l.try_get::<Option<String>, _>(2)
            .ok()
            .flatten()
            .unwrap_or_default(),
    );
    let r_uuid = row["uuid"].as_str().unwrap_or("");
    let r_pk = row["pk"].as_str().unwrap_or("");
    if l_uuid.eq_ignore_ascii_case(r_uuid) || l_pk.eq_ignore_ascii_case(r_pk) || l_uuid.is_empty() {
        return Ok(None);
    }
    // Another uuid and key by a release on the primary: the same device, no conflict.
    // 主服务器放行造成的 uuid 和公钥变化：是同一台设备，不算冲突。
    let released: i64 = sqlx::query_scalar(
        "select count(*) from qrd_rekey_ok where device_id = ? and hex(new_pk) = upper(?)",
    )
    .bind(&ch.pk)
    .bind(r_pk)
    .fetch_one(c.deref_mut())
    .await?;
    if released > 0 && ch.origin == "P" {
        return Ok(None);
    }
    let r_created = row["created_at"].as_str().unwrap_or("");
    if guard != Guard::Off && ch.origin == "P" && l_created == r_created {
        // Not registered twice but one row, changed here: the primary's stands (doc 72 §6.5).
        // 不是各登记了一次，而是同一行在本机改过：以主服务器为准（设计 72 §6.5）。
        return Ok(None);
    }
    out.conflicts.push(ch.pk.clone());
    Ok(Some(
        !r_created.is_empty() && l_created.as_str() <= r_created,
    ))
}

/// Insert or update `row` by the table's conflict target.
async fn upsert(
    c: &mut DbConn,
    t: &Table,
    row: &Map<String, Value>,
    cols: &[(String, bool)],
) -> Result<(), sqlx::Error> {
    let use_cols: Vec<&(String, bool)> = cols.iter().filter(|(n, _)| row.contains_key(n)).collect();
    if use_cols.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = use_cols.iter().map(|(n, _)| format!("\"{n}\"")).collect();
    let marks = vec!["?"; use_cols.len()].join(", ");
    let action = match t.kind {
        Kind::Audit if t.name == "audit_alarm" => "do update set
            handled_at=coalesce(audit_alarm.handled_at, excluded.handled_at),
            handled_by=coalesce(audit_alarm.handled_by, excluded.handled_by)"
            .to_owned(),
        Kind::Audit => "do nothing".to_owned(),
        _ => format!(
            "do update set {}",
            names
                .iter()
                .map(|n| format!("{n}=excluded.{n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    if t.kind == Kind::Config {
        // A name may have moved to another id on the primary.
        if let (Some(name), Some(id)) = (
            row.get("name").and_then(|v| v.as_str()),
            row.get("id").and_then(|v| v.as_i64()),
        ) {
            sqlx::query(&format!("delete from {} where name=? and id<>?", t.name))
                .bind(name)
                .bind(id)
                .execute(c.deref_mut())
                .await?;
        }
    }
    let sql = format!(
        "insert into {}({}) values({marks}) on conflict({}) {action}",
        t.name,
        names.join(", "),
        t.conflict
    );
    let mut q = sqlx::query(&sql);
    for (n, blob) in use_cols {
        let v = &row[n.as_str()];
        q = match v {
            Value::Null => q.bind(None::<String>),
            Value::String(s) if *blob => q.bind(unhex(s).unwrap_or_default()),
            Value::String(s) => q.bind(s.clone()),
            Value::Bool(b) => q.bind(*b as i64),
            Value::Number(x) => match x.as_i64() {
                Some(i) => q.bind(i),
                None => q.bind(x.as_f64().unwrap_or(0.0)),
            },
            other => q.bind(other.to_string()),
        };
    }
    q.execute(c.deref_mut()).await?;
    Ok(())
}

// ------------------------------------------------------------------ snapshot

/// Every mirrored row of the account and configuration tables, with the log
/// position it matches. Audit history is not included: it mirrors from here on.
pub async fn snapshot(db: &Database) -> ResultType<Value> {
    // Doc 29 cluster audit F13: only the raw rows are read inside the read
    // transaction (one pooled connection); parsing them into one big JSON
    // value happens after it ends.
    let (last, raw, tombs) = db
        .with_conn(|mut c| async move {
            sqlx::query("begin").execute(c.deref_mut()).await?;
            let r = async {
                let last = last_seq(&mut c).await?;
                let mut raw: Vec<(&'static str, Vec<String>)> = vec![];
                for t in TABLES.iter().filter(|t| t.kind != Kind::Audit) {
                    let cs = columns(&mut c, t.name).await?;
                    let wh = t
                        .cond
                        .map(|w| format!(" where {}", w.replace("{r}.", "")))
                        .unwrap_or_default();
                    let rows: Vec<String> =
                        sqlx::query(&format!("select {} from {}{wh}", json_expr(&cs), t.name))
                            .fetch_all(c.deref_mut())
                            .await?
                            .iter()
                            .filter_map(|r| r.try_get::<String, _>(0).ok())
                            .collect();
                    raw.push((t.name, rows));
                }
                let tombs: Vec<Value> =
                    sqlx::query("select tbl, pk, at, origin from qrd_tombstone")
                        .fetch_all(c.deref_mut())
                        .await?
                        .iter()
                        .filter_map(|r| {
                            Some(json!([
                                r.try_get::<String, _>(0).ok()?,
                                r.try_get::<String, _>(1).ok()?,
                                r.try_get::<i64, _>(2).ok()?,
                                r.try_get::<String, _>(3).ok()?
                            ]))
                        })
                        .collect();
                Ok::<_, sqlx::Error>((last, raw, tombs))
            }
            .await;
            let _ = sqlx::query("commit").execute(c.deref_mut()).await;
            Ok(r?)
        })
        .await?;
    let mut tables = Map::new();
    for (name, rows) in raw {
        let rows: Vec<Value> = rows
            .iter()
            .filter_map(|r| serde_json::from_str(r).ok())
            .collect();
        tables.insert(name.to_owned(), Value::Array(rows));
    }
    Ok(json!({"seq": last, "tables": tables, "tombstones": tombs}))
}

/// A `user_token` row that never crosses to the other server: a browser
/// session (doc 63 §3.7). The sender leaves these out; a row that arrives all
/// the same is not written, so a peer cannot plant a session here.
///
/// 不跨服务器的会话行（浏览器会话）。发送方本来就不发；万一收到也不写入，对端不能借此在本机
/// 放进一个会话。
fn is_local_token(row: &Value) -> bool {
    matches!(row["kind"].as_str(), Some("web" | "webctl"))
}

/// Rows of a snapshot table that pass the same checks as single changes
/// (doc 29 cluster audit F2, F13: done before the write transaction, so the
/// backup's write lock is held for the writes only).
fn sane_snapshot_rows(t: &Table, rows: &[Value], now_ms: i64) -> Vec<Map<String, Value>> {
    let mut out = Vec::with_capacity(rows.len());
    let mut bad = 0usize;
    for row in rows {
        let Some(o) = row.as_object() else {
            bad += 1;
            continue;
        };
        let ch = Change {
            tbl: t.name.to_owned(),
            pk: String::new(),
            op: "U".into(),
            at: if t.kind == Kind::Account {
                o.get("updated_at").and_then(|v| v.as_i64()).unwrap_or(-1)
            } else {
                0
            },
            origin: o
                .get("origin")
                .and_then(|v| v.as_str())
                .unwrap_or("P")
                .to_owned(),
            row: Some(row.clone()),
        };
        if t.name == "user_token" && is_local_token(row) {
            bad += 1;
        } else if change_sane(t, &ch, now_ms).is_ok() {
            out.push(o.clone());
        } else {
            bad += 1;
        }
    }
    if bad > 0 {
        log::warn!(
            "cluster: snapshot: {bad} malformed {} row(s) skipped",
            t.name
        );
    }
    out
}

/// Replaces the mirrored tables with a snapshot (backup only). Web-console
/// sessions of accounts that no longer exist go too; the local changelog is
/// cleared, so the primary resets its cursor instead of re-reading rows the
/// snapshot replaced.
///
/// 用快照整体替换镜像表，只允许在备用服务器上做。
pub async fn apply_snapshot(
    db: &Database,
    snap: Value,
    cursor: (String, String),
) -> ResultType<usize> {
    let Some(tables) = snap["tables"].as_object().cloned() else {
        bail!("snapshot without tables");
    };
    for t in ["user", "user_token", "peer"] {
        if !tables.get(t).map(|v| v.is_array()).unwrap_or(false) {
            bail!("snapshot without {t}");
        }
    }
    let tombs = snap["tombstones"].as_array().cloned().unwrap_or_default();
    let now = crate::qrd::now_ms();
    let checked: Vec<(&'static Table, Vec<Map<String, Value>>)> = TABLES
        .iter()
        .filter(|t| t.kind != Kind::Audit)
        .filter_map(|t| {
            let rows = tables.get(t.name)?.as_array()?;
            Some((t, sane_snapshot_rows(t, rows, now)))
        })
        .collect();
    drop(tables);
    let started = std::time::Instant::now();
    let r = db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate").execute(c.deref_mut()).await?;
        let r = async {
            sqlx::query("insert into qrd_repl_ctx(applying) values(1)")
                .execute(c.deref_mut())
                .await?;
            let mut n = 0usize;
            let admins = admin_flags(&mut c).await?;
            for (t, rows) in &checked {
                let wh = t.cond.map(|w| format!(" where {}", w.replace("{r}.", ""))).unwrap_or_default();
                sqlx::query(&format!("delete from {}{wh}", t.name))
                    .execute(c.deref_mut())
                    .await?;
                let cs = columns(&mut c, t.name).await?;
                for o in rows {
                    upsert(&mut c, t, o, &cs).await?;
                    n += 1;
                }
            }
            sqlx::query("delete from user_token where kind in ('web', 'webctl') and user_guid not in (select guid from user)")
                .execute(c.deref_mut())
                .await?;
            note_admin_changes(&mut c, admins).await?;
            sqlx::query("delete from qrd_tombstone").execute(c.deref_mut()).await?;
            for tb in &tombs {
                if let (Some(t), Some(pk), Some(at), Some(o)) =
                    (tb[0].as_str(), tb[1].as_str(), tb[2].as_i64(), tb[3].as_str())
                {
                    sqlx::query("insert or replace into qrd_tombstone(tbl, pk, at, origin) values(?, ?, ?, ?)")
                        .bind(t)
                        .bind(pk)
                        .bind(at)
                        .bind(o)
                        .execute(c.deref_mut())
                        .await?;
                }
            }
            sqlx::query("delete from qrd_changelog").execute(c.deref_mut()).await?;
            sqlx::query("delete from qrd_repl_ctx").execute(c.deref_mut()).await?;
            sqlx::query("insert into qrd_cluster_meta(k, v) values(?, ?) on conflict(k) do update set v=excluded.v")
                .bind(&cursor.0)
                .bind(&cursor.1)
                .execute(c.deref_mut())
                .await?;
            Ok::<_, sqlx::Error>(n)
        }
        .await;
        crate::database::finish_tx(&mut c, r).await
    })
    .await;
    log::info!(
        "cluster: snapshot written in {} ms (write lock held)",
        started.elapsed().as_millis()
    );
    r
}

// ------------------------------------------------------------------ upkeep

/// Drops changelog entries older than 7 days and tombstones older than 30.
pub async fn purge(db: &Database, now_ms: i64) -> ResultType<(u64, u64)> {
    db.with_conn(|mut c| async move {
        let a = sqlx::query("delete from qrd_changelog where at < ?")
            .bind(now_ms - LOG_KEEP_MS)
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        let b = sqlx::query("delete from qrd_tombstone where at < ?")
            .bind(now_ms - TOMB_KEEP_MS)
            .execute(c.deref_mut())
            .await?
            .rows_affected();
        Ok((a, b))
    })
    .await
}

/// Log position and size, for status pages.
pub async fn log_stats(db: &Database) -> ResultType<(i64, i64)> {
    db.with_conn(|mut c| async move {
        let last = last_seq(&mut c).await?;
        let n: i64 = sqlx::query("select count(*) from qrd_changelog")
            .fetch_one(c.deref_mut())
            .await?
            .get(0);
        Ok((last, n))
    })
    .await
}

/// Writes this node's origin letter (read by the triggers). When the role
/// changed since the last start, the browser-controller sessions of this server
/// end first: what they were based on (accounts, two-step state) was the other
/// role's. Then the missing two-step marks are made (`totp::fill_marks`).
///
/// 写入本机角色字母（触发器要读）。与上次启动相比角色变了时，先清空本机的浏览器控制端会话。最后补上
/// 缺少的两步验证标记。
pub async fn set_origin(db: &Database, me: Role) -> ResultType<()> {
    if matches!(meta_get(db, "origin").await?, Some(o) if o != me.letter()) {
        let n = db
            .with_conn(|mut c| async move {
                Ok(sqlx::query("delete from user_token where kind = 'webctl'")
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected())
            })
            .await?;
        log::info!("cluster: the role changed; {n} browser session(s) ended");
    }
    meta_set(db, "origin", me.letter()).await?;
    let n = crate::totp::fill_marks(db).await?;
    if n > 0 {
        log::info!("two-step verification: {n} account(s) marked for the backup server");
    }
    Ok(())
}
