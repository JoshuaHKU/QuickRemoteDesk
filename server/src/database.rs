//! The SQLite database: connection pool, schema steps, and the queries on
//! devices, accounts and tokens.
//!
//! One file, WAL mode, shared by the service and `QRDesk-utils`. The schema only
//! moves forward, one numbered step at a time, and a copy is made first. Checks
//! that must hold together with a write (the last admin, a token's two halves)
//! run inside the same `BEGIN IMMEDIATE` transaction. Tokens are stored as
//! hashes, passwords as Argon2id strings.
//!
//! SQLite 数据库：连接池、表结构升级，以及设备、账号、令牌的查询。
//! 只有一个文件，WAL 模式，服务和 `QRDesk-utils` 共用。表结构只能一步步向前升级，升级前
//! 先留一份副本。必须与写入同时成立的检查（例如最后一个管理员）放在同一个
//! `BEGIN IMMEDIATE` 事务里。令牌只存散列，密码只存 Argon2id 结果。

use crate::totp::{refuse_removal, refuse_write, TotpError, Write};
use async_trait::async_trait;
use hbb_common::{anyhow::anyhow, bail, log, tokio, ResultType};
use sodiumoxide::crypto::hash::sha256;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    ConnectOptions, Connection, Error as SqlxError, Row, SqliteConnection,
};
use std::{future::Future, ops::DerefMut, path::PathBuf, str::FromStr, time::Duration};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;
/// A pooled connection. Derefs to `SqliteConnection`.
pub type DbConn = deadpool::managed::Object<DbPool>;

/// The newest schema this binary knows. See `Database::migrate`.
pub const SCHEMA_VERSION: i64 = 14;

/// How long any one `get()` may wait for a slot, a new connection or a recycle.
/// Without a bound, one stuck holder used to freeze every request (the legacy 1.7.0
/// deployment deadlocked exactly like that with a pool of one).
const POOL_TIMEOUT: Duration = Duration::from_secs(5);

/// deadpool manager that opens SQLite connections with fixed options.
pub struct DbPool {
    opts: SqliteConnectOptions,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        SqliteConnection::connect_with(&self.opts).await
    }
    /// Before a pooled connection is reused: roll back any transaction its last
    /// holder left open, so the write lock is never passed on.
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        // A holder dropped mid-transaction (its future cancelled after BEGIN)
        // must not hand the write lock to the next user.
        if let Err(e) = sqlx::query("rollback").execute(&mut *obj).await {
            if !e.to_string().contains("no transaction is active") {
                return Err(e.into());
            }
        }
        Ok(obj.ping().await?)
    }
}

/// Returned (inside the `anyhow` error) when no connection became free within
/// `POOL_TIMEOUT`. HTTP handlers answer 503 for it; the rendezvous side treats
/// it as "no" (not same account, empty peer list).
#[derive(Debug)]
pub struct DbBusy;

impl std::fmt::Display for DbBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "database busy: no connection available")
    }
}

impl std::error::Error for DbBusy {}

/// True if `e` is a [`DbBusy`] (no pooled connection in time).
pub fn is_busy(e: &hbb_common::anyhow::Error) -> bool {
    e.downcast_ref::<DbBusy>().is_some()
}

/// Pool settings for the runtime: `MAX_DATABASE_CONNECTIONS` connections
/// (default 4), each checkout bounded by `POOL_TIMEOUT`.
fn default_pool() -> deadpool::managed::PoolConfig {
    let n: usize = crate::common::get_arg_or("MAX_DATABASE_CONNECTIONS", "4".to_owned())
        .parse()
        .unwrap_or(4);
    pool_config(n, POOL_TIMEOUT)
}

/// Refused: the change would leave no enabled admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastAdmin;

impl std::fmt::Display for LastAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "this is the last enabled admin")
    }
}

impl std::error::Error for LastAdmin {}

/// Whether `guid` is an enabled admin and no other enabled admin exists.
/// Run inside the caller's `BEGIN IMMEDIATE` transaction.
async fn is_last_enabled_admin(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    let r = sqlx::query(
        "select (select count(*) from user where guid=? and is_admin=1 and status=1),
                (select count(*) from user where guid<>? and is_admin=1 and status=1)",
    )
    .bind(guid)
    .bind(guid)
    .fetch_one(c.deref_mut())
    .await?;
    Ok(r.get::<i64, _>(0) > 0 && r.get::<i64, _>(1) == 0)
}

/// [`crate::totp::strict_in`] now; an account that is gone is ordinary.
async fn strict_now(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    let r = crate::totp::strict_in(c, guid, crate::qrd::now_secs()).await?;
    Ok(r.unwrap_or(false))
}

/// What setting the admin flag did.
pub(crate) struct Flag {
    /// It was the other way before.
    pub changed: bool,
    /// Two-step data went with it.
    pub cleared: bool,
}

/// The enabled admin the console session with this token hash belongs to: the conditions of
/// [`Database::web_session_user`], which explains them. In the caller's transaction for a write.
///
/// 令牌散列对应的管理台会话属于哪个可用管理员；条件的说明见 [`Database::web_session_user`]。写操作在自己
/// 的事务里调用。
pub(crate) async fn web_session_in(
    c: &mut DbConn,
    token_hash: &str,
) -> Result<Option<User>, SqlxError> {
    let abs = format!("+{WEB_SESSION_HOURS} hours");
    let needs = crate::totp_policy::needs();
    let row = sqlx::query(&format!(
        "select u.guid, u.name, u.password, u.email, u.status, u.is_admin, u.ab
         from user u join user_token t on t.user_guid = u.guid
         where t.token = ? and t.kind = 'web' and u.status = 1 and u.is_admin = 1
           and (substr(coalesce(t.login_id, ''), 1, ?) = ?)
             = exists(select 1 from qrd_totp q where q.user_guid = u.guid and q.state = 'on')
           and (exists(select 1 from qrd_totp q where q.user_guid = u.guid and q.state = 'on')
                or (not exists(select 1 from qrd_totp_mark m where m.user_guid = u.guid)
                    and not exists(select 1 from qrd_totp q where q.user_guid = u.guid
                                   and q.must_rebind = 1)
                    and not {needs}))
           and t.expires_at > current_timestamp
           and datetime(t.created_at, ?) > current_timestamp",
    ))
    .bind(token_hash.to_owned())
    .bind(WITH_CODE.len() as i64)
    .bind(WITH_CODE)
    .bind(&abs)
    .fetch_optional(c.deref_mut())
    .await?;
    Ok(row.as_ref().map(user_from_row))
}

async fn is_admin(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    Ok(
        sqlx::query("select 1 from user where guid = ? and is_admin = 1")
            .bind(guid)
            .fetch_optional(c.deref_mut())
            .await?
            .is_some(),
    )
}

/// The CLI found an older schema and was not told to migrate it.
#[derive(Debug)]
pub struct NeedsMigration {
    pub from: i64,
    pub to: i64,
}

impl std::fmt::Display for NeedsMigration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the database schema is v{}, this tool needs v{}. Upgrading it while an older \
             QRDeskServer is still running signs every user out of that server. Order: \
             1) stop the service, 2) install the new QRDeskServer binaries, 3) start the \
             service (it migrates the database itself), then run this command again. \
             To migrate from here anyway (service stopped), add --migrate.",
            self.from, self.to
        )
    }
}

impl std::error::Error for NeedsMigration {}

/// Schema version without changing anything. No `schema_version` table and no
/// `user` table means an empty file (treated as current: nothing to protect);
/// a `user` table without `schema_version` is not a QRDeskServer database.
///
/// 只读取结构版本，不做任何改动。既没有 `schema_version` 也没有 `user` 表，是空文件（按最新版本看
/// 待：没有要保护的内容）；有 `user` 却没有 `schema_version`，就不是 QRDeskServer 的数据库。
pub async fn peek_schema_version(url: &str) -> ResultType<i64> {
    let opts = SqliteConnectOptions::from_str(url)?
        .read_only(true)
        .busy_timeout(Duration::from_secs(5));
    schema_of(&mut SqliteConnection::connect_with(&opts).await?, url).await
}

/// The same over a connection that is open already.
///
/// 同上，但用已经打开的连接。
pub(crate) async fn schema_of(c: &mut SqliteConnection, url: &str) -> ResultType<i64> {
    let has = |name: &'static str| {
        sqlx::query("select count(*) from sqlite_master where type='table' and name=?").bind(name)
    };
    let sv: i64 = has("schema_version").fetch_one(&mut *c).await?.get(0);
    if sv > 0 {
        return Ok(
            sqlx::query("select coalesce(max(version), 1) from schema_version")
                .fetch_one(&mut *c)
                .await?
                .get(0),
        );
    }
    let user: i64 = has("user").fetch_one(&mut *c).await?.get(0);
    if user > 0 {
        bail!("{url} has accounts but no schema_version table: not a QRDeskServer database");
    }
    Ok(SCHEMA_VERSION)
}

/// Whether a missing database file may be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    /// The file must exist. Everything except the service's very first start
    /// opens this way, so a wrong working directory is an error rather than a
    /// silent new, empty database (with a fresh default admin).
    Existing,
    /// Create the file if missing: first service start, or explicit `--init`.
    Create,
}

/// `sqlite://x`, `sqlite:x` or a bare path -> the file on disk.
pub fn db_file_path(url: &str) -> PathBuf {
    let s = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(url);
    let s = s.split('?').next().unwrap_or(s);
    PathBuf::from(s)
}

/// The connection parameters, spelled out. They equal sqlx 0.6's defaults today;
/// writing them down keeps a future sqlx upgrade from silently changing them.
/// `synchronous=FULL` on purpose: a home server without a UPS would rather be a
/// little slower than lose committed rows.
fn connect_options(url: &str, create: bool) -> ResultType<SqliteConnectOptions> {
    let mut opt = SqliteConnectOptions::from_str(url)?
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true)
        .create_if_missing(create);
    opt.log_statements(log::LevelFilter::Debug);
    Ok(opt)
}

/// Pool sizing: `MAX_DATABASE_CONNECTIONS` (default 4). The runtime must be set:
/// deadpool 0.8 with timeouts but `Runtime::None` fails every `get()` with
/// `NoRuntimeSpecified`.
pub fn pool_config(max_size: usize, timeout: Duration) -> deadpool::managed::PoolConfig {
    deadpool::managed::PoolConfig {
        max_size: max_size.max(1),
        timeouts: deadpool::managed::Timeouts {
            wait: Some(timeout),
            create: Some(timeout),
            recycle: Some(timeout),
        },
        runtime: deadpool::Runtime::Tokio1,
    }
}

#[cfg(debug_assertions)]
tokio::task_local! {
    /// Set while a task runs inside `Database::with_conn`. A second acquire in
    /// the same task is how a small pool deadlocks, so debug builds stop there.
    static DB_HELD: ();
}

/// Handle to the server database (a connection pool).
#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

/// LOCAL FORK: a registered account.
#[derive(Default, Clone)]
pub struct User {
    pub guid: Vec<u8>,
    pub name: String,
    pub password: String,
    pub email: Option<String>,
    pub status: i64,
    pub is_admin: bool,
    pub ab: Option<String>,
}

/// A row of the `peer` table.
#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

impl Database {
    /// Open an existing database (CLI, tests, every service start after the
    /// first). Errors if the file is missing.
    pub async fn new(url: &str) -> ResultType<Database> {
        Self::open(url, OpenMode::Existing).await
    }

    /// Opens (or, by `mode`, creates) the database with the default pool size.
    pub async fn open(url: &str, mode: OpenMode) -> ResultType<Database> {
        Self::open_with(url, mode, default_pool()).await
    }

    /// The CLI's open: never creates, and upgrades the schema only when
    /// `allow_upgrade` (`--migrate`): an older service still running on a
    /// schema newer than it knows could misread what the upgrade changed.
    pub async fn open_cli(url: &str, allow_upgrade: bool) -> ResultType<Database> {
        if !allow_upgrade {
            let file = db_file_path(url);
            if file.exists() {
                let current = peek_schema_version(url).await?;
                if current < SCHEMA_VERSION {
                    return Err(NeedsMigration {
                        from: current,
                        to: SCHEMA_VERSION,
                    }
                    .into());
                }
            }
        }
        Self::open(url, OpenMode::Existing).await
    }

    /// Opens with an explicit pool configuration and brings the schema up to date.
    pub async fn open_with(
        url: &str,
        mode: OpenMode,
        cfg: deadpool::managed::PoolConfig,
    ) -> ResultType<Database> {
        let file = db_file_path(url);
        let exists = file.exists();
        if !exists && mode == OpenMode::Existing {
            bail!(
                "database {} does not exist (run from the data directory, set DB_URL, \
                 or start the service once with --init to create a new one)",
                file.display()
            );
        }
        if !exists {
            log::warn!("creating new database {}", file.display());
        }
        log::debug!("MAX_DATABASE_CONNECTIONS={}", cfg.max_size);
        let pool = Pool::from_config(
            DbPool {
                opts: connect_options(url, mode == OpenMode::Create)?,
            },
            cfg,
        );
        let db = Database { pool };
        drop(db.conn().await?); // test
        if exists {
            db.backup_before_migration(&file).await?;
        }
        db.migrate().await?;
        Ok(db)
    }

    /// Before an existing database is migrated to a newer schema, copy it
    /// (`VACUUM INTO`: a consistent snapshot, WAL included) to
    /// `<db>.pre-v<N>-<UTC time>.bak` beside it, mode 0600, keeping the newest
    /// `MIGRATION_BACKUPS_KEPT`. A failed copy stops the migration (and so
    /// the start): an operator would rather free some disk than lose the way
    /// back to the older binary.
    ///
    /// 升级表结构前先做一致性快照。快照失败就停止升级（服务也不启动）：
    /// 腾出磁盘空间，总好过失去退回旧版本的机会。
    async fn backup_before_migration(&self, file: &std::path::Path) -> ResultType<()> {
        let current = {
            let mut c = self.conn().await?;
            schema_version(&mut c).await.unwrap_or(0)
        };
        if current >= SCHEMA_VERSION {
            return Ok(());
        }
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "db_v2.sqlite3".to_owned());
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%S");
        let bak = file.with_file_name(format!("{name}.pre-v{SCHEMA_VERSION}-{stamp}.bak"));
        let target = bak.to_string_lossy().into_owned();
        let mut c = self.conn().await?;
        if let Err(e) = sqlx::query("vacuum into ?")
            .bind(&target)
            .execute(c.deref_mut())
            .await
        {
            bail!(
                "cannot back up the database to {target} before migrating it from schema v{current} \
                 to v{SCHEMA_VERSION}: {e}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600));
        }
        log::warn!("database schema v{current} -> v{SCHEMA_VERSION}: backup written to {target}");
        prune_migration_backups(file, &name);
        Ok(())
    }

    /// Schema setup, idempotent and safe to run from the CLI while the service
    /// is up. First the v1 baseline (every table, created if missing), then
    /// numbered steps recorded in `schema_version`, each in its own
    /// `BEGIN IMMEDIATE` transaction so two processes cannot apply the same
    /// step twice.
    ///
    /// * v1 -- baseline (QRDeskServer 1.0.0). A fresh database is recorded as v1.
    /// * v2 -- `audit_alarm.handled_at` / `handled_by` (web console writes:
    ///   alarms an admin has dealt with).
    /// * v3 -- audit record nonces are unique per device, `(device_id, nonce)`,
    ///   not globally (a device could pre-empt a server alarm's nonce).
    /// * v4 -- DDNS, console whitelist, write-only secrets.
    /// * v5 -- relay list and relay state.
    /// * v6 -- cluster mirror: `updated_at` / `origin` columns, changelog,
    ///   tombstones, `qrd_idsrv`; triggers are (re)installed at every open.
    /// * v7 -- web console redesign: stars, change log, settings, update source.
    /// * v8 -- two-step verification tables and `audit_conn.source` (doc 63 §3.7).
    /// * v9 -- temporary limits (mirrored) and daily path counts (not mirrored), doc 66 §3, §4.
    /// * v10 -- which accounts have two-step verification on the primary (mirrored), doc 70 §7.
    /// * v11 -- which devices proved their key, and the self-check's row (neither mirrored),
    ///   doc 72 §1.4, §3.3.
    /// * v12 -- keys that wait for a release, and the releases (mirrored), doc 72 §6.7.
    /// * v13 -- replacing an authenticator, who turned it on, lost phones (not mirrored), doc 83 §7.
    /// * v14 -- who has to have two-step verification, sign-in codes from an admin (not mirrored),
    ///   doc 86a §1.
    ///
    /// A later schema change adds a step to `apply_step` and bumps
    /// `SCHEMA_VERSION`; it never edits the baseline tables in place.
    ///
    /// 建表和逐级升级，可重复执行，服务运行时用命令行执行也安全。每一步各用一个
    /// 事务并记下版本号，两个进程不会重复执行。以后改表结构只能新增一步，
    /// 不能回头改基线表。
    pub async fn migrate(&self) -> ResultType<i64> {
        self.create_tables().await?;
        crate::qrd::migrate(self).await?;
        let mut c = self.conn().await?;
        sqlx::query(
            "create table if not exists schema_version (
                version integer not null,
                applied_at datetime not null default(current_timestamp))",
        )
        .execute(c.deref_mut())
        .await?;
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            let n: i64 = sqlx::query("select count(*) from schema_version")
                .fetch_one(c.deref_mut())
                .await?
                .get(0);
            if n == 0 {
                sqlx::query("insert into schema_version(version) values(1)")
                    .execute(c.deref_mut())
                    .await?;
            }
            Ok::<_, SqlxError>(())
        }
        .await;
        finish_tx(&mut c, r).await?;
        let mut current = schema_version(&mut c).await?;
        for v in 2..=SCHEMA_VERSION {
            if current >= v {
                continue;
            }
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                // Re-read under the write lock: another process may have just
                // applied this step.
                if schema_version(&mut c).await? >= v {
                    return Ok(false);
                }
                apply_step(&mut c, v).await?;
                sqlx::query("insert into schema_version(version) values(?)")
                    .bind(v)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(true)
            }
            .await;
            if finish_tx(&mut c, r).await? {
                log::info!("database schema migrated to v{v}");
            }
            current = v;
        }
        if current > SCHEMA_VERSION {
            log::warn!("database schema v{current} is newer than this binary (v{SCHEMA_VERSION})");
        }
        if current >= 6 {
            // Cluster change capture (doc 17 §3.2): recreated when they differ.
            crate::cluster::store::install_triggers(&mut c).await?;
        }
        Ok(current)
    }

    /// The v1 baseline schema, created if missing (every statement is
    /// `if not exists`).
    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);

            -- LOCAL FORK: accounts, so the address book can be per-user and devices
            -- can be grouped. `peer.user` above is upstream's -- it exists and is
            -- indexed but was never written to; we now point it at user.guid.
            create table if not exists user (
                guid blob primary key not null,
                name varchar(100) not null,
                -- Argon2id encoded string; carries its own salt and parameters.
                -- Not sha256+salt: this server is reachable from the internet, and
                -- a leaked table of fast hashes is a leaked table of passwords.
                password varchar(200) not null,
                email varchar(200),
                status tinyint not null default 1,
                is_admin boolean not null default 0,
                created_at datetime not null default(current_timestamp),
                -- Legacy-mode address book: the whole book as one JSON document.
                -- The client falls back to this shape when /api/ab/personal 404s.
                ab text,
                -- Alert channels and the punch-hole blacklist (JSON; see qrd.rs).
                notify text,
                blacklist text
            ) without rowid;
            create unique index if not exists index_user_name on user (name);

            -- Opaque bearer tokens rather than JWT: changing a password has to be
            -- able to invalidate sessions on other machines immediately, which a
            -- self-contained token cannot do. `token` is the sha256 hex of the
            -- token the client holds; `kind` separates API from signalling
            -- tokens and `login_id` groups the tokens of one sign-in.
            create table if not exists user_token (
                token varchar(64) primary key not null,
                user_guid blob not null,
                device_id varchar(100),
                created_at datetime not null default(current_timestamp),
                expires_at datetime not null,
                kind text not null default 'api',
                login_id varchar(64)
            ) without rowid;
            create index if not exists index_token_user on user_token (user_guid);
            create index if not exists index_token_login on user_token (login_id);
        "
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(())
    }

    /// LOCAL FORK (legacy 1.6.0): a pooled connection for the runtime queries in qrd.rs,
    /// whose tables the compile-time database does not have.
    ///
    /// legacy 1.8.0: bounded by `POOL_TIMEOUT`; a timeout comes back as `DbBusy`.
    pub async fn conn(&self) -> ResultType<DbConn> {
        #[cfg(debug_assertions)]
        if DB_HELD.try_with(|_| ()).is_ok() {
            // Debug builds only: this is a programming error that deadlocks a
            // small pool under load, and a test must catch it.
            panic!("nested database connection acquire inside Database::with_conn");
        }
        match self.pool.get().await {
            Ok(c) => Ok(c),
            Err(deadpool::managed::PoolError::Timeout(_)) => Err(DbBusy.into()),
            Err(e) => Err(e.into()),
        }
    }

    /// `with_conn` on its own task, for transactions: the caller's future may be
    /// dropped (client gone, timeout) without interrupting the body between
    /// BEGIN and COMMIT, which would otherwise leave the write lock held by a
    /// connection sitting idle in the pool.
    pub async fn with_conn_detached<T, F, Fut>(&self, f: F) -> ResultType<T>
    where
        F: FnOnce(DbConn) -> Fut + Send + 'static,
        Fut: Future<Output = ResultType<T>> + Send + 'static,
        T: Send + 'static,
    {
        let db = self.clone();
        match tokio::spawn(async move { db.with_conn(f).await }).await {
            Ok(r) => r,
            Err(e) => bail!("database task failed: {e}"),
        }
    }

    /// Run `f` with one connection, released when `f`'s future completes. Code
    /// inside must not acquire another connection (debug builds panic if it
    /// does): with a pool of n, n tasks each holding one and waiting for a
    /// second is a deadlock.
    pub async fn with_conn<T, F, Fut>(&self, f: F) -> ResultType<T>
    where
        F: FnOnce(DbConn) -> Fut,
        Fut: Future<Output = ResultType<T>>,
    {
        let c = self.conn().await?;
        #[cfg(debug_assertions)]
        {
            DB_HELD.scope((), f(c)).await
        }
        #[cfg(not(debug_assertions))]
        {
            f(c).await
        }
    }

    /// LOCAL FORK (legacy 1.6.0): replace a peer's `info` JSON.
    pub async fn set_peer_info(&self, id: &str, info: &str) -> ResultType<()> {
        sqlx::query("update peer set info=? where id=?")
            .bind(info)
            .bind(id)
            .execute(self.conn().await?.deref_mut())
            .await?;
        Ok(())
    }

    /// The peer row for device `id`, if any.
    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer where id = ?",
            id
        )
        .fetch_optional(self.conn().await?.deref_mut())
        .await?)
    }

    /// LOCAL FORK: every registered peer, for the device list.
    ///
    /// The in-memory map only holds peers seen since this process started, so it
    /// cannot answer "what devices exist" on its own -- an offline machine would
    /// simply vanish from the list after a server restart. The table is the
    /// authoritative roster; online state is overlaid from memory by the caller.
    ///
    /// `limit` is a hard cap so this can never become an unbounded scan.
    pub async fn list_peers(&self, limit: i64) -> ResultType<Vec<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            "select guid, id, uuid, pk, user, status, info from peer order by id limit ?",
            limit
        )
        .fetch_all(self.conn().await?.deref_mut())
        .await?)
    }

    /// Inserts a new peer row; returns its guid.
    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)",
            guid,
            id,
            uuid,
            pk,
            info
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    /// A registration's new key and info for the existing row `guid`. With
    /// `key_changed`, in the same `BEGIN IMMEDIATE` transaction, drop the
    /// account binding and forget the bind sequence, so only a holder of the
    /// account's token can bind it again (the next signed heartbeat of a
    /// device that kept its login does that; a fresh install signs in again).
    /// Returns the account it was unbound from, if any. On any error nothing
    /// is changed. With `only_if`, it is an error ([`KeyMoved`]) when the row
    /// has another key than that by now: one released meanwhile (doc 72 §6.4)
    /// must not be undone.
    pub async fn update_pk_after_check(
        &self,
        guid: &[u8],
        id: &str,
        pk: &[u8],
        info: &str,
        key_changed: bool,
        only_if: Option<&[u8]>,
    ) -> ResultType<Option<Vec<u8>>> {
        let (guid, id, pk, info) = (guid.to_vec(), id.to_owned(), pk.to_vec(), info.to_owned());
        let only_if = only_if.map(<[u8]>::to_vec);
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                let n = sqlx::query(
                    "update peer set id=?1, pk=?2, info=?3 where guid=?4 and (?5 is null or pk=?5)",
                )
                .bind(&id)
                .bind(&pk)
                .bind(&info)
                .bind(&guid)
                .bind(&only_if)
                .execute(c.deref_mut())
                .await?
                .rows_affected();
                if n == 0 && only_if.is_some() {
                    return Err(SqlxError::Decode(Box::new(KeyMoved)));
                }
                if !key_changed {
                    return Ok(None);
                }
                // Another key may be another machine: joining again is news.
                sqlx::query("delete from qrd_device_owner where device_id=?")
                    .bind(&id)
                    .execute(c.deref_mut())
                    .await?;
                let user: Option<Vec<u8>> = sqlx::query("select user from peer where guid=?")
                    .bind(&guid)
                    .fetch_optional(c.deref_mut())
                    .await?
                    .and_then(|r| r.try_get::<Option<Vec<u8>>, _>(0).ok().flatten());
                let Some(user) = user else {
                    return Ok(None);
                };
                sqlx::query("update peer set user=NULL where guid=? and user=?")
                    .bind(&guid)
                    .bind(&user)
                    .execute(c.deref_mut())
                    .await?;
                sqlx::query("update qrd_update_status set bind_seq=NULL where device_id=?")
                    .bind(&id)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(Some(user))
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Doc 72 §6.3: the device's old key signed for the new one. Unlike
    /// [`Self::update_pk_after_check`] the account binding, the owner and the
    /// bind sequence stay, and the proof on record becomes the new key's.
    /// [`KeyMoved`] when the row's key is not `old_pk` any more.
    ///
    /// 设计 72 §6.3：旧密钥为新密钥签了名。与 [`Self::update_pk_after_check`] 不同，账号绑定、归属和绑定
    /// 序号都保留，证明记录改为新密钥的。库里的公钥已经不是 `old_pk` 时返回 [`KeyMoved`]。
    pub async fn rotate_pk(
        &self,
        guid: &[u8],
        id: &str,
        old_pk: &[u8],
        new_pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        let (guid, id, info) = (guid.to_vec(), id.to_owned(), info.to_owned());
        let (old_pk, new_pk) = (old_pk.to_vec(), new_pk.to_vec());
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                let n = sqlx::query("update peer set pk=?, info=? where guid=? and id=? and pk=?")
                    .bind(&new_pk)
                    .bind(&info)
                    .bind(&guid)
                    .bind(&id)
                    .bind(&old_pk)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                if n == 0 {
                    return Err(SqlxError::Decode(Box::new(KeyMoved)));
                }
                sqlx::query(
                    "update qrd_device_proof set pk=?1,
                       proven_at=cast(strftime('%s','now') as integer),
                       last_at=cast(strftime('%s','now') as integer) where device_id=?2",
                )
                .bind(&new_pk)
                .bind(&id)
                .execute(c.deref_mut())
                .await?;
                // They asked to replace a key that is gone.
                sqlx::query("delete from qrd_rekey_pending where device_id=?")
                    .bind(&id)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(())
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    // ---------------------------------------------------------------- accounts

    /// The account named `name`, if any.
    pub async fn get_user_by_name(&self, name: &str) -> ResultType<Option<User>> {
        Ok(sqlx::query_as!(
            User,
            "select guid, name, password, email, status, is_admin, ab from user where name = ?",
            name
        )
        .fetch_optional(self.conn().await?.deref_mut())
        .await?)
    }

    /// The account with this guid, if any.
    pub async fn get_user_by_guid(&self, guid: &[u8]) -> ResultType<Option<User>> {
        Ok(sqlx::query_as!(
            User,
            "select guid, name, password, email, status, is_admin, ab from user where guid = ?",
            guid
        )
        .fetch_optional(self.conn().await?.deref_mut())
        .await?)
    }

    /// Every account.
    pub async fn list_users(&self) -> ResultType<Vec<User>> {
        Ok(sqlx::query_as!(
            User,
            "select guid, name, password, email, status, is_admin, ab from user order by name"
        )
        .fetch_all(self.conn().await?.deref_mut())
        .await?)
    }

    /// Creates an account with an already hashed password.
    pub async fn insert_user(
        &self,
        name: &str,
        password_hash: &str,
        is_admin: bool,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into user(guid, name, password, is_admin) values(?, ?, ?, ?)",
            guid,
            name,
            password_hash,
            is_admin
        )
        .execute(self.conn().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    /// `insert_user` for the console: an ordinary account, while the operator is signed in.
    pub(crate) async fn insert_user_console(
        &self,
        name: &str,
        password_hash: &str,
        by: &Write,
    ) -> ResultType<Result<(), TotpError>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        let (name, hash, by) = (name.to_owned(), password_hash.to_owned(), by.clone());
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if let Some(e) = refuse_write(&mut c, &by, false).await? {
                    return Ok(Err(e));
                }
                sqlx::query("insert into user(guid, name, password, is_admin) values(?, ?, ?, 0)")
                    .bind(&guid)
                    .bind(&name)
                    .bind(&hash)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(Ok(()))
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Changing a password drops every token for that user: a password change is
    /// how you evict a device you no longer trust, so leaving old sessions alive
    /// would defeat the point. One transaction, both token kinds.
    ///
    /// 改密码会同时作废该用户的全部令牌（两类都删，同一事务）：改密码就是为了踢掉不再信任的设备。
    pub async fn set_user_password(&self, guid: &[u8], password_hash: &str) -> ResultType<()> {
        self.set_user_password_tx(guid, password_hash, None)
            .await?
            .map_err(|e| anyhow!(e))
    }

    /// `set_user_password` for the console. For an admin, the operator included, or an account that
    /// was one until lately, it takes a code of the operator.
    ///
    /// 管理台用的 `set_user_password`。改管理员（包括操作者自己，以及不久前还是管理员的账号）要操作者的
    /// 验证码。
    pub(crate) async fn set_user_password_console(
        &self,
        guid: &[u8],
        password_hash: &str,
        by: &Write,
    ) -> ResultType<Result<(), TotpError>> {
        self.set_user_password_tx(guid, password_hash, Some(by.clone()))
            .await
    }

    async fn set_user_password_tx(
        &self,
        guid: &[u8],
        password_hash: &str,
        by: Option<Write>,
    ) -> ResultType<Result<(), TotpError>> {
        let guid = guid.to_vec();
        let hash = password_hash.to_owned();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if let Some(by) = &by {
                    let strict = strict_now(&mut c, &guid).await?;
                    if let Some(e) = refuse_write(&mut c, by, strict).await? {
                        return Ok(Err(e));
                    }
                }
                sqlx::query("update user set password=? where guid=?")
                    .bind(&hash)
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                sqlx::query("delete from user_token where user_guid=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(Ok(()))
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Returns false when there is no such account, so the CLI can say so rather
    /// than reporting a silent success.
    ///
    /// legacy 1.8.0: disabling also deletes the account's tokens in the same
    /// transaction, so a disabled account is signed out everywhere at once and
    /// re-enabling requires a fresh login.
    ///
    /// 停用账号时同一事务删除其令牌，立即在所有地方退出；重新启用后要重新登录。带 `keep` 时，同
    /// 一事务内拒绝停用最后一个可用的管理员。
    pub async fn set_user_status(&self, name: &str, status: i64) -> ResultType<bool> {
        self.set_user_status_tx(name, status, false, None)
            .await?
            .map_err(|e| anyhow!(e))
    }

    /// `set_user_status`, but disabling the last enabled admin fails with
    /// [`LastAdmin`] -- checked inside the same transaction, so two admins
    /// disabling each other at once cannot both succeed.
    ///
    /// 与 `set_user_status` 相同，但停用最后一位仍启用的管理员会返回 [`LastAdmin`] 错误。该判断放在同一事务内，
    /// 防两个管理员并发互相停用时都通过事务外检查后双双被停用、把系统锁在无人可管的状态。
    pub async fn set_user_status_keep_admin(&self, name: &str, status: i64) -> ResultType<bool> {
        self.set_user_status_tx(name, status, true, None)
            .await?
            .map_err(|e| anyhow!(e))
    }

    /// `set_user_status_keep_admin` for the console. Enabling an admin, or an account that was one
    /// until lately, takes a code of the operator; disabling somebody else takes none, so that
    /// somebody can be stopped at once. Who may disable whom, and when it takes a code:
    /// `totp::refuse_removal`.
    ///
    /// 管理台用的 `set_user_status_keep_admin`。启用管理员（或不久前还是管理员的账号）要操作者的验证码；
    /// 停用别人不要，好让人能立即制止。谁能停用谁、何时要验证码见 `totp::refuse_removal`。
    pub(crate) async fn set_user_status_console(
        &self,
        name: &str,
        status: i64,
        by: &Write,
    ) -> ResultType<Result<bool, TotpError>> {
        self.set_user_status_tx(name, status, true, Some(by.clone()))
            .await
    }

    /// Shared body of `set_user_status*`: one `begin immediate` transaction;
    /// with `keep`, refuses to disable the last enabled admin.
    async fn set_user_status_tx(
        &self,
        name: &str,
        status: i64,
        keep: bool,
        by: Option<Write>,
    ) -> ResultType<Result<bool, TotpError>> {
        let name = name.to_owned();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let was: Option<(Vec<u8>, i64)> =
                    sqlx::query("select guid, status from user where name=?")
                        .bind(&name)
                        .fetch_optional(c.deref_mut())
                        .await?
                        .map(|r| (r.get(0), r.get(1)));
                let (guid, was) = was.unwrap_or_default();
                if let Some(by) = &by {
                    let code = status == 1 && was != 1 && strict_now(&mut c, &guid).await?;
                    if let Some(e) = refuse_write(&mut c, by, code).await? {
                        return Ok(Ok(Err(e)));
                    }
                    if status != 1 {
                        if let Some(e) = refuse_removal(&mut c, by, &guid).await? {
                            return Ok(Ok(Err(e)));
                        }
                    }
                }
                if keep && status != 1 && is_last_enabled_admin(&mut c, &guid).await? {
                    return Ok(Err(LastAdmin));
                }
                let n = sqlx::query("update user set status=? where name=?")
                    .bind(status)
                    .bind(&name)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                if n > 0 && status != 1 {
                    sqlx::query(
                        "delete from user_token where user_guid in (select guid from user where name=?)",
                    )
                    .bind(&name)
                    .execute(c.deref_mut())
                    .await?;
                    crate::totp::drop_issued(&mut c, &guid).await?;
                }
                Ok::<_, SqlxError>(Ok(Ok(n > 0)))
            }
            .await;
            Ok(finish_tx(&mut c, r).await??)
        })
        .await
    }

    /// Enabled admins other than `except`. Used to keep at least one.
    pub async fn count_other_enabled_admins(&self, except: &[u8]) -> ResultType<i64> {
        let except = except.to_vec();
        self.with_conn(|mut c| async move {
            Ok(
                sqlx::query("select count(*) from user where is_admin=1 and status=1 and guid<>?")
                    .bind(&except)
                    .fetch_one(c.deref_mut())
                    .await?
                    .get(0),
            )
        })
        .await
    }

    /// Grants or removes the admin flag. A new admin loses two-step verification of unknown
    /// origin, the bind code and browser sessions set up before (see
    /// `totp::admin_flag_changed`); true if two-step data was cleared.
    ///
    /// 授予或取消管理员。新管理员之前设好的、来源不明的两步验证，以及绑定码、浏览器会话会被清除；清除了
    /// 两步验证数据则返回 true。
    pub async fn set_user_admin(&self, guid: &[u8], on: bool) -> ResultType<bool> {
        self.set_user_admin_tx(guid, on, false, None)
            .await?
            .map(|f| f.cleared)
            .map_err(|e| anyhow!(e))
    }

    /// `set_user_admin`, but demoting the last enabled admin fails with
    /// [`LastAdmin`] (checked in the same transaction).
    ///
    /// 取消最后一个启用的管理员会失败；检查和修改在同一个事务里，并发也绕不过。
    pub async fn set_user_admin_keep_admin(&self, guid: &[u8], on: bool) -> ResultType<bool> {
        self.set_user_admin_tx(guid, on, true, None)
            .await?
            .map(|f| f.cleared)
            .map_err(|e| anyhow!(e))
    }

    /// `set_user_admin_keep_admin` for the console, on behalf of the admin `by`. Making somebody an
    /// admin who is none takes a code of theirs. Where it clears an authenticator in use, `by` must
    /// have one too, and the new admin has to bind again before the console opens: taking the flag
    /// away and giving it back must not leave an account with its password alone.
    ///
    /// 管理台用的 `set_user_admin_keep_admin`，由管理员 `by` 操作。把原来不是管理员的账号设为管理员，要
    /// 他的验证码。若会清除正在使用的验证器，`by` 自己也必须开启两步验证，而且新管理员要重新绑定才能进管
    /// 理台：取消再设回，不能让账号变成只凭密码登录。
    ///
    /// `record` is written in the same transaction. / `record` 在同一事务里写入。
    pub(crate) async fn set_user_admin_console(
        &self,
        guid: &[u8],
        on: bool,
        by: &Write,
        record: &OpRecord,
    ) -> ResultType<Result<Flag, TotpError>> {
        self.set_user_admin_tx(guid, on, true, Some((by.clone(), record.clone())))
            .await
    }

    /// Shared body of `set_user_admin*`: one transaction; with `keep`, refuses
    /// to demote the last enabled admin.
    ///
    /// 同一事务内修改；带 `keep` 时拒绝取消最后一个可用管理员的权限。
    async fn set_user_admin_tx(
        &self,
        guid: &[u8],
        on: bool,
        keep: bool,
        by: Option<(Write, OpRecord)>,
    ) -> ResultType<Result<Flag, TotpError>> {
        let guid = guid.to_vec();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                let mut must_rebind = false;
                if let Some((by, _)) = &by {
                    let promoted = on && !is_admin(&mut c, &guid).await?;
                    if let Some(e) = refuse_write(&mut c, by, promoted).await? {
                        return Ok(Ok(Err(e)));
                    }
                    if !on {
                        if let Some(e) = refuse_removal(&mut c, by, &guid).await? {
                            return Ok(Ok(Err(e)));
                        }
                    }
                    if promoted {
                        match crate::totp::promotion_clears(&mut c, &guid, &by.op.guid).await? {
                            Ok(clears) => must_rebind = clears,
                            Err(e) => return Ok(Ok(Err(e))),
                        }
                    }
                }
                if keep && !on && is_last_enabled_admin(&mut c, &guid).await? {
                    return Ok(Err(LastAdmin));
                }
                let changed =
                    sqlx::query("update user set is_admin=? where guid=? and is_admin<>?")
                        .bind(on)
                        .bind(&guid)
                        .bind(on)
                        .execute(c.deref_mut())
                        .await?
                        .rows_affected()
                        > 0;
                let cleared = changed && crate::totp::admin_flag_changed(&mut c, &guid, on).await?;
                if must_rebind {
                    crate::totp::lose(&mut c, &guid).await?;
                }
                if let Some((_, mut record)) = by {
                    if cleared {
                        record.target.push_str(TOTP_CLEARED);
                    }
                    record.write(&mut c).await?;
                }
                Ok::<_, SqlxError>(Ok(Ok(Flag { changed, cleared })))
            }
            .await;
            Ok(finish_tx(&mut c, r).await??)
        })
        .await
    }

    /// `user delete`: the account, its tokens, and every device binding to it,
    /// in one transaction. Returns the number of devices unbound.
    pub async fn delete_user(&self, guid: &[u8]) -> ResultType<u64> {
        self.delete_user_tx(guid, false, None)
            .await?
            .map_err(|e| anyhow!(e))
    }

    /// `delete_user`, but deleting the last enabled admin fails with
    /// [`LastAdmin`] (checked in the same transaction).
    ///
    /// 不允许删除最后一个启用的管理员，检查和删除在同一个事务里。
    pub async fn delete_user_keep_admin(&self, guid: &[u8]) -> ResultType<u64> {
        self.delete_user_tx(guid, true, None)
            .await?
            .map_err(|e| anyhow!(e))
    }

    /// `delete_user_keep_admin` for the console. For an admin, or an account that was one until
    /// lately, it takes a code of the operator: deleted and created again under the same name, it
    /// would have a password of the operator's choice.
    ///
    /// 管理台用的 `delete_user_keep_admin`。删除管理员（或不久前还是管理员的账号）要操作者的验证码：删掉再
    /// 以同名新建，密码就由操作者定了。
    pub(crate) async fn delete_user_console(
        &self,
        guid: &[u8],
        by: &Write,
    ) -> ResultType<Result<u64, TotpError>> {
        self.delete_user_tx(guid, true, Some(by.clone())).await
    }

    /// Shared body of `delete_user*`: unbinds the user's devices, drops its
    /// tokens and the user row in one transaction; with `keep`, refuses to delete
    /// the last enabled admin.
    ///
    /// 同一事务内解绑设备、删除令牌和账号；带 `keep` 时拒绝删除最后一个可用的管理员。
    async fn delete_user_tx(
        &self,
        guid: &[u8],
        keep: bool,
        by: Option<Write>,
    ) -> ResultType<Result<u64, TotpError>> {
        let guid = guid.to_vec();
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if let Some(by) = &by {
                    let strict = strict_now(&mut c, &guid).await?;
                    if let Some(e) = refuse_write(&mut c, by, strict).await? {
                        return Ok(Ok(Err(e)));
                    }
                    if let Some(e) = refuse_removal(&mut c, by, &guid).await? {
                        return Ok(Ok(Err(e)));
                    }
                }
                if keep && is_last_enabled_admin(&mut c, &guid).await? {
                    return Ok(Err(LastAdmin));
                }
                crate::totp::drop_issued(&mut c, &guid).await?;
                let n = sqlx::query("update peer set user=NULL where user=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                sqlx::query("delete from user_token where user_guid=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                for sql in [
                    "delete from qrd_totp where user_guid=?",
                    "delete from qrd_totp_recovery where user_guid=?",
                    "delete from qrd_totp_bind where user_guid=?",
                    "delete from qrd_totp_next where user_guid=?",
                    "delete from qrd_totp_mark where user_guid=?",
                    "delete from qrd_device_owner where user_guid=?",
                    "delete from qrd_admin_demoted where user_guid=?",
                    "delete from qrd_totp_exempt where user_guid=?",
                    "delete from qrd_totp_policy_user where user_guid=?",
                    "delete from qrd_totp_temp where user_guid=?",
                ] {
                    sqlx::query(sql).bind(&guid).execute(c.deref_mut()).await?;
                }
                sqlx::query("delete from user where guid=?")
                    .bind(&guid)
                    .execute(c.deref_mut())
                    .await?;
                Ok::<_, SqlxError>(Ok(Ok(n)))
            }
            .await;
            Ok(finish_tx(&mut c, r).await??)
        })
        .await
    }

    /// The account's stored address book (JSON), if any.
    pub async fn get_user_ab(&self, guid: &[u8]) -> ResultType<Option<String>> {
        let row = sqlx::query!("select ab from user where guid = ?", guid)
            .fetch_optional(self.conn().await?.deref_mut())
            .await?;
        Ok(row.and_then(|r| r.ab))
    }

    /// Replaces the account's address book.
    pub async fn set_user_ab(&self, guid: &[u8], ab: &str) -> ResultType<()> {
        sqlx::query!("update user set ab=? where guid=?", ab, guid)
            .execute(self.conn().await?.deref_mut())
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------------ tokens
    //
    // legacy 1.8.0 (separate signalling credential): one login issues two tokens sharing a `login_id`:
    // `api` (Bearer) and `rdv` (signalling: same_account, ListPeers, legacy
    // RegisterPk binding). Only sha256(token) is stored, so a leaked database or
    // backup holds nothing a client could present.

    /// Stores sha256(`token`) for a new login; the token itself is never stored.
    ///
    /// 登录令牌只存 sha256，原文从不入库。
    pub async fn insert_token(
        &self,
        token: &str,
        kind: TokenKind,
        login_id: &str,
        user_guid: &[u8],
        device_id: &str,
        expires_at: &str,
    ) -> ResultType<()> {
        let (h, login_id, guid, dev, exp) = (
            token_hash(token),
            login_id.to_owned(),
            user_guid.to_vec(),
            device_id.to_owned(),
            expires_at.to_owned(),
        );
        self.with_conn(|mut c| async move {
            sqlx::query(
                "insert into user_token(token, user_guid, device_id, expires_at, kind, login_id)
                 values(?, ?, ?, ?, ?, ?)",
            )
            .bind(&h)
            .bind(&guid)
            .bind(&dev)
            .bind(&exp)
            .bind(kind.as_str())
            .bind(&login_id)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await
    }

    /// Resolve a token. Expired tokens are rejected in the query, so a stale one
    /// can never authenticate even if cleanup has not run; so are tokens of a
    /// disabled account and tokens of a kind the caller does not accept.
    ///
    /// `Expired` is reported only for a token that exists, is of an accepted
    /// kind and belongs to an enabled account: the device-binding rules keep the
    /// binding for those and clear it for everything else.
    ///
    /// 查令牌。过期、账号已停用、或类型不被调用者接受的令牌都在查询里拒绝，清理未跑也不会放行。
    /// 只有令牌存在、类型相符且账号可用时才报 `Expired`。
    pub async fn lookup_token(&self, token: &str, kinds: &[TokenKind]) -> ResultType<TokenLookup> {
        if token.is_empty() || kinds.is_empty() {
            return Ok(TokenLookup::Invalid);
        }
        let h = token_hash(token);
        let kinds: Vec<&'static str> = kinds.iter().map(|k| k.as_str()).collect();
        self.with_conn(|mut c| async move {
            let sql = format!(
                "select u.guid, u.name, u.password, u.email, u.status, u.is_admin, u.ab,
                        (t.expires_at > current_timestamp) as live
                 from user u join user_token t on t.user_guid = u.guid
                 where t.token = ? and u.status = 1 and t.kind in ({})",
                vec!["?"; kinds.len()].join(",")
            );
            let mut q = sqlx::query(&sql).bind(&h);
            for k in &kinds {
                q = q.bind(*k);
            }
            let row = q.fetch_optional(c.deref_mut()).await?;
            Ok(match row {
                None => TokenLookup::Invalid,
                Some(r) => {
                    if r.try_get::<bool, _>("live").unwrap_or(false) {
                        TokenLookup::Valid(user_from_row(&r))
                    } else {
                        TokenLookup::Expired
                    }
                }
            })
        })
        .await
    }

    /// One-time signalling proofs: live rdv rows of enabled accounts whose stored hash starts
    /// with `kid` (16 hex chars), with that hash. Normally one row; the proof's
    /// mac decides between collisions.
    ///
    /// 信令一次性证明用：散列以 `kid` 开头、账号可用的有效 rdv 记录。通常只有一条，有重复时由证
    /// 明的校验码判定。
    pub async fn rdv_rows_by_kid(&self, kid: &str) -> ResultType<Vec<(String, User)>> {
        if kid.len() != 16 || !kid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Vec::new());
        }
        // Range on the primary key: hashes are lower-case hex, 'g' sorts after 'f'.
        let (lo, hi) = (
            kid.to_ascii_lowercase(),
            format!("{}g", kid.to_ascii_lowercase()),
        );
        self.with_conn(|mut c| async move {
            let rows = sqlx::query(
                "select t.token as h, u.guid, u.name, u.password, u.email, u.status, u.is_admin, u.ab
                 from user u join user_token t on t.user_guid = u.guid
                 where t.token >= ? and t.token < ? and t.kind = 'rdv' and u.status = 1
                   and t.expires_at > current_timestamp
                 limit 4",
            )
            .bind(&lo)
            .bind(&hi)
            .fetch_all(c.deref_mut())
            .await?;
            Ok(rows
                .iter()
                .map(|r| (r.try_get::<String, _>("h").unwrap_or_default(), user_from_row(r)))
                .collect())
        })
        .await
    }

    /// The account behind a valid, unexpired token of one of `kinds`.
    ///
    /// 有效、未过期且类型相符的令牌对应的账号。
    pub async fn user_by_token(
        &self,
        token: &str,
        kinds: &[TokenKind],
    ) -> ResultType<Option<User>> {
        Ok(match self.lookup_token(token, kinds).await? {
            TokenLookup::Valid(u) => Some(u),
            _ => None,
        })
    }

    /// Logout: the presented token and its sibling from the same login. Only
    /// an api token logs out: an rdv token travels in plaintext
    /// signalling, and capturing one must not let anyone sign the user out.
    /// Returns whether anything was deleted.
    ///
    /// 退出登录：删除所给令牌及同次登录的另一枚。只有 api 令牌能退出；rdv 令牌在明文信令里传输，
    /// 被截获也不能让别人把用户登出。
    pub async fn delete_token(&self, token: &str) -> ResultType<bool> {
        let h = token_hash(token);
        self.with_conn_detached(move |mut c| async move {
            let Some(row) =
                sqlx::query("select login_id from user_token where token=? and kind='api'")
                    .bind(&h)
                    .fetch_optional(c.deref_mut())
                    .await?
            else {
                return Ok(false);
            };
            let login: Option<String> = row.try_get::<Option<String>, _>(0).ok().flatten();
            sqlx::query(
                "delete from user_token where token=? or (login_id is not null and login_id=?)",
            )
            .bind(&h)
            .bind(login.unwrap_or_default())
            .execute(c.deref_mut())
            .await?;
            Ok(true)
        })
        .await
    }

    /// One login's two tokens, in one transaction (both or neither).
    ///
    /// 一次登录的两枚令牌在同一事务写入，要么都有要么都没有。
    pub async fn insert_login(
        &self,
        api: &str,
        rdv: &str,
        login_id: &str,
        user_guid: &[u8],
        device_id: &str,
        expires_at: &str,
    ) -> ResultType<()> {
        let rows = [
            (token_hash(api), TokenKind::Api),
            (token_hash(rdv), TokenKind::Rdv),
        ];
        let (login_id, guid, dev, exp) = (
            login_id.to_owned(),
            user_guid.to_vec(),
            device_id.to_owned(),
            expires_at.to_owned(),
        );
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                for (h, kind) in &rows {
                    sqlx::query(
                        "insert into user_token(token, user_guid, device_id, expires_at, kind, login_id)
                         values(?, ?, ?, ?, ?, ?)",
                    )
                    .bind(h)
                    .bind(&guid)
                    .bind(&dev)
                    .bind(&exp)
                    .bind(kind.as_str())
                    .bind(&login_id)
                    .execute(c.deref_mut())
                    .await?;
                }
                Ok::<_, SqlxError>(())
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Deletes expired tokens; returns how many.
    pub async fn purge_expired_tokens(&self) -> ResultType<u64> {
        self.with_conn(|mut c| async move {
            Ok(
                sqlx::query("delete from user_token where expires_at <= current_timestamp")
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected(),
            )
        })
        .await
    }

    /// `token list [name]`. Only an 8-character prefix of the stored hash is
    /// shown: enough to name a login for `token revoke`, useless as a credential.
    ///
    /// 只显示散列的前 8 位：够 `token revoke` 指定某次登录，不能当凭据用。
    pub async fn list_tokens(&self, user_guid: Option<&[u8]>) -> ResultType<Vec<TokenInfo>> {
        let guid = user_guid.map(|g| g.to_vec());
        self.with_conn(|mut c| async move {
            let base =
                "select substr(t.token,1,8) as prefix, u.name as name, t.device_id as device,
                    t.kind as kind, t.created_at as created, t.expires_at as expires
                 from user_token t left join user u on u.guid = t.user_guid";
            let rows = match &guid {
                Some(g) => {
                    sqlx::query(&format!("{base} where t.user_guid=? order by t.created_at"))
                        .bind(g)
                        .fetch_all(c.deref_mut())
                        .await?
                }
                None => {
                    sqlx::query(&format!("{base} order by u.name, t.created_at"))
                        .fetch_all(c.deref_mut())
                        .await?
                }
            };
            Ok(rows
                .iter()
                .map(|r| TokenInfo {
                    prefix: r.try_get("prefix").unwrap_or_default(),
                    user: r
                        .try_get::<Option<String>, _>("name")
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                    device_id: r
                        .try_get::<Option<String>, _>("device")
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                    kind: r.try_get("kind").unwrap_or_default(),
                    created_at: r
                        .try_get::<chrono::NaiveDateTime, _>("created")
                        .map(|t| t.to_string())
                        .unwrap_or_default(),
                    expires_at: r
                        .try_get::<chrono::NaiveDateTime, _>("expires")
                        .map(|t| t.to_string())
                        .unwrap_or_default(),
                })
                .collect())
        })
        .await
    }

    /// `token revoke`. A prefix must name exactly one login; it revokes both
    /// tokens of that login. Returns the number of rows deleted.
    ///
    /// 前缀必须只对应一次登录，撤销该次登录的两枚令牌；返回删除的行数。
    pub async fn revoke_tokens(&self, sel: TokenSelector) -> ResultType<u64> {
        self.with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate").execute(c.deref_mut()).await?;
            let r = async {
                let n = match &sel {
                    TokenSelector::Prefix(p) => {
                        if !valid_token_prefix(p) {
                            return Err(SqlxError::Protocol(
                                "a token id prefix is at least 6 lowercase hex characters".into(),
                            ));
                        }
                        let logins: Vec<Option<String>> = sqlx::query(
                            "select distinct coalesce(login_id, token) from user_token where substr(token, 1, ?) = ?",
                        )
                        .bind(p.len() as i64)
                        .bind(p)
                        .fetch_all(c.deref_mut())
                        .await?
                        .iter()
                        .map(|r| r.try_get(0).ok())
                        .collect();
                        if logins.len() > 1 {
                            return Err(SqlxError::Protocol(format!(
                                "prefix {p} matches {} logins; give more characters",
                                logins.len()
                            )));
                        }
                        match logins.into_iter().next().flatten() {
                            None => 0,
                            Some(l) => sqlx::query(
                                "delete from user_token where login_id=? or token=?",
                            )
                            .bind(&l)
                            .bind(&l)
                            .execute(c.deref_mut())
                            .await?
                            .rows_affected(),
                        }
                    }
                    TokenSelector::User(g) => sqlx::query("delete from user_token where user_guid=?")
                        .bind(g)
                        .execute(c.deref_mut())
                        .await?
                        .rows_affected(),
                    // Both tokens of a login carry the device id it was issued to.
                    TokenSelector::Device(d) => sqlx::query("delete from user_token where device_id=?")
                        .bind(d)
                        .execute(c.deref_mut())
                    .await?
                    .rows_affected(),
                };
                Ok(n)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    // ------------------------------------------------------------- web console
    //
    // Web console: `kind = 'web'` rows in the same table, so `token list` shows them
    // and `token revoke` (prefix, user or device) ends them. `expires_at` is the
    // idle deadline, slid forward by what a person does but never past
    // `created_at + WEB_SESSION_HOURS`; the lookup checks both bounds.

    /// Stores a new console session. `origin` lands in `device_id` (e.g. "web 192.168.1.5"),
    /// which is what `token list` shows. `verified` is the enrolment (`totp::Status::created_at`)
    /// whose code, or a recovery code of it, was just accepted.
    ///
    /// The conditions are part of the insert: an enabled admin, still with the password that was
    /// verified, and with that very enrolment -- or with two-step verification on neither here
    /// nor at the primary, and not required to have it (`totp_policy`). So nothing that changes between the checks and this call lets anybody
    /// in with less than is needed now. False when nothing was stored.
    ///
    /// Whether a code was given stays with the session ([`WITH_CODE`]), for
    /// [`Self::web_session_user`].
    ///
    /// 保存新的管理台会话。`verified` 是刚才核对过验证码或恢复码的那次绑定。条件写在插入语句里：账
    /// 号可用、仍是管理员、密码仍是刚验过的那个，并且仍是那次绑定；或者本机和主服务器上都没有开启两
    /// 步验证，也没有要求它必须开启（`totp_policy`）。核对之后、插入之前无论改了什么，都不会以低于当前要求的条件放人进来。没有保存时返回
    /// false。登录时是否给过验证码随会话一起保存，供 `web_session_user` 检查。
    pub async fn insert_web_session(
        &self,
        token: &str,
        user: &User,
        origin: &str,
        verified: Option<i64>,
    ) -> ResultType<bool> {
        self.insert_session(NewSession::console(token, user, origin, verified))
            .await
    }

    /// Stores it on its own; a sign-in code goes with it in one transaction (`totp::use_temp`).
    pub(crate) async fn insert_session(&self, session: NewSession) -> ResultType<bool> {
        self.with_conn_detached(move |mut c| async move { Ok(session.store(&mut c).await?) })
            .await
    }

    /// The enabled admin a console session belongs to. `slide` moves its idle
    /// deadline; only for something a person did. `None` for unknown, expired (either bound), revoked, other
    /// kinds, disabled accounts and accounts that are no longer admin.
    ///
    /// Also for a session opened with the password alone, once that is no longer enough: two-step
    /// verification is on here, or, with none here, on at the primary or required by now. This is asked every time, so
    /// it does not matter how that came about: a change or a snapshot from the primary, an
    /// upgrade, or binding while an older version ran. The other way round too: a session opened
    /// with a code is over once there is no authenticator, so that taking it away does not leave
    /// a session that is asked for less.
    ///
    /// 管理台会话对应的可用管理员。`slide` 表示顺延空闲期限，只用于有人操作的请求。未知、过期（两种期限任一）、已撤销、类型不符、
    /// 账号停用或已不是管理员，一律返回 `None`。
    /// 只凭密码建立的会话，在密码已不够用时也一样：本机开启了两步验证，或本机没开而主服务器上开了，或已要求它必须开启。
    /// 每次都查，所以不论是怎么变的都有效：主服务器同步来的变更或快照、升级、旧版运行期间的绑定。反过来也
    /// 一样：凭验证码建立的会话，验证器没有了就失效，免得去掉验证器反而留下一个要求更低的会话。
    pub async fn web_session_user(&self, token: &str, slide: bool) -> ResultType<Option<User>> {
        if token.is_empty() {
            return Ok(None);
        }
        let h = token_hash(token);
        let abs = format!("+{WEB_SESSION_HOURS} hours");
        let idle = format!("+{WEB_IDLE_MINUTES} minutes");
        self.with_conn_detached(move |mut c| async move {
            let Some(u) = web_session_in(&mut c, &h).await? else {
                return Ok(None);
            };
            if slide {
                sqlx::query(
                    "update user_token set expires_at = min(datetime(created_at, ?), datetime('now', ?))
                     where token = ? and kind = 'web'",
                )
                .bind(&abs)
                .bind(&idle)
                .bind(&h)
                .execute(c.deref_mut())
                .await?;
            }
            Ok(Some(u))
        })
        .await
    }

    /// Console logout: that session only, and only a web one.
    pub async fn delete_web_session(&self, token: &str) -> ResultType<bool> {
        let h = token_hash(token);
        self.with_conn_detached(move |mut c| async move {
            Ok(
                sqlx::query("delete from user_token where token = ? and kind = 'web'")
                    .bind(&h)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected()
                    > 0,
            )
        })
        .await
    }

    // -------------------------------------------------------- browser controller
    //
    // `kind = 'webctl'` rows (doc 63 §3.5, §3.7): same two deadlines as a console
    // session, but for any account, and only while its two-step verification is on.

    /// Stores a browser-controller session. The account must be enabled, still
    /// have the password hash that was just verified, and have two-step
    /// verification on; the conditions are part of the insert, so a password
    /// change, disabling or reset that lands between the check and this call
    /// wins. False when nothing was stored.
    ///
    /// 保存浏览器控制端会话。插入语句自带条件：账号启用、密码散列仍是刚验过的那个、两步验证
    /// 已开。核对之后、插入之前若改了密码、停用或重置了两步验证，会话就不会建立（返回 false）。
    pub async fn insert_webctl_session(
        &self,
        token: &str,
        user: &User,
        origin: &str,
    ) -> ResultType<bool> {
        self.insert_session(NewSession::browser(token, user, origin))
            .await
    }

    /// The enabled account a browser-controller session belongs to. `slide` moves its
    /// idle deadline; only for something a person did. `None` for unknown, expired (either bound), revoked, other
    /// kinds, disabled accounts and accounts without two-step verification.
    ///
    /// 浏览器控制端会话对应的可用账号。`slide` 表示顺延空闲期限，只用于有人操作的请求。未知、过期（两种期限任一）、已撤销、
    /// 类型不符、账号停用或未开两步验证，一律返回 `None`。
    pub async fn webctl_session_user(&self, token: &str, slide: bool) -> ResultType<Option<User>> {
        if token.is_empty() {
            return Ok(None);
        }
        let h = token_hash(token);
        let abs = format!("+{WEB_SESSION_HOURS} hours");
        let idle = format!("+{WEB_IDLE_MINUTES} minutes");
        self.with_conn_detached(move |mut c| async move {
            let row = sqlx::query(
                "select u.guid, u.name, u.password, u.email, u.status, u.is_admin, u.ab
                 from user u join user_token t on t.user_guid = u.guid
                 where t.token = ? and t.kind = 'webctl' and u.status = 1
                   and exists(select 1 from qrd_totp q where q.user_guid = u.guid and q.state = 'on')
                   and t.expires_at > current_timestamp
                   and datetime(t.created_at, ?) > current_timestamp",
            )
            .bind(&h)
            .bind(&abs)
            .fetch_optional(c.deref_mut())
            .await?;
            let Some(r) = row else { return Ok(None) };
            if slide {
                sqlx::query(
                    "update user_token set expires_at = min(datetime(created_at, ?), datetime('now', ?))
                     where token = ? and kind = 'webctl'",
                )
                .bind(&abs)
                .bind(&idle)
                .bind(&h)
                .execute(c.deref_mut())
                .await?;
            }
            Ok(Some(user_from_row(&r)))
        })
        .await
    }

    /// Whether the browser-controller session with this token hash still holds and
    /// its account still owns device `id`: the conditions of
    /// [`Self::webctl_session_user`], without moving the idle limit. Asked every
    /// few seconds while a remote session runs, which must not keep a sign-in alive.
    ///
    /// 该浏览器会话是否仍有效，且账号仍拥有这台设备。条件与 `webctl_session_user` 相同，但不
    /// 顺延空闲期限：远程会话期间每几秒查一次，查询本身不能让登录一直有效。
    pub async fn webctl_may_reach(&self, token_hash: &str, id: &str) -> ResultType<bool> {
        let (h, id) = (token_hash.to_owned(), id.to_owned());
        let abs = format!("+{WEB_SESSION_HOURS} hours");
        self.with_conn_detached(move |mut c| async move {
            Ok(sqlx::query(
                "select 1 from user u join user_token t on t.user_guid = u.guid
                 join peer p on p.user = u.guid
                 where t.token = ? and t.kind = 'webctl' and u.status = 1 and p.id = ?
                   and exists(select 1 from qrd_totp q where q.user_guid = u.guid and q.state = 'on')
                   and t.expires_at > current_timestamp
                   and datetime(t.created_at, ?) > current_timestamp",
            )
            .bind(&h)
            .bind(&id)
            .bind(&abs)
            .fetch_optional(c.deref_mut())
            .await?
            .is_some())
        })
        .await
    }

    /// Sign-out of the browser controller: that session only, and only a
    /// `webctl` one.
    ///
    /// 网页控制端退出登录：只删这一个会话，而且只删 `webctl` 类的。
    pub async fn delete_webctl_session(&self, token: &str) -> ResultType<bool> {
        let h = token_hash(token);
        self.with_conn_detached(move |mut c| async move {
            Ok(
                sqlx::query("delete from user_token where token = ? and kind = 'webctl'")
                    .bind(&h)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected()
                    > 0,
            )
        })
        .await
    }

    // ------------------------------------------------------------------ peers

    /// Bind a device to an account. This is what "grouping" is: peers sharing a
    /// `user` are one group, so no separate group table is needed.
    ///
    /// Says what changed. The comparison is part of the update, so of several
    /// requests binding the device at once exactly one is told
    /// `New` / `Again`, and only that one raises the alarm (doc 63 item 23).
    ///
    /// 返回实际改变了什么。比较写在更新语句里：同时到达的几个绑定请求，只有真正改到行的那个
    /// 得到 `New` 或 `Again`，也只有它去告警（设计 63 第 23 项）。
    pub async fn set_peer_user(&self, id: &str, user_guid: Option<&[u8]>) -> ResultType<Binding> {
        let (id, user) = (id.to_owned(), user_guid.map(|g| g.to_vec()));
        self.with_conn_detached(move |mut c| async move {
            // Most calls change nothing (every heartbeat): no write lock then.
            let same = sqlx::query("select 1 from peer where id=? and user is ?")
                .bind(&id)
                .bind(&user)
                .fetch_optional(c.deref_mut())
                .await?
                .is_some();
            if same {
                return Ok(Binding::Same);
            }
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                let n = sqlx::query("update peer set user=? where id=? and user is not ?")
                    .bind(&user)
                    .bind(&id)
                    .bind(&user)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                let Some(user) = &user else {
                    return Ok(if n == 0 {
                        Binding::Same
                    } else {
                        Binding::Cleared
                    });
                };
                if n == 0 {
                    return Ok(Binding::Same);
                }
                let first = sqlx::query(
                    "insert or ignore into qrd_device_owner(device_id, user_guid) values(?, ?)",
                )
                .bind(&id)
                .bind(user)
                .execute(c.deref_mut())
                .await?
                .rows_affected()
                    == 1;
                Ok::<_, SqlxError>(if first { Binding::New } else { Binding::Again })
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await
    }

    /// Forgets which accounts the device belonged to: an admin took it out, so
    /// its next binding counts as a new device.
    ///
    /// 忘记该设备曾属于哪些账号：由管理员解绑的，下次绑定按新设备算。
    pub async fn forget_device_owners(&self, id: &str) -> ResultType<()> {
        sqlx::query("delete from qrd_device_owner where device_id=?")
            .bind(id)
            .execute(self.conn().await?.deref_mut())
            .await?;
        Ok(())
    }

    /// Up to `limit` devices bound to the account.
    pub async fn list_peers_of_user(&self, user_guid: &[u8], limit: i64) -> ResultType<Vec<Peer>> {
        // Bind as an owned Vec: sqlx cannot settle on a type for a bare `&[u8]`
        // against a BLOB column here.
        let g = user_guid.to_vec();
        // `guid!` / `id!` etc. are sqlx's not-null overrides. Filtering on a
        // nullable column makes sqlx widen every projected column to Option,
        // which no longer matches `Peer`; the bangs assert what the schema
        // already guarantees.
        Ok(sqlx::query_as!(
            Peer,
            r#"select guid as "guid!", id as "id!", uuid as "uuid!", pk as "pk!",
                      user, status, info as "info!"
               from peer where user = ? order by id limit ?"#,
            g,
            limit
        )
        .fetch_all(self.conn().await?.deref_mut())
        .await?)
    }
}

// ---------------------------------------------------------------- tokens (types)

/// What [`Database::set_peer_user`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// Nothing: it was so already, or there is no such device.
    Same,
    /// The device left its account.
    Cleared,
    /// The device joined an account it has not belonged to before.
    New,
    /// The device is back in an account it belonged to before (signed out and
    /// in again).
    Again,
}

/// What a stored token may be used for (the `kind` column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Bearer credential for the HTTP API.
    Api,
    /// Signalling credential (rendezvous messages, which travel unencrypted).
    Rdv,
    /// A web-console session (cookie on the HTTPS listener only).
    /// Never accepted as a Bearer or on the signalling paths.
    Web,
    /// A session of the browser controller (doc 63 §3.7). Not a console
    /// session and not a Bearer; never copied to the backup server.
    ///
    /// 浏览器控制端的会话。不能当管理台会话或 Bearer 用，也不复制到备用服务器。
    WebCtl,
}

impl TokenKind {
    /// The value stored in the `kind` column.
    pub fn as_str(&self) -> &'static str {
        match self {
            TokenKind::Api => "api",
            TokenKind::Rdv => "rdv",
            TokenKind::Web => "web",
            TokenKind::WebCtl => "webctl",
        }
    }
}

/// A web-console session ends this long after sign-in, however busy...
pub const WEB_SESSION_HOURS: i64 = 8;
/// ...and this long after its last request.
pub const WEB_IDLE_MINUTES: i64 = 30;
/// How the `login_id` of a console session begins that was opened with a code or a recovery code.
///
/// 用验证码或恢复码建立的管理台会话，其 `login_id` 以此开头。
pub(crate) const WITH_CODE: &str = "2s-";

/// Result of looking a token up.
pub enum TokenLookup {
    Valid(User),
    /// Exists, accepted kind, enabled account -- but past `expires_at`.
    Expired,
    /// Unknown, revoked, wrong kind, or the account is disabled.
    Invalid,
}

/// A token as `token list` shows it (hash prefix, never the token).
pub struct TokenInfo {
    pub prefix: String,
    pub user: String,
    pub device_id: String,
    pub kind: String,
    pub created_at: String,
    pub expires_at: String,
}

/// Which tokens `token revoke` removes.
pub enum TokenSelector {
    /// Leading hex characters of the stored hash, as `token list` prints them.
    Prefix(String),
    User(Vec<u8>),
    Device(String),
}

/// `token revoke <prefix>`: 6..=64 lowercase hex characters.
pub fn valid_token_prefix(p: &str) -> bool {
    (6..=64).contains(&p.len())
        && p.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What `user_token.token` holds: lowercase hex sha256 of the token.
///
/// 数据库只存令牌的 sha256，数据库外泄时拿不到可用的令牌。
pub fn token_hash(token: &str) -> String {
    sha256::hash(token.as_bytes())
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A `User` from a `select * from user` row; missing or NULL columns fall
/// back to defaults instead of failing the whole query.
fn user_from_row(r: &sqlx::sqlite::SqliteRow) -> User {
    User {
        guid: r.try_get("guid").unwrap_or_default(),
        name: r.try_get("name").unwrap_or_default(),
        password: r.try_get("password").unwrap_or_default(),
        email: r.try_get("email").ok().flatten(),
        status: r.try_get("status").unwrap_or(0),
        is_admin: r.try_get("is_admin").unwrap_or(false),
        ab: r.try_get("ab").ok().flatten(),
    }
}

/// The device's stored key is not the one the change was based on any more.
#[derive(Debug)]
pub struct KeyMoved;

impl std::fmt::Display for KeyMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the device's key was changed meanwhile")
    }
}

impl std::error::Error for KeyMoved {}

/// Ends the target of a `user_admin` record that cleared an authenticator.
pub(crate) const TOTP_CLEARED: &str = " (two-step verification cleared)";

/// One row of the operation log (`qrd_admin_oplog`), and the way to write it in the transaction of
/// the change it is about: without the record there is no change then.
///
/// 操作日志（`qrd_admin_oplog`）的一行。可以在所记修改的同一事务里写入：记录写不进，修改也不生效。
#[derive(Clone, Debug)]
pub(crate) struct OpRecord {
    /// Who, and from where.
    pub by: String,
    pub from: String,
    /// The first characters of the hash of the console session's token.
    pub session8: String,
    pub action: String,
    pub level: u8,
    /// Never a secret or a code.
    pub target: String,
    /// "ok" or the error.
    pub result: String,
}

impl OpRecord {
    /// A change an account made itself, without a console session.
    pub fn own(by: &str, from: &str, action: &str) -> Self {
        Self {
            by: by.to_owned(),
            from: from.to_owned(),
            session8: String::new(),
            action: action.to_owned(),
            level: 2,
            target: by.to_owned(),
            result: "ok".to_owned(),
        }
    }

    pub async fn write(&self, c: &mut DbConn) -> Result<(), SqlxError> {
        sqlx::query(
            "insert into qrd_admin_oplog(admin, ip, session8, action, level, target, result)
             values(?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&self.by)
        .bind(&self.from)
        .bind(&self.session8)
        .bind(&self.action)
        .bind(self.level as i64)
        .bind(self.target.chars().take(500).collect::<String>())
        .bind(&self.result)
        .execute(c.deref_mut())
        .await?;
        // Keep a year.
        sqlx::query("delete from qrd_admin_oplog where at < datetime('now', '-366 days')")
            .execute(c.deref_mut())
            .await?;
        Ok(())
    }
}

/// A sign-in with a browser that is about to be stored: see [`Database::insert_web_session`] and
/// [`Database::insert_webctl_session`] for what must still hold then.
///
/// 即将保存的浏览器登录会话；保存时必须仍成立的条件见 [`Database::insert_web_session`] 和
/// [`Database::insert_webctl_session`]。
pub(crate) struct NewSession {
    token_hash: String,
    guid: Vec<u8>,
    password: String,
    origin: String,
    login_id: String,
    /// The enrolment whose code was given, for the console; `None` for the browser entrance.
    console: Option<Option<i64>>,
}

impl NewSession {
    pub fn console(token: &str, user: &User, origin: &str, verified: Option<i64>) -> Self {
        let mut s = Self::browser(token, user, origin);
        if verified.is_some() {
            s.login_id.insert_str(0, WITH_CODE);
        }
        s.console = Some(verified);
        s
    }

    pub fn browser(token: &str, user: &User, origin: &str) -> Self {
        Self {
            token_hash: token_hash(token),
            guid: user.guid.clone(),
            password: user.password.clone(),
            origin: origin.to_owned(),
            login_id: crate::account::generate_token(),
            console: None,
        }
    }

    /// One conditional insert, so it may stand alone or in the caller's transaction. False when
    /// nothing was stored.
    ///
    /// 只有一条带条件的插入语句，可以单独执行，也可以放在调用者的事务里。没有保存时返回 false。
    pub async fn store(&self, c: &mut DbConn) -> Result<bool, SqlxError> {
        let (kind, still) = match self.console {
            Some(_) => (
                "web",
                format!(
                    "u.is_admin = 1
                     and case when exists(select 1 from qrd_totp t
                                          where t.user_guid = u.guid and t.state = 'on')
                         then exists(select 1 from qrd_totp t where t.user_guid = u.guid
                                     and t.state = 'on' and t.created_at = ?)
                         else not exists(select 1 from qrd_totp_mark m where m.user_guid = u.guid)
                          and not exists(select 1 from qrd_totp t where t.user_guid = u.guid
                                         and t.must_rebind = 1)
                          and not {}
                         end",
                    crate::totp_policy::needs()
                ),
            ),
            None => (
                "webctl",
                "exists(select 1 from qrd_totp t where t.user_guid = u.guid and t.state = 'on')"
                    .to_owned(),
            ),
        };
        let sql = format!(
            "insert into user_token(token, user_guid, device_id, expires_at, kind, login_id)
             select ?, u.guid, ?, datetime('now', ?), '{kind}', ? from user u
             where u.guid = ? and u.password = ? and u.status = 1 and {still}"
        );
        let mut q = sqlx::query(&sql)
            .bind(&self.token_hash)
            .bind(&self.origin)
            .bind(format!("+{WEB_IDLE_MINUTES} minutes"))
            .bind(&self.login_id)
            .bind(&self.guid)
            .bind(&self.password);
        if let Some(verified) = self.console {
            q = q.bind(verified);
        }
        Ok(q.execute(c.deref_mut()).await?.rows_affected() == 1)
    }
}

/// COMMIT on Ok, ROLLBACK on Err; the original error wins over a rollback error.
pub(crate) async fn finish_tx<T>(c: &mut DbConn, r: Result<T, SqlxError>) -> ResultType<T> {
    match r {
        Ok(v) => {
            sqlx::query("commit").execute(c.deref_mut()).await?;
            Ok(v)
        }
        Err(e) => {
            if let Err(e2) = sqlx::query("rollback").execute(c.deref_mut()).await {
                log::error!("rollback failed: {e2}");
            }
            Err(e.into())
        }
    }
}

/// The highest schema version recorded, 0 for none.
async fn schema_version(c: &mut DbConn) -> Result<i64, SqlxError> {
    Ok(
        sqlx::query("select coalesce(max(version), 0) from schema_version")
            .fetch_one(c.deref_mut())
            .await?
            .get(0),
    )
}

/// Pre-migration backups kept beside the database.
pub const MIGRATION_BACKUPS_KEPT: usize = 3;

/// Delete all but the newest `MIGRATION_BACKUPS_KEPT` `<name>.pre-v*.bak`
/// files beside `file`, judged by modification time.
///
/// 只留最新的 `MIGRATION_BACKUPS_KEPT` 份升级前备份，按修改时间判断。
fn prune_migration_backups(file: &std::path::Path, name: &str) {
    let dir = match file.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let prefix = format!("{name}.pre-v");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut baks: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with(&prefix) && n.ends_with(".bak")
        })
        .map(|e| {
            let t = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (t, e.path())
        })
        .collect();
    baks.sort();
    let n = baks.len().saturating_sub(MIGRATION_BACKUPS_KEPT);
    for (_, p) in baks.into_iter().take(n) {
        match std::fs::remove_file(&p) {
            Ok(()) => log::info!("removed old migration backup {}", p.display()),
            Err(e) => log::warn!("cannot remove old migration backup {}: {e}", p.display()),
        }
    }
}

/// Schema steps after the v1 baseline: add `n => { ... }` here and bump
/// `SCHEMA_VERSION`. Each runs once, inside the caller's transaction.
///
/// v1 之后的数据库升级步骤：在此加 `n => {…}` 并提高 `SCHEMA_VERSION`。每步只跑一次，在调用者的
/// 事务内。
async fn apply_step(c: &mut DbConn, v: i64) -> Result<(), SqlxError> {
    match v {
        2 => {
            // Web console writes: an admin marks an alarm as dealt with.
            for sql in [
                "alter table audit_alarm add column handled_at datetime",
                "alter table audit_alarm add column handled_by varchar(100)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        3 => {
            // Per-device nonce uniqueness. The baseline (qrd::migrate)
            // already created the new indexes; drop the global ones.
            for t in ["conn", "file", "alarm"] {
                sqlx::query(&format!(
                    "create unique index if not exists idx_audit_{t}_dev_nonce on audit_{t}(device_id, nonce)"
                ))
                .execute(c.deref_mut())
                .await?;
                sqlx::query(&format!("drop index if exists idx_audit_{t}_nonce"))
                    .execute(c.deref_mut())
                    .await?;
            }
        }
        4 => {
            // DDNS (doc 17 §4), the console whitelist (§5.3) and write-only
            // secrets (§4.7). The relay / cluster tables come in later steps.
            for sql in [
                "create table if not exists qrd_ddns (
                    id integer primary key autoincrement,
                    name varchar(64) not null unique,
                    enabled integer not null default 1,
                    provider varchar(16) not null,
                    access_id text not null default '',
                    ttl integer not null default 0,
                    v4 text not null default '{}',
                    v6 text not null default '{}',
                    interval_s integer not null default 60,
                    compare_every integer not null default 30,
                    created_at integer not null,
                    updated_at integer not null)",
                "create table if not exists qrd_ddns_state (
                    ddns_id integer not null,
                    family integer not null,
                    last_ip text,
                    last_check integer,
                    last_update integer,
                    last_result text,
                    fail_count integer not null default 0,
                    since_compare integer not null default 0,
                    next_try integer,
                    out_ok integer,
                    in_ok integer,
                    primary key(ddns_id, family))",
                "create table if not exists qrd_admin_allow (
                    cidr varchar(64) primary key not null,
                    note text,
                    created_at integer not null)",
                "create table if not exists qrd_secret (
                    id integer primary key autoincrement,
                    kind varchar(64) not null unique,
                    ciphertext blob not null,
                    hint varchar(8),
                    updated_at integer not null)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        5 => {
            // Relay list and its state (doc 17 §1.1, §2.1). `token_hash` and
            // the heartbeat columns are filled by relay registration.
            for sql in [
                "create table if not exists qrd_relay (
                    id integer primary key autoincrement,
                    name varchar(64) not null unique,
                    addr varchar(255) not null,
                    enabled integer not null default 1,
                    token_hash blob,
                    created_at integer not null,
                    updated_at integer not null)",
                "create table if not exists qrd_relay_state (
                    relay_id integer primary key not null,
                    last_hb integer,
                    seen_addr text,
                    hb_addr text,
                    udp integer,
                    version text,
                    sessions integer,
                    mbps real,
                    probe_ok integer,
                    probe_ms integer,
                    probe_at integer)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        6 => {
            // Cluster mirror (doc 17 §3.2): updated_at / origin on the account
            // tables, the changelog, tombstones and the backup-server list.
            crate::cluster::store::migrate_step(c).await?;
        }
        7 => {
            // Web console redesign (docs 33/34): device stars and duplicate
            // verdicts, the console's own change log, settings made on the
            // console, certificate events and the GitHub update source. All
            // local to this server (none is in the cluster mirror).
            for sql in [
                "create table if not exists qrd_device_pin (
                    device_id varchar(100) primary key not null,
                    by_user text not null,
                    at datetime not null default(current_timestamp))",
                "create table if not exists qrd_device_group (
                    device_id varchar(100) primary key not null,
                    group_id text,
                    verdict varchar(16) not null,
                    by_user text not null,
                    at datetime not null default(current_timestamp))",
                "create table if not exists qrd_admin_oplog (
                    id integer primary key autoincrement,
                    at datetime not null default(current_timestamp),
                    admin text not null, ip text, session8 text,
                    action varchar(64) not null, level integer not null,
                    target text, before text, after text, result text not null)",
                "create index if not exists idx_qrd_admin_oplog_at on qrd_admin_oplog(at)",
                "create table if not exists qrd_config (
                    key varchar(64) primary key not null,
                    value text not null,
                    prev text,
                    by_user text not null,
                    at datetime not null default(current_timestamp))",
                "create table if not exists qrd_cert_event (
                    id integer primary key autoincrement,
                    at datetime not null default(current_timestamp),
                    kind varchar(32) not null, cert varchar(16) not null,
                    from_fp text, to_fp text, not_after text,
                    by_user text, result text not null, detail text)",
                "create table if not exists qrd_update_source (
                    id integer primary key autoincrement,
                    kind varchar(16) not null, repo text not null, mirror text,
                    include_pre integer not null default 0,
                    interval_h integer not null default 12,
                    enabled integer not null default 0,
                    etag text, checked_at integer, last_error text)",
                "create table if not exists qrd_update_offer (
                    id integer primary key autoincrement,
                    source_id integer not null, tag text not null, published_at text,
                    platform varchar(32) not null, build integer not null,
                    version varchar(32), channel varchar(16), file text, size integer,
                    sha256 varchar(64), manifest_url text, sig_url text, file_url text,
                    notes text, usable varchar(16) not null, reason text,
                    state varchar(16) not null default 'new',
                    task_id text, decided_by text, decided_at datetime,
                    seen_at datetime not null default(current_timestamp))",
                "create unique index if not exists idx_qrd_update_offer_key
                    on qrd_update_offer(source_id, platform, build, channel)",
                "create index if not exists idx_audit_conn_peer on audit_conn(peer_id, created_at)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        8 => {
            // Two-step verification, the source of a connection (doc 63 §3.7),
            // and which accounts a device belonged to before (item 23). None of these tables is in the cluster mirror. Every
            // statement may run again on a database that already has them.
            //
            // 两步验证三张表、连接记录的来源列（设计 63 §3.7），以及设备曾属于哪些账号
            // （第 23 项）。这几张表都不同步到备用服务器。每条语句都可以在已有这些表的库上重复执行。
            for sql in [
                "create table if not exists qrd_totp (
                    user_guid blob primary key, secret blob not null,
                    state text not null,
                    last_step integer not null default 0, created_at integer not null,
                    enabled_at integer)",
                "create table if not exists qrd_totp_recovery (
                    user_guid blob not null, code_hash blob not null, used_at integer,
                    primary key(user_guid, code_hash))",
                "create table if not exists qrd_totp_bind (
                    code_hash blob primary key, user_guid blob not null,
                    expires_at integer not null)",
                "create table if not exists qrd_admin_demoted (
                    user_guid blob primary key, at integer not null)",
                "create table if not exists qrd_device_owner (
                    device_id varchar(100) not null, user_guid blob not null,
                    primary key(device_id, user_guid))",
                "insert or ignore into qrd_device_owner(device_id, user_guid)
                 select id, user from peer where user is not null",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
            let has_source = sqlx::query("pragma table_info(audit_conn)")
                .fetch_all(c.deref_mut())
                .await?
                .iter()
                .any(|r| matches!(r.try_get::<String, _>("name"), Ok(n) if n == "source"));
            if !has_source {
                sqlx::query("alter table audit_conn add column source text not null default ''")
                    .execute(c.deref_mut())
                    .await?;
            }
        }
        9 => {
            // Doc 66 §4.4: temporary limits, unix seconds, in the cluster mirror. §3.3: how many
            // sessions a day went direct or through a relay; plain counts, so not mirrored.
            //
            // 设计 66 §4.4 的临时限制，时间是 UTC 秒，参加主备镜像；§3.3 每天直连和中继的会话数，
            // 只是计数，不镜像。
            for sql in [
                "create table if not exists qrd_temp_limit (
                    id integer primary key autoincrement,
                    kind varchar(8) not null, value varchar(100) not null,
                    reason text not null, created_by varchar(100) not null,
                    created_at integer not null, expires_at integer not null,
                    ended_at integer, ended_by varchar(100))",
                "create index if not exists idx_qrd_temp_limit_ended on qrd_temp_limit(ended_at)",
                "create table if not exists qrd_path_stat (
                    day varchar(10) not null, start varchar(16) not null,
                    \"end\" varchar(16) not null, bucket integer not null,
                    why varchar(16) not null, n integer not null default 0,
                    primary key(day, start, \"end\", bucket, why)) without rowid",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        10 => {
            // Doc 70 §7: the mirrored fact that an account has two-step verification, for the
            // backup server's console. The rows made here come before the triggers and so are in
            // no change log: whichever side is upgraded, the backup must take a snapshot again.
            // The primary gets a new log id for that (made when the triggers are installed). The
            // backup forgets where it was reading instead; with a new log id of its own the
            // primary would skip the changes it has not fetched yet.
            // Console sessions opened with the password alone end for accounts that need a code.
            //
            // 设计 70 §7：账号已开启两步验证这一事实同步给备用服务器的管理台用。这里补的行早于触发器，
            // 不在变更日志里，所以无论升级哪一边，备用服务器都要重取快照。主服务器为此换新的日志编号
            // （装触发器时生成）；备用服务器则忘掉自己的拉取位置，若也换日志编号，主服务器会漏掉还没
            // 取走的变更。需要验证码的账号，之前只凭密码建立的管理台会话一并结束。
            let backup = crate::cluster::store::is_backup_db(c).await?;
            sqlx::query(
                "create table if not exists qrd_totp_mark (
                    user_guid blob primary key not null, enabled_at integer not null)",
            )
            .execute(c.deref_mut())
            .await?;
            for sql in [
                "delete from user_token where kind = 'web'
                 and user_guid in (select user_guid from qrd_totp where state = 'on')",
                if backup {
                    "delete from qrd_cluster_meta where k = 'peer_cursor'"
                } else {
                    "delete from qrd_cluster_meta where k = 'log_id'"
                },
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
            if !backup {
                sqlx::query(
                    "insert or ignore into qrd_totp_mark(user_guid, enabled_at)
                     select user_guid, coalesce(enabled_at, created_at) from qrd_totp
                     where state = 'on' and user_guid in (select guid from user)",
                )
                .execute(c.deref_mut())
                .await?;
            }
        }
        11 => {
            // Doc 72 §1.4, §3.3. Neither is mirrored: each server knows what it saw itself.
            // 设计 72 §1.4、§3.3。两张表都不镜像：每台服务器只记自己见到的。
            for sql in [
                "create table if not exists qrd_device_proof (
                    device_id varchar(100) primary key, pk blob not null,
                    proven_at integer not null, last_at integer not null,
                    client_build integer not null default 0)",
                "create table if not exists qrd_selfcheck (
                    id integer primary key check(id=1), at integer not null)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        12 => {
            // Doc 72 §6.7: devices whose new key waits for a release (this server's own), and
            // the releases, which the backup server has to follow.
            // 设计 72 §6.7：等待放行的新密钥（只属于本机），以及放行记录（备用服务器要照做）。
            for sql in [
                "create table if not exists qrd_rekey_pending (
                    device_id varchar(100) not null, new_pk blob not null, new_uuid blob not null,
                    ip varchar(64) not null, name text not null default '',
                    platform text not null default '',
                    first_at integer not null, last_at integer not null,
                    n integer not null default 1, vouched integer not null default 0,
                    primary key(device_id, new_pk))",
                "create table if not exists qrd_rekey_ok (
                    id integer primary key autoincrement, device_id varchar(100) not null,
                    old_pk blob not null, new_pk blob not null, new_uuid blob not null,
                    at integer not null)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
        }
        13 => {
            // Doc 83 §7: a new secret waits beside the one in use until it is confirmed; whether an
            // admin with two-step verification turned it on, and who; whether the account must bind
            // again before the password counts; who issued a bind code, when and for what. None of
            // it is mirrored. What is bound stays as it is, of unknown origin. A binding that was
            // begun and not confirmed starts again, with the bind code it had. A server at v12 runs
            // on this: the new columns have defaults and it does not look at the new table.
            //
            // 设计 83 §7：新密钥与正在使用的并存，确认后才替换；是否由开了两步验证的管理员开通、是谁；是
            // 否必须重新绑定才能凭密码登录；绑定码的签发人、时间和用途。都不镜像。已绑定的保持不变，来源
            // 记为不明。开始了但没确认的绑定用原绑定码重来。v12 的服务端能在这个库上运行：新列都有默认
            // 值，新表它不看。
            sqlx::query(
                "create table if not exists qrd_totp_next (
                    user_guid blob primary key, secret blob not null,
                    created_at integer not null, expires_at integer not null,
                    code_hash blob, session text,
                    by_admin integer not null default 0, begun_by text not null default '')",
            )
            .execute(c.deref_mut())
            .await?;
            for (table, column, kind) in [
                ("qrd_totp", "by_admin", "integer not null default 0"),
                ("qrd_totp", "enabled_by", "text not null default ''"),
                ("qrd_totp", "must_rebind", "integer not null default 0"),
                ("qrd_totp_bind", "issued_by", "blob"),
                ("qrd_totp_bind", "purpose", "text not null default 'bind'"),
                ("qrd_totp_bind", "created_at", "integer not null default 0"),
            ] {
                let has = sqlx::query(&format!("pragma table_info({table})"))
                    .fetch_all(c.deref_mut())
                    .await?
                    .iter()
                    .any(|r| matches!(r.try_get::<String, _>("name"), Ok(n) if n == column));
                if !has {
                    sqlx::query(&format!("alter table {table} add column {column} {kind}"))
                        .execute(c.deref_mut())
                        .await?;
                }
            }
            sqlx::query("delete from qrd_totp where state = 'pending' and must_rebind = 0")
                .execute(c.deref_mut())
                .await?;
        }
        14 => {
            // Doc 86a: who may go on without two-step verification, who has to have it, and the
            // sign-in codes admins hand out. None of it is mirrored. The admins there are now were
            // there before the rule for new ones, so they are listed, but only when the table is
            // made: after a way back to v13 with this database, whoever became an admin meanwhile
            // is not one from before. A server at v13 runs on this and looks at none of it.
            //
            // 设计 86a：哪些管理员可以继续不开两步验证，哪些账号必须开启，以及管理员签发的临时登录码。都不
            // 镜像。现有的管理员早于“新管理员”这条规则，所以列入名单；但只在建表时填：若带着这个库退回过
            // v13，其间新设的管理员不算升级前就有的。v13 的服务端能在这个库上运行，不看这些表。
            let listed = sqlx::query("select 1 from sqlite_master where name = 'qrd_totp_exempt'")
                .fetch_optional(c.deref_mut())
                .await?
                .is_some();
            for sql in [
                "create table if not exists qrd_totp_exempt (user_guid blob primary key)",
                "create table if not exists qrd_totp_policy (
                    id integer primary key check(id = 1), scope text not null,
                    days integer not null, due integer not null,
                    by_user text not null, at integer not null)",
                "create table if not exists qrd_totp_policy_user (user_guid blob primary key)",
                "create table if not exists qrd_totp_temp (
                    user_guid blob primary key, code_hash blob not null, issued_by blob not null,
                    created_at integer not null, expires_at integer not null)",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
            if !listed {
                sqlx::query(
                    "insert into qrd_totp_exempt(user_guid) select guid from user where is_admin = 1",
                )
                .execute(c.deref_mut())
                .await?;
            }
        }
        // Doc 29 (29b C4): a version without a step is a programming error;
        // recording it as done would leave the schema behind its number.
        _ => return Err(SqlxError::Protocol(format!("no migration step for v{v}"))),
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hbb_common::tokio;

    /// A database in a fresh temp dir (never the repo root).
    pub(crate) async fn temp_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
            .await
            .unwrap();
        (dir, db)
    }

    /// Doc 29 (29b C4): a version without a migration step fails instead of
    /// being recorded as applied.
    #[tokio::test]
    async fn unknown_migration_step_is_an_error() {
        let (_dir, db) = temp_db().await;
        let mut c = db.conn().await.unwrap();
        assert!(apply_step(&mut c, SCHEMA_VERSION + 1).await.is_err());
        assert!(apply_step(&mut c, 0).await.is_err());
    }

    /// Asks until there is an answer. With a slow disk not all of many are served within the five seconds
    /// that the pool and SQLite wait (doc 89c 8). Nothing was written then, and it may be asked for again.
    /// But they have to wait that long: an error at once is one.
    ///
    /// 磁盘慢时，不是每个都能在连接池和 SQLite 的 5 秒时限内轮到，这时可以再问一次；但必须真的等满时限，
    /// 立刻返回的错误仍算失败。
    async fn in_the_end<T, F: std::future::Future<Output = ResultType<T>>>(
        ask: impl Fn() -> F,
    ) -> T {
        loop {
            let begun = std::time::Instant::now();
            match ask().await {
                Ok(v) => return v,
                Err(e) => {
                    let busy = is_busy(&e) || e.to_string().contains("database is locked");
                    assert!(
                        busy && begun.elapsed() >= POOL_TIMEOUT,
                        "{:?}: {e:?}",
                        begun.elapsed()
                    );
                }
            }
        }
    }

    /// Inserts one row that may be asked again after a timeout. A first insert can have committed
    /// even though its caller got busy/locked; asking again then meets UNIQUE on `peer.id`. Only
    /// that error, with this id's row present, counts as written. Any other error must have waited
    /// the pool timeout and be busy.
    ///
    /// 超时可重发的插入：第一次可能已落库却返回 busy/locked，重发撞 `peer.id` UNIQUE 时核对本 id 的行
    /// 确已存在即算成功；其余错误仍须等满 5 秒且属 busy 才重试。
    async fn insert_in_the_end<F, Fut>(db: &Database, id: &str, ask: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = ResultType<Vec<u8>>>,
    {
        loop {
            let begun = std::time::Instant::now();
            match ask().await {
                Ok(_) => return,
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("UNIQUE constraint failed: peer.id") {
                        let row = in_the_end(|| db.get_peer(id)).await;
                        assert!(row.is_some(), "UNIQUE on peer.id but row missing: {id}");
                        return;
                    }
                    let busy = is_busy(&e) || msg.contains("database is locked");
                    assert!(
                        busy && begun.elapsed() >= POOL_TIMEOUT,
                        "{:?}: {e:?}",
                        begun.elapsed()
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn insert_retry_tolerates_own_unique() {
        let (_dir, db) = temp_db().await;
        let id = "already-written";
        db.insert_peer(id, &[], &[], "").await.unwrap();
        // A bare insert of this id now fails with UNIQUE at once (no wait): treated as already written.
        insert_in_the_end(&db, id, || db.insert_peer(id, &[], &[], "")).await;
        assert_eq!(db.list_peers(1000).await.unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn insert_and_get_concurrently() {
        let (_dir, db) = temp_db().await;
        let mut jobs = vec![];
        for i in 0..200 {
            let cloned = db.clone();
            let id = i.to_string();
            jobs.push(tokio::spawn(async move {
                insert_in_the_end(&cloned, &id, || cloned.insert_peer(&id, &[], &[], "")).await;
                in_the_end(|| cloned.get_peer(&id)).await.unwrap();
            }));
        }
        for j in jobs {
            j.await.unwrap();
        }
        assert_eq!(db.list_peers(1000).await.unwrap().len(), 200);
    }

    #[tokio::test]
    async fn missing_file_is_an_error_unless_create() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("nope.sqlite3");
        let url = url.to_str().unwrap();
        let e = Database::new(url).await.err().expect("must fail");
        assert!(e.to_string().contains("does not exist"), "{e}");
        assert!(!std::path::Path::new(url).exists());
        Database::open(url, OpenMode::Create).await.unwrap();
        assert!(std::path::Path::new(url).exists());
        // Now it exists, so the strict open works.
        Database::new(url).await.unwrap();
    }

    /// Exhaustion must report a timeout. Without `Runtime::Tokio1` deadpool
    /// answers every get() with NoRuntimeSpecified instead.
    #[tokio::test]
    async fn pool_exhaustion_is_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("p.sqlite3");
        let db = Database::open_with(
            url.to_str().unwrap(),
            OpenMode::Create,
            pool_config(1, Duration::from_millis(200)),
        )
        .await
        .unwrap();
        let held = db.conn().await.unwrap();
        let e = db.conn().await.err().expect("pool of one is taken");
        assert!(is_busy(&e), "expected DbBusy, got {e}");
        drop(held);
        db.conn().await.unwrap();
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[should_panic(expected = "nested database connection")]
    async fn nested_acquire_panics_in_debug() {
        let (_dir, db) = temp_db().await;
        let db2 = db.clone();
        let _ = db
            .with_conn(|_c| async move {
                let _inner = db2.conn().await;
                Ok(())
            })
            .await;
    }

    /// The CLI and the service each have their own pool on the same file:
    /// concurrent writes wait (busy_timeout) instead of failing.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_pools_write_concurrently() {
        let (dir, a) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        let b = Database::new(url.to_str().unwrap()).await.unwrap();
        let mut jobs = vec![];
        for i in 0..100 {
            let db = if i % 2 == 0 { a.clone() } else { b.clone() };
            jobs.push(tokio::spawn(async move {
                let id = format!("c{i}");
                insert_in_the_end(&db, &id, || db.insert_peer(&id, &[], &[], "")).await;
            }));
        }
        for j in jobs {
            j.await.unwrap();
        }
        assert_eq!(a.list_peers(1000).await.unwrap().len(), 100);
    }

    async fn insert_raw(db: &Database, id: &str) -> ResultType<()> {
        db.insert_peer(id, &[], &[], "").await.map(|_| ())
    }

    /// A caller dropped right after BEGIN must not leave the write lock
    /// behind. Detached bodies finish on their own task...
    #[tokio::test(flavor = "multi_thread")]
    async fn cancelled_detached_tx_releases_lock() {
        let (_dir, db) = temp_db().await;
        let fut = db.with_conn_detached(|mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            sqlx::query(
                "insert into peer(guid, id, uuid, pk, info) values(x'aa', 'tx1', x'', x'', '')",
            )
            .execute(c.deref_mut())
            .await?;
            sqlx::query("commit").execute(c.deref_mut()).await?;
            Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_millis(50), fut)
            .await
            .is_err());
        tokio::time::timeout(Duration::from_secs(5), insert_raw(&db, "other"))
            .await
            .expect("second writer within the timeout")
            .unwrap();
        // The detached body still completed.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(db.get_peer("tx1").await.unwrap().is_some());
    }

    /// ...and a non-detached holder cancelled mid-transaction is rolled back
    /// by recycle() before the connection is used again.
    #[tokio::test(flavor = "multi_thread")]
    async fn recycle_rolls_back_abandoned_tx() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("r.sqlite3");
        let url = url.to_str().unwrap().to_owned();
        let db = Database::open_with(
            &url,
            OpenMode::Create,
            pool_config(1, Duration::from_secs(2)),
        )
        .await
        .unwrap();
        let fut = db.with_conn(|mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            sqlx::query(
                "insert into peer(guid, id, uuid, pk, info) values(x'bb', 'lost', x'', x'', '')",
            )
            .execute(c.deref_mut())
            .await?;
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_millis(200), fut)
            .await
            .is_err());
        // Taking the (only) connection again recycles it: ROLLBACK.
        insert_raw(&db, "after").await.unwrap();
        assert!(
            db.get_peer("lost").await.unwrap().is_none(),
            "abandoned tx rolled back"
        );
        // Another process can write.
        let other = Database::new(&url).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), insert_raw(&other, "proc2"))
            .await
            .unwrap()
            .unwrap();
    }

    /// A database with accounts but no `schema_version` did not come from
    /// this server; neither the CLI nor the service may adopt it.
    #[tokio::test]
    async fn foreign_database_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foreign.sqlite3");
        let url = path.to_str().unwrap().to_owned();
        {
            let opts = connect_options(&url, true).unwrap();
            let mut c = SqliteConnection::connect_with(&opts).await.unwrap();
            sqlx::query(
                "create table user (guid blob primary key not null, name varchar(100) not null)",
            )
            .execute(&mut c)
            .await
            .unwrap();
        }
        assert!(peek_schema_version(&url).await.is_err());
        assert!(Database::open_cli(&url, false).await.is_err());
    }

    #[tokio::test]
    async fn prefix_must_be_lowercase_hex() {
        let (_dir, db) = temp_db().await;
        assert!(valid_token_prefix("abcdef"));
        assert!(!valid_token_prefix("abcde"));
        assert!(!valid_token_prefix("ABCDEF"));
        assert!(!valid_token_prefix("abc%ef"));
        assert!(db
            .revoke_tokens(TokenSelector::Prefix("ab%_cd".into()))
            .await
            .is_err());
        assert!(db
            .revoke_tokens(TokenSelector::Prefix("abc".into()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn last_admin_is_kept_inside_the_transaction() {
        let (_dir, db) = temp_db().await;
        let boss = db.insert_user("boss", "x", true).await.unwrap();
        db.insert_user("pleb", "x", false).await.unwrap();
        let last = |r: ResultType<bool>| r.unwrap_err().downcast_ref::<LastAdmin>().is_some();
        assert!(last(db.set_user_status_keep_admin("boss", 0).await));
        assert!(db
            .set_user_admin_keep_admin(&boss, false)
            .await
            .unwrap_err()
            .downcast_ref::<LastAdmin>()
            .is_some());
        assert!(db
            .delete_user_keep_admin(&boss)
            .await
            .unwrap_err()
            .downcast_ref::<LastAdmin>()
            .is_some());
        assert_eq!(
            db.get_user_by_name("boss").await.unwrap().unwrap().status,
            1
        );
        // Others are unaffected; with a second admin the first may go.
        assert!(db.set_user_status_keep_admin("pleb", 0).await.unwrap());
        assert!(!db.set_user_status_keep_admin("nobody", 0).await.unwrap());
        let g2 = db.insert_user("boss2", "x", true).await.unwrap();
        assert!(db.set_user_status_keep_admin("boss", 0).await.unwrap());
        assert!(last(db.set_user_status_keep_admin("boss2", 0).await));
        let _ = g2;
    }

    #[tokio::test]
    async fn migration_backs_up_the_database_first() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        // A fresh database is not backed up.
        let baks = || {
            let mut v: Vec<String> = std::fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(".pre-v") && n.ends_with(".bak"))
                .collect();
            v.sort();
            v
        };
        assert!(baks().is_empty());
        db.insert_user("keepme", "x", false).await.unwrap();
        // Pretend it is one schema version behind.
        sqlx::query("delete from schema_version where version=?")
            .bind(SCHEMA_VERSION)
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        drop(db);
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        let b = baks();
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(b[0].starts_with(&format!("db_v2.sqlite3.pre-v{SCHEMA_VERSION}-")));
        // The backup is a complete, openable database with the data.
        let copy = dir.path().join(&b[0]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        {
            use sqlx::Connection;
            let mut c = sqlx::SqliteConnection::connect(&format!("sqlite:{}", copy.display()))
                .await
                .unwrap();
            let n: i64 = sqlx::query("select count(*) from user where name='keepme'")
                .fetch_one(&mut c)
                .await
                .unwrap()
                .get(0);
            assert_eq!(n, 1);
        }
        // Up to date now: the next open writes no backup.
        drop(db);
        Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        assert_eq!(baks().len(), 1);
        // Only the newest few are kept.
        for i in 0..5 {
            std::fs::write(
                dir.path()
                    .join(format!("db_v2.sqlite3.pre-v1-0000000{i}.bak")),
                b"x",
            )
            .unwrap();
        }
        prune_migration_backups(&url, "db_v2.sqlite3");
        assert_eq!(baks().len(), MIGRATION_BACKUPS_KEPT);
    }

    #[tokio::test]
    async fn migration_is_idempotent() {
        let (_dir, db) = temp_db().await;
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        let mut c = db.conn().await.unwrap();
        let n: i64 = sqlx::query("select count(*) from schema_version")
            .fetch_one(c.deref_mut())
            .await
            .unwrap()
            .get(0);
        assert_eq!(n, SCHEMA_VERSION);
    }

    /// Doc 66 §1, §3, §4: a v8 database gains the two tables and keeps its data; the triggers of
    /// the mirrored one are there after the open.
    #[tokio::test]
    async fn v8_upgrades_to_v9() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        {
            let mut c = db.conn().await.unwrap();
            for sql in [
                "drop table qrd_temp_limit",
                "drop table qrd_path_stat",
                "drop table qrd_totp_mark",
                "delete from schema_version where version > 8",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        }
        db.insert_user("old", "hash", true).await.unwrap();
        db.insert_peer("dev-a", b"u", b"k", "{}").await.unwrap();
        drop(db);
        assert_eq!(
            peek_schema_version(&format!("sqlite:{}", url.display()))
                .await
                .unwrap(),
            8
        );
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        assert!(db.get_user_by_name("old").await.unwrap().unwrap().is_admin);
        assert!(db.get_peer("dev-a").await.unwrap().is_some());
        let mut c = db.conn().await.unwrap();
        assert_eq!(schema_version(&mut c).await.unwrap(), SCHEMA_VERSION);
        for t in ["qrd_temp_limit", "qrd_path_stat"] {
            let n: i64 = sqlx::query_scalar(&format!("select count(*) from {t}"))
                .fetch_one(c.deref_mut())
                .await
                .unwrap();
            assert_eq!(n, 0, "{t}");
        }
        let n: i64 = sqlx::query_scalar(
            "select count(*) from sqlite_master where type='trigger' and tbl_name='qrd_temp_limit'",
        )
        .fetch_one(c.deref_mut())
        .await
        .unwrap();
        assert_eq!(n, 3);
        apply_step(&mut c, 9).await.unwrap();
    }

    /// Doc 70 §7: marks for the accounts that have two-step verification, their password-only
    /// console sessions end, and a mirror is made to take a snapshot -- each side in its way.
    #[tokio::test]
    async fn v9_upgrades_to_v10() {
        use crate::cluster::store::{log_id, meta_get, meta_set};
        for role in [None, Some("P"), Some("B")] {
            let (_dir, db) = temp_db().await;
            let a = db.insert_user("a", "h", true).await.unwrap();
            let b = db.insert_user("b", "h", true).await.unwrap();
            let c = db.insert_user("c", "h", true).await.unwrap();
            for (t, k, g) in [
                ("w-a", TokenKind::Web, &a),
                ("x-a", TokenKind::WebCtl, &a),
                ("w-b", TokenKind::Web, &b),
            ] {
                let end = "2099-01-01 00:00:00";
                db.insert_token(t, k, t, g, "", end).await.unwrap();
            }
            if let Some(r) = role {
                meta_set(&db, "origin", r).await.unwrap();
            }
            meta_set(&db, "peer_cursor", "ab:7").await.unwrap();
            let log = log_id(&db).await.unwrap();
            {
                let mut x = db.conn().await.unwrap();
                sqlx::query(
                    "insert into qrd_totp(user_guid, secret, state, created_at, enabled_at)
                     values(?, x'00', 'on', 5, 6), (?, x'00', 'pending', 5, null)",
                )
                .bind(&a)
                .bind(&c)
                .execute(x.deref_mut())
                .await
                .unwrap();
                for sql in [
                    "drop table qrd_totp_mark",
                    "drop table qrd_device_proof",
                    "drop table qrd_selfcheck",
                    "delete from schema_version where version > 9",
                ] {
                    sqlx::query(sql).execute(x.deref_mut()).await.unwrap();
                }
            }
            let backup = role == Some("B");
            // The second time, the step meets its own result.
            for again in [false, true] {
                if again {
                    let mut x = db.conn().await.unwrap();
                    sqlx::query("delete from schema_version where version > 9")
                        .execute(x.deref_mut())
                        .await
                        .unwrap();
                }
                assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
                let marks: Vec<(Vec<u8>, i64)> =
                    sqlx::query_as("select user_guid, enabled_at from qrd_totp_mark")
                        .fetch_all(db.conn().await.unwrap().deref_mut())
                        .await
                        .unwrap();
                let want = if backup { vec![] } else { vec![(a.clone(), 6)] };
                assert_eq!(marks, want, "{role:?}");
                assert_eq!(log_id(&db).await.unwrap() == log, backup, "{role:?}");
                assert!(!log_id(&db).await.unwrap().is_empty());
                let cursor = meta_get(&db, "peer_cursor").await.unwrap();
                assert_eq!(cursor.is_none(), backup, "{role:?}");
                let left: Vec<String> =
                    sqlx::query_scalar("select login_id from user_token order by login_id")
                        .fetch_all(db.conn().await.unwrap().deref_mut())
                        .await
                        .unwrap();
                assert_eq!(left, ["w-b", "x-a"]);
            }
        }
    }

    /// Doc 63 §3.7, doc 66: a v7 database with data gains the two-step tables,
    /// `audit_conn.source` and the v9 tables; nothing already there changes.
    #[tokio::test]
    async fn v7_upgrades_to_v9() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        // Back to v7: without the step's tables and column.
        {
            let mut c = db.conn().await.unwrap();
            for sql in [
                "drop table qrd_totp",
                "drop table qrd_totp_recovery",
                "drop table qrd_totp_bind",
                "drop table qrd_device_owner",
                "drop table qrd_admin_demoted",
                "alter table audit_conn drop column source",
                "drop table qrd_temp_limit",
                "drop table qrd_path_stat",
                "drop table qrd_totp_mark",
                "drop table qrd_device_proof",
                "drop table qrd_selfcheck",
                "delete from schema_version where version > 7",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        }
        let old = db.insert_user("old", "hash", true).await.unwrap();
        db.insert_peer("dev-a", b"u", b"k", "{}").await.unwrap();
        {
            let mut c = db.conn().await.unwrap();
            sqlx::query("insert into audit_conn(device_id, conn_id, action, nonce) values('dev-a', 1, 'new', 'n1')")
                .execute(c.deref_mut())
                .await
                .unwrap();
            sqlx::query("update peer set user=?")
                .bind(&old)
                .execute(c.deref_mut())
                .await
                .unwrap();
        }
        drop(db);
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        let mut c = db.conn().await.unwrap();
        assert_eq!(schema_version(&mut c).await.unwrap(), SCHEMA_VERSION);
        let src: String = sqlx::query("select source from audit_conn where nonce='n1'")
            .fetch_one(c.deref_mut())
            .await
            .unwrap()
            .get(0);
        assert_eq!(src, "");
        for t in [
            "qrd_totp",
            "qrd_totp_recovery",
            "qrd_totp_bind",
            "qrd_temp_limit",
            "qrd_path_stat",
        ] {
            let n: i64 = sqlx::query(&format!("select count(*) from {t}"))
                .fetch_one(c.deref_mut())
                .await
                .unwrap()
                .get(0);
            assert_eq!(n, 0, "{t}");
        }
        drop(c);
        assert!(db.get_user_by_name("old").await.unwrap().unwrap().is_admin);
        // A device bound before the upgrade is known to its account.
        let bind = |g: Option<Vec<u8>>| {
            let db = db.clone();
            async move { db.set_peer_user("dev-a", g.as_deref()).await.unwrap() }
        };
        assert_eq!(bind(Some(old.clone())).await, Binding::Same);
        assert_eq!(bind(None).await, Binding::Cleared);
        assert_eq!(bind(Some(old.clone())).await, Binding::Again);
        bind(None).await;
        db.forget_device_owners("dev-a").await.unwrap();
        assert_eq!(bind(Some(old)).await, Binding::New);
        // The step may meet its own result (an interrupted earlier attempt).
        let mut c = db.conn().await.unwrap();
        apply_step(&mut c, 8).await.unwrap();
    }

    /// Doc 72: a v10 database gains two tables and nothing else changes; the step may run
    /// again, and a server that is behind the database still opens it.
    #[tokio::test]
    async fn v10_upgrades_to_v11() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        db.insert_peer("dev-a", b"u", b"k", "{}").await.unwrap();
        let dump = |db: Database| async move {
            let mut c = db.conn().await.unwrap();
            let v: Vec<(String, String)> = sqlx::query_as(
                "select name, coalesce(sql, '') from sqlite_master order by type, name",
            )
            .fetch_all(c.deref_mut())
            .await
            .unwrap();
            v
        };
        let new = dump(db.clone()).await;
        {
            let mut c = db.conn().await.unwrap();
            for sql in [
                "drop table qrd_device_proof",
                "drop table qrd_selfcheck",
                "delete from schema_version where version > 10",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        }
        let old = dump(db.clone()).await;
        drop(db);
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        assert_eq!(dump(db.clone()).await, new);
        let added: Vec<&str> = new
            .iter()
            .filter(|x| !old.contains(x))
            .map(|x| x.0.as_str())
            .collect();
        assert_eq!(
            added,
            [
                // The primary key of a text column is an index of its own.
                "sqlite_autoindex_qrd_device_proof_1",
                "qrd_device_proof",
                "qrd_selfcheck"
            ]
        );
        assert_eq!(db.get_peer("dev-a").await.unwrap().unwrap().pk, b"k");
        // A second row of the self-check is refused.
        let mut c = db.conn().await.unwrap();
        for (id, ok) in [(1, true), (2, false)] {
            let r = sqlx::query("insert into qrd_selfcheck(id, at) values(?, 1)")
                .bind(id)
                .execute(c.deref_mut())
                .await;
            assert_eq!(r.is_ok(), ok, "{id}");
        }
        apply_step(&mut c, 11).await.unwrap();
        drop(c);
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert_eq!(dump(db.clone()).await, new);
    }

    /// The step to v12 only adds two tables; nothing that was there changes, and a server that
    /// goes back to the version before runs on it.
    #[tokio::test]
    async fn v11_upgrades_to_v12() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        db.insert_peer("dev-a", b"u", b"k", "{}").await.unwrap();
        let dump = |db: Database| async move {
            let mut c = db.conn().await.unwrap();
            let v: Vec<(String, String)> = sqlx::query_as(
                "select name, coalesce(sql, '') from sqlite_master order by type, name",
            )
            .fetch_all(c.deref_mut())
            .await
            .unwrap();
            v
        };
        let new = dump(db.clone()).await;
        {
            let mut c = db.conn().await.unwrap();
            for sql in [
                "insert into qrd_device_proof(device_id, pk, proven_at, last_at)
                 values('dev-a', x'6b', 1, 2)",
                "drop table qrd_rekey_pending",
                // Its triggers go with it, as they were not there at v11.
                "drop table qrd_rekey_ok",
                "delete from schema_version where version > 11",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        }
        let old = dump(db.clone()).await;
        drop(db);
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        assert_eq!(dump(db.clone()).await, new);
        let added: Vec<&str> = new
            .iter()
            .filter(|x| !old.contains(x))
            .map(|x| x.0.as_str())
            .collect();
        assert_eq!(
            added,
            [
                "sqlite_autoindex_qrd_rekey_pending_1",
                "qrd_rekey_ok",
                "qrd_rekey_pending",
                "qrd_cl_qrd_rekey_ok_d",
                "qrd_cl_qrd_rekey_ok_i",
                "qrd_cl_qrd_rekey_ok_u",
            ]
        );
        assert_eq!(db.get_peer("dev-a").await.unwrap().unwrap().pk, b"k");
        let mut c = db.conn().await.unwrap();
        let n: i64 = sqlx::query_scalar("select count(*) from qrd_device_proof")
            .fetch_one(c.deref_mut())
            .await
            .unwrap();
        assert_eq!(n, 1);
        apply_step(&mut c, 12).await.unwrap();
        drop(c);
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert_eq!(dump(db.clone()).await, new);
    }

    /// Doc 83 §7: at v13 what is bound works as before, of unknown origin; a server that goes back
    /// to v12 writes the tables the way it did, and the way forward again finds the same database.
    #[tokio::test]
    async fn v12_upgrades_to_v13() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        db.insert_user("alice", "h", false).await.unwrap();
        db.insert_user("bob", "h", false).await.unwrap();
        db.insert_user("carol", "h", false).await.unwrap();
        let dump = |db: Database| async move {
            let mut c = db.conn().await.unwrap();
            let v: Vec<(String, String)> = sqlx::query_as(
                "select m.name || '.' || p.name, p.type || p.\"notnull\" || coalesce(p.dflt_value, '')
                 from sqlite_master m join pragma_table_info(m.name) p
                 where m.type = 'table' order by 1",
            )
            .fetch_all(c.deref_mut())
            .await
            .unwrap();
            v
        };
        let new = dump(db.clone()).await;
        // The tables as v12 had them, with an account that is on, one pending, one with a code.
        let v12 = [
            "drop table qrd_totp_next",
            "drop table qrd_totp",
            "drop table qrd_totp_bind",
            "create table qrd_totp (user_guid blob primary key, secret blob not null,
             state text not null, last_step integer not null default 0,
             created_at integer not null, enabled_at integer)",
            "create table qrd_totp_bind (code_hash blob primary key, user_guid blob not null,
             expires_at integer not null)",
            "insert into qrd_totp select guid, x'01', 'on', 7, 5, 6 from user where name = 'alice'",
            "insert into qrd_totp select guid, x'02', 'pending', 0, 5, null from user where name = 'bob'",
            "insert into qrd_totp_bind select x'03', guid, 4000000000 from user where name = 'bob'",
            "insert into qrd_totp_recovery select guid, x'04', null from user where name = 'alice'",
            "delete from schema_version where version > 12",
        ];
        for sql in v12 {
            let mut c = db.conn().await.unwrap();
            sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
        }
        drop(db);
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        assert_eq!(dump(db.clone()).await, new);
        let now = crate::qrd::now_secs();
        let g = |n: &'static str| {
            let db = db.clone();
            async move { db.get_user_by_name(n).await.unwrap().unwrap().guid }
        };
        let (alice, bob, carol) = (g("alice").await, g("bob").await, g("carol").await);
        let s = crate::totp::status(&db, &alice).await.unwrap();
        assert_eq!((s.on, s.recovery_left, s.created_at), (true, 1, 5));
        let cards = crate::totp::cards(&db, None, now).await.unwrap();
        assert!(cards[&alice].on && !cards[&alice].by_admin);
        assert!(!cards[&bob].on && cards[&bob].link.is_some());
        let run = |sql: &'static str| {
            let db = db.clone();
            async move {
                let mut c = db.conn().await.unwrap();
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        };
        // The statements of v12, on this database: an account bound there, and one that was lost.
        run("insert or replace into qrd_totp(user_guid, secret, state, last_step, created_at, enabled_at)
             select guid, x'05', 'pending', 0, 8, null from user where name = 'carol'")
        .await;
        run("update qrd_totp set state = 'on', last_step = 1, enabled_at = 9 where created_at = 8")
            .await;
        run("insert into qrd_totp_bind(code_hash, user_guid, expires_at)
             select x'06', guid, 4000000000 from user where name = 'alice'")
        .await;
        assert!(crate::totp::status(&db, &carol).await.unwrap().on);
        // Run twice, as after a way back: nothing is lost.
        run("delete from schema_version where version > 12").await;
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert_eq!(dump(db.clone()).await, new);
        assert!(crate::totp::status(&db, &alice).await.unwrap().on);
        assert!(crate::totp::status(&db, &carol).await.unwrap().on);
    }

    /// Doc 86a §6: the admins of a v13 database go on as before, whoever becomes one later does not;
    /// a second upgrade of a database that has been at v14 lists nobody anew.
    #[tokio::test]
    async fn v13_upgrades_to_v14() {
        let (dir, db) = temp_db().await;
        let url = dir.path().join("db_v2.sqlite3");
        for (n, admin) in [
            ("bound", true),
            ("old", true),
            ("carol", false),
            ("late", true),
        ] {
            db.insert_user(n, "h", admin).await.unwrap();
        }
        let run = |db: &Database, sql: &'static str| {
            let db = db.clone();
            async move {
                let mut c = db.conn().await.unwrap();
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        };
        for sql in [
            "drop table qrd_totp_exempt",
            "drop table qrd_totp_policy",
            "drop table qrd_totp_policy_user",
            "drop table qrd_totp_temp",
            "delete from schema_version where version > 13",
            "update user set is_admin = 0 where name = 'late'",
            "insert into qrd_totp(user_guid, secret, state, created_at)
             select guid, x'01', 'on', 5 from user where name = 'bound'",
            "insert into qrd_totp_recovery(user_guid, code_hash)
             select guid, x'04' from user where name = 'bound'",
        ] {
            run(&db, sql).await;
        }
        drop(db);
        let db = Database::open(url.to_str().unwrap(), OpenMode::Existing)
            .await
            .unwrap();
        let state = |n: &'static str| {
            let db = db.clone();
            async move {
                let u = db.get_user_by_name(n).await.unwrap().unwrap();
                crate::totp::status(&db, &u.guid).await.unwrap()
            }
        };
        let s = state("bound").await;
        assert_eq!((s.on, s.recovery_left, s.must_bind), (true, 1, false));
        assert!(!state("old").await.must_bind && !state("carol").await.must_bind);
        // Back to v13 with this database: it makes an admin its own way, and the way forward does
        // not take that one for an admin from before.
        run(&db, "update user set is_admin = 1 where name = 'late'").await;
        run(&db, "delete from schema_version where version > 13").await;
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert!(state("late").await.must_bind);
        assert!(!state("old").await.must_bind);
    }

    #[tokio::test]
    async fn v3_makes_audit_nonces_unique_per_device() {
        let (_dir, db) = temp_db().await;
        let indexes = |db: Database| async move {
            let mut c = db.conn().await.unwrap();
            sqlx::query("select name from sqlite_master where type='index' and name like 'idx_audit_%nonce' order by name")
                .fetch_all(c.deref_mut())
                .await
                .unwrap()
                .iter()
                .map(|r| r.get::<String, _>(0))
                .collect::<Vec<_>>()
        };
        let new = vec![
            "idx_audit_alarm_dev_nonce".to_owned(),
            "idx_audit_conn_dev_nonce".to_owned(),
            "idx_audit_file_dev_nonce".to_owned(),
        ];
        assert_eq!(indexes(db.clone()).await, new);
        // A v2 database: the old global indexes, schema at 2.
        {
            let mut c = db.conn().await.unwrap();
            for t in ["conn", "file", "alarm"] {
                sqlx::query(&format!(
                    "create unique index idx_audit_{t}_nonce on audit_{t}(nonce)"
                ))
                .execute(c.deref_mut())
                .await
                .unwrap();
            }
            sqlx::query("delete from schema_version where version > 2")
                .execute(c.deref_mut())
                .await
                .unwrap();
        }
        assert_eq!(indexes(db.clone()).await.len(), 6);
        assert_eq!(db.migrate().await.unwrap(), SCHEMA_VERSION);
        assert_eq!(indexes(db.clone()).await, new);
        // Same nonce, two devices: both kept; same device twice: one.
        let mut c = db.conn().await.unwrap();
        for dev in ["a", "b", "a"] {
            sqlx::query("insert or ignore into audit_alarm(device_id, typ, info, nonce) values(?, 1, '', 'n')")
                .bind(dev)
                .execute(c.deref_mut())
                .await
                .unwrap();
        }
        let n: i64 = sqlx::query("select count(*) from audit_alarm")
            .fetch_one(c.deref_mut())
            .await
            .unwrap()
            .get(0);
        assert_eq!(n, 2);
    }

    async fn user_with_login(db: &Database, name: &str) -> (Vec<u8>, String, String) {
        let g = db.insert_user(name, "x", false).await.unwrap();
        let exp = (chrono::Utc::now() + chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let (a, r) = (format!("api-{name}"), format!("rdv-{name}"));
        db.insert_token(&a, TokenKind::Api, name, &g, "dev", &exp)
            .await
            .unwrap();
        db.insert_token(&r, TokenKind::Rdv, name, &g, "dev", &exp)
            .await
            .unwrap();
        (g, a, r)
    }

    #[tokio::test]
    async fn token_kinds_are_separate() {
        let (_dir, db) = temp_db().await;
        let (_, api, rdv) = user_with_login(&db, "bob").await;
        assert!(db
            .user_by_token(&api, &[TokenKind::Api])
            .await
            .unwrap()
            .is_some());
        assert!(db
            .user_by_token(&rdv, &[TokenKind::Api])
            .await
            .unwrap()
            .is_none());
        assert!(db
            .user_by_token(&rdv, &[TokenKind::Rdv])
            .await
            .unwrap()
            .is_some());
        assert!(db
            .user_by_token(&api, &[TokenKind::Rdv])
            .await
            .unwrap()
            .is_none());
        assert!(db
            .user_by_token(&api, &[TokenKind::Rdv, TokenKind::Api])
            .await
            .unwrap()
            .is_some());
        // Logout with the api token drops its rdv sibling too.
        db.delete_token(&api).await.unwrap();
        assert!(db
            .user_by_token(&rdv, &[TokenKind::Rdv])
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn disable_revokes_and_reenable_needs_login() {
        let (_dir, db) = temp_db().await;
        let (_, api, rdv) = user_with_login(&db, "carol").await;
        assert!(db.set_user_status("carol", 0).await.unwrap());
        assert!(db
            .user_by_token(&api, &[TokenKind::Api])
            .await
            .unwrap()
            .is_none());
        assert!(matches!(
            db.lookup_token(&rdv, &[TokenKind::Rdv]).await.unwrap(),
            TokenLookup::Invalid
        ));
        assert!(db.set_user_status("carol", 1).await.unwrap());
        assert!(db
            .user_by_token(&api, &[TokenKind::Api])
            .await
            .unwrap()
            .is_none());
        assert!(db.list_tokens(None).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_is_distinguished_from_unknown() {
        let (_dir, db) = temp_db().await;
        let g = db.insert_user("dave", "x", false).await.unwrap();
        db.insert_token("old", TokenKind::Api, "l1", &g, "d", "2000-01-01 00:00:00")
            .await
            .unwrap();
        assert!(matches!(
            db.lookup_token("old", &[TokenKind::Api]).await.unwrap(),
            TokenLookup::Expired
        ));
        assert!(matches!(
            db.lookup_token("never", &[TokenKind::Api]).await.unwrap(),
            TokenLookup::Invalid
        ));
        assert_eq!(db.purge_expired_tokens().await.unwrap(), 1);
        assert!(matches!(
            db.lookup_token("old", &[TokenKind::Api]).await.unwrap(),
            TokenLookup::Invalid
        ));
    }

    #[tokio::test]
    async fn revoke_by_prefix_user_device_and_delete_user() {
        let (_dir, db) = temp_db().await;
        let (g1, a1, _) = user_with_login(&db, "erin").await;
        let (_g2, a2, r2) = user_with_login(&db, "frank").await;
        let p = token_hash(&a2)[..8].to_owned();
        assert_eq!(db.revoke_tokens(TokenSelector::Prefix(p)).await.unwrap(), 2);
        assert!(db
            .user_by_token(&r2, &[TokenKind::Rdv])
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.revoke_tokens(TokenSelector::Device("dev".into()))
                .await
                .unwrap(),
            2
        );
        assert!(db
            .user_by_token(&a1, &[TokenKind::Api])
            .await
            .unwrap()
            .is_none());
        let (_, a3, _) = user_with_login(&db, "gina").await;
        let gina = db.get_user_by_name("gina").await.unwrap().unwrap();
        assert_eq!(
            db.revoke_tokens(TokenSelector::User(gina.guid.clone()))
                .await
                .unwrap(),
            2
        );
        assert!(db
            .user_by_token(&a3, &[TokenKind::Api])
            .await
            .unwrap()
            .is_none());
        // delete clears bindings and tokens.
        db.insert_peer("p1", &[], &[], "").await.unwrap();
        db.set_peer_user("p1", Some(&g1)).await.unwrap();
        user_with_login(&db, "erin2").await;
        assert_eq!(db.delete_user(&g1).await.unwrap(), 1);
        assert!(db.get_peer("p1").await.unwrap().unwrap().user.is_none());
        assert!(db.get_user_by_name("erin").await.unwrap().is_none());
    }
}
