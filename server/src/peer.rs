//! The device table in memory: address, last registration and key of every
//! device seen, loaded from the database on demand.
//!
//! Heartbeats touch only memory; the database is written when a key, address or
//! status really changes. The number of rows is capped (`QRD_MAX_PEERS`) and
//! rows nobody ever used are purged, because anyone can send a registration.
//!
//! 内存中的设备表：每台设备的地址、最近注册时间和公钥，需要时从数据库读入。
//! 心跳只改内存，密钥、地址或状态真正变化时才写库。谁都能发注册请求，所以记录数有
//! 上限（`QRD_MAX_PEERS`），从没被用过的记录会定期清理。

use crate::common::*;
use crate::database;
use hbb_common::{
    bytes::Bytes,
    log,
    rendezvous_proto::*,
    tokio::sync::{oneshot, Mutex, RwLock},
    tokio::{self, time::timeout},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    collections::HashSet,
    net::SocketAddr,
    ops::DerefMut,
    sync::atomic::{AtomicI64, Ordering},
    sync::Arc,
    time::{Duration, Instant},
};

/// `IP_BLOCKER`'s table, by source key (see below).
/// Doc 48 H-2: the IDs are kept as keyed 64-bit hashes (`ip_blocker_id_hash`).
pub(crate) type IpBlockMap = HashMap<String, ((u32, Instant), (HashSet<u64>, Instant))>;
type IpChangesMap = HashMap<String, (Instant, HashMap<String, i32>)>;
lazy_static::lazy_static! {
    /// Per source IP: (key registrations in the current `IP_BLOCK_DUR` window,
    /// when the last one came) and (distinct IDs registered within a day, when
    /// last updated). Used by `check_ip_blocker` to throttle RegisterPk floods.
    pub(crate) static ref IP_BLOCKER: Mutex<IpBlockMap> = Default::default();
    /// Per device ID: when the current `IP_CHANGE_DUR` window started and how
    /// often each IP registered it in that window (the console's `ip-changes`).
    pub(crate) static ref IP_CHANGES: Mutex<IpChangesMap> = Default::default();
}
/// Window, in seconds, over which a device's IP changes are counted.
pub const IP_CHANGE_DUR: u64 = 180;
/// Most devices tracked in `IP_CHANGES`; past it, expired windows are
/// dropped and, if still full, new devices are not tracked.
pub const IP_CHANGES_MAX: usize = 20_000;
/// `IP_CHANGES` entries older than this many seconds are dropped.
pub const IP_CHANGE_DUR_X2: u64 = IP_CHANGE_DUR * 2;
/// One day in seconds: the window for distinct IDs per source IP.
pub const DAY_SECONDS: u64 = 3600 * 24;
/// Window, in seconds, for the per-IP registration counter in `IP_BLOCKER`.
pub const IP_BLOCK_DUR: u64 = 60;

/// The `info` JSON column of a peer row: what the device reported about
/// itself. Every field defaults, so rows written by older builds stay readable.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(crate) struct PeerInfo {
    #[serde(default)]
    pub(crate) ip: String,
    // LOCAL FORK: reported by the client on RegisterPk so the device list can show
    // something recognisable instead of a nine-digit id. `serde(default)` keeps rows
    // written before this field existed readable -- they simply come back empty.
    #[serde(default)]
    pub(crate) hostname: String,
    #[serde(default)]
    pub(crate) platform: String,
    // legacy 1.9.3: the name the device set for itself, from the signed /api/sysinfo
    // (`qrd_name`). Kept apart from `hostname`, which stays the real machine name
    // for diagnosis, and declared here for the same reason as the fields below.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) name: String,
    // LOCAL FORK (legacy 1.6.0): reported through /api/sysinfo, used by remote wake.
    // Declared here, not just written into the JSON, because update_pk rewrites
    // `info` from this struct and would otherwise drop them on every IP change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) nics: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) nics_at: i64,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub(crate) wol_hint: serde_json::Value,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub(crate) caps: serde_json::Value,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// A registered device as held in memory: its last address and registration
/// time, ids, public key and reported info.
pub(crate) struct Peer {
    pub(crate) socket_addr: SocketAddr,
    pub(crate) last_reg_time: Instant,
    pub(crate) guid: Vec<u8>,
    pub(crate) uuid: Bytes,
    pub(crate) pk: Bytes,
    // pub(crate) user: Option<Vec<u8>>,
    pub(crate) info: PeerInfo,
    // pub(crate) disabled: bool,
    pub(crate) reg_pk: (u32, Instant), // how often register_pk
    /// Doc 72 §3.3: a write of this device was given up on and may have succeeded since, so
    /// its row is read again before the next registration is judged by what is here.
    ///
    /// 设计 72 §3.3：这台设备有一次写库没等到结果，之后可能又成功了；下次登记要先重读它的记录，
    /// 不能直接按这里的内容判断。
    pub(crate) unsure: bool,
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            socket_addr: "0.0.0.0:0".parse().unwrap(),
            last_reg_time: get_expired_time(),
            guid: Vec::new(),
            uuid: Bytes::new(),
            pk: Bytes::new(),
            info: Default::default(),
            // user: None,
            // disabled: false,
            reg_pk: (0, get_expired_time()),
            unsure: false,
        }
    }
}

/// Doc 72 §3.3: how long one database access may keep the signalling loop.
const LOOP_DB_WAIT: Duration = Duration::from_secs(1);
/// After such a wait ran out, further ones fail at once for this long.
const LOOP_DB_PAUSE: Duration = Duration::from_secs(10);

/// Who waits for the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// The signalling loop: nothing else is served meanwhile, so at most `LOOP_DB_WAIT`, and
    /// not at all for `LOOP_DB_PAUSE` after a wait ran out.
    Loop,
    /// A task of its own (a TCP or WebSocket connection, an API request).
    Task,
}

/// How [`PeerMap::update_pk`] stores a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Store {
    /// As it always did (`QRD_REG_PROOF=record`).
    Plain,
    /// The same, but only over the key it was judged by: with `change`, one released or rotated
    /// meanwhile must not be undone.
    IfSame,
    /// The old key signed for the new one: the account binding stays (doc 72 §6.3).
    Rotate,
}

impl Peer {
    /// Takes over what the database says; the live address and times stay.
    fn set_row(&mut self, v: database::Peer) {
        self.guid = v.guid;
        self.uuid = v.uuid.into();
        self.pk = v.pk.into();
        self.info = serde_json::from_str::<PeerInfo>(&v.info).unwrap_or_default();
    }
}

/// The database's part of [`PeerMap::update_pk`]: the new row of `guid` when that is empty (its
/// guid is returned), else the device's new key and info, with the alarm of a key change. Runs to
/// its end even if nobody waits for it any longer.
///
/// [`PeerMap::update_pk`] 的写库部分：`guid` 为空时新建记录并返回其 guid，否则更新密钥和信息，换了密钥
/// 就记告警。即使已经没人等它，也会做完。
async fn store_pk(
    db: &database::Database,
    rows: &AtomicI64,
    id: &str,
    uuid: &[u8],
    pk: &[u8],
    old_pk: &[u8],
    guid: Vec<u8>,
    info: String,
    addr: SocketAddr,
    how: Store,
) -> ResultType<Option<Vec<u8>>> {
    if guid.is_empty() {
        let g = db.insert_peer(id, uuid, pk, &info).await?;
        // Doc 48 T2: counted only once the row exists, for the
        // `QRD_MAX_PEERS` ceiling (doc 49 R-8: not on a failed insert).
        rows.fetch_add(1, Ordering::Relaxed);
        return Ok(Some(g));
    }
    if how == Store::Rotate {
        db.rotate_pk(&guid, id, old_pk, pk, &info).await?;
        log::warn!(
            "{}: public key replaced from {addr}, signed for by the old one; account binding kept",
            crate::qrd::log_safe(id, 64)
        );
        crate::qrd::device_key_rotated(db, id, &guid, addr.ip()).await;
        return Ok(None);
    }
    // A changed key on an existing row: the uuid is the only secret a
    // key replacement needs, so the new key must not inherit the
    // account binding (it would inherit same-account access). The
    // new key and the unbinding are one transaction; if it fails the
    // registration is refused and nothing changes.
    let key_changed = !old_pk.is_empty() && old_pk != pk;
    let unbound = db
        .update_pk_after_check(
            &guid,
            id,
            pk,
            &info,
            key_changed,
            (how == Store::IfSame && !old_pk.is_empty()).then_some(old_pk),
        )
        .await?;
    log::info!("pk updated instead of insert");
    if let Some(user) = unbound {
        log::warn!(
            "{}: public key replaced from {addr}; account binding removed",
            crate::qrd::log_safe(id, 64)
        );
        crate::qrd::device_key_changed(db, id, user, &info, addr.ip()).await;
    }
    Ok(None)
}

/// A shared, lockable [`Peer`].
pub(crate) type LockPeer = Arc<RwLock<Peer>>;

/// `DB_URL`, default `./db_v2.sqlite3` in the working directory.
pub(crate) fn db_url() -> String {
    get_arg_opt("DB_URL").unwrap_or_else(|| {
        let mut db = "db_v2.sqlite3".to_owned();
        #[cfg(all(windows, not(debug_assertions)))]
        {
            if let Some(path) = hbb_common::config::Config::icon_path().parent() {
                db = format!("{}\\{}", path.to_str().unwrap_or("."), db);
            }
        }
        #[cfg(not(windows))]
        {
            db = format!("./{db}");
        }
        db
    })
}

/// LOCAL FORK (legacy 1.8.0): may the service create a missing database?
///
/// Only on a first start -- the data directory shows no sign of earlier use (no
/// `id_ed25519` before this process started, no WAL/SHM files, no releases) --
/// or when asked explicitly with `--init` / `QRD_DB_INIT=Y`. Otherwise a missing
/// database is an error: silently starting on a new, empty one (wrong working
/// directory, a lost mount) would drop every binding and mint a new admin.
pub(crate) fn db_open_mode(key_file_existed: bool) -> database::OpenMode {
    let explicit =
        std::env::args().any(|a| a == "--init") || get_arg("QRD_DB_INIT").eq_ignore_ascii_case("y");
    let file = database::db_file_path(&db_url());
    let side = |ext: &str| {
        let mut p = file.clone().into_os_string();
        p.push(ext);
        std::path::PathBuf::from(p).exists()
    };
    let used = key_file_existed
        || side("-wal")
        || side("-shm")
        || crate::qrd_update::release_dir().exists();
    if explicit || file.exists() || !used {
        database::OpenMode::Create
    } else {
        database::OpenMode::Existing
    }
}

/// The peer cache: devices seen since start-up, backed by the database
/// (loaded on demand, written through on changes).
#[derive(Clone)]
pub(crate) struct PeerMap {
    map: Arc<RwLock<HashMap<String, LockPeer>>>,
    pub(crate) db: database::Database,
    /// Doc 48 H-1: rows in `peer`: counted at start-up and after each purge,
    /// plus one per row `update_pk` inserts. Read against `QRD_MAX_PEERS`.
    rows: Arc<AtomicI64>,
    /// Doc 49 R-7: IDs in the table at start-up that the ID rule refuses.
    legacy_ids: Arc<HashSet<String>>,
    /// Doc 72 §1: who has proved its key.
    pub(crate) proofs: Arc<crate::regproof::RegProof>,
    /// Doc 72 §3.3: until when the signalling loop does without the database.
    paused: Arc<std::sync::Mutex<Option<Instant>>>,
}

/// Doc 48 H-1 / doc 49 R-2: the rows `purge_unused` deletes (`?1`: the age
/// modifier). The select and the delete use this same text.
const PURGE_COND: &str = "user is null and status is null and coalesce(note, '') = ''
    and created_at < datetime('now', ?1)
    and id not in (select device_id from qrd_update_status)
    and id not in (select device_id from qrd_device_group)
    and id not in (select device_id from qrd_device_pin)";
/// Doc 49 R-2: rows judged and deleted per hold of the map's write lock.
const PURGE_BATCH: usize = 2000;

impl PeerMap {
    /// A peer map over an already opened database (tests).
    #[cfg(test)]
    pub(crate) fn from_db(db: database::Database) -> Self {
        Self {
            map: Default::default(),
            db,
            rows: Default::default(),
            legacy_ids: Default::default(),
            proofs: Default::default(),
            paused: Default::default(),
        }
    }

    /// Opens the database at `db_url()` (creating it only if `mode` allows) with
    /// an empty in-memory map.
    pub(crate) async fn new(mode: database::OpenMode) -> ResultType<Self> {
        let db = db_url();
        log::info!("DB_URL={}", db);
        let file = database::db_file_path(&db);
        if mode == database::OpenMode::Existing && !file.exists() {
            hbb_common::bail!(
                "there is no database {}, but this data directory has been in use (it has \
                 id_ed25519, releases/ or a -wal or -shm file). If there was a database, do not \
                 start with a new one, which has no accounts, devices or settings: check that the \
                 disk is mounted, the working directory and DB_URL, or restore a backup. Only if \
                 there never was one, as after a first installation that was interrupted, start \
                 the service once with --init or QRD_DB_INIT=Y, and then take that out again",
                file.display()
            );
        }
        let pm = Self {
            map: Default::default(),
            db: database::Database::open(&db, mode).await?,
            rows: Default::default(),
            legacy_ids: Default::default(),
            proofs: Default::default(),
            paused: Default::default(),
        };
        let n = pm.recount().await?;
        log::info!("{n} devices in the database");
        // They only inform (doc 72 §1.4): a device is served without its record.
        // With `change` they decide who may replace a key (§6.3): unread, all count as proven.
        let mode = crate::switches::reg_proof();
        pm.proofs
            .set_change(mode == crate::switches::RegProofMode::Change);
        match pm.proofs.load(&pm.db).await {
            Ok(n) => log::info!(
                "{n} devices have proved their key (QRD_REG_PROOF={})",
                mode.as_str()
            ),
            Err(e) => {
                log::error!("reading the registration proofs failed: {e}");
                pm.proofs.set_unreadable();
            }
        }
        if let Err(e) = pm.proofs.rekey.load(&pm.db).await {
            log::error!("reading the requests for new device keys failed: {e}");
        }
        let legacy = pm.load_legacy_ids().await?;
        if !legacy.is_empty() {
            log::warn!(
                "{} stored device IDs do not follow the ID rule; they may still register",
                legacy.len()
            );
        }
        Ok(Self {
            legacy_ids: Arc::new(legacy),
            ..pm
        })
    }

    /// Doc 49 R-7: stored IDs the ID rule refuses (read once, at start-up:
    /// never per datagram, so made-up IDs cannot turn into database reads).
    pub(crate) async fn load_legacy_ids(&self) -> ResultType<HashSet<String>> {
        let mut c = self.db.conn().await?;
        let ids: Vec<String> = sqlx::query_scalar("select id from peer")
            .fetch_all(c.deref_mut())
            .await?;
        Ok(ids
            .into_iter()
            .filter(|id| !crate::rendezvous_server::registrable_id(id))
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn with_legacy_ids(self, ids: HashSet<String>) -> Self {
        Self {
            legacy_ids: Arc::new(ids),
            ..self
        }
    }

    /// Doc 48 H-1: rows in the device table, as last counted.
    pub(crate) fn rows(&self) -> i64 {
        self.rows.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_rows_for_test(&self, n: i64) {
        self.rows.store(n, Ordering::Relaxed);
    }

    /// Doc 48 H-1: counts the device table again (rows can also come from a
    /// cluster mirror or go with a purge).
    pub(crate) async fn recount(&self) -> ResultType<i64> {
        let mut c = self.db.conn().await?;
        let n: i64 = sqlx::query_scalar("select count(*) from peer")
            .fetch_one(c.deref_mut())
            .await?;
        self.rows.store(n, Ordering::Relaxed);
        Ok(n)
    }

    /// Doc 48 H-1: deletes device rows nobody ever used, older than
    /// `min_age_hours`, and recounts. Such a row has no account, no note or
    /// state set in the console, no group or pin, no trace of an API call
    /// (`qrd_update_status`: every QRDesk client's signed heartbeat writes it
    /// through `verify_device`), and is not online now. That is what a spoofed
    /// RegisterPk leaves behind. A real device caught by it (one that never
    /// reached the API, so nobody could have bound or named it) registers
    /// again under the same ID next time it comes online.
    ///
    /// Doc 49 R-2: each batch of `PURGE_BATCH` is judged and deleted under
    /// the map's write lock, so a device cannot come online between the check
    /// and the delete (a registration needs that lock to find its entry, and
    /// one in progress holds a clone, which keeps it). The delete checks every
    /// condition again, and only rows really deleted leave memory.
    ///
    /// Doc 72 §3.3: the lock is taken only once the database's write lock is
    /// held, never while waiting for the database: the signalling loop needs
    /// it for every heartbeat. Nothing waits for the database while holding
    /// it, so this order cannot deadlock.
    ///
    /// 清理从没被用过的设备记录（多半是伪造注册留下的）。
    /// 判断和删除在同一把写锁内完成，设备不可能在两者之间上线；凡是有账号、备注、
    /// 分组或 API 痕迹的都不删。误删的真设备下次上线会用原 ID 重新注册。
    /// 先拿到数据库写锁再锁内存表：信令循环每次心跳都要用内存表，不能让它跟着等数据库。
    pub(crate) async fn purge_unused(
        &self,
        min_age_hours: i64,
        online_within: std::time::Duration,
    ) -> ResultType<usize> {
        let age = format!("-{min_age_hours} hours");
        let ids: Vec<String> = {
            let mut c = self.db.conn().await?;
            sqlx::query_scalar(&format!(
                "select id from peer where {PURGE_COND} limit 20000"
            ))
            .bind(&age)
            .fetch_all(c.deref_mut())
            .await?
        };
        let mut total = 0;
        for chunk in ids.chunks(PURGE_BATCH) {
            let (chunk, map, age) = (chunk.to_vec(), self.map.clone(), age.clone());
            let deleted: Vec<String> = self
                .db
                .with_conn_detached(move |mut c| async move {
                    sqlx::query("begin immediate")
                        .execute(c.deref_mut())
                        .await?;
                    let mut map = map.write().await;
                    let del = chunk.iter().filter(|id| match map.get(*id) {
                        None => true,
                        Some(p) => {
                            Arc::strong_count(p) == 1
                                && p.try_read()
                                    .map(|r| r.last_reg_time.elapsed() >= online_within)
                                    .unwrap_or(false)
                        }
                    });
                    let mut deleted = Vec::new();
                    let r = async {
                        for id in del {
                            let n = sqlx::query(&format!(
                                "delete from peer where {PURGE_COND} and id = ?2"
                            ))
                            .bind(&age)
                            .bind(id)
                            .execute(c.deref_mut())
                            .await?
                            .rows_affected();
                            if n > 0 {
                                for t in
                                    ["qrd_device_owner", "qrd_device_proof", "qrd_rekey_pending"]
                                {
                                    sqlx::query(&format!("delete from {t} where device_id = ?"))
                                        .bind(id)
                                        .execute(c.deref_mut())
                                        .await?;
                                }
                                deleted.push(id.clone());
                            }
                        }
                        Ok::<_, hbb_common::anyhow::Error>(())
                    }
                    .await;
                    let end = if r.is_ok() { "commit" } else { "rollback" };
                    sqlx::query(end).execute(c.deref_mut()).await?;
                    r?;
                    for id in &deleted {
                        map.remove(id);
                    }
                    Ok(deleted)
                })
                .await?;
            self.proofs.forget(&deleted);
            total += deleted.len();
        }
        self.recount().await?;
        Ok(total)
    }

    /// Doc 49 R-4: writes back when each device in memory last registered,
    /// as eviction does, for a server about to stop (its memory goes with it).
    pub(crate) async fn flush_last_seen(&self) -> ResultType<usize> {
        let seen: Vec<(String, u64)> = {
            let map = self.map.read().await;
            map.iter()
                .filter_map(|(id, p)| {
                    let r = p.try_read().ok()?;
                    (r.socket_addr.port() != 0)
                        .then(|| (id.clone(), r.last_reg_time.elapsed().as_secs()))
                })
                .collect()
        };
        let n = seen.len();
        if n > 0 {
            crate::qrd_update::note_last_seen(&self.db, seen).await?;
        }
        crate::rekey::stopped_cleanly(&self.db).await?;
        Ok(n)
    }

    /// Doc 49 R-7: whether device `id` may register: it follows the ID rule
    /// (`registrable_id`), or it was already in the table when this process
    /// started (an older server only checked the length; such a device must
    /// keep its ID, not be pushed to a new random one).
    ///
    /// 符合 ID 规则，或本进程启动时库里已有的旧 ID 才能注册；旧设备要保住原来的 ID，
    /// 不能被改成新的随机 ID。
    pub(crate) fn may_register(&self, id: &str) -> bool {
        crate::rendezvous_server::registrable_id(id) || self.legacy_ids.contains(id)
    }

    /// Records a (re)registration of device `id`: new address, uuid, public key
    /// and IP, plus hostname/platform when the client sent them; inserts the row
    /// if the device has none yet. A changed key on an existing row drops the
    /// account binding (`key_changed`). Returns the RegisterPk result code.
    ///
    /// Doc 72 §3.3: the write runs in a task of its own. When `caller` is the
    /// signalling loop and it takes too long, the answer is `SERVER_ERROR` while
    /// the write may still succeed; the entry is then marked `unsure`.
    ///
    /// 已有设备换了公钥就解除账号绑定：可能是重装，也可能是别人冒用这个 ID，
    /// 不能让新密钥继承免密资格。
    /// 写库在单独的任务里做。信令循环等得太久时回 `SERVER_ERROR`，而写库之后仍可能成功，所以把内存
    /// 里的条目标为 `unsure`。
    #[inline]
    pub(crate) async fn update_pk(
        &mut self,
        id: String,
        peer: LockPeer,
        addr: SocketAddr,
        uuid: Bytes,
        pk: Bytes,
        ip: String,
        hostname: String,
        platform: String,
        caller: Caller,
        how: Store,
    ) -> register_pk_response::Result {
        // The uuid is the only secret a pk replacement needs: never at
        // info level, and only a hash prefix at debug.
        // Doc 49 R-7: an ID kept from an older server may hold any character.
        log::info!("update_pk {} {:?}", crate::qrd::log_safe(&id, 64), addr);
        log::debug!(
            "update_pk {} uuid#{} pk {:?}",
            crate::qrd::log_safe(&id, 64),
            uuid_hint(&uuid),
            pk
        );
        // The database first; memory only once it took the change, so a failed
        // write leaves the old key in force everywhere.
        let (info_str, guid, old_pk) = {
            let r = peer.read().await;
            let mut info = r.info.clone();
            info.ip = ip.clone();
            // Only overwrite when the client actually sent something, so a client
            // that predates these fields does not blank out what we already know.
            if !hostname.is_empty() {
                info.hostname = hostname.clone();
            }
            if !platform.is_empty() {
                info.platform = platform.clone();
            }
            (
                serde_json::to_string(&info).unwrap_or_default(),
                r.guid.clone(),
                r.pk.clone(),
            )
        };
        if caller == Caller::Loop && self.paused() {
            return register_pk_response::Result::SERVER_ERROR;
        }
        let (tx, rx) = oneshot::channel();
        {
            let (db, rows, entry) = (self.db.clone(), self.rows.clone(), peer.clone());
            let (id, uuid, pk) = (id.clone(), uuid.clone(), pk.clone());
            tokio::spawn(async move {
                let r = store_pk(
                    &db, &rows, &id, &uuid, &pk, &old_pk, guid, info_str, addr, how,
                )
                .await;
                if tx.send(r).is_err() {
                    // Nobody took the result; whoever reads the entry next looks at the row.
                    entry.write().await.unsure = true;
                }
            });
        }
        let done = match caller {
            Caller::Task => rx.await,
            Caller::Loop => match timeout(LOOP_DB_WAIT, rx).await {
                Ok(r) => r,
                Err(_) => {
                    peer.write().await.unsure = true;
                    self.pause();
                    return register_pk_response::Result::SERVER_ERROR;
                }
            },
        };
        let new_guid = match done {
            Ok(Ok(g)) => g,
            Ok(Err(err)) => {
                if how != Store::Plain {
                    // Perhaps the key here is not the stored one any more: read it again.
                    peer.write().await.unsure = true;
                }
                log::error!("storing a device's key failed: {err}");
                return register_pk_response::Result::SERVER_ERROR;
            }
            Err(_) => {
                log::error!("the task storing a device's key ended early");
                peer.write().await.unsure = true;
                return register_pk_response::Result::SERVER_ERROR;
            }
        };
        {
            let mut w = peer.write().await;
            w.socket_addr = addr;
            w.uuid = uuid;
            w.pk = pk;
            w.last_reg_time = Instant::now();
            w.info.ip = ip;
            if !hostname.is_empty() {
                w.info.hostname = hostname;
            }
            if !platform.is_empty() {
                w.info.platform = platform;
            }
            if let Some(g) = new_guid {
                w.guid = g;
            }
        }
        register_pk_response::Result::OK
    }

    /// Whether a wait of the signalling loop for the database ran out lately.
    fn paused(&self) -> bool {
        let p = *self.paused.lock().unwrap_or_else(|e| e.into_inner());
        p.map_or(false, |until| Instant::now() < until)
    }

    fn pause(&self) {
        log::warn!(
            "the database did not answer the signalling loop within {LOOP_DB_WAIT:?}; it does \
             without for {LOOP_DB_PAUSE:?}"
        );
        *self.paused.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + LOOP_DB_PAUSE);
    }

    /// The row of `id`, waiting as `caller` may. The query runs in a task of its own, so that
    /// giving up on it leaves no half-finished query on a pooled connection.
    async fn read_row(&self, id: &str, caller: Caller) -> ResultType<Option<database::Peer>> {
        if caller == Caller::Task {
            return self.db.get_peer(id).await;
        }
        if self.paused() {
            return Err(database::DbBusy.into());
        }
        let (db, id) = (self.db.clone(), id.to_owned());
        match timeout(
            LOOP_DB_WAIT,
            tokio::spawn(async move { db.get_peer(&id).await }),
        )
        .await
        {
            Ok(r) => r?,
            Err(_) => {
                self.pause();
                Err(database::DbBusy.into())
            }
        }
    }

    /// LOCAL FORK (legacy 1.6.0): store what /api/sysinfo reported, in memory and in the
    /// table. Loads the peer first so an entry not yet in memory is not created
    /// empty (which would lose its pk/uuid).
    pub(crate) async fn set_qrd_info(
        &self,
        id: &str,
        nics: Vec<serde_json::Value>,
        at: i64,
        wol_hint: serde_json::Value,
        caps: serde_json::Value,
        // legacy 1.9.3: `None` = the client did not send the field (older than 110);
        // leave whatever is stored. `Some("")` = the user cleared it.
        name: Option<String>,
    ) -> ResultType<()> {
        let Some(peer) = self.get(id).await else {
            return Ok(());
        };
        let info = {
            let mut w = peer.write().await;
            if let Some(name) = name {
                w.info.name = name;
            }
            w.info.nics = nics;
            w.info.nics_at = at;
            w.info.wol_hint = wol_hint;
            w.info.caps = caps;
            serde_json::to_string(&w.info).unwrap_or_default()
        };
        self.db.set_peer_info(id, &info).await
    }

    /// Device `id` from memory, else loaded from the database into memory;
    /// `None` if it has no row or the database does not answer.
    #[inline]
    pub(crate) async fn get(&self, id: &str) -> Option<LockPeer> {
        self.get_as(id, Caller::Task).await
    }

    /// [`Self::get`] for `caller`. An entry that is `unsure` is better than none here.
    pub(crate) async fn get_as(&self, id: &str, caller: Caller) -> Option<LockPeer> {
        match self.find(id, caller).await {
            Ok(p) => p,
            Err(_) => self.get_in_memory(id).await,
        }
    }

    /// Device `id` from memory or the database, for a registration: `Ok(None)` only when it
    /// surely has no row, an error when that cannot be told. An `unsure` entry is first made to
    /// match its row (doc 72 §3.3); its live address stays.
    ///
    /// 登记时用：从内存或数据库取设备 `id`。只有确定没有记录才返回 `Ok(None)`，查不出来就是错误。
    /// `unsure` 的条目先按数据库里的记录改正（设计 72 §3.3），当前地址保留。
    pub(crate) async fn find(&self, id: &str, caller: Caller) -> ResultType<Option<LockPeer>> {
        let Some(p) = self.get_in_memory(id).await else {
            let Some(v) = self.read_row(id, caller).await? else {
                return Ok(None);
            };
            let mut peer = Peer::default();
            peer.set_row(v);
            let peer = Arc::new(RwLock::new(peer));
            let mut map = self.map.write().await;
            return Ok(Some(map.entry(id.to_owned()).or_insert(peer).clone()));
        };
        if p.read().await.unsure {
            // Cleared before reading: a write that ends meanwhile sets it again.
            p.write().await.unsure = false;
            match self.read_row(id, caller).await {
                Ok(Some(v)) => p.write().await.set_row(v),
                Ok(None) => p.write().await.set_row(database::Peer::default()),
                Err(e) => {
                    p.write().await.unsure = true;
                    return Err(e);
                }
            }
        }
        Ok(Some(p))
    }

    /// S6b (doc 29 cluster audit F14): the cluster mirror rewrote the rows
    /// of `ids` (`None`: every device in memory, after a snapshot). Entries
    /// held in memory take the row's guid, uuid, key and stored info; the
    /// live address and registration time stay. An entry whose row is gone
    /// loses its guid and key, so the device's next registration is asked for
    /// its key again (`request_pk`) and re-creates the row. Without this a
    /// guid replaced by the mirror made the next key update miss its row.
    pub(crate) async fn reload_from_db(&self, ids: Option<&[String]>) {
        let held: Vec<(String, LockPeer)> = {
            let map = self.map.read().await;
            match ids {
                Some(ids) => ids
                    .iter()
                    .filter_map(|id| map.get(id).map(|p| (id.clone(), p.clone())))
                    .collect(),
                None => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            }
        };
        for (id, p) in held {
            let row = match self.db.get_peer(&id).await {
                Ok(r) => r,
                Err(e) => {
                    log::warn!("cluster: cannot reload device {id}: {e}");
                    continue;
                }
            };
            let mut w = p.write().await;
            match row {
                Some(v) => {
                    w.guid = v.guid;
                    w.uuid = v.uuid.into();
                    w.pk = v.pk.into();
                    let ip = std::mem::take(&mut w.info.ip);
                    w.info = serde_json::from_str::<PeerInfo>(&v.info).unwrap_or_default();
                    if !ip.is_empty() {
                        w.info.ip = ip;
                    }
                }
                None => {
                    w.guid = Vec::new();
                    w.uuid = Bytes::new();
                    w.pk = Bytes::new();
                }
            }
        }
    }

    /// The key of `id` was released to another machine (doc 72 §6.4): the entry in memory takes the
    /// new row, and the device counts as not there until that machine registers. A route the old
    /// machine had is not used any more.
    ///
    /// `id` 的密钥已放行给另一台机器（设计 72 §6.4）：内存里的条目换成新记录，在那台机器登记之前算不
    /// 在线；旧机器原来的路由不再使用。
    pub(crate) async fn rekeyed(&self, id: &str) {
        self.proofs.rekey.cut(id);
        let Some(p) = self.get_in_memory(id).await else {
            return;
        };
        let row = self.db.get_peer(id).await;
        let mut w = p.write().await;
        let none = Peer::default();
        (w.socket_addr, w.last_reg_time) = (none.socket_addr, none.last_reg_time);
        match row {
            Ok(v) => {
                w.set_row(v.unwrap_or_default());
                w.unsure = false;
            }
            Err(e) => {
                log::warn!("reading a released device again failed: {e}");
                w.unsure = true;
            }
        }
    }

    /// Device `id` as `get` finds it, else [`Self::fresh`].
    #[cfg(test)]
    pub(crate) async fn get_or(&self, id: &str) -> LockPeer {
        if let Some(p) = self.get(id).await {
            return p;
        }
        self.fresh(id).await
    }

    /// The entry of `id`, which has no row: a new, empty one unless there is one by now.
    #[inline]
    pub(crate) async fn fresh(&self, id: &str) -> LockPeer {
        let mut w = self.map.write().await;
        if let Some(p) = w.get(id) {
            return p.clone();
        }
        let tmp = LockPeer::default();
        w.insert(id.to_owned(), tmp.clone());
        tmp
    }

    /// Doc 46 S-01: drops in-memory entries that have not registered for
    /// `idle` and that nothing else holds right now, returning how many. Their
    /// rows stay in the database and `get` loads them again; what is lost is
    /// only live state (address, last registration), which a device that has
    /// been silent this long no longer has; the roster then shows the "last
    /// seen" stored by the API (`qrd_update::device_seen_ms`). Entries made by `get_or` for IDs
    /// that never got a row go for good, so made-up IDs do not pile up.
    pub(crate) async fn evict_idle(&self, idle: std::time::Duration) -> usize {
        // Doc 48 N-1: (ID, seconds since it last registered) of the evicted
        // entries that really registered, written back below as their "last
        // seen": the stored times only change when what a device reports does.
        let mut seen: Vec<(String, u64)> = Vec::new();
        let n = {
            let mut map = self.map.write().await;
            let before = map.len();
            map.retain(|id, p| {
                // Someone holds a clone (a registration in progress may write to
                // it after this): keep it, so that write is not lost.
                if Arc::strong_count(p) > 1 {
                    return true;
                }
                match p.try_read() {
                    Ok(r) if r.last_reg_time.elapsed() >= idle => {
                        if r.socket_addr.port() != 0 {
                            seen.push((id.clone(), r.last_reg_time.elapsed().as_secs()));
                        }
                        false
                    }
                    _ => true,
                }
            });
            before - map.len()
        };
        if !seen.is_empty() {
            if let Err(e) = crate::qrd_update::note_last_seen(&self.db, seen).await {
                log::warn!("writing back last-seen times failed: {e}");
            }
        }
        n
    }

    /// Device `id` only if it is already in memory; never touches the database.
    #[inline]
    pub(crate) async fn get_in_memory(&self, id: &str) -> Option<LockPeer> {
        self.map.read().await.get(id).cloned()
    }

    /// Devices that registered within `reg_timeout_ms`.
    pub(crate) async fn count_online(&self, reg_timeout_ms: i64) -> usize {
        let all: Vec<LockPeer> = self.map.read().await.values().cloned().collect();
        let mut n = 0;
        for p in all {
            let last = p.read().await.last_reg_time;
            n += usize::from((last.elapsed().as_millis() as i64) < reg_timeout_ms);
        }
        n
    }

    /// Devices whose last registration came from `net`, those of the last day or so included
    /// that are offline now.
    pub(crate) async fn count_registered_from(&self, net: &ipnetwork::IpNetwork) -> usize {
        let all: Vec<LockPeer> = self.map.read().await.values().cloned().collect();
        let mut n = 0;
        for p in all {
            let at = p.read().await.socket_addr;
            let ip = crate::switches::canonical_ip(at.ip());
            n += usize::from(at.port() != 0 && net.contains(ip));
        }
        n
    }

    /// Same as `list_briefs`, restricted to one account's devices.
    pub(crate) async fn list_briefs_of_user(
        &self,
        user_guid: &[u8],
        exclude: &str,
        limit: i64,
        reg_timeout_ms: i64,
    ) -> Vec<PeerBrief> {
        let rows = match self.db.list_peers_of_user(user_guid, limit).await {
            Ok(v) => v,
            Err(err) => {
                log::error!("db.list_peers_of_user failed: {}", err);
                return Vec::new();
            }
        };
        self.briefs_from_rows(rows, exclude, reg_timeout_ms).await
    }

    /// LOCAL FORK: roster for the device list.
    ///
    /// Persisted rows are the source of truth for *which* devices exist; the
    /// in-memory map supplies liveness (`last_reg_time`) and the current address,
    /// which the table does not track. `exclude` drops the caller's own machine.
    ///
    /// `reg_timeout_ms` is the same freshness window the online check uses, passed
    /// in so the policy stays defined in one place (rendezvous_server.rs).
    /// At most `limit` rows.
    pub(crate) async fn list_briefs(
        &self,
        exclude: &str,
        limit: i64,
        reg_timeout_ms: i64,
    ) -> Vec<PeerBrief> {
        let rows = match self.db.list_peers(limit).await {
            Ok(v) => v,
            Err(err) => {
                log::error!("db.list_peers failed: {}", err);
                return Vec::new();
            }
        };
        self.briefs_from_rows(rows, exclude, reg_timeout_ms).await
    }

    /// Shared by both list paths: the table says which devices exist, the
    /// in-memory map supplies liveness and the current address.
    async fn briefs_from_rows(
        &self,
        rows: Vec<database::Peer>,
        exclude: &str,
        reg_timeout_ms: i64,
    ) -> Vec<PeerBrief> {
        // Only the entries for these rows, not a clone of the whole map
        // (29b C8): the lock is held for one lookup per row.
        let mem: HashMap<String, LockPeer> = {
            let map = self.map.read().await;
            rows.iter()
                .filter_map(|r| map.get(&r.id).map(|p| (r.id.clone(), p.clone())))
                .collect()
        };
        let builds = crate::qrd_update::device_builds(&self.db).await;
        let seen = crate::qrd_update::device_seen_ms(&self.db).await;
        // First pass: liveness, stored info and parsed NICs of every row
        // (each row's NICs are parsed once).
        let mut live = Vec::with_capacity(rows.len());
        for row in rows {
            let stored: PeerInfo = serde_json::from_str(&row.info).unwrap_or_default();
            let (online, last_reg_ms, ip) = match mem.get(&row.id) {
                Some(p) => {
                    let p = p.read().await;
                    let ip = if p.info.ip.is_empty() {
                        stored.ip.clone()
                    } else {
                        p.info.ip.clone()
                    };
                    if p.socket_addr.port() == 0 {
                        // Loaded from the table (by a lookup, or again after
                        // evict_idle) but not registered since: its stamp is a
                        // placeholder, not a sighting (same rule as qrd::last_reg).
                        (false, -1, ip)
                    } else {
                        let elapsed = p.last_reg_time.elapsed().as_millis() as i64;
                        (elapsed < reg_timeout_ms, elapsed, ip)
                    }
                }
                // Never seen since startup: known to exist, but not online.
                None => (false, -1, stored.ip.clone()),
            };
            // Not registered since start (or since evict_idle dropped it):
            // when it was last seen by the API, as the console shows it.
            let last_reg_ms = if last_reg_ms < 0 {
                seen.get(&row.id).copied().unwrap_or(-1)
            } else {
                last_reg_ms
            };
            let nics = crate::qrd::parse_nics(&serde_json::Value::Array(stored.nics.clone()));
            live.push((row, stored, nics, online, last_reg_ms, ip));
        }
        // Wake-proxy candidates per account, computed once (29b C8): the
        // online devices of that account. Same rule as POST /api/qrd/wake:
        // proxies are online devices of the target's account that advertise
        // wake_proxy.
        let mut cands_of: HashMap<&[u8], Vec<crate::qrd::Candidate>> = HashMap::new();
        for (r, st, nics, on, _, rip) in live.iter() {
            let (true, Some(user)) = (*on, r.user.as_deref()) else {
                continue;
            };
            cands_of
                .entry(user)
                .or_default()
                .push(crate::qrd::Candidate {
                    id: r.id.clone(),
                    public_ip: rip.clone(),
                    nics: nics.clone(),
                    can_proxy: st
                        .caps
                        .as_array()
                        .map(|a| a.iter().any(|x| x.as_str() == Some("wake_proxy")))
                        .unwrap_or(false),
                });
        }
        let mut out = Vec::with_capacity(live.len());
        for (row, stored, nics, online, last_reg_ms, ip) in live.iter() {
            if row.id == exclude {
                continue;
            }
            let build = builds.get(&row.id).copied().unwrap_or(0);
            // Only offline devices are judged, and candidates are online, so
            // a device is never its own candidate.
            let wakeable = !online
                && !nics.is_empty()
                && row
                    .user
                    .as_deref()
                    .and_then(|u| cands_of.get(u))
                    .map(|cands| !crate::qrd::select_proxies(nics, &stored.ip, cands).is_empty())
                    .unwrap_or(false);
            out.push(PeerBrief {
                id: row.id.clone(),
                online: *online,
                ip: ip.clone(),
                last_reg_ms: *last_reg_ms,
                hostname: stored.hostname.clone(),
                platform: stored.platform.clone(),
                name: stored.name.clone(),
                build,
                macs: brief_macs(&stored.nics),
                subnets: nics
                    .iter()
                    .filter_map(|n| n.ip.map(|ip| format!("{ip}/{}", n.prefix)))
                    .collect(),
                wakeable,
                ..Default::default()
            });
        }
        out
    }
}

/// The MAC strings of the NICs a device reported (`/api/sysinfo`), in the
/// order it gave them; entries without a MAC are skipped.
pub(crate) fn brief_macs(nics: &[serde_json::Value]) -> Vec<String> {
    nics.iter()
        .filter_map(|n| n["mac"].as_str())
        .filter(|m| !m.is_empty())
        .map(|m| m.to_owned())
        .collect()
}

/// A short, non-reversible tag for a device uuid in debug logs: the first
/// 6 hex digits of its sha256. The uuid itself never goes into a log.
pub(crate) fn uuid_hint(uuid: &[u8]) -> String {
    sodiumoxide::crypto::hash::sha256::hash(uuid).0[..3]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod qrd_brief_tests {
    #[test]
    fn brief_macs_keeps_order_and_skips_empty() {
        let nics = vec![
            serde_json::json!({"mac": "aa:bb:cc:dd:ee:01", "name": "en0"}),
            serde_json::json!({"name": "utun0"}),
            serde_json::json!({"mac": ""}),
            serde_json::json!({"mac": "aa:bb:cc:dd:ee:02"}),
        ];
        assert_eq!(
            super::brief_macs(&nics),
            vec![
                "aa:bb:cc:dd:ee:01".to_owned(),
                "aa:bb:cc:dd:ee:02".to_owned()
            ]
        );
    }
}

#[cfg(test)]
mod qrd_wakeable_tests {
    use super::*;

    /// Doc 48 H-1: only rows nobody used, older than the limit and offline,
    /// are purged; the count follows.
    #[tokio::test]
    async fn purge_unused_rows() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = database::Database::open(url.to_str().unwrap(), database::OpenMode::Create)
            .await
            .unwrap();
        crate::qrd::migrate(&db).await.unwrap();
        for id in [
            "junk01", "junk02", "used01", "bound1", "noted1", "group1", "pinned", "fresh1",
            "online",
        ] {
            db.insert_peer(id, b"u", &[1u8; 32], "{}").await.unwrap();
        }
        let mut c = db.conn().await.unwrap();
        for q in [
            "update peer set created_at = datetime('now', '-80 hours') where id != 'fresh1'",
            "insert into qrd_update_status(device_id, seen_at) values('used01', current_timestamp)",
            "update peer set note = 'desk' where id = 'noted1'",
            "insert into qrd_device_group(device_id, group_id, verdict, by_user) values('group1', 'g', 'auto', 'admin')",
            "insert into qrd_device_pin(device_id, by_user) values('pinned', 'admin')",
        ] {
            sqlx::query(q).execute(c.deref_mut()).await.unwrap();
        }
        drop(c);
        let g = db.insert_user("owner", "x", false).await.unwrap();
        db.set_peer_user("bound1", Some(&g)).await.unwrap();
        let pm = PeerMap::from_db(db);
        pm.get_or("online").await.write().await.last_reg_time = Instant::now();
        let secs = std::time::Duration::from_secs(30);
        // An idle entry in memory for a junk row goes with it.
        drop(pm.get("junk02").await);
        assert_eq!(pm.purge_unused(72, secs).await.unwrap(), 2);
        assert_eq!(pm.rows(), 7);
        assert!(pm.get_in_memory("junk02").await.is_none());
        assert!(pm.get_in_memory("online").await.is_some());
        for id in ["junk01", "junk02"] {
            assert!(pm.db.get_peer(id).await.unwrap().is_none(), "{id}");
        }
        for id in [
            "used01", "bound1", "noted1", "group1", "pinned", "fresh1", "online",
        ] {
            assert!(pm.db.get_peer(id).await.unwrap().is_some(), "{id}");
        }
        assert_eq!(pm.purge_unused(72, secs).await.unwrap(), 0);
    }

    /// Doc 48 N-1: an entry that leaves memory leaves its last registration
    /// as the stored "last seen", only forward and only on an existing row.
    #[tokio::test]
    async fn evict_writes_back_last_seen() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = database::Database::open(url.to_str().unwrap(), database::OpenMode::Create)
            .await
            .unwrap();
        crate::qrd_update::migrate(&db).await.unwrap();
        let mut c = db.conn().await.unwrap();
        sqlx::query(
            "insert into qrd_update_status(device_id, seen_at) values('dev001', datetime('now', '-20 days'))",
        )
        .execute(c.deref_mut())
        .await
        .unwrap();
        drop(c);
        let pm = PeerMap::from_db(db);
        let ago = Instant::now() - std::time::Duration::from_secs(7200);
        for id in ["dev001", "madeup"] {
            let p = pm.get_or(id).await;
            let mut w = p.write().await;
            w.socket_addr = "192.0.2.1:5000".parse().unwrap();
            w.last_reg_time = ago;
        }
        assert_eq!(pm.evict_idle(std::time::Duration::from_secs(3600)).await, 2);
        let seen = crate::qrd_update::device_seen_ms(&pm.db).await;
        let ms = seen["dev001"];
        assert!((7_100_000..7_400_000).contains(&ms), "{ms}");
        assert!(!seen.contains_key("madeup"));
    }

    /// Doc 49 R-4/R-8: last-seen write-back only moves forward, works in
    /// batches, and a stopping server writes back what is in memory.
    #[tokio::test]
    async fn last_seen_forward_batched_and_flushed() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = database::Database::open(url.to_str().unwrap(), database::OpenMode::Create)
            .await
            .unwrap();
        crate::qrd_update::migrate(&db).await.unwrap();
        let mut c = db.conn().await.unwrap();
        for q in [
            "with recursive n(i) as (select 0 union all select i + 1 from n where i < 2499)
             insert into qrd_update_status(device_id, seen_at)
             select 'd' || i, datetime('now', '-30 days') from n",
            "insert into qrd_update_status(device_id, seen_at) values('recent', current_timestamp)",
        ] {
            sqlx::query(q).execute(c.deref_mut()).await.unwrap();
        }
        drop(c);
        let mut seen: Vec<(String, u64)> = (0..2500).map(|i| (format!("d{i}"), 3600)).collect();
        seen.push(("recent".into(), 3600));
        crate::qrd_update::note_last_seen(&db, seen).await.unwrap();
        let m = crate::qrd_update::device_seen_ms(&db).await;
        assert!((0..2500).all(|i| (3_500_000..3_800_000).contains(&m[&format!("d{i}")])));
        // Newer than the write-back: left alone.
        assert!(m["recent"] < 60_000);
        // A stopping server writes back what registered; placeholders not.
        let pm = PeerMap::from_db(db);
        {
            let p = pm.get_or("d1").await;
            let mut w = p.write().await;
            w.socket_addr = "192.0.2.1:5000".parse().unwrap();
            w.last_reg_time = Instant::now();
        }
        drop(pm.get_or("d2").await);
        assert_eq!(pm.flush_last_seen().await.unwrap(), 1);
        let m = crate::qrd_update::device_seen_ms(&pm.db).await;
        assert!(m["d1"] < 60_000);
        assert!(m["d2"] > 3_500_000);
    }

    /// Doc 46 S-01: idle entries leave memory (and come back from the
    /// database); live or held ones stay.
    #[tokio::test]
    async fn evict_idle_drops_only_idle_unheld_entries() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = database::Database::open(url.to_str().unwrap(), database::OpenMode::Create)
            .await
            .unwrap();
        db.insert_peer("stored1", b"u", &[1u8; 32], "{}")
            .await
            .unwrap();
        let pm = PeerMap::from_db(db);
        let hour = std::time::Duration::from_secs(3600);
        // Loaded from the row, never registered: idle.
        assert!(pm.get("stored1").await.is_some());
        // Made up, no row: idle too.
        drop(pm.get_or("madeup1").await);
        // Registered just now: live.
        pm.get_or("live01").await.write().await.last_reg_time = Instant::now();
        // Idle but held by someone (a registration in progress).
        let held = pm.get_or("held01").await;
        // Entries start an hour in the past (`get_expired_time`).
        assert_eq!(pm.evict_idle(hour * 2).await, 0);
        assert_eq!(pm.evict_idle(std::time::Duration::from_secs(60)).await, 2);
        assert!(pm.get_in_memory("stored1").await.is_none());
        assert!(pm.get_in_memory("madeup1").await.is_none());
        assert!(pm.get_in_memory("live01").await.is_some());
        assert!(pm.get_in_memory("held01").await.is_some());
        drop(held);
        // The stored device is still there for `get`; the made-up one is gone.
        let p = pm.get("stored1").await.unwrap();
        assert_eq!(p.read().await.pk.len(), 32);
        assert!(pm.get("madeup1").await.is_none());
        // Loaded again by a lookup, not registered: the device list shows no
        // "last seen" for it, not the placeholder stamp of an hour ago.
        let b = pm.list_briefs("", 10, 30_000).await;
        let s = b.iter().find(|b| b.id == "stored1").unwrap();
        assert!(!s.online);
        assert_eq!(s.last_reg_ms, -1);
        // Seen by the API two days ago: that is its "last seen".
        crate::qrd_update::migrate(&pm.db).await.unwrap();
        let mut c = pm.db.conn().await.unwrap();
        sqlx::query(
            "insert into qrd_update_status(device_id, seen_at) values('stored1', datetime('now', '-2 days'))",
        )
        .execute(std::ops::DerefMut::deref_mut(&mut c))
        .await
        .unwrap();
        drop(c);
        let b = pm.list_briefs("", 10, 30_000).await;
        let s = b.iter().find(|b| b.id == "stored1").unwrap();
        let day = 86_400_000;
        assert!(!s.online && (2 * day - 60_000..2 * day + 60_000).contains(&s.last_reg_ms));
    }

    /// 29b C8: wake-proxy candidates are worked out per account once; an
    /// offline device is wakeable only through an online wake_proxy device of
    /// its own account on its LAN, and the map is not cloned whole.
    #[tokio::test]
    async fn wakeable_uses_only_online_proxies_of_the_same_account() {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = database::Database::open(url.to_str().unwrap(), database::OpenMode::Create)
            .await
            .unwrap();
        let ua = db.insert_user("wa", "x", false).await.unwrap();
        let ub = db.insert_user("wb", "x", false).await.unwrap();
        let nic =
            |ip: &str| serde_json::json!({"mac": "aa:bb:cc:dd:ee:01", "ipv4": ip, "prefix": 24});
        let info = |ip: &str, proxy: bool| {
            serde_json::to_string(&PeerInfo {
                ip: "203.0.113.9".into(),
                nics: vec![nic(ip)],
                caps: if proxy {
                    serde_json::json!(["wake_proxy"])
                } else {
                    serde_json::Value::Null
                },
                ..Default::default()
            })
            .unwrap()
        };
        // target (offline, account A), proxy of A (online), proxy of B (online),
        // a second offline device of A, an offline device of B with no proxy.
        for (id, user, inf) in [
            ("t1", &ua, info("10.0.0.5", false)),
            ("pa", &ua, info("10.0.0.6", true)),
            ("pb", &ub, info("10.1.0.6", true)),
            ("t2", &ua, info("10.0.0.7", false)),
            ("t3", &ub, info("10.0.0.8", false)),
        ] {
            db.insert_peer(id, b"u", &[1u8; 32], &inf).await.unwrap();
            db.set_peer_user(id, Some(user)).await.unwrap();
        }
        let pm = PeerMap::from_db(db);
        for id in ["pa", "pb"] {
            let p = pm.get_or(id).await;
            let mut g = p.write().await;
            g.last_reg_time = Instant::now();
            // Registered: it has an address (a stamp alone is a placeholder).
            g.socket_addr = "203.0.113.9:21116".parse().unwrap();
        }
        // pb is behind another public address, so only a shared subnet could
        // make it a proxy.
        pm.get_or("pb").await.write().await.info.ip = "198.51.100.1".into();
        let briefs = pm.list_briefs("", 100, 30_000).await;
        let by = |id: &str| briefs.iter().find(|b| b.id == id).unwrap().clone();
        assert_eq!(briefs.len(), 5);
        assert!(by("pa").online && !by("pa").wakeable);
        assert!(!by("t1").online && by("t1").wakeable);
        assert!(by("t2").wakeable);
        // t3 shares pa's subnet but not its account; pb (its own account) is
        // on another subnet and public address.
        assert!(!by("t3").wakeable);
        assert_eq!(by("t1").subnets, vec!["10.0.0.5/24".to_owned()]);
        // Excluding the caller's own machine.
        let briefs = pm.list_briefs_of_user(&ua, "t1", 100, 30_000).await;
        assert_eq!(briefs.len(), 2);
        assert!(briefs.iter().all(|b| b.id != "t1"));
    }
}
