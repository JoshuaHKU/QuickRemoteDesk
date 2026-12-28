//! New device keys that wait for a release (doc 72 §6.4), only with `QRD_REG_PROOF=change`.
//!
//! A device that has proved its key and comes with another one, not signed for by the old one,
//! keeps its registration; the request is noted here. It ends in one of four ways: the original
//! device proves its key again (the request is void), an administrator releases it, the account
//! the device belonged to releases it from the device itself, or it expires.
//!
//! The signalling loop only touches memory ([`Pending::ask`], [`Pending::void`]); the table is
//! written by a task of its own. A release first waits for what is in memory to be written, so a
//! request the original device has just voided cannot be released any more.
//!
//! 等待放行的新密钥（设计 72 §6.4），只在 `QRD_REG_PROOF=change` 时有。
//!
//! 证明过密钥的设备，换了密钥来登记、又没有旧密钥签名时，原登记不变，请求记在这里。结局有四种：原设备
//! 重新证明了自己的密钥（请求作废）；管理员放行；原来绑定的账号在该设备上自行放行；过期。
//!
//! 信令循环只改内存（[`Pending::ask`]、[`Pending::void`]），写库由单独的任务做。放行之前先等内存里的内容
//! 写完，所以原设备刚刚作废的请求不可能再被放行。

use crate::{
    api,
    database::{self, Database},
    listener::ClientIp,
    peer::PeerMap,
    qrd::{self, QrdState},
};
use axum::{
    extract::{ContentLengthLimit, Extension},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{
    anyhow,
    bytes::Bytes,
    log,
    sodiumoxide::crypto::sign,
    tokio::{self, sync::Notify},
    ResultType,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    ops::DerefMut,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

/// Requests kept ([`room`]). When there is no room a new one is refused; none is pushed out.
///
/// For one device, from strangers: neither its uuid nor its address.
pub const MAX_PER_ID: usize = 8;
/// For one device, from one source, unless the uuid is the device's.
const MAX_PER_ID_SOURCE: usize = 2;
/// For one device, with its uuid; and released for by its account.
const MAX_SPECIAL: usize = 3;
/// From strangers, for all devices, altogether and from one source.
pub const MAX_ALL: i64 = 500;
const MAX_ALL_SOURCE: usize = 50;
/// Of every kind.
const MAX_ROWS: i64 = 2 * MAX_ALL;
/// How long the device is told to come again later, once there was no room.
const NO_ROOM: Duration = Duration::from_secs(600);
/// A request not repeated for this long is gone.
const KEEP_SECS: i64 = 7 * 86_400;
/// How long a release is kept, for a backup server that was away.
const KEEP_OK_SECS: i64 = 90 * 86_400;
/// The original device is asked at most this often.
const ASK_EVERY: Duration = Duration::from_secs(60);
/// At most one alarm per device in this time.
const ALARM_EVERY: Duration = Duration::from_secs(3600);
/// The account may release only a device whose old key was not in use for this long (§6.4).
const UNUSED_SECS: i64 = 86_400;
/// How old the sign-in may be, and how far the device's clock may be off.
pub const SIGNED_IN_SECS: i64 = 600;
const SKEW_SECS: i64 = 300;
/// In `qrd_cluster_meta` while the "last seen" times in the database are complete.
const CLEAN_STOP: &str = "clean_stop";

/// A new key asking for the ID of a device.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    pub id: String,
    pub pk: [u8; 32],
    pub uuid: Bytes,
    pub ip: String,
    pub name: String,
    pub platform: String,
    pub at: i64,
    pub n: i64,
    /// The account of the device signed in where the new key is.
    pub vouched: bool,
}

/// What to do after [`Pending::ask`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked {
    /// Ask the original device now whether it is still there with its key.
    ///
    /// 现在该问一下原设备，看它是不是还在、密钥还在不在。
    pub ask_original: bool,
    /// Whether the request is on record, as far as known.
    pub kept: bool,
}

/// A device that has requests.
#[derive(Default)]
struct Waits {
    /// When the original was last asked.
    asked: Option<Instant>,
    /// The keys in the table.
    keys: HashSet<[u8; 32]>,
}

#[derive(Default)]
struct State {
    /// To be written, by device and key.
    asks: HashMap<(String, [u8; 32]), Ask>,
    /// Devices whose requests are to be deleted, before `asks` are written.
    voids: HashSet<String>,
    /// Every device that may have a request, here or in the table.
    waiting: HashMap<String, Waits>,
    /// Requests there was no room for, and when.
    no_room: HashMap<(String, [u8; 32]), Instant>,
    alarmed: HashMap<String, Instant>,
    /// The key each device had before its last one, since the start.
    before: HashMap<String, Vec<u8>>,
    /// Written, and no alarm raised yet.
    made: Vec<Made>,
    /// Devices whose key was released to another machine: a TCP/WS connection the old one still
    /// has is no route to them. Until a machine with the new key registers.
    cut: HashSet<String>,
}

/// The requests of one server.
pub struct Pending {
    state: Mutex<State>,
    wake: Notify,
    /// Held while the table is written, and during a release.
    writing: tokio::sync::Mutex<()>,
    start: Instant,
    /// The process before this one did not write back when its devices were last there.
    unclean: AtomicBool,
}

impl Default for Pending {
    fn default() -> Self {
        Self {
            state: Default::default(),
            wake: Notify::new(),
            writing: Default::default(),
            start: Instant::now(),
            unclean: Default::default(),
        }
    }
}

impl Pending {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notes a request. Never waits.
    ///
    /// 记下一个请求，从不等待。
    pub fn ask(&self, a: Ask) -> Asked {
        let mut s = self.state();
        let key = (a.id.clone(), a.pk);
        if s.asks.len() as i64 >= MAX_ALL && !s.asks.contains_key(&key) {
            return Asked::default();
        }
        // On record, or not refused lately. With too many refused to remember them all, whoever is
        // not on record counts as refused.
        // 已记下，或近来没有被拒过。被拒的多到记不全时，没记下的都按被拒算。
        let kept = s.waiting.get(&a.id).is_some_and(|w| w.keys.contains(&a.pk))
            || !(s.no_room.len() as i64 >= MAX_ROWS
                || s.no_room.get(&key).is_some_and(|t| t.elapsed() < NO_ROOM));
        let last = &mut s.waiting.entry(a.id.clone()).or_default().asked;
        let due = last.map_or(true, |t| t.elapsed() >= ASK_EVERY);
        if due {
            *last = Some(Instant::now());
        }
        let n = s.asks.get(&key).map_or(0, |x| x.n);
        s.asks.insert(key, Ask { n: n + a.n, ..a });
        drop(s);
        self.wake.notify_one();
        Asked {
            ask_original: due,
            kept,
        }
    }

    /// Whether the key `pk` waits for the ID `id`, on record or about to be.
    pub fn waits(&self, id: &str, pk: &[u8]) -> bool {
        let Ok(pk) = <[u8; 32]>::try_from(pk) else {
            return false;
        };
        let s = self.state();
        s.waiting.get(id).is_some_and(|w| w.keys.contains(&pk))
            || s.asks.contains_key(&(id.to_owned(), pk))
    }

    /// The request of `pk` for `id` could not be kept a while ago, or so many could not that it is
    /// not known.
    pub fn no_room(&self, id: &str, pk: &[u8; 32]) -> bool {
        let s = self.state();
        s.no_room.len() as i64 >= MAX_ROWS
            || s.no_room
                .get(&(id.to_owned(), *pk))
                .is_some_and(|t| t.elapsed() < NO_ROOM)
    }

    /// So many requests refused that not all can be remembered, or none.
    #[cfg(test)]
    pub(crate) fn refused_many(&self, many: bool) {
        let mut s = self.state();
        s.no_room.clear();
        for n in 0..if many { MAX_ROWS } else { 0 } {
            s.no_room.insert((format!("x{n}"), [0; 32]), Instant::now());
        }
    }

    /// Device `id` had the key `old` until now.
    pub fn replaced(&self, id: &str, old: &[u8]) {
        self.state().before.insert(id.to_owned(), old.to_vec());
    }

    /// Whether `pk` is the key device `id` had before, as the backup server may still have it.
    pub fn is_before(&self, id: &str, pk: &[u8]) -> bool {
        self.state().before.get(id).is_some_and(|k| k == pk)
    }

    /// The device `id` has just proved the key it is registered with: whatever asked for its ID is
    /// not it.
    ///
    /// 设备 `id` 刚刚证明了登记在库的那把密钥：来要它编号的都不是它。
    pub fn void(&self, id: &str) {
        let mut s = self.state();
        if s.waiting.contains_key(id) {
            s.asks.retain(|(i, _), _| i != id);
            s.no_room.retain(|(i, _), _| i != id);
            if let Some(w) = s.waiting.get_mut(id) {
                w.keys.clear();
            }
            s.voids.insert(id.to_owned());
            drop(s);
            log::info!(
                "{} proved its key again: requests to replace it are void",
                qrd::log_safe(id, 64)
            );
            self.wake.notify_one();
        }
    }

    /// The key of `id` was released to another machine; the old one may still be connected.
    pub fn cut(&self, id: &str) {
        self.state().cut.insert(id.to_owned());
    }

    /// Whether the connection `id` is registered on belongs to the machine before a release.
    pub fn is_cut(&self, id: &str) -> bool {
        self.state().cut.contains(id)
    }

    /// `id` registered with the key on record.
    pub fn arrived(&self, id: &str) {
        self.state().cut.remove(id);
    }

    /// Reads at the start which devices have a request, and whether the last stop was a clean one.
    pub async fn load(&self, db: &Database) -> ResultType<()> {
        let clean = crate::cluster::store::meta_get(db, CLEAN_STOP).await?;
        self.unclean.store(clean.is_none(), Ordering::Relaxed);
        crate::cluster::store::meta_del(db, &[CLEAN_STOP]).await?;
        let rows: Vec<(String, Vec<u8>)> =
            sqlx::query_as("select device_id, new_pk from qrd_rekey_pending")
                .fetch_all(db.conn().await?.deref_mut())
                .await?;
        let mut s = self.state();
        for (id, pk) in rows {
            let w = s.waiting.entry(id).or_default();
            w.keys.extend(<[u8; 32]>::try_from(pk).ok());
        }
        Ok(())
    }

    /// Writes what is noted. On an error it stays noted.
    pub(crate) async fn flush(&self, db: &Database) -> ResultType<()> {
        let _one = self.writing.lock().await;
        self.flush_locked(db).await
    }

    async fn flush_locked(&self, db: &Database) -> ResultType<()> {
        let (voids, asks) = {
            let mut s = self.state();
            (std::mem::take(&mut s.voids), std::mem::take(&mut s.asks))
        };
        if voids.is_empty() && asks.is_empty() {
            return Ok(());
        }
        let list: Vec<Ask> = asks.values().cloned().collect();
        let r = write(db, voids.iter().cloned().collect(), list, qrd::now_secs()).await;
        let mut s = self.state();
        match r {
            Ok((made, mut left)) => {
                for id in voids.iter().chain(asks.keys().map(|(id, _)| id)) {
                    // Voided meanwhile: what was read is not true any more.
                    if s.voids.contains(id) {
                        continue;
                    }
                    match left.remove(id) {
                        Some(keys) => s.waiting.entry(id.clone()).or_default().keys = keys,
                        // Seen already, or nothing left.
                        None if s.asks.keys().any(|(i, _)| i == id) => {}
                        None => {
                            if s.waiting.get(id).is_some_and(|w| w.keys.is_empty()) {
                                s.waiting.remove(id);
                            }
                        }
                    }
                }
                s.no_room.retain(|_, t| t.elapsed() < NO_ROOM);
                for m in &made {
                    let key = (m.ask.id.clone(), m.ask.pk);
                    if m.kept {
                        s.no_room.remove(&key);
                    } else if s.no_room.len() < MAX_ROWS as usize {
                        s.no_room.insert(key, Instant::now());
                    }
                }
                if !made.is_empty() {
                    s.made.extend(made);
                    self.wake.notify_one();
                }
                Ok(())
            }
            Err(e) => {
                // What came in meanwhile is newer: a request voided since stays void.
                // 这期间新来的更新：已经作废的请求不能再放回去。
                for (k, a) in asks {
                    if !s.voids.contains(&k.0) {
                        s.asks.entry(k).or_insert(a);
                    }
                }
                s.voids.extend(voids);
                Err(e)
            }
        }
    }

    /// Whether to raise an alarm about `id` now; then not again for an hour.
    pub(crate) fn alarm_due(&self, id: &str) -> bool {
        let mut s = self.state();
        s.alarmed.retain(|_, t| t.elapsed() < ALARM_EVERY);
        let due = !s.alarmed.contains_key(id);
        if due {
            s.alarmed.insert(id.to_owned(), Instant::now());
        }
        due
    }

    /// Writes what is noted, a second's worth at a time, until the process ends.
    pub async fn write_loop(&self, db: Database) {
        loop {
            self.wake.notified().await;
            if let Err(e) = self.flush(&db).await {
                log::warn!("requests for a new device key not written: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                self.wake.notify_one();
            }
            self.raise(&db).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// The alarms for what was written.
    pub(crate) async fn raise(&self, db: &Database) {
        let made = std::mem::take(&mut self.state().made);
        for m in made {
            let what = if m.kept { "" } else { "no room|" };
            if self.alarm_due(&format!("{what}{}", m.ask.id)) {
                m.alarm(db).await;
            }
        }
    }
}

/// A request that was not there before, kept or refused for want of room.
struct Made {
    ask: Ask,
    kept: bool,
    old_pk: Vec<u8>,
    owner: Option<Vec<u8>>,
}

impl Made {
    async fn alarm(self, db: &Database) {
        let a = self.ask;
        let mut info = json!({
            "ip": a.ip, "name": a.name, "platform": a.platform,
            "old": key_text(&self.old_pk), "new": key_text(&a.pk),
        });
        let what = if self.kept {
            "如果是重装，请用原账号重新登录或由管理员核对指纹后放行；不是的话不用处理"
        } else {
            info["no_room"] = json!(true);
            "这台设备的待放行请求已满，这一个没有保存。请在管理台删掉不认识的请求"
        };
        let text = format!(
            "【QRDesk】{}：{}（来自 {}）。{what}",
            qrd::alarm_name(qrd::ALARM_REKEY_ASKED),
            qrd::log_safe(&a.id, 64),
            a.ip
        );
        qrd::device_alarm(db, &a.id, qrd::ALARM_REKEY_ASKED, self.owner, info, text).await;
    }
}

/// Where a request came from: an IPv6 /64 is one source.
fn source(ip: &str) -> String {
    ip.parse()
        .map_or_else(|_| ip.to_owned(), crate::ratelimit::ip_key)
}

/// A request in the table, or a new one, as far as [`room`] looks at it.
struct Seen {
    same_uuid: bool,
    /// From the address the device is registered with.
    near: bool,
    source: String,
    vouched: bool,
}

/// Whether a new request can be kept beside `own`, those of the same device. `strangers`: in the
/// table, altogether and from the same source; `rows`: all of them.
///
/// Knowing an ID is enough to ask, so strangers have places of their own, few per source, and cannot
/// take those of a request with the device's uuid or from its address, nor of one the device's
/// account signed in for. None of these can grow without bound.
///
/// The uuid can be read along on the device's network, so its places too are few per source, and the
/// address of the device keeps its own when they are full. Taking those needs the same network;
/// signing in to the account or deleting a request still helps then.
///
/// 同一设备已有的请求为 `own` 时，能否再收一个。`strangers` 是全表中陌生请求的总数和同一来源的个数；`rows`
/// 是总行数。
///
/// 知道编号就能发请求，所以陌生人只能用自己的名额，每个来源很少，占不到这几种请求的名额：uuid 与原设备
/// 相同的、来自原设备地址的、原账号已在那里登录的。每一种都有上限。
///
/// uuid 在设备所在的网络里能被看到，所以这类名额每个来源也很少，占满后原设备的地址仍有自己的名额。要连这些
/// 也占掉，得在同一网络里；那时仍可以登录原账号，或由管理员删掉一个请求。
fn room(new: &Seen, own: &[Seen], strangers: (i64, usize), rows: i64) -> bool {
    let count = |f: &dyn Fn(&Seen) -> bool| own.iter().filter(|x| f(x)).count();
    let same_source =
        count(&|x| !x.vouched && x.same_uuid == new.same_uuid && x.source == new.source)
            < MAX_PER_ID_SOURCE;
    rows < MAX_ROWS
        && if new.vouched {
            count(&|x| x.vouched) < MAX_SPECIAL
        } else if new.same_uuid {
            same_source && (new.near || count(&|x| x.same_uuid && !x.vouched) < MAX_SPECIAL)
        } else if new.near {
            same_source
        } else {
            same_source
                && count(&|x| !x.vouched && !x.same_uuid && !x.near) < MAX_PER_ID
                && strangers.0 < MAX_ALL
                && strangers.1 < MAX_ALL_SOURCE
        }
}

/// The new requests, and the keys each of the devices concerned has on record now.
type Written = (Vec<Made>, HashMap<String, HashSet<[u8; 32]>>);

/// A row of the table: device, uuid, address, vouched.
type Row = (String, Vec<u8>, String, bool);

/// [`room`] for `a`, a request for the device with `uuid` and the address `ip`.
fn room_for(rows: &[Row], a: &Ask, uuid: &[u8], ip: &str) -> bool {
    let home = source(ip);
    let seen = |u: &[u8], ip: &str, vouched: bool| {
        let source = source(ip);
        Seen {
            same_uuid: u == uuid,
            near: !source.is_empty() && source == home,
            source,
            vouched,
        }
    };
    let new = seen(&a.uuid, &a.ip, a.vouched);
    let own: Vec<Seen> = rows
        .iter()
        .filter(|r| r.0 == a.id)
        .map(|r| seen(&r.1, &r.2, r.3))
        .collect();
    let others = rows.iter().filter(|r| !r.3);
    let from_there = others.clone().filter(|r| source(&r.2) == new.source);
    let strangers = (others.clone().count() as i64, from_there.count());
    room(&new, &own, strangers, rows.len() as i64)
}

/// One transaction: the voids, then the requests, as far as there is room.
async fn write(db: &Database, voids: Vec<String>, asks: Vec<Ask>, now: i64) -> ResultType<Written> {
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r: Result<_, sqlx::Error> = async {
            sqlx::query("delete from qrd_rekey_pending where last_at < ?")
                .bind(now - KEEP_SECS)
                .execute(c.deref_mut())
                .await?;
            for id in &voids {
                sqlx::query("delete from qrd_rekey_pending where device_id = ?")
                    .bind(id)
                    .execute(c.deref_mut())
                    .await?;
            }
            let mut made = Vec::new();
            let ids: HashSet<String> = asks.iter().map(|a| a.id.clone()).collect();
            let mut rows: Vec<Row> =
                sqlx::query_as("select device_id, new_uuid, ip, vouched from qrd_rekey_pending")
                    .fetch_all(c.deref_mut())
                    .await?;
            for a in asks {
                let known = sqlx::query(
                    "update qrd_rekey_pending set last_at = ?3, n = n + ?4, ip = ?5,
                       new_uuid = ?6, name = iif(?7 = '', name, ?7),
                       platform = iif(?8 = '', platform, ?8), vouched = max(vouched, ?9)
                     where device_id = ?1 and new_pk = ?2",
                )
                .bind(&a.id)
                .bind(&a.pk[..])
                .bind(a.at)
                .bind(a.n)
                .bind(&a.ip)
                .bind(&a.uuid[..])
                .bind(&a.name)
                .bind(&a.platform)
                .bind(a.vouched)
                .execute(c.deref_mut())
                .await?
                .rows_affected();
                if known > 0 {
                    continue;
                }
                type Device = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, String);
                let peer: Option<Device> =
                    sqlx::query_as("select pk, uuid, user, info from peer where id = ?")
                        .bind(&a.id)
                        .fetch_optional(c.deref_mut())
                        .await?;
                let Some((old_pk, uuid, owner, info)) = peer.filter(|p| p.0 != a.pk) else {
                    continue;
                };
                let info: Value = serde_json::from_str(&info).unwrap_or_default();
                let ip = info["ip"].as_str().unwrap_or("");
                if !room_for(&rows, &a, &uuid, ip) {
                    made.push(Made {
                        ask: a,
                        kept: false,
                        old_pk,
                        owner,
                    });
                    continue;
                }
                sqlx::query(
                    "insert into qrd_rekey_pending(device_id, new_pk, new_uuid, ip, name,
                       platform, first_at, last_at, n, vouched)
                     values(?1,?2,?3,?4,?5,?6,?7,?7,?8,?9)",
                )
                .bind(&a.id)
                .bind(&a.pk[..])
                .bind(&a.uuid[..])
                .bind(&a.ip)
                .bind(&a.name)
                .bind(&a.platform)
                .bind(a.at)
                .bind(a.n)
                .bind(a.vouched)
                .execute(c.deref_mut())
                .await?;
                rows.push((a.id.clone(), a.uuid.to_vec(), a.ip.clone(), a.vouched));
                made.push(Made {
                    ask: a,
                    kept: true,
                    old_pk,
                    owner,
                });
            }
            let mut left: HashMap<String, HashSet<[u8; 32]>> = HashMap::new();
            for id in ids {
                let keys: Vec<Vec<u8>> =
                    sqlx::query_scalar("select new_pk from qrd_rekey_pending where device_id = ?")
                        .bind(&id)
                        .fetch_all(c.deref_mut())
                        .await?;
                let keys = keys.into_iter().filter_map(|k| k.try_into().ok()).collect();
                left.insert(id, keys);
            }
            Ok((made, left))
        }
        .await;
        database::finish_tx(&mut c, r).await
    })
    .await
}

/// Hourly: requests nobody repeated and old releases go. Releases only where they are made: the
/// backup server's copies follow.
pub async fn purge(db: &Database, now: i64) -> ResultType<()> {
    let mut c = db.conn().await?;
    sqlx::query("delete from qrd_rekey_pending where last_at < ?")
        .bind(now - KEEP_SECS)
        .execute(c.deref_mut())
        .await?;
    if !crate::cluster::is_backup() {
        sqlx::query("delete from qrd_rekey_ok where at < ?")
            .bind(now - KEEP_OK_SECS)
            .execute(c.deref_mut())
            .await?;
    }
    Ok(())
}

/// The server is stopping and has written back when its devices were last there.
pub async fn stopped_cleanly(db: &Database) -> ResultType<()> {
    crate::cluster::store::meta_set(db, CLEAN_STOP, &qrd::now_secs().to_string()).await
}

/// A key as the device shows its own (`pk_to_fingerprint` of the client): all of it, in hex.
pub fn key_text(pk: &[u8]) -> String {
    pk.chunks(2)
        .map(|c| c.iter().map(|b| format!("{b:02x}")).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------------ release

/// Why nothing was released.
#[derive(Debug)]
pub enum Refused {
    /// On the backup server.
    Backup,
    /// No such request, or the device belongs to somebody else. Not told apart.
    NotThere,
    Db(anyhow::Error),
}

/// Lets device `id` have the key `new_pk` that asked for it, in one transaction: key and uuid from
/// the request, no account, no owner, no proof, and a line in `qrd_rekey_ok` for the backup server.
/// `owner`: only if the device belongs to this account. The device binds again by itself.
///
/// 放行：让设备 `id` 换成请求中的公钥 `new_pk`，在一个事务里完成。公钥和 uuid 取自请求；解除账号绑定、
/// 清除归属和证明记录；写一行 `qrd_rekey_ok` 给备用服务器。给出 `owner` 时，设备必须属于该账号。之后由
/// 设备自己重新绑定。
pub(crate) async fn release(
    pm: &PeerMap,
    id: &str,
    new_pk: &[u8],
    owner: Option<&[u8]>,
    ip: &str,
) -> Result<(), Refused> {
    if crate::cluster::is_backup() {
        return Err(Refused::Backup);
    }
    let pending = &pm.proofs.rekey;
    let _one = pending.writing.lock().await;
    // First what is only in memory: the original device may just have voided the request.
    // 先写完内存里的内容：原设备可能刚刚让这个请求作废。
    pending.flush_locked(&pm.db).await.map_err(Refused::Db)?;
    let done = release_rekey(&pm.db, id, new_pk, owner, qrd::now_secs())
        .await
        .map_err(Refused::Db)?;
    let Some(old) = done else {
        return Err(Refused::NotThere);
    };
    // Said for this key or for another one: the ID is given away now.
    // 不管当初允许的是哪把密钥，编号现在已经给出去了。
    pm.proofs.used_once(id);
    {
        let mut s = pending.state();
        s.waiting.remove(id);
        s.no_room.retain(|(i, _), _| i != id);
        s.before.insert(id.to_owned(), old.pk.clone());
    }
    pm.proofs.forget(&[id.to_owned()]);
    pm.rekeyed(id).await;
    qrd::refresh_device_users(&pm.db).await;
    log::warn!(
        "{}: key {} replaced by {} after a release; account binding removed",
        qrd::log_safe(id, 64),
        crate::regproof::fingerprint(&old.pk),
        crate::regproof::fingerprint(new_pk)
    );
    qrd::key_released(&pm.db, id, old.user, &old.info, ip).await;
    Ok(())
}

/// The row as it was before a release.
struct Old {
    pk: Vec<u8>,
    user: Option<Vec<u8>>,
    info: String,
}

/// The transaction of [`release`]; `None`: no such request, or not this owner's.
async fn release_rekey(
    db: &Database,
    id: &str,
    new_pk: &[u8],
    owner: Option<&[u8]>,
    now: i64,
) -> ResultType<Option<Old>> {
    let (id, new_pk) = (id.to_owned(), new_pk.to_vec());
    let owner = owner.map(<[u8]>::to_vec);
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r: Result<_, sqlx::Error> = async {
            type Row = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, String);
            let row: Option<Row> = sqlx::query_as(
                "select r.new_uuid, p.pk, p.user, p.info from qrd_rekey_pending r
                 join peer p on p.id = r.device_id
                 where r.device_id = ? and r.new_pk = ? and r.last_at >= ? and p.pk <> r.new_pk",
            )
            .bind(&id)
            .bind(&new_pk)
            .bind(now - KEEP_SECS)
            .fetch_optional(c.deref_mut())
            .await?;
            let Some((uuid, pk, user, info)) = row else {
                return Ok(None);
            };
            if owner.is_some() && owner != user {
                return Ok(None);
            }
            // Without its address the old device is asked for its key at its next heartbeat, and
            // cannot take the ID back by the old rules from the same address.
            // 清掉地址：旧设备下次心跳时会被要求重新登记，也不能凭同一地址按旧规则把编号换回去。
            let mut without: Value = serde_json::from_str(&info).unwrap_or_else(|_| json!({}));
            if let Some(m) = without.as_object_mut() {
                m.insert("ip".to_owned(), json!(""));
            }
            // Before `peer`, so that the backup server sees it first or in the same batch.
            sqlx::query(
                "insert into qrd_rekey_ok(device_id, old_pk, new_pk, new_uuid, at)
                 values(?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(&pk)
            .bind(&new_pk)
            .bind(&uuid)
            .bind(now)
            .execute(c.deref_mut())
            .await?;
            sqlx::query("update peer set pk = ?, uuid = ?, user = null, info = ? where id = ?")
                .bind(&new_pk)
                .bind(&uuid)
                .bind(without.to_string())
                .bind(&id)
                .execute(c.deref_mut())
                .await?;
            unbind(&mut c, &id).await?;
            sqlx::query("delete from qrd_rekey_pending where device_id = ?")
                .bind(&id)
                .execute(c.deref_mut())
                .await?;
            Ok(Some(Old { pk, user, info }))
        }
        .await;
        database::finish_tx(&mut c, r).await
    })
    .await
}

/// What goes with the old key besides `peer.user`: the owner, the proof, the bind sequence.
async fn unbind(c: &mut database::DbConn, id: &str) -> Result<(), sqlx::Error> {
    for sql in [
        "delete from qrd_device_owner where device_id = ?",
        "delete from qrd_device_proof where device_id = ?",
        "update qrd_update_status set bind_seq = null where device_id = ?",
    ] {
        sqlx::query(sql).bind(id).execute(c.deref_mut()).await?;
    }
    Ok(())
}

/// Drops a request without a release. That makes room for another at once. If the key was allowed to
/// register once, that is taken back first, whatever becomes of the rest.
///
/// 删除一个请求，不放行，名额立即空出。这把密钥若得到过“允许重新登记一次”，先收回，不管后面成不成功。
pub(crate) async fn discard(pm: &PeerMap, id: &str, new_pk: &[u8]) -> ResultType<bool> {
    if pm.proofs.may_once_with(id, new_pk) {
        pm.proofs.used_once(id);
    }
    let pending = &pm.proofs.rekey;
    let _one = pending.writing.lock().await;
    pending.flush_locked(&pm.db).await?;
    let n = sqlx::query("delete from qrd_rekey_pending where device_id = ? and new_pk = ?")
        .bind(id)
        .bind(new_pk)
        .execute(pm.db.conn().await?.deref_mut())
        .await?
        .rows_affected();
    let mut s = pending.state();
    s.no_room.retain(|(i, _), _| i != id);
    if let Some(w) = s.waiting.get_mut(id) {
        w.keys.retain(|k| k != new_pk);
    }
    Ok(n > 0)
}

/// The keys that wait for the ID `id`, with what is still in memory.
pub(crate) async fn waiting_keys(pm: &PeerMap, id: &str) -> ResultType<Vec<[u8; 32]>> {
    pm.proofs.rekey.flush(&pm.db).await?;
    let keys: Vec<Vec<u8>> = sqlx::query_scalar(
        "select r.new_pk from qrd_rekey_pending r join peer p on p.id = r.device_id
         where r.device_id = ? and r.last_at >= ? and p.pk <> r.new_pk",
    )
    .bind(id)
    .bind(qrd::now_secs() - KEEP_SECS)
    .fetch_all(pm.db.conn().await?.deref_mut())
    .await?;
    Ok(keys.into_iter().filter_map(|k| k.try_into().ok()).collect())
}

/// How many seconds ago the old key of `id` was in use on this server, registering or calling the API,
/// whichever is later; `None`: not known. A process that died took the times of its last devices
/// with it, so for a day after that only a device seen since is known.
///
/// 旧密钥多少秒前还在本机用过（登记或调用 API，取较近的一次）；`None` 表示不知道。上个进程若是意外中止，它最后
/// 那批设备的在线时间就丢了，所以此后一天内，只有重新出现过的设备才算知道。
async fn unused_for(state: &QrdState, id: &str) -> ResultType<Option<i64>> {
    let registered = state.last_reg(id).await.1.map(|ago| ago.as_secs() as i64);
    let p = &state.peer_map().proofs.rekey;
    if registered.is_none()
        && p.unclean.load(Ordering::Relaxed)
        && p.start.elapsed().as_secs() < UNUSED_SECS as u64
    {
        return Ok(None);
    }
    let stored: Option<Option<i64>> = sqlx::query_scalar(
        "select cast(strftime('%s', 'now') as integer) - cast(strftime('%s',
           max(coalesce(seen_at, ''), coalesce(api_at, ''))) as integer)
         from qrd_update_status where device_id = ?",
    )
    .bind(id)
    .fetch_optional(state.db.conn().await?.deref_mut())
    .await?;
    Ok(registered.into_iter().chain(stored.flatten()).min())
}

/// Whether the old key of `id` is known not to have been in use for a day. Never with a backup
/// server: a device may be online there without the primary knowing.
///
/// 是否确知 `id` 的旧密钥一天内没有用过。配了备用服务器时一律为否：设备可能只在备用服务器上在线，主服务器并不
/// 知道。
async fn unused_a_day(state: &QrdState, id: &str) -> ResultType<bool> {
    if crate::cluster::enabled() {
        return Ok(false);
    }
    Ok(unused_for(state, id)
        .await?
        .is_some_and(|ago| ago >= UNUSED_SECS))
}

/// The bytes the device signs with its new key to release itself.
pub fn self_release_message(
    id: &str,
    pk_b64: &str,
    uuid_b64: &str,
    ts: i64,
    token: &str,
) -> Vec<u8> {
    format!(
        "QRDK1\n{id}\n{pk_b64}\n{uuid_b64}\n{ts}\n{}",
        database::token_hash(token)
    )
    .into_bytes()
}

fn no(code: &str) -> Response {
    // 200: a 401 would make the client sign out, and these are answers, not failures.
    // 用 200：回 401 客户端会退出登录；而且这些是答复，不是故障。
    (StatusCode::OK, Json(json!({ "error": code }))).into_response()
}

/// `POST /api/qrd/rekey {"id","pk","uuid","ts","sig"}`, with an API token: the account that just signed in
/// on the reinstalled device gets the device's old ID back (doc 72 §6.4).
///
/// Whether a request exists and whose device it is give the same answer, so that nobody can ask
/// who owns an ID; `admin_only` is only said to its owner.
///
/// With two-step verification on, the sign-in must have taken a code (or a recovery code, as at the
/// browser entrance). The owner's request is put on record even when strangers left no room, so
/// that an administrator can see it if the account may not release it.
///
/// `POST /api/qrd/rekey`：在重装的设备上刚登录的账号，拿回该设备原来的编号（设计 72 §6.4）。
/// “没有请求”和“不是你的设备”回答相同，免得被用来查编号属于谁；只有设备的主人才会看到 `admin_only`。
///
/// 账号开了两步验证时，这次登录必须验证过动态码（或恢复码，与网页入口相同）。即使陌生人占满了名额，主人的请求
/// 也会记下，账号不能放行时管理员也看得到。
pub(crate) async fn self_release(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(b)): ContentLengthLimit<Json<Value>, { 8 * 1024 }>,
) -> Response {
    let user = match api::bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let token = api::token_from_headers(&headers).unwrap_or_default();
    let text = |k: &str| b[k].as_str().unwrap_or("");
    let (id, pk_b64, uuid_b64) = (text("id"), text("pk"), text("uuid"));
    let (Ok(pk), Ok(uuid), Some(ts), Ok(sig)) = (
        base64::decode(pk_b64),
        base64::decode(uuid_b64),
        b["ts"].as_i64(),
        base64::decode(text("sig")),
    ) else {
        return no("bad_signature");
    };
    if ts.abs_diff(qrd::now_secs()) > SKEW_SECS as u64 {
        return no("expired");
    }
    let signed = match (
        sign::PublicKey::from_slice(&pk),
        sign::Signature::from_bytes(&sig),
    ) {
        (Some(k), Ok(s)) => {
            let m = self_release_message(id, pk_b64, uuid_b64, ts, &token);
            sign::verify_detached(&s, &m, &k)
        }
        _ => false,
    };
    let (true, Ok(key)) = (signed, <[u8; 32]>::try_from(&pk[..])) else {
        return no("bad_signature");
    };
    if crate::templimit::refuse_source(ip, "key release") || crate::templimit::device(id).is_some()
    {
        return no("not_available");
    }
    match token_age(&state.db, &token).await {
        Ok(Some(age)) if (0..=SIGNED_IN_SECS).contains(&age) => {}
        Ok(_) => return no("sign_in_again"),
        Err(e) => return api::db_error(&e),
    }
    match crate::totp::status(&state.db, &user.guid).await {
        Ok(s) if (s.on || s.elsewhere || s.must_rebind) && !state.limits.coded.has(&token) => {
            return no("sign_in_again")
        }
        Ok(_) => {}
        Err(e) => return api::db_error(&e),
    }
    if crate::cluster::is_backup() || !state.peer_map().proofs.change() {
        return no("not_available");
    }
    let ask = Ask {
        id: id.to_owned(),
        pk: key,
        uuid: uuid.into(),
        ip: ip.to_string(),
        name: String::new(),
        platform: String::new(),
        at: qrd::now_secs(),
        n: 0,
        vouched: true,
    };
    match asked_by_owner(&state, ask, &user.guid).await {
        Ok(true) => {}
        Ok(false) => return no("not_available"),
        Err(e) => return api::db_error(&e),
    }
    match unused_a_day(&state, id).await {
        Ok(true) => {}
        Ok(false) => {
            log::warn!(
                "{} may not release the new key of {}: the old one may have been in use within a day",
                qrd::log_safe(&user.name, 64),
                qrd::log_safe(id, 64)
            );
            return no("admin_only");
        }
        Err(e) => return api::db_error(&e),
    }
    match release(state.peer_map(), id, &pk, Some(&user.guid), &ip.to_string()).await {
        Ok(()) => {
            log::warn!(
                "{} released the new key of {}",
                qrd::log_safe(&user.name, 64),
                qrd::log_safe(id, 64)
            );
            (StatusCode::OK, Json(json!({"ok": true}))).into_response()
        }
        Err(Refused::Db(e)) => api::db_error(&e),
        Err(_) => no("not_available"),
    }
}

/// How many seconds ago this API token was issued.
async fn token_age(db: &Database, token: &str) -> ResultType<Option<i64>> {
    Ok(sqlx::query_scalar(
        "select cast(strftime('%s', 'now') as integer) - cast(strftime('%s', created_at) as integer)
         from user_token where token = ? and kind = 'api'",
    )
    .bind(database::token_hash(token))
    .fetch_optional(db.conn().await?.deref_mut())
    .await?)
}

/// Whether the device `a.id` belongs to the account `user` and the key `a.pk` asks for it; that is on
/// record afterwards. A request there was no room for counts too, if the device's key is protected.
async fn asked_by_owner(state: &QrdState, a: Ask, user: &[u8]) -> ResultType<bool> {
    let pm = state.peer_map();
    let pending = &pm.proofs.rekey;
    let _one = pending.writing.lock().await;
    // The request may still be in memory only, or void by now.
    pending.flush_locked(&state.db).await?;
    let row: Option<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)> =
        sqlx::query_as("select p.pk, p.uuid, p.user from peer p where p.id = ?")
            .bind(&a.id)
            .fetch_optional(state.db.conn().await?.deref_mut())
            .await?;
    let Some((old_pk, _, owner)) = row else {
        return Ok(false);
    };
    let known: i64 = sqlx::query_scalar(
        "select count(*) from qrd_rekey_pending
         where device_id = ? and new_pk = ? and last_at >= ?",
    )
    .bind(&a.id)
    .bind(&a.pk[..])
    .bind(qrd::now_secs() - KEEP_SECS)
    .fetch_one(state.db.conn().await?.deref_mut())
    .await?;
    let refused = pending.no_room(&a.id, &a.pk) && pm.proofs.guarded(&a.id, &old_pk);
    if owner.as_deref() != Some(user) || old_pk == a.pk || (known == 0 && !refused) {
        return Ok(false);
    }
    let (id, pk) = (a.id.clone(), a.pk);
    pending.state().asks.insert((id.clone(), pk), a);
    pending.state().waiting.entry(id.clone()).or_default();
    pending.flush_locked(&state.db).await?;
    Ok(pending.waits(&id, &pk))
}

// ------------------------------------------------------------------ console

/// What waits, for the console: newest first, keys as the devices show them, never the uuid.
pub(crate) async fn view(state: &QrdState) -> ResultType<Value> {
    type Row = (
        String,
        Vec<u8>,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        Vec<u8>,
        String,
        Option<String>,
        bool,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "select r.device_id, r.new_pk, r.ip, r.name, r.platform, r.first_at, r.last_at, r.n,
                p.pk, p.info, u.name, r.vouched
         from qrd_rekey_pending r join peer p on p.id = r.device_id
         left join user u on u.guid = p.user
         where r.last_at >= ? and p.pk <> r.new_pk order by r.vouched desc, r.last_at desc, r.device_id",
    )
    .bind(qrd::now_secs() - KEEP_SECS)
    .fetch_all(state.db.conn().await?.deref_mut())
    .await?;
    let full = rows.len() as i64 >= MAX_ALL;
    let refused: HashSet<String> = {
        let s = state.peer_map().proofs.rekey.state();
        let fresh = s.no_room.iter().filter(|(_, t)| t.elapsed() < NO_ROOM);
        fresh.map(|((id, _), _)| id.clone()).collect()
    };
    let mut items = Vec::with_capacity(rows.len());
    for (id, pk, ip, name, platform, first, last, n, old, info, user, vouched) in rows {
        let (online, _) = state.last_reg(&id).await;
        let info: Value = serde_json::from_str(&info).unwrap_or_default();
        items.push(json!({
            "id": id, "name": qrd::display_name(&info), "asking_name": name,
            "platform": platform, "ip": ip, "account": user,
            "new_pk": base64::encode(&pk), "new_key": key_text(&pk), "old_key": key_text(&old),
            "first_at": first, "last_at": last, "n": n,
            "online": online, "seen_secs": unused_for(state, &id).await.ok().flatten(),
            "vouched": vouched, "full": refused.contains(&id),
        }));
    }
    Ok(json!({"items": items, "full": full, "max": MAX_ALL}))
}

/// Where a device was last heard from, if that is recent enough to ask it something.
pub(crate) async fn reachable(pm: &PeerMap, id: &str, within: Duration) -> Option<SocketAddr> {
    let p = pm.get_in_memory(id).await?;
    let r = p.read().await;
    (r.socket_addr.port() != 0 && r.last_reg_time.elapsed() < within).then_some(r.socket_addr)
}
