//! Device registration proof, the server's side (doc 72 §1): the challenge, the check of what a
//! device answers with, and the record of who has proved its key.
//!
//! With `QRD_REG_PROOF=record` (the default) this is only recorded: a proof never decides whether
//! a device may register. A device that says it can prove (`qrd_proof_v`) is asked again
//! (`NEED_PROOF`) while its proof does not hold; it registers without one after a few tries.
//!
//! With `QRD_REG_PROOF=change` (doc 72 §6) the key of a device that has proved it is replaced only
//! when the old key signs for the new one, or after a release (`rekey`). A device that keeps its
//! key needs no proof in either mode. [`RegProof::judge`] is the one place that decides, for UDP
//! and for TCP / WebSocket registrations alike.
//!
//! A challenge is computed from the time, the sender's address and the ID with a key only this
//! process has, so asking costs no memory and a forged source address learns nothing. The
//! records are kept in memory and written by a task of their own: the signalling loop never
//! waits for the database here.
//!
//! 设备登记证明的服务端部分（设计 72 §1）：生成挑战、核对设备的回答、记下谁证明过自己的密钥。
//!
//! `QRD_REG_PROOF=record`（默认）只记录：证明从不决定设备能否登记。声明支持证明的设备
//! （`qrd_proof_v`），证明不成立时会被再问一次（`NEED_PROOF`）；几次不成后它会不带证明登记。
//!
//! `QRD_REG_PROOF=change`（设计 72 §6）时，证明过密钥的设备要换密钥，必须有旧密钥为新密钥签名，或先
//! 经放行（`rekey`）。不换密钥的设备在两种档位下都不需要证明。规则只在 [`RegProof::judge`] 一处判断，
//! UDP 和 TCP / WebSocket 登记都走它。
//!
//! 挑战由时间、来源地址和编号用本进程独有的密钥算出，所以询问不占内存，伪造来源地址的人也得不到
//! 什么。记录放在内存里，由单独的任务写库：信令循环在这里从不等数据库。

use crate::{cluster::store::Guard, database::Database, switches::RegProofMode};
use hbb_common::{
    bytes::Bytes,
    log,
    qrd_reg_proof::{RegText, CHALLENGE_LEN},
    rendezvous_proto::RegisterPk,
    sodiumoxide::crypto::auth::hmacsha256,
    tokio::{self, sync::mpsc},
    try_into_v4, ResultType,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    ops::DerefMut,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

/// How long one time slot of the challenge lasts. The current and the previous one are good.
const SLOT_SECS: u64 = 60;
/// Records waiting to be written; more are dropped and written with a later proof.
const QUEUE: usize = 1024;
/// `NEED_PROOF` answers one TCP/WS connection stays open after, without registering in between.
pub const TCP_ASKS: u32 = 3;
const DAY: i64 = 86_400;
/// How long "let it register again once" of the console holds (doc 72 §6.4).
pub const ONCE: Duration = Duration::from_secs(600);

/// What a `RegisterPk` says about proof, before its signatures are looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// No proof offered (older clients), or this server has no key to be named in one.
    None,
    /// The challenge is missing, too old, or was made for another address or ID.
    Ask,
    /// The challenge is this server's: the signatures decide.
    Check,
}

/// What is to become of a registration that names another key than the stored one.
///
/// 登记的公钥与库里不同时怎么办。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyChange {
    /// The rules from before `change`: same uuid and same address, and the account is unbound.
    AsBefore,
    /// The old key signed for the new one: replaced, and the account binding stays.
    Rotate,
    /// Not replaced: `KEY_PENDING`. With `true` the request is kept for a release.
    Wait(bool),
    /// Not replaced: `UUID_MISMATCH`.
    Mismatch,
}

/// A device that has proved its key.
#[derive(Clone, Copy)]
struct Proven {
    pk: [u8; 32],
    proven_at: i64,
    last_at: i64,
    /// The day of the last write that got into the queue.
    written_day: i64,
}

/// One row to write.
struct Row {
    id: String,
    pk: [u8; 32],
    proven_at: i64,
    last_at: i64,
}

/// Since the server started; not stored.
#[derive(Default)]
struct Counts {
    ok: AtomicU64,
    failed: AtomicU64,
    without: AtomicU64,
    would_refuse: AtomicU64,
    held: AtomicU64,
}

/// The registration proofs of one server.
pub struct RegProof {
    key: hmacsha256::Key,
    start: Instant,
    proven: Mutex<HashMap<String, Proven>>,
    counts: Counts,
    tx: mpsc::Sender<Row>,
    rx: Mutex<Option<mpsc::Receiver<Row>>>,
    /// `QRD_REG_PROOF=change`. Set once, at the start.
    change: AtomicBool,
    /// The records could not be read: until they are cleared, every device counts as proven.
    /// 证明记录读不出来：清空之前，所有设备都当作证明过。
    unreadable: AtomicBool,
    /// Devices the administrator lets register by the old rules, until when. Used up by one new key.
    /// With the key that was waiting then, if there was one: that is taken from anywhere.
    once: Mutex<HashMap<String, (Instant, Option<[u8; 32]>)>>,
    /// New keys waiting for a release.
    pub rekey: crate::rekey::Pending,
    /// Tests: slots to add to the clock.
    #[cfg(test)]
    pub(crate) skew: AtomicU64,
}

impl Default for RegProof {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            key: hmacsha256::gen_key(),
            start: Instant::now(),
            proven: Default::default(),
            counts: Default::default(),
            tx,
            rx: Mutex::new(Some(rx)),
            change: Default::default(),
            unreadable: Default::default(),
            once: Default::default(),
            rekey: Default::default(),
            #[cfg(test)]
            skew: Default::default(),
        }
    }
}

impl RegProof {
    fn map(&self) -> MutexGuard<'_, HashMap<String, Proven>> {
        self.proven.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Time slots since the start. Not the wall clock, which may be set back.
    fn slot(&self) -> u64 {
        let n = self.start.elapsed().as_secs() / SLOT_SECS;
        #[cfg(test)]
        let n = n + self.skew.load(Ordering::Relaxed);
        n
    }

    fn challenge_of(&self, slot: u64, addr: SocketAddr, id: &str) -> [u8; CHALLENGE_LEN] {
        // Without the scope of a link-local address; an IPv4 address in IPv6 form is IPv4.
        let a = try_into_v4(addr);
        let mut m = b"QRDC1".to_vec();
        m.extend(slot.to_be_bytes());
        m.extend(format!("{}|{}|", a.ip(), a.port()).as_bytes());
        m.extend(id.as_bytes());
        let tag = hmacsha256::authenticate(&m, &self.key);
        let mut c = [0; CHALLENGE_LEN];
        c[0] = slot as u8;
        c[1..].copy_from_slice(&tag.0[..CHALLENGE_LEN - 1]);
        c
    }

    /// The challenge for device `id` at `addr`, for any answer that does not say OK.
    pub fn challenge(&self, addr: SocketAddr, id: &str) -> Bytes {
        Bytes::copy_from_slice(&self.challenge_of(self.slot(), addr, id))
    }

    fn challenge_holds(&self, c: &[u8], addr: SocketAddr, id: &str) -> bool {
        let now = self.slot();
        c.len() == CHALLENGE_LEN
            && [Some(now), now.checked_sub(1)]
                .into_iter()
                .flatten()
                .filter(|s| *s as u8 == c[0])
                .any(|s| {
                    let want = self.challenge_of(s, addr, id);
                    hbb_common::sodiumoxide::utils::memcmp(&want, c)
                })
    }

    /// What `rk` offers. Costs one HMAC, touches nothing.
    pub fn offer(&self, rk: &RegisterPk, addr: SocketAddr, server_pk: Option<&[u8]>) -> Offer {
        if rk.qrd_proof_v == 0 || server_pk.is_none() {
            Offer::None
        } else if self.challenge_holds(&rk.qrd_challenge, addr, &rk.id) {
            Offer::Check
        } else {
            Offer::Ask
        }
    }

    /// Whether the signatures in `rk`, whose challenge was found good, hold: the new key's, and
    /// the old key's if one is named. An old key without a signature, or the reverse, is a fault.
    ///
    /// 挑战已核对过的 `rk`，其签名是否成立：新密钥的签名，以及（若写了旧公钥）旧密钥的签名。只有
    /// 旧公钥没有签名、或反过来，都算不成立。
    pub fn signatures_hold(&self, rk: &RegisterPk, server_pk: &[u8]) -> bool {
        let t = RegText {
            id: &rk.id,
            uuid: &rk.uuid,
            pk: &rk.pk,
            old_pk: &rk.qrd_old_pk,
            challenge: &rk.qrd_challenge,
            server_pk,
        };
        let ok = t.verify_new(&rk.qrd_sig)
            && if rk.qrd_old_pk.is_empty() {
                rk.qrd_old_sig.is_empty()
            } else {
                t.verify_old(&rk.qrd_old_sig)
            };
        if !ok {
            self.counts.failed.fetch_add(1, Ordering::Relaxed);
            log::info!(
                "registration proof of {} does not hold",
                crate::qrd::log_safe(&rk.id, 64)
            );
        }
        ok
    }

    /// When `id` last proved that it holds the private key of `pk` (Unix time), if it has.
    pub fn proven_at(&self, id: &str, pk: &[u8]) -> Option<i64> {
        self.map().get(id).filter(|p| p.pk == pk).map(|p| p.last_at)
    }

    /// Whether `id` has proved that it holds the private key of `pk`.
    pub fn is_proven(&self, id: &str, pk: &[u8]) -> bool {
        self.proven_at(id, pk).is_some()
    }

    /// Device `id` registered: with the key `pk` and a proof of it, or without one.
    ///
    /// Never waits: the row goes into a queue, at most once a day for the same key; a full
    /// queue drops it, and the next proof tries again.
    ///
    /// 设备 `id` 登记成功：带着密钥 `pk` 的证明，或没有证明。从不等待：记录进队列，同一密钥每天最多
    /// 一次；队列满就丢掉，下次证明再写。
    pub fn registered(&self, id: &str, pk: &[u8], proved: bool) {
        self.registered_at(id, pk, proved, crate::qrd::now_secs())
    }

    fn registered_at(&self, id: &str, pk: &[u8], proved: bool, now: i64) {
        let Ok(pk) = <[u8; 32]>::try_from(pk) else {
            return;
        };
        if !proved {
            self.counts.without.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.counts.ok.fetch_add(1, Ordering::Relaxed);
        let mut m = self.map();
        let old = m.get(id).copied().filter(|p| p.pk == pk);
        let mut p = Proven {
            pk,
            proven_at: old.map_or(now, |p| p.proven_at),
            last_at: now,
            written_day: old.map_or(i64::MIN, |p| p.written_day),
        };
        if p.written_day != now / DAY {
            let row = Row {
                id: id.to_owned(),
                pk,
                proven_at: p.proven_at,
                last_at: now,
            };
            if self.tx.try_send(row).is_ok() {
                p.written_day = now / DAY;
            }
        }
        m.insert(id.to_owned(), p);
    }

    /// `QRD_REG_PROOF=change`?
    pub fn change(&self) -> bool {
        self.change.load(Ordering::Relaxed)
    }

    pub fn set_change(&self, on: bool) {
        self.change.store(on, Ordering::Relaxed);
    }

    /// The records could not be read at the start: doubt goes against a new key, not for it.
    pub fn set_unreadable(&self) {
        self.unreadable.store(true, Ordering::Relaxed);
    }

    /// Doc 72 §6.3: device `id`, stored with the key and uuid `old`, asks to register with `new`,
    /// a different key. `proved`: the new key signed this server's challenge. `signed_by`: the key
    /// that signed for the new one (checked), or empty. Changes nothing.
    ///
    /// `same_ip`: the request comes from the address the device is registered with, which the old
    /// rules ask for.
    ///
    /// On a backup server every device counts as proven and nothing is replaced: what it accepted
    /// would be mirrored to the primary. An old key's signature with another uuid is not enough:
    /// the binding would stay with what may be a copy of the device.
    ///
    /// 设计 72 §6.3：库里公钥和 uuid 为 `old` 的设备 `id`，要用不同的公钥 `new` 登记。`proved` 表示新
    /// 密钥签了本服务器的挑战；`signed_by` 是为新密钥签名的旧公钥（已核对），没有就是空。只判断，不改动。
    ///
    /// 备用服务器上所有设备都当作证明过，而且一律不换：它接受的更换会同步回主服务器。旧密钥签了名但
    /// uuid 变了也不算数：换了会保留绑定，而对方可能是这台设备的副本。
    pub fn judge(
        &self,
        id: &str,
        old: (&[u8], &[u8]),
        new: (&[u8], &[u8]),
        proved: bool,
        signed_by: &[u8],
        same_ip: bool,
    ) -> KeyChange {
        let ((old_pk, old_uuid), (new_pk, new_uuid)) = (old, new);
        if !self.change() || old_pk.is_empty() || old_pk == new_pk {
            return KeyChange::AsBefore;
        }
        let backup = crate::cluster::is_backup();
        let same_uuid = old_uuid.is_empty() || old_uuid == new_uuid;
        if !backup {
            // The key a release put in was replaced before the device came back with it: that key
            // is not proven yet, and the release left no address.
            // 放行后设备还没带着那把密钥回来，密钥又换了：那把密钥还没证明过，放行也清掉了地址。
            if proved && same_uuid && signed_by == old_pk && self.rekey.is_cut(id) {
                return KeyChange::Rotate;
            }
            // "Once" only where the old rules would take it: refused by them, the request had
            // better stay on record. Said for one key, it is only for that key and its proof, which is
            // a release (`may_once_with`) and does not get here.
            // “允许一次”只在旧规则会接受时放过；旧规则也会拒绝的，不如留作待放行。若指定了密钥，就只认那把
            // 密钥和它的证明，那等同放行（`may_once_with`），不走这里。
            if !self.guarded(id, old_pk) || (same_uuid && same_ip && self.may_once(id)) {
                return KeyChange::AsBefore;
            }
        }
        let r = match (proved, same_uuid) {
            (true, true) if !backup && signed_by == old_pk => return KeyChange::Rotate,
            (true, _) => KeyChange::Wait(!backup),
            (false, true) => KeyChange::Wait(false),
            (false, false) => KeyChange::Mismatch,
        };
        self.counts.held.fetch_add(1, Ordering::Relaxed);
        log::warn!(
            "registration proof: {} keeps its proven key {}; the new key {} {}",
            crate::qrd::log_safe(id, 64),
            fingerprint(old_pk),
            fingerprint(new_pk),
            match r {
                KeyChange::Wait(true) => "waits for a release",
                KeyChange::Wait(false) => "is refused",
                _ => "comes with another uuid and is refused",
            }
        );
        r
    }

    /// Whether the key `pk` of `id` is one that `change` protects (on a primary or single server).
    pub fn guarded(&self, id: &str, pk: &[u8]) -> bool {
        self.unreadable.load(Ordering::Relaxed) || self.is_proven(id, pk)
    }

    /// Which devices the primary defends against the backup's rows.
    pub fn mirror_guard(&self) -> Guard {
        match (self.change(), self.unreadable.load(Ordering::Relaxed)) {
            (false, _) => Guard::Off,
            (true, false) => Guard::Proven,
            (true, true) => Guard::All,
        }
    }

    pub fn mode(&self) -> RegProofMode {
        if self.change() {
            RegProofMode::Change
        } else {
            RegProofMode::Record
        }
    }

    fn once(&self) -> MutexGuard<'_, HashMap<String, (Instant, Option<[u8; 32]>)>> {
        self.once.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The administrator lets `id` register a new key by the old rules, once, within [`ONCE`]. Its
    /// proof stays on record: unused, the protection is back after ten minutes. It ends at once when
    /// the request of `key` is deleted, when another key gets the ID, and when the original device
    /// proves that it is still there.
    ///
    /// `key`: the only one that waited then. The old rules refuse a reinstalled device, which has
    /// another uuid; with that key it is let in ([`Self::may_once_with`]), and no other machine is.
    ///
    /// 管理员允许 `id` 在 [`ONCE`] 之内按旧规则换一次密钥。证明记录保留：没用上的话，十分钟后保护恢复。
    /// `key` 的请求被删除、编号给了别的密钥、或原设备证明自己还在时，立即失效。
    /// `key` 是当时唯一在等待的密钥。重装过的设备 uuid 变了，旧规则会拒绝；持有这把密钥的设备放行
    /// （[`Self::may_once_with`]），别的机器不行。
    pub fn allow_once(&self, id: &str, key: Option<[u8; 32]>) {
        let mut m = self.once();
        m.retain(|_, (at, _)| at.elapsed() < ONCE);
        m.insert(id.to_owned(), (Instant::now(), key));
    }

    /// Whether [`Self::allow_once`] was said for `id` and exactly the key `pk`.
    pub fn may_once_with(&self, id: &str, pk: &[u8]) -> bool {
        let m = self.once();
        m.get(id).is_some_and(|(at, key)| {
            at.elapsed() < ONCE && key.as_ref().is_some_and(|k| k[..] == *pk)
        })
    }

    /// The permission of `id` is used up.
    pub fn used_once(&self, id: &str) {
        self.once().remove(id);
    }

    /// Whether [`Self::allow_once`] was said for `id` without naming a key, as no request waited.
    ///
    /// 管理员是否允许过 `id` 重新登记，且没有指定密钥（当时没有请求在等）。
    pub fn may_once(&self, id: &str) -> bool {
        self.once()
            .get(id)
            .is_some_and(|(at, key)| at.elapsed() < ONCE && key.is_none())
    }

    #[cfg(test)]
    pub(crate) fn age_once(&self, id: &str) {
        if let Some((at, _)) = self.once().get_mut(id) {
            *at = Instant::now().checked_sub(ONCE).unwrap();
        }
    }

    /// The key of `id` was replaced. Were replacements restricted (`change`, doc 72 §6), this one
    /// would have been refused when the replaced key had been proved and did not sign: counted,
    /// and logged with fingerprints only, so that the log can be read after a restart.
    ///
    /// `id` 的公钥被换了。若限制换密钥（`change`，设计 72 §6），被换下的密钥证明过、又没有签名时，这次
    /// 会被拒绝：计数并写日志（只写指纹），重启后仍可追查。
    pub fn key_replaced(&self, id: &str, old: &[u8], new: &[u8], signed_by: &[u8]) {
        if self.change() {
            self.used_once(id);
            self.rekey.replaced(id, old);
            return;
        }
        if !self.is_proven(id, old) || signed_by == old {
            return;
        }
        self.counts.would_refuse.fetch_add(1, Ordering::Relaxed);
        log::warn!(
            "registration proof: {} replaced its proven key {} by {} without the old key's \
             signature; QRD_REG_PROOF=change would have refused it",
            crate::qrd::log_safe(id, 64),
            fingerprint(old),
            fingerprint(new)
        );
    }

    /// Devices deleted from the table.
    pub fn forget(&self, ids: &[String]) {
        let mut m = self.map();
        for id in ids {
            m.remove(id);
        }
    }

    /// The counters since the start, for the console.
    pub fn counts(&self) -> Value {
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "ok": n(&self.counts.ok), "failed": n(&self.counts.failed),
            "without": n(&self.counts.without), "would_refuse": n(&self.counts.would_refuse),
            "held": n(&self.counts.held),
        })
    }

    /// Doc 72 §6.6: forgets who has proved its key, in the database and here. Until the devices
    /// have proved theirs again, new keys are taken by the old rules.
    ///
    /// 设计 72 §6.6：忘掉谁证明过密钥，库里和内存都清。设备重新证明之前，换密钥按旧规则处理。
    pub async fn reset(&self, db: &Database) -> ResultType<u64> {
        let n = reset(db).await?;
        self.map().clear();
        self.unreadable.store(false, Ordering::Relaxed);
        Ok(n)
    }

    /// Reads every record at the start.
    pub async fn load(&self, db: &Database) -> ResultType<usize> {
        type Rec = (String, Vec<u8>, i64, i64);
        let rows: Vec<Rec> =
            sqlx::query_as("select device_id, pk, proven_at, last_at from qrd_device_proof")
                .fetch_all(db.conn().await?.deref_mut())
                .await?;
        let mut m = self.map();
        for (id, pk, proven_at, last_at) in rows {
            if let Ok(pk) = pk.try_into() {
                // What was proved since the start is newer.
                m.entry(id).or_insert(Proven {
                    pk,
                    proven_at,
                    last_at,
                    written_day: last_at / DAY,
                });
            }
        }
        Ok(m.len())
    }

    /// The next rows to write, the later one of a device only. `None`: the server is gone.
    async fn batch(&self, rx: &mut mpsc::Receiver<Row>) -> Option<HashMap<String, Row>> {
        let mut rows = HashMap::new();
        let first = rx.recv().await?;
        rows.insert(first.id.clone(), first);
        while let Ok(r) = rx.try_recv() {
            rows.insert(r.id.clone(), r);
        }
        Some(rows)
    }

    /// Writes what is queued, a second's worth at a time, until the process ends.
    pub async fn write_loop(&self, db: Database) {
        let Some(mut rx) = self.rx.lock().ok().and_then(|mut r| r.take()) else {
            return;
        };
        while let Some(rows) = self.batch(&mut rx).await {
            let ids: Vec<String> = rows.keys().cloned().collect();
            if let Err(e) = write(&db, rows.into_values().collect()).await {
                log::warn!("registration proof: {} records not written: {e}", ids.len());
                // The next proof of these devices tries again.
                let mut m = self.map();
                for id in &ids {
                    if let Some(p) = m.get_mut(id) {
                        p.written_day = i64::MIN;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

/// One transaction. A device deleted meanwhile, or whose key is another by now, gets no row.
/// The build is what the device last reported to the API, 0 before that.
///
/// 一个事务写完。期间被删除或又换了密钥的设备不写。版本取设备最近一次向接口上报的，没有就是 0。
async fn write(db: &Database, rows: Vec<Row>) -> ResultType<()> {
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            for r in &rows {
                sqlx::query(
                    "insert into qrd_device_proof(device_id, pk, proven_at, last_at, client_build)
                     select id, pk, ?3, ?4, coalesce(
                        (select build from qrd_update_status where device_id = ?1), 0)
                     from peer where id = ?1 and pk = ?2
                     on conflict(device_id) do update set pk = excluded.pk,
                        proven_at = excluded.proven_at, last_at = excluded.last_at,
                        client_build = excluded.client_build",
                )
                .bind(&r.id)
                .bind(&r.pk[..])
                .bind(r.proven_at)
                .bind(r.last_at)
                .execute(c.deref_mut())
                .await?;
            }
            Ok(())
        }
        .await;
        crate::database::finish_tx(&mut c, r).await
    })
    .await
}

/// Clears the records (doc 72 §6.6); returns how many there were. For a database put back from an
/// older copy: a key replaced since then would be refused by what the copy remembers.
///
/// The requests for new keys stay: the old rules refuse a device whose uuid or address has changed,
/// and then it still needs a release. The note that the server's "last seen" times are complete
/// goes, since an older copy's are not.
///
/// 清空证明记录（设计 72 §6.6），返回原有条数。用于从旧副本恢复的数据库：在那之后换过的密钥，会被副本
/// 里的旧记录挡住。等待放行的请求保留：uuid 或地址变了的设备，旧规则也会拒绝，仍要靠放行。“最后在线时间
/// 是完整的”这个标记清掉，旧副本里的时间并不完整。
pub async fn reset(db: &Database) -> ResultType<u64> {
    reset_on(&mut *db.conn().await?).await
}

/// [`reset`] on any connection, for a database of any version: tables it does not have are skipped.
pub(crate) async fn reset_on(c: &mut sqlx::SqliteConnection) -> ResultType<u64> {
    let mut proofs = 0;
    for (table, sql) in [
        ("qrd_device_proof", "delete from qrd_device_proof"),
        (
            "qrd_cluster_meta",
            "delete from qrd_cluster_meta where k = 'clean_stop'",
        ),
    ] {
        let there: i64 = sqlx::query_scalar(
            "select count(*) from sqlite_master where type = 'table' and name = ?",
        )
        .bind(table)
        .fetch_one(&mut *c)
        .await?;
        if there == 0 {
            continue;
        }
        let n = sqlx::query(sql).execute(&mut *c).await?.rows_affected();
        if table == "qrd_device_proof" {
            proofs = n;
        }
    }
    Ok(proofs)
}

/// The first bytes of a key's hash, to tell keys apart in the log.
pub(crate) fn fingerprint(pk: &[u8]) -> String {
    hbb_common::sodiumoxide::crypto::hash::sha256::hash(pk).0[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::tests::temp_db;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn challenge_is_for_one_sender_and_a_short_time() {
        let p = RegProof::default();
        let (a, id) = (at("192.0.2.1:1000"), "123456789");
        let c = p.challenge(a, id);
        assert_eq!(c.len(), CHALLENGE_LEN);
        assert!(p.challenge_holds(&c, a, id));
        // The same sender, in the form a dual-stack socket gives.
        assert!(p.challenge_holds(&c, at("[::ffff:192.0.2.1]:1000"), id));
        for other in ["192.0.2.1:1001", "192.0.2.2:1000", "[2001:db8::1]:1000"] {
            assert!(!p.challenge_holds(&c, at(other), id), "{other}");
        }
        assert!(!p.challenge_holds(&c, a, "123456780"));
        assert!(!RegProof::default().challenge_holds(&c, a, id), "a restart");
        assert!(!p.challenge_holds(&c[1..], a, id) && !p.challenge_holds(&[], a, id));
        let mut bad = c.to_vec();
        bad[0] ^= 1;
        assert!(!p.challenge_holds(&bad, a, id));
        bad[0] ^= 1;
        bad[16] ^= 1;
        assert!(!p.challenge_holds(&bad, a, id));
        // Good for the next slot, no longer; nor when the low byte of the slot comes round.
        for (skew, good) in [(1, true), (2, false), (256, false), (257, false)] {
            p.skew.store(skew, Ordering::Relaxed);
            assert_eq!(p.challenge_holds(&c, a, id), good, "{skew}");
        }
    }

    async fn rows(db: &Database) -> Vec<(String, Vec<u8>, i64, i64, i64)> {
        sqlx::query_as(
            "select device_id, pk, proven_at, last_at, client_build from qrd_device_proof
             order by device_id",
        )
        .fetch_all(db.conn().await.unwrap().deref_mut())
        .await
        .unwrap()
    }

    #[hbb_common::tokio::test]
    async fn records_once_a_day_and_when_the_key_changes() {
        let (_dir, db) = temp_db().await;
        for (id, k) in [("dev-a", 1u8), ("dev-b", 2)] {
            db.insert_peer(id, b"u", &[k; 32], "{}").await.unwrap();
        }
        let p = RegProof::default();
        let mut rx = p.rx.lock().unwrap().take().unwrap();
        let queued = |rx: &mut mpsc::Receiver<Row>| {
            let mut n = 0;
            while rx.try_recv().is_ok() {
                n += 1;
            }
            n
        };
        let t = 100 * DAY;
        p.registered_at("dev-a", &[1; 32], false, t);
        assert!(!p.is_proven("dev-a", &[1; 32]) && queued(&mut rx) == 0);
        p.registered_at("dev-a", &[1; 32], true, t);
        p.registered_at("dev-a", &[1; 32], true, t + 5);
        assert!(p.is_proven("dev-a", &[1; 32]) && !p.is_proven("dev-a", &[2; 32]));
        assert_eq!(queued(&mut rx), 1);
        p.registered_at("dev-a", &[1; 32], true, t + DAY);
        assert_eq!(queued(&mut rx), 1, "the next day");
        p.registered_at("dev-a", &[9; 32], true, t + DAY + 1);
        assert_eq!(queued(&mut rx), 1, "another key");
        // A full queue drops, and the next proof makes up for it.
        for i in 0..QUEUE + 3 {
            p.registered_at(&format!("x{i}"), &[1; 32], true, t);
        }
        let last = format!("x{}", QUEUE + 2);
        assert!(p.is_proven(&last, &[1; 32]));
        assert_eq!(queued(&mut rx), QUEUE);
        p.registered_at(&last, &[1; 32], true, t + 1);
        assert_eq!(queued(&mut rx), 1);
        assert_eq!(p.counts()["ok"], 5 + QUEUE + 3);
        assert_eq!(p.counts()["without"], 1);

        // Written: only for a device that is there with that key; the build it reported.
        db.with_conn(|mut c| async move {
            sqlx::query("insert into qrd_update_status(device_id, build) values('dev-a', 81)")
                .execute(c.deref_mut())
                .await?;
            Ok(())
        })
        .await
        .unwrap();
        let row = |id: &str, k: u8, at: i64| Row {
            id: id.to_owned(),
            pk: [k; 32],
            proven_at: 5,
            last_at: at,
        };
        let all = vec![row("dev-a", 1, 6), row("dev-b", 1, 6), row("gone", 1, 6)];
        write(&db, all).await.unwrap();
        write(&db, vec![row("dev-a", 1, 7)]).await.unwrap();
        assert_eq!(
            rows(&db).await,
            [("dev-a".to_owned(), vec![1; 32], 5, 7, 81)]
        );
        // Read at the next start.
        let q = RegProof::default();
        assert_eq!(q.load(&db).await.unwrap(), 1);
        assert!(q.is_proven("dev-a", &[1; 32]));
        q.forget(&["dev-a".to_owned()]);
        assert!(!q.is_proven("dev-a", &[1; 32]));
    }

    #[test]
    fn counts_replacements_that_change_would_refuse() {
        let p = RegProof::default();
        let n = || p.counts()["would_refuse"].as_u64().unwrap();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        p.key_replaced("dev", &a, &b, &[]);
        assert_eq!(n(), 0, "never proven");
        p.registered("dev", &a, true);
        p.key_replaced("dev", &c, &b, &[]);
        assert_eq!(n(), 0, "another key was proven");
        p.key_replaced("dev", &a, &b, &a);
        assert_eq!(n(), 0, "signed by the old key");
        p.key_replaced("dev", &a, &b, &[]);
        p.key_replaced("dev", &a, &b, &c);
        assert_eq!(n(), 2);
    }

    /// The table of doc 72 §6.3, line by line.
    #[test]
    fn rules_for_a_new_key() {
        use KeyChange::*;
        let p = RegProof::default();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let judge = |uuid: &[u8], proved: bool, signed: &[u8]| {
            p.judge("dev", (&a, b"u"), (&b, uuid), proved, signed, true)
        };
        p.registered("dev", &a, true);
        // `record`: everything as before.
        for uuid in [&b"u"[..], b"v"] {
            for (proved, signed) in [(false, &[][..]), (true, &[]), (true, &a)] {
                assert_eq!(judge(uuid, proved, signed), AsBefore);
            }
        }
        assert_eq!(p.counts()["held"], 0);
        p.set_change(true);
        assert_eq!(judge(b"u", true, &a), Rotate);
        assert_eq!(judge(b"u", true, &[]), Wait(true));
        assert_eq!(judge(b"v", true, &[]), Wait(true), "whatever the uuid");
        assert_eq!(judge(b"v", true, &a), Wait(true), "perhaps a copy");
        assert_eq!(judge(b"u", true, &c), Wait(true), "signed by another key");
        assert_eq!(judge(b"u", false, &[]), Wait(false));
        assert_eq!(judge(b"v", false, &[]), Mismatch);
        assert_eq!(p.counts()["held"], 6);
        // The same key needs no proof; a device never proven follows the old rules.
        assert_eq!(
            p.judge("dev", (&a, b"u"), (&a, b"v"), false, &[], true),
            AsBefore
        );
        assert_eq!(
            p.judge("dev", (&c, b"u"), (&b, b"u"), true, &[], true),
            AsBefore
        );
        assert_eq!(
            p.judge("new", (&a, b"u"), (&b, b"u"), false, &[], true),
            AsBefore
        );
        // Unless the records could not be read.
        p.set_unreadable();
        assert_eq!(
            p.judge("new", (&a, b"u"), (&b, b"u"), false, &[], true),
            Wait(false)
        );
        // Let register once: used up by a new key, and only for ten minutes.
        p.allow_once("dev", None);
        assert_eq!(judge(b"u", false, &[]), AsBefore);
        // What the old rules refuse stays held, to be released.
        assert_eq!(judge(b"v", true, &[]), Wait(true));
        let r = p.judge("dev", (&a, b"u"), (&b, b"u"), true, &[], false);
        assert_eq!(r, Wait(true), "from another address");
        p.key_replaced("dev", &a, &b, &[]);
        assert_eq!(judge(b"u", false, &[]), Wait(false));
        p.allow_once("dev", Some(b));
        assert!(p.may_once_with("dev", &b) && !p.may_once_with("dev", &c));
        // Said for `b`: that is a release and never the old rules, for whatever key.
        assert!(!p.may_once("dev"));
        assert_eq!(judge(b"u", false, &[]), Wait(false));
        let r = p.judge("dev", (&a, b"u"), (&c, b"u"), true, &[], true);
        assert_eq!(r, Wait(true));
        p.age_once("dev");
        assert_eq!(judge(b"u", false, &[]), Wait(false));
        assert!(!p.may_once_with("dev", &b));
        // The key of a release that nobody has registered with yet signs for the next one.
        p.rekey.cut("dev");
        let r = p.judge("dev", (&c, b"u"), (&b, b"u"), true, &c, false);
        assert_eq!(r, Rotate);
        let r = p.judge("dev", (&c, b"u"), (&b, b"v"), true, &c, false);
        assert_eq!(r, Wait(true));
    }

    #[test]
    fn a_backup_server_replaces_no_key() {
        use crate::cluster::{set_test_role, Role};
        let p = RegProof::default();
        p.set_change(true);
        p.allow_once("dev", None);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        set_test_role(Some(Role::Backup));
        for signed in [&a[..], &[]] {
            assert_eq!(
                p.judge("dev", (&a, b"u"), (&b, b"u"), true, signed, true),
                KeyChange::Wait(false)
            );
        }
        let r = p.judge("dev", (&a, b"u"), (&b, b"v"), false, &[], true);
        assert_eq!(r, KeyChange::Mismatch);
        set_test_role(None);
    }

    #[hbb_common::tokio::test]
    async fn reset_clears_the_table_and_memory() {
        let (_dir, db) = temp_db().await;
        db.insert_peer("dev", b"u", &[1; 32], "{}").await.unwrap();
        let p = RegProof::default();
        p.set_change(true);
        p.set_unreadable();
        p.registered("dev", &[1; 32], true);
        let row = Row {
            id: "dev".to_owned(),
            pk: [1; 32],
            proven_at: 5,
            last_at: 6,
        };
        write(&db, vec![row]).await.unwrap();
        assert!(p.guarded("dev", &[1; 32]) && p.guarded("other", &[1; 32]));
        assert_eq!(p.reset(&db).await.unwrap(), 1);
        assert!(rows(&db).await.is_empty());
        assert!(!p.guarded("dev", &[1; 32]) && !p.guarded("other", &[1; 32]));
        assert_eq!(p.reset(&db).await.unwrap(), 0);
    }
}
