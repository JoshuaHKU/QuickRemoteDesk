//! Primary / backup ID servers: the data mirror (doc 17 §3.2, step S6a).
//!
//! Two QRDeskServers share one `id_ed25519` and name each other in
//! `QRD_CLUSTER_PEER=https://<other>:41120`; the second one also sets
//! `QRD_ROLE=backup`. Each pulls the other's changes:
//!
//! * `GET /api/qrd/cluster/changes?since=<seq>` -- long poll (up to 25 s),
//!   answers as soon as there is something; also carries the one-time proof
//!   and nonce keys the other side has used, so a proof spent on one server
//!   cannot be spent again on the other.
//! * `GET /api/qrd/cluster/snapshot` -- every account row, for a backup that
//!   joins for the first time or fell more than 7 days behind. The primary
//!   never replaces its own data from a snapshot.
//! * `POST /api/qrd/cluster/probe` -- "connect to me from outside": the
//!   inbound check of DDNS (doc 17 §4.4).
//!
//! Only on the HTTPS listener. Each request is signed with the shared key
//! (method, path, time, nonce; ±60 s; nonce once), must come from the
//! address `QRD_CLUSTER_PEER` resolves to (same /64 for IPv6, or a network
//! in `QRD_CLUSTER_ALLOW`), and each answer is signed back over its body.
//!
//! 主备两台 ID 服务器之间的数据镜像。两台共用同一把服务器密钥，各自拉取对方的
//! 变更；已用过的一次性证明和随机数也一并交换，在一台上用过的证明不能拿到另一台再用。
//! 只走 HTTPS；每个请求要有共用密钥的签名、随机数只用一次，并且来自对方域名
//! 解析出的地址，回应同样签名。主服务器绝不会用快照覆盖自己的数据。

pub mod idsrv;
pub mod net;
pub mod store;
#[cfg(test)]
mod tests;

use crate::ratelimit::ReplayCache;
use hbb_common::log;
use ipnetwork::IpNetwork;
use serde_json::{json, Value};
use sodiumoxide::crypto::{hash::sha256, sign};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};
pub use store::Role;

/// Server alarm: the cluster peer cannot be reached (3 pulls in a row failed),
/// or is reachable again (`info.recovered`).
pub const ALARM_PEER_DOWN: i64 = 2012;
/// Server alarm: a cluster request was refused (bad signature or source).
pub const ALARM_REFUSED: i64 = 2014;
/// Server alarm: one device ID, two different installations on the two servers.
pub const ALARM_CONFLICT: i64 = 2015;

/// Accepted clock difference between the two servers.
pub const MAX_SKEW_SECS: i64 = 60;
const SEEN_TTL: Duration = Duration::from_secs(2 * MAX_SKEW_SECS as u64 + 60);
/// Pulls that fail in a row before the peer counts as down.
pub const DOWN_AFTER: u32 = 3;

// ------------------------------------------------------------------ config

/// How this server takes part.
#[derive(Clone, Debug)]
pub struct Config {
    pub role: Role,
    /// `https://host:port` of the other server; `None`: no cluster.
    pub peer: Option<String>,
    /// Extra networks requests may come from.
    pub allow: Vec<IpNetwork>,
    /// PEM to trust for the peer's certificate besides the system roots.
    pub ca_pem: Option<Vec<u8>>,
    /// Tests: skip the source-address check.
    pub any_source: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            role: Role::Primary,
            peer: None,
            allow: vec![],
            ca_pem: None,
            any_source: false,
        }
    }
}

/// Reads `QRD_ROLE`, `QRD_CLUSTER_PEER`, `QRD_CLUSTER_ALLOW` and
/// `QRD_CLUSTER_CA` through `get` (`tls_cert`: the server's own certificate
/// file, whose chain ends with the CA both servers use).
pub fn config_from(get: impl Fn(&str) -> String, tls_cert: &str) -> Result<Config, String> {
    let role = match get("QRD_ROLE").trim().to_ascii_lowercase().as_str() {
        "" | "primary" => Role::Primary,
        "backup" => Role::Backup,
        other => return Err(format!("QRD_ROLE must be primary or backup, not {other}")),
    };
    let peer = get("QRD_CLUSTER_PEER")
        .trim()
        .trim_end_matches('/')
        .to_owned();
    let peer = if peer.is_empty() {
        if role == Role::Backup {
            return Err(
                "QRD_ROLE=backup needs QRD_CLUSTER_PEER (the primary's https://host:port)".into(),
            );
        }
        None
    } else {
        let u = url::Url::parse(&peer).map_err(|e| format!("QRD_CLUSTER_PEER: {e}"))?;
        if u.scheme() != "https" || u.host_str().is_none() || u.path() != "/" {
            return Err("QRD_CLUSTER_PEER must be https://host:port".into());
        }
        Some(peer)
    };
    let mut allow = vec![];
    for part in get("QRD_CLUSTER_ALLOW")
        .split([',', ' '])
        .filter(|s| !s.is_empty())
    {
        allow.push(
            part.parse::<IpNetwork>()
                .map_err(|e| format!("QRD_CLUSTER_ALLOW {part}: {e}"))?,
        );
    }
    let ca = get("QRD_CLUSTER_CA").trim().to_owned();
    let ca_pem = if !ca.is_empty() {
        Some(std::fs::read(&ca).map_err(|e| format!("QRD_CLUSTER_CA {ca}: {e}"))?)
    } else {
        // The server's own chain ends with the private CA that signed both.
        std::fs::read(tls_cert)
            .ok()
            .filter(|p| crate::relay_hb::pem_certs(p).len() > 1)
    };
    Ok(Config {
        role,
        peer,
        allow,
        ca_pem,
        any_source: false,
    })
}

lazy_static::lazy_static! {
    static ref CFG: RwLock<Config> = RwLock::new(Config::default());
    static ref STATUS: Mutex<Status> = Mutex::new(Status::default());
    static ref RING: Mutex<Ring> = Mutex::new(Ring::new());
    /// Nonces of accepted cluster requests.
    /// Doc 29 (cluster audit F5/F6): a cap, so the cache prunes itself,
    /// and a TTL a minute past the two-sided window (whole-second stamps,
    /// clock steps).
    static ref SEEN: ReplayCache =
        ReplayCache::with_ttl_and_cap(SEEN_TTL, 100_000);
    static ref PEER_ADDRS: Mutex<(Option<Instant>, Vec<IpAddr>)> = Mutex::new((None, vec![]));
}

/// Locks `m`, carrying on with the data if a panicking holder poisoned it.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `QRD_CLUSTER_PUBLIC_CA=Y`: also accept a peer certificate from a public
/// CA (a peer named by a domain with a public certificate). Default off: the
/// private CA (`QRD_CLUSTER_CA` or our own chain) and the key-bound
/// certificate only.
pub fn public_ca_allowed() -> bool {
    matches!(
        crate::common::get_arg("QRD_CLUSTER_PUBLIC_CA")
            .trim()
            .to_ascii_uppercase()
            .as_str(),
        "Y" | "YES" | "1" | "TRUE" | "ON"
    )
}

/// The cluster configuration in force (set at start-up by `set_config`).
pub fn config() -> Config {
    CFG.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Installs a new configuration and drops the cached peer addresses, so the
/// next source check resolves the (possibly new) peer name again.
pub fn set_config(c: Config) {
    *CFG.write().unwrap_or_else(|e| e.into_inner()) = c;
    *lock(&PEER_ADDRS) = (None, vec![]);
}

/// This server's role (tests may override it per thread, see `set_test_role`).
pub fn role() -> Role {
    #[cfg(test)]
    if let Some(r) = TEST_ROLE.with(|c| c.get()) {
        return r;
    }
    CFG.read().unwrap_or_else(|e| e.into_inner()).role
}

#[cfg(test)]
thread_local! {
    /// Tests: this thread's role (tokio tests run on their own thread), so a
    /// backup-role test does not change the role other tests see.
    static TEST_ROLE: std::cell::Cell<Option<Role>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    static TEST_PEER: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Tests: whether a cluster peer is configured, for this thread only.
#[cfg(test)]
pub fn set_test_peer(on: bool) {
    TEST_PEER.with(|c| c.set(Some(on)));
}

/// Tests: act as `r` on this thread (`None`: the configured role).
#[cfg(test)]
pub fn set_test_role(r: Option<Role>) {
    TEST_ROLE.with(|c| c.set(r));
}

/// S6b: whether this server runs as the backup (`QRD_ROLE=backup`).
pub fn is_backup() -> bool {
    role() == Role::Backup
}

/// S6b (doc 17 §3.1, §9 item 1): what the backup answers when asked for a
/// change only the primary makes (new account, password, account status,
/// admin settings, cluster configuration, update distribution). Not
/// forwarded: a client reaches the backup only when the primary failed for
/// it, and the console can be opened on the primary.
pub fn backup_refusal() -> &'static str {
    if status().state == "ok" {
        "This is the backup server; make this change on the primary server"
    } else {
        "The primary server is unavailable; try again later"
    }
}

/// Whether a cluster peer is configured.
pub fn enabled() -> bool {
    #[cfg(test)]
    if let Some(on) = TEST_PEER.with(|c| c.get()) {
        return on;
    }
    CFG.read().unwrap_or_else(|e| e.into_inner()).peer.is_some()
}

// ------------------------------------------------------------------ auth

/// The bytes a cluster request signature covers. `QRDC2` (doc 29, cluster
/// audit F7) adds the body's sha256 (of the empty body for a GET).
pub fn request_message(
    method: &str,
    path_query: &str,
    ts: i64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    format!(
        "QRDC2\n{method}\n{path_query}\n{ts}\n{nonce}\n{}",
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// The bytes an answer's signature covers: the request nonce and the body.
pub fn response_message(nonce: &str, body: &[u8]) -> Vec<u8> {
    format!("QRDC1R\n{nonce}\n{}", hex(&sha256::hash(body).0)).into_bytes()
}

/// Lower-case hex of `b` (digests in the signed messages).
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `X-Qrd-Cluster: <ts>:<nonce>:<base64 signature>`.
pub fn sign_request(
    sk: &sign::SecretKey,
    method: &str,
    path_query: &str,
    ts: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let sig = sign::sign_detached(&request_message(method, path_query, ts, nonce, body), sk);
    format!("{ts}:{nonce}:{}", base64::encode(sig.to_bytes()))
}

/// Why a cluster request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Stale,
    BadSignature,
    Replayed,
    Source,
}

impl Refusal {
    /// The reason as written to the log and the refusal alarm.
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::Stale => "stale",
            Refusal::BadSignature => "bad signature",
            Refusal::Replayed => "replayed",
            Refusal::Source => "source address",
        }
    }
}

/// Checks the header; returns the request nonce. `first_use` records it.
///
/// 校验格式、时间（±60 秒）和签名，签名正确之后才登记随机数，垃圾请求占不满缓存。
pub fn verify_request(
    pk: &[u8; 32],
    method: &str,
    path_query: &str,
    body: &[u8],
    header: &str,
    now: i64,
    first_use: impl FnOnce(&str) -> bool,
) -> Result<String, Refusal> {
    let mut it = header.splitn(3, ':');
    let (Some(ts), Some(nonce), Some(sig)) = (it.next(), it.next(), it.next()) else {
        return Err(Refusal::Malformed);
    };
    let ts: i64 = ts.parse().map_err(|_| Refusal::Malformed)?;
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Refusal::Malformed);
    }
    if now.abs_diff(ts) > MAX_SKEW_SECS as u64 {
        return Err(Refusal::Stale);
    }
    let sig = base64::decode(sig).map_err(|_| Refusal::Malformed)?;
    let (Ok(sig), Some(pk)) = (
        sign::Signature::from_bytes(&sig),
        sign::PublicKey::from_slice(pk),
    ) else {
        return Err(Refusal::Malformed);
    };
    if !sign::verify_detached(
        &sig,
        &request_message(method, path_query, ts, nonce, body),
        &pk,
    ) {
        return Err(Refusal::BadSignature);
    }
    if !first_use(nonce) {
        return Err(Refusal::Replayed);
    }
    Ok(nonce.to_owned())
}

/// Records a cluster request nonce; `false` when it was seen before (replay).
pub(crate) fn first_use(nonce: &str) -> bool {
    SEEN.first_use(nonce)
}

/// Checks an answer's `X-Qrd-Cluster-Sig`.
///
/// 回应的签名包含本次请求的随机数，旧的回应不能拿来冒充。
pub fn verify_response(pk: &[u8; 32], nonce: &str, body: &[u8], header: &str) -> bool {
    let (Ok(sig), Some(pk)) = (base64::decode(header), sign::PublicKey::from_slice(pk)) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, &response_message(nonce, body), &pk)
}

/// Whether `ip` may call the cluster interface: an address the peer's host
/// name resolves to (any address in the same /64 for IPv6: the peer's
/// outgoing connections may use a temporary address), or `QRD_CLUSTER_ALLOW`.
///
/// 来源必须是对方域名解析出的地址（IPv6 放宽到同一 /64，因为外连可能用临时
/// 地址），或在 `QRD_CLUSTER_ALLOW` 名单里。
pub fn source_ok(ip: IpAddr, peer_addrs: &[IpAddr], allow: &[IpNetwork]) -> bool {
    let ip = crate::switches::canonical_ip(ip);
    if allow.iter().any(|n| n.contains(ip)) {
        return true;
    }
    peer_addrs.iter().any(|p| {
        let p = crate::switches::canonical_ip(*p);
        match (ip, p) {
            (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
            (a, b) => a == b,
        }
    })
}

/// The peer's addresses, resolved at most every 60 s (again after 5 s when
/// `refresh`: after a DDNS change the first refused request triggers it).
pub async fn peer_addrs(refresh: bool) -> Vec<IpAddr> {
    let Some(peer) = config().peer else {
        return vec![];
    };
    {
        let g = lock(&PEER_ADDRS);
        if let Some(at) = g.0 {
            let age = at.elapsed();
            if age < Duration::from_secs(60) && !(refresh && age > Duration::from_secs(5)) {
                return g.1.clone();
            }
        }
    }
    let Ok(u) = url::Url::parse(&peer) else {
        return vec![];
    };
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_owned();
    let port = u.port().unwrap_or(443);
    let found: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => match hbb_common::tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(it) => it.map(|a| a.ip()).collect(),
            Err(e) => {
                log::warn!("cluster: cannot resolve {host}: {e}");
                vec![]
            }
        },
    };
    let mut g = lock(&PEER_ADDRS);
    *g = (Some(Instant::now()), found.clone());
    found
}

// ------------------------------------------------------------------ used nonces

/// Which replay cache a shared key belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceKind {
    /// One-time signalling proofs (`RDV_PROOFS`).
    Proof = 1,
    /// Sealed login payloads (`Limits::replay`).
    Sealed = 2,
    /// Signed device requests (`Limits::device_nonce`).
    Device = 3,
}

impl NonceKind {
    /// The kind for its wire number (`as u8`); `None` for numbers this build
    /// does not know, which the receiver then ignores.
    pub fn from_u8(v: u8) -> Option<NonceKind> {
        match v {
            1 => Some(NonceKind::Proof),
            2 => Some(NonceKind::Sealed),
            3 => Some(NonceKind::Device),
            _ => None,
        }
    }
}

/// Keys this server accepted recently, for the peer to mark as used too.
struct Ring {
    boot: String,
    seq: u64,
    items: VecDeque<(u64, Instant, u8, String)>,
}

/// As long as the longest window a key is accepted in -- device nonces
/// (`DEVICE_NONCE_TTL`, 600 s) -- so a peer that pulls late still gets every
/// key that could be replayed to it (doc 29, cluster audit F3). A restart of
/// this server, or a link down for longer, still loses keys: residual risk,
/// doc 17 §3.
const RING_KEEP: Duration =
    if crate::ratelimit::DEVICE_NONCE_TTL.as_secs() > crate::ratelimit::REPLAY_TTL.as_secs() {
        crate::ratelimit::DEVICE_NONCE_TTL
    } else {
        crate::ratelimit::REPLAY_TTL
    };
/// Most keys the ring keeps, whatever their age (memory bound).
pub(crate) const RING_MAX: usize = 100_000;

impl Ring {
    fn new() -> Ring {
        Ring {
            boot: crate::account::generate_token()[..12].to_owned(),
            seq: 0,
            items: VecDeque::new(),
        }
    }
    /// Drops keys older than `RING_KEEP` and, past `RING_MAX`, the oldest ones.
    fn prune(&mut self) {
        while let Some((_, t, _, _)) = self.items.front() {
            if t.elapsed() > RING_KEEP || self.items.len() > RING_MAX {
                self.items.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Records a key accepted here (no-op without a cluster peer).
pub fn note_nonce(kind: NonceKind, key: &str) {
    if !enabled() {
        return;
    }
    let mut r = lock(&RING);
    r.seq += 1;
    let s = r.seq;
    r.items
        .push_back((s, Instant::now(), kind as u8, key.to_owned()));
    r.prune();
}

/// Keys after `(boot, seq)`: (this boot, newest seq, keys).
pub fn nonces_since(boot: &str, seq: u64) -> (String, u64, Vec<(u8, String)>) {
    let mut r = lock(&RING);
    r.prune();
    let from = if boot == r.boot { seq } else { 0 };
    let keys = r
        .items
        .iter()
        .filter(|(s, ..)| *s > from)
        .take(5000)
        .map(|(_, _, k, key)| (*k, key.clone()))
        .collect::<Vec<_>>();
    let last = if keys.len() == 5000 {
        // Ship the rest next time.
        r.items
            .iter()
            .filter(|(s, ..)| *s > from)
            .nth(4999)
            .map(|x| x.0)
            .unwrap_or(r.seq)
    } else {
        r.seq
    };
    (r.boot.clone(), last, keys)
}

/// Whether keys after `(boot, seq)` exist.
pub fn nonces_pending(boot: &str, seq: u64) -> bool {
    let r = lock(&RING);
    if boot != r.boot {
        return !r.items.is_empty();
    }
    r.seq > seq
}

/// Marks keys the peer used as used here.
pub fn mark_nonces(limits: &crate::ratelimit::Limits, keys: &[(u8, String)]) {
    for (k, key) in keys {
        match NonceKind::from_u8(*k) {
            Some(NonceKind::Proof) => crate::ratelimit::RDV_PROOFS.mark_used(key),
            Some(NonceKind::Sealed) => limits.replay.mark_used(key),
            Some(NonceKind::Device) => limits.device_nonce.mark_used(key),
            None => {}
        }
    }
}

// ------------------------------------------------------------------ status

/// What the console and `QRDesk-utils cluster status` show.
#[derive(Clone, Debug, Default)]
pub struct Status {
    pub state: &'static str,
    pub since_ms: i64,
    pub last_ok_ms: Option<i64>,
    pub last_error: Option<String>,
    pub fails: u32,
    pub applied: u64,
    pub last_change_ms: Option<i64>,
    pub snapshot_ms: Option<i64>,
    pub conflicts: u64,
    pub peer_role: Option<String>,
    /// The peer's schema and `QRD_REG_PROOF`; `None` from one before schema 12.
    pub peer_schema: Option<i64>,
    pub peer_reg_proof: Option<String>,
    pub inbound_ms: Option<i64>,
}

/// A copy of the current mirror status.
pub fn status() -> Status {
    lock(&STATUS).clone()
}

/// Runs `f` on the status under its lock (the pull loop updates it here).
pub(crate) fn with_status<T>(f: impl FnOnce(&mut Status) -> T) -> T {
    f(&mut lock(&STATUS))
}

/// Console / utils view.
pub fn status_json(s: &Status, cfg: &Config, log: Option<(i64, i64)>) -> Value {
    json!({
        "role": match cfg.role { Role::Primary => "primary", Role::Backup => "backup" },
        "peer": cfg.peer,
        "state": if cfg.peer.is_none() { "off" } else if s.state.is_empty() { "starting" } else { s.state },
        "since": s.since_ms,
        "last_ok": s.last_ok_ms,
        "last_error": s.last_error,
        "fails": s.fails,
        "applied": s.applied,
        "last_change": s.last_change_ms,
        "snapshot": s.snapshot_ms,
        "conflicts": s.conflicts,
        "peer_role": s.peer_role,
        "reg_proof": crate::switches::reg_proof().as_str(),
        "peer_schema": s.peer_schema,
        "peer_reg_proof": s.peer_reg_proof,
        "inbound": s.inbound_ms,
        "log_last": log.map(|l| l.0),
        "log_rows": log.map(|l| l.1),
    })
}

pub use net::{probe_inbound, spawn};

#[cfg(test)]
mod ring_tests {
    #[test]
    fn request_nonces_outlive_the_window() {
        assert!(super::SEEN_TTL.as_secs() > 2 * super::MAX_SKEW_SECS as u64);
    }

    #[test]
    fn ring_outlives_every_acceptance_window() {
        assert!(super::RING_KEEP >= crate::ratelimit::DEVICE_NONCE_TTL);
        assert!(super::RING_KEEP >= crate::ratelimit::REPLAY_TTL);
    }
}
