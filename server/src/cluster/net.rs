//! Cluster interface (handlers) and the pull task.
//!
//! 主备镜像的接口处理与定时拉取任务。请求的签名、来源和重放检查见 `mod.rs`。

use super::store::{self, Change, Role};
use super::{Refusal, Status};
use crate::listener::PeerAddr;
use crate::qrd::{self, QrdState};
use crate::switches::RegProofMode;
use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::{ContentLengthLimit, Extension, Query},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use hbb_common::{log, tokio, ResultType};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Longest a `changes` request waits for something to send.
pub const MAX_WAIT: Duration = Duration::from_secs(25);
/// How often a waiting request looks again.
const POLL_EVERY: Duration = Duration::from_millis(300);

/// The TCP peer of a cluster request, never `X-Forwarded-For`: cluster
/// requests do not come through a proxy, and a too wide `TRUSTED_PROXIES`
/// must not let a LAN host pass the source check (doc 29, cluster audit F9).
/// Without connection info (in-process tests) 0.0.0.0.
pub struct TcpPeer(pub IpAddr);

#[async_trait]
impl<B: Send> axum::extract::FromRequest<B> for TcpPeer {
    type Rejection = std::convert::Infallible;
    async fn from_request(
        req: &mut axum::extract::RequestParts<B>,
    ) -> Result<Self, Self::Rejection> {
        let ip = req
            .extensions()
            .get::<axum::extract::ConnectInfo<PeerAddr>>()
            .map(|c| crate::switches::canonical_ip(c.0 .0.ip()))
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        Ok(TcpPeer(ip))
    }
}

/// Refusal log lines: at most 10 a minute (doc 29, cluster audit F9).
fn refusal_log_due() -> bool {
    lazy_static::lazy_static! {
        static ref W: std::sync::Mutex<(Option<Instant>, u32)> = Default::default();
    }
    let mut w = W.lock().unwrap_or_else(|e| e.into_inner());
    if w.0.map_or(true, |t| t.elapsed() >= Duration::from_secs(60)) {
        *w = (Some(Instant::now()), 0);
    }
    w.1 += 1;
    w.1 <= 10
}

/// Unix time in seconds (the timestamp in the signed cluster header).
fn now_secs() -> i64 {
    qrd::now_ms() / 1000
}

// ------------------------------------------------------------------ server side

fn refuse(code: StatusCode, msg: &str) -> Response {
    (code, axum::Json(json!({ "error": msg }))).into_response()
}

/// Refused requests are alarmed at most once per source per 10 minutes.
fn refusal_alarm_due(ip: IpAddr) -> bool {
    lazy_static::lazy_static! {
        static ref LAST: std::sync::Mutex<HashMap<IpAddr, Instant>> = Default::default();
    }
    let mut m = LAST.lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|_, t| t.elapsed() < Duration::from_secs(600));
    if m.contains_key(&ip) || m.len() > 1000 {
        return false;
    }
    m.insert(ip, Instant::now());
    true
}

/// Common checks of every cluster request; the nonce to sign the answer with.
async fn admit(
    state: &QrdState,
    ip: IpAddr,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(String, sodiumoxide::crypto::sign::SecretKey), Response> {
    let cfg = super::config();
    if state.scheme != "https" {
        return Err(crate::listener::https_required());
    }
    let (Some(_), Some(sk)) = (&cfg.peer, state.sk()) else {
        return Err(refuse(StatusCode::NOT_FOUND, "no cluster"));
    };
    let pk = crate::tls_pinned::public_key(sk);
    let pq = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or(uri.path());
    let header = headers
        .get("x-qrd-cluster")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mut refusal = None;
    if !cfg.any_source {
        let ok = super::source_ok(ip, &super::peer_addrs(false).await, &cfg.allow)
            || super::source_ok(ip, &super::peer_addrs(true).await, &cfg.allow);
        if !ok {
            refusal = Some(Refusal::Source);
        }
    }
    let nonce = match refusal {
        Some(r) => Err(r),
        None => super::verify_request(
            &pk,
            method.as_str(),
            pq,
            body,
            header,
            now_secs(),
            super::first_use,
        ),
    };
    match nonce {
        Ok(n) => Ok((n, sk.clone())),
        Err(r) => {
            if refusal_log_due() {
                log::warn!(
                    "cluster: refused {} {} from {ip}: {}",
                    method,
                    uri.path(),
                    r.as_str()
                );
            }
            if refusal_alarm_due(ip) {
                qrd::insert_server_alarm(
                    state,
                    super::ALARM_REFUSED,
                    &json!({"ip": ip.to_string(), "path": uri.path(), "why": r.as_str()}),
                )
                .await;
            }
            Err(refuse(StatusCode::UNAUTHORIZED, "refused"))
        }
    }
}

/// A JSON answer signed over its body and the request nonce.
fn signed(sk: &sodiumoxide::crypto::sign::SecretKey, nonce: &str, body: Value) -> Response {
    let body = body.to_string();
    let sig = sodiumoxide::crypto::sign::sign_detached(
        &super::response_message(nonce, body.as_bytes()),
        sk,
    );
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&base64::encode(sig.to_bytes())) {
        resp.headers_mut().insert("x-qrd-cluster-sig", v);
    }
    resp
}

/// `GET /api/qrd/cluster/changes?since=&log=&nboot=&nseq=&wait=`.
pub async fn changes(
    Extension(state): Extension<QrdState>,
    TcpPeer(ip): TcpPeer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (nonce, sk) = match admit(&state, ip, &method, &uri, &headers, b"").await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let since: i64 = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(-1);
    let their_log = q.get("log").cloned().unwrap_or_default();
    let nboot = q.get("nboot").cloned().unwrap_or_default();
    let nseq: u64 = q.get("nseq").and_then(|s| s.parse().ok()).unwrap_or(0);
    let wait =
        Duration::from_secs(q.get("wait").and_then(|s| s.parse().ok()).unwrap_or(0)).min(MAX_WAIT);
    match answer_changes(
        &state.db,
        super::role(),
        since,
        &their_log,
        &nboot,
        nseq,
        wait,
        state.peer_map().proofs.mode(),
    )
    .await
    {
        Ok(v) => signed(&sk, &nonce, v),
        Err(e) => crate::api::db_error(&e),
    }
}

/// The body of a `changes` answer (waits up to `wait` for something to send).
pub async fn answer_changes(
    db: &crate::database::Database,
    me: Role,
    since: i64,
    their_log: &str,
    nboot: &str,
    nseq: u64,
    wait: Duration,
    mode: RegProofMode,
) -> hbb_common::ResultType<Value> {
    let log_id = store::log_id(db).await?;
    let start = Instant::now();
    let batch = loop {
        let b = if since < 0 || their_log != log_id {
            let mut b = store::collect(db, i64::MAX).await?;
            b.reset = true;
            b
        } else {
            store::collect(db, since).await?
        };
        if b.reset
            || !b.changes.is_empty()
            || b.next > since
            || super::nonces_pending(nboot, nseq)
            || start.elapsed() >= wait
        {
            break b;
        }
        tokio::time::sleep(POLL_EVERY).await;
    };
    let (boot, last_n, keys) = super::nonces_since(nboot, nseq);
    Ok(json!({
        "log": log_id,
        "role": me.letter(),
        "reset": batch.reset,
        "last": batch.last,
        "next": batch.next,
        "more": batch.more,
        "changes": batch.changes.iter().map(|c| c.to_json()).collect::<Vec<_>>(),
        "nboot": boot,
        "nseq": last_n,
        "nonces": keys.iter().map(|(k, s)| json!([k, s])).collect::<Vec<_>>(),
        // Doc 72 §6.5: whether the two servers can switch, and still agree. Older ones ignore it.
        "schema": crate::database::SCHEMA_VERSION,
        "reg_proof": mode.as_str(),
    }))
}

/// The body of a `snapshot` answer.
pub async fn answer_snapshot(
    db: &crate::database::Database,
    me: Role,
) -> hbb_common::ResultType<Value> {
    let mut body = store::snapshot(db).await?;
    body["log"] = json!(store::log_id(db).await?);
    body["role"] = json!(me.letter());
    Ok(body)
}

/// `GET /api/qrd/cluster/snapshot`.
pub async fn snapshot(
    Extension(state): Extension<QrdState>,
    TcpPeer(ip): TcpPeer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let (nonce, sk) = match admit(&state, ip, &method, &uri, &headers, b"").await {
        Ok(x) => x,
        Err(r) => return r,
    };
    match answer_snapshot(&state.db, super::role()).await {
        Ok(body) => {
            log::info!(
                "cluster: snapshot sent to {ip} (log {}, seq {})",
                body["log"],
                body["seq"]
            );
            signed(&sk, &nonce, body)
        }
        Err(e) => crate::api::db_error(&e),
    }
}

/// `POST /api/qrd/cluster/probe` `{"ip": ..., "port": ...}`: can this
/// server open a TCP connection to the caller's public address?
pub async fn probe(
    Extension(state): Extension<QrdState>,
    TcpPeer(ip): TcpPeer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, 1024>,
) -> Response {
    let (nonce, sk) = match admit(&state, ip, &method, &uri, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let target: Option<IpAddr> = v["ip"].as_str().and_then(|s| s.parse().ok());
    let port = v["port"].as_u64().unwrap_or(0);
    let Some(target) = target.filter(|t| public_ip(*t)) else {
        return refuse(StatusCode::BAD_REQUEST, "ip must be a public address");
    };
    // Doc 29 (cluster audit F7): this project's ports only, two probes at
    // a time -- not a port scanner for whoever holds the key.
    if !probe_port_allowed(port) {
        return refuse(StatusCode::BAD_REQUEST, "bad port");
    }
    static RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    if RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
        RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return refuse(StatusCode::TOO_MANY_REQUESTS, "busy");
    }
    let _slot = Slot;
    let t0 = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect((target, port as u16)),
    )
    .await;
    let out = match r {
        Ok(Ok(_)) => json!({"ok": true, "ms": t0.elapsed().as_millis() as u64}),
        Ok(Err(e)) => json!({"ok": false, "error": e.to_string()}),
        Err(_) => json!({"ok": false, "error": "timeout"}),
    };
    signed(&sk, &nonce, out)
}

/// The largest answer read from the peer: a snapshot holds whole tables,
/// everything else a batch of changes.
pub(crate) fn answer_limit(path_query: &str) -> usize {
    if path_query.starts_with("/api/qrd/cluster/snapshot") {
        256 << 20
    } else {
        16 << 20
    }
}

/// The rendezvous ports of this project (41114-41120 by default, or this
/// server's own).
pub(crate) fn probe_port_allowed(port: u64) -> bool {
    (41114..=41120).contains(&port) || (port > 0 && port == probe_port() as u64)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => crate::ddns::addr::v4_public(v),
        IpAddr::V6(v) => crate::ddns::addr::v6_global(v),
    }
}

// ------------------------------------------------------------------ client side

/// How the pull task reaches the peer (tests plug in an in-process router).
#[async_trait]
pub trait Transport: Send + Sync {
    /// `(status, X-Qrd-Cluster-Sig, body)`.
    async fn call(
        &self,
        method: &str,
        path_query: &str,
        auth: String,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<(u16, String, Vec<u8>), String>;
}

/// HTTPS to `QRD_CLUSTER_PEER`.
pub struct Https {
    base: String,
    http: reqwest::Client,
}

impl Https {
    pub fn new(cfg: &super::Config, server_pk: &[u8; 32]) -> Result<Https, String> {
        let base = cfg.peer.clone().ok_or("no peer")?;
        let b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .no_proxy();
        // The peer's key-bound certificate is accepted too: both servers
        // hold the same key, so QRD_CLUSTER_PEER may be an IP address.
        // Doc 29 (cluster audit F1): only the private CA and that
        // certificate -- the snapshot carries password hashes and device
        // secrets, and a public certificate is one DNS change away.
        let public = super::public_ca_allowed();
        let http =
            match crate::relay_hb::pinned::client(b, cfg.ca_pem.as_deref(), server_pk, public) {
                Ok(c) => c,
                // Non-Linux (development only): the private CA, system roots
                // only when allowed; no key-bound certificate.
                Err(e) if cfg!(any(target_os = "macos", target_os = "windows")) => {
                    log::debug!("cluster: {e}; private CA only");
                    let mut b = reqwest::Client::builder()
                        .connect_timeout(Duration::from_secs(5))
                        .no_proxy()
                        .tls_built_in_root_certs(public);
                    if let Some(pem) = &cfg.ca_pem {
                        for one in crate::relay_hb::pem_certs(pem) {
                            if let Ok(c) = reqwest::Certificate::from_pem(&one) {
                                b = b.add_root_certificate(c);
                            }
                        }
                    }
                    b.build().map_err(|e| e.to_string())?
                }
                Err(e) => return Err(e),
            };
        Ok(Https { base, http })
    }
}

#[async_trait]
impl Transport for Https {
    async fn call(
        &self,
        method: &str,
        path_query: &str,
        auth: String,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<(u16, String, Vec<u8>), String> {
        let url = format!("{}{}", self.base, path_query);
        let mut rq = if method == "POST" {
            self.http.post(url)
        } else {
            self.http.get(url)
        };
        rq = rq.header("x-qrd-cluster", auth).timeout(timeout);
        if let Some(b) = body {
            rq = rq.header("content-type", "application/json").body(b);
        }
        let r = rq.send().await.map_err(|e| e.to_string())?;
        let status = r.status().as_u16();
        let sig = r
            .headers()
            .get("x-qrd-cluster-sig")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        // Doc 29 (cluster audit F8): read at most this much before the
        // signature can be checked.
        let max = answer_limit(path_query);
        if r.content_length().is_some_and(|n| n > max as u64) {
            return Err(format!("answer larger than {max} bytes"));
        }
        let mut r = r;
        let mut bytes = Vec::new();
        while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
            if bytes.len() + chunk.len() > max {
                return Err(format!("answer larger than {max} bytes"));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, sig, bytes.to_vec()))
    }
}

/// One signed call; the verified JSON answer.
pub async fn call_peer(
    t: &dyn Transport,
    sk: &sodiumoxide::crypto::sign::SecretKey,
    method: &str,
    path_query: &str,
    body: Option<Value>,
    timeout: Duration,
) -> Result<Value, String> {
    let nonce = crate::account::generate_token()[..32].to_owned();
    let body = body.map(|b| b.to_string().into_bytes());
    let auth = super::sign_request(
        sk,
        method,
        path_query,
        now_secs(),
        &nonce,
        body.as_deref().unwrap_or(b""),
    );
    let (status, sig, bytes) = t.call(method, path_query, auth, body, timeout).await?;
    if status != 200 {
        let msg = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .unwrap_or_default();
        return Err(format!("HTTP {status} {msg}").trim().to_owned());
    }
    if !super::verify_response(&crate::tls_pinned::public_key(sk), &nonce, &bytes, &sig) {
        return Err("answer not signed with this server's key".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// Where the pull task is.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    /// The peer's change-log id (`store::log_id`: new for a replaced or
    /// restored database).
    pub log: String,
    /// Last change applied from that log.
    pub seq: i64,
}

impl Cursor {
    /// Reads the stored form `<log id>:<seq>`; `None` when malformed.
    pub fn parse(s: &str) -> Option<Cursor> {
        let (l, s) = s.split_once(':')?;
        Some(Cursor {
            log: l.to_owned(),
            seq: s.parse().ok()?,
        })
    }
    /// The stored form, `<log id>:<seq>` (see `parse`).
    pub fn encode(&self) -> String {
        format!("{}:{}", self.log, self.seq)
    }
}

/// `qrd_cluster_meta` key under which the pull cursor into the peer's change
/// log is kept.
pub const CURSOR_KEY: &str = "peer_cursor";

/// What one pull did.
#[derive(Debug, Default)]
pub struct PullResult {
    pub applied: store::Applied,
    pub snapshot: bool,
    pub reset: bool,
    pub more: bool,
}

/// The pull loop's state between rounds.
pub struct Puller {
    pub state: QrdState,
    pub role: Role,
    pub transport: Arc<dyn Transport>,
    pub nboot: String,
    pub nseq: u64,
}

impl Puller {
    /// One `changes` round (waiting up to `wait`).
    pub async fn pull_once(&mut self, wait: Duration) -> Result<PullResult, String> {
        let sk = self
            .state
            .sk()
            .cloned()
            .ok_or("server runs without a key")?;
        let me = self.role;
        let cur = store::meta_get(&self.state.db, CURSOR_KEY)
            .await
            .map_err(|e| e.to_string())?
            .and_then(|s| Cursor::parse(&s));
        let (since, log) = match &cur {
            Some(c) => (c.seq, c.log.clone()),
            None => (-1, String::new()),
        };
        let pq = format!(
            "/api/qrd/cluster/changes?since={since}&log={log}&nboot={}&nseq={}&wait={}",
            self.nboot,
            self.nseq,
            wait.as_secs()
        );
        let v = call_peer(
            self.transport.as_ref(),
            &sk,
            "GET",
            &pq,
            None,
            wait + Duration::from_secs(15),
        )
        .await?;
        let peer_log = v["log"].as_str().unwrap_or("").to_owned();
        // They go back into the next request's URL and into the cursor
        // (doc 29, cluster audit F11): an honest peer sends short hex.
        let hexish = |s: &str| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if !hexish(&peer_log) || !hexish(v["nboot"].as_str().unwrap_or("")) {
            return Err("malformed log or nboot in the answer".into());
        }
        let peer_role = v["role"].as_str().unwrap_or("").to_owned();
        super::with_status(|s| {
            s.peer_role = Some(peer_role.clone());
            s.peer_schema = v["schema"].as_i64();
            s.peer_reg_proof = v["reg_proof"]
                .as_str()
                .map(|m| m.chars().take(16).collect());
        });
        if peer_role == me.letter() {
            return Err(format!(
                "the peer has the same role ({}); exactly one server must set QRD_ROLE=backup",
                if me == Role::Primary {
                    "primary"
                } else {
                    "backup"
                }
            ));
        }
        let keys: Vec<(u8, String)> = v["nonces"]
            .as_array()
            .map(|a| {
                a.iter()
                    .take(super::RING_MAX)
                    .filter_map(|x| Some((x[0].as_u64()? as u8, x[1].as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        super::mark_nonces(&self.state.limits, &keys);
        self.nboot = v["nboot"].as_str().unwrap_or("").to_owned();
        self.nseq = v["nseq"].as_u64().unwrap_or(0);
        let mut out = PullResult::default();
        if v["reset"].as_bool().unwrap_or(false) || peer_log != log {
            out.reset = true;
            if me == Role::Backup {
                self.take_snapshot(&sk).await?;
                out.snapshot = true;
            } else {
                // The primary never replaces its data from the backup: it
                // starts reading the backup's log from now on.
                let last = v["last"].as_i64().unwrap_or(0);
                if cur.is_some() {
                    log::warn!(
                        "cluster: the backup's log cannot continue from our position; changes made on the \
                         backup before now are not copied here"
                    );
                }
                store::meta_set(
                    &self.state.db,
                    CURSOR_KEY,
                    &Cursor {
                        log: peer_log,
                        seq: last,
                    }
                    .encode(),
                )
                .await
                .map_err(|e| e.to_string())?;
            }
            return Ok(out);
        }
        // The peer serves at most `BATCH`; far more is a bug or not the peer
        // (doc 29, cluster audit F8). Cutting it short would move the cursor
        // past changes not applied, so the whole answer is refused.
        let raw = v["changes"].as_array().map(|a| a.as_slice()).unwrap_or(&[]);
        if raw.len() as i64 > store::BATCH * 2 {
            return Err(format!("{} changes in one answer", raw.len()));
        }
        let changes: Vec<Change> = raw.iter().filter_map(Change::from_json).collect();
        let next = v["next"].as_i64().unwrap_or(since);
        let newest = changes.iter().map(|c| c.at).max();
        let applied = store::apply(
            &self.state.db,
            me,
            self.state.peer_map().proofs.mirror_guard(),
            changes,
            Some((
                CURSOR_KEY.to_owned(),
                Cursor {
                    log: peer_log,
                    seq: next,
                }
                .encode(),
            )),
        )
        .await
        .map_err(|e| e.to_string())?;
        after_apply(&self.state, &applied).await;
        super::with_status(|s| {
            s.applied += (applied.written + applied.deleted) as u64;
            if newest.is_some() {
                s.last_change_ms = newest;
            }
        });
        out.applied = applied;
        out.more = v["more"].as_bool().unwrap_or(false);
        Ok(out)
    }

    /// Fetches the peer's full snapshot and replaces the local account data with
    /// it, moving the cursor to the snapshot's log position (backup only: the
    /// primary never replaces its own data).
    async fn take_snapshot(
        &mut self,
        sk: &sodiumoxide::crypto::sign::SecretKey,
    ) -> Result<(), String> {
        let v = call_peer(
            self.transport.as_ref(),
            sk,
            "GET",
            "/api/qrd/cluster/snapshot",
            None,
            Duration::from_secs(120),
        )
        .await?;
        let log = v["log"].as_str().unwrap_or("").to_owned();
        let seq = v["seq"].as_i64().ok_or("snapshot without seq")?;
        let before = keys(&self.state.db).await.map_err(|e| e.to_string())?;
        let n = store::apply_snapshot(
            &self.state.db,
            v,
            (
                CURSOR_KEY.to_owned(),
                Cursor {
                    log: log.clone(),
                    seq,
                }
                .encode(),
            ),
        )
        .await
        .map_err(|e| e.to_string())?;
        log::warn!("cluster: replaced the account data with the primary's snapshot ({n} rows, log {log} at {seq})");
        crate::relays::reload(&self.state.db).await;
        crate::templimit::refresh(&self.state.db).await;
        qrd::refresh_device_users(&self.state.db).await;
        self.state.peer_map().reload_from_db(None).await;
        // A key replaced by a release (doc 72 §6.4) may be learned this way too: the machine with
        // the old one is not that device any more.
        // 放行后的新密钥（设计 72 §6.4）也可能随快照而来：持有旧密钥的机器不再是那台设备。
        match keys(&self.state.db).await {
            Ok(now) => {
                for (id, old) in &before {
                    if now.get(id).is_some_and(|new| new != old) {
                        self.state.peer_map().rekeyed(id).await;
                    }
                }
            }
            Err(e) => log::warn!("cluster: reading the devices' keys failed: {e}"),
        }
        // Doc 49 R-1: the table was replaced; QRD_MAX_PEERS reads the count.
        if let Err(e) = self.state.peer_map().recount().await {
            log::warn!("cluster: counting device rows failed: {e}");
        }
        super::with_status(|s| s.snapshot_ms = Some(qrd::now_ms()));
        Ok(())
    }
}

/// The key of every device.
async fn keys(db: &crate::database::Database) -> ResultType<HashMap<String, Vec<u8>>> {
    use std::ops::DerefMut;
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as("select id, pk from peer")
        .fetch_all(db.conn().await?.deref_mut())
        .await?;
    Ok(rows.into_iter().collect())
}

/// Reloads what depends on applied rows and raises conflict alarms.
async fn after_apply(state: &QrdState, a: &store::Applied) {
    if a.tables
        .iter()
        .any(|t| t == "qrd_relay" || t == "qrd_idsrv")
    {
        crate::relays::reload(&state.db).await;
    }
    if a.tables.iter().any(|t| t == "qrd_temp_limit") {
        crate::templimit::refresh(&state.db).await;
    }
    if a.tables.iter().any(|t| t == "peer" || t == "user") {
        // Device -> account map (blacklist, same-account checks).
        qrd::refresh_device_users(&state.db).await;
    }
    if a.tables.iter().any(|t| t == "peer") {
        // Doc 49 R-1: mirrored rows do not go through `update_pk`, which
        // counts the rows QRD_MAX_PEERS is checked against.
        if let Err(e) = state.peer_map().recount().await {
            log::warn!("cluster: counting device rows failed: {e}");
        }
    }
    if !a.peers.is_empty() {
        // Doc 29 cluster audit F14: the rendezvous cache follows the rows.
        state.peer_map().reload_from_db(Some(&a.peers)).await;
    }
    for id in &a.released {
        // The machine with the old key is not that device any more.
        state.peer_map().rekeyed(id).await;
    }
    for store::Refused { id, pk } in &a.refused {
        // The device changed its key here a moment ago and the backup has not heard of it yet.
        // 设备刚在这里换过密钥，备用服务器还没收到而已。
        if state.peer_map().proofs.rekey.is_before(id, pk) {
            log::info!("cluster: the backup still had the previous key of device {id}");
            continue;
        }
        log::warn!(
            "cluster: the backup changed the key of device {id} or deleted it; kept, and sent back"
        );
        // The backup sends it again with every change of the row there: at most one an hour.
        // 那边的记录每变一次就会再发一次：每台设备每小时至多告警一次。
        if !state
            .peer_map()
            .proofs
            .rekey
            .alarm_due(&format!("backup|{id}"))
        {
            continue;
        }
        qrd::record_server_alarm(
            state,
            qrd::ALARM_BACKUP_KEY,
            json!({"id": id}),
            format!("【QRDesk】{}：{id}", qrd::alarm_name(qrd::ALARM_BACKUP_KEY)),
            format!("cluster|key|{id}"),
        )
        .await;
    }
    for id in &a.conflicts {
        super::with_status(|s| s.conflicts += 1);
        log::warn!("cluster: device {id} is a different installation on the two servers; the first one registered is kept");
        qrd::record_server_alarm(
            state,
            super::ALARM_CONFLICT,
            json!({"id": id}),
            format!("【QRDesk】集群镜像：设备 {id} 在两台服务器上是不同的安装，保留先注册的那个"),
            format!("cluster|conflict|{id}"),
        )
        .await;
    }
}

/// The pull loop: long polls, backs off on failure, raises 2012 after
/// `DOWN_AFTER` failures in a row and once more when the peer is back.
pub async fn run(mut p: Puller) {
    let mut fails = 0u32;
    loop {
        match p.pull_once(MAX_WAIT).await {
            Ok(r) => {
                let was_down = fails >= super::DOWN_AFTER;
                fails = 0;
                let now = qrd::now_ms();
                set_state("ok", None, 0, Some(now));
                if was_down {
                    log::warn!("cluster: peer reachable again");
                    qrd::record_server_alarm(
                        &p.state,
                        super::ALARM_PEER_DOWN,
                        json!({"recovered": true, "peer": super::config().peer}),
                        "【QRDesk】集群对端已恢复连通".to_owned(),
                        "cluster|peer".to_owned(),
                    )
                    .await;
                }
                if r.reset || r.more {
                    continue;
                }
            }
            Err(e) => {
                fails += 1;
                log::warn!("cluster: pull failed ({fails}): {e}");
                set_state(
                    if fails >= super::DOWN_AFTER {
                        "unreachable"
                    } else {
                        "retrying"
                    },
                    Some(e.clone()),
                    fails,
                    None,
                );
                if fails == super::DOWN_AFTER {
                    qrd::record_server_alarm(
                        &p.state,
                        super::ALARM_PEER_DOWN,
                        json!({"recovered": false, "peer": super::config().peer, "error": e}),
                        format!("【QRDesk】集群对端连续 {} 次连不上：{e}", super::DOWN_AFTER),
                        "cluster|peer".to_owned(),
                    )
                    .await;
                }
                let wait = [2u64, 5, 10, 30][(fails as usize - 1).min(3)];
                tokio::time::sleep(Duration::from_secs(wait)).await;
            }
        }
        persist_status(&p.state).await;
    }
}

/// Updates the pull state shown in the status: `since_ms` moves only when
/// the state changes; an error or success time is kept until replaced.
fn set_state(state: &'static str, err: Option<String>, fails: u32, ok_at: Option<i64>) {
    super::with_status(|s: &mut Status| {
        if s.state != state {
            s.state = state;
            s.since_ms = qrd::now_ms();
        }
        s.fails = fails;
        if err.is_some() {
            s.last_error = err;
        }
        if ok_at.is_some() {
            s.last_ok_ms = ok_at;
        }
    });
}

/// Saved for `QRDesk-utils cluster status`: at once when the state changes,
/// otherwise at most every 10 s.
async fn persist_status(state: &QrdState) {
    lazy_static::lazy_static! {
        static ref LAST: std::sync::Mutex<(Option<Instant>, &'static str)> = Default::default();
    }
    let st = super::status();
    {
        let mut l = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if l.1 == st.state
            && l.0
                .map(|t| t.elapsed() < Duration::from_secs(10))
                .unwrap_or(false)
        {
            return;
        }
        *l = (Some(Instant::now()), st.state);
    }
    let v = super::status_json(&st, &super::config(), None);
    let _ = store::meta_set(&state.db, "status", &v.to_string()).await;
}

// ------------------------------------------------------------------ probe, spawn

lazy_static::lazy_static! {
    static ref CLIENT: std::sync::Mutex<Option<(Arc<dyn Transport>, sodiumoxide::crypto::sign::SecretKey)>> =
        Default::default();
}

/// DDNS inbound check (doc 17 §4.4): asks the peer to connect to `ip:port`.
/// `None`: no cluster peer, or the peer could not be asked.
pub async fn probe_inbound(ip: IpAddr, port: u16) -> Option<bool> {
    let (t, sk) = CLIENT.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    match call_peer(
        t.as_ref(),
        &sk,
        "POST",
        "/api/qrd/cluster/probe",
        Some(json!({"ip": ip.to_string(), "port": port})),
        Duration::from_secs(15),
    )
    .await
    {
        Ok(v) => {
            let ok = v["ok"].as_bool().unwrap_or(false);
            if ok {
                super::with_status(|s| s.inbound_ms = Some(qrd::now_ms()));
            } else {
                log::warn!("cluster: the peer cannot reach {ip}:{port}: {}", v["error"]);
            }
            Some(ok)
        }
        Err(e) => {
            log::warn!("cluster: inbound probe of {ip}:{port} not done: {e}");
            None
        }
    }
}

/// The rendezvous port the inbound probe targets.
pub fn probe_port() -> u16 {
    PROBE_PORT.load(std::sync::atomic::Ordering::Relaxed)
}

static PROBE_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// Reads the configuration, records this node's origin, purges old log
/// entries hourly and, with a peer, starts the pull task.
pub fn spawn(state: QrdState, rendezvous_port: i32, tls_cert: &str) {
    PROBE_PORT.store(rendezvous_port as u16, std::sync::atomic::Ordering::Relaxed);
    let (cfg, cfg_ok) = match super::config_from(crate::common::get_arg, tls_cert) {
        Ok(c) => (c, true),
        Err(e) => {
            log::error!(
                "cluster: {e}; running without a cluster peer until the configuration is fixed"
            );
            (super::Config::default(), false)
        }
    };
    super::set_config(cfg.clone());
    let db = state.db.clone();
    tokio::spawn(async move {
        // Doc 29 (cluster audit F10): a broken configuration keeps the
        // recorded role -- a backup must not start marking its rows 'P'.
        if cfg_ok {
            if let Err(e) = store::set_origin(&db, cfg.role).await {
                log::error!("cluster: cannot record the role: {e}");
            }
        }
        loop {
            match store::purge(&db, qrd::now_ms()).await {
                Ok((a, b)) if a + b > 0 => {
                    log::info!("cluster: purged {a} log entries, {b} tombstones")
                }
                Ok(_) => {}
                Err(e) => log::warn!("cluster: purge failed: {e}"),
            }
            // `set_origin` does this too. Here for a start where that failed or, the
            // configuration being broken, was left out.
            // `set_origin` 里也做；这里补上它失败、或因配置有误而没有执行的情况。
            if let Err(e) = crate::totp::fill_marks(&db).await {
                log::error!("two-step verification: accounts not marked: {e}");
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    let Some(peer) = cfg.peer.clone() else { return };
    let Some(sk) = state.sk().cloned() else {
        log::error!("cluster: QRD_CLUSTER_PEER is set but the server has no key; not mirroring");
        return;
    };
    let t: Arc<dyn Transport> = match Https::new(&cfg, &crate::tls_pinned::public_key(&sk)) {
        Ok(h) => Arc::new(h),
        Err(e) => {
            log::error!("cluster: {e}");
            return;
        }
    };
    *CLIENT.lock().unwrap_or_else(|e| e.into_inner()) = Some((t.clone(), sk));
    log::info!(
        "cluster: {} server, mirroring with {peer}",
        if cfg.role == Role::Backup {
            "backup"
        } else {
            "primary"
        }
    );
    tokio::spawn(run(Puller {
        state,
        role: cfg.role,
        transport: t,
        nboot: String::new(),
        nseq: 0,
    }));
}
