//! LOCAL FORK: the HTTP API the client's login dialog and address book expect.
//!
//! The client talks to `api-server`, which it derives as
//! `<rendezvous host>:<port - 2>` = **21114** when unset. Serving that port here
//! means an existing client finds this automatically, with no extra
//! configuration -- and it is the same port whose absence used to produce a
//! failed heartbeat every 18 seconds.
//!
//! Only the endpoints the open-source client actually needs are implemented.
//! Anything else 404s, which is not a gap: `AbModel` probes
//! `/api/ab/personal` and falls back to "legacy mode" on 404, where the whole
//! address book is one JSON document behind `GET/POST /api/ab`. Upstream added
//! that fallback for older servers; we are deliberately on that path.
//!
//! `axum` was already in Cargo.toml but unreferenced, so this adds no dependency.
//!
//! # Transport
//!
//! legacy 1.8.0: served twice -- plain HTTP on `<port-2>` (scope limited by
//! `QRD_PLAIN_API`) and HTTPS on `QRD_TLS_PORT` (default `<port+4>`), both
//! terminated here; see listener.rs. Password-bearing requests may additionally
//! be sealed to the server key, and `QRD_LOGIN_PLAIN` decides whether an
//! unsealed one is accepted at all.
//!
//! 账号 API：登录、地址簿、改密码等。带密码的请求可以再加密给服务器公钥；
//! 没有加密的请求是否接受，由 `QRD_LOGIN_PLAIN` 决定。
//! 除登录、健康检查等少数接口外都要 Bearer 令牌，或设备签名（见 `qrd.rs`）。

use crate::account;
use crate::database::{self, Database, TokenKind, User};
use crate::listener::{self, ClientIp};
use crate::ratelimit::Limits;
use crate::switches::{self, LoginPlain};
use axum::{
    extract::{ContentLengthLimit, Extension},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{log, sealed, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::{box_, hash::sha256, sign};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

/// Request body caps (DoS hardening). A request without Content-Length is answered 411.
pub const JSON_LIMIT: u64 = 64 * 1024;
/// Body cap for `/api/ab` (the address book).
pub const AB_LIMIT: u64 = 1024 * 1024;
/// Device-signed endpoints that take the raw body (heartbeat, audit, sysinfo,
/// update report, bind).
pub const DEVICE_LIMIT: u64 = 256 * 1024;

/// Shared state of the account API handlers.
#[derive(Clone)]
pub struct ApiState {
    pub db: Database,
    pub limits: Arc<Limits>,
    /// The server's signing key, converted once into the curve25519 pair sealed
    /// boxes need. `None` when the server runs without a key, in which case the
    /// encrypted path is simply unavailable.
    box_keys: Option<Arc<(box_::PublicKey, box_::SecretKey)>>,
}

impl ApiState {
    /// Builds the state; without a server key, sealed logins cannot be opened.
    pub fn new(db: Database, sk: Option<sign::SecretKey>, limits: Arc<Limits>) -> Self {
        let box_keys = sk.and_then(|sk| match sealed::server_box_sk(&sk) {
            Ok(pair) => Some(Arc::new(pair)),
            Err(e) => {
                log::error!("cannot derive box keys from server key: {e}");
                None
            }
        });
        Self {
            db,
            limits,
            box_keys,
        }
    }

    /// Open a sealed request, returning the plaintext.
    fn unseal(&self, sealed_b64: &str) -> Option<Vec<u8>> {
        let keys = self.box_keys.as_ref()?;
        sealed::open_with(sealed_b64, &keys.0, &keys.1).ok()
    }
}

/// `{"error": msg}` with the given status.
pub(crate) fn json_err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

/// 429 `rate_limited`.
pub(crate) fn rate_limited() -> Response {
    json_err(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
}

/// Maps a database error to 503 (pool busy) or 500, logging it.
pub(crate) fn db_error(e: &hbb_common::anyhow::Error) -> Response {
    if database::is_busy(e) {
        json_err(StatusCode::SERVICE_UNAVAILABLE, "server_busy")
    } else {
        log::error!("database error: {e}");
        json_err(StatusCode::INTERNAL_SERVER_ERROR, "Server error")
    }
}

/// The client sends `Authorization: Bearer <token>`.
pub(crate) fn token_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("authorization")?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let t = token.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Bearer authentication for every user endpoint: api tokens only (an rdv
/// token, which travels in plaintext signalling, is never a Bearer),
/// enabled accounts only, at most `BEARER_PER_MIN` calls per token.
/// A busy database is 503, not 401: a 401 makes the client sign out.
///
/// 用户接口的统一鉴权：只认 api 令牌（rdv 令牌会在明文信令里出现，不能当
/// Bearer 用）、只认启用的账号，并按令牌限速。
/// 数据库忙时答 503 而不是 401，因为客户端收到 401 会退出登录。
pub(crate) async fn bearer(
    db: &Database,
    limits: &Limits,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<User, Response> {
    let Some(token) = token_from_headers(headers) else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "Not authenticated"));
    };
    // Tokens that do not resolve are counted per client IP, and an IP out
    // of budget is refused before the database is asked -- rotating random
    // tokens buys neither fresh buckets nor unlimited lookups.
    let ip_key = crate::ratelimit::ip_key(ip);
    if !limits.bearer_fail.has_budget(&ip_key) {
        return Err(rate_limited());
    }
    match db.user_by_token(&token, &[TokenKind::Api]).await {
        Ok(Some(u)) => {
            if !limits.bearer.allow(&database::token_hash(&token)) {
                log::warn!(
                    "{} over {} API calls/min",
                    u.name,
                    crate::ratelimit::BEARER_PER_MIN
                );
                return Err(rate_limited());
            }
            Ok(u)
        }
        Ok(None) => {
            if !limits.bearer_fail.allow(&ip_key) {
                log::warn!("{ip}: too many requests with unknown tokens");
            }
            Err(json_err(StatusCode::UNAUTHORIZED, "Not authenticated"))
        }
        Err(e) => Err(db_error(&e)),
    }
}

/// Unseal `{"sealed": ...}` or apply the plaintext policy. `Err` is the reply.
///
/// 解开加密的请求体，或按策略决定是否接受明文。加密本身不防重放：时间戳限定
/// 有效期，重放缓存再堵住有效期内的重复提交。
#[allow(clippy::result_large_err)]
fn open_body(
    state: &ApiState,
    ip: IpAddr,
    body: Value,
    what: &str,
) -> Result<(Value, Option<box_::PublicKey>), Response> {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    let Some(sealed_b64) = body["sealed"].as_str() else {
        let allowed = match switches::login_plain() {
            LoginPlain::Yes => true,
            LoginPlain::Loopback => switches::is_loopback(ip),
            LoginPlain::No => false,
        };
        if !allowed {
            log::warn!("{what}: plaintext request from {ip} refused (QRD_LOGIN_PLAIN)");
            return Err(ok(json!({"error": "Encrypted login required"})));
        }
        return Ok((body, None));
    };
    let Some(plain) = state.unseal(sealed_b64) else {
        log::warn!("{what}: could not decrypt sealed payload from {ip}");
        return Err(ok(json!({"error": "Decryption failed"})));
    };
    let Ok(v) = serde_json::from_slice::<Value>(&plain) else {
        return Err(ok(json!({"error": "Malformed payload"})));
    };
    let ts = v["ts"].as_i64().unwrap_or(0);
    if !sealed::timestamp_acceptable(ts) {
        // A sealed box on its own is replayable; the stamp bounds it...
        log::warn!("{what}: stale timestamp {ts} from {ip}");
        return Err(ok(json!({"error": "Stale request"})));
    }
    // ...and the replay cache closes the window inside the stamp's tolerance.
    let key: String = sha256::hash(sealed_b64.as_bytes())
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !state.limits.replay.first_use(&key) {
        log::warn!("{what}: replayed sealed payload from {ip}");
        return Err(ok(json!({"error": "Stale request"})));
    }
    crate::cluster::note_nonce(crate::cluster::NonceKind::Sealed, &key);
    let reply_pk = match v["reply_pk"].as_str().map(sealed::decode_pk) {
        Some(Ok(pk)) => Some(pk),
        Some(Err(_)) => return Err(ok(json!({"error": "Bad reply key"}))),
        None => None,
    };
    Ok((v, reply_pk))
}

/// Shape the client's `UserPayload.fromJson` expects.
fn user_payload(u: &User) -> Value {
    json!({
        "name": u.name,
        "display_name": u.name,
        "email": u.email.clone().unwrap_or_default(),
        "note": "",
        "status": u.status,
        "is_admin": u.is_admin,
        "avatar": "",
    })
}

// -------------------------------------------------------------------- handlers

/// `POST /api/login`: password login (sealed or, if allowed, plain); returns the api and rdv tokens.
///
/// 顺序是：按 IP 限速、解密、锁定检查、减速、最后才算密码散列，
/// 越便宜的检查越靠前，猜密码的请求拖不垮服务。
async fn login(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    let limits = &state.limits;
    if !limits.login.ip_allowed(ip) {
        log::warn!("login: request rate exceeded from {ip}");
        return rate_limited();
    }
    // Encrypted form: {"sealed": "<base64>"} where the plaintext carries the
    // usual fields plus `ts` (anti-replay) and `reply_pk` (where to seal the
    // answer). legacy 1.8 always sends this; legacy 1.7 and earlier send the
    // plaintext form, which `QRD_LOGIN_PLAIN` can restrict to loopback or
    // refuse once every device runs legacy 1.8.
    let (body, reply_pk) = match open_body(&state, ip, body, "login") {
        Ok(x) => x,
        Err(r) => return r,
    };

    let name = body["username"].as_str().unwrap_or("").trim().to_owned();
    let password = body["password"].as_str().unwrap_or("").to_owned();
    let device_id = body["id"].as_str().unwrap_or("").to_owned();

    if name.is_empty() || password.is_empty() {
        return ok(json!({"error": "Username or password is empty"}));
    }

    if limits.login.locked(&name, ip) {
        if limits.login.should_log(ip).is_some() {
            log::warn!("login locked out for {name} from {ip}");
        }
        return ok(json!({"error": "Too many failed attempts, try again later"}));
    }
    // A name under sustained attack answers slower -- before taking a hash
    // permit, so the waiting does not occupy the hash workers.
    if let Some(d) = limits.login.name_delay(&name) {
        tokio::time::sleep(d).await;
    }

    let outcome = account::authenticate(&state.db, &limits.hash, &name, &password).await;
    let user = match outcome {
        Ok(Some(user)) => {
            // A legacy pre-1.8 deployment may still carry admin/admin. It keeps
            // working from the server itself (so nobody is locked out), never
            // from anywhere else.
            if account::default_password_refused(&password, ip) {
                log::error!(
                    "login for {name} from {ip} refused: the account still has the default password; \
                     change it on the server with: QRDesk-utils user passwd {name}"
                );
                None
            } else {
                Some(user)
            }
        }
        Ok(None) => None,
        Err(account::AuthError::Busy) => {
            log::warn!("login: hash workers busy, refusing {name} from {ip}");
            return rate_limited();
        }
        Err(account::AuthError::Db(e)) => return db_error(&e),
    };

    let Some(user) = user else {
        limits.login.note_failure(&name, ip);
        if let Some(folded) = limits.login.should_log(ip) {
            if folded > 0 {
                log::warn!("login failed: {name} from {ip} (+{folded} more from this IP in the last minute)");
            } else {
                log::warn!("login failed: {name} from {ip}");
            }
        }
        // One message for "no such user" and "wrong password" alike, so the
        // response cannot be used to discover which usernames exist.
        return ok(json!({"error": "Wrong username or password"}));
    };
    limits.login.clear(&name, ip);
    match account::issue_tokens(&state.db, &user, &device_id).await {
        Ok(t) => {
            log::info!("login ok: {name} from device {device_id} ({ip})");
            let payload = json!({
                "access_token": t.api,
                // The signalling credential. legacy 1.7 clients ignore it.
                "rdv_token": t.rdv,
                // This server takes one-time proofs for that token.
                "rdv_proof": "p1",
                // The client treats this literal as "logged in".
                "type": "access_token",
                "user": user_payload(&user),
            });
            // Seal the answer to the caller's one-shot key, so the tokens are
            // no more readable on the wire than the password was.
            match reply_pk {
                Some(pk) => {
                    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    ok(json!({"sealed": sealed::seal_to(&bytes, &pk)}))
                }
                None => ok(payload),
            }
        }
        Err(e) => {
            if database::is_busy(&e) {
                return db_error(&e);
            }
            log::error!("issue token failed: {e}");
            ok(json!({"error": "Server error"}))
        }
    }
}

/// `POST /api/currentUser`: the account behind the Bearer token.
async fn current_user(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => (StatusCode::OK, Json(user_payload(&u))).into_response(),
        Err(r) => r,
    }
}

/// `POST /api/logout`: revokes the presented token and its sibling.
///
/// 同时吊销本次登录的 api 和 rdv 两个令牌。
async fn logout(Extension(state): Extension<ApiState>, headers: HeaderMap) -> Response {
    if let Some(token) = token_from_headers(&headers) {
        // Deletes the presented token and its sibling (api + rdv of one login).
        let _ = state.db.delete_token(&token).await;
    }
    (StatusCode::OK, Json(json!({}))).into_response()
}

/// Address book, legacy shape: the whole book as one JSON document per account.
///
/// The client probes `/api/ab/personal` first and drops into this mode when that
/// 404s, which it does here. Upstream keeps the fallback for older servers; we
/// use it deliberately, because a single document is all a handful of devices
/// needs and it avoids reimplementing the Pro server's multi-book API.
///
/// Reply shape is `{"data": "<json string>"}` -- note `data` is a *string*
/// containing JSON, not nested JSON. An empty book answers `null`, which the
/// client treats as "no entries" rather than an error.
async fn get_ab(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let user = match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match state.db.get_user_ab(&user.guid).await {
        Ok(Some(ab)) if !ab.is_empty() => {
            (StatusCode::OK, Json(json!({ "data": ab }))).into_response()
        }
        Ok(_) => (StatusCode::OK, Json(Value::Null)).into_response(),
        Err(e) => {
            log::error!("get_ab failed: {e}");
            (StatusCode::OK, Json(json!({"error": "Server error"}))).into_response()
        }
    }
}

/// Replace the whole book. The client sends the complete document every time, so
/// there is nothing to merge -- and merging would be wrong, since a deletion is
/// expressed only by the entry's absence.
async fn post_ab(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, AB_LIMIT>,
) -> Response {
    let user = match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let data = body["data"].as_str().unwrap_or("");
    match state.db.set_user_ab(&user.guid, data).await {
        Ok(_) => {
            log::debug!(
                "address book saved for {} ({} bytes)",
                user.name,
                data.len()
            );
            // Success is an empty body; the client checks for exactly that.
            (StatusCode::OK, Json(Value::Null)).into_response()
        }
        Err(e) => {
            log::error!("set_ab failed: {e}");
            (StatusCode::OK, Json(json!({"error": "Server error"}))).into_response()
        }
    }
}

/// Change one's own password while signed in.
///
/// Distinct from the admin CLI reset: this one requires the current password, so
/// a stolen token alone cannot lock the owner out. Every token is dropped
/// afterwards, including the caller's -- signing back in is the proof the change
/// took effect.
///
/// The current password is checked like a login (1.0 b31): the same
/// per-IP rate, (name, IP) and account lockouts, and a wrong one counts as a
/// failed login -- otherwise a stolen token would allow unlimited guessing
/// of the account password.
///
/// 必须提供当前密码，只偷到令牌的人改不了密码；错误次数按登录失败计入锁定。
/// 改完吊销该账号的全部令牌，包括当前这个。
async fn change_password(
    Extension(state): Extension<ApiState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    // S6b (doc 17 §9 item 1): only the primary changes passwords -- it alone
    // can revoke the old tokens on both servers at once.
    if crate::cluster::is_backup() {
        return ok(json!({"error": crate::cluster::backup_refusal()}));
    }
    let user = match bearer(&state.db, &state.limits, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    // Same sealed / plaintext rules as login: this carries passwords.
    let (body, _) = match open_body(&state, ip, body, "password") {
        Ok(x) => x,
        Err(r) => return r,
    };

    let old = body["old_password"].as_str().unwrap_or("").to_owned();
    let new = body["new_password"].as_str().unwrap_or("").to_owned();
    if account::check_new_password(&new).is_err() {
        return ok(json!({"error": "New password is too short"}));
    }
    let limits = &state.limits;
    if !limits.login.ip_allowed(ip) {
        log::warn!("password change: request rate exceeded from {ip}");
        return rate_limited();
    }
    if limits.login.locked(&user.name, ip) {
        if limits.login.should_log(ip).is_some() {
            log::warn!("password change locked out for {} from {ip}", user.name);
        }
        return ok(json!({"error": "Too many failed attempts, try again later"}));
    }
    if let Some(d) = limits.login.name_delay(&user.name) {
        tokio::time::sleep(d).await;
    }
    let enc = user.password.clone();
    let gate = &limits.hash;
    let verified = match gate.run(move || account::verify_password(&old, &enc)).await {
        Ok(v) => v,
        Err(_) => return rate_limited(),
    };
    if !verified {
        limits.login.note_failure(&user.name, ip);
        log::warn!(
            "password change refused for {} from {ip}: wrong current password",
            user.name
        );
        return ok(json!({"error": "Current password is wrong"}));
    }
    limits.login.clear(&user.name, ip);
    let hash = match gate.run(move || account::hash_password(&new)).await {
        Ok(Ok(h)) => h,
        Ok(Err(_)) => return ok(json!({"error": "Server error"})),
        Err(_) => return rate_limited(),
    };
    match state.db.set_user_password(&user.guid, &hash).await {
        Ok(_) => {
            account::on_password_changed(&user.name);
            log::info!(
                "password changed for {}; all sessions signed out",
                user.name
            );
            ok(json!({"ok": true}))
        }
        Err(e) => {
            log::error!("set password failed: {e}");
            ok(json!({"error": "Server error"}))
        }
    }
}

/// No third-party sign-in here. The client expects a list and handles empty.
async fn login_options() -> Json<Value> {
    Json(json!([]))
}

/// `GET /api/health`: liveness probe.
async fn health() -> &'static str {
    "ok"
}

/// The full API router: account endpoints plus the device API, with body limits.
pub fn router(state: ApiState, qrd: crate::qrd::QrdState) -> Router {
    use crate::qrd;
    Router::new()
        // LOCAL FORK (legacy 1.6.0): device API, see qrd.rs.
        .route("/api/qrd/caps", get(qrd::caps))
        .route("/api/qrd/relay/hb", post(qrd::relay_hb))
        .route(
            "/api/qrd/cluster/changes",
            get(crate::cluster::net::changes),
        )
        .route(
            "/api/qrd/cluster/snapshot",
            get(crate::cluster::net::snapshot),
        )
        .route("/api/qrd/cluster/probe", post(crate::cluster::net::probe))
        .route("/api/heartbeat", post(qrd::heartbeat))
        .route("/api/sysinfo", post(qrd::sysinfo))
        .route("/api/sysinfo_ver", post(qrd::sysinfo_ver))
        .route("/api/audit/conn", post(qrd::audit_conn))
        .route("/api/audit/file", post(qrd::audit_file))
        .route("/api/audit/alarm", post(qrd::audit_alarm))
        .route("/api/qrd/bind", post(qrd::bind))
        .route("/api/qrd/wake", post(qrd::wake))
        .route("/api/qrd/wake/:task", get(qrd::wake_status))
        .route("/api/qrd/audit", get(qrd::audit_list))
        .route("/api/qrd/disconnect", post(qrd::disconnect))
        .route(
            "/api/qrd/notify",
            get(qrd::notify_get).post(qrd::notify_set),
        )
        .route("/api/qrd/notify/test", post(qrd::notify_test))
        .route(
            "/api/qrd/blacklist",
            get(qrd::blacklist_get).post(qrd::blacklist_set),
        )
        .route("/api/qrd/update/check", post(crate::qrd_update::check))
        .route(
            "/api/qrd/update/file/:platform/:build",
            get(crate::qrd_update::file),
        )
        .route("/api/qrd/update/report", post(crate::qrd_update::report))
        .route("/api/qrd/update/device", get(crate::qrd_update::device))
        .route("/api/qrd/update/push", post(crate::qrd_update::push))
        .layer(Extension(qrd))
        .route("/api/login", post(login))
        .route("/api/currentUser", post(current_user))
        .route("/api/logout", post(logout))
        .route("/api/login-options", get(login_options))
        .route("/api/ab", get(get_ab).post(post_ab))
        .route("/api/password", post(change_password))
        .route("/api/health", get(health))
        .layer(Extension(state))
        // Against request smuggling: no chunked bodies, streaming byte cap and read timeout.
        .layer(listener::BodyGuardLayer)
}

/// `API_BIND` (default all interfaces), for both API listeners.
fn api_bind_ip() -> IpAddr {
    let v = crate::common::get_arg("API_BIND");
    match crate::common::parse_bind_address(&v) {
        Ok(Some(ip)) => ip,
        Ok(None) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        Err(e) => {
            log::error!("{e}; API listens on all interfaces");
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    }
}

/// `QRD_TLS_PORT`, default rendezvous port + 4; 0 disables TLS.
pub fn tls_port(rendezvous_port: i32) -> u16 {
    let d = (rendezvous_port + 4).to_string();
    crate::common::get_arg_or("QRD_TLS_PORT", d)
        .trim()
        .parse()
        .unwrap_or((rendezvous_port + 4) as u16)
}

lazy_static::lazy_static! {
    /// SIGUSR1 arrived; the API task refreshes once its state exists (a signal
    /// that comes in during start-up is kept until then).
    pub static ref REFRESH: tokio::sync::Notify = tokio::sync::Notify::new();
}

/// SIGHUP: reload the TLS certificate (`systemctl reload`). SIGUSR1: the CLI
/// changed accounts, bindings or releases -- refresh the in-memory copies now
/// instead of within the minute. Installing these also stops SIGHUP and
/// SIGUSR1 from terminating the process, their default action, so this runs
/// first thing at start-up, before the database is opened; the actions are
/// queued (`Notify` keeps a permit) until the listeners exist. Idempotent.
#[cfg(unix)]
pub fn install_signal_handlers() {
    use std::sync::Once;
    use tokio::signal::unix::{signal, SignalKind};
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        match signal(SignalKind::hangup()) {
            Ok(mut s) => {
                tokio::spawn(async move {
                    while s.recv().await.is_some() {
                        log::info!("SIGHUP: reloading TLS certificate");
                        listener::RELOAD.notify_one();
                    }
                });
            }
            Err(e) => log::error!("cannot install SIGHUP handler: {e}"),
        }
        match signal(SignalKind::user_defined1()) {
            Ok(mut s) => {
                tokio::spawn(async move {
                    while s.recv().await.is_some() {
                        log::info!("SIGUSR1: refreshing accounts, bindings and release caches");
                        REFRESH.notify_one();
                    }
                });
            }
            Err(e) => log::error!("cannot install SIGUSR1 handler: {e}"),
        }
    });
}

/// No-op: SIGHUP / SIGUSR1 exist on Unix only.
#[cfg(not(unix))]
pub fn install_signal_handlers() {}

/// Background task: on every `REFRESH` notification (SIGUSR1 from
/// `QRDesk-utils`) runs `qrd::refresh_now`, so account, binding or release
/// changes made from the CLI take effect at once.
fn spawn_refresher(qrd: crate::qrd::QrdState) {
    tokio::spawn(async move {
        loop {
            REFRESH.notified().await;
            crate::qrd::refresh_now(&qrd).await;
        }
    });
}

/// The PID of the running service, for `QRDesk-utils` (SIGUSR1). Written
/// in the working directory (the data directory).
fn write_pidfile() {
    let pid = std::process::id().to_string();
    if let Err(e) = std::fs::write(crate::common::PID_FILE, pid) {
        log::warn!("cannot write {}: {e}", crate::common::PID_FILE);
    }
}

/// Start the API servers. Failure is logged and swallowed: the rendezvous service
/// must keep running even if a port is taken, since remote control does not
/// depend on it.
pub(crate) async fn serve(
    db: Database,
    pm: crate::peer::PeerMap,
    rendezvous_port: i32,
    sk: Option<sign::SecretKey>,
) {
    crate::admin::mark_started();
    let limits = Arc::new(Limits::default());
    let qrd = crate::qrd::QrdState::new(db.clone(), pm, sk.clone(), limits.clone()).await;
    install_signal_handlers();
    spawn_refresher(qrd.clone());
    write_pidfile();
    crate::qrd::spawn_maintenance(qrd.clone());
    crate::svcconfig::spawn_good_start();
    let reverted = crate::svcconfig::reverted();
    if !reverted.is_empty() {
        let names: Vec<&str> = reverted.iter().map(|(k, _)| k.as_str()).collect();
        crate::qrd::record_server_alarm(
            &qrd,
            crate::svcconfig::ALARM_REVERTED,
            serde_json::json!({"keys": names}),
            format!(
                "【QRDesk】服务连续启动失败，已撤销网页管理台上次重启前修改的设置：{}",
                names.join("、")
            ),
            String::new(),
        )
        .await;
    }
    crate::admin::reload_allow(&db).await;
    crate::relays::reload(&db).await;
    crate::relays::spawn(db.clone());
    crate::ddns::spawn(qrd.clone());
    crate::cluster::spawn(qrd.clone(), rendezvous_port, &listener::tls_cert_path());
    if crate::qrd_update::enabled() {
        crate::qrd_update::spawn_renewal_check(db.clone());
    }
    crate::update_source::spawn(qrd.clone());
    crate::acme::spawn(qrd.clone());
    match account::default_password_admins(&db).await {
        Ok(names) if !names.is_empty() => log::error!(
            "admin account(s) {:?} still use the default password; it is accepted from \
             loopback only. Change it: QRDesk-utils user passwd <name>",
            names
        ),
        Ok(_) => {}
        Err(e) => log::warn!("default password check failed: {e}"),
    }
    let state = ApiState::new(db, sk.clone(), limits);
    let ip = api_bind_ip();
    if let Ok(mut g) = listener::API_BIND_IP.write() {
        *g = Some(ip);
    }
    let mut tasks = Vec::new();

    let plain_port = (rendezvous_port - 2) as u16;
    match switches::plain_api() {
        switches::PlainApi::Off => log::info!("plain-HTTP API disabled (QRD_PLAIN_API=off)"),
        mode => {
            let app = router(state.clone(), qrd.with_scheme("http"))
                .layer(listener::PlainScopeLayer::new(mode));
            let addr = SocketAddr::new(ip, plain_port);
            log::info!("API server listening on {addr} (plain, QRD_PLAIN_API={mode:?})");
            tasks.push(tokio::spawn(async move {
                if let Err(e) = listener::serve_plain(addr, app, None).await {
                    log::error!("API server stopped: {e}");
                }
            }));
        }
    }

    let tport = tls_port(rendezvous_port);
    if tport == 0 {
        log::info!("HTTPS API disabled (QRD_TLS_PORT=0)");
    } else {
        listener::TLS_PORT.store(tport, std::sync::atomic::Ordering::Relaxed);
        // b51: the console-managed pair under <data>/tls/live when there is one.
        let (cert, key) = listener::tls_paths();
        crate::qrd::spawn_cert_check(qrd.clone(), cert.clone());
        // The web console exists on the HTTPS listener only (it answers
        // 404 there too unless QRD_ADMIN_WEB=Y).
        let admin = crate::admin::AdminState::new(
            qrd.with_scheme("https"),
            cert.clone(),
            key.clone(),
            rendezvous_port,
        );
        let app = router(state, qrd.with_scheme("https")).merge(crate::admin::router(admin));
        let addr = SocketAddr::new(ip, tport);
        tasks.push(tokio::spawn(listener::run_tls(
            addr,
            app,
            cert,
            key,
            sk.clone(),
        )));
    }
    for t in tasks {
        let _ = t.await;
    }
}
