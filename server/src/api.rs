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
use crate::templimit;
use crate::totp::{self, TotpError};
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
///
/// A device whose new key waits (doc 72 §6.4) says `qrd_code`: with two-step verification on, it is
/// asked for the code, and the token then may release the key. Every other sign-in with a client
/// takes the password alone, as before.
///
/// 新密钥在等待放行的设备（设计 72 §6.4）会带上 `qrd_code`：账号开了两步验证时就要动态码，换得的令牌才能放行
/// 密钥。客户端的其他登录仍只凭密码，与以前相同。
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
    if templimit::refuse_source(ip, "sign-in") {
        return ok(json!({"error": templimit::REFUSED}));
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
    if account::name_too_long(&name) {
        return ok(json!({"error": "Wrong username or password"}));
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
    // Sealed to the caller's one-shot key, so an answer is no more readable on the wire than the
    // password was.
    let reply = |v: Value| match &reply_pk {
        Some(pk) => {
            let bytes = serde_json::to_vec(&v).unwrap_or_default();
            ok(json!({"sealed": sealed::seal_to(&bytes, pk)}))
        }
        None => ok(v),
    };
    let coded = if body["qrd_code"].as_bool() == Some(true) {
        match check_second_step(&state, &user, &body).await {
            Ok(SecondStep::Off) => false,
            Ok(SecondStep::Done) => true,
            // The client opens its dialog for the code on this answer.
            Ok(SecondStep::Asked) => {
                return reply(json!({"type": "email_check", "tfa_type": "tfa_check"}))
            }
            Err(TotpError::Db(e)) => return db_error(&e),
            Err(e) => {
                log::warn!(
                    "login: two-step code of {name} from {ip} refused: {}",
                    e.code()
                );
                limits.login.note_failure(&name, ip);
                return ok(json!({"error": "Wrong 2FA Code"}));
            }
        }
    } else {
        false
    };
    limits.login.clear(&name, ip);
    match account::issue_tokens(&state.db, &user, &device_id).await {
        Ok(t) => {
            if coded {
                limits.coded.add(&t.api);
            }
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
            reply(payload)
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

enum SecondStep {
    /// The account has no two-step verification.
    Off,
    Asked,
    Done,
}

/// The two-step code in a client's sign-in: from the authenticator or a recovery code, as at the
/// browser entrance, with the same limit of wrong codes.
///
/// 客户端登录时的动态码：验证器的码或恢复码，与网页入口相同，错误次数的限制也共用。
async fn check_second_step(
    state: &ApiState,
    user: &User,
    body: &Value,
) -> Result<SecondStep, TotpError> {
    let (db, now) = (&state.db, crate::qrd::now_secs());
    if !totp::status(db, &user.guid).await?.on {
        return Ok(SecondStep::Off);
    }
    let code = body["tfaCode"].as_str().unwrap_or("").trim();
    if code.is_empty() {
        return Ok(SecondStep::Asked);
    }
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        let check = totp::use_code(db, &user.guid, code, now);
        totp::limited(db, &state.limits.totp, &user.guid, check).await?;
    } else {
        totp::use_recovery(db, &user.guid, code, now).await?;
    }
    Ok(SecondStep::Done)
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
    // Changing a password proves the account like a sign-in does.
    if templimit::refuse_source(ip, "password change") {
        return ok(json!({"error": templimit::REFUSED}));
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

/// `GET /api/health`: 200 `ok`, or 503 `unhealthy` while the self-check finds this server stuck
/// (doc 72 §3.3). Answered from memory, so that asking costs nothing; the reason is only on the
/// console and in the log. A client with a backup server asks only after a request to the account API has
/// failed, and goes there if this one does not answer 200. Also 503 while the main UDP port is
/// not open: that alone moves nobody to the backup, but nobody comes back from there either.
///
/// `GET /api/health`：正常 200 `ok`；自检判定卡住时 503 `unhealthy`（设计 72 §3.3）。只读内存，请求
/// 本身没有开销；原因只在管理台和日志里。配了备用服务器的客户端只在账号接口请求失败后才来问，不是 200 就切到
/// 备用。主 UDP 端口还没打开时也回 503：仅凭这一点不会有客户端切走，但已在备用上的也不会切回来。
async fn health(Extension(qrd): Extension<crate::qrd::QrdState>) -> (StatusCode, &'static str) {
    if qrd.selfcheck.healthy() && !crate::selfcheck::signal_shut() {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unhealthy")
    }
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
        .route("/api/qrd/rekey", post(crate::rekey::self_release))
        .route("/api/qrd/path-stat", post(crate::pathstat::report))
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
        .route("/api/health", get(health))
        .layer(Extension(qrd))
        .route("/api/login", post(login))
        .route("/api/currentUser", post(current_user))
        .route("/api/logout", post(logout))
        .route("/api/login-options", get(login_options))
        .route("/api/ab", get(get_ab).post(post_ab))
        .route("/api/password", post(change_password))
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
                        listener::WEB_RELOAD.notify_one();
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

/// The ports this deployment uses by itself; a relay on the same host included.
fn own_ports(rendezvous_port: i32, tls_port: u16) -> Vec<u16> {
    let near = (-2..=3).filter_map(|d| u16::try_from(rendezvous_port + d).ok());
    near.chain((tls_port != 0).then_some(tls_port)).collect()
}

/// The browser entrance (doc 63 §3.5) on its own port; `None`, with nothing
/// touched, unless `QRD_WEB=Y`. Settings with which it could harm the native
/// service, or make it easier to find, keep it closed: the reason is logged and
/// shown in the self-check, and everything else runs as without it.
///
/// * Its port is one of the server's own: whichever opened first would keep the
///   other out, and the HTTPS API could be the loser.
/// * Its certificate directory is the API's (`certmgr::web_dir_conflict`).
/// * The API has no key-bound certificate: it would then show its domain to
///   everybody who connects to the address (§3.12).
/// * Its host is the API's, or not covered by the names its certificate is
///   ordered for (`acme::web_may_start`).
///
/// 网页入口，用自己的端口。没有 `QRD_WEB=Y` 就返回 `None`，什么都不动。凡是会影响原生服务、或让
/// 原生服务更容易被发现的设置，都不开端口，只记日志并在自检里说明，其余照常运行：端口与本服务
/// 自己的端口相同（谁先打开谁占住，账号接口可能打不开）；证书目录与账号接口的重叠；账号接口没有
/// 密钥绑定证书（那样任何人连上这个地址都会看到它的域名）；主机名与账号接口相同，或证书的申请名单
/// 盖不住它。
fn start_web(
    qrd: &crate::qrd::QrdState,
    ip: std::net::IpAddr,
    matcher: crate::rendezvous_server::WebMatch,
    rendezvous_port: i32,
    tls_port: u16,
) -> Option<tokio::task::JoinHandle<()>> {
    if !switches::web() {
        return None;
    }
    let refuse = |code: &'static str, detail: String| {
        listener::set_web_problem(Some((code, detail)));
        None
    };
    let (Some(host), Some(port), Some(_)) = (
        switches::web_host(),
        switches::web_port(),
        switches::web_origin(),
    ) else {
        return refuse("web_bad_settings", "QRD_WEB_HOST / QRD_WEB_PORT".to_owned());
    };
    if own_ports(rendezvous_port, tls_port).contains(&port) {
        return refuse("web_port_conflict", format!("QRD_WEB_PORT={port}"));
    }
    if let Some(dirs) = crate::certmgr::web_dir_conflict() {
        return refuse("web_dir_conflict", dirs);
    }
    if tls_port != 0 && !(crate::tls_pinned::enabled() && qrd.has_key()) {
        return refuse(
            "web_api_not_pinned",
            "QRD_TLS_PINNED / id_ed25519".to_owned(),
        );
    }
    let limits = switches::web_limits();
    let qrd = qrd.clone();
    Some(tokio::spawn(async move {
        // The API makes its key-bound certificate as it starts.
        let mut tries = 0;
        while tls_port != 0 && crate::tls_pinned::fingerprint().is_empty() {
            tries += 1;
            if tries == 40 {
                let detail = "no certificate could be made".to_owned();
                listener::set_web_problem(Some(("web_api_not_pinned", detail)));
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        // Can be put right on the console, without a restart.
        while let Err(why) = crate::acme::web_may_start(&qrd.db).await {
            listener::set_web_problem(Some(why));
            tokio::time::sleep(listener::BIND_RETRY).await;
        }
        listener::set_web_problem(None);
        crate::web::relay::warn_at_start(qrd.has_key());
        let hub = crate::web::relay::Hub::new(matcher, limits);
        crate::web::relay::set_hub(Some(hub.clone()));
        let st = crate::web::WebState::new(qrd.with_scheme("https")).with_hub(hub);
        listener::WEB_TLS_PORT.store(port, std::sync::atomic::Ordering::Relaxed);
        let addr = SocketAddr::new(ip, port);
        listener::run_web(addr, crate::web::router(st), host, limits).await
    }))
}

/// Start the API servers. The rendezvous service must keep running even if a port is
/// taken, since remote control does not depend on it; the port is tried until it is free.
pub(crate) async fn serve(
    db: Database,
    pm: crate::peer::PeerMap,
    rendezvous_port: i32,
    sk: Option<sign::SecretKey>,
    web: crate::rendezvous_server::WebMatch,
) {
    crate::admin::mark_started();
    let limits = Arc::new(Limits::default());
    let qrd = crate::qrd::QrdState::new(db.clone(), pm, sk.clone(), limits.clone()).await;
    install_signal_handlers();
    // Before anything listens: a limit set before the restart is in force at once.
    crate::templimit::reload(&db).await;
    crate::web::relay::close_interrupted(&db).await;
    spawn_refresher(qrd.clone());
    write_pidfile();
    crate::secret::remove_left();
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
    crate::diskspace::spawn(qrd.clone());
    crate::load::spawn();
    crate::selfcheck::spawn(qrd.clone());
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
            log::info!("plain-HTTP API: QRD_PLAIN_API={mode:?}");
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
        if switches::web() {
            crate::qrd::spawn_web_cert_check(qrd.clone());
        }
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
    if let Some(t) = start_web(&qrd, ip, web, rendezvous_port, tport) {
        tasks.push(t);
    }
    for t in tasks {
        let _ = t.await;
    }
}
