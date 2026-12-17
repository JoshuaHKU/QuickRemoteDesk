//! Router-level tests for the API hardening: routes driven through
//! tower::ServiceExt::oneshot against a temporary database.
//!
//! The switches are process environment variables, so every test here holds
//! `ENV` for its whole run.

use crate::api::{router, ApiState};
use crate::database::{Database, OpenMode, TokenKind};
use crate::listener::{PeerAddr, PlainScopeLayer};
use crate::qrd::{self, QrdState};
use crate::ratelimit::Limits;
use crate::switches::PlainApi;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use hbb_common::{sealed, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;
use std::{
    net::{IpAddr, SocketAddr},
    ops::DerefMut,
    sync::{Arc, Mutex, MutexGuard},
};
use tower::ServiceExt;

static ENV: Mutex<()> = Mutex::new(());

/// Holds the env lock; restores the variables it set when dropped.
struct Env {
    _g: MutexGuard<'static, ()>,
    set: Vec<String>,
}

impl Env {
    fn lock() -> Self {
        let g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        for k in [
            "QRD_LOGIN_PLAIN",
            "QRD_RDV_ONLY",
            "QRD_LISTPEERS_TOKEN",
            "QRD_PLAIN_API",
            "QRD_RDV_RAW",
            "TRUSTED_PROXIES",
            "QRD_SIG_NONCE",
            "QRD_RDV_P1",
        ] {
            std::env::remove_var(k);
        }
        let mut e = Self { _g: g, set: vec![] };
        // The fixture logs in with plaintext bodies and raw tokens for brevity;
        // production defaults are strict (b27), checked in `strict_defaults`.
        e.set("QRD_LOGIN_PLAIN", "Y");
        e.set("QRD_RDV_RAW", "Y");
        e.set("QRD_RDV_ONLY", "N");
        e.set("QRD_LISTPEERS_TOKEN", "N");
        // Most device tests sign in the old QRD1Q format for brevity; the
        // strict default (Y) is checked in `strict_defaults`.
        e.set("QRD_SIG_NONCE", "N");
        e
    }
    /// Back to the production defaults (nothing set).
    fn defaults(&mut self) {
        for k in self.set.drain(..) {
            std::env::remove_var(k);
        }
    }
    fn set(&mut self, k: &str, v: &str) {
        std::env::set_var(k, v);
        self.set.push(k.to_owned());
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for k in &self.set {
            std::env::remove_var(k);
        }
    }
}

struct T {
    _dir: tempfile::TempDir,
    db: Database,
    app: Router,
    qrd: QrdState,
    state: ApiState,
    server_pk: sign::PublicKey,
    pm: crate::peer::PeerMap,
}

async fn setup() -> T {
    sodiumoxide::init().ok();
    let dir = tempfile::tempdir().unwrap();
    let url = dir.path().join("db_v2.sqlite3");
    let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
        .await
        .unwrap();
    let (server_pk, server_sk) = sign::gen_keypair();
    let limits = Arc::new(Limits::default());
    let pm = crate::peer::PeerMap::from_db(db.clone());
    let qrd = QrdState::new(
        db.clone(),
        pm.clone(),
        Some(server_sk.clone()),
        limits.clone(),
    )
    .await;
    let state = ApiState::new(db.clone(), Some(server_sk), limits);
    let app = router(state.clone(), qrd.clone());
    T {
        _dir: dir,
        db,
        app,
        qrd,
        state,
        server_pk,
        pm,
    }
}

fn request(
    method: &str,
    uri: &str,
    body: Option<&[u8]>,
    ip: &str,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = match body {
        Some(bytes) => b
            .header("content-type", "application/json")
            .header("content-length", bytes.len().to_string())
            .body(Body::from(bytes.to_vec()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let ip: IpAddr = ip.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(PeerAddr(SocketAddr::new(ip, 40000))));
    req
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let r = app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let body = hyper::body::to_bytes(r.into_body()).await.unwrap().to_vec();
    (status, headers, body)
}

async fn post_json(
    app: &Router,
    uri: &str,
    v: &Value,
    ip: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let body = v.to_string();
    let (s, _, b) = send(
        app,
        request("POST", uri, Some(body.as_bytes()), ip, headers),
    )
    .await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn add_user(db: &Database, name: &str, pw: &str, admin: bool) {
    let h = crate::account::hash_password(pw).unwrap();
    db.insert_user(name, &h, admin).await.unwrap();
}

const PW: &str = "correct horse battery";

async fn login_plain(t: &T, name: &str, pw: &str, ip: &str) -> Value {
    post_json(
        &t.app,
        "/api/login",
        &json!({"username": name, "password": pw, "id": "dev1"}),
        ip,
        &[],
    )
    .await
    .1
}

fn sealed_body(
    t: &T,
    v: &Value,
) -> (
    Value,
    (
        sodiumoxide::crypto::box_::PublicKey,
        sodiumoxide::crypto::box_::SecretKey,
    ),
) {
    let (rpk, rsk) = sealed::gen_reply_keypair();
    let mut v = v.clone();
    v["ts"] = json!(sealed::now_secs());
    v["reply_pk"] = json!(sealed::encode_pk(&rpk));
    let spk = sealed::server_box_pk(&base64::encode(t.server_pk)).unwrap();
    (
        json!({"sealed": sealed::seal_to(v.to_string().as_bytes(), &spk)}),
        (rpk, rsk),
    )
}

// ------------------------------------------------------------------ sealed login / tokens

#[tokio::test]
async fn strict_defaults() {
    let mut e = Env::lock();
    e.defaults();
    assert_eq!(
        crate::switches::login_plain(),
        crate::switches::LoginPlain::No
    );
    assert!(crate::switches::rdv_only());
    assert!(!crate::switches::rdv_raw());
    assert!(crate::switches::listpeers_token());
    // 1.0: device requests need a signed nonce; same-account grants must
    // name the requester.
    assert!(crate::switches::sig_nonce());
    assert!(!crate::switches::rdv_p1());
    // 1.0 b31: no plain-HTTP API unless asked for.
    assert_eq!(crate::switches::plain_api(), PlainApi::Off);
    let t = setup().await;
    add_user(&t.db, "strict", PW, false).await;
    let r = login_plain(&t, "strict", PW, "192.0.2.90").await;
    assert_eq!(r["error"], "Encrypted login required", "{r}");
    // A sealed login still works.
    let (body, _reply) = sealed_body(
        &t,
        &json!({"username": "strict", "password": PW, "id": "dev1"}),
    );
    let (_, v) = post_json(&t.app, "/api/login", &body, "192.0.2.90", &[]).await;
    assert!(
        v.get("sealed").is_some() || v.get("access_token").is_some(),
        "{v}"
    );
}

#[tokio::test]
async fn plain_login_default_issues_both_tokens() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "alice", PW, false).await;
    let r = login_plain(&t, "alice", PW, "192.0.2.10").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    assert_eq!(api.len(), 64);
    assert_eq!(rdv.len(), 64);
    assert_ne!(api, rdv);

    let auth = format!("Bearer {api}");
    let (s, v) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.10",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["name"], "alice");
    // The rdv token is never a Bearer.
    let auth = format!("Bearer {rdv}");
    let (s, _) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.10",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Stored hashed.
    let mut c = t.db.conn().await.unwrap();
    let n: i64 = sqlx::Row::get(
        &sqlx::query("select count(*) from user_token where token=?")
            .bind(&api)
            .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
            .await
            .unwrap(),
        0,
    );
    assert_eq!(n, 0, "the raw token must not be stored");
}

#[tokio::test]
async fn login_plain_switch() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "bob", PW, false).await;

    e.set("QRD_LOGIN_PLAIN", "loopback");
    let r = login_plain(&t, "bob", PW, "192.0.2.11").await;
    assert_eq!(r["error"], "Encrypted login required");
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let r = login_plain(&t, "bob", PW, ip).await;
        assert!(r["access_token"].is_string(), "{ip}: {r}");
    }

    e.set("QRD_LOGIN_PLAIN", "N");
    let r = login_plain(&t, "bob", PW, "127.0.0.1").await;
    assert_eq!(r["error"], "Encrypted login required");

    // Sealed works in every mode, from anywhere; the answer is sealed too.
    let (body, (rpk, rsk)) =
        sealed_body(&t, &json!({"username": "bob", "password": PW, "id": "d"}));
    let (_, r) = post_json(&t.app, "/api/login", &body, "192.0.2.11", &[]).await;
    let sealed_reply = r["sealed"].as_str().expect("sealed reply");
    let plain = sealed::open_with(sealed_reply, &rpk, &rsk).unwrap();
    let v: Value = serde_json::from_slice(&plain).unwrap();
    assert!(v["access_token"].is_string());
    assert!(v["rdv_token"].is_string());

    // Replaying the same sealed payload is refused.
    let (_, r) = post_json(&t.app, "/api/login", &body, "192.0.2.11", &[]).await;
    assert_eq!(r["error"], "Stale request");
}

#[tokio::test]
async fn password_change_follows_plain_rule_and_min_length() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "carl", PW, false).await;
    let api = login_plain(&t, "carl", PW, "192.0.2.12").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {api}");
    let (_, r) = post_json(
        &t.app,
        "/api/password",
        &json!({"old_password": PW, "new_password": "short"}),
        "192.0.2.12",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(r["error"], "New password is too short");
    e.set("QRD_LOGIN_PLAIN", "N");
    let (_, r) = post_json(
        &t.app,
        "/api/password",
        &json!({"old_password": PW, "new_password": "long enough pw"}),
        "192.0.2.12",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(r["error"], "Encrypted login required");
    let (body, _) = sealed_body(
        &t,
        &json!({"old_password": PW, "new_password": "long enough pw"}),
    );
    let (_, r) = post_json(
        &t.app,
        "/api/password",
        &body,
        "192.0.2.12",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(r["ok"], true);
    // Every token is gone afterwards.
    let (s, _) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.12",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

// ------------------------------------------------------------------ account disable / admin password

#[tokio::test]
async fn disabled_account_token_stops_working() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "dora", PW, false).await;
    let api = login_plain(&t, "dora", PW, "192.0.2.13").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    t.db.set_user_status("dora", 0).await.unwrap();
    let auth = format!("Bearer {api}");
    let (s, _) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.13",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    t.db.set_user_status("dora", 1).await.unwrap();
    let (s, _) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.13",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "re-enabling must not revive old tokens"
    );
}

#[tokio::test]
async fn default_admin_password_only_from_loopback() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "admin", "admin", true).await;
    let r = login_plain(&t, "admin", "admin", "198.51.100.7").await;
    assert_eq!(r["error"], "Wrong username or password");
    let r = login_plain(&t, "admin", "admin", "127.0.0.1").await;
    assert!(r["access_token"].is_string(), "{r}");
    assert_eq!(
        crate::account::default_password_admins(&t.db)
            .await
            .unwrap(),
        vec!["admin".to_owned()]
    );
}

// ------------------------------------------------------------------ rate limits

#[tokio::test]
async fn per_ip_login_limit_ignores_forged_xff() {
    let _e = Env::lock();
    let t = setup().await;
    // Empty credentials: rejected before any hashing, but still counted.
    for i in 0..crate::ratelimit::IP_MAX_LOGINS {
        let xff = format!("10.9.8.{i}");
        let (s, _) = post_json(
            &t.app,
            "/api/login",
            &json!({"username": "", "password": ""}),
            "203.0.113.50",
            &[("x-forwarded-for", &xff)],
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, v) = post_json(
        &t.app,
        "/api/login",
        &json!({"username": "", "password": ""}),
        "203.0.113.50",
        &[("x-forwarded-for", "10.0.0.1")],
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"], "rate_limited");
    // Another real IP is unaffected.
    let (s, _) = post_json(
        &t.app,
        "/api/login",
        &json!({"username": "", "password": ""}),
        "203.0.113.51",
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn pair_lockout_after_failures() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "erin", PW, false).await;
    for _ in 0..crate::ratelimit::PAIR_MAX_FAILS {
        let r = login_plain(&t, "erin", "wrong password", "192.0.2.20").await;
        assert_eq!(r["error"], "Wrong username or password");
    }
    let r = login_plain(&t, "erin", PW, "192.0.2.20").await;
    assert_eq!(r["error"], "Too many failed attempts, try again later");
    let r = login_plain(&t, "erin", PW, "192.0.2.21").await;
    assert!(r["access_token"].is_string());
}

#[tokio::test]
async fn body_limits() {
    let _e = Env::lock();
    let t = setup().await;
    let big = vec![b'a'; crate::api::JSON_LIMIT as usize + 1];
    let (s, _, _) = send(
        &t.app,
        request("POST", "/api/login", Some(&big), "192.0.2.30", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    // No Content-Length -> 411.
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/login")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(PeerAddr("192.0.2.30:1".parse().unwrap())));
    let (s, _, _) = send(&t.app, req).await;
    assert_eq!(s, StatusCode::LENGTH_REQUIRED);
    // Device endpoints too.
    let big = vec![b'a'; crate::api::DEVICE_LIMIT as usize + 1];
    let (s, _, _) = send(
        &t.app,
        request("POST", "/api/heartbeat", Some(&big), "192.0.2.30", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

// ------------------------------------------------------------------ HTTPS API

#[tokio::test]
async fn plain_scope_updates_mode() {
    let _e = Env::lock();
    let t = setup().await;
    let app = router(t.state.clone(), t.qrd.clone()).layer(PlainScopeLayer::new(PlainApi::Updates));
    let (s, _, b) = send(
        &app,
        request("POST", "/api/login", Some(b"{}"), "192.0.2.40", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["error"],
        "https_required"
    );
    let (s, _, _) = send(&app, request("GET", "/api/ab", None, "192.0.2.40", &[])).await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    let (s, _, _) = send(
        &app,
        request("GET", "/api/nonexistent", None, "192.0.2.40", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);
    let (s, _, b) = send(&app, request("GET", "/api/health", None, "192.0.2.40", &[])).await;
    assert_eq!((s, b.as_slice()), (StatusCode::OK, b"ok".as_slice()));
    let (s, _, _) = send(
        &app,
        request("GET", "/api/qrd/caps", None, "192.0.2.40", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Full mode serves everything.
    let full = router(t.state.clone(), t.qrd.clone()).layer(PlainScopeLayer::new(PlainApi::Full));
    let (s, _, _) = send(
        &full,
        request("POST", "/api/login", Some(b"{}"), "192.0.2.40", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

// ------------------------------------------------------------------ signed caps / nonce

fn verify(pk: &sign::PublicKey, msg: &[u8], sig_b64: &str) -> bool {
    let sig = sign::Signature::from_bytes(&base64::decode(sig_b64).unwrap()).unwrap();
    sign::verify_detached(&sig, msg, pk)
}

fn hdr<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}

#[tokio::test]
async fn caps_are_signed_and_advertise_1_8() {
    let _e = Env::lock();
    let _r = crate::relays::test_guard().await;
    let t = setup().await;
    let (s, h, b) = send(
        &t.app,
        request("GET", "/api/qrd/caps", None, "192.0.2.50", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["api"], 4);
    let f: Vec<&str> = v["features"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for want in ["sig2", "bind", "rdv"] {
        assert!(f.contains(&want), "{want} missing from {f:?}");
    }
    let msg = qrd::response_message("/api/qrd/caps", hdr(&h, "x-qrd-ts"), &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    // Tampered body fails.
    let msg = qrd::response_message("/api/qrd/caps", hdr(&h, "x-qrd-ts"), b"{}");
    assert!(!verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    assert!(v.get("relays").is_none(), "no relays configured: {v}");
}

/// b45 (doc 17 §2.2): enabled relays not known to be down are in the signed caps.
#[tokio::test]
async fn caps_list_relays() {
    let _e = Env::lock();
    let _r = crate::relays::test_guard().await;
    let t = setup().await;
    crate::relays::set_cli(vec!["rd.example.com:41117".into()]);
    let id = crate::relays::add(&t.db, "st", "[2409::1]:41117")
        .await
        .unwrap();
    crate::relays::reload(&t.db).await;
    crate::relays::set_health_for_test(
        "[2409::1]:41117",
        crate::relays::Health {
            tcp_ok: Some(true),
            udp_ok: Some(true),
            ..Default::default()
        },
    );
    let (s, _h, b) = send(
        &t.app,
        request("GET", "/api/qrd/caps", None, "192.0.2.51", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        v["relays"],
        json!([
            {"id": -1, "name": "rd.example.com:41117", "addr": "rd.example.com:41117", "udp": false},
            {"id": id, "name": "st", "addr": "[2409::1]:41117", "udp": true},
        ])
    );
}

/// b45: relay heartbeats need a valid token; an `auto` relay is then handed
/// out at the reported address.
#[tokio::test]
async fn relay_heartbeat() {
    let _e = Env::lock();
    let _r = crate::relays::test_guard().await;
    let t = setup().await;
    let id = crate::relays::add(&t.db, "st", "auto").await.unwrap();
    let tok = crate::relays::new_token(&t.db, id).await.unwrap();
    let body =
        json!({"port": 41117, "udp": true, "version": "1.0.0", "v6": ["2409:8a55::9"]}).to_string();
    let hb = |auth: String| {
        request(
            "POST",
            "/api/qrd/relay/hb",
            Some(body.as_bytes()),
            "192.0.2.60",
            &[
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
            ],
        )
    };
    let (s, _h, b) = send(&t.app, hb(format!("Bearer {tok}"))).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        (v["addr"].as_str(), v["interval"].as_u64()),
        (Some("[2409:8a55::9]:41117"), Some(30))
    );
    assert_eq!(
        crate::relays::snapshot().effective,
        vec!["[2409:8a55::9]:41117"]
    );
    // A wrong token: 401, and an alarm on record.
    let (s, _h, _b) = send(&t.app, hb("Bearer wrong".into())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let n: i64 =
        t.db.with_conn(|mut c| async move {
            use std::ops::DerefMut;
            Ok(
                sqlx::query_scalar::<_, i64>("select count(*) from audit_alarm where typ = 2013")
                    .fetch_one(c.deref_mut())
                    .await?,
            )
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    // A disabled relay is refused.
    crate::relays::set_enabled(&t.db, id, false).await.unwrap();
    let (s, _h, _b) = send(&t.app, hb(format!("Bearer {tok}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

struct Dev {
    id: String,
    sk: sign::SecretKey,
}

async fn add_device(db: &Database, id: &str) -> Dev {
    let (pk, sk) = sign::gen_keypair();
    db.insert_peer(id, b"uuid", pk.as_ref(), "{}")
        .await
        .unwrap();
    Dev {
        id: id.to_owned(),
        sk,
    }
}

/// A device-signed request (QRD1Q), optionally with a nonce.
fn signed_req(
    d: &Dev,
    path: &str,
    body: &[u8],
    nonce: Option<&str>,
    sk_override: Option<&sign::SecretKey>,
) -> Request<Body> {
    let ts = sealed::now_secs().to_string();
    let msg = qrd::request_message("POST", path, &ts, body);
    let sig = base64::encode(sign::sign_detached(&msg, sk_override.unwrap_or(&d.sk)).to_bytes());
    let mut h: Vec<(&str, &str)> = vec![
        ("x-qrd-id", &d.id),
        ("x-qrd-ts", &ts),
        ("x-qrd-sig", &sig),
        ("host", "server.example:41120"),
    ];
    if let Some(n) = nonce {
        h.push(("x-qrd-nonce", n));
    }
    request("POST", path, Some(body), "192.0.2.60", &h)
}

#[tokio::test]
async fn heartbeat_frd1r_without_nonce_frd2r_with() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000001").await;
    let (s, h, b) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdr(&h, "x-qrd-sig-v"), "");
    let msg = qrd::response_message("/api/heartbeat", hdr(&h, "x-qrd-ts"), &b);
    assert!(
        verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")),
        "1.7 clients verify QRD1R"
    );

    let nonce = "0123456789abcdef0123456789abcdef";
    let (s, h, b) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", b"{}", Some(nonce), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdr(&h, "x-qrd-sig-v"), "2");
    let msg = qrd::response_message_v2("/api/heartbeat", hdr(&h, "x-qrd-ts"), &d.id, nonce, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    // Another device id in the message does not verify.
    let msg = qrd::response_message_v2("/api/heartbeat", hdr(&h, "x-qrd-ts"), "999", nonce, &b);
    assert!(!verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    // A malformed nonce falls back to QRD1R.
    let (_, h, _) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", b"{}", Some("XYZ"), None),
    )
    .await;
    assert_eq!(hdr(&h, "x-qrd-sig-v"), "");
}

/// A device-signed request in the b35 format: QRD1Q in `X-Qrd-Sig` plus QRD2Q
/// (nonce inside) in `X-Qrd-Sig2`, as the client sends it. `sig2_nonce` signs
/// another nonce than the one sent.
fn signed_req_v2(
    d: &Dev,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: &str,
    sig2_nonce: Option<&str>,
) -> Request<Body> {
    let ts = sealed::now_secs().to_string();
    let sig = base64::encode(
        sign::sign_detached(&qrd::request_message(method, path, &ts, body), &d.sk).to_bytes(),
    );
    let msg2 = qrd::request_message_v2(method, path, &ts, sig2_nonce.unwrap_or(nonce), body);
    let sig2 = base64::encode(sign::sign_detached(&msg2, &d.sk).to_bytes());
    let h: Vec<(&str, &str)> = vec![
        ("x-qrd-id", &d.id),
        ("x-qrd-ts", &ts),
        ("x-qrd-sig", &sig),
        ("x-qrd-sig2", &sig2),
        ("x-qrd-nonce", nonce),
        ("host", "server.example:41120"),
    ];
    let body = (method == "POST").then_some(body);
    request(method, path, body, "192.0.2.60", &h)
}

#[tokio::test]
async fn signed_request_nonce_is_signed_and_used_once() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000011").await;
    let n1 = "00112233445566778899aabbccddeeff";
    let ok = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", n1, None);
    let (s, h, b) = send(&t.app, ok).await;
    assert_eq!(s, StatusCode::OK);
    // The answer is bound to the (now signed) nonce.
    assert_eq!(hdr(&h, "x-qrd-sig-v"), "2");
    let msg = qrd::response_message_v2("/api/heartbeat", hdr(&h, "x-qrd-ts"), &d.id, n1, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    // The same nonce again (a replay, even freshly signed) is refused.
    let again = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", n1, None);
    let (s, _, b) = send(&t.app, again).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, b"replay");
    // A nonce swapped in after signing does not verify.
    let n2 = "ffeeddccbbaa99887766554433221100";
    let swapped = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", n2, Some(n1));
    let (s, _, b) = send(&t.app, swapped).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, b"bad signature");
    // ...and that failed attempt did not use up n2.
    let fresh = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", n2, None);
    assert_eq!(send(&t.app, fresh).await.0, StatusCode::OK);
    // QRD2Q needs a well-formed nonce.
    let bad = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", "XYZ", None);
    let (s, _, b) = send(&t.app, bad).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, b"bad nonce");
    // Another device may use the same nonce: the cache is per device.
    let d2 = add_device(&t.db, "100000012").await;
    let other = signed_req_v2(&d2, "POST", "/api/heartbeat", b"{}", n1, None);
    assert_eq!(send(&t.app, other).await.0, StatusCode::OK);
}

#[tokio::test]
async fn signed_get_with_nonce_cannot_be_replayed() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000013").await;
    let path = "/api/qrd/update/file/macos-arm64/41";
    let n = "0123456789abcdef0123456789abcdef";
    // Authenticated (no such release -> 404), then the replay is refused.
    let (s, _, _) = send(&t.app, signed_req_v2(&d, "GET", path, b"", n, None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, b) = send(&t.app, signed_req_v2(&d, "GET", path, b"", n, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, b"replay");
}

#[tokio::test]
async fn old_request_format_until_sig_nonce_switch() {
    let mut e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000014").await;
    // QRD_SIG_NONCE=N (the fixture): b17-b34 clients (QRD1Q only) still
    // work, nonce header or not.
    let (s, _, _) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(s, StatusCode::OK);
    let n = "0123456789abcdef0123456789abcdef";
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", b"{}", Some(n), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // The unsigned nonce of an old-format request is not remembered.
    let new = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", n, None);
    assert_eq!(send(&t.app, new).await.0, StatusCode::OK);
    e.set("QRD_SIG_NONCE", "Y");
    let (s, _, b) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", b"{}", Some(n), None),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, b"nonce required");
    let n2 = "ffeeddccbbaa99887766554433221100";
    let new = signed_req_v2(&d, "POST", "/api/heartbeat", b"{}", n2, None);
    assert_eq!(send(&t.app, new).await.0, StatusCode::OK);
}

// ------------------------------------------------------------------ device binding

async fn bound_to(db: &Database, id: &str) -> Option<Vec<u8>> {
    db.get_peer(id).await.unwrap().unwrap().user
}

#[tokio::test]
async fn heartbeat_binding_and_seq() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "fay", PW, false).await;
    let fay = t.db.get_user_by_name("fay").await.unwrap().unwrap();
    let r = login_plain(&t, "fay", PW, "192.0.2.61").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    let d = add_device(&t.db, "100000002").await;

    // Signature wrong -> nothing changes.
    let (other_pk, other_sk) = sign::gen_keypair();
    let _ = other_pk;
    let body = json!({"account_token": api, "bind_seq": 1}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, Some(&other_sk)),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // A valid api token binds.
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bound_to(&t.db, &d.id).await, Some(fay.guid.clone()));

    // A late heartbeat with an older seq and a bogus token is ignored.
    let body = json!({"account_token": "bogus", "bind_seq": 1}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(bound_to(&t.db, &d.id).await, Some(fay.guid.clone()));

    // An rdv token is not an api token: newer seq, so it applies -> cleared.
    let body = json!({"account_token": rdv, "bind_seq": 2}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // /api/qrd/bind: bind, then a stale unbind is 409, then a newer unbind.
    let nonce = "fedcba9876543210fedcba9876543210";
    let body = json!({"account_token": api, "action": "bind", "seq": 5}).to_string();
    let (s, h, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), Some(nonce), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap(),
        json!({"ok": true, "bound": true, "bind_seq_stored": 5})
    );
    let msg = qrd::response_message_v2("/api/qrd/bind", hdr(&h, "x-qrd-ts"), &d.id, nonce, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    let body = json!({"action": "unbind", "seq": 5}).to_string();
    let (s, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["error"],
        "stale_seq"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"],
        5
    );
    assert_eq!(bound_to(&t.db, &d.id).await, Some(fay.guid.clone()));
    // Empty token on bind keeps the binding.
    let body = json!({"account_token": "", "action": "bind", "seq": 6}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bound"], true);
    let body = json!({"action": "unbind", "seq": 7}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["bound"], false);
    assert!(bound_to(&t.db, &d.id).await.is_none());
}

#[tokio::test]
async fn expired_token_keeps_binding() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "gus", PW, false).await;
    let gus = t.db.get_user_by_name("gus").await.unwrap().unwrap();
    t.db.insert_token(
        "expired-api",
        TokenKind::Api,
        "l",
        &gus.guid,
        "x",
        "2000-01-01 00:00:00",
    )
    .await
    .unwrap();
    let d = add_device(&t.db, "100000003").await;
    t.db.set_peer_user(&d.id, Some(&gus.guid)).await.unwrap();
    let body = json!({"account_token": "expired-api", "bind_seq": 1}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(bound_to(&t.db, &d.id).await, Some(gus.guid.clone()));
    // Unknown token clears.
    let body = json!({"account_token": "never-issued", "bind_seq": 2}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert!(bound_to(&t.db, &d.id).await.is_none());
    // A legacy 1.7 heartbeat (no bind_seq) never touches the binding.
    t.db.set_peer_user(&d.id, Some(&gus.guid)).await.unwrap();
    let body = json!({"account_token": "never-issued"}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(bound_to(&t.db, &d.id).await, Some(gus.guid));
}

// ------------------------------------------------------------------ database

#[tokio::test]
async fn pending_commands_survive_a_restart() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000005").await;
    qrd::queue_update(&t.qrd, &d.id, json!({"build": 99}))
        .await
        .unwrap();
    // A new QrdState (as after a restart) reloads the "has pending" set.
    let pm = crate::peer::PeerMap::from_db(t.db.clone());
    let fresh = QrdState::new(t.db.clone(), pm, None, Arc::new(Limits::default())).await;
    let app = router(t.state.clone(), fresh);
    let (_, _, b) = send(&app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["update"]["build"], 99);
    // Taken once.
    let (_, _, b) = send(&app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert!(serde_json::from_slice::<Value>(&b).unwrap()["update"].is_null());
}

#[tokio::test]
async fn api_origin_is_recorded() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000006").await;
    let app = router(t.state.clone(), t.qrd.with_scheme("https"));
    send(&app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    let mut c = t.db.conn().await.unwrap();
    let r = sqlx::query("select scheme, host from qrd_update_status where device_id=?")
        .bind(&d.id)
        .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
        .await
        .unwrap();
    assert_eq!(sqlx::Row::get::<String, _>(&r, 0), "https");
    assert_eq!(sqlx::Row::get::<String, _>(&r, 1), "server.example:41120");
}

// ------------------------------------------------------------------ binding, body guard, logout and signal fixes

fn now() -> u64 {
    sealed::now_secs() as u64
}

#[tokio::test]
async fn heartbeat_bind_action_and_stored_seq() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "ivy", PW, false).await;
    let ivy = t.db.get_user_by_name("ivy").await.unwrap().unwrap();
    let api = login_plain(&t, "ivy", PW, "192.0.2.70").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let d = add_device(&t.db, "100000007").await;

    // Answer always carries bind_seq_stored (0 before any bind).
    let (_, _, b) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"],
        0
    );

    let body = json!({"account_token": api, "bind_action": "bind", "bind_seq": 3}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"],
        3
    );
    assert_eq!(bound_to(&t.db, &d.id).await, Some(ivy.guid.clone()));

    // A pending unbind (logout whose /api/qrd/bind never arrived) rides the
    // heartbeat: it clears even though the client still holds a valid token.
    let body = json!({"account_token": "", "bind_action": "unbind", "bind_seq": 4}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"],
        4
    );
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // Not newer -> no change.
    let body = json!({"account_token": api, "bind_action": "bind", "bind_seq": 4}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert!(bound_to(&t.db, &d.id).await.is_none());

    // A bind seq far in the future is ignored on the heartbeat (nothing stored,
    // so later binds are not locked out)...
    let huge = now() + crate::qrd::MAX_SEQ_AHEAD + 1000;
    let body = json!({"account_token": api, "bind_seq": huge}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"],
        4
    );
    assert!(bound_to(&t.db, &d.id).await.is_none());
    // ...and refused by /api/qrd/bind, as is u64::MAX.
    for seq in [huge, u64::MAX] {
        let body = json!({"account_token": api, "action": "bind", "seq": seq}).to_string();
        let (s, _, b) = send(
            &t.app,
            signed_req(&d, "/api/qrd/bind", body.as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(&b).unwrap()["error"],
            "bad_seq"
        );
    }
    // A plausible (clock-based) seq still works afterwards.
    let body = json!({"account_token": api, "action": "bind", "seq": now()}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bound_to(&t.db, &d.id).await, Some(ivy.guid));
}

#[tokio::test]
async fn stale_seq_answer_is_signed() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000008").await;
    let body = json!({"action": "unbind", "seq": 9}).to_string();
    send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), None, None),
    )
    .await;
    let nonce = "00112233445566778899aabbccddeeff";
    let (s, h, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/bind", body.as_bytes(), Some(nonce), None),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let msg = qrd::response_message_v2("/api/qrd/bind", hdr(&h, "x-qrd-ts"), &d.id, nonce, &b);
    assert!(verify(&t.server_pk, &msg, hdr(&h, "x-qrd-sig")));
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["bind_seq_stored"],
        9
    );
}

/// Request smuggling: Content-Length followed by Transfer-Encoding is refused outright.
#[tokio::test]
async fn transfer_encoding_is_refused() {
    let _e = Env::lock();
    let t = setup().await;
    for path in ["/api/login", "/api/heartbeat"] {
        let req = request(
            "POST",
            path,
            Some(b"{}"),
            "192.0.2.71",
            &[("transfer-encoding", "chunked")],
        );
        let (s, _, b) = send(&t.app, req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            serde_json::from_slice::<Value>(&b).unwrap()["error"],
            "transfer_encoding_not_supported"
        );
    }
}

/// Request smuggling: a body longer than its Content-Length is cut off, not read.
#[tokio::test]
async fn body_longer_than_declared_is_rejected() {
    let _e = Env::lock();
    let t = setup().await;
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/login")
        .header("content-type", "application/json")
        .header("content-length", "2")
        .body(Body::from(vec![b' '; 100_000]))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(PeerAddr("192.0.2.72:1".parse().unwrap())));
    let (s, _, _) = send(&t.app, req).await;
    assert!(s.is_client_error(), "{s}");
}

/// An rdv token (seen in plaintext signalling) cannot log the user out.
#[tokio::test]
async fn logout_only_with_api_token() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "jay", PW, false).await;
    let r = login_plain(&t, "jay", PW, "192.0.2.73").await;
    let api = r["access_token"].as_str().unwrap().to_owned();
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    let auth_rdv = format!("Bearer {rdv}");
    post_json(
        &t.app,
        "/api/logout",
        &json!({}),
        "192.0.2.73",
        &[("authorization", &auth_rdv)],
    )
    .await;
    assert!(t
        .db
        .user_by_token(&api, &[TokenKind::Api])
        .await
        .unwrap()
        .is_some());
    assert!(t
        .db
        .user_by_token(&rdv, &[TokenKind::Rdv])
        .await
        .unwrap()
        .is_some());
    let auth = format!("Bearer {api}");
    post_json(
        &t.app,
        "/api/logout",
        &json!({}),
        "192.0.2.73",
        &[("authorization", &auth)],
    )
    .await;
    assert!(t
        .db
        .user_by_token(&api, &[TokenKind::Api])
        .await
        .unwrap()
        .is_none());
    assert!(t
        .db
        .user_by_token(&rdv, &[TokenKind::Rdv])
        .await
        .unwrap()
        .is_none());
}

/// Random Bearer tokens from one IP share a budget; another IP and a valid
/// token are unaffected.
#[tokio::test]
async fn unknown_bearer_tokens_limited_per_ip() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "kim", PW, false).await;
    let api = login_plain(&t, "kim", PW, "192.0.2.75").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    for i in 0..crate::ratelimit::BAD_TOKEN_PER_MIN {
        let auth = format!("Bearer random-{i}");
        let (s, _) = post_json(
            &t.app,
            "/api/currentUser",
            &json!({}),
            "192.0.2.74",
            &[("authorization", &auth)],
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, v) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.74",
        &[("authorization", "Bearer fresh")],
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"], "rate_limited");
    let auth = format!("Bearer {api}");
    let (s, _) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.75",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

/// Handlers go in before the database opens; a SIGUSR1 that arrives before
/// the API exists is queued, not lost (and does not kill the process).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn early_sigusr1_is_queued() {
    crate::api::install_signal_handlers();
    crate::api::install_signal_handlers(); // idempotent
                                           // SAFETY: signalling our own process, handler installed above.
    unsafe {
        libc::kill(std::process::id() as i32, libc::SIGUSR1);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // Nobody was waiting yet: the permit is kept for the refresher.
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        crate::api::REFRESH.notified(),
    )
    .await
    .expect("queued refresh");
}

// ------------------------------------------------------------------ webhook SSRF guard

#[tokio::test]
async fn notify_save_refuses_private_targets() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "nina", PW, false).await;
    let tok = login_plain(&t, "nina", PW, "192.0.2.30").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {tok}");
    let h = [("authorization", auth.as_str())];
    for bad in [
        "http://192.168.50.1/admin",
        "http://127.0.0.1:41114/api/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:10.0.0.1]/",
        "http://2130706433/",
    ] {
        let body = json!({"channels": [
            {"kind": "webhook", "url": "https://8.8.8.8/hook"},
            {"kind": "webhook", "url": bad},
        ]});
        let (s, v) = post_json(&t.app, "/api/qrd/notify", &body, "192.0.2.30", &h).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(v["error"], "bad_url", "{bad}");
        assert_eq!(v["index"], 1, "{bad}");
        assert!(!v.to_string().contains(bad), "the URL must not be echoed");
    }
    let body = json!({"channels": [{"kind": "webhook", "url": "https://8.8.8.8/hook"}]});
    let (s, v) = post_json(&t.app, "/api/qrd/notify", &body, "192.0.2.30", &h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Saving again without the secret (older clients) keeps it; `rotate` replaces it.
    let secret = v["channels"][0]["secret"].as_str().unwrap().to_owned();
    assert!(crate::webhook::valid_secret(&secret));
    let (_, v) = post_json(&t.app, "/api/qrd/notify", &body, "192.0.2.30", &h).await;
    assert_eq!(v["channels"][0]["secret"], secret.as_str());
    let body =
        json!({"channels": [{"kind": "webhook", "url": "https://8.8.8.8/hook", "rotate": true}]});
    let (_, v) = post_json(&t.app, "/api/qrd/notify", &body, "192.0.2.30", &h).await;
    assert_ne!(v["channels"][0]["secret"], secret.as_str());
    assert!(v["channels"][0].get("rotate").is_none());
}

#[tokio::test]
async fn notify_test_is_rate_limited() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "d14-rate", PW, false).await;
    let tok = login_plain(&t, "d14-rate", PW, "192.0.2.31").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {tok}");
    let h = [("authorization", auth.as_str())];
    for i in 0..crate::ratelimit::NOTIFY_TEST_PER_MIN {
        let (s, _) = post_json(&t.app, "/api/qrd/notify/test", &json!({}), "192.0.2.31", &h).await;
        assert_eq!(s, StatusCode::OK, "test {i}");
    }
    let (s, v) = post_json(&t.app, "/api/qrd/notify/test", &json!({}), "192.0.2.31", &h).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"], "rate_limited");
}

// ------------------------------------------------------------------ one-time signalling proofs

fn proof_now(rdv: &str, target: &str) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let nonce: String = sodiumoxide::randombytes::randombytes(16)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    crate::rdvproof::make(rdv, target, ts, &nonce)
}

#[tokio::test]
async fn signalling_proofs() {
    let mut e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "petra", PW, false).await;
    let r = login_plain(&t, "petra", PW, "192.0.2.40").await;
    assert_eq!(r["rdv_proof"], "p1");
    let rdv = r["rdv_token"].as_str().unwrap().to_owned();
    let api = r["access_token"].as_str().unwrap().to_owned();
    let lookup = |c: String, target: &'static str| {
        let db = t.db.clone();
        async move {
            crate::rdvproof::signalling_user(&db, &c, target)
                .await
                .map(|u| u.name)
        }
    };
    // A proof for the device asked for works once.
    let p = proof_now(&rdv, "111222333");
    assert_eq!(
        lookup(p.clone(), "111222333").await.as_deref(),
        Some("petra")
    );
    assert_eq!(lookup(p.clone(), "111222333").await, None, "replay");
    // Bound to its target: not for another device, not for the list.
    assert_eq!(
        lookup(proof_now(&rdv, "111222333"), "444555666").await,
        None
    );
    assert_eq!(
        lookup(
            proof_now(&rdv, crate::rdvproof::LIST_TARGET),
            crate::rdvproof::LIST_TARGET
        )
        .await
        .as_deref(),
        Some("petra")
    );
    // An api token cannot make a proof (only rdv rows are candidates).
    assert_eq!(
        lookup(proof_now(&api, "111222333"), "111222333").await,
        None
    );
    // Raw rdv token: accepted until QRD_RDV_RAW=N.
    assert_eq!(
        lookup(rdv.clone(), "111222333").await.as_deref(),
        Some("petra")
    );
    e.set("QRD_RDV_RAW", "N");
    assert_eq!(lookup(rdv.clone(), "111222333").await, None);
    assert_eq!(
        lookup(proof_now(&rdv, "111222333"), "111222333")
            .await
            .as_deref(),
        Some("petra")
    );
    // Disabling the account revokes proofs too.
    t.db.set_user_status("petra", 0).await.unwrap();
    assert_eq!(
        lookup(proof_now(&rdv, "111222333"), "111222333").await,
        None
    );
}

// ------------------------------------------------------------------ b31: lockouts, published_at

#[tokio::test]
async fn password_change_wrong_current_counts_as_login_failure() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "pat", PW, false).await;
    let ip = "192.0.2.140";
    let api = login_plain(&t, "pat", PW, ip).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {api}");
    for _ in 0..crate::ratelimit::PAIR_MAX_FAILS {
        let (_, r) = post_json(
            &t.app,
            "/api/password",
            &json!({"old_password": "guess guess", "new_password": "long enough pw"}),
            ip,
            &[("authorization", &auth)],
        )
        .await;
        assert_eq!(r["error"], "Current password is wrong");
    }
    // Locked now -- even with the right current password...
    let (_, r) = post_json(
        &t.app,
        "/api/password",
        &json!({"old_password": PW, "new_password": "long enough pw"}),
        ip,
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(r["error"], "Too many failed attempts, try again later");
    // ...and for /api/login from there: one guard for both.
    let r = login_plain(&t, "pat", PW, ip).await;
    assert_eq!(r["error"], "Too many failed attempts, try again later");
    let pat = t.db.get_user_by_name("pat").await.unwrap().unwrap();
    assert!(crate::account::verify_password(PW, &pat.password));
}

#[tokio::test]
async fn account_lockout_across_addresses() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "quinn", PW, false).await;
    // The owner signed in from home before.
    let home = "192.0.2.150";
    assert!(login_plain(&t, "quinn", PW, home).await["access_token"].is_string());
    // Many addresses, each below the per-pair limit; IPv6 ones from distinct /64s.
    for i in 0..crate::ratelimit::ACCOUNT_MAX_FAILS {
        let ip = if i % 2 == 0 {
            format!("198.51.100.{}", i + 1)
        } else {
            format!("2001:db8:{i:x}::1")
        };
        let r = login_plain(&t, "quinn", "wrong password", &ip).await;
        assert_eq!(r["error"], "Wrong username or password");
    }
    // A new address is locked out even with the right password...
    let r = login_plain(&t, "quinn", PW, "203.0.113.77").await;
    assert_eq!(r["error"], "Too many failed attempts, try again later");
    // ...the owner's known address is not, and its success resets the account.
    assert!(login_plain(&t, "quinn", PW, home).await["access_token"].is_string());
    assert!(login_plain(&t, "quinn", PW, "203.0.113.77").await["access_token"].is_string());
}

#[tokio::test]
async fn ipv6_pair_lockout_covers_the_slash_64() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "ravi", PW, false).await;
    for i in 0..crate::ratelimit::PAIR_MAX_FAILS {
        let r = login_plain(
            &t,
            "ravi",
            "wrong password",
            &format!("2001:db8:aa:bb::{:x}", i + 1),
        )
        .await;
        assert_eq!(r["error"], "Wrong username or password");
    }
    let r = login_plain(&t, "ravi", PW, "2001:db8:aa:bb:ffff::1").await;
    assert_eq!(r["error"], "Too many failed attempts, try again later");
    assert!(login_plain(&t, "ravi", PW, "2001:db8:aa:bc::1").await["access_token"].is_string());
}

#[tokio::test]
async fn update_answers_carry_published_at() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000131").await;
    let manifest = json!({"product": "QRDesk", "platform": "macos-arm64", "build": 31, "version": "1.0.0",
        "channel": "stable", "file": "Q.zip", "size": 1, "sha256": "00".repeat(32), "min_from_build": 1})
    .to_string();
    {
        let mut c = t.db.conn().await.unwrap();
        sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig, created_at)
                     values('macos-arm64', 31, '1.0.0', 'stable', 'Q.zip', 1, ?, ?, 'sig', '2026-12-01 08:00:00')")
            .bind("00".repeat(32))
            .bind(&manifest)
            .execute(c.deref_mut())
            .await
            .unwrap();
    }
    let want = 1796112000i64; // 2026-12-01 08:00:00 UTC
    let body = json!({"platform": "macos-arm64", "build": 30}).to_string();
    let (s, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/update/check", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    // The signed manifest is untouched; published_at sits beside it.
    assert_eq!(v["manifest"], manifest.as_str());
    assert_eq!(v["sig"], "sig");
    assert_eq!(v["url"], "/api/qrd/update/file/macos-arm64/31");
    assert_eq!(v["published_at"], want);
    // The heartbeat hint too.
    let hb = json!({"qrd_update": {"platform": "macos-arm64", "build": 30, "version": "1.0.0"}})
        .to_string();
    let (s, _, b) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", hb.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        v["update_hint"],
        json!({"build": 31, "version": "1.0.0", "published_at": want})
    );
    // Up to date: nothing but the device's channel (b35+ clients remember it).
    let body = json!({"platform": "macos-arm64", "build": 31}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/update/check", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap(),
        json!({"channel": "stable"})
    );
    crate::qrd_update::cli_target(&t.db, &d.id, "test")
        .await
        .unwrap();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/update/check", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap(),
        json!({"channel": "test"})
    );
}

// ------------------------------------------------------------------ b33: device trust boundaries

/// Bind `id` to a fresh account straight in the database.
async fn bind_direct(db: &Database, id: &str, user: &str) -> Vec<u8> {
    let g = db.insert_user(user, "x", false).await.unwrap();
    sqlx::query("update peer set user=? where id=?")
        .bind(&g)
        .bind(id)
        .execute(db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    g
}

async fn count(db: &Database, sql: &str, id: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(db.conn().await.unwrap().deref_mut())
        .await
        .unwrap()
}

#[tokio::test]
async fn audit_needs_a_bound_device_and_a_plain_nonce() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000201").await;
    let alarm = |nonce: &str| json!({"typ": 1001, "info": "x", "nonce": nonce}).to_string();

    // Unbound: refused (4xx: the client does not retry), nothing stored.
    for path in ["/api/audit/conn", "/api/audit/file", "/api/audit/alarm"] {
        let (s, _, _) = send(
            &t.app,
            signed_req(&d, path, alarm("n-1").as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
    }
    // ...but heartbeat and sysinfo still work.
    let (s, _, _) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(&t.app, signed_req(&d, "/api/sysinfo", b"{}", None, None)).await;
    assert_eq!(s, StatusCode::OK);

    bind_direct(&t.db, &d.id, "hal").await;
    // A server-alarm style nonce (`kind:...`) is refused...
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    for bad in [
        format!("tls_expiring:{today}"),
        "server:2001:x".to_owned(),
        "a".repeat(65),
        "a\nb".to_owned(),
    ] {
        let (s, _, _) = send(
            &t.app,
            signed_req(&d, "/api/audit/alarm", alarm(&bad).as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    // ...a plain one is stored once.
    for _ in 0..2 {
        let (s, _, _) = send(
            &t.app,
            signed_req(&d, "/api/audit/alarm", alarm("n-1").as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(
        count(
            &t.db,
            "select count(*) from audit_alarm where device_id=?",
            &d.id
        )
        .await,
        1
    );
    // Nonces are unique per device, not globally.
    let d2 = add_device(&t.db, "100000202").await;
    bind_direct(&t.db, &d2.id, "ida").await;
    let (s, _, _) = send(
        &t.app,
        signed_req(&d2, "/api/audit/alarm", alarm("n-1").as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        count(
            &t.db,
            "select count(*) from audit_alarm where device_id=?",
            &d2.id
        )
        .await,
        1
    );

    // The certificate expiry alarm still lands (once per certificate and
    // threshold, b51).
    qrd::record_cert_expiring(&t.qrd, "api", 5, 7, "AA:BB", "2027-01-01T00:00:00Z").await;
    qrd::record_cert_expiring(&t.qrd, "api", 4, 7, "AA:BB", "2027-01-01T00:00:00Z").await;
    assert_eq!(
        count(
            &t.db,
            "select count(*) from audit_alarm where device_id='' and nonce=?",
            "cert_expiring:api:AABB:7"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn audit_fields_are_clipped_and_capped_per_day() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000203").await;
    bind_direct(&t.db, &d.id, "jo").await;
    let long = "é".repeat(5000); // 10000 bytes
    let body = json!({"conn_id": 1, "peer_id": long, "type": 0, "path": long, "is_file": true, "info": long}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/audit/file", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (p, i): (String, String) =
        sqlx::query_as("select path, info from audit_file where device_id=?")
            .bind(&d.id)
            .fetch_one(t.db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
    assert_eq!(p.len(), qrd::AUDIT_FIELD_MAX);
    assert_eq!(i.len(), qrd::AUDIT_FIELD_MAX);
    let body = json!({"action": "new", "conn_id": 2, "ip": long}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/audit/conn", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        count(
            &t.db,
            "select length(cast(ip as blob)) from audit_conn where device_id=?",
            &d.id
        )
        .await,
        qrd::AUDIT_FIELD_MAX as i64
    );

    // Fill today's quota (conn + file + alarm together), then one more is refused.
    sqlx::query(
        "with recursive n(i) as (select 1 union all select i + 1 from n where i < ?)
         insert into audit_alarm(device_id, typ, info, nonce) select ?, 1, '', 'fill-' || i from n",
    )
    .bind(qrd::AUDIT_DAILY_CAP - 2)
    .bind(&d.id)
    .execute(t.db.conn().await.unwrap().deref_mut())
    .await
    .unwrap();
    let alarm = json!({"typ": 1001, "info": "x"}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/audit/alarm", alarm.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // Yesterday's rows do not count.
    sqlx::query(
        "update audit_alarm set created_at = datetime('now', '-1 day') where nonce like 'fill-%'",
    )
    .execute(t.db.conn().await.unwrap().deref_mut())
    .await
    .unwrap();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/audit/alarm", alarm.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn wake_results_only_from_the_tasks_proxies() {
    let _e = Env::lock();
    let t = setup().await;
    let proxy = add_device(&t.db, "100000211").await;
    let other = add_device(&t.db, "100000212").await;
    let task = "6f1d2c3b-0000-4000-8000-000000000001";
    sqlx::query("insert into wake_task(task, user_guid, target_id, proxies, status) values(?, x'00', '100000213', ?, 'queued')")
        .bind(task)
        .bind(json!([{"id": proxy.id, "name": "p"}]).to_string())
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let status = || async {
        sqlx::query_scalar::<_, String>("select status from wake_task where task=?")
            .bind(task)
            .fetch_one(t.db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
    };
    let hb = |sent: i64| {
        json!({"wake_results": [{"task": task, "sent": sent, "error": "x\ny"}]}).to_string()
    };
    let (s, _, _) = send(
        &t.app,
        signed_req(&other, "/api/heartbeat", hb(3).as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status().await, "queued", "not one of the task's proxies");
    send(
        &t.app,
        signed_req(&proxy, "/api/heartbeat", hb(0).as_bytes(), None, None),
    )
    .await;
    assert_eq!(status().await, "failed");
    send(
        &t.app,
        signed_req(&other, "/api/heartbeat", hb(3).as_bytes(), None, None),
    )
    .await;
    assert_eq!(status().await, "failed");
    send(
        &t.app,
        signed_req(&proxy, "/api/heartbeat", hb(3).as_bytes(), None, None),
    )
    .await;
    assert_eq!(status().await, "sent");
}

#[tokio::test]
async fn stable_device_cannot_fetch_a_test_build() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000221").await;
    sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig)
                 values('macos-arm64', 41, '1.0.0', 'test', 'Q.zip', 1, '', '', '')")
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let path = "/api/qrd/update/file/macos-arm64/41";
    let ts = sealed::now_secs().to_string();
    let msg = qrd::request_message("GET", path, &ts, b"");
    let sig = base64::encode(sign::sign_detached(&msg, &d.sk).to_bytes());
    let req = request(
        "GET",
        path,
        None,
        "192.0.2.60",
        &[("x-qrd-id", &d.id), ("x-qrd-ts", &ts), ("x-qrd-sig", &sig)],
    );
    let (s, _, _) = send(&t.app, req).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(
        crate::qrd_update::release_file_for(&t.db, "macos-arm64", 41, &d.id).await,
        None
    );
    crate::qrd_update::cli_target(&t.db, &d.id, "test")
        .await
        .unwrap();
    assert_eq!(
        crate::qrd_update::release_file_for(&t.db, "macos-arm64", 41, &d.id)
            .await
            .as_deref(),
        Some("Q.zip")
    );
}

// ------------------------------------------------------------------ one account cannot act on another's devices

/// Mark `id` as registered just now (what the rendezvous server does on RegisterPeer).
async fn mark_online(t: &T, id: &str) {
    let p = t.pm.get(id).await.unwrap();
    p.write().await.last_reg_time = std::time::Instant::now();
}

async fn bearer_of(t: &T, name: &str, ip: &str) -> String {
    add_user(&t.db, name, PW, false).await;
    let tok = login_plain(t, name, PW, ip).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    format!("Bearer {tok}")
}

async fn get_json(t: &T, uri: &str, auth: &str) -> (StatusCode, Value) {
    let (s, _, b) = send(
        &t.app,
        request("GET", uri, None, "192.0.2.70", &[("authorization", auth)]),
    )
    .await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn post_as(t: &T, uri: &str, v: &Value, auth: &str) -> (StatusCode, Value) {
    post_json(&t.app, uri, v, "192.0.2.70", &[("authorization", auth)]).await
}

/// The user endpoints answer someone else's device exactly like a missing one
/// (200 `{"error":"not_found"}`), and change nothing.
#[tokio::test]
async fn other_accounts_devices_are_out_of_reach() {
    let _e = Env::lock();
    let t = setup().await;
    let alice = bearer_of(&t, "t1-alice", "192.0.2.71").await;
    let bob = bearer_of(&t, "t1-bob", "192.0.2.72").await;
    let ga =
        t.db.get_user_by_name("t1-alice")
            .await
            .unwrap()
            .unwrap()
            .guid;
    let gb = t.db.get_user_by_name("t1-bob").await.unwrap().unwrap().guid;

    // Bob: a sleeping target, an online wake proxy on its LAN. Alice: one device.
    let target = add_device(&t.db, "330000001").await;
    let proxy = add_device(&t.db, "330000002").await;
    let mine = add_device(&t.db, "330000003").await;
    t.db.set_peer_info(
        &target.id,
        &json!({"nics": [{"mac": "aa:bb:cc:00:00:01", "ipv4": "192.168.77.10", "prefix": 24}]})
            .to_string(),
    )
    .await
    .unwrap();
    t.db.set_peer_info(&proxy.id, &json!({"caps": ["wake_proxy"], "nics": [{"mac": "aa:bb:cc:00:00:02", "ipv4": "192.168.77.11", "prefix": 24}]}).to_string())
        .await
        .unwrap();
    for (d, g) in [(&target, &gb), (&proxy, &gb), (&mine, &ga)] {
        qrd::apply_binding(&t.db, &d.id, Some(g)).await.unwrap();
    }
    // A release newer than what the proxy runs, so a push would have something to do.
    sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig)
                 values('macos-arm64', 90, '1.0.0', 'stable', 'Q.zip', 1, '', '{}', '')")
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let hb = json!({"qrd_update": {"platform": "macos-arm64", "build": 80, "version": "1.0.0"}})
        .to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&proxy, "/api/heartbeat", hb.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    mark_online(&t, &proxy.id).await;
    mark_online(&t, &mine.id).await;
    let pending = |id: String| {
        let db = t.db.clone();
        async move {
            count(
                &db,
                "select count(*) from qrd_pending where device_id=?",
                &id,
            )
            .await
        }
    };
    let tasks = || async {
        sqlx::query_scalar::<_, i64>("select count(*) from wake_task")
            .fetch_one(t.db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
    };
    let not_found = json!({"error": "not_found"});

    // --- wake
    let (s, v) = post_as(&t, "/api/qrd/wake", &json!({"id": target.id}), &alice).await;
    assert_eq!((s, &v), (StatusCode::OK, &not_found));
    assert_eq!(tasks().await, 0);
    assert_eq!(pending(proxy.id.clone()).await, 0);
    // Control: the owner can.
    let (s, v) = post_as(&t, "/api/qrd/wake", &json!({"id": target.id}), &bob).await;
    assert_eq!(s, StatusCode::OK);
    let task = v["task"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_owned();
    assert_eq!(tasks().await, 1);
    assert_eq!(pending(proxy.id.clone()).await, 1);

    // --- wake status: with the target now online a read by the owner would
    // flip it to "online"; alice's read must not even do that.
    mark_online(&t, &target.id).await;
    let status = || async {
        sqlx::query_scalar::<_, String>("select status from wake_task where task=?")
            .bind(&task)
            .fetch_one(t.db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
    };
    let (s, v) = get_json(&t, &format!("/api/qrd/wake/{task}"), &alice).await;
    assert_eq!((s, &v), (StatusCode::OK, &not_found));
    assert_eq!(status().await, "queued");

    // --- wake result: alice's device is not one of the task's proxies.
    let res = json!({"wake_results": [{"task": task, "sent": 2}]}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&mine, "/api/heartbeat", res.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status().await, "queued");
    assert!(
        !qrd::set_wake_status(&t.db, &task, &mine.id, "sent", "", true)
            .await
            .unwrap()
    );
    assert!(
        !qrd::set_wake_status(&t.db, &task, &target.id, "sent", "", true)
            .await
            .unwrap(),
        "the target itself is no proxy"
    );
    assert_eq!(status().await, "queued");
    let (_, v) = get_json(&t, &format!("/api/qrd/wake/{task}"), &bob).await;
    assert_eq!(v["status"], "online");

    // --- disconnect
    let before = pending(proxy.id.clone()).await;
    let (s, v) = post_as(
        &t,
        "/api/qrd/disconnect",
        &json!({"id": proxy.id, "conn_id": 7}),
        &alice,
    )
    .await;
    assert_eq!((s, &v), (StatusCode::OK, &not_found));
    assert_eq!(pending(proxy.id.clone()).await, before);
    let (s, v) = post_as(
        &t,
        "/api/qrd/disconnect",
        &json!({"id": proxy.id, "conn_id": 7}),
        &bob,
    )
    .await;
    assert_eq!((s, v["ok"].clone()), (StatusCode::OK, json!(true)));
    assert_eq!(pending(proxy.id.clone()).await, before + 1);

    // --- audit: bob's device records one of each; alice sees none of them.
    for (path, body) in [
        (
            "/api/audit/conn",
            json!({"action": "new", "conn_id": 1, "ip": "198.51.100.1"}),
        ),
        (
            "/api/audit/file",
            json!({"conn_id": 1, "peer_id": "x", "type": 0, "path": "/secret", "is_file": true, "info": "{}"}),
        ),
        (
            "/api/audit/alarm",
            json!({"typ": 1001, "info": "x", "nonce": "t1-n"}),
        ),
    ] {
        let (s, _, _) = send(
            &t.app,
            signed_req(&proxy, path, body.to_string().as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{path}");
    }
    for kind in ["conn", "file", "alarm"] {
        let (s, v) = get_json(
            &t,
            &format!("/api/qrd/audit?kind={kind}&device={}", proxy.id),
            &alice,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["items"], json!([]), "{kind}: {v}");
        let (_, v) = get_json(&t, &format!("/api/qrd/audit?kind={kind}"), &alice).await;
        assert_eq!(v["items"], json!([]), "{kind} unfiltered: {v}");
        let (_, v) = get_json(
            &t,
            &format!("/api/qrd/audit?kind={kind}&device={}", proxy.id),
            &bob,
        )
        .await;
        assert_eq!(
            v["items"].as_array().map(|a| a.len()),
            Some(1),
            "{kind}: {v}"
        );
    }

    // --- update/device
    let (s, v) = get_json(
        &t,
        &format!("/api/qrd/update/device?id={}", proxy.id),
        &alice,
    )
    .await;
    assert_eq!((s, &v), (StatusCode::OK, &not_found));
    let (_, v) = get_json(&t, &format!("/api/qrd/update/device?id={}", proxy.id), &bob).await;
    assert_eq!(v["build"], 80, "{v}");

    // --- update/push
    let before = pending(proxy.id.clone()).await;
    let (s, v) = post_as(&t, "/api/qrd/update/push", &json!({"id": proxy.id}), &alice).await;
    assert_eq!((s, &v), (StatusCode::OK, &not_found));
    assert_eq!(pending(proxy.id.clone()).await, before);
    let (_, v) = post_as(&t, "/api/qrd/update/push", &json!({"id": proxy.id}), &bob).await;
    assert_eq!(v["queued"], true, "{v}");
    assert_eq!(pending(proxy.id.clone()).await, before + 1);

    // Bindings untouched by all of the above.
    assert_eq!(bound_to(&t.db, &proxy.id).await, Some(gb.clone()));
    assert_eq!(bound_to(&t.db, &mine.id).await, Some(ga.clone()));

    // --- blacklist: per account. Alice's list never reaches bob's devices.
    let (s, v) = post_as(
        &t,
        "/api/qrd/blacklist",
        &json!({"ids": ["123456789"], "ips": ["198.51.100.0/24"]}),
        &alice,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = get_json(&t, "/api/qrd/blacklist", &bob).await;
    assert_eq!(
        (v["ids"].clone(), v["ips"].clone()),
        (json!([]), json!([])),
        "{v}"
    );
    let (s, _, b) = send(
        &t.app,
        signed_req(&proxy, "/api/heartbeat", b"{}", None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&b).contains("198.51.100"));
    let (_, _, b) = send(
        &t.app,
        signed_req(&mine, "/api/heartbeat", b"{}", None, None),
    )
    .await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        v["strategy"]["config_options"]["qrd-blacklist-ips"],
        "198.51.100.0/24"
    );
    // Bob replacing his list leaves alice's alone.
    post_as(
        &t,
        "/api/qrd/blacklist",
        &json!({"ips": ["203.0.113.0/24"]}),
        &bob,
    )
    .await;
    let (_, v) = get_json(&t, "/api/qrd/blacklist", &alice).await;
    assert_eq!(v["ips"], json!(["198.51.100.0/24"]));
    assert_eq!(v["ids"], json!(["123456789"]));

    // --- ip_blocked_for (signalling side), from the same data.
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    // The map is process-wide and other test modules refresh it from their own
    // databases: refresh and read back to back, retry a lost race.
    let blocked = |id: String, a: IpAddr| {
        let db = t.db.clone();
        async move {
            for _ in 0..5 {
                qrd::refresh_device_users(&db).await;
                if qrd::ip_blocked_for(&id, a) {
                    return true;
                }
            }
            false
        }
    };
    assert!(blocked(mine.id.clone(), ip("198.51.100.7")).await);
    assert!(!blocked(mine.id.clone(), ip("198.51.101.7")).await);
    assert!(
        !blocked(mine.id.clone(), ip("203.0.113.5")).await,
        "bob's list"
    );
    assert!(
        !blocked(proxy.id.clone(), ip("198.51.100.7")).await,
        "alice's list"
    );
    assert!(blocked(proxy.id.clone(), ip("203.0.113.5")).await);
    assert!(
        !blocked("339999999".to_owned(), ip("198.51.100.7")).await,
        "unknown device"
    );
    // Unbinding a device takes it out of its former account's list.
    qrd::apply_binding(&t.db, &mine.id, None).await.unwrap();
    assert!(!blocked(mine.id.clone(), ip("198.51.100.7")).await);
}

// ------------------------------------------------------------------ signed release download

/// A device-signed GET (QRD1Q over an empty body), with extra headers.
fn signed_get(d: &Dev, path: &str, extra: &[(&str, &str)]) -> Request<Body> {
    let ts = sealed::now_secs().to_string();
    let msg = qrd::request_message("GET", path, &ts, b"");
    let sig = base64::encode(sign::sign_detached(&msg, &d.sk).to_bytes());
    let mut h: Vec<(&str, &str)> =
        vec![("x-qrd-id", &d.id), ("x-qrd-ts", &ts), ("x-qrd-sig", &sig)];
    h.extend_from_slice(extra);
    request("GET", path, None, "192.0.2.80", &h)
}

#[tokio::test]
async fn release_download_end_to_end() {
    let mut e = Env::lock();
    let t = setup().await;
    let store = tempfile::tempdir().unwrap();
    e.set("QRD_RELEASE_DIR", store.path().to_str().unwrap());
    let (rpk, rsk) = sign::gen_keypair();
    let src_dir = tempfile::tempdir().unwrap();
    let body: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let src = src_dir.path().join("QRDesk.zip");
    std::fs::write(&src, &body).unwrap();
    let publish = |build: i64, channel: &str| {
        let m = json!({"product": "QRDesk", "platform": "macos-arm64", "build": build, "version": "1.0.0",
            "channel": channel, "file": "QRDesk.zip", "size": body.len(),
            "sha256": qrd::hex(&sodiumoxide::crypto::hash::sha256::hash(&body).0), "min_from_build": 1,
            "issued_at": sealed::now_secs()})
        .to_string()
        .into_bytes();
        let sig = base64::encode(
            sign::sign_detached(&crate::qrd_update::release_message(&m), &rsk).to_bytes(),
        );
        let (db, src) = (t.db.clone(), src.clone());
        async move { crate::qrd_update::publish(&db, &rpk, &m, &sig, &src, false).await }
    };
    publish(70, "stable").await.unwrap();
    publish(71, "test").await.unwrap();
    assert!(
        store.path().join("macos-arm64/70/QRDesk.zip").exists(),
        "QRD_RELEASE_DIR honoured"
    );
    let d = add_device(&t.db, "340000001").await;
    let p70 = "/api/qrd/update/file/macos-arm64/70";

    // The check answer points at the file; a signed GET returns all of it.
    let req = json!({"platform": "macos-arm64", "build": 69}).to_string();
    let (_, _, b) = send(
        &t.app,
        signed_req(&d, "/api/qrd/update/check", req.as_bytes(), None, None),
    )
    .await;
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["url"], p70);
    let (s, h, b) = send(&t.app, signed_get(&d, p70, &[])).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b, body);
    assert_eq!(hdr(&h, "accept-ranges"), "bytes");
    assert_eq!(hdr(&h, "content-length"), "1000");

    // Ranges: 206 with Content-Range and exactly those bytes.
    for (range, start, end) in [
        ("bytes=10-19", 10usize, 19usize),
        ("bytes=990-", 990, 999),
        ("bytes=-5", 995, 999),
        ("bytes=500-5000", 500, 999),
    ] {
        let (s, h, b) = send(&t.app, signed_get(&d, p70, &[("range", range)])).await;
        assert_eq!(s, StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(
            hdr(&h, "content-range"),
            format!("bytes {start}-{end}/1000"),
            "{range}"
        );
        assert_eq!(
            hdr(&h, "content-length"),
            (end - start + 1).to_string(),
            "{range}"
        );
        assert_eq!(b, body[start..=end], "{range}");
    }
    // Unsatisfiable: 416 with `bytes */size`, no body.
    for range in [
        "bytes=1000-",
        "bytes=20-10",
        "bytes=0-1,5-6",
        "bytes=-0",
        "lines=1-2",
    ] {
        let (s, h, b) = send(&t.app, signed_get(&d, p70, &[("range", range)])).await;
        assert_eq!(s, StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
        assert_eq!(hdr(&h, "content-range"), "bytes */1000", "{range}");
        assert!(b.is_empty(), "{range}");
    }

    // Unsigned, signed by another key, or by an unknown device: 401.
    let (s, _, _) = send(&t.app, request("GET", p70, None, "192.0.2.80", &[])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, other_sk) = sign::gen_keypair();
    let forged = Dev {
        id: d.id.clone(),
        sk: other_sk,
    };
    let (s, _, _) = send(&t.app, signed_get(&forged, p70, &[])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, ghost_sk) = sign::gen_keypair();
    let ghost = Dev {
        id: "349999999".into(),
        sk: ghost_sk,
    };
    let (s, _, _) = send(&t.app, signed_get(&ghost, p70, &[])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A signature for another path does not open this one.
    let p71 = "/api/qrd/update/file/macos-arm64/71";
    let mut r = signed_get(&d, p70, &[]);
    *r.uri_mut() = p71.parse().unwrap();
    let (s, _, _) = send(&t.app, r).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Stable device, test build: 404 although the file is there; on the test
    // channel it is served.
    assert!(store.path().join("macos-arm64/71/QRDesk.zip").exists());
    let (s, _, _) = send(&t.app, signed_get(&d, p71, &[])).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    crate::qrd_update::cli_target(&t.db, &d.id, "test")
        .await
        .unwrap();
    let (s, _, b) = send(&t.app, signed_get(&d, p71, &[])).await;
    assert_eq!((s, b.len()), (StatusCode::OK, 1000));

    // Unknown build, bad platform.
    let (s, _, _) = send(
        &t.app,
        signed_get(&d, "/api/qrd/update/file/macos-arm64/72", &[]),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = send(&t.app, signed_get(&d, "/api/qrd/update/file/macOS/70", &[])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Withdrawn: 404 from then on, the file still on disk.
    assert!(
        crate::qrd_update::cli_set(&t.db, "withdraw", "macos-arm64", 70)
            .await
            .unwrap()
    );
    let (s, _, _) = send(&t.app, signed_get(&d, p70, &[])).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = send(&t.app, signed_get(&d, p70, &[("range", "bytes=0-9")])).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(store.path().join("macos-arm64/70/QRDesk.zip").exists());

    // Active row whose file vanished: 404, not 500.
    std::fs::remove_file(store.path().join("macos-arm64/71/QRDesk.zip")).unwrap();
    let (s, _, _) = send(&t.app, signed_get(&d, p71, &[])).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // QRD_UPDATE=N: nothing is served.
    e.set("QRD_UPDATE", "N");
    let (s, _, _) = send(&t.app, signed_get(&d, p71, &[])).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

// ------------------------------------------------------------------ third-round audit fixes

/// A b35+-format request without the legacy `X-Qrd-Sig` (QRD2Q only).
fn sig2_only_req(d: &Dev, path: &str, body: &[u8], nonce: &str) -> Request<Body> {
    let ts = sealed::now_secs().to_string();
    let msg2 = qrd::request_message_v2("POST", path, &ts, nonce, body);
    let sig2 = base64::encode(sign::sign_detached(&msg2, &d.sk).to_bytes());
    let h: Vec<(&str, &str)> = vec![
        ("x-qrd-id", &d.id),
        ("x-qrd-ts", &ts),
        ("x-qrd-sig2", &sig2),
        ("x-qrd-nonce", nonce),
        ("host", "server.example:41120"),
    ];
    request("POST", path, Some(body), "192.0.2.60", &h)
}

#[tokio::test]
async fn sig2_alone_is_enough_and_sig_alone_needs_the_switch() {
    let mut e = Env::lock();
    e.defaults(); // QRD_SIG_NONCE unset: the strict default
    let t = setup().await;
    let d = add_device(&t.db, "100000301").await;
    let n = "1111222233334444aaaabbbbccccdddd";
    let (s, h, _) = send(&t.app, sig2_only_req(&d, "/api/heartbeat", b"{}", n)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdr(&h, "x-qrd-sig-v"), "2");
    // Still a one-time nonce.
    let (s, _, b) = send(&t.app, sig2_only_req(&d, "/api/heartbeat", b"{}", n)).await;
    assert_eq!(
        (s, b.as_slice()),
        (StatusCode::UNAUTHORIZED, b"replay".as_slice())
    );
    // No signature header at all: unsigned.
    let h: Vec<(&str, &str)> = vec![("x-qrd-id", &d.id), ("x-qrd-ts", "1")];
    let (s, _, b) = send(
        &t.app,
        request("POST", "/api/heartbeat", Some(b"{}"), "192.0.2.60", &h),
    )
    .await;
    assert_eq!(
        (s, b.as_slice()),
        (StatusCode::UNAUTHORIZED, b"unsigned".as_slice())
    );
    // QRD1Q only, under the default QRD_SIG_NONCE=Y: refused.
    let (s, _, b) = send(&t.app, signed_req(&d, "/api/heartbeat", b"{}", None, None)).await;
    assert_eq!(
        (s, b.as_slice()),
        (StatusCode::UNAUTHORIZED, b"nonce required".as_slice())
    );
}

#[tokio::test]
async fn nonce_cache_holds_only_requests_within_the_rate_limit() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000302").await;
    let before = t.qrd.limits.device_nonce.len();
    let mut limited = 0;
    for i in 0..(crate::ratelimit::DEVICE_PER_MIN + 40) {
        let n = format!("{i:032x}");
        let (s, _, _) = send(&t.app, sig2_only_req(&d, "/api/heartbeat", b"{}", &n)).await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            limited += 1;
        }
    }
    assert!(limited >= 40, "{limited}");
    // Refused requests left nothing behind.
    assert!(
        t.qrd.limits.device_nonce.len() - before <= crate::ratelimit::DEVICE_PER_MIN as usize,
        "{}",
        t.qrd.limits.device_nonce.len()
    );
}

#[tokio::test]
async fn update_check_refuses_a_bad_platform() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000303").await;
    for p in [
        json!("x".repeat(100_000)),
        json!("Mac OS"),
        json!(""),
        json!(null),
        json!("../etc"),
    ] {
        let body = json!({"platform": p, "build": 1}).to_string();
        let (s, _, _) = send(
            &t.app,
            signed_req(&d, "/api/qrd/update/check", body.as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let body = json!({"platform": "macos-arm64", "build": 1}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/qrd/update/check", body.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn devices_cannot_raise_server_alarms() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000304").await;
    bind_direct(&t.db, &d.id, "rena").await;
    for typ in [2000, 2002, 2004, 2005, 9999] {
        let a = json!({"typ": typ, "info": "x", "nonce": format!("r-{typ}")}).to_string();
        let (s, _, _) = send(
            &t.app,
            signed_req(&d, "/api/audit/alarm", a.as_bytes(), None, None),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{typ}");
    }
    let a = json!({"typ": 1001, "info": "x", "nonce": "r-1001"}).to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/audit/alarm", a.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        count(
            &t.db,
            "select count(*) from audit_alarm where device_id=?",
            &d.id
        )
        .await,
        1
    );
}

#[tokio::test]
async fn heartbeat_version_is_cut_to_32_bytes() {
    let _e = Env::lock();
    let t = setup().await;
    let d = add_device(&t.db, "100000305").await;
    let hb = json!({"qrd_update": {"platform": "macos-arm64", "build": 30,
        "version": format!("1.0.0\u{1b}]0;{}", "v".repeat(5000))}})
    .to_string();
    let (s, _, _) = send(
        &t.app,
        signed_req(&d, "/api/heartbeat", hb.as_bytes(), None, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let r = sqlx::query("select version from qrd_update_status where device_id=?")
        .bind(&d.id)
        .fetch_one(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let v: String = sqlx::Row::get(&r, 0);
    assert!(v.len() <= 32, "{}", v.len());
    // The CLI shows it without the escape.
    let rows = crate::qrd_update::cli_status(&t.db).await.unwrap();
    let line = rows.iter().find(|r| r.contains(&d.id)).unwrap();
    assert!(!line.contains('\u{1b}'));
}

/// Doc 29 (29b B3): an administrator's unfiltered audit view includes
/// records of devices no longer in the device table, and a database error is
/// reported, not shown as "no records".
#[tokio::test]
async fn audit_list_admin_sees_all_and_errors_are_errors() {
    let _e = Env::lock();
    let t = setup().await;
    add_user(&t.db, "t29-root", PW, true).await;
    let root = format!(
        "Bearer {}",
        login_plain(&t, "t29-root", PW, "192.0.2.91").await["access_token"]
            .as_str()
            .unwrap()
    );
    sqlx::query("insert into audit_alarm(device_id, typ, info, nonce) values('999000111', 1001, 'x', 'gone-1')")
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let (s, v) = get_json(&t, "/api/qrd/audit?kind=alarm", &root).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert!(
        items.iter().any(|x| x.to_string().contains("999000111")),
        "{v}"
    );
    // The table gone: an error, not an empty list.
    sqlx::query("drop table audit_alarm")
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let (s, v) = get_json(&t, "/api/qrd/audit?kind=alarm", &root).await;
    assert_ne!(s, StatusCode::OK, "{v}");
    assert!(v.get("items").is_none(), "{v}");
}

/// S6b (doc 17 §3.1–3.3): a backup refuses password changes (only the
/// primary can revoke the old tokens on both servers), still signs in, does
/// not offer updates, and both roles list the backup ID servers in caps.
#[tokio::test]
async fn backup_role_api() {
    let _e = Env::lock();
    let t = setup().await;
    crate::cluster::idsrv::add(&t.db, "st-server", "rd2.example.com:41116", "")
        .await
        .unwrap();
    let (_s, _h, b) = send(
        &t.app,
        request("GET", "/api/qrd/caps", None, "192.0.2.61", &[]),
    )
    .await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        v["id_servers"],
        json!([{"id": 1, "name": "st-server", "addr": "rd2.example.com:41116", "api": "https://rd2.example.com:41120"}])
    );
    assert!(v.get("role").is_none());
    assert!(v["features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "update"));

    crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
    add_user(&t.db, "dora", PW, false).await;
    let api = login_plain(&t, "dora", PW, "192.0.2.62").await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth = format!("Bearer {api}");
    let (_, r) = post_json(
        &t.app,
        "/api/password",
        &json!({"old_password": PW, "new_password": "long enough pw"}),
        "192.0.2.62",
        &[("authorization", &auth)],
    )
    .await;
    assert!(
        r["error"].as_str().unwrap().contains("primary server"),
        "{r}"
    );
    // The token still works: nothing changed.
    let (s, _) = post_json(
        &t.app,
        "/api/currentUser",
        &json!({}),
        "192.0.2.62",
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_s, _h, b) = send(
        &t.app,
        request("GET", "/api/qrd/caps", None, "192.0.2.61", &[]),
    )
    .await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["role"], "backup");
    assert!(
        !v["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "update"),
        "{v}"
    );
    assert_eq!(v["id_servers"][0]["name"], "st-server");
    crate::cluster::set_test_role(None);
}
