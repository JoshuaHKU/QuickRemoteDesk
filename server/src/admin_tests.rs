//! Web console tests: 404 when
//! off, 403 for non-admins, source networks, cookie attributes, session
//! expiry, CSP, CSV escaping, absent from the plain listener.

use crate::admin::{self, AdminState};
use crate::api::{router, ApiState};
use crate::database::{Database, OpenMode};
use crate::listener::PeerAddr;
use crate::qrd::QrdState;
use crate::ratelimit::Limits;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use hbb_common::tokio;
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;
use std::{
    net::{IpAddr, SocketAddr},
    ops::DerefMut,
    sync::{Arc, Mutex, MutexGuard},
};
use tower::ServiceExt;

static ENV: Mutex<()> = Mutex::new(());

struct Env {
    _g: MutexGuard<'static, ()>,
}

impl Env {
    /// Console on, reachable from the test LAN (the default since b31 is
    /// loopback only; `source_networks` checks that).
    fn on() -> Self {
        let g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("QRD_ADMIN_WEB_ALLOW", "192.168.0.0/16,127.0.0.0/8,::1/128");
        std::env::set_var("QRD_ADMIN_WEB", "Y");
        std::env::remove_var("QRD_RELEASE_PUBKEY");
        std::env::remove_var("QRD_RELEASE_DIR");
        Self { _g: g }
    }
    fn off() -> Self {
        let e = Self::on();
        std::env::remove_var("QRD_ADMIN_WEB");
        e
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        std::env::remove_var("QRD_ADMIN_WEB");
        std::env::remove_var("QRD_ADMIN_WEB_ALLOW");
        std::env::remove_var("QRD_RELEASE_PUBKEY");
        std::env::remove_var("QRD_RELEASE_DIR");
    }
}

struct T {
    _dir: tempfile::TempDir,
    db: Database,
    /// What the HTTPS listener serves.
    tls: Router,
    /// What the plain listener serves.
    plain: Router,
    pm: crate::peer::PeerMap,
    qrd: QrdState,
}

const PW: &str = "correct horse battery";
const LAN: &str = "192.168.1.20";

async fn setup() -> T {
    sodiumoxide::init().ok();
    let dir = tempfile::tempdir().unwrap();
    let url = dir.path().join("db_v2.sqlite3");
    let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
        .await
        .unwrap();
    let (_pk, sk) = sign::gen_keypair();
    let limits = Arc::new(Limits::default());
    let pm = crate::peer::PeerMap::from_db(db.clone());
    let qrd = QrdState::new(db.clone(), pm.clone(), Some(sk.clone()), limits.clone()).await;
    let state = ApiState::new(db.clone(), Some(sk), limits);
    let st = AdminState::new(
        qrd.clone(),
        dir.path().join("missing-cert.pem"),
        dir.path().join("missing-key.pem"),
        21116,
    );
    let tls = router(state.clone(), qrd.clone()).merge(admin::router(st));
    let plain = router(state, qrd.clone());
    for (name, admin) in [("boss", true), ("alice", false)] {
        let h = crate::account::hash_password(PW).unwrap();
        db.insert_user(name, &h, admin).await.unwrap();
    }
    T {
        _dir: dir,
        db,
        tls,
        plain,
        pm,
        qrd,
    }
}

fn request(
    method: &str,
    uri: &str,
    body: Option<&Value>,
    ip: &str,
    cookie: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", format!("other=1; {}={c}", admin::COOKIE));
    }
    let mut req = match body {
        Some(v) => {
            let bytes = v.to_string().into_bytes();
            b.header("content-type", "application/json")
                .header("content-length", bytes.len().to_string())
                .body(Body::from(bytes))
                .unwrap()
        }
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

async fn get(t: &T, uri: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, Vec<u8>) {
    send(&t.tls, request("GET", uri, None, LAN, cookie)).await
}

/// Sign in; returns (status, cookie value if any, Set-Cookie header).
async fn login(t: &T, name: &str, pw: &str, ip: &str) -> (StatusCode, Option<String>, String) {
    let (s, h, _) = send(
        &t.tls,
        request(
            "POST",
            "/admin/api/login",
            Some(&json!({"username": name, "password": pw})),
            ip,
            None,
        ),
    )
    .await;
    let sc = h
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let val = sc
        .split(';')
        .next()
        .and_then(|kv| kv.split_once('='))
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty());
    (s, val, sc)
}

#[tokio::test]
async fn off_by_default_and_absent_from_plain_listener() {
    let _e = Env::off();
    let t = setup().await;
    for p in [
        "/admin/",
        "/admin/login",
        "/admin/static/app.js",
        "/admin/api/overview",
    ] {
        assert_eq!(get(&t, p, None).await.0, StatusCode::NOT_FOUND, "{p}");
    }
    let (s, _, _) = login(&t, "boss", PW, LAN).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    drop(_e);
    let _e = Env::on();
    for p in ["/admin/", "/admin/login", "/admin/api/overview"] {
        let (s, _, _) = send(&t.plain, request("GET", p, None, LAN, None)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "plain {p}");
    }
    let (s, _, _) = send(
        &t.plain,
        request(
            "POST",
            "/admin/api/login",
            Some(&json!({"username": "boss", "password": PW})),
            LAN,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pages_carry_security_headers() {
    let _e = Env::on();
    let t = setup().await;
    // Every page in PAGES has a route (b45 shipped without /admin/relays).
    for p in admin::PAGES {
        let uri = match p {
            "overview" => "/admin/".to_string(),
            // Detail pages hang under their list (b51).
            "device" => "/admin/devices/123456789".to_string(),
            "user" => "/admin/users/alice".to_string(),
            _ => format!("/admin/{p}"),
        };
        let (s, _, _) = get(&t, &uri, None).await;
        assert_ne!(s, StatusCode::NOT_FOUND, "{uri}");
    }
    for p in [
        "/admin/",
        "/admin/devices",
        "/admin/login",
        "/admin/static/app.css",
        "/admin/api/overview",
    ] {
        let (_, h, _) = get(&t, p, None).await;
        assert_eq!(
            h["content-security-policy"], "default-src 'self'; frame-ancestors 'none'",
            "{p}"
        );
        assert_eq!(h["x-frame-options"], "DENY");
        assert_eq!(h["x-content-type-options"], "nosniff");
        assert_eq!(h["referrer-policy"], "no-referrer");
        assert_eq!(h["cache-control"], "no-store");
        assert_eq!(h["strict-transport-security"], "max-age=0", "{p}");
    }
    let (s, h, b) = get(&t, "/admin/audit", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
    let html = String::from_utf8(b).unwrap();
    assert!(html.contains("data-page=\"audit\""));
    // Nothing inline for the CSP to block, nothing external: the only URLs
    // are the footer's plain links to the source and the licence (AGPL §13).
    let rest = html
        .replace("https://github.com/JoshuaHKU/QuickRemoteDesk", "")
        .replace("https://www.gnu.org/licenses/agpl-3.0.html", "");
    assert!(!html.contains("<script>") && !html.contains("style=") && !rest.contains("http"));
    let (s, _, b) = get(&t, "/admin/static/i18n.json", None).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(v["zh"].is_object() && v["en"].is_object());
    // Same keys in both languages.
    let keys = |l: &str| -> Vec<String> {
        let mut k: Vec<String> = v[l].as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys("zh"), keys("en"));
}

#[tokio::test]
async fn source_networks() {
    let _e = Env::on();
    // The default (unset): loopback only, private ranges included in the refusal.
    std::env::remove_var("QRD_ADMIN_WEB_ALLOW");
    let t = setup().await;
    for ip in [
        "203.0.113.9",
        "2001:db8::1",
        "100.64.0.1",
        "10.1.2.3",
        "172.20.0.1",
        "192.168.0.9",
        "::ffff:192.168.3.4",
    ] {
        let (s, _, _) = send(&t.tls, request("GET", "/admin/", None, ip, None)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{ip}");
        let (s, _, _) = login(&t, "boss", PW, ip).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{ip}");
    }
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        let (s, _, _) = send(&t.tls, request("GET", "/admin/", None, ip, None)).await;
        assert_eq!(s, StatusCode::OK, "{ip}");
    }
    // LAN access is explicit.
    std::env::set_var("QRD_ADMIN_WEB_ALLOW", "10.0.0.0/8,192.168.0.0/16");
    for ip in ["10.1.2.3", "192.168.0.9", "::ffff:192.168.3.4"] {
        let (s, _, _) = send(&t.tls, request("GET", "/admin/", None, ip, None)).await;
        assert_eq!(s, StatusCode::OK, "{ip}");
    }
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "172.20.0.1", None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    std::env::set_var("QRD_ADMIN_WEB_ALLOW", "203.0.113.0/24");
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "203.0.113.9", None))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, LAN, None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // A typo locks everyone out rather than opening the console up.
    std::env::set_var("QRD_ADMIN_WEB_ALLOW", "not-a-network");
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, LAN, None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn login_admin_only_and_cookie_attributes() {
    let _e = Env::on();
    let t = setup().await;
    let (s, c, _) = login(&t, "boss", "wrong password!", LAN).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(c.is_none());
    let (s, c, _) = login(&t, "nobody", PW, LAN).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(c.is_none());
    let (s, c, _) = login(&t, "alice", PW, LAN).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(c.is_none());

    let (s, c, sc) = login(&t, "boss", PW, LAN).await;
    assert_eq!(s, StatusCode::OK);
    let c = c.unwrap();
    for attr in [
        "Path=/admin",
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Max-Age=28800",
    ] {
        assert!(sc.split("; ").any(|a| a == attr), "{attr} missing in {sc}");
    }
    // Stored as a hash, kind web.
    let rows = t.db.list_tokens(None).await.unwrap();
    let web: Vec<_> = rows.iter().filter(|r| r.kind == "web").collect();
    assert_eq!(web.len(), 1);
    assert_eq!(web[0].user, "boss");
    assert_eq!(web[0].device_id, format!("web {LAN}"));

    let (s, _, b) = get(&t, "/admin/api/me", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["name"], "boss");
    assert_eq!(
        get(&t, "/admin/api/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&t, "/admin/api/me", Some("deadbeef")).await.0,
        StatusCode::UNAUTHORIZED
    );

    // The console session is not a Bearer, and a Bearer is not a session.
    let r = Request::builder()
        .method("POST")
        .uri("/api/currentUser")
        .header("authorization", format!("Bearer {c}"))
        .header("content-length", "0")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&t.tls, r).await.0, StatusCode::UNAUTHORIZED);
    let api = crate::account::issue_tokens(
        &t.db,
        &t.db.get_user_by_name("boss").await.unwrap().unwrap(),
        "d1",
    )
    .await
    .unwrap();
    assert_eq!(
        get(&t, "/admin/api/me", Some(&api.api)).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Sign-ins are server alarms (device ""), recorded off the request path.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut c2 = t.db.conn().await.unwrap();
    let n: Vec<(i64, String)> =
        sqlx::query_as("select typ, device_id from audit_alarm order by id")
            .fetch_all(c2.deref_mut())
            .await
            .unwrap();
    drop(c2);
    let typs: Vec<i64> = n.iter().map(|x| x.0).collect();
    assert_eq!(
        typs.iter()
            .filter(|x| **x == crate::qrd::ALARM_ADMIN_LOGIN_FAIL)
            .count(),
        3
    );
    assert_eq!(
        typs.iter()
            .filter(|x| **x == crate::qrd::ALARM_ADMIN_LOGIN_OK)
            .count(),
        1
    );
    assert!(n.iter().all(|x| x.1.is_empty()));

    // Logout needs the CSRF header like every write: without it the
    // session stays.
    let (s, _, _) = send(
        &t.tls,
        request("POST", "/admin/api/logout", None, LAN, Some(&c)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(get(&t, "/admin/api/me", Some(&c)).await.0, StatusCode::OK);
    // With it, logout ends that session only.
    let mut req = request("POST", "/admin/api/logout", None, LAN, Some(&c));
    req.headers_mut()
        .insert(admin::CSRF_HEADER, admin::csrf_for(&c).parse().unwrap());
    let (s, h, _) = send(&t.tls, req).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    assert_eq!(
        get(&t, "/admin/api/me", Some(&c)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(t
        .db
        .user_by_token(&api.api, &[crate::database::TokenKind::Api])
        .await
        .unwrap()
        .is_some());
}

async fn exec(db: &Database, sql: &str) {
    let mut c = db.conn().await.unwrap();
    sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
}

#[tokio::test]
async fn session_expiry_and_revocation() {
    let _e = Env::on();
    let t = setup().await;
    let (_, c, _) = login(&t, "boss", PW, LAN).await;
    let c = c.unwrap();
    // Idle: past its deadline.
    exec(
        &t.db,
        "update user_token set expires_at = datetime('now', '-1 minute') where kind = 'web'",
    )
    .await;
    assert_eq!(
        get(&t, "/admin/api/me", Some(&c)).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Use slides the idle deadline forward, capped by the absolute limit.
    let (_, c, _) = login(&t, "boss", PW, LAN).await;
    let c = c.unwrap();
    exec(
        &t.db,
        "update user_token set expires_at = datetime('now', '+1 minute') where kind = 'web'",
    )
    .await;
    assert_eq!(get(&t, "/admin/api/me", Some(&c)).await.0, StatusCode::OK);
    let mut cn = t.db.conn().await.unwrap();
    let left: i64 = sqlx::query_scalar(
        "select cast((julianday(expires_at) - julianday('now')) * 1440 as integer) from user_token where token = ?",
    )
    .bind(crate::database::token_hash(&c))
    .fetch_one(cn.deref_mut())
    .await
    .unwrap();
    drop(cn);
    assert!((28..=30).contains(&left), "idle deadline {left} minutes");

    // Absolute: 8 hours after sign-in, whatever the idle deadline says.
    exec(
        &t.db,
        "update user_token set created_at = datetime('now', '-481 minutes'), expires_at = datetime('now', '+20 minutes') where kind = 'web'",
    )
    .await;
    assert_eq!(
        get(&t, "/admin/api/me", Some(&c)).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Revocation by prefix (token revoke), demotion and disabling end sessions.
    let (_, c, _) = login(&t, "boss", PW, LAN).await;
    let c = c.unwrap();
    let prefix = crate::database::token_hash(&c)[..8].to_owned();
    t.db.revoke_tokens(crate::database::TokenSelector::Prefix(prefix))
        .await
        .unwrap();
    assert_eq!(
        get(&t, "/admin/api/me", Some(&c)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, c, _) = login(&t, "boss", PW, LAN).await;
    let c = c.unwrap();
    let boss = t.db.get_user_by_name("boss").await.unwrap().unwrap();
    t.db.set_user_admin(&boss.guid, false).await.unwrap();
    assert_eq!(
        get(&t, "/admin/api/me", Some(&c)).await.0,
        StatusCode::UNAUTHORIZED
    );
    t.db.set_user_admin(&boss.guid, true).await.unwrap();
    assert_eq!(get(&t, "/admin/api/me", Some(&c)).await.0, StatusCode::OK);
    t.db.set_user_status("boss", 0).await.unwrap();
    assert_eq!(
        get(&t, "/admin/api/me", Some(&c)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn data_endpoints_are_read_only_and_redacted() {
    let _e = Env::on();
    let t = setup().await;
    let (_, c, _) = login(&t, "boss", PW, LAN).await;
    let c = c.unwrap();
    // A device bound to alice, with records and an alert channel carrying a key.
    t.db.insert_peer(
        "123456789",
        b"uuid",
        b"pkbytes",
        r#"{"ip":"192.0.2.7","hostname":"h1","platform":"Mac OS","name":"=cmd|calc"}"#,
    )
    .await
    .unwrap();
    let alice = t.db.get_user_by_name("alice").await.unwrap().unwrap();
    t.db.set_peer_user("123456789", Some(&alice.guid))
        .await
        .unwrap();
    exec(
        &t.db,
        "update user set notify = '{\"channels\":[{\"kind\":\"bark\",\"url\":\"https://bark.example.net/SECRETKEY/\"}]}' where name = 'alice'",
    )
    .await;
    exec(&t.db, "insert into audit_conn(device_id, conn_id, action, ip, nonce) values('123456789', 7, 'new', '198.51.100.1', 'n1')").await;
    exec(&t.db, "insert into audit_conn(device_id, conn_id, action, peer_id, peer_name, conn_type, primary_auth, nonce) values('123456789', 7, 'auth', '987', '\"Bob\", =HYPERLINK(1)', 0, 3, 'n2')").await;
    exec(&t.db, "insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig) values('macos-aarch64', 5, '1.0.0', 'test', 'QRDesk.zip', 1234, 'abcdef0123456789abcdef', '{}', 'SIGVALUE')").await;
    exec(&t.db, "insert into qrd_update_status(device_id, platform, build, version) values('123456789', 'macos-aarch64', 5, '1.0.0')").await;

    let mut all = String::new();
    for p in [
        "overview",
        "devices",
        "audit",
        "users",
        "releases",
        "health",
        "alarms",
        "sessions",
        "updates",
        "badges",
        "certs",
        "device/123456789",
        "user/alice",
    ] {
        let (s, _, b) = get(&t, &format!("/admin/api/{p}"), Some(&c)).await;
        assert_eq!(s, StatusCode::OK, "{p}");
        all.push_str(&String::from_utf8(b).unwrap());
        // Signed in or not, nothing but GET reaches them.
        let (s, _, _) = send(
            &t.tls,
            request(
                "POST",
                &format!("/admin/api/{p}"),
                Some(&json!({})),
                LAN,
                Some(&c),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "POST {p}");
        assert_eq!(
            get(&t, &format!("/admin/api/{p}"), None).await.0,
            StatusCode::UNAUTHORIZED,
            "{p} anonymous"
        );
    }
    for secret in [
        "argon2",
        "SECRETKEY",
        "SIGVALUE",
        "pkbytes",
        &crate::database::token_hash(&c),
        &c,
    ] {
        assert!(!all.contains(secret), "response leaks {secret}");
    }
    let (_, _, b) = get(&t, "/admin/api/devices?q=ALICE", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    let d = &v["items"][0];
    assert_eq!(d["id"], "123456789");
    assert_eq!(d["account"], "alice");
    assert_eq!(d["build"], 5);
    assert_eq!(d["channel"], "stable");
    assert_eq!(d["last_ip"], "192.0.2.7");
    assert_eq!(d["online"], false);
    let (_, _, b) = get(&t, "/admin/api/devices?q=nomatch", Some(&c)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let (_, _, b) = get(&t, "/admin/api/users", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    let a = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "alice")
        .unwrap()
        .clone();
    assert_eq!(a["devices"], 1);
    assert_eq!(a["channels"][0]["host"], "bark.example.net");
    assert_eq!(a["channels"][0]["signed"], false);
    let b0 = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "boss")
        .unwrap()
        .clone();
    assert_eq!(b0["web_sessions"], 1);
    assert_eq!(b0["logins"][0]["id"].as_str().unwrap().len(), 8);

    let (_, _, b) = get(&t, "/admin/api/releases", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["items"][0]["installed"], 1);
    assert_eq!(v["items"][0]["sha256"], "abcdef0123456789");

    // Audit: folded sessions, filters, CSV with formula guard.
    let (_, _, b) = get(
        &t,
        "/admin/api/audit?kind=conn&device=123456789&since=2000-01-01",
        Some(&c),
    )
    .await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["ip"], "198.51.100.1");
    assert_eq!(v["items"][0]["device_name"], "=cmd|calc");
    let (_, _, b) = get(&t, "/admin/api/audit?kind=conn&since=2999-01-01", Some(&c)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        get(&t, "/admin/api/audit?since=yesterday", Some(&c))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(&t, "/admin/api/audit?kind=bogus", Some(&c)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (s, h, b) = get(&t, "/admin/api/audit?kind=conn&format=csv", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().starts_with("text/csv"));
    assert!(h["content-disposition"]
        .to_str()
        .unwrap()
        .starts_with("attachment"));
    let csv = String::from_utf8(b).unwrap();
    assert!(csv.contains("\"'=cmd|calc\""), "{csv}");
    assert!(csv.contains("\"\"\"Bob\"\", =HYPERLINK(1)\""), "{csv}");
    // Server alarms (device "") are listed too.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (_, _, b) = get(&t, "/admin/api/audit?kind=alarm", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(v["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["typ"] == crate::qrd::ALARM_ADMIN_LOGIN_OK && x["device"] == ""));
}

// ------------------------------------------------------------------ console writes

/// Sign in and return (cookie, csrf).
async fn session(t: &T) -> (String, String) {
    let (s, h, b) = send(
        &t.tls,
        request(
            "POST",
            "/admin/api/login",
            Some(&json!({"username": "boss", "password": PW})),
            LAN,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let c = h["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let v: Value = serde_json::from_slice(&b).unwrap();
    let csrf = v["csrf"].as_str().unwrap().to_owned();
    assert_eq!(csrf, admin::csrf_for(&c));
    (c, csrf)
}

async fn act(t: &T, cookie: Option<&str>, csrf: Option<&str>, body: Value) -> (StatusCode, Value) {
    // L3 writes carry the target typed again; fill it unless the test sets it.
    let mut body = body;
    let a = body["action"].as_str().unwrap_or("").to_owned();
    if admin::action_level(&a) >= 3 && body.get("confirm").is_none() {
        body["confirm"] = json!(admin::confirm_expected(&a, &body));
    }
    let mut req = request("POST", "/admin/api/action", Some(&body), LAN, cookie);
    if let Some(x) = csrf {
        req.headers_mut()
            .insert(admin::CSRF_HEADER, x.parse().unwrap());
    }
    let (s, _, b) = send(&t.tls, req).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[tokio::test]
async fn writes_need_session_csrf_and_password() {
    let _e = Env::on();
    let t = setup().await;
    let body = json!({"action": "user_create", "name": "carol", "new_password": "another long pass", "password": PW});
    // No session.
    assert_eq!(
        act(&t, None, None, body.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (c, csrf) = session(&t).await;
    // /me hands out the same token.
    let (_, _, b) = get(&t, "/admin/api/me", Some(&c)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["csrf"],
        csrf.as_str()
    );
    // CSRF missing or wrong.
    let (s, v) = act(&t, Some(&c), None, body.clone()).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf"))
    );
    // Last hex digit changed (to something it is not: 1/16 of tokens end in 0).
    let last = if csrf.ends_with('0') { '1' } else { '0' };
    let bad = format!("{}{last}", &csrf[..csrf.len() - 1]);
    assert_eq!(
        act(&t, Some(&c), Some(&bad), body.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    // Wrong or missing password.
    let mut wrong = body.clone();
    wrong["password"] = json!("not the password");
    let (s, v) = act(&t, Some(&c), Some(&csrf), wrong).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_password"))
    );
    let mut none = body.clone();
    none["password"] = json!("");
    let (s, v) = act(&t, Some(&c), Some(&csrf), none).await;
    assert_eq!(
        (s, v["error"].as_str(), v["level"].as_i64()),
        (StatusCode::UNAUTHORIZED, Some("elevate"), Some(2))
    );
    assert!(t.db.get_user_by_name("carol").await.unwrap().is_none());
    // All three: done.
    let (s, v) = act(&t, Some(&c), Some(&csrf), body.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(t.db.get_user_by_name("carol").await.unwrap().is_some());
    // An admin demoted mid-session loses the console at once.
    exec(&t.db, "update user set is_admin = 0 where name = 'boss'").await;
    assert_eq!(
        act(
            &t,
            Some(&c),
            Some(&csrf),
            json!({"action": "user_disable", "name": "alice", "password": PW})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn each_write_works() {
    let _e = Env::on();
    let t = setup().await;
    let (c, csrf) = session(&t).await;
    let go = |b: Value| {
        let mut b = b;
        b["password"] = json!(PW);
        b
    };
    let ok = |r: (StatusCode, Value)| assert_eq!(r.0, StatusCode::OK, "{}", r.1);

    // Accounts.
    let (s, v) = act(&t, Some(&c), Some(&csrf), go(json!({"action": "user_create", "name": "two words", "new_password": "long enough pass"}))).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_name"))
    );
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_create", "name": "dave", "new_password": "short"})),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("weak_password"))
    );
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_create", "name": "dave", "new_password": "long enough pass"})),
    )
    .await);
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_create", "name": "dave", "new_password": "long enough pass"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_passwd", "name": "dave", "new_password": "a different pass"})),
    )
    .await);
    let d = t.db.get_user_by_name("dave").await.unwrap().unwrap();
    assert!(crate::account::verify_password(
        "a different pass",
        &d.password
    ));
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_disable", "name": "dave"})),
    )
    .await);
    assert_eq!(
        t.db.get_user_by_name("dave").await.unwrap().unwrap().status,
        0
    );
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_enable", "name": "dave"})),
    )
    .await);
    assert_eq!(
        t.db.get_user_by_name("dave").await.unwrap().unwrap().status,
        1
    );
    // The last enabled admin stays.
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "user_disable", "name": "boss"})),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("last_admin"))
    );

    // Devices.
    t.db.insert_peer("123456789", b"uuid", b"pk", r#"{"hostname":"h1"}"#)
        .await
        .unwrap();
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "device_bind", "id": "999", "user": "dave"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "device_bind", "id": "123456789", "user": "dave"})),
    )
    .await);
    let p = t.db.get_peer("123456789").await.unwrap().unwrap();
    assert_eq!(p.user.as_deref(), Some(d.guid.as_slice()));
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "device_unbind", "id": "123456789"})),
    )
    .await);
    assert!(t
        .db
        .get_peer("123456789")
        .await
        .unwrap()
        .unwrap()
        .user
        .is_none());
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "device_channel", "id": "123456789", "channel": "beta"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "device_channel", "id": "123456789", "channel": "test"})),
    )
    .await);
    let (_, _, b) = get(&t, "/admin/api/devices", Some(&c)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["items"][0]["channel"],
        "test"
    );

    // Releases.
    exec(&t.db, "insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig) values('windows-x64', 7, '1.0.0', 'test', 'QRDesk.exe', 1, 'ab', '{}', 's')").await;
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "release_promote", "platform": "windows-x64", "build": 7})),
    )
    .await);
    ok(act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "release_withdraw", "platform": "windows-x64", "build": 7})),
    )
    .await);
    let (_, _, b) = get(&t, "/admin/api/releases", Some(&c)).await;
    let r = &serde_json::from_slice::<Value>(&b).unwrap()["items"][0];
    assert_eq!(
        (r["channel"].as_str(), r["state"].as_str()),
        (Some("stable"), Some("withdrawn"))
    );
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "release_withdraw", "platform": "windows-x64", "build": 7})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // A test-signed b35+ manifest cannot be promoted in the database only.
    let m40 = json!({"product": "QRDesk", "platform": "windows-x64", "build": 40, "version": "1.0.0",
        "channel": "test", "file": "QRDesk.exe", "size": 1, "sha256": "ab".repeat(32),
        "issued_at": hbb_common::sealed::now_secs()});
    sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig) values('windows-x64', 40, '1.0.0', 'test', 'QRDesk.exe', 1, 'ab', ?, 's')")
        .bind(m40.to_string())
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        go(json!({"action": "release_promote", "platform": "windows-x64", "build": 40})),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("needs_resign"))
    );
    let (s, _) = act(&t, Some(&c), Some(&csrf), go(json!({"action": "nonsense"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Every change is on record, with who and what (9 successful writes above).
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let n: i64 = sqlx::query_scalar(
        "select count(*) from audit_alarm where typ = ? and info like '%\"user\":\"boss\"%'",
    )
    .bind(crate::qrd::ALARM_ADMIN_ACTION)
    .fetch_one(t.db.conn().await.unwrap().deref_mut())
    .await
    .unwrap();
    assert_eq!(n, 9);
    let n: i64 = sqlx::query_scalar(
        "select count(*) from audit_alarm where typ = ? and info like '%\"target\":\"123456789 -> dave\"%'",
    )
    .bind(crate::qrd::ALARM_ADMIN_ACTION)
    .fetch_one(t.db.conn().await.unwrap().deref_mut())
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn alarms_can_be_marked_handled() {
    let _e = Env::on();
    let t = setup().await;
    let (c, csrf) = session(&t).await;
    for i in 0..3 {
        exec(&t.db, &format!("insert into audit_alarm(device_id, typ, info, nonce) values('123', 1, '{{}}', 'a{i}')")).await;
    }
    let unhandled = |b: Vec<u8>| {
        serde_json::from_slice::<Value>(&b).unwrap()["alarms_unhandled"]
            .as_i64()
            .unwrap()
    };
    let (_, _, b) = get(&t, "/admin/api/overview", Some(&c)).await;
    assert_eq!(unhandled(b), 3);
    let (_, _, b) = get(&t, "/admin/api/audit?kind=alarm&device=123", Some(&c)).await;
    let ids: Vec<i64> = serde_json::from_slice::<Value>(&b).unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids.len(), 3);
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "alarm_handle", "ids": &ids[..2], "password": PW}),
    )
    .await;
    assert_eq!((s, v["handled"].as_i64()), (StatusCode::OK, Some(2)));
    let (_, _, b) = get(&t, "/admin/api/overview", Some(&c)).await;
    assert_eq!(unhandled(b), 1);
    let (_, _, b) = get(&t, "/admin/api/audit?kind=alarm&device=123", Some(&c)).await;
    let items = serde_json::from_slice::<Value>(&b).unwrap()["items"].clone();
    let done: Vec<&Value> = items
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| !x["handled_at"].is_null())
        .collect();
    assert_eq!(done.len(), 2);
    assert_eq!(done[0]["handled_by"], "boss");
    // Handling twice changes nothing; an empty list is refused.
    let (_, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "alarm_handle", "ids": &ids[..2], "password": PW}),
    )
    .await;
    assert_eq!(v["handled"].as_i64(), Some(0));
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "alarm_handle", "ids": [], "password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[test]
fn helpers() {
    use admin::{csv_cell, parse_since, url_host};
    assert_eq!(csv_cell(&json!("a,b")), "\"a,b\"");
    assert_eq!(csv_cell(&json!("say \"hi\"")), "\"say \"\"hi\"\"\"");
    assert_eq!(csv_cell(&json!("=1+1")), "\"'=1+1\"");
    assert_eq!(csv_cell(&json!("+x")), "\"'+x\"");
    assert_eq!(csv_cell(&json!("-x")), "\"'-x\"");
    assert_eq!(csv_cell(&json!("@x")), "\"'@x\"");
    assert_eq!(csv_cell(&json!("line\nbreak")), "\"line\nbreak\"");
    assert_eq!(csv_cell(&json!(-3)), "-3");
    assert_eq!(csv_cell(&Value::Null), "");
    assert_eq!(
        parse_since("2026-12-05").as_deref(),
        Some("2026-12-05 00:00:00")
    );
    assert_eq!(
        parse_since("2026-12-05T08:30").as_deref(),
        Some("2026-12-05 08:30:00")
    );
    assert_eq!(
        parse_since("2026-12-05 08:30:15").as_deref(),
        Some("2026-12-05 08:30:15")
    );
    assert!(parse_since("2026-13-05").is_none());
    assert!(parse_since("1 or 1=1").is_none());
    assert_eq!(
        url_host("https://qyapi.example.com/cgi-bin/webhook/send?key=SECRET"),
        "qyapi.example.com"
    );
    assert_eq!(url_host("not a url"), "");
    let mut h = HeaderMap::new();
    h.insert("cookie", "a=1; qrd_admin=abc ; b=2".parse().unwrap());
    assert_eq!(admin::cookie_token(&h).as_deref(), Some("abc"));
    h.insert("cookie", "xqrd_admin=abc".parse().unwrap());
    assert!(admin::cookie_token(&h).is_none());
    assert!(!admin::source_allowed(
        "192.168.1.1".parse().unwrap(),
        &crate::switches::parse_nets(crate::switches::ADMIN_WEB_DEFAULT_ALLOW)
    ));
    assert!(admin::source_allowed(
        "127.0.0.1".parse().unwrap(),
        &crate::switches::parse_nets(crate::switches::ADMIN_WEB_DEFAULT_ALLOW)
    ));
    // MAC lists for device_macs.
    assert_eq!(
        admin::macs_from(&json!("00-1B-21-DD-EE-01, 00:1b:21:dd:ee:02 001b21ddee01")).unwrap(),
        vec!["00:1b:21:dd:ee:01", "00:1b:21:dd:ee:02"]
    );
    assert!(
        admin::macs_from(&json!(["02:00:00:00:00:01"])).is_err(),
        "locally administered"
    );
    assert!(admin::macs_from(&json!("")).is_err());
    assert!(admin::macs_from(&json!("00:00:00:00:00:00")).is_err());
    assert!(!admin::source_allowed(
        "8.8.8.8".parse().unwrap(),
        &crate::switches::parse_nets(crate::switches::ADMIN_WEB_DEFAULT_ALLOW)
    ));
    // Every page the router names has a title in both languages.
    let v: Value = serde_json::from_str(include_str!("admin_web/i18n.json")).unwrap();
    for p in admin::PAGES {
        for l in ["zh", "en"] {
            assert!(v[l][format!("title_{p}")].is_string(), "{l} title_{p}");
            assert!(v[l][format!("nav_{p}")].is_string(), "{l} nav_{p}");
        }
    }
    // AGPL §13 (doc 31 §3): every console page links to the source.
    for html in [
        include_str!("admin_web/shell.html"),
        include_str!("admin_web/login.html"),
    ] {
        assert!(html.contains("https://github.com/JoshuaHKU/QuickRemoteDesk"));
        assert!(html.contains("AGPL-3.0"));
    }
    assert!(v["zh"]["source_code"].is_string() && v["en"]["source_code"].is_string());
}

// ------------------------------------------------------------------ console writes added in b31

#[tokio::test]
async fn default_admin_password_still_loopback_only() {
    let _e = Env::on();
    let t = setup().await;
    let h = crate::account::hash_password(crate::account::DEFAULT_ADMIN_PASSWORD).unwrap();
    t.db.insert_user("legacy", &h, true).await.unwrap();
    let (s, c, _) = login(&t, "legacy", crate::account::DEFAULT_ADMIN_PASSWORD, LAN).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(c.is_none());
    let (s, c, _) = login(
        &t,
        "legacy",
        crate::account::DEFAULT_ADMIN_PASSWORD,
        "127.0.0.1",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(c.is_some());
}

#[tokio::test]
async fn overview_recent_connections_and_uptime() {
    let _e = Env::on();
    let t = setup().await;
    for i in 0..7 {
        for (k, a) in ["new", "auth", "close"].iter().enumerate() {
            exec(&t.db, &format!(
                "insert into audit_conn(device_id, conn_id, action, peer_id, ip, conn_type, primary_auth, nonce)
                 values('5550001', {i}, '{a}', 'p{i}', '192.0.2.{i}', 0, 2, 'n{i}-{k}')"
            ))
            .await;
        }
    }
    let (c, _) = session(&t).await;
    let (s, _, b) = get(&t, "/admin/api/overview", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    let recent = v["recent_connections"].as_array().unwrap();
    assert_eq!(recent.len(), 5);
    // Newest first.
    assert_eq!(recent[0]["conn_id"], 6);
    assert_eq!(recent[0]["peer_id"], "p6");
    assert!(recent[0]["end"].is_string());
    assert!(v["uptime_secs"].is_u64());
    assert!(v["started_at"].as_str().unwrap().ends_with('Z'));
    // Health lists the plain-API check, passing by default.
    let (_, _, b) = get(&t, "/admin/api/health", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    let pa: Vec<&Value> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["item"] == "plain_api")
        .collect();
    assert_eq!(pa.len(), 1);
    assert_eq!(pa[0]["ok"], true);
    assert_eq!(pa[0]["detail"], "off");
    assert_eq!(v["ports"]["plain_api_mode"], "off");
}

#[tokio::test]
async fn devices_fold_duplicates_and_count_access() {
    let _e = Env::on();
    let t = setup().await;
    let nics = |mac: &str| {
        format!(
            r#"{{"hostname":"office","platform":"Windows","nics":[{{"name":"eth0","mac":"{mac}"}}]}}"#
        )
    };
    // 111 and 222: one machine (same real MAC, new ID after a reinstall);
    // 333: a VM with a VMware MAC equal to 444's -- not merged.
    t.db.insert_peer("111111111", b"u-old", b"pk1", &nics("00:1a:2b:3c:4d:5e"))
        .await
        .unwrap();
    t.db.insert_peer("222222222", b"u-new", b"pk2", &nics("00:1A:2B:3C:4D:5E"))
        .await
        .unwrap();
    t.db.insert_peer(
        "333333333",
        b"u-vm1",
        b"pk3",
        &nics("00:0c:29:00:00:01").replace("office", "vm1"),
    )
    .await
    .unwrap();
    t.db.insert_peer(
        "444444444",
        b"u-vm2",
        b"pk4",
        &nics("00:0c:29:00:00:01").replace("office", "vm2"),
    )
    .await
    .unwrap();
    exec(
        &t.db,
        "update peer set created_at = datetime('now', '-30 days') where id = '111111111'",
    )
    .await;
    // 222 is the newer record: seen through the update status.
    exec(&t.db, "insert into qrd_update_status(device_id, platform, build, version, seen_at) values('222222222', 'windows-x86_64', 50, '1.0.0', datetime('now'))").await;
    exec(&t.db, "insert into qrd_update_status(device_id, platform, build, version, seen_at) values('111111111', 'windows-x86_64', 40, '1.0.0', datetime('now', '-20 days'))").await;
    // Access: 3 sessions into 111 (old), 2 into 222, 1 out of 444 to 333.
    let mut n = 0;
    for (dev, peer, k) in [
        ("111111111", "9", 3),
        ("222222222", "9", 2),
        ("333333333", "444444444", 1),
    ] {
        for _ in 0..k {
            n += 1;
            exec(&t.db, &format!("insert into audit_conn(device_id, conn_id, action, peer_id, ip, conn_type, primary_auth, nonce) values('{dev}', {n}, 'auth', '{peer}', '192.0.2.1', 0, 2, 'c{n}')")).await;
        }
    }
    let (c, csrf) = session(&t).await;
    let (_, _, b) = get(&t, "/admin/api/devices?view=frequent", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["counts"]["machines"], 3, "{v}");
    assert_eq!(v["counts"]["records"], 4);
    let items = v["items"].as_array().unwrap();
    assert_eq!(
        items[0]["id"], "222222222",
        "newest record represents the machine"
    );
    assert_eq!(items[0]["conn_30d"], 5);
    assert_eq!(items[0]["old_ids"][0]["id"], "111111111");
    assert_eq!(items[0]["reasons"], json!(["mac"]));
    let daily = items[0]["daily"].as_array().unwrap();
    assert_eq!(daily.len(), 30);
    assert_eq!(daily[29], 5);
    // 333 and 444 each count once (as controlled and as controller).
    assert_eq!(items[1]["conn_30d"], 1);
    assert_eq!(items[2]["conn_30d"], 1);
    let (_, _, b) = get(&t, "/admin/api/devices?view=duplicates", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["groups"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["groups"][0]["kind"], "strong");
    // Paging.
    let (_, _, b) = get(
        &t,
        "/admin/api/devices?sort=name&per_page=2&page=2",
        Some(&c),
    )
    .await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["total"], 3);
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    // Detail: the group and both directions.
    let (s, _, b) = get(&t, "/admin/api/device/111111111", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["group"]["members"].as_array().unwrap().len(), 2);
    assert_eq!(v["device"]["conn_30d"], 5, "the machine's count");
    assert_eq!(v["incoming"].as_array().unwrap().len(), 5, "{v}");
    let (_, _, b) = get(&t, "/admin/api/device/444444444", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["outgoing"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(
        get(&t, "/admin/api/device/999", Some(&c)).await.0,
        StatusCode::NOT_FOUND
    );
    // Badges and the start page.
    let (_, _, b) = get(&t, "/admin/api/badges", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["devices"], 4);
    let (_, _, b) = get(&t, "/admin/api/overview", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["trend7"].as_array().unwrap().len(), 7);
    assert_eq!(v["trend7"][6]["n"], 6);
    assert_eq!(v["frequent"][0]["id"], "222222222");
    assert!(v["todo"].is_array());
    assert!(v["certs"].is_array());
    let _ = csrf;
}

#[tokio::test]
async fn levels_windows_confirm_and_oplog() {
    let _e = Env::on();
    let t = setup().await;
    admin::clear_windows();
    let (c, csrf) = session(&t).await;
    let a = |b: Value| act(&t, Some(&c), Some(&csrf), b);
    t.db.insert_peer("700000001", b"u1", b"pk", r#"{"hostname":"h"}"#)
        .await
        .unwrap();
    // No window yet: an L1 write asks for the password.
    let (s, v) = a(json!({"action": "device_pin", "id": "700000001"})).await;
    assert_eq!(
        (s, v["error"].as_str(), v["level"].as_i64()),
        (StatusCode::UNAUTHORIZED, Some("elevate"), Some(1))
    );
    // /elevate opens both windows; then L1 and L2 pass without it.
    let mut req = request(
        "POST",
        "/admin/api/elevate",
        Some(&json!({"password": PW})),
        LAN,
        Some(&c),
    );
    req.headers_mut()
        .insert(admin::CSRF_HEADER, csrf.parse().unwrap());
    let (s, _, b) = send(&t.tls, req).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(
        v["l1"].as_u64().unwrap() > 500 && v["l2"].as_u64().unwrap() > 200,
        "{v}"
    );
    let (_, _, b) = get(&t, "/admin/api/me", Some(&c)).await;
    assert!(
        serde_json::from_slice::<Value>(&b).unwrap()["windows"]["l1"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(
        a(json!({"action": "device_pin", "id": "700000001"}))
            .await
            .0,
        StatusCode::OK
    );
    let (s, v) =
        a(json!({"action": "user_create", "name": "dave", "new_password": "another long pass"}))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // L3: always the password, and the target typed again.
    let (s, v) = a(json!({"action": "user_delete", "name": "dave", "confirm": "dave"})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("elevate"))
    );
    let (s, v) =
        a(json!({"action": "user_delete", "name": "dave", "password": PW, "confirm": "dav"})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("confirm_mismatch"))
    );
    let (s, v) =
        a(json!({"action": "user_delete", "name": "dave", "password": PW, "confirm": "dave"}))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(t.db.get_user_by_name("dave").await.unwrap().is_none());
    // Not oneself.
    let (s, v) = a(json!({"action": "user_delete", "name": "boss", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("self"))
    );
    let (s, v) =
        a(json!({"action": "user_admin", "name": "boss", "on": false, "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("self"))
    );
    let (s, _) =
        a(json!({"action": "user_admin", "name": "alice", "on": true, "password": PW})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        t.db.get_user_by_name("alice")
            .await
            .unwrap()
            .unwrap()
            .is_admin
    );
    // Purge: at least 30 days.
    let (s, v) = a(json!({"action": "audit_purge", "days": 7})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_days"))
    );
    assert_eq!(
        a(json!({"action": "audit_purge", "days": 90})).await.0,
        StatusCode::OK
    );
    // Token revoke: a malformed prefix is refused.
    let (s, _) = a(json!({"action": "token_revoke", "prefix": "xyz"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Deleting a device: only an old record of a machine.
    let (s, v) = a(json!({"action": "device_delete", "id": "700000001", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("not_old_record")),
        "{v}"
    );
    // Cluster resync needs a cluster.
    let (s, v) = a(json!({"action": "cluster_resync", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("cluster_off"))
    );
    // A cross-site POST is refused before anything else, sign-in included.
    let mut req = request(
        "POST",
        "/admin/api/action",
        Some(&json!({"action": "device_unpin", "id": "700000001"})),
        LAN,
        Some(&c),
    );
    req.headers_mut()
        .insert(admin::CSRF_HEADER, csrf.parse().unwrap());
    req.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    req.headers_mut()
        .insert("host", "rd.example.com:41120".parse().unwrap());
    let (s, _, b) = send(&t.tls, req).await;
    assert_eq!(
        (
            s,
            serde_json::from_slice::<Value>(&b).unwrap()["error"].clone()
        ),
        (StatusCode::FORBIDDEN, json!("origin"))
    );
    let mut req = request(
        "POST",
        "/admin/api/login",
        Some(&json!({"username": "boss", "password": PW})),
        LAN,
        None,
    );
    req.headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert_eq!(send(&t.tls, req).await.0, StatusCode::FORBIDDEN);
    // Sign-out closes the windows.
    let mut req = request("POST", "/admin/api/logout", None, LAN, Some(&c));
    req.headers_mut()
        .insert(admin::CSRF_HEADER, csrf.parse().unwrap());
    assert_eq!(send(&t.tls, req).await.0, StatusCode::OK);
    // The operation log has every write, failures included.
    let (c2, _) = session(&t).await;
    let (s, _, b) = get(&t, "/admin/api/oplog", Some(&c2)).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    let rows = v["items"].as_array().unwrap();
    let find = |act: &str, res: &str| {
        rows.iter()
            .any(|r| r["action"] == act && r["result"].as_str().unwrap_or("").starts_with(res))
    };
    assert!(find("device_pin", "ok"), "{v}");
    assert!(find("user_delete", "ok"));
    assert!(find("user_delete", "failed 409"));
    assert!(find("audit_purge", "failed 400"));
    assert!(rows.iter().all(|r| r["admin"] == "boss" && r["ip"] == LAN));
    let lv = rows.iter().find(|r| r["action"] == "user_delete").unwrap();
    assert_eq!(lv["level"], 3);
    // Backups page answers even with no backup set up.
    let (s, _, b) = get(&t, "/admin/api/backups", Some(&c2)).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(v["items"].is_array());
    assert_eq!(v["running"], false);
}

#[tokio::test]
async fn certificate_renewal_flow() {
    let _e = Env::on();
    let t = setup().await;
    let tls = t._dir.path().join("tls");
    std::env::set_var("QRD_TLS_DIR", &tls);
    std::env::remove_var("QRD_TLS_CERT");
    std::env::remove_var("QRD_TLS_KEY");
    // A private CA and the certificate in use, under tls/live.
    let ca_kp = rcgen::KeyPair::generate().unwrap();
    let mut ca_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_p.distinguished_name
        .push(rcgen::DnType::CommonName, "Test Private CA");
    let ca = ca_p.self_signed(&ca_kp).unwrap();
    let leaf_kp = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["rd.example.com".to_owned()])
        .unwrap()
        .signed_by(&leaf_kp, &ca, &ca_kp)
        .unwrap();
    let live = tls.join("live");
    std::fs::create_dir_all(&live).unwrap();
    let old_chain = format!("{}{}", leaf.pem(), ca.pem());
    std::fs::write(live.join("fullchain.pem"), &old_chain).unwrap();
    std::fs::write(live.join("key.pem"), leaf_kp.serialize_pem()).unwrap();
    let old_fp = crate::certmgr::fingerprint(leaf.der());

    let (c, csrf) = session(&t).await;
    let a = |b: Value| act(&t, Some(&c), Some(&csrf), b);
    // ① a request; IP addresses are refused.
    let (s, v) =
        a(json!({"action": "cert_csr_create", "names": ["10.0.0.1"], "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_name"))
    );
    let (s, v) =
        a(json!({"action": "cert_csr_create", "names": ["rd.example.com"], "password": PW})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let key_mode = std::fs::metadata(tls.join("pending/key.pem"))
        .unwrap()
        .permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&key_mode) & 0o777,
        0o600
    );
    // ② the CSR, never the key.
    let (s, _, b) = get(&t, "/admin/api/cert/csr", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["pending"], true);
    assert!(!String::from_utf8_lossy(&b).contains("PRIVATE KEY"));
    let csr = v["csr"].as_str().unwrap().to_owned();
    // ③ upload: the old chain does not belong to the new key.
    let upload = |pem: String| {
        let mut req = request(
            "POST",
            "/admin/api/cert/upload",
            Some(&json!({"pem": pem})),
            LAN,
            Some(&c),
        );
        req.headers_mut()
            .insert(admin::CSRF_HEADER, csrf.parse().unwrap());
        send(&t.tls, req)
    };
    let (s, _, b) = upload(old_chain.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&b).unwrap();
    let key_check = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "key")
        .unwrap()
        .clone();
    assert_eq!(key_check["ok"], false, "{v}");
    // A chain from another CA is refused too.
    let other_kp = rcgen::KeyPair::generate().unwrap();
    let mut other_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    other_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let other = other_p.self_signed(&other_kp).unwrap();
    let foreign = rcgen::CertificateSigningRequestParams::from_pem(&csr)
        .unwrap()
        .signed_by(&other, &other_kp)
        .unwrap();
    let (s, _, b) = upload(format!("{}{}", foreign.pem(), other.pem())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(
        v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"] == "ca" && x["ok"] == false),
        "{v}"
    );
    // Signed by the CA in use: accepted.
    let new = rcgen::CertificateSigningRequestParams::from_pem(&csr)
        .unwrap()
        .signed_by(&ca, &ca_kp)
        .unwrap();
    let new_fp = crate::certmgr::fingerprint(new.der());
    let (s, _, b) = upload(format!("{}{}", new.pem(), ca.pem())).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    // ④ publish: L3, the name typed again.
    let (s, v) =
        a(json!({"action": "cert_publish", "password": PW, "confirm": "rd.example.org"})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("confirm_mismatch"))
    );
    let (s, v) = a(json!({"action": "cert_publish", "password": PW})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let served = |p: &str| {
        crate::certmgr::fingerprint(
            &crate::certmgr::load_chain(&tls.join(p).join("fullchain.pem")).unwrap()[0],
        )
    };
    assert_eq!(served("live"), new_fp);
    assert_eq!(served("prev"), old_fp);
    assert!(!tls.join("pending").exists());
    assert_eq!(
        crate::listener::tls_paths().0,
        tls.join("live/fullchain.pem")
    );
    // ⑤ rollback swaps them back.
    let (s, v) = a(json!({"action": "cert_rollback", "password": PW})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(served("live"), old_fp);
    assert_eq!(served("prev"), new_fp);
    // The page shows the history and the pair to roll back to.
    let (_, _, b) = get(&t, "/admin/api/certs", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["source"], "managed");
    assert_eq!(v["prev"]["fp"], new_fp.as_str());
    let kinds: Vec<&str> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    for k in ["csr", "upload", "publish", "rollback"] {
        assert!(kinds.contains(&k), "{kinds:?}");
    }
    // Locked by the service file: publishing is refused.
    a(json!({"action": "cert_csr_create", "names": ["rd.example.com"], "password": PW})).await;
    std::env::set_var("QRD_TLS_CERT", live.join("fullchain.pem"));
    let (s, v) = a(json!({"action": "cert_publish", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("env_locked"))
    );
    std::env::remove_var("QRD_TLS_CERT");
    let (s, _) = a(json!({"action": "cert_csr_discard"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!tls.join("pending").exists());
    std::env::remove_var("QRD_TLS_DIR");
}

#[tokio::test]
async fn service_settings() {
    let _e = Env::on();
    let t = setup().await;
    let (c, csrf) = session(&t).await;
    let a = |b: Value| act(&t, Some(&c), Some(&csrf), b);
    // Valid changes are saved together; any bad one saves nothing.
    let (s, v) = a(json!({"action": "config_set", "password": PW,
        "changes": {"QRD_SIGNAL_MAX_CONN": "9000", "QRD_RDV_RAW": "Y"}}))
    .await;
    assert_eq!(
        (s, v["error"].as_str(), v["detail"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("strict_only"),
            Some("QRD_RDV_RAW")
        )
    );
    let (s, v) = a(json!({"action": "config_set", "changes": {"QRD_LOGIN_PLAIN": "Y"}})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("read_only"))
    );
    let (s, v) = a(json!({"action": "config_set", "changes": {"QRD_ADMIN_WEB": "N"}})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unknown_key"))
    );
    let (s, v) = a(json!({"action": "config_set", "changes": {"AUDIT_RETENTION_DAYS": 7}})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("out_of_range"))
    );
    let (s, v) = a(json!({"action": "config_set",
        "changes": {"QRD_SIGNAL_MAX_CONN": "9000", "QRD_RELAY_REQUIRE_KEY": true, "AUDIT_RETENTION_DAYS": 365}})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, _, b) = get(&t, "/admin/api/config", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    let item = |n: &str| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(item("QRD_SIGNAL_MAX_CONN")["saved"], "9000");
    assert_eq!(
        item("QRD_SIGNAL_MAX_CONN")["pending"],
        true,
        "applies at the next start"
    );
    assert_eq!(item("QRD_RELAY_REQUIRE_KEY")["saved"], "Y");
    assert_eq!(item("AUDIT_RETENTION_DAYS")["saved_by"], "boss");
    assert_eq!(item("QRD_LOGIN_PLAIN")["policy"], "read_only");
    // Back to the default.
    let (s, _) = a(json!({"action": "config_set", "changes": {"QRD_SIGNAL_MAX_CONN": null}})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, b) = get(&t, "/admin/api/config", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "QRD_SIGNAL_MAX_CONN")
        .unwrap()["saved"]
        .is_null());
    // A restart within 10 minutes of the last one is refused.
    exec(
        &t.db,
        "insert into qrd_config(key, value, by_user) values('@restart', '', 'boss')",
    )
    .await;
    let (s, v) = a(json!({"action": "service_restart", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("restart_too_soon"))
    );
}

async fn admin_actions_by(t: &T, action: &str) -> Vec<Value> {
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let rows: Vec<String> = sqlx::query_scalar("select info from audit_alarm where typ = ?")
        .bind(crate::qrd::ALARM_ADMIN_ACTION)
        .fetch_all(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    rows.iter()
        .map(|r| serde_json::from_str::<Value>(r).unwrap())
        .filter(|v| v["action"] == action)
        .collect()
}

#[tokio::test]
async fn register_macs_and_push_update() {
    let _e = Env::on();
    let t = setup().await;
    let (c, csrf) = session(&t).await;
    let id = "5550101";
    t.db.insert_peer(id, b"uuid", b"pk", r#"{"hostname":"h"}"#)
        .await
        .unwrap();
    // CSRF and password apply.
    let body =
        json!({"action": "device_macs", "id": id, "macs": "00:1b:21:dd:ee:01", "password": PW});
    assert_eq!(
        act(&t, Some(&c), None, body.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let mut wrong = body.clone();
    wrong["password"] = json!("nope nope nope");
    let (s, v) = act(&t, Some(&c), Some(&csrf), wrong).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_password"))
    );
    // Bad MACs, unknown device.
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "device_macs", "id": id, "macs": "02:00:00:00:00:01", "password": PW}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_mac"))
    );
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "device_macs", "id": "999", "macs": "00:1b:21:dd:ee:01", "password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Registered, as the CLI does it (manual, wired).
    let (s, v) = act(&t, Some(&c), Some(&csrf), json!({"action": "device_macs", "id": id, "macs": ["00-1B-21-DD-EE-01", "00:1b:21:dd:ee:02"], "password": PW})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p = t.db.get_peer(id).await.unwrap().unwrap();
    let info: Value = serde_json::from_str(&p.info).unwrap();
    assert_eq!(info["nics"].as_array().unwrap().len(), 2);
    assert_eq!(info["nics"][0]["mac"], "00:1b:21:dd:ee:01");
    assert_eq!(info["nics"][0]["manual"], true);
    assert_eq!(info["hostname"], "h");
    let (_, _, b) = get(&t, "/admin/api/devices", Some(&c)).await;
    let d = serde_json::from_slice::<Value>(&b).unwrap();
    assert_eq!(
        d["items"][0]["macs"],
        json!(["00:1b:21:dd:ee:01", "00:1b:21:dd:ee:02"])
    );
    assert_eq!(admin_actions_by(&t, "device_macs").await.len(), 1);

    // Push: refused until the version is known, the release exists and the
    // device is online.
    let push = json!({"action": "device_update_push", "id": id, "password": PW});
    let (s, v) = act(&t, Some(&c), Some(&csrf), push.clone()).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("unknown_version"))
    );
    exec(&t.db, &format!("insert into qrd_update_status(device_id, platform, build, version) values('{id}', 'macos-arm64', 5, '1.0.0')")).await;
    exec(&t.db, "insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig) values('macos-arm64', 7, '1.0.0', 'stable', 'Q.zip', 1, 'ab', '{}', 's')").await;
    let (s, v) = act(&t, Some(&c), Some(&csrf), push.clone()).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("offline"))
    );
    let peer = t.pm.get(id).await.unwrap();
    peer.write().await.last_reg_time = std::time::Instant::now();
    let (s, v) = act(&t, Some(&c), Some(&csrf), push.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["target"], format!("{id} 5 -> 7"));
    let payload: String = sqlx::query_scalar(
        "select payload from qrd_pending where device_id = ? and kind = 'update'",
    )
    .bind(id)
    .fetch_one(t.db.conn().await.unwrap().deref_mut())
    .await
    .unwrap();
    let pv: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(pv["build"], 7);
    assert!(pv["published_at"].as_i64().unwrap() > 0);
    assert_eq!(admin_actions_by(&t, "device_update_push").await.len(), 1);
    // Unknown device.
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "device_update_push", "id": "999", "password": PW}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

struct Upload<'a> {
    manifest: &'a [u8],
    sig: &'a str,
    body: &'a [u8],
    length: Option<usize>,
    csrf: Option<&'a str>,
    password: &'a str,
}

async fn upload(t: &T, cookie: &str, u: Upload<'_>) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method("POST")
        .uri("/admin/api/release/upload")
        .header("cookie", format!("{}={cookie}", admin::COOKIE))
        .header("content-type", "application/octet-stream")
        .header(
            "content-length",
            u.length.unwrap_or(u.body.len()).to_string(),
        )
        .header(admin::UPLOAD_PASSWORD_HEADER, base64::encode(u.password))
        .header(admin::UPLOAD_MANIFEST_HEADER, base64::encode(u.manifest))
        .header(admin::UPLOAD_SIG_HEADER, u.sig);
    if let Some(x) = u.csrf {
        b = b.header(admin::CSRF_HEADER, x);
    }
    let mut req = b.body(Body::from(u.body.to_vec())).unwrap();
    let ip: IpAddr = LAN.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(PeerAddr(SocketAddr::new(ip, 40000))));
    let (s, _, body) = send(&t.tls, req).await;
    (s, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn signed_release(sk: &sign::SecretKey, build: i64, file: &[u8]) -> (Vec<u8>, String) {
    let sha = crate::qrd::hex(&sodiumoxide::crypto::hash::sha256::hash(file).0);
    let m = json!({"product": "QRDesk", "platform": "windows-x64", "build": build, "version": "1.0.0",
        "channel": "test", "file": "QRDesk-1.0.0-install.exe", "size": file.len(), "sha256": sha, "min_from_build": 1,
        "issued_at": hbb_common::sealed::now_secs()})
    .to_string()
    .into_bytes();
    let sig =
        base64::encode(sign::sign_detached(&crate::qrd_update::release_message(&m), sk).to_bytes());
    (m, sig)
}

#[tokio::test]
async fn github_update_source() {
    let _e = Env::on();
    let t = setup().await;
    let store = tempfile::tempdir().unwrap();
    std::env::set_var("QRD_RELEASE_DIR", store.path());
    let (pk, sk) = sign::gen_keypair();
    std::env::set_var("QRD_RELEASE_PUBKEY", base64::encode(pk));
    // Build 31 is what this server distributes now.
    let f31: Vec<u8> = vec![31u8; 4000];
    let (m31, s31) = signed_release(&sk, 31, &f31);
    let src = store.path().join("f31");
    std::fs::write(&src, &f31).unwrap();
    crate::qrd_update::publish(&t.db, &pk, &m31, &s31, &src, false)
        .await
        .unwrap();
    // On "GitHub": v1.0.3 (build 32, good), v1.0.4 (build 33, signed by another key), v1.0.2 (no index).
    let f32: Vec<u8> = vec![32u8; 5000];
    let (m32, s32) = signed_release(&sk, 32, &f32);
    let (_, other) = sign::gen_keypair();
    let (m33, s33) = signed_release(&other, 33, &f32);
    let kid = crate::update_source::key_id(&pk.0);
    let index = |build: i64, m: &str, sg: &str| {
        json!({"schema": 1, "key_id": kid, "platforms": [
        {"platform": "windows-x64", "build": build, "version": "1.0.0", "channel": "test",
         "file": "QRDesk-1.0.0-install.exe", "manifest": m, "sig": sg},
        {"platform": "macos-arm64", "build": build, "version": "1.0.0", "channel": "test",
         "file": "QRDesk.zip", "manifest": "mac.json", "sig": "mac.sig"}]})
        .to_string()
        .into_bytes()
    };
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let mut files: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
    files.insert(
        "QuickRemoteDesk-1.0.4-update.json".into(),
        index(33, "m33.json", "m33.sig"),
    );
    files.insert(
        "QuickRemoteDesk-1.0.3-update.json".into(),
        index(32, "m32.json", "m32.sig"),
    );
    files.insert("m32.json".into(), m32.clone());
    files.insert("m32.sig".into(), s32.clone().into_bytes());
    files.insert("m33.json".into(), m33.clone());
    files.insert("m33.sig".into(), s33.clone().into_bytes());
    files.insert("QRDesk-1.0.0-install.exe".into(), f32.clone());
    let asset = |n: &str, size: usize| json!({"name": n, "browser_download_url": format!("{base}/dl/{n}"), "size": size});
    let rels = json!([
        {"tag_name": "v1.0.4", "draft": false, "prerelease": false, "published_at": "2026-12-12T00:00:00Z", "body": "bad",
         "assets": [asset("QuickRemoteDesk-1.0.4-update.json", 1), asset("m33.json", 1), asset("m33.sig", 1),
                    asset("QRDesk-1.0.0-install.exe", 5000)]},
        {"tag_name": "v1.0.3", "draft": false, "prerelease": false, "published_at": "2026-12-11T00:00:00Z", "body": "fixes",
         "assets": [asset("QuickRemoteDesk-1.0.3-update.json", 1), asset("m32.json", 1), asset("m32.sig", 1),
                    asset("QRDesk-1.0.0-install.exe", 5000)]},
        {"tag_name": "v1.0.2", "draft": false, "prerelease": false, "published_at": "2026-12-01T00:00:00Z", "body": "",
         "assets": [asset("QuickRemoteDesk-server-linux-x64.tar.gz", 10)]},
        {"tag_name": "v9.9.9", "draft": true, "assets": []}
    ]);
    fake_github(l, files, rels);
    *crate::update_source::TEST_API.lock().unwrap() = Some(base.clone());

    let (c, csrf) = session(&t).await;
    let a = |b: Value| act(&t, Some(&c), Some(&csrf), b);
    let (s, v) = a(json!({"action": "update_source_set", "repo": "o/r/x", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_repo"))
    );
    // Nothing saved yet: a clear answer, and the one-a-minute limit is not used up.
    let (s, v) = a(json!({"action": "update_check_now", "password": PW})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("no_source"))
    );
    let (s, v) = a(json!({"action": "update_source_set", "repo": "o/r", "enabled": true, "mirror": "http://m.example"})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_mirror"))
    );
    let (s, v) =
        a(json!({"action": "update_source_set", "repo": "o/r", "enabled": true, "interval_h": 6}))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = a(json!({"action": "update_check_now"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = a(json!({"action": "update_check_now"})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_soon"))
    );
    let (_, _, b) = get(&t, "/admin/api/update-source", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    let offers = v["offers"].as_array().unwrap().clone();
    assert_eq!(offers.len(), 2, "{v}");
    let o32 = offers.iter().find(|o| o["build"] == 32).unwrap().clone();
    let o33 = offers.iter().find(|o| o["build"] == 33).unwrap().clone();
    assert_eq!(
        (o32["usable"].as_str(), o32["state"].as_str()),
        (Some("ok"), Some("new"))
    );
    assert_eq!(o33["usable"], "bad_sig");
    assert_eq!(o32["notes"], "fixes");
    let rel = v["releases"].as_array().unwrap();
    assert!(rel
        .iter()
        .any(|r| r["tag"] == "v1.0.2" && r["status"] == "no_index" && r["server_asset"] == true));
    assert!(
        !rel.iter().any(|r| r["tag"] == "v9.9.9"),
        "drafts are skipped"
    );
    let n2021: (i64,) = sqlx::query_as("select count(*) from audit_alarm where typ = 2021")
        .fetch_one(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    let n2020: (i64,) = sqlx::query_as("select count(*) from audit_alarm where typ = 2020")
        .fetch_one(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    assert_eq!((n2021.0, n2020.0), (1, 1));
    // A bad signature cannot be accepted; the good one is downloaded and published.
    let (s, v) = a(json!({"action": "update_offer_accept", "offer_id": o33["id"]})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("not_usable"))
    );
    let (s, v) =
        a(json!({"action": "update_offer_accept", "offer_id": o32["id"], "password": PW})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut state = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let (_, _, b) = get(&t, "/admin/api/update-source", Some(&c)).await;
        let v: Value = serde_json::from_slice(&b).unwrap();
        state = v["offers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["build"] == 32)
            .unwrap()["state"]
            .as_str()
            .unwrap()
            .to_owned();
        if state == "published" || state == "failed" {
            break;
        }
    }
    assert_eq!(state, "published");
    let max: (i64,) =
        sqlx::query_as("select max(build) from qrd_release where platform = 'windows-x64'")
            .fetch_one(t.db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
    assert_eq!(max.0, 32);
    assert_eq!(
        std::fs::read(store.path().join("windows-x64/32/QRDesk-1.0.0-install.exe")).unwrap(),
        f32
    );
    // Unchanged list: 304, nothing new.
    let r = crate::update_source::check(&t.db).await.unwrap();
    assert!(r.not_modified);
    // Another key on this server (an internal server reading public releases): notify only.
    let (pk2, _) = sign::gen_keypair();
    std::env::set_var("QRD_RELEASE_PUBKEY", base64::encode(pk2));
    let (s, _) =
        a(json!({"action": "update_source_set", "include_pre": false, "password": PW})).await;
    assert_eq!(s, StatusCode::OK);
    crate::update_source::check(&t.db).await.unwrap();
    let (_, _, b) = get(&t, "/admin/api/update-source", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    let o33 = v["offers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["build"] == 33)
        .unwrap()
        .clone();
    assert_eq!(
        (o33["usable"].as_str(), o33["reason"].as_str()),
        (Some("notify"), Some("key_mismatch"))
    );
    *crate::update_source::TEST_API.lock().unwrap() = None;
}

/// A stand-in for api.github.com and its download host on `l`.
fn fake_github(
    l: std::net::TcpListener,
    files: std::collections::HashMap<String, Vec<u8>>,
    releases: Value,
) {
    use axum::extract::Path as AxPath;
    let files = std::sync::Arc::new(files);
    let rel = std::sync::Arc::new(releases.to_string());
    let app = Router::new()
        .route(
            "/repos/o/r/releases",
            axum::routing::get(move |h: HeaderMap| {
                let rel = rel.clone();
                async move {
                    if h.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("\"v1\"") {
                        return (StatusCode::NOT_MODIFIED, HeaderMap::new(), String::new());
                    }
                    let mut hh = HeaderMap::new();
                    hh.insert("etag", "\"v1\"".parse().unwrap());
                    (StatusCode::OK, hh, (*rel).clone())
                }
            }),
        )
        .route(
            "/dl/:name",
            axum::routing::get(move |AxPath(name): AxPath<String>| {
                let files = files.clone();
                async move {
                    match files.get(&name) {
                        Some(b) => (StatusCode::OK, b.clone()),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
    tokio::spawn(
        axum::Server::from_tcp(l)
            .unwrap()
            .serve(app.into_make_service()),
    );
}

#[tokio::test]
async fn release_upload() {
    let _e = Env::on();
    let t = setup().await;
    let store = tempfile::tempdir().unwrap();
    std::env::set_var("QRD_RELEASE_DIR", store.path());
    let (c, csrf) = session(&t).await;
    // Over the 1 MiB cap of every other route: the upload route has its own.
    let file: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
    let (pk, sk) = sign::gen_keypair();
    let (m, sig) = signed_release(&sk, 31, &file);
    let ok_upload = |csrf| Upload {
        manifest: &m,
        sig: &sig,
        body: &file,
        length: None,
        csrf,
        password: PW,
    };

    // No release key configured: the page says so and the upload is refused.
    let (_, _, b) = get(&t, "/admin/api/releases", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        v["upload"],
        json!({"enabled": false, "reason": "no_pubkey"})
    );
    let (s, v) = upload(&t, &c, ok_upload(Some(&csrf))).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("no_pubkey"))
    );

    std::env::set_var("QRD_RELEASE_PUBKEY", base64::encode(pk));
    let (_, _, b) = get(&t, "/admin/api/releases", Some(&c)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["upload"]["enabled"],
        true
    );
    // CSRF and password.
    let (s, v) = upload(&t, &c, ok_upload(None)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf"))
    );
    let (s, v) = upload(
        &t,
        &c,
        Upload {
            password: "not it at all",
            ..ok_upload(Some(&csrf))
        },
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_password"))
    );
    // Signature by another key; a manifest changed after signing.
    let (_, other) = sign::gen_keypair();
    let (_, bad_sig) = signed_release(&other, 31, &file);
    let (s, v) = upload(
        &t,
        &c,
        Upload {
            sig: &bad_sig,
            ..ok_upload(Some(&csrf))
        },
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_signature"))
    );
    // Body length not the manifest's size.
    let short = &file[..file.len() - 1];
    let (s, v) = upload(
        &t,
        &c,
        Upload {
            body: short,
            ..ok_upload(Some(&csrf))
        },
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("size_mismatch"))
    );
    // Right size, wrong content: refused after the upload, nothing left behind.
    let mut evil = file.clone();
    evil[0] ^= 1;
    let (s, v) = upload(
        &t,
        &c,
        Upload {
            body: &evil,
            ..ok_upload(Some(&csrf))
        },
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("publish_failed"))
    );
    let rows: i64 = sqlx::query_scalar("select count(*) from qrd_release")
        .fetch_one(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    assert_eq!(rows, 0);

    // The real thing.
    let (s, v) = upload(&t, &c, ok_upload(Some(&csrf))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let dir = store.path().join("windows-x64").join("31");
    assert_eq!(
        std::fs::read(dir.join("QRDesk-1.0.0-install.exe")).unwrap(),
        file
    );
    assert_eq!(std::fs::read(dir.join("manifest.json")).unwrap(), m);
    assert_eq!(
        std::fs::read_to_string(dir.join("manifest.sig")).unwrap(),
        sig
    );
    let (_, _, b) = get(&t, "/admin/api/releases", Some(&c)).await;
    let r = &serde_json::from_slice::<Value>(&b).unwrap()["items"][0];
    assert_eq!(
        (
            r["build"].as_i64(),
            r["channel"].as_str(),
            r["state"].as_str()
        ),
        (Some(31), Some("test"), Some("active"))
    );
    let rec = admin_actions_by(&t, "release_upload").await;
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0]["user"], "boss");
    // No temporary files remain.
    let leftovers: Vec<_> = std::fs::read_dir(store.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".upload-"))
        .collect();
    assert!(leftovers.is_empty());
    // Builds must increase: the same build again is refused before the body is read.
    let (s, v) = upload(&t, &c, ok_upload(Some(&csrf))).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("build_not_newer"))
    );
    // Pruning as in `release add`: KEEP per channel.
    for b in 32..32 + crate::qrd_update::KEEP {
        let (m2, s2) = signed_release(&sk, b, &file);
        let (s, v) = upload(
            &t,
            &c,
            Upload {
                manifest: &m2,
                sig: &s2,
                ..ok_upload(Some(&csrf))
            },
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let st: String = sqlx::query_scalar("select state from qrd_release where build = 31")
        .fetch_one(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    assert_eq!(st, "pruned");
    assert!(!dir.exists());
}

#[tokio::test]
async fn upload_body_cap_is_per_route() {
    let _e = Env::on();
    let t = setup().await;
    let (c, csrf) = session(&t).await;
    // The ordinary action endpoint still has the 1 MiB / JSON cap.
    let big =
        json!({"action": "alarm_handle", "ids": [1], "password": PW, "pad": "x".repeat(70 * 1024)});
    let (s, _) = act(&t, Some(&c), Some(&csrf), big).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

/// Relay list (doc 17 §2): add, validation, edit, disable, test, remove;
/// changes reach the effective list at once.
#[tokio::test]
async fn relay_actions() {
    let _e = Env::on();
    let _r = crate::relays::test_guard().await;
    let t = setup().await;
    let (c, x) = session(&t).await;
    let a = |v: Value| act(&t, Some(&c), Some(&x), v);
    let (s, v) = a(json!({"action": "relay_add", "password": PW, "name": "二号机", "addr": "[2409:8a55::1]:41117"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Applied at once (refresh_now reloads the list).
    assert_eq!(
        crate::relays::snapshot().effective,
        vec!["[2409:8a55::1]:41117"]
    );
    for (body, code) in [
        (
            json!({"name": "二号机", "addr": "b.example.com:41117"}),
            "relay_exists",
        ),
        (
            json!({"name": "x", "addr": "b.example.com"}),
            "bad_relay_addr",
        ),
        (
            json!({"name": "", "addr": "b.example.com:1"}),
            "bad_relay_name",
        ),
    ] {
        let mut b = body.clone();
        b["action"] = json!("relay_add");
        b["password"] = json!(PW);
        let (_s, v) = a(b).await;
        assert_eq!(v["error"], code, "{body}");
    }
    let (s, _, b) = get(&t, "/admin/api/relays", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let d: Value = serde_json::from_slice(&b).unwrap();
    let id = d["items"][0]["id"].as_i64().unwrap();
    assert_eq!(d["items"][0]["source"], "db");
    let (s, _) = a(json!({"action": "relay_edit", "password": PW, "id": id, "name": "st", "addr": "st.example.com:41117"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = a(json!({"action": "relay_disable", "password": PW, "id": id})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(crate::relays::snapshot().effective.is_empty());
    // Without the password (and no open window) nothing changes; command-line
    // relays are not targets.
    admin::clear_windows();
    let (s, _) = a(json!({"action": "relay_enable", "id": id})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = a(json!({"action": "relay_remove", "password": PW, "id": -1})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("no_relay"))
    );
    // A test is read-only and reports both checks.
    let (s, v) = a(json!({"action": "relay_test", "password": PW, "addr": "127.0.0.1:9"})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (v["tcp_ms"].clone(), v["udp_ok"].clone()),
        (Value::Null, json!(false))
    );
    // A registration token is shown once and only its hash is kept.
    let (s, v) = a(json!({"action": "relay_token", "password": PW, "id": id})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tok = v["token"].as_str().unwrap().to_owned();
    assert_eq!(tok.len(), 64);
    assert_eq!(
        crate::relays::by_token(&t.db, &tok)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(id)
    );
    let (_s, _, b) = get(&t, "/admin/api/relays", Some(&c)).await;
    let body = String::from_utf8(b).unwrap();
    assert!(
        !body.contains(&tok) && body.contains("\"has_token\":true"),
        "{body}"
    );
    let (s, _) = a(json!({"action": "relay_token_clear", "password": PW, "id": id})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(crate::relays::by_token(&t.db, &tok)
        .await
        .unwrap()
        .is_none());
    let (s, _) = a(json!({"action": "relay_remove", "password": PW, "id": id})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(crate::relays::load(&t.db).await.unwrap().is_empty());
}

/// DDNS configurations (doc 17 §4): save, validation, write-only secret,
/// experimental gate, rename, remove; nothing returns the secret.
#[tokio::test]
async fn ddns_actions() {
    let _e = Env::on();
    let t = setup().await;
    std::env::set_var("QRD_SECRET_KEY", t._dir.path().join("secret.key"));
    let (c, x) = session(&t).await;
    let cfg = json!({"name": "252", "provider": "aliyun", "access_id": "LTAIkeyid",
        "v6": {"domains": ["rd.example.com"]}});
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_save", "password": PW,
        "config": cfg, "secret": "TopSecretValue9"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, b) = get(&t, "/admin/api/ddns", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let body = String::from_utf8(b).unwrap();
    assert!(!body.contains("TopSecretValue9"), "secret leaked: {body}");
    let d: Value = serde_json::from_str(&body).unwrap();
    let item = &d["items"][0];
    assert_eq!(item["secret_hint"], "lue9");
    assert_eq!(item["v6"]["domains"][0], "rd.example.com");
    let id = item["id"].as_i64().unwrap();
    // The server can open it; the console never shows it.
    assert_eq!(
        crate::secret::get(&t.db, &crate::ddns::secret_kind(id))
            .await
            .unwrap()
            .as_deref(),
        Some("TopSecretValue9")
    );
    // Validation answers carry a code and a detail.
    let bad = json!({"name": "x", "provider": "aliyun", "v6": {"domains": ["rd:example.com"]}});
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_save", "password": PW, "config": bad}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("duplicate_domain"))
    );
    let bad = json!({"name": "x", "provider": "callback", "v6": {}});
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_save", "password": PW, "config": bad}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_provider"))
    );
    let bad = json!({"name": "x", "provider": "aliyun", "v6": {"get": "cmd"}});
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_save", "password": PW, "config": bad}),
    )
    .await;
    assert_eq!(v["error"], "bad_get", "{s}");
    // Without the password (and no open window) nothing changes.
    admin::clear_windows();
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_secret", "id": id, "secret": "other"}),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_secret", "password": PW, "id": id, "secret": "NewSecretABCD"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        crate::secret::hint_of(&t.db, &crate::ddns::secret_kind(id))
            .await
            .unwrap()
            .as_deref(),
        Some("ABCD")
    );
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_update_now", "password": PW, "id": id}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        crate::ddns::load_state(&t.db, id, 6)
            .await
            .unwrap()
            .next_try,
        Some(0)
    );
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_rename", "password": PW, "id": id, "new_name": "main"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(crate::ddns::by_name(&t.db, "main").await.unwrap().is_some());
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_remove", "password": PW, "id": 999}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("no_ddns"))
    );
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_remove", "password": PW, "id": id}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(crate::secret::hint_of(&t.db, &crate::ddns::secret_kind(id))
        .await
        .unwrap()
        .is_none());
    // Each change is in the console log (2004), the secret never.
    let rows = admin_actions_by(&t, "ddns_secret").await;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].to_string().contains("NewSecret"));
    let (s, _, b) = get(&t, "/admin/api/ddns/logs", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(serde_json::from_slice::<Value>(&b).unwrap()["items"].is_array());
    let (s, _, b) = get(&t, "/admin/api/ifaces", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(serde_json::from_slice::<Value>(&b).unwrap()["v6"].is_array());
    assert_eq!(get(&t, "/admin/ddns", None).await.0, StatusCode::OK);
    assert_eq!(
        get(&t, "/admin/api/ddns", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Experimental providers: a new one is saved switched off, and turning it
    // on needs a passed test.
    let cf = json!({"name": "cf", "provider": "cloudflare", "v6": {"domains": ["x.example.org"]}});
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_save", "password": PW, "config": cf}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let cfc = crate::ddns::by_name(&t.db, "cf").await.unwrap().unwrap();
    assert!(!cfc.enabled);
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_enable", "password": PW, "id": cfc.id}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("test_first"))
    );
    let mut on = cfc.to_json();
    on["enabled"] = json!(true);
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_save", "password": PW, "config": on}),
    )
    .await;
    assert_eq!(v["error"], "test_first", "{s}");
    crate::ddns::tested::mark(cfc.id, "cloudflare", "");
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "ddns_enable", "password": PW, "id": cfc.id}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    std::env::remove_var("QRD_SECRET_KEY");
}

/// The whitelist (doc 17 §5.3): LAN entries only from the console, they open
/// the console to those addresses, loopback always works.
#[tokio::test]
async fn whitelist_from_the_console() {
    let _e = Env::on();
    // Only loopback and 192.168/16 in the service file.
    std::env::set_var("QRD_ADMIN_WEB_ALLOW", "192.168.0.0/16");
    let t = setup().await;
    admin::reload_allow(&t.db).await;
    let (c, x) = session(&t).await;
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "10.1.2.3", None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Loopback even though the service file does not list it.
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "127.0.0.1", None))
            .await
            .0,
        StatusCode::OK
    );
    for bad in [
        "203.0.113.0/24",
        "8.8.8.8",
        "0.0.0.0/0",
        "10.0.0.0/7",
        "2001:db8::/32",
        "::/0",
        "x",
    ] {
        let (s, v) = act(
            &t,
            Some(&c),
            Some(&x),
            json!({"action": "allow_add", "password": PW, "cidr": bad}),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("not_lan")),
            "{bad}"
        );
    }
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "allow_add", "password": PW, "cidr": "10.1.2.9/24", "note": "office"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["target"], "10.1.2.0/24");
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "allow_add", "password": PW, "cidr": "10.1.2.0/24"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "10.1.2.3", None))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "10.1.3.3", None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (s, _, b) = get(&t, "/admin/api/allow", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let d: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(d["items"][0]["note"], "office");
    assert_eq!(d["env"][0], "192.168.0.0/16");
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "allow_remove", "password": PW, "cidr": "10.1.2.0/24"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        send(&t.tls, request("GET", "/admin/", None, "10.1.2.3", None))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (s, _) = act(
        &t,
        Some(&c),
        Some(&x),
        json!({"action": "allow_remove", "password": PW, "cidr": "10.1.2.0/24"}),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Leave the process-wide list empty for the other tests.
    admin::reload_allow(&t.db).await;
}

#[test]
fn lan_entries() {
    assert_eq!(
        admin::lan_entry("192.168.1.7").unwrap().to_string(),
        "192.168.1.7/32"
    );
    assert_eq!(
        admin::lan_entry("192.168.1.7/24").unwrap().to_string(),
        "192.168.1.0/24"
    );
    assert_eq!(
        admin::lan_entry("fd12::/48").unwrap().to_string(),
        "fd12::/48"
    );
    assert_eq!(
        admin::lan_entry("fe80::1").unwrap().to_string(),
        "fe80::1/128"
    );
    for bad in [
        "172.32.0.1",
        "172.0.0.0/8",
        "100.64.0.1",
        "2408::1",
        "fc00::/6",
        "192.168.1.1/33",
        "",
    ] {
        assert!(admin::lan_entry(bad).is_none(), "{bad}");
    }
}

/// S6b (doc 17 §3.3): backup ID servers are edited on the primary; on a
/// backup the console refuses primary-only writes but still binds devices.
#[tokio::test]
async fn idsrv_actions_and_backup_refusals() {
    let _e = Env::on();
    let t = setup().await;
    let (c, x) = session(&t).await;
    let a = |v: Value| act(&t, Some(&c), Some(&x), v);
    let (s, v) = a(json!({"action": "idsrv_add", "password": PW, "name": "st-server", "addr": "[2409:8a55::1]:41116"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) =
        a(json!({"action": "idsrv_add", "password": PW, "name": "x", "addr": "2409:8a55::1"}))
            .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_addr"))
    );
    let (s, v) = a(json!({"action": "idsrv_add", "password": PW, "name": "st-server", "addr": "b.example.com:1"})).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("idsrv_exists"))
    );
    let (s, _, b) = get(&t, "/admin/api/idsrv", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let d: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(d["items"][0]["api"], "https://[2409:8a55::1]:41120");
    assert_eq!(d["role"], "primary");
    let id = d["items"][0]["id"].as_i64().unwrap();
    let (s, _) = a(json!({"action": "idsrv_disable", "password": PW, "id": id})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(crate::cluster::idsrv::caps(&t.db).await.is_empty());

    crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
    let (_s, _, b) = get(&t, "/admin/api/me", Some(&c)).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["role"],
        "backup"
    );
    for body in [
        json!({"action": "idsrv_enable", "id": id}),
        json!({"action": "user_create", "name": "eve", "new_password": "long enough pw 1"}),
        json!({"action": "user_passwd", "name": "boss", "new_password": "long enough pw 1"}),
        json!({"action": "relay_add", "name": "r", "addr": "r.example.com:41117"}),
        json!({"action": "release_promote", "platform": "windows", "build": 1}),
    ] {
        let mut b = body.clone();
        b["password"] = json!(PW);
        let (s, v) = a(b).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("backup_readonly")),
            "{body}"
        );
    }
    assert!(t.db.get_user_by_name("eve").await.unwrap().is_none());
    // Per-server and mirrored-but-allowed writes still work.
    let (s, v) = a(json!({"action": "allow_add", "password": PW, "cidr": "192.168.7.0/24"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    crate::cluster::set_test_role(None);
}

#[test]
fn primary_only_actions() {
    for a in [
        "user_create",
        "user_passwd",
        "user_enable",
        "user_disable",
        "release_promote",
        "release_withdraw",
        "device_channel",
        "device_update_push",
        "relay_add",
        "relay_token",
        "idsrv_remove",
    ] {
        assert!(admin::primary_only_action(a), "{a}");
    }
    for a in [
        "device_bind",
        "device_unbind",
        "device_macs",
        "alarm_handle",
        "relay_test",
        "ddns_save",
        "allow_add",
    ] {
        assert!(!admin::primary_only_action(a), "{a}");
    }
}

// ------------------------------------------------------------------ ACME (phase 5)

/// DNS records in memory, as a DDNS provider account would hold them.
#[derive(Default)]
struct FakeDns {
    recs: std::sync::Mutex<Vec<(String, String, String, String, String)>>, // zone, rr, type, value, id
}

#[async_trait::async_trait]
impl crate::ddns::provider::Provider for FakeDns {
    async fn zones(&self) -> hbb_common::ResultType<Vec<String>> {
        Ok(vec!["example.com".into()])
    }
    async fn get(
        &self,
        zone: &str,
        rr: &str,
        t: &str,
    ) -> hbb_common::ResultType<Vec<crate::ddns::provider::Record>> {
        Ok(self
            .recs
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.0 == zone && r.1 == rr && r.2 == t)
            .map(|r| crate::ddns::provider::Record {
                id: r.4.clone(),
                value: r.3.clone(),
                ttl: 600,
                extra: String::new(),
            })
            .collect())
    }
    async fn create(
        &self,
        zone: &str,
        rr: &str,
        t: &str,
        v: &str,
        _ttl: i64,
    ) -> hbb_common::ResultType<()> {
        let mut l = self.recs.lock().unwrap();
        let id = format!("r{}", l.len() + 1);
        l.push((zone.into(), rr.into(), t.into(), v.into(), id));
        Ok(())
    }
    async fn update(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &crate::ddns::provider::Record,
        _: &str,
        _: i64,
    ) -> hbb_common::ResultType<()> {
        Ok(())
    }
    async fn delete(
        &self,
        _zone: &str,
        rec: &crate::ddns::provider::Record,
    ) -> hbb_common::ResultType<()> {
        self.recs.lock().unwrap().retain(|r| r.4 != rec.id);
        Ok(())
    }
}

/// A tiny ACME CA (RFC 8555 subset): checks every JWS signature and the
/// dns-01 TXT value in `dns` before it validates an authorization.
struct MockAcme {
    base: String,
    dns: Arc<FakeDns>,
    ca: rcgen::Certificate,
    ca_kp: rcgen::KeyPair,
    jwk: Option<Value>,
    names: Vec<String>,
    valid: Vec<bool>,
    cert_pem: Option<String>,
    nonces: u64,
    bad_nonce_once: bool,
    refuse_challenges: bool,
}

fn b64u_dec(s: &str) -> Vec<u8> {
    base64::decode_config(s, base64::URL_SAFE_NO_PAD).unwrap()
}

impl MockAcme {
    fn thumb(&self) -> String {
        let j = self.jwk.as_ref().unwrap();
        let canon = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            j["x"].as_str().unwrap(),
            j["y"].as_str().unwrap()
        );
        base64::encode_config(
            ring::digest::digest(&ring::digest::SHA256, canon.as_bytes()).as_ref(),
            base64::URL_SAFE_NO_PAD,
        )
    }

    /// The verified payload (`Null` for POST-as-GET).
    fn verify(&mut self, url: &str, body: &[u8]) -> Result<Value, (u16, &'static str)> {
        let j: Value = serde_json::from_slice(body).map_err(|_| (400, "malformed"))?;
        let prot: Value =
            serde_json::from_slice(&b64u_dec(j["protected"].as_str().unwrap())).unwrap();
        if prot["url"].as_str() != Some(url) || prot["alg"] != "ES256" {
            return Err((400, "malformed"));
        }
        let jwk = match (&prot["jwk"], &prot["kid"]) {
            (Value::Object(_), _) => prot["jwk"].clone(),
            (_, Value::String(k)) if *k == format!("{}/acct/1", self.base) => {
                self.jwk.clone().ok_or((400, "accountDoesNotExist"))?
            }
            _ => return Err((400, "malformed")),
        };
        let mut pk = vec![4u8];
        pk.extend(b64u_dec(jwk["x"].as_str().unwrap()));
        pk.extend(b64u_dec(jwk["y"].as_str().unwrap()));
        let input = format!(
            "{}.{}",
            j["protected"].as_str().unwrap(),
            j["payload"].as_str().unwrap()
        );
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, pk)
            .verify(
                input.as_bytes(),
                &b64u_dec(j["signature"].as_str().unwrap()),
            )
            .map_err(|_| (400, "unauthorized"))?;
        if prot["jwk"].is_object() {
            self.jwk = Some(jwk);
        }
        let pl = j["payload"].as_str().unwrap();
        Ok(if pl.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&b64u_dec(pl)).unwrap()
        })
    }

    fn authz(&self, i: usize) -> Value {
        json!({"status": if self.valid[i] { "valid" } else { "pending" },
               // RFC 8555 §7.1.3: a wildcard's authorization names the base domain.
               "identifier": {"type": "dns", "value": self.names[i].trim_start_matches("*.")},
               "wildcard": self.names[i].starts_with("*."),
               "challenges": [{"type": "http-01", "url": format!("{}/http/{i}", self.base), "token": "x"},
                              {"type": "dns-01", "url": format!("{}/chal/{i}", self.base), "token": format!("tok{i}"),
                               "error": if self.refuse_challenges { json!({"detail": "TXT record not found"}) } else { Value::Null }}]})
    }

    fn handle(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u16, Vec<(&'static str, String)>, Vec<u8>) {
        self.nonces += 1;
        let mut h = vec![("replay-nonce", format!("n{}", self.nonces))];
        let url = format!("{}{path}", self.base);
        let js = |v: Value| v.to_string().into_bytes();
        if method == "GET" && path == "/dir" {
            let b = &self.base;
            return (
                200,
                h,
                js(
                    json!({"newNonce": format!("{b}/nonce"), "newAccount": format!("{b}/acct"), "newOrder": format!("{b}/order")}),
                ),
            );
        }
        if path == "/nonce" {
            return (200, h, Vec::new());
        }
        if path == "/acct" && self.bad_nonce_once {
            self.bad_nonce_once = false;
            return (
                400,
                h,
                js(json!({"type": "urn:ietf:params:acme:error:badNonce"})),
            );
        }
        let payload = match self.verify(&url, body) {
            Ok(p) => p,
            Err((st, typ)) => {
                return (
                    st,
                    h,
                    js(json!({"type": format!("urn:ietf:params:acme:error:{typ}")})),
                )
            }
        };
        let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match seg.as_slice() {
            ["acct"] => {
                assert_eq!(payload["termsOfServiceAgreed"], true);
                h.push(("location", format!("{}/acct/1", self.base)));
                (201, h, js(json!({"status": "valid"})))
            }
            ["order"] => {
                self.names = payload["identifiers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i["value"].as_str().unwrap().to_owned())
                    .collect();
                self.valid = vec![false; self.names.len()];
                self.cert_pem = None;
                h.push(("location", format!("{}/order/1", self.base)));
                let az: Vec<String> = (0..self.names.len())
                    .map(|i| format!("{}/authz/{i}", self.base))
                    .collect();
                (
                    201,
                    h,
                    js(
                        json!({"status": "pending", "authorizations": az, "finalize": format!("{}/finalize", self.base)}),
                    ),
                )
            }
            ["authz", i] => {
                let i: usize = i.parse().unwrap();
                let mut a = self.authz(i);
                if self.refuse_challenges {
                    a["status"] = json!("invalid");
                }
                (200, h, js(a))
            }
            ["chal", i] => {
                let i: usize = i.parse().unwrap();
                let name = self.names[i].trim_start_matches("*.");
                let rr = if name == "example.com" {
                    "_acme-challenge".to_owned()
                } else {
                    format!("_acme-challenge.{}", name.trim_end_matches(".example.com"))
                };
                let want = crate::acme::dns01_value(&format!("tok{i}"), &self.thumb());
                let found = self
                    .dns
                    .recs
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|r| r.0 == "example.com" && r.1 == rr && r.2 == "TXT" && r.3 == want);
                if found && !self.refuse_challenges {
                    self.valid[i] = true;
                }
                (
                    200,
                    h,
                    js(json!({"type": "dns-01", "status": "processing"})),
                )
            }
            ["finalize"] => {
                assert!(self.valid.iter().all(|v| *v), "finalize before validation");
                let der = b64u_dec(payload["csr"].as_str().unwrap());
                let csr = rcgen::CertificateSigningRequestParams::from_der(&der.into()).unwrap();
                let cert = csr.signed_by(&self.ca, &self.ca_kp).unwrap();
                self.cert_pem = Some(cert.pem());
                (200, h, js(json!({"status": "processing"})))
            }
            ["order", "1"] => {
                let st = if self.cert_pem.is_some() {
                    "valid"
                } else {
                    "pending"
                };
                (
                    200,
                    h,
                    js(json!({"status": st, "certificate": format!("{}/cert", self.base)})),
                )
            }
            ["cert"] => (200, h, self.cert_pem.clone().unwrap().into_bytes()),
            _ => (404, h, Vec::new()),
        }
    }
}

fn mock_acme(dns: Arc<FakeDns>) -> (String, Arc<std::sync::Mutex<MockAcme>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let ca_kp = rcgen::KeyPair::generate().unwrap();
    let mut ca_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_p.distinguished_name
        .push(rcgen::DnType::CommonName, "Mock Public Root");
    let ca = ca_p.self_signed(&ca_kp).unwrap();
    let m = Arc::new(std::sync::Mutex::new(MockAcme {
        base: base.clone(),
        dns,
        ca,
        ca_kp,
        jwk: None,
        names: vec![],
        valid: vec![],
        cert_pem: None,
        nonces: 0,
        bad_nonce_once: true,
        refuse_challenges: false,
    }));
    let m2 = m.clone();
    let app = Router::new().route(
        "/*path",
        axum::routing::any(
            move |method: axum::http::Method, uri: axum::http::Uri, body: axum::body::Bytes| {
                let m = m2.clone();
                async move {
                    let (st, hs, b) = m.lock().unwrap().handle(method.as_str(), uri.path(), &body);
                    let mut hm = HeaderMap::new();
                    for (k, v) in hs {
                        hm.insert(k, v.parse().unwrap());
                    }
                    (StatusCode::from_u16(st).unwrap(), hm, b)
                }
            },
        ),
    );
    tokio::spawn(
        axum::Server::from_tcp(l)
            .unwrap()
            .serve(app.into_make_service()),
    );
    (base, m)
}

#[tokio::test]
async fn acme_renewal() {
    let _e = Env::on();
    let t = setup().await;
    // The account key goes to qrd_secret: keep its sealing key out of the source tree.
    std::env::set_var("QRD_SECRET_KEY", t._dir.path().join("secret.key"));
    let tls = t._dir.path().join("tls");
    std::env::set_var("QRD_TLS_DIR", &tls);
    std::env::remove_var("QRD_TLS_CERT");
    std::env::remove_var("QRD_TLS_KEY");
    // The certificate in use: private CA, 10 days left.
    let ca_kp = rcgen::KeyPair::generate().unwrap();
    let mut ca_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_p.self_signed(&ca_kp).unwrap();
    let leaf_kp = rcgen::KeyPair::generate().unwrap();
    let mut lp = rcgen::CertificateParams::new(vec!["rd.example.com".to_owned()]).unwrap();
    let d10 = chrono::Utc::now() + chrono::Duration::days(10);
    {
        use chrono::Datelike;
        lp.not_after = rcgen::date_time_ymd(d10.year(), d10.month() as u8, d10.day() as u8);
    }
    let leaf = lp.signed_by(&leaf_kp, &ca, &ca_kp).unwrap();
    let live = tls.join("live");
    std::fs::create_dir_all(&live).unwrap();
    std::fs::write(
        live.join("fullchain.pem"),
        format!("{}{}", leaf.pem(), ca.pem()),
    )
    .unwrap();
    std::fs::write(live.join("key.pem"), leaf_kp.serialize_pem()).unwrap();

    let dns = Arc::new(FakeDns::default());
    let (base, mock) = mock_acme(dns.clone());
    *crate::certrenew::TEST_PUBLIC_ROOTS.lock().unwrap() =
        vec![mock.lock().unwrap().ca.der().to_vec()];
    *crate::acme::TEST_PROVIDER.lock().unwrap() = Some(dns.clone());
    let ddns_id = crate::ddns::save(
        &t.db,
        &crate::ddns::Config::from_json(&json!({
        "name": "dns", "provider": "cloudflare", "access_id": "", "v4": {}, "v6": {}})),
    )
    .await
    .unwrap();

    let (c, csrf) = session(&t).await;
    let a = |b: Value| act(&t, Some(&c), Some(&csrf), b);
    let set = |confirm: bool| {
        json!({"action": "acme_set", "enabled": true, "directory": format!("{base}/dir"),
        "names_text": "rd.example.com, *.example.com", "ddns_id": ddns_id, "dns_wait_secs": 0,
        "confirm_clients": confirm, "confirm_relay": confirm, "confirm_cluster": confirm, "password": PW})
    };
    let (s, v) = a(set(false)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("acme_unconfirmed"))
    );
    assert!(!crate::certrenew::public_trust());
    let (s, v) =
        a(json!({"action": "acme_set", "directory": "https://evil.example/dir", "password": PW}))
            .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_directory"))
    );
    let (s, v) = a(set(true)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(crate::certrenew::public_trust());
    let cfg = crate::acme::config(&t.db).await;
    assert_eq!(cfg.names, vec!["rd.example.com", "*.example.com"]);
    assert!(crate::acme::due(&cfg), "10 days left");

    // A full order: JWS checked, TXT records checked, then published.
    let r = crate::acme::renew(&t.qrd, "boss").await;
    assert!(r.is_ok(), "{r:?}");
    let chain = std::fs::read_to_string(live.join("fullchain.pem")).unwrap();
    let info =
        crate::certmgr::parse(&crate::certmgr::load_chain(&live.join("fullchain.pem")).unwrap()[0])
            .unwrap();
    assert!(info.issuer.contains("Mock Public Root"), "{chain}");
    assert!(info.names.contains(&"*.example.com".to_owned()));
    assert!(tls.join("prev/fullchain.pem").exists());
    assert!(!tls.join("pending").exists());
    assert!(dns.recs.lock().unwrap().is_empty(), "TXT records removed");
    assert!(!crate::acme::due(&cfg));
    // The account key is kept for next time.
    assert!(crate::secret::get(&t.db, "acme:account")
        .await
        .unwrap()
        .is_some());
    let (_, _, b) = get(&t, "/admin/api/acme", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        (
            v["state"]["fails"].as_i64(),
            v["state"]["account"].as_bool()
        ),
        (Some(0), Some(true)),
        "{v}"
    );
    let (_, _, b) = get(&t, "/admin/api/certs", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "acme" && e["result"] == "ok"),
        "{v}"
    );

    // Failing challenges: TXT cleaned up, the certificate untouched, alarm 2019 at the third failure.
    mock.lock().unwrap().refuse_challenges = true;
    let before = std::fs::read(live.join("fullchain.pem")).unwrap();
    for _ in 0..3 {
        assert!(crate::acme::renew(&t.qrd, "acme").await.is_err());
    }
    assert_eq!(std::fs::read(live.join("fullchain.pem")).unwrap(), before);
    assert!(dns.recs.lock().unwrap().is_empty());
    let n: (i64,) = sqlx::query_as("select count(*) from audit_alarm where typ = 2019")
        .fetch_one(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    assert_eq!(n.0, 1);
    // Renew-now needs L2.
    crate::admin::clear_windows();
    let (s, v) = act(
        &t,
        Some(&c),
        Some(&csrf),
        json!({"action": "acme_renew_now"}),
    )
    .await;
    assert_eq!(
        (s, v["level"].as_i64()),
        (StatusCode::UNAUTHORIZED, Some(2))
    );
    *crate::acme::TEST_PROVIDER.lock().unwrap() = None;
    crate::certrenew::TEST_PUBLIC_ROOTS.lock().unwrap().clear();
    crate::certrenew::set_public_trust(false);
    std::env::remove_var("QRD_SECRET_KEY");
}
