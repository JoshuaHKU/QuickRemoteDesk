//! Tests of the browser entrance and of two-step verification (doc 63 §8).

use crate::admin::{self, AdminState};
use crate::admin_tests::ENV;
use crate::database::{Database, OpenMode, TokenKind, User};
use crate::listener::PeerAddr;
use crate::qrd::{self, QrdState};
use crate::ratelimit::Limits;
use crate::totp::{self, TotpError};
use crate::web::{self, WebState};
use crate::{account, switches};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use hbb_common::{futures::future::join_all, log, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;
use sqlx::Row;
use std::{
    net::{IpAddr, SocketAddr},
    ops::DerefMut,
    sync::{Arc, Mutex, MutexGuard, Once, OnceLock},
    time::{Duration, Instant},
};
use tower::ServiceExt;

#[path = "totp_admin_tests.rs"]
mod totp_admin;

const PW: &str = "correct horse battery";
const IP: &str = "203.0.113.20";
const ORIGIN: &str = "https://control.example.test:41121";

/// The environment lock, the entrance's switches and a key file of its own. The clock stands
/// still, see [`qrd::test_clock`].
struct Env {
    _clock: qrd::test_clock::Held,
    _g: MutexGuard<'static, ()>,
    _dir: tempfile::TempDir,
}

impl Env {
    fn on() -> Self {
        let g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("QRD_SECRET_KEY", dir.path().join("secret.key"));
        std::env::set_var("QRD_WEB", "Y");
        std::env::set_var("QRD_WEB_HOST", "control.example.test");
        std::env::set_var("QRD_ADMIN_WEB", "Y");
        std::env::set_var("QRD_ADMIN_WEB_ALLOW", "203.0.113.0/24");
        Self {
            _clock: qrd::test_clock::hold(),
            _g: g,
            _dir: dir,
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for k in [
            "QRD_SECRET_KEY",
            "QRD_WEB",
            "QRD_WEB_HOST",
            "QRD_ADMIN_WEB",
            "QRD_ADMIN_WEB_ALLOW",
            "QRD_LOGIN_PLAIN",
        ] {
            std::env::remove_var(k);
        }
    }
}

struct T {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    db: Database,
    app: Router,
    console: Router,
    limits: Arc<Limits>,
    qrd: QrdState,
}

async fn setup() -> T {
    sodiumoxide::init().ok();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db_v2.sqlite3");
    let db = Database::open(path.to_str().unwrap(), OpenMode::Create)
        .await
        .unwrap();
    let (_pk, sk) = sign::gen_keypair();
    let limits = Arc::new(Limits::default());
    let pm = crate::peer::PeerMap::from_db(db.clone());
    let qrd = QrdState::new(db.clone(), pm, Some(sk), limits.clone()).await;
    // One Argon2 run for all tests; the hash is the same password anyway.
    static HASH: OnceLock<String> = OnceLock::new();
    let h = HASH.get_or_init(|| account::hash_password(PW).unwrap());
    for (name, admin) in [("boss", true), ("alice", false)] {
        let g = db.insert_user(name, h, admin).await.unwrap();
        if admin {
            crate::totp_policy::from_before_for_test(&db, &g).await;
        }
    }
    let console = admin::router(AdminState::new(
        qrd.clone(),
        dir.path().join("missing-cert.pem"),
        dir.path().join("missing-key.pem"),
        21116,
    ));
    T {
        path,
        _dir: dir,
        db,
        app: web::router(WebState::new(qrd.clone())),
        qrd,
        console,
        limits,
    }
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<&Value>,
    ip: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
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
    let r = app.clone().oneshot(req).await.unwrap();
    let (status, h) = (r.status(), r.headers().clone());
    let body = hyper::body::to_bytes(r.into_body()).await.unwrap();
    (
        status,
        h,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

async fn post(t: &T, uri: &str, v: Value) -> (StatusCode, HeaderMap, Value) {
    send(&t.app, "POST", uri, Some(&v), IP, &[("origin", ORIGIN)]).await
}

fn cookie_of(h: &HeaderMap) -> String {
    let c = h["set-cookie"].to_str().unwrap();
    c.split(';').next().unwrap().to_owned()
}

async fn user(t: &T, name: &str) -> User {
    t.db.get_user_by_name(name).await.unwrap().unwrap()
}

/// Reads a base32 secret back, as an authenticator app does.
pub(crate) fn unbase32(s: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("not base32"),
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Turns two-step verification on for `name`, five minutes ago, so every
/// current code is still unused. Returns the raw secret and recovery codes.
async fn enrol(t: &T, name: &str) -> (Vec<u8>, Vec<String>) {
    let u = user(t, name).await;
    let past = qrd::now_secs() - 300;
    let bind = totp::issue_bind_code(&t.db, &u.guid, past).await.unwrap();
    let e = totp::begin_bind(&t.db, &u.guid, name, &bind, past)
        .await
        .unwrap();
    let key = unbase32(&e.secret);
    let code = totp::code_at(&key, totp::step_of(past)).unwrap();
    let rec = totp::confirm_bind(&t.db, &u.guid, &bind, &code, past)
        .await
        .unwrap();
    (key, rec)
}

/// The code `ahead` steps from now.
fn code(key: &[u8], ahead: i64) -> String {
    totp::code_at(key, totp::step_of(qrd::now_secs()) + ahead).unwrap()
}

/// A code none of the steps near now has.
fn wrong_code(key: &[u8]) -> String {
    let near: Vec<String> = (-3..=3).map(|d| code(key, d)).collect();
    (0..100)
        .map(|n| format!("{n:06}"))
        .find(|c| !near.contains(c))
        .unwrap()
}

async fn sign_in(t: &T, name: &str, code: &str) -> (StatusCode, HeaderMap, Value) {
    post(
        t,
        "/web/api/login",
        json!({"username": name, "password": PW, "code": code}),
    )
    .await
}

async fn count(db: &Database, sql: &str) -> i64 {
    let sql = sql.to_owned();
    db.with_conn(
        |mut c| async move { Ok(sqlx::query(&sql).fetch_one(c.deref_mut()).await?.get(0)) },
    )
    .await
    .unwrap()
}

/// Waits for a row written by a background task.
async fn eventually(db: &Database, sql: &str, want: i64) {
    for _ in 0..1500 {
        if count(db, sql).await == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(count(db, sql).await, want, "{sql}");
}

// ------------------------------------------------------------------ two-step functions

#[tokio::test]
async fn a_code_works_once() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let g = user(&t, "alice").await.guid;
    let now = qrd::now_secs();
    let at = |d: i64| totp::code_at(&key, totp::step_of(now) + d).unwrap();
    // Two steps away on either side: refused.
    for d in [-2, 2] {
        assert!(matches!(
            totp::use_code(&t.db, &g, &at(d), now).await,
            Err(TotpError::BadCode)
        ));
    }
    totp::use_code(&t.db, &g, &at(0), now).await.unwrap();
    // The same again, and the step before it: refused. The next one: fine.
    for d in [0, -1] {
        assert!(matches!(
            totp::use_code(&t.db, &g, &at(d), now).await,
            Err(TotpError::BadCode)
        ));
    }
    totp::use_code(&t.db, &g, &at(1), now).await.unwrap();
}

/// To the second, through the entrance: the code of a step is good from the beginning of the step
/// before it to the end of the one after it, and once. The other tests let the clock stand still,
/// so this is where it passes a boundary.
///
/// 精确到秒、经过网页入口：某个时间段的码，从前一段开始到后一段结束有效，并且只能用一次。其他测试的时钟
/// 是停住的，跨过边界的情形在这里测。
#[tokio::test]
async fn a_code_is_good_for_its_step_and_one_on_either_side() {
    let _e = Env::on();
    let start = totp::step_of(qrd::now_secs()) * 30;
    // Seconds after the beginning of the step whose code is typed.
    for (at, good) in [
        (-31, false),
        (-30, true),
        (-1, true),
        (0, true),
        (29, true),
        (30, true),
        (59, true),
        (60, false),
    ] {
        qrd::test_clock::set(start + at);
        let t = setup().await;
        let (key, _) = enrol(&t, "alice").await;
        let c = totp::code_at(&key, start / 30).unwrap();
        let want = if good {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(sign_in(&t, "alice", &c).await.0, want, "{at}");
        assert_ne!(sign_in(&t, "alice", &c).await.0, StatusCode::OK, "{at}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_concurrent_uses_one_succeeds() {
    let _e = Env::on();
    let t = setup().await;
    let (key, rec) = enrol(&t, "alice").await;
    let g = user(&t, "alice").await.guid;
    let now = qrd::now_secs();
    let c = totp::code_at(&key, totp::step_of(now)).unwrap();
    for recovery in [false, true] {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (db, g, c, r) = (t.db.clone(), g.clone(), c.clone(), rec[0].clone());
            tasks.push(tokio::spawn(async move {
                if recovery {
                    totp::use_recovery(&db, &g, &r, now).await.is_ok()
                } else {
                    totp::use_code(&db, &g, &c, now).await.is_ok()
                }
            }));
        }
        let mut ok = 0;
        for x in tasks {
            ok += x.await.unwrap() as i32;
        }
        assert_eq!(ok, 1, "recovery={recovery}");
    }
    assert_eq!(totp::status(&t.db, &g).await.unwrap().recovery_left, 9);
    // Two confirmations of one binding: one turns it on.
    let g = user(&t, "boss").await.guid;
    let bind = totp::issue_bind_code(&t.db, &g, now).await.unwrap();
    let e = totp::begin_bind(&t.db, &g, "boss", &bind, now)
        .await
        .unwrap();
    let c = totp::code_at(&unbase32(&e.secret), totp::step_of(now)).unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (db, g, bind, c) = (t.db.clone(), g.clone(), bind.clone(), c.clone());
        tasks.push(tokio::spawn(async move {
            totp::confirm_bind(&db, &g, &bind, &c, now).await.is_ok()
        }));
    }
    let mut ok = 0;
    for x in tasks {
        ok += x.await.unwrap() as i32;
    }
    assert_eq!(ok, 1);
    assert_eq!(totp::status(&t.db, &g).await.unwrap().recovery_left, 10);
}

#[tokio::test]
async fn bind_codes_expire_and_work_once() {
    let _e = Env::on();
    let t = setup().await;
    let (alice, boss) = (user(&t, "alice").await.guid, user(&t, "boss").await.guid);
    let now = qrd::now_secs();
    let begin = |g: Vec<u8>, c: String, at: i64| {
        let db = t.db.clone();
        async move { totp::begin_bind(&db, &g, "x", &c, at).await }
    };
    let bad = |r: Result<totp::Enrolment, TotpError>| matches!(r, Err(TotpError::BadBindCode));
    let c1 = totp::issue_bind_code(&t.db, &alice, now).await.unwrap();
    assert!(bad(begin(alice.clone(), "WRONG".into(), now).await));
    // Another account's code, and the last second of the 24 hours.
    assert!(bad(begin(boss.clone(), c1.clone(), now).await));
    assert!(
        begin(alice.clone(), c1.clone(), now + totp::BIND_TTL_SECS - 1)
            .await
            .is_ok()
    );
    assert!(bad(begin(
        alice.clone(),
        c1.clone(),
        now + totp::BIND_TTL_SECS
    )
    .await));
    // A new code replaces the old one. Case and dashes do not matter.
    let c2 = totp::issue_bind_code(&t.db, &alice, now).await.unwrap();
    assert!(bad(begin(alice.clone(), c1, now).await));
    let typed = c2.replace('-', " ").to_lowercase();
    let e = begin(alice.clone(), typed, now).await.ok().unwrap();
    let key = unbase32(&e.secret);
    let c = totp::code_at(&key, totp::step_of(now)).unwrap();
    // An expired bind code does not confirm either.
    assert!(matches!(
        totp::confirm_bind(&t.db, &alice, &c2, &c, now + totp::BIND_TTL_SECS).await,
        Err(TotpError::BadBindCode)
    ));
    totp::confirm_bind(&t.db, &alice, &c2, &c, now)
        .await
        .unwrap();
    // Used up; and while on, neither binding nor a new code is possible.
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_bind").await, 0);
    assert!(matches!(
        begin(alice.clone(), c2.clone(), now).await,
        Err(TotpError::AlreadyOn)
    ));
    assert!(matches!(
        totp::issue_bind_code(&t.db, &alice, now).await,
        Err(TotpError::AlreadyOn)
    ));
    // After a reset the used code is still dead.
    assert!(totp::reset(&t.db, &alice).await.unwrap());
    assert!(bad(begin(alice.clone(), c2, now).await));
    // Expired codes are purged.
    totp::issue_bind_code(&t.db, &alice, now).await.unwrap();
    totp::purge(&t.db, now + totp::BIND_TTL_SECS).await.unwrap();
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_bind").await, 0);
}

#[tokio::test]
async fn a_secret_is_bound_to_its_account() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let boss = user(&t, "boss").await.guid;
    // Alice's row copied onto the admin account: the ciphertext does not open.
    t.db.with_conn(|mut c| async move {
        sqlx::query("insert into qrd_totp(user_guid, secret, state, created_at) select ?, secret, 'on', 1 from qrd_totp")
            .bind(&boss)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
    let boss = user(&t, "boss").await.guid;
    let now = qrd::now_secs();
    assert!(matches!(
        totp::use_code(&t.db, &boss, &code(&key, 0), now).await,
        Err(TotpError::Unreadable)
    ));
    // Without the key file nobody gets past the check.
    std::env::set_var("QRD_SECRET_KEY", t._dir.path().join("gone.key"));
    let alice = user(&t, "alice").await.guid;
    assert!(matches!(
        totp::use_code(&t.db, &alice, &code(&key, 0), now).await,
        Err(TotpError::Unreadable)
    ));
    let (s, _, b) = sign_in(&t, "alice", &code(&key, 0)).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("totp_unreadable"))
    );
    // Deleting an account leaves nothing behind.
    t.db.delete_user(&alice).await.unwrap();
    assert_eq!(
        count(&t.db, "select count(*) from qrd_totp_recovery").await,
        0
    );
    assert_eq!(count(&t.db, "select count(*) from qrd_totp").await, 1);
}

// ------------------------------------------------------------------ the entrance

#[tokio::test]
async fn off_unless_configured() {
    let _e = Env::on();
    let t = setup().await;
    let me = || send(&t.app, "GET", "/web/api/me", None, IP, &[]);
    assert_eq!(me().await.0, StatusCode::UNAUTHORIZED);
    std::env::set_var("QRD_WEB_HOST", "bad host/");
    assert_eq!(me().await.0, StatusCode::NOT_FOUND);
    std::env::remove_var("QRD_WEB_HOST");
    assert_eq!(me().await.0, StatusCode::NOT_FOUND);
    std::env::set_var("QRD_WEB_HOST", "control.example.test");
    std::env::remove_var("QRD_WEB");
    assert_eq!(me().await.0, StatusCode::NOT_FOUND);
    // The console never serves the entrance.
    std::env::set_var("QRD_WEB", "Y");
    let (s, _, _) = send(&t.console, "GET", "/web/api/me", None, IP, &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Nor does a backup server.
    crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
    let (s, _, b) = me().await;
    let (page, h, _) = fetch(&t.app, "/web/", &[("if-none-match", "*")]).await;
    crate::cluster::set_test_role(None);
    assert_eq!(page, StatusCode::SERVICE_UNAVAILABLE, "not \"unchanged\"");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("backup_server"))
    );
}

#[test]
fn origin_parsing() {
    let p = switches::parse_web_origin;
    assert_eq!(p("Control.Example.Test", "41121").as_deref(), Some(ORIGIN));
    assert_eq!(p("a.test", "443").as_deref(), Some("https://a.test"));
    assert_eq!(
        p("a.test:8443", "41121").as_deref(),
        Some("https://a.test:8443")
    );
    for (h, port) in [
        ("", "41121"),
        ("https://a.test", "41121"),
        ("a.test/x", "41121"),
        ("a..test", "41121"),
        ("*.test", "41121"),
        ("a.test", "0"),
        ("a.test", "x"),
        ("a.test:", "41121"),
        ("a.test,b.test", "41121"),
    ] {
        assert_eq!(p(h, port), None, "{h} {port}");
    }
}

#[tokio::test]
async fn sign_in_flow() {
    let _e = Env::on();
    let t = setup().await;
    let (key, rec) = enrol(&t, "alice").await;
    let login = |v: Value| post(&t, "/web/api/login", v);
    // No two-step verification: no entrance, even for an admin.
    let (s, h, b) = login(json!({"username": "boss", "password": PW, "code": "000000"})).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("totp_not_enabled"))
    );
    assert!(h.get("set-cookie").is_none());
    // Wrong password, with a right code: nothing said about the code, not used up.
    let c = code(&key, 0);
    let (s, _, b) = login(json!({"username": "alice", "password": "nope", "code": c})).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_credentials"))
    );
    // Right password without a code: asked for it, no session.
    let (s, h, b) = login(json!({"username": "alice", "password": PW})).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("totp_required"))
    );
    assert!(h.get("set-cookie").is_none());
    let sessions = "select count(*) from user_token where kind = 'webctl'";
    assert_eq!(count(&t.db, sessions).await, 0);
    let (s, h, b) = sign_in(&t, "alice", &c).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let sc = h["set-cookie"].to_str().unwrap();
    assert!(sc.starts_with("__Host-qrd_web="), "{sc}");
    for want in ["; Path=/;", "; Secure", "; HttpOnly", "; SameSite=Strict"] {
        assert!(sc.contains(want), "{sc}");
    }
    assert!(!sc.to_lowercase().contains("domain"));
    assert_eq!(h["strict-transport-security"], "max-age=0");
    assert_eq!(h["x-frame-options"], "DENY");
    assert!(h["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    // The same code again.
    let (s, _, b) = sign_in(&t, "alice", &c).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_code"))
    );
    // A recovery code, once.
    let with = json!({"username": "alice", "password": PW, "recovery": rec[3]});
    assert_eq!(login(with.clone()).await.0, StatusCode::OK);
    assert_eq!(login(with).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&t.db, sessions).await, 2);
    // Two sign-ins and their alarms, and the two failures that came after the
    // right password. The wrong password and `boss` are in the log only.
    let n = |typ| format!("select count(*) from audit_alarm where typ = {typ} and device_id = ''");
    eventually(&t.db, &n(qrd::ALARM_WEB_LOGIN_OK), 2).await;
    eventually(&t.db, &n(qrd::ALARM_WEB_LOGIN_FAIL), 2).await;
}

#[tokio::test]
async fn a_missing_code_keeps_the_failure_count() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let ip: IpAddr = IP.parse().unwrap();
    let wrong = json!({"username": "alice", "password": "nope"});
    for _ in 0..crate::ratelimit::PAIR_MAX_FAILS - 1 {
        post(&t, "/web/api/login", wrong.clone()).await;
    }
    let (_, _, b) = post(
        &t,
        "/web/api/login",
        json!({"username": "alice", "password": PW}),
    )
    .await;
    assert_eq!(b["error"], "totp_required");
    assert!(!t.limits.web_login.locked("alice", ip));
    // One more failure completes the five.
    post(&t, "/web/api/login", wrong).await;
    assert!(t.limits.web_login.locked("alice", ip));
    let (s, _, b) = sign_in(&t, "alice", &code(&key, 0)).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("locked"))
    );
}

#[tokio::test]
async fn ten_wrong_codes_leave_only_recovery_codes() {
    let _e = Env::on();
    let t = setup().await;
    let (key, rec) = enrol(&t, "alice").await;
    let try_from = |i: usize, field: &'static str, value: String| {
        let app = t.app.clone();
        async move {
            let mut v = json!({"username": "alice", "password": PW});
            v[field] = json!(value);
            // Other addresses, so the address and pair limits stay out of it.
            let ip = format!("198.51.100.{}", i + 1);
            send(
                &app,
                "POST",
                "/web/api/login",
                Some(&v),
                &ip,
                &[("origin", ORIGIN)],
            )
            .await
        }
    };
    let bad = wrong_code(&key);
    for i in 0..crate::ratelimit::TOTP_MAX_FAILS {
        // The account lock of the shared sign-in guard is not what is tested.
        t.limits.web_login.clear("alice", IP.parse().unwrap());
        let (_, _, b) = try_from(i, "code", bad.clone()).await;
        assert_eq!(b["error"], "wrong_code", "{i}");
    }
    t.limits.web_login.clear("alice", IP.parse().unwrap());
    // Now even the right code is refused, unchecked and so not used up.
    let (s, _, b) = try_from(50, "code", code(&key, 0)).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("recovery_only"))
    );
    let (s, _, _) = try_from(51, "recovery", rec[0].clone()).await;
    assert_eq!(s, StatusCode::OK);
    // The refusal is on record, whatever else came from there before.
    let sql = "select count(*) from audit_alarm where typ = 2007 and info like '%recovery_only%'";
    eventually(&t.db, sql, 1).await;
    // Signing in with one does not reopen the codes.
    let (_, _, b) = try_from(52, "code", code(&key, 0)).await;
    assert_eq!(b["error"], "recovery_only");
    // A reset and new binding starts afresh.
    let g = user(&t, "alice").await.guid;
    totp::reset(&t.db, &g).await.unwrap();
    let (key, _) = enrol(&t, "alice").await;
    let (s, _, b) = try_from(53, "code", code(&key, 0)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// Ten wrong codes while binding: there are no recovery codes yet, so the answer is to begin
/// again, which works with the same bind code. At both entrances.
#[tokio::test]
async fn ten_wrong_codes_while_binding_mean_starting_over() {
    let _e = Env::on();
    let t = setup().await;
    let now = crate::qrd::now_secs();
    for (console, name) in [(false, "alice"), (true, "boss")] {
        let g = user(&t, name).await.guid;
        let bind = totp::issue_bind_code(&t.db, &g, now).await.unwrap();
        let post = |what: &'static str, code: String| {
            t.limits.web_login.clear(name, IP.parse().unwrap());
            t.limits.login.clear(name, IP.parse().unwrap());
            let v = json!({"username": name, "password": PW, "bind_code": bind, "code": code});
            let t = &t;
            async move {
                if console {
                    return console_post(&t.console, what, name, v).await;
                }
                let uri = format!("/web/api/{what}");
                send(&t.app, "POST", &uri, Some(&v), IP, &[("origin", ORIGIN)]).await
            }
        };
        let (s, _, b) = post("totp/bind", String::new()).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let key = unbase32(b["secret"].as_str().unwrap());
        for _ in 0..crate::ratelimit::TOTP_MAX_FAILS {
            let (_, _, b) = post("totp/confirm", wrong_code(&key)).await;
            assert_eq!(b["error"], "wrong_code");
        }
        let (s, _, b) = post("totp/confirm", code(&key, 0)).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("totp_start_over"))
        );
        let (_, _, b) = post("totp/bind", String::new()).await;
        let key = unbase32(b["secret"].as_str().unwrap());
        let (s, _, b) = post("totp/confirm", code(&key, 0)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!(b["recovery"].as_array().unwrap().len(), 10);
    }
}

/// A channel that is refused before anything is sent (loopback): enough to
/// see which notifications were let through.
async fn give_channel(t: &T) {
    let v = r#"{"channels":[{"kind":"webhook","url":"http://127.0.0.1:1/x"}]}"#;
    t.db.with_conn(|mut c| async move {
        sqlx::query("update user set notify = ?")
            .bind(v)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
}

async fn eventually_pushed(t: &T, part: &str) {
    for _ in 0..100 {
        if pushed(t, part).await > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Keys of the notifications pushed so far that contain `part`.
async fn pushed(t: &T, part: &str) -> usize {
    let m = t.qrd.notified.lock().await;
    m.keys().filter(|k| k.contains(part)).count()
}

/// What anyone can cause -- wrong passwords, any text as the name -- makes no
/// record and no push; what needs the password is neither lost among it nor
/// merged with another reason or account from the same address.
#[tokio::test]
async fn only_a_known_password_raises_an_alarm() {
    let _e = Env::on();
    let t = setup().await;
    give_channel(&t).await;
    let (key, _) = enrol(&t, "alice").await;
    let (boss_key, _) = enrol(&t, "boss").await;
    for i in 0..5 {
        let v = json!({"username": format!("call 555-{i} now"), "password": "x"});
        post(&t, "/web/api/login", v).await;
    }
    // The first half of an ordinary sign-in: silent.
    let first = json!({"username": "alice", "password": PW});
    assert_eq!(
        post(&t, "/web/api/login", first).await.2["error"],
        "totp_required"
    );
    sign_in(&t, "alice", &wrong_code(&key)).await;
    let bad = json!({"username": "alice", "password": PW, "recovery": "AAAA-BBBB-CCCC-DDDD"});
    post(&t, "/web/api/login", bad).await;
    sign_in(&t, "boss", &wrong_code(&boss_key)).await;
    let n = "select count(*) from audit_alarm where typ = 2007";
    eventually(&t.db, n, 3).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&t.db, n).await, 3);
    let named = "select count(*) from audit_alarm where info like '%555%'";
    assert_eq!(count(&t.db, named).await, 0);
    // Alice's two reasons go to her and to boss, boss's one to boss.
    assert_eq!(pushed(&t, "alarm2007").await, 5);
}

/// The per-account cap on records; the log has the rest.
#[tokio::test]
async fn alarms_of_a_known_password_are_capped() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let bad = wrong_code(&key);
    for i in
        0..crate::ratelimit::TOTP_MAX_FAILS + crate::ratelimit::WEB_ALARMS_PER_HOUR as usize + 5
    {
        t.limits.web_login.clear("alice", IP.parse().unwrap());
        let v = json!({"username": "alice", "password": PW, "code": bad});
        let ip = format!("198.51.100.{}", i + 1);
        send(
            &t.app,
            "POST",
            "/web/api/login",
            Some(&v),
            &ip,
            &[("origin", ORIGIN)],
        )
        .await;
    }
    let of = |why: &str| {
        format!("select count(*) from audit_alarm where typ = 2007 and info like '%{why}%'")
    };
    eventually(
        &t.db,
        &of("wrong_code"),
        crate::ratelimit::TOTP_MAX_FAILS as i64,
    )
    .await;
    let cap = crate::ratelimit::WEB_ALARMS_PER_HOUR as i64;
    eventually(&t.db, &of("recovery_only"), cap).await;
}

/// Failures at the browser entrance do not lock the native sign-in; a lock
/// made there does hold here.
#[tokio::test]
async fn web_failures_do_not_lock_the_native_sign_in() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let ip: IpAddr = IP.parse().unwrap();
    for i in 0..crate::ratelimit::ACCOUNT_MAX_FAILS {
        let v = json!({"username": "alice", "password": "nope"});
        let from = format!("2001:db8:{i:x}::1");
        send(
            &t.app,
            "POST",
            "/web/api/login",
            Some(&v),
            &from,
            &[("origin", ORIGIN)],
        )
        .await;
    }
    assert!(t.limits.web_login.locked("alice", ip));
    assert!(!t.limits.login.locked("alice", ip));
    assert!(t.limits.login.name_delay("alice").is_none());
    t.limits.web_login.clear("alice", ip);
    for i in 0..crate::ratelimit::ACCOUNT_MAX_FAILS {
        let from: IpAddr = format!("2001:db8:{i:x}::1").parse().unwrap();
        t.limits.login.note_failure("alice", from);
    }
    // Refused from a new address, not from one that signed in here before.
    let v = json!({"username": "alice", "password": PW, "code": code(&key, 0)});
    let (s, _, b) = send(
        &t.app,
        "POST",
        "/web/api/login",
        Some(&v),
        "198.51.100.9",
        &[("origin", ORIGIN)],
    )
    .await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("locked"))
    );
    assert_eq!(sign_in(&t, "alice", &code(&key, 0)).await.0, StatusCode::OK);
}

/// Over-long names are refused by both browser-side sign-ins uncounted.
#[tokio::test]
async fn long_names_are_not_counted() {
    let _e = Env::on();
    let t = setup().await;
    let name = "x".repeat(account::NAME_MAX_BYTES + 1);
    let v = json!({"username": name, "password": "x"});
    assert_eq!(
        post(&t, "/web/api/login", v.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, _, _) = send(&t.console, "POST", "/admin/api/login", Some(&v), IP, &[]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(t.limits.web_login.tracked(), 0);
    assert_eq!(t.limits.login.tracked(), 0);
    // The longest name the console creates fits in any script.
    assert!(!account::name_too_long(&"\u{1F5A5}".repeat(64)));
}

/// Made-up sessions have their own budget, and it covers `logout`.
#[tokio::test]
async fn unknown_sessions_are_limited_apart() {
    let _e = Env::on();
    let t = setup().await;
    let mut last = StatusCode::OK;
    for i in 0..crate::ratelimit::BAD_TOKEN_PER_MIN + 1 {
        let (cookie, csrf) = (
            format!("{}=t{i}", web::COOKIE),
            web::csrf_for(&format!("t{i}")),
        );
        let hs = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-qrd-csrf", csrf.as_str()),
        ];
        last = send(&t.app, "POST", "/web/api/logout", None, IP, &hs)
            .await
            .0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let hs = [("cookie", "__Host-qrd_web=x")];
    let (s, _, _) = send(&t.app, "GET", "/web/api/me", None, IP, &hs).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // The native API's budget for unknown tokens is untouched.
    let key = crate::ratelimit::ip_key(IP.parse().unwrap());
    assert!(t.limits.bearer_fail.is_empty() && t.limits.bearer_fail.has_budget(&key));
}

#[tokio::test]
async fn binding_over_http() {
    let _e = Env::on();
    let t = setup().await;
    let u = user(&t, "alice").await;
    let bind = totp::issue_bind_code(&t.db, &u.guid, qrd::now_secs())
        .await
        .unwrap();
    // The password alone does not bind; nor does the bind code alone.
    let (s, _, b) = post(
        &t,
        "/web/api/totp/bind",
        json!({"username": "alice", "password": PW}),
    )
    .await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_bind_code"))
    );
    let (_, _, b) = post(
        &t,
        "/web/api/totp/bind",
        json!({"username": "alice", "password": "nope", "bind_code": bind}),
    )
    .await;
    assert_eq!(b["error"], "wrong_credentials");
    let (s, h, b) = post(
        &t,
        "/web/api/totp/bind",
        json!({"username": "alice", "password": PW, "bind_code": bind}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(h["cache-control"], "no-store");
    let secret = b["secret"].as_str().unwrap().to_owned();
    assert!(b["uri"]
        .as_str()
        .unwrap()
        .starts_with(&format!("otpauth://totp/QRDesk:alice?secret={secret}&")));
    let key = unbase32(&secret);
    assert_eq!(key.len(), 20);
    // Pending is not on.
    let (_, _, b) = sign_in(&t, "alice", &code(&key, 0)).await;
    assert_eq!(b["error"], "totp_not_enabled");
    let confirm = |c: String| {
        post(
            &t,
            "/web/api/totp/confirm",
            json!({"username": "alice", "password": PW, "bind_code": bind, "code": c}),
        )
    };
    let (s, _, b) = confirm(wrong_code(&key)).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_code"))
    );
    let used = code(&key, 0);
    let (s, h, b) = confirm(used.clone()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(h.get("set-cookie").is_none());
    let rec = b["recovery"].as_array().unwrap();
    assert_eq!(rec.len(), totp::RECOVERY_CODES);
    // The confirming code is used up; the next one signs in.
    let (_, _, b) = sign_in(&t, "alice", &used).await;
    assert_eq!(b["error"], "wrong_code");
    let (s, _, _) = sign_in(&t, "alice", &code(&key, 1)).await;
    assert_eq!(s, StatusCode::OK);
}

/// The page needs no session, loads nothing foreign, and the API keeps its own stricter policy.
#[tokio::test]
async fn the_page_and_its_headers() {
    let _e = Env::on();
    let t = setup().await;
    let get = |uri: &'static str| {
        let app = t.app.clone();
        async move {
            let r = Request::builder().uri(uri).body(Body::empty()).unwrap();
            let r = app.oneshot(r).await.unwrap();
            let (p, body) = r.into_parts();
            let body = hyper::body::to_bytes(body).await.unwrap();
            (p.status, p.headers, body)
        }
    };
    let (s, h, _) = get("/web").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::PERMANENT_REDIRECT, &"/web/".parse().unwrap())
    );
    for (uri, mime) in [
        ("/web/", "text/html"),
        ("/web/app.js", "text/javascript"),
        ("/web/style.css", "text/css"),
        ("/web/qrd_web_bg.wasm", "application/wasm"),
    ] {
        let (s, h, body) = get(uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert!(!body.is_empty());
        let of = |k: &str| h[k].to_str().unwrap().to_owned();
        assert!(of("content-type").starts_with(mime), "{uri}");
        assert_eq!(h.get_all("content-security-policy").iter().count(), 1);
        let csp = of("content-security-policy");
        assert!(csp.starts_with("default-src 'none'; script-src 'self' 'wasm-unsafe-eval';"));
        assert!(csp.contains("connect-src 'self' wss://control.example.test:41121;"));
        assert!(csp.contains("frame-ancestors 'none'") && !csp.contains("unsafe-inline"));
        assert_eq!(of("x-content-type-options"), "nosniff");
        assert_eq!(of("x-frame-options"), "DENY");
        assert_eq!(of("cache-control"), "no-cache");
        assert_eq!(of("referrer-policy"), "no-referrer");
        assert_eq!(of("cross-origin-opener-policy"), "same-origin");
    }
    for uri in [
        "/web/manifest.json",
        "/web/none.js",
        "/web/..%2fmod.rs",
        "/",
        "/web/x/app.js",
    ] {
        assert_eq!(get(uri).await.0, StatusCode::NOT_FOUND, "{uri}");
    }
    let (_, h, _) = get("/web/api/me").await;
    assert_eq!(
        h["content-security-policy"],
        "default-src 'none'; frame-ancestors 'none'"
    );
}

async fn fetch(
    app: &Router,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder().uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let r = app.clone().oneshot(b.body(Body::empty()).unwrap()).await;
    let (p, body) = r.unwrap().into_parts();
    let body = hyper::body::to_bytes(body).await.unwrap();
    (p.status, p.headers, body.to_vec())
}

/// Doc 71 §5.2: plain, compressed and unchanged, each with every header of the page.
#[tokio::test]
async fn page_files_are_kept_and_compressed() {
    let _e = Env::on();
    let t = setup().await;
    let of = |h: &HeaderMap, k: &str| h.get(k).map(|v| v.to_str().unwrap().to_owned());
    let gz = ("accept-encoding", "gzip, br");
    for uri in [
        "/web/",
        "/web/app.js",
        "/web/icon.svg",
        "/web/qrd_web_bg.wasm",
    ] {
        let (s, plain, raw) = fetch(&t.app, uri, &[]).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert_eq!(of(&plain, "content-encoding"), None);
        let (s, packed, z) = fetch(&t.app, uri, &[gz]).await;
        assert_eq!((s, z.len() < raw.len()), (StatusCode::OK, true), "{uri}");
        assert_eq!(of(&packed, "content-encoding").as_deref(), Some("gzip"));
        assert_eq!(of(&packed, "content-type"), of(&plain, "content-type"));
        let tag = of(&plain, "etag").unwrap();
        let tag_gz = of(&packed, "etag").unwrap();
        // 16 bytes in hexadecimal, strong, and another one for the other form.
        assert_eq!((tag.len(), &tag[..1]), (34, "\""));
        assert_eq!(tag_gz, format!("{}-gz\"", tag.trim_end_matches('"')));

        let weak = format!("W/{tag}");
        let several = format!("\"other\", {tag_gz}");
        for (q, unchanged) in [
            (vec![("if-none-match", tag.as_str())], true),
            (vec![("if-none-match", weak.as_str())], true),
            (vec![("if-none-match", "*")], true),
            (vec![("if-none-match", several.as_str()), gz], true),
            // The copy it has is of the other form.
            (vec![("if-none-match", tag_gz.as_str())], false),
            (vec![("if-none-match", tag.as_str()), gz], false),
            (vec![("if-none-match", "\"other\"")], false),
        ] {
            let (s, h, body) = fetch(&t.app, uri, &q).await;
            let want = if unchanged { 304 } else { 200 };
            assert_eq!(s.as_u16(), want, "{uri} {q:?}");
            assert_eq!(body.is_empty(), unchanged);
            for k in [
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "strict-transport-security",
                "permissions-policy",
                "cross-origin-opener-policy",
                "cross-origin-resource-policy",
                "cache-control",
                "vary",
            ] {
                assert_eq!(of(&h, k), of(&plain, k), "{uri} {q:?}: {k}");
                assert!(h.contains_key(k), "{k}");
            }
        }
    }
    let (_, h, _) = fetch(&t.app, "/web/", &[]).await;
    assert_eq!(of(&h, "cache-control").unwrap(), "no-cache");
    assert_eq!(of(&h, "vary").unwrap(), "accept-encoding");
    let csp = of(&h, "content-security-policy").unwrap();
    assert!(csp.contains("manifest-src 'self';"), "{csp}");

    // A browser that asks again gets the policy as it is now.
    let tag = of(&h, "etag").unwrap();
    std::env::set_var("QRD_WEB_HOST", "other.example.test");
    let (s, h, _) = fetch(&t.app, "/web/", &[("if-none-match", tag.as_str())]).await;
    std::env::set_var("QRD_WEB_HOST", "control.example.test");
    assert_eq!(s, StatusCode::NOT_MODIFIED);
    let csp = of(&h, "content-security-policy").unwrap();
    assert!(csp.contains("wss://other.example.test:41121"), "{csp}");
}

/// What depends on the user is neither kept nor compressed, whatever the browser takes; and "still
/// good" is never said by a server that does not serve the page.
#[tokio::test]
async fn only_page_files_are_kept_and_compressed() {
    let _e = Env::on();
    let t = setup().await;
    enrol(&t, "alice").await;
    let u = user(&t, "alice").await;
    t.db.insert_webctl_session("tok", &u, "b").await.unwrap();
    let cookie = format!("{}=tok", web::COOKIE);
    for (uri, status) in [
        ("/web/api/me", 200),
        ("/web/api/devices", 200),
        ("/web/none.js", 404),
        ("/web/manifest.json", 404),
        ("/web/ws", 403),
        ("/web", 308),
    ] {
        let asked = [
            ("cookie", cookie.as_str()),
            ("accept-encoding", "gzip"),
            ("if-none-match", "*"),
        ];
        let (s, h, _) = fetch(&t.app, uri, &asked).await;
        assert_eq!(s.as_u16(), status, "{uri}");
        assert_eq!(h["cache-control"], "no-store", "{uri}");
        for k in ["content-encoding", "etag"] {
            assert!(!h.contains_key(k), "{uri}: {k}");
        }
    }
    let any = [("if-none-match", "*")];
    std::env::set_var("QRD_WEB", "N");
    let (s, h, _) = fetch(&t.app, "/web/", &any).await;
    std::env::set_var("QRD_WEB", "Y");
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(h["cache-control"], "no-store");
}

/// The page asks for its list by itself every few seconds. Nobody may be there any more, so that
/// must not keep the sign-in alive; what somebody does must.
#[tokio::test]
async fn a_page_left_open_signs_out() {
    let _e = Env::on();
    let t = setup().await;
    enrol(&t, "alice").await;
    let u = user(&t, "alice").await;
    assert!(t.db.insert_webctl_session("tok", &u, "b").await.unwrap());
    let c = format!("{}=tok", web::COOKIE);
    let get = |uri: &'static str| {
        let (app, c) = (t.app.clone(), c.clone());
        async move { send(&app, "GET", uri, None, IP, &[("cookie", &c)]).await.0 }
    };
    // Seconds left, and setting them.
    let left = || {
        let db = t.db.clone();
        async move {
            let q = "select strftime('%s', expires_at) - strftime('%s', 'now') as n
                     from user_token where kind = 'webctl'";
            db.with_conn(move |mut c| async move {
                Ok(sqlx::query(q)
                    .fetch_one(c.deref_mut())
                    .await?
                    .get::<i64, _>("n"))
            })
            .await
            .unwrap()
        }
    };
    let set = |q: &'static str| {
        let db = t.db.clone();
        async move {
            db.with_conn(move |mut c| async move {
                sqlx::query(q).execute(c.deref_mut()).await?;
                Ok(())
            })
            .await
            .unwrap()
        }
    };
    const SOON: &str = "update user_token set expires_at = datetime('now', '+100 seconds')";
    const OVER: &str = "update user_token set expires_at = datetime('now', '-1 second')";
    for uri in ["/web/api/devices?auto=1", "/web/api/me?auto=1"] {
        set(SOON).await;
        assert_eq!(get(uri).await, StatusCode::OK);
        assert!(left().await <= 100, "{uri}");
    }
    for uri in ["/web/api/devices", "/web/api/me", "/web/api/devices?auto=0"] {
        set(SOON).await;
        assert_eq!(get(uri).await, StatusCode::OK);
        assert!(left().await > 1700, "{uri}");
    }
    // A session with a device counts as something done (doc 63 §3.5); it asks this way.
    set(SOON).await;
    t.db.webctl_session_user("tok", true).await.unwrap();
    assert!(left().await > 1700);
    set(OVER).await;
    assert_eq!(
        get("/web/api/devices?auto=1").await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn origin_and_csrf() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let v = json!({"username": "alice", "password": PW, "code": code(&key, 0)});
    // Missing, other scheme / port / host, "null", and two of them.
    let bad: [&[(&str, &str)]; 6] = [
        &[],
        &[("origin", "http://control.example.test:41121")],
        &[("origin", "https://control.example.test")],
        &[("origin", "https://evil.example.test:41121")],
        &[("origin", "null")],
        &[("origin", ORIGIN), ("origin", "https://evil.example.test")],
    ];
    for h in bad {
        let (s, _, b) = send(&t.app, "POST", "/web/api/login", Some(&v), IP, h).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("origin")),
            "{h:?}"
        );
    }
    let (s, h, b) = post(&t, "/web/api/login", v).await;
    assert_eq!(s, StatusCode::OK);
    let (cookie, csrf) = (cookie_of(&h), b["csrf"].as_str().unwrap().to_owned());
    let (_, _, b) = send(
        &t.app,
        "GET",
        "/web/api/me",
        None,
        IP,
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(
        b,
        json!({"name": "alice", "csrf": csrf, "server_pk": t.qrd.public_key_b64(), "files": false, "own": true})
    );
    assert_eq!(b["server_pk"].as_str().unwrap().len(), 44);
    // Logout: origin and the CSRF token, both needed.
    let token = cookie.split_once('=').unwrap().1;
    let console_csrf = admin::csrf_for(token);
    for hs in [
        vec![("origin", ORIGIN)],
        vec![("origin", ORIGIN), ("x-qrd-csrf", "00")],
        vec![("origin", ORIGIN), ("x-qrd-csrf", console_csrf.as_str())],
        vec![("x-qrd-csrf", csrf.as_str())],
    ] {
        let mut hs = hs.clone();
        hs.push(("cookie", &cookie));
        let (s, _, _) = send(&t.app, "POST", "/web/api/logout", None, IP, &hs).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{hs:?}");
    }
    let hs = [
        ("origin", ORIGIN),
        ("x-qrd-csrf", csrf.as_str()),
        ("cookie", cookie.as_str()),
    ];
    let (s, h, _) = send(&t.app, "POST", "/web/api/logout", None, IP, &hs).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    let (s, _, _) = send(
        &t.app,
        "GET",
        "/web/api/me",
        None,
        IP,
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sessions_end_and_do_not_cross_over() {
    let _e = Env::on();
    let t = setup().await;
    enrol(&t, "boss").await;
    let u = user(&t, "boss").await;
    let fresh = |tok: &'static str| {
        let (db, u) = (t.db.clone(), user(&t, "boss"));
        async move {
            assert!(db
                .insert_webctl_session(tok, &u.await, "browser")
                .await
                .unwrap());
            assert!(db.webctl_session_user(tok, true).await.unwrap().is_some());
        }
    };
    let alive = |tok: &'static str| {
        let db = t.db.clone();
        async move { db.webctl_session_user(tok, true).await.unwrap().is_some() }
    };
    fresh("s1").await;
    // Not a console session, not a Bearer, not a signalling token -- even for an admin.
    assert!(t.db.web_session_user("s1", true).await.unwrap().is_none());
    let c = format!("{}=s1", admin::COOKIE);
    let (s, _, _) = send(
        &t.console,
        "GET",
        "/admin/api/me",
        None,
        IP,
        &[("cookie", &c)],
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let kinds = [TokenKind::Api, TokenKind::Rdv];
    assert!(t.db.user_by_token("s1", &kinds).await.unwrap().is_none());
    // And a console session is none of ours.
    let on = totp::status(&t.db, &u.guid).await.unwrap().created_at;
    assert!(t
        .db
        .insert_web_session("w1", &u, "web", Some(on))
        .await
        .unwrap());
    assert!(!alive("w1").await);
    // Idle and absolute deadlines.
    let sql = |q: &'static str| {
        let db = t.db.clone();
        async move {
            db.with_conn(|mut c| async move {
                sqlx::query(q).execute(c.deref_mut()).await?;
                Ok(())
            })
            .await
            .unwrap()
        }
    };
    sql("update user_token set expires_at = datetime('now', '-1 second') where kind = 'webctl'")
        .await;
    assert!(!alive("s1").await);
    fresh("s2").await;
    sql("update user_token set created_at = datetime('now', '-8 hours'), expires_at = datetime('now', '+1 hour') where kind = 'webctl'").await;
    assert!(!alive("s2").await);
    // Admin revocation, password change, disabling, two-step reset.
    fresh("s3").await;
    let sel = crate::database::TokenSelector::Prefix(
        crate::database::token_hash("s3").chars().take(8).collect(),
    );
    t.db.revoke_tokens(sel).await.unwrap();
    assert!(!alive("s3").await);
    fresh("s4").await;
    t.db.set_user_password(&u.guid, "other").await.unwrap();
    assert!(!alive("s4").await);
    // Verified against the old password hash: no session any more.
    assert!(!t.db.insert_webctl_session("s5", &u, "b").await.unwrap());
    fresh("s6").await;
    t.db.set_user_status("boss", 0).await.unwrap();
    assert!(!alive("s6").await);
    t.db.set_user_status("boss", 1).await.unwrap();
    assert!(!alive("s6").await);
    fresh("s7").await;
    totp::reset(&t.db, &u.guid).await.unwrap();
    assert!(!alive("s7").await);
    let u = user(&t, "boss").await;
    assert!(!t.db.insert_webctl_session("s8", &u, "b").await.unwrap());
}

#[tokio::test]
async fn devices_show_only_what_is_needed() {
    let _e = Env::on();
    let t = setup().await;
    enrol(&t, "alice").await;
    let (alice, boss) = (user(&t, "alice").await, user(&t, "boss").await);
    for (id, owner) in [
        ("dev-a", Some(&alice.guid)),
        ("dev-b", Some(&boss.guid)),
        ("dev-c", None),
    ] {
        let info = json!({
            "name": format!("name of {id}"), "platform": "Windows", "ip": "192.0.2.7",
            "nics": [{"mac": "02:00:00:00:00:01", "ipv4": "192.0.2.7"}],
        });
        t.db.insert_peer(id, b"uuid", b"pk", &info.to_string())
            .await
            .unwrap();
        t.db.set_peer_user(id, owner.map(|g| g.as_slice()))
            .await
            .unwrap();
    }
    t.db.insert_webctl_session("tok", &alice, "browser")
        .await
        .unwrap();
    let (s, _, _) = send(&t.app, "GET", "/web/api/devices", None, IP, &[]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, b) = send(
        &t.app,
        "GET",
        "/web/api/devices",
        None,
        IP,
        &[("cookie", "x=1; __Host-qrd_web=tok")],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        b,
        json!({"devices": [{
            "id": "dev-a", "name": "name of dev-a", "platform": "Windows",
            "online": false, "browser": "unknown",
        }]})
    );
}

/// Doc 63 item 25: with the entrance flooded, a native sign-in still gets a
/// hash worker well within its 3 seconds.
#[tokio::test]
async fn a_flood_of_web_sign_ins_leaves_a_worker() {
    let _e = Env::on();
    let t = setup().await;
    let until = Instant::now() + Duration::from_secs(4);
    let one = |i: usize| {
        let app = t.app.clone();
        async move {
            let (mut n, mut busy) = (0, 0);
            while Instant::now() < until {
                let ip = format!("10.{i}.{}.{}", n / 250, n % 250 + 1);
                let v = json!({"username": format!("nobody{i}-{n}"), "password": "x"});
                let h = [("origin", ORIGIN)];
                let (s, _, _) = send(&app, "POST", "/web/api/login", Some(&v), &ip, &h).await;
                busy += (s == StatusCode::TOO_MANY_REQUESTS) as u32;
                n += 1;
            }
            busy
        }
    };
    let flood = join_all((0..40).map(one));
    let native = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        for _ in 0..5 {
            let start = Instant::now();
            let u = account::authenticate(&t.db, &t.limits.hash, "alice", PW).await;
            assert!(matches!(u, Ok(Some(_))));
            assert!(start.elapsed() < Duration::from_secs(3));
        }
    };
    tokio::join!(flood, native);
}

/// The entrance's host and the API's are one site to a browser, so `SameSite` cookies do go along
/// with requests a page of the other makes (doc 63 §3.12). Every write is held off by its
/// origin, and with the right one by the session's CSRF token.
#[tokio::test]
async fn requests_from_the_main_domain_are_refused() {
    let _e = Env::on();
    let t = setup().await;
    enrol(&t, "alice").await;
    let u = t.db.get_user_by_name("alice").await.unwrap().unwrap();
    t.db.insert_webctl_session("tok", &u, "b").await.unwrap();
    let cookie = format!("{}=tok", web::COOKIE);
    let csrf = web::csrf_for("tok");
    let writes = [
        "/web/api/login",
        "/web/api/logout",
        "/web/api/totp/bind",
        "/web/api/totp/confirm",
        "/web/api/connect",
    ];
    let v = json!({"username": "alice", "password": PW, "target": "1", "page_pk": ""});
    for from in [
        "https://example.test",
        "https://example.test:41121",
        "https://rd.example.test:41120",
        "https://rd.example.test:41121",
        "https://control.example.test:41120",
        "https://control.example.test",
        "",
    ] {
        let mut hs = vec![
            ("cookie", cookie.as_str()),
            ("x-qrd-csrf", csrf.as_str()),
            ("sec-fetch-site", "same-site"),
        ];
        if !from.is_empty() {
            hs.push(("origin", from));
        }
        for uri in writes {
            let (s, h, b) = send(&t.app, "POST", uri, Some(&v), IP, &hs).await;
            let got = (s, b["error"].as_str());
            assert_eq!(got, (StatusCode::FORBIDDEN, Some("origin")), "{from} {uri}");
            assert!(h.get("access-control-allow-origin").is_none());
        }
        // The WebSocket is a GET, and the handler's own check.
        let (s, _, b) = send(&t.app, "GET", "/web/ws", None, IP, &hs).await;
        let got = (s, b["error"].as_str());
        assert_eq!(got, (StatusCode::FORBIDDEN, Some("origin")), "{from} ws");
    }
    // What a session does also needs the token.
    let hs = [("cookie", cookie.as_str()), ("origin", ORIGIN)];
    for uri in ["/web/api/logout", "/web/api/connect"] {
        let (s, _, b) = send(&t.app, "POST", uri, Some(&v), IP, &hs).await;
        let got = (s, b["error"].as_str());
        assert_eq!(got, (StatusCode::FORBIDDEN, Some("csrf")), "{uri}");
    }
    // A page of the other host may cause a read, but is not allowed the answer.
    let from = ("origin", "https://rd.example.test:41120");
    let hs = [("cookie", cookie.as_str()), from];
    let (s, h, _) = send(&t.app, "GET", "/web/api/me", None, IP, &hs).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("access-control-allow-origin").is_none());

    // Each side takes its own cookie only, whatever is in the other's.
    let boss = user(&t, "boss").await;
    assert!(t
        .db
        .insert_web_session("adm", &boss, "web", None)
        .await
        .unwrap());
    for (app, uri, name, token) in [
        (&t.app, "/web/api/me", admin::COOKIE, "tok"),
        (&t.app, "/web/api/me", web::COOKIE, "adm"),
        (&t.console, "/admin/api/overview", web::COOKIE, "adm"),
        (&t.console, "/admin/api/overview", admin::COOKIE, "tok"),
    ] {
        let c = format!("{name}={token}");
        let (s, _, _) = send(app, "GET", uri, None, IP, &[("cookie", &c)]).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{uri} {name}={token}");
    }
    // And the console refuses writes from the entrance's page.
    let hs = [("origin", ORIGIN), ("host", "rd.example.test:41120")];
    let v = json!({"username": "boss", "password": PW});
    let (s, _, _) = send(&t.console, "POST", "/admin/api/login", Some(&v), IP, &hs).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// ------------------------------------------------------------------ console

/// A link the console issues is not in the operation log or the alarms and is told to the account;
/// the operator's wrong codes count together with those of the browser entrance.
#[tokio::test]
async fn console_issues_a_bind_code() {
    let _e = Env::on();
    let t = setup().await;
    give_channel(&t).await;
    let (key, rec) = enrol(&t, "boss").await;
    let (_, h, b) = console_post(&t.console, "login", "boss", json!({ "recovery": rec[0] })).await;
    let (cookie, csrf) = (cookie_of(&h), b["csrf"].as_str().unwrap().to_owned());
    let act = |code: &str| {
        let v = json!({"action": "user_totp_link", "name": "alice", "password": PW,
            "totp_code": code});
        let (app, cookie, csrf) = (t.console.clone(), cookie.clone(), csrf.clone());
        async move {
            let hs = [
                ("origin", "https://console.example.test"),
                ("host", "console.example.test"),
                ("cookie", cookie.as_str()),
                ("x-qrd-csrf", csrf.as_str()),
            ];
            send(&app, "POST", "/admin/api/action", Some(&v), IP, &hs)
                .await
                .2
        }
    };
    let bind = act(&code(&key, 0)).await["bind_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let g = user(&t, "alice").await.guid;
    totp::begin_bind(&t.db, &g, "alice", &bind, qrd::now_secs())
        .await
        .unwrap();
    eventually(
        &t.db,
        "select count(*) from audit_alarm where typ = 2004 and info like '%user_totp_link%'",
        1,
    )
    .await;
    for sql in [
        format!("select count(*) from audit_alarm where info like '%{bind}%'"),
        format!("select count(*) from qrd_admin_oplog where target || result || coalesce(after, '') like '%{bind}%'"),
    ] {
        assert_eq!(count(&t.db, &sql).await, 0);
    }
    // The account hears of it, without the code.
    let told = "select count(*) from audit_alarm where typ = 2024 and info like '%alice%'";
    eventually(&t.db, told, 1).await;
    eventually_pushed(&t, "bindcode|").await;
    assert_eq!(pushed(&t, "bindcode|").await, 1);
    // A used one and a wrong one: the operator and the admins hear of them, and where it was.
    for c in [code(&key, 0), wrong_code(&key)] {
        assert_eq!(act(&c).await["error"], "wrong_code");
    }
    let failed = "select count(*) from audit_alarm where typ = 2007 and info like '%\"at\":\"console\"%' and info like '%boss%'";
    eventually(&t.db, failed, 2).await;
    assert_eq!(pushed(&t, "console|wrong_code|boss").await, 1);
    for _ in 2..crate::ratelimit::TOTP_MAX_FAILS {
        act(&wrong_code(&key)).await;
    }
    assert_eq!(act(&code(&key, 1)).await["error"], "recovery_only");
    let (_, _, b) = sign_in(&t, "boss", &code(&key, 1)).await;
    assert_eq!(b["error"], "recovery_only");
    // Notifications of an account: what is in effect, also where nothing was saved.
    let notify = || async {
        let hs = [("cookie", cookie.as_str())];
        let uri = "/admin/api/user/alice";
        send(&t.console, "GET", uri, None, IP, &hs).await.2["notify"].clone()
    };
    assert_eq!(
        notify().await,
        json!({"on_alarm": true, "on_auth": true, "on_close": false, "on_file": false})
    );
    t.db.with_conn(|mut c| async move {
        sqlx::query("update user set notify = ? where name = 'alice'")
            .bind(r#"{"on_auth":false,"on_close":true}"#)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(
        notify().await,
        json!({"on_alarm": true, "on_auth": false, "on_close": true, "on_file": false})
    );
}

/// Made an admin on the server's command line, an account loses the authenticator, codes and
/// sessions it had as an ordinary one, except one an admin with an authenticator turned on.
#[tokio::test]
async fn admin_changes_do_not_carry_a_binding_over() {
    let _e = Env::on();
    let t = setup().await;
    let g = user(&t, "alice").await.guid;
    let left = || {
        count(
            &t.db,
            "select (select count(*) from qrd_totp) + (select count(*) from qrd_totp_recovery)
                  + (select count(*) from qrd_totp_bind) + (select count(*) from qrd_totp_next)
                  + (select count(*) from user_token where kind = 'webctl')",
        )
    };
    let (key, _) = enrol(&t, "alice").await;
    assert_eq!(sign_in(&t, "alice", &code(&key, 0)).await.0, StatusCode::OK);
    assert_eq!(left().await, 12);
    assert!(t.db.set_user_admin(&g, true).await.unwrap());
    assert_eq!(left().await, 0);
    assert!(!t.db.set_user_admin(&g, false).await.unwrap());
    // It is in the database, so another process sees it too; housekeeping keeps it while it counts.
    let other = Database::open(t.path.to_str().unwrap(), OpenMode::Existing)
        .await
        .unwrap();
    let now = qrd::now_secs();
    let end = now + totp::DEMOTED_SECS;
    totp::purge(&other, end - 60).await.unwrap();
    assert!(totp::is_strict(&other, &g, end - 60).await.unwrap());
    totp::purge(&other, end + 60).await.unwrap();
    let kept = "select count(*) from qrd_admin_demoted";
    assert_eq!(count(&t.db, kept).await, 0);
    // A code issued before the account became an admin, and a binding begun, are dead as well.
    let bind = totp::issue_bind_code(&t.db, &g, now).await.unwrap();
    totp::begin_bind(&t.db, &g, "alice", &bind, now)
        .await
        .unwrap();
    assert!(t.db.set_user_admin(&g, true).await.unwrap());
    assert_eq!(left().await, 0);
    assert!(matches!(
        totp::begin_bind(&t.db, &g, "alice", &bind, now).await,
        Err(TotpError::BadBindCode)
    ));
    // "Make admin" again on an admin changes nothing.
    enrol(&t, "alice").await;
    assert!(!t.db.set_user_admin(&g, true).await.unwrap());
    assert_eq!(left().await, 11);
}

// ------------------------------------------------------------------ console sign-in (doc 70 §7)

/// Signs in to the console with `more` besides the password. (status, error, cookie)
async fn console_in(t: &T, name: &str, more: Value) -> (StatusCode, String, Option<String>) {
    let (s, h, b) = console_post(&t.console, "login", name, more).await;
    let c = h.contains_key("set-cookie").then(|| cookie_of(&h));
    (s, b["error"].as_str().unwrap_or("").to_owned(), c)
}

async fn console_post(
    app: &Router,
    what: &str,
    name: &str,
    more: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut v = json!({"username": name, "password": PW});
    if let (Some(v), Some(m)) = (v.as_object_mut(), more.as_object()) {
        v.extend(m.clone());
    }
    let uri = format!("/admin/api/{what}");
    let hs = [
        ("origin", "https://console.example.test"),
        ("host", "console.example.test"),
    ];
    send(app, "POST", &uri, Some(&v), IP, &hs).await
}

async fn console_me(t: &T, cookie: &str) -> StatusCode {
    let hs = [("cookie", cookie)];
    send(&t.console, "GET", "/admin/api/me", None, IP, &hs)
        .await
        .0
}

fn no(code: StatusCode, e: &str) -> (StatusCode, String, Option<String>) {
    (code, e.to_owned(), None)
}

#[tokio::test]
async fn the_console_takes_a_code() {
    let _e = Env::on();
    let t = setup().await;
    let refused = |e: &str| no(StatusCode::UNAUTHORIZED, e);
    // Not bound: as before, and a code that nobody asked for does no harm.
    let (s, _, old) = console_in(&t, "boss", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = console_in(&t, "boss", json!({"code": "123456"})).await;
    assert_eq!(s, StatusCode::OK);
    let (key, rec) = enrol(&t, "boss").await;
    let old = old.unwrap();
    assert_eq!(console_me(&t, &old).await, StatusCode::UNAUTHORIZED);
    // The password alone, or with empty fields.
    assert_eq!(
        console_in(&t, "boss", json!({})).await,
        refused("totp_required")
    );
    let v = json!({"code": " ", "recovery": ""});
    assert_eq!(console_in(&t, "boss", v).await, refused("totp_required"));
    let v = json!({"code": wrong_code(&key)});
    assert_eq!(console_in(&t, "boss", v).await, refused("wrong_code"));
    // One of the entrance's cannot be used here again; of two at a time one gets in.
    let c = code(&key, 0);
    assert_eq!(sign_in(&t, "boss", &c).await.0, StatusCode::OK);
    let v = json!({ "code": c });
    assert_eq!(console_in(&t, "boss", v).await, refused("wrong_code"));
    let v = json!({"code": code(&key, 1)});
    let two = join_all([console_in(&t, "boss", v.clone()), console_in(&t, "boss", v)]).await;
    let won: Vec<_> = two.iter().filter(|x| x.0 == StatusCode::OK).collect();
    assert_eq!(won.len(), 1, "{two:?}");
    let cookie = won[0].2.clone().unwrap();
    assert_eq!(console_me(&t, &cookie).await, StatusCode::OK);
    // A recovery code, once.
    let v = json!({ "recovery": rec[0] });
    assert_eq!(console_in(&t, "boss", v.clone()).await.0, StatusCode::OK);
    assert_eq!(console_in(&t, "boss", v).await, refused("wrong_code"));
    let how = |typ: i64, k: &str, v: &str| {
        format!(
            "select count(*) from audit_alarm where typ = {typ} and info like '%\"{k}\":\"{v}\"%'"
        )
    };
    eventually(&t.db, &how(2002, "method", "password"), 2).await;
    eventually(&t.db, &how(2002, "method", "code"), 1).await;
    eventually(&t.db, &how(2002, "method", "recovery"), 1).await;
    eventually(&t.db, &how(2003, "reason", "wrong_code"), 3).await;
    eventually(&t.db, &how(2003, "reason", "wrong_recovery"), 1).await;
    // The limit is the entrance's: used up there, no code is looked at here.
    let g = user(&t, "boss").await.guid;
    let made = totp::status(&t.db, &g).await.unwrap().created_at;
    let k = format!("{}|{made}", base64::encode(&g));
    while t.limits.totp.begin(&k) {}
    totp::use_recovery(&t.db, &g, &rec[1], 1).await.unwrap();
    let v = json!({"code": code(&key, 2)});
    assert_eq!(console_in(&t, "boss", v).await, refused("recovery_only"));
    let v = json!({ "recovery": rec[2] });
    assert_eq!(console_in(&t, "boss", v).await.0, StatusCode::OK);
    // Without the key file only recovery codes help.
    totp::reset(&t.db, &g).await.unwrap();
    assert_eq!(console_me(&t, &cookie).await, StatusCode::UNAUTHORIZED);
    let (key, rec) = enrol(&t, "boss").await;
    let other = tempfile::tempdir().unwrap();
    std::env::set_var("QRD_SECRET_KEY", other.path().join("secret.key"));
    let v = json!({"code": code(&key, 0)});
    assert_eq!(
        console_in(&t, "boss", v).await,
        no(StatusCode::INTERNAL_SERVER_ERROR, "totp_unreadable")
    );
    let v = json!({ "recovery": rec[0] });
    assert_eq!(console_in(&t, "boss", v).await.0, StatusCode::OK);
    // No admin any more, or disabled.
    t.db.insert_user("root", "h", true).await.unwrap();
    t.db.set_user_admin(&g, false).await.unwrap();
    let v = json!({ "recovery": rec[1] });
    assert_eq!(
        console_in(&t, "boss", v.clone()).await,
        no(StatusCode::FORBIDDEN, "not_admin")
    );
    t.db.set_user_status("boss", 0).await.unwrap();
    assert_eq!(
        console_in(&t, "boss", v).await,
        refused("wrong_credentials")
    );
}

/// The password does not clear the failure counter, only a complete sign-in does.
#[tokio::test]
async fn wrong_codes_lock_the_console_sign_in() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "boss").await;
    let mut n = 0;
    loop {
        let v = json!({"code": wrong_code(&key)});
        let (_, e, _) = console_in(&t, "boss", v).await;
        console_in(&t, "boss", json!({})).await;
        if e == "locked" {
            break;
        }
        assert_eq!(e, "wrong_code");
        n += 1;
        assert!(n < crate::ratelimit::TOTP_MAX_FAILS);
    }
}

/// What changes between the checks and the session counts.
#[tokio::test]
async fn a_console_session_needs_what_is_needed_now() {
    let _e = Env::on();
    let t = setup().await;
    let u = user(&t, "boss").await;
    let put = |u: User, v: Option<i64>| {
        let db = t.db.clone();
        async move {
            let token = account::generate_token();
            db.insert_web_session(&token, &u, "web", v).await.unwrap()
        }
    };
    assert!(put(u.clone(), None).await);
    // Turned on, or bound anew, meanwhile.
    enrol(&t, "boss").await;
    let first = totp::status(&t.db, &u.guid).await.unwrap().created_at;
    assert!(!put(u.clone(), None).await);
    assert!(put(u.clone(), Some(first)).await);
    totp::reset(&t.db, &u.guid).await.unwrap();
    enrol(&t, "boss").await;
    assert!(!put(u.clone(), Some(first)).await);
    totp::reset(&t.db, &u.guid).await.unwrap();
    assert!(put(u.clone(), Some(first)).await, "off by now");
    // The primary's mark arrives.
    let mark = "insert into qrd_totp_mark select guid, 1 from user";
    sqlx::query(mark)
        .execute(t.db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
    assert!(!put(u.clone(), None).await && !put(u.clone(), Some(first)).await);
    totp::reset(&t.db, &u.guid).await.unwrap();
    // Password, status, admin flag.
    t.db.set_user_password(&u.guid, "other").await.unwrap();
    assert!(!put(u.clone(), None).await);
    t.db.set_user_password(&u.guid, &u.password).await.unwrap();
    t.db.set_user_status("boss", 0).await.unwrap();
    assert!(!put(u.clone(), None).await);
    t.db.set_user_status("boss", 1).await.unwrap();
    t.db.set_user_admin(&u.guid, false).await.unwrap();
    assert!(!put(u, None).await);
}

#[tokio::test]
async fn an_authenticator_is_bound_on_the_console() {
    let _e = Env::on();
    let t = setup().await;
    let (_, _, cookie) = console_in(&t, "boss", json!({})).await;
    let cookie = cookie.unwrap();
    let now = qrd::now_secs();
    let (boss, alice) = (user(&t, "boss").await, user(&t, "alice").await);
    let bind = |name: &'static str, code: String| {
        let app = t.console.clone();
        async move {
            let v = json!({ "bind_code": code });
            let (s, _, b) = console_post(&app, "totp/bind", name, v).await;
            (s, b)
        }
    };
    let err = |r: (StatusCode, Value)| (r.0, r.1["error"].as_str().unwrap_or("").to_owned());
    // Not for others, whatever code they have.
    let c = totp::issue_bind_code(&t.db, &alice.guid, now)
        .await
        .unwrap();
    assert_eq!(
        err(bind("alice", c.clone()).await),
        (StatusCode::FORBIDDEN, "not_admin".to_owned())
    );
    let bad = (StatusCode::UNAUTHORIZED, "wrong_bind_code".to_owned());
    assert_eq!(err(bind("boss", c).await), bad);
    let old = now - totp::BIND_TTL_SECS - 1;
    let c = totp::issue_bind_code(&t.db, &boss.guid, old).await.unwrap();
    assert_eq!(err(bind("boss", c).await), bad, "expired");
    let c = totp::issue_bind_code(&t.db, &boss.guid, now).await.unwrap();
    let (s, b) = bind("boss", c.clone()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["qr"]["size"].as_u64().unwrap() > 20);
    assert_eq!(console_me(&t, &cookie).await, StatusCode::OK, "not yet");
    let key = unbase32(b["secret"].as_str().unwrap());
    let confirm = |code: String| {
        let (app, c) = (t.console.clone(), c.clone());
        async move {
            let v = json!({"bind_code": c, "code": code});
            let (s, _, b) = console_post(&app, "totp/confirm", "boss", v).await;
            (s, b)
        }
    };
    let r = err(confirm(wrong_code(&key)).await);
    assert_eq!(r, (StatusCode::UNAUTHORIZED, "wrong_code".to_owned()));
    let (s, b) = confirm(code(&key, 0)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        b["recovery"].as_array().unwrap().len(),
        totp::RECOVERY_CODES
    );
    // The session opened with the password alone is over, and this gave none.
    assert_eq!(console_me(&t, &cookie).await, StatusCode::UNAUTHORIZED);
    let (_, e, _) = console_in(&t, "boss", json!({})).await;
    assert_eq!(e, "totp_required");
    let v = json!({"code": code(&key, 1)});
    assert_eq!(console_in(&t, "boss", v).await.0, StatusCode::OK);
    eventually(
        &t.db,
        "select count(*) from audit_alarm where typ = 2009",
        1,
    )
    .await;
    // Somebody with the password tries to bind another one, or to confirm one never begun.
    let (s, _) = confirm(code(&key, 1)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    totp::reset(&t.db, &boss.guid).await.unwrap();
    confirm(code(&key, 1)).await;
    for reason in ["totp_already_enabled", "totp_not_started"] {
        let sql = format!(
            "select count(*) from audit_alarm where typ = 2003 and info like '%\"{reason}\"%'"
        );
        eventually(&t.db, Box::leak(sql.into_boxed_str()), 1).await;
    }
}

/// A session opened with the password alone ends as soon as that is no longer enough, however that
/// came about; one opened with a code does not.
#[tokio::test]
async fn a_password_only_session_ends_when_a_code_is_needed() {
    let _e = Env::on();
    let t = setup().await;
    let run = |sql: &'static str| {
        let db = t.db.clone();
        async move {
            let mut c = db.conn().await.unwrap();
            sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
        }
    };
    let plain = console_in(&t, "boss", json!({})).await.2.unwrap();
    assert_eq!(console_me(&t, &plain).await, StatusCode::OK);
    // The mark arrives from the primary.
    run("insert into qrd_totp_mark select guid, 1 from user where name = 'boss'").await;
    assert_eq!(console_me(&t, &plain).await, StatusCode::UNAUTHORIZED);
    run("delete from qrd_totp_mark").await;
    assert_eq!(console_me(&t, &plain).await, StatusCode::OK);
    // Turned on by a version that left console sessions alone, with and without a mark.
    let on = "insert into qrd_totp(user_guid, secret, state, created_at)
              select guid, x'00', 'on', 1 from user where name = 'boss'";
    run(on).await;
    assert_eq!(console_me(&t, &plain).await, StatusCode::UNAUTHORIZED);
    run("insert into qrd_totp_mark select guid, 1 from user where name = 'boss'").await;
    assert_eq!(console_me(&t, &plain).await, StatusCode::UNAUTHORIZED);
    totp::reset(&t.db, &user(&t, "boss").await.guid)
        .await
        .unwrap();
    // With a code: stays, whether or not there is a mark.
    let (key, _) = enrol(&t, "boss").await;
    let v = json!({"code": code(&key, 0)});
    let full = console_in(&t, "boss", v).await.2.unwrap();
    run("delete from qrd_totp_mark").await;
    assert_eq!(console_me(&t, &full).await, StatusCode::OK);
    run("insert into qrd_totp_mark select guid, 1 from user where name = 'boss'").await;
    assert_eq!(console_me(&t, &full).await, StatusCode::OK);
}

/// Four changes on the console could yield an admin without a second step: an admin who has one
/// gives a code for them.
#[tokio::test]
async fn changes_around_the_second_step_take_a_code() {
    let _e = Env::on();
    let t = setup().await;
    let h = account::hash_password(PW).unwrap();
    for name in ["carol", "dave"] {
        let g = t.db.insert_user(name, &h, true).await.unwrap();
        crate::totp_policy::from_before_for_test(&t.db, &g).await;
    }
    let (key, rec) = enrol(&t, "boss").await;
    let sign = |v: Value, name: &'static str| {
        let app = t.console.clone();
        async move {
            let (_, h, b) = console_post(&app, "login", name, v).await;
            (cookie_of(&h), b["csrf"].as_str().unwrap().to_owned())
        }
    };
    let boss = sign(json!({ "recovery": rec[0] }), "boss").await;
    let carol = sign(json!({}), "carol").await;
    let act = |who: &(String, String), mut v: Value, code: &str| {
        let (app, who) = (t.console.clone(), who.clone());
        v["password"] = json!(PW);
        v["confirm"] = v["name"].clone();
        v["totp_code"] = json!(code);
        async move {
            let hs = [
                ("origin", "https://console.example.test"),
                ("host", "console.example.test"),
                ("cookie", who.0.as_str()),
                ("x-qrd-csrf", who.1.as_str()),
            ];
            let (s, _, b) = send(&app, "POST", "/admin/api/action", Some(&v), IP, &hs).await;
            (s, b["error"].as_str().unwrap_or("").to_owned())
        }
    };
    let ok = (StatusCode::OK, String::new());
    let asks = (StatusCode::FORBIDDEN, "totp_code_required".to_owned());
    let wrong = (StatusCode::FORBIDDEN, "wrong_code".to_owned());
    t.db.set_user_status("carol", 1).await.unwrap();
    let pw =
        |n: &str| json!({"action": "user_passwd", "name": n, "new_password": "another long one"});
    let on = |n: &str| json!({"action": "user_enable", "name": n});
    let admin = |n: &str| json!({"action": "user_admin", "name": n, "on": true});
    t.db.set_user_status("dave", 0).await.unwrap();
    for v in [pw("carol"), on("dave"), admin("alice")] {
        assert_eq!(act(&boss, v.clone(), "").await, asks, "{v}");
        assert_eq!(act(&boss, v, &wrong_code(&key)).await, wrong);
    }
    assert!(!user(&t, "alice").await.is_admin);
    assert_eq!(user(&t, "dave").await.status, 0);
    assert_eq!(user(&t, "carol").await.password, h, "unchanged");
    // Not for other accounts, nor to stop somebody.
    assert_eq!(act(&boss, pw("alice"), "").await, ok);
    t.db.set_user_status("alice", 0).await.unwrap();
    assert_eq!(act(&boss, on("alice"), "").await, ok);
    let off = json!({"action": "user_disable", "name": "carol"});
    let c = code(&key, 0);
    assert_eq!(act(&boss, on("dave"), &c).await, ok);
    assert_eq!(act(&boss, admin("alice"), &c).await, wrong, "used");
    // Somebody who has no second step is asked for none.
    assert_eq!(act(&carol, admin("alice"), "").await, ok);
    assert_eq!(act(&boss, off, "").await, ok);
    // One's own password too.
    assert_eq!(act(&boss, pw("boss"), "").await, asks);
    assert_eq!(act(&boss, pw("boss"), &code(&key, 1)).await, ok);
}

/// Doc 70 §7: on the backup server, an account that has two-step verification on the primary
/// binds here first.
#[tokio::test]
async fn a_backup_server_does_not_open_with_the_password_alone() {
    let _e = Env::on();
    let t = setup().await;
    let run = |sql: &'static str| {
        let db = t.db.clone();
        async move {
            let mut c = db.conn().await.unwrap();
            sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
        }
    };
    run("insert or replace into qrd_cluster_meta(k, v) values('origin', 'B')").await;
    run("insert into qrd_totp_mark select guid, 1 from user where name = 'boss'").await;
    crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
    let here = no(StatusCode::FORBIDDEN, "totp_bind_here");
    assert_eq!(console_in(&t, "boss", json!({})).await, here);
    let v = json!({"code": "123456"});
    assert_eq!(console_in(&t, "boss", v).await, here);
    let (key, _) = enrol(&t, "boss").await;
    let (_, e, _) = console_in(&t, "boss", json!({})).await;
    assert_eq!(e, "totp_required");
    let v = json!({"code": code(&key, 0)});
    assert_eq!(console_in(&t, "boss", v).await.0, StatusCode::OK);
    // Reset here: the mark is still there.
    let g = user(&t, "boss").await.guid;
    totp::reset(&t.db, &g).await.unwrap();
    assert_eq!(console_in(&t, "boss", json!({})).await, here);
    crate::cluster::set_test_role(None);
    // It takes over: the browser entrance opens here, and says the same.
    let v = json!({"username": "boss", "password": PW});
    let (s, h, b) = post(&t, "/web/api/login", v).await;
    assert_eq!((s, b["error"].as_str()), (here.0, Some("totp_bind_here")));
    assert!(h.get("set-cookie").is_none());
}

#[tokio::test]
async fn a_sign_in_without_its_code_is_reported_once() {
    let _e = Env::on();
    let t = setup().await;
    let mut st = AdminState::new(
        t.qrd.clone(),
        "missing-cert.pem".into(),
        "missing-key.pem".into(),
        21116,
    );
    // Far more than the sign-ins take, however slow the machine: only `later` gets there.
    let wait = Duration::from_secs(600);
    st.code_wait = wait;
    let later = || async {
        // Lets the timers start first, and then finish what they do.
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(wait + Duration::from_secs(1)).await;
        tokio::time::resume();
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let app = admin::router(st);
    let (_, rec) = enrol(&t, "boss").await;
    let missing =
        "select count(*) from audit_alarm where typ = 2003 and info like '%code_missing%'";
    // Completed in time.
    console_post(&app, "login", "boss", json!({})).await;
    let v = json!({ "recovery": rec[0] });
    let (s, _, _) = console_post(&app, "login", "boss", v).await;
    assert_eq!(s, StatusCode::OK);
    later().await;
    assert_eq!(count(&t.db, missing).await, 0);
    for _ in 0..3 {
        console_post(&app, "login", "boss", json!({})).await;
    }
    assert_eq!(count(&t.db, missing).await, 0, "not before the time is up");
    later().await;
    eventually(&t.db, missing, 1).await;
    console_post(&app, "login", "boss", json!({})).await;
    later().await;
    assert_eq!(count(&t.db, missing).await, 1);
}

// ------------------------------------------------------------------ nothing leaks

/// Keeps every log line of the process, for the tests below.
struct Capture;
static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
static LOGGER: Once = Once::new();

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        if r.target().starts_with("qrdeskserver") || r.target().starts_with("sqlx") {
            LINES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("{} {}", r.target(), r.args()));
        }
    }
    fn flush(&self) {}
}

fn keep_the_log() {
    LOGGER.call_once(|| {
        log::set_logger(&Capture).expect("another test installed a logger");
        log::set_max_level(log::LevelFilter::Trace);
    });
}

/// None of the strings `long` and codes `codes` is in a log line, in the database file or its
/// write-ahead log, nor `long` in the answers of refused requests. Returns the log lines.
fn nothing_leaked(t: &T, long: &[String], codes: &[String], refused: &[Value]) -> Vec<String> {
    let lines = LINES.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let refused = serde_json::to_string(refused).unwrap();
    for x in long {
        assert!(!lines.iter().any(|l| l.contains(x.as_str())), "in a log");
        assert!(!refused.contains(x.as_str()), "in an error answer");
    }
    // Six digits also turn up by chance inside longer numbers of other tests'
    // lines: look for them as a word, in the lines of this feature.
    let ours = |l: &&String| {
        [
            "::web",
            "::admin",
            "::totp",
            "::database",
            "::secret",
            "::qrd ",
        ]
        .iter()
        .any(|m| l.contains(m))
    };
    for l in lines.iter().filter(ours) {
        let words: Vec<&str> = l.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        assert!(!codes.iter().any(|c| words.contains(&c.as_str())), "{l}");
    }
    for ext in ["", "-wal"] {
        let p = format!("{}{ext}", t.path.display());
        let raw = std::fs::read(p).unwrap_or_default();
        for x in long {
            assert!(
                !raw.windows(x.len()).any(|w| w == x.as_bytes()),
                "in the database file"
            );
        }
    }
    lines
}

/// The same for the console: binding, signing in, and the code that confirms an action.
#[tokio::test]
async fn console_secrets_stay_out_of_logs() {
    let _e = Env::on();
    keep_the_log();
    let t = setup().await;
    let g = user(&t, "boss").await.guid;
    let bind = totp::issue_bind_code(&t.db, &g, qrd::now_secs())
        .await
        .unwrap();
    let post = |what: &'static str, v: Value| {
        let app = t.console.clone();
        async move { console_post(&app, what, "boss", v).await }
    };
    let mut refused = Vec::new();
    let bogus = "AAAA-BBBB-CCCC-EEEE";
    refused.push(post("totp/bind", json!({ "bind_code": bogus })).await.2);
    let (_, _, b) = post("totp/bind", json!({ "bind_code": bind })).await;
    let secret = b["secret"].as_str().unwrap().to_owned();
    let key = unbase32(&secret);
    let bad = wrong_code(&key);
    let v = json!({"bind_code": bind, "code": bad});
    refused.push(post("totp/confirm", v).await.2);
    let v = json!({"bind_code": bind, "code": code(&key, 0)});
    let (_, _, b) = post("totp/confirm", v.clone()).await;
    let rec: Vec<String> = serde_json::from_value(b["recovery"].clone()).unwrap();
    refused.push(post("totp/confirm", v).await.2);
    for v in [
        json!({}),
        json!({ "code": bad }),
        json!({ "recovery": bogus }),
    ] {
        refused.push(post("login", v).await.2);
    }
    let (_, h, b) = post("login", json!({ "recovery": rec[1] })).await;
    let cookie = cookie_of(&h);
    let csrf = b["csrf"].as_str().unwrap().to_owned();
    for (c, status) in [
        (bad.clone(), StatusCode::FORBIDDEN),
        (code(&key, 1), StatusCode::OK),
    ] {
        let v = json!({"action": "user_admin", "name": "alice", "on": true, "confirm": "alice",
            "password": PW, "totp_code": c});
        let hs = [
            ("origin", "https://console.example.test"),
            ("host", "console.example.test"),
            ("cookie", cookie.as_str()),
            ("x-qrd-csrf", csrf.as_str()),
        ];
        let (s, _, b) = send(&t.console, "POST", "/admin/api/action", Some(&v), IP, &hs).await;
        assert_eq!(s, status, "{b}");
        refused.push(b);
    }
    // The alarms are written in the background.
    eventually(
        &t.db,
        "select count(*) from audit_alarm where typ = 2007",
        1,
    )
    .await;
    let mut long = vec![
        secret,
        key.iter().map(|b| format!("{b:02x}")).collect(),
        bind.clone(),
        bind.replace('-', ""),
        cookie.split_once('=').unwrap().1.to_owned(),
        csrf,
        PW.to_owned(),
        bogus.to_owned(),
    ];
    long.extend(rec.iter().flat_map(|r| [r.clone(), r.replace('-', "")]));
    let codes = [bad, code(&key, 0), code(&key, 1)];
    let lines = nothing_leaked(&t, &long, &codes, &refused);
    // The filter sees the lines it is for.
    assert!(lines
        .iter()
        .any(|l| l.contains("::admin") && l.contains("console login ok: boss")));
}

#[tokio::test]
async fn secrets_stay_out_of_logs() {
    let _e = Env::on();
    keep_the_log();
    let t = setup().await;
    let u = user(&t, "alice").await;
    let bind = totp::issue_bind_code(&t.db, &u.guid, qrd::now_secs())
        .await
        .unwrap();
    let who = json!({"username": "alice", "password": PW, "bind_code": bind});
    let (_, _, b) = post(&t, "/web/api/totp/bind", who.clone()).await;
    let secret = b["secret"].as_str().unwrap().to_owned();
    let key = unbase32(&secret);
    let mut codes = vec![wrong_code(&key), code(&key, 0), code(&key, 1)];
    let mut answers = vec![b];
    for c in &codes[..2] {
        let mut v = who.clone();
        v["code"] = json!(c);
        answers.push(post(&t, "/web/api/totp/confirm", v).await.2);
    }
    let rec: Vec<String> = serde_json::from_value(answers[2]["recovery"].clone()).unwrap();
    answers.clear();
    // Success, replay, a bad recovery code, a good one, a used bind code.
    let (_, h, b) = sign_in(&t, "alice", &codes[2]).await;
    let session = cookie_of(&h).split_once('=').unwrap().1.to_owned();
    let csrf = b["csrf"].as_str().unwrap().to_owned();
    answers.push(sign_in(&t, "alice", &codes[2]).await.2);
    for r in ["AAAA-BBBB-CCCC-DDDD", rec[1].as_str()] {
        let v = json!({"username": "alice", "password": PW, "recovery": r});
        let b = post(&t, "/web/api/login", v).await.2;
        if b["ok"] != true {
            answers.push(b);
        }
    }
    answers.push(post(&t, "/web/api/totp/bind", who).await.2);
    // An unreadable secret is logged as such.
    std::env::set_var("QRD_SECRET_KEY", t._dir.path().join("gone.key"));
    answers.push(sign_in(&t, "alice", &code(&key, 1)).await.2);
    eventually(
        &t.db,
        "select count(*) from audit_alarm where typ = 2006",
        2,
    )
    .await;

    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let mut long = vec![
        secret,
        hex,
        bind.clone(),
        bind.replace('-', ""),
        session,
        csrf,
        PW.to_owned(),
        "AAAA-BBBB-CCCC-DDDD".to_owned(),
    ];
    long.extend(rec.iter().flat_map(|r| [r.clone(), r.replace('-', "")]));
    codes.push(code(&key, 0));
    let lines = nothing_leaked(&t, &long, &codes, &answers);
    assert!(lines
        .iter()
        .any(|l| l.contains("browser sign-in ok: alice")));
    assert!(lines
        .iter()
        .any(|l| l.contains("two-step verification: cannot read")));
}

/// Doc 66 §4: from a limited address neither the password nor a second step is looked at.
#[tokio::test]
async fn a_limited_source_cannot_sign_in() {
    use crate::templimit::{self as limit, Target};
    let _e = Env::on();
    let _l = limit::TEST.lock().await;
    let t = setup().await;
    let now = qrd::now_secs();
    let net = Target::Source(limit::parse_source("192.0.2.236").unwrap());
    let b = json!({"username": "alice", "password": PW, "code": "000000"});
    let paths = ["login", "totp/bind", "totp/confirm"].map(|p| format!("/web/api/{p}"));
    for (ip, end, refused) in [
        ("192.0.2.236", now + 60, true),
        ("::ffff:192.0.2.236", now + 60, true),
        ("192.0.2.237", now + 60, false),
        ("192.0.2.236", now - 1, false),
    ] {
        limit::set(&t.db, &net, "r", "b", now, end).await.unwrap();
        for p in &paths {
            let h = [("origin", ORIGIN)];
            let (s, _, v) = send(&t.app, "POST", p, Some(&b), ip, &h).await;
            assert_ne!(s, StatusCode::NOT_FOUND, "{p}");
            assert_eq!(v["error"] == "not_allowed", refused, "{ip} {p}: {s} {v}");
        }
    }
    limit::clear_for_test();
}

/// A page that connects again by itself does not keep the sign-in alive; somebody who asks does.
#[tokio::test]
async fn connecting_again_by_itself_is_no_sign_of_life() {
    let _e = Env::on();
    let t = setup().await;
    let _l = crate::templimit::TEST.lock().await;
    let hub = web::relay::Hub::new(
        crate::rendezvous_server::WebMatch::for_test(t.db.clone()),
        switches::web_limits(),
    );
    let app = web::router(WebState::new(t.qrd.clone()).with_hub(hub));
    enrol(&t, "boss").await;
    let u = user(&t, "boss").await;
    t.db.insert_webctl_session("tok", &u, "b").await.unwrap();
    let sql = |q: &'static str| {
        let db = t.db.clone();
        async move {
            let mut c = db.conn().await.unwrap();
            let r = sqlx::query(q).fetch_optional(c.deref_mut()).await.unwrap();
            r.map(|r| r.get::<i64, _>(0))
        }
    };
    let cookie = format!("{}=tok", web::COOKIE);
    let csrf = web::csrf_for("tok");
    let h = [
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-qrd-csrf", csrf.as_str()),
    ];
    let left = "select cast((julianday(expires_at) - julianday('now')) * 1440 as integer) from user_token where kind = 'webctl'";
    for (auto, minutes) in [
        (json!(true), 0..=5),
        (json!(false), 28..=30),
        (Value::Null, 28..=30),
    ] {
        sql("update user_token set expires_at = datetime('now', '+5 minutes') where kind = 'webctl'")
            .await;
        let mut b = json!({"target": "123456789", "page_pk": base64::encode([1u8; 32])});
        if !auto.is_null() {
            b["auto"] = auto.clone();
        }
        let (s, _, v) = send(&app, "POST", "/web/api/connect", Some(&b), IP, &h).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "signed in, no such device: {v}");
        // The WebSocket that follows leaves it as it is.
        let (s, _, _) = send(&app, "GET", "/web/ws", None, IP, &h).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let n = sql(left).await.unwrap();
        assert!(minutes.contains(&n), "auto {auto}: {n} minutes left");
    }
    // Once it is over, it is over.
    sql("update user_token set expires_at = datetime('now', '-1 minutes') where kind = 'webctl'")
        .await;
    let b = json!({"target": "1", "page_pk": base64::encode([1u8; 32]), "auto": true});
    let (s, _, _) = send(&app, "POST", "/web/api/connect", Some(&b), IP, &h).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// Connection requests are counted per account, whatever the sign-in.
#[tokio::test]
async fn connect_requests_are_limited_per_account() {
    let _e = Env::on();
    let t = setup().await;
    let limits = switches::WebLimits {
        connect_per_min: 2,
        ..switches::web_limits()
    };
    let hub = web::relay::Hub::new(
        crate::rendezvous_server::WebMatch::for_test(t.db.clone()),
        limits,
    );
    let app = web::router(WebState::new(t.qrd.clone()).with_hub(hub));
    let _l = crate::templimit::TEST.lock().await;
    for name in ["boss", "alice"] {
        enrol(&t, name).await;
        let u = user(&t, name).await;
        for i in 0..4 {
            let token = account::generate_token();
            t.db.insert_webctl_session(&token, &u, "test")
                .await
                .unwrap();
            let cookie = format!("{}={token}", web::COOKIE);
            let csrf = web::csrf_for(&token);
            let b = json!({"target": "123456789", "page_pk": base64::encode([1u8; 32])});
            let h = [
                ("origin", ORIGIN),
                ("cookie", cookie.as_str()),
                ("x-qrd-csrf", csrf.as_str()),
            ];
            let (s, _, v) = send(&app, "POST", "/web/api/connect", Some(&b), IP, &h).await;
            let want = if i < 2 {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(s, want, "{name} {i}: {v}");
            let (s, _, _) = send(&app, "POST", "/web/api/connect", Some(&b), IP, &h[..2]).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "no CSRF header");
            if i == 0 {
                use crate::templimit::{self as limit, Target};
                let now = qrd::now_secs();
                let net = Target::Source(limit::parse_source("192.0.2.235").unwrap());
                limit::set(&t.db, &net, "r", "b", now, now + 60)
                    .await
                    .unwrap();
                let at = "192.0.2.235";
                let (s, _, v) = send(&app, "POST", "/web/api/connect", Some(&b), at, &h).await;
                assert_eq!(
                    (s, &v["error"]),
                    (StatusCode::FORBIDDEN, &json!("not_allowed"))
                );
                let (s, _, v) = send(&app, "GET", "/web/ws", None, at, &h).await;
                assert_eq!(
                    (s, &v["error"]),
                    (StatusCode::FORBIDDEN, &json!("not_allowed"))
                );
                limit::clear_for_test();
            }
        }
    }
}

/// Doc 71 §6.7: what `connect` answers to a page that wants a file connection.
#[tokio::test]
async fn file_connections_are_refused_early() {
    let _e = Env::on();
    let t = setup().await;
    let _l = crate::templimit::TEST.lock().await;
    enrol(&t, "alice").await;
    let u = user(&t, "alice").await;
    t.db.insert_webctl_session("tok", &u, "b").await.unwrap();
    let mut c = t.db.conn().await.unwrap();
    sqlx::query("insert into peer(guid, id, uuid, pk, info, user) values(x'01', '123456789', x'01', x'01', '{}', ?)")
        .bind(&u.guid)
        .execute(c.deref_mut())
        .await
        .unwrap();
    drop(c);
    let cookie = format!("{}=tok", web::COOKIE);
    let csrf = web::csrf_for("tok");
    let h = [
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-qrd-csrf", csrf.as_str()),
    ];
    let app = |limits| {
        let matcher = crate::rendezvous_server::WebMatch::for_test(t.db.clone());
        let hub = web::relay::Hub::new(matcher, limits);
        web::router(WebState::new(t.qrd.clone()).with_hub(hub))
    };
    let ask = |app: Router, target: &'static str, kind: Value| async move {
        let b = json!({"target": target, "page_pk": base64::encode([1u8; 32]), "kind": kind});
        let (s, _, v) = send(&app, "POST", "/web/api/connect", Some(&b), IP, &h).await;
        (s.as_u16(), v["error"].as_str().unwrap_or("").to_owned())
    };
    let is = |s: u16, e: &str| (s, e.to_owned());
    let mine = "123456789";

    // Off, which is the default. The page is told so and shows nothing.
    assert!(!switches::web_files());
    let off = app(switches::web_limits());
    let me = send(&off, "GET", "/web/api/me", None, IP, &h).await.2;
    assert_eq!(me["files"], false);
    let r = ask(off.clone(), mine, json!("files")).await;
    assert_eq!(r, is(403, "files_off"));
    assert_eq!(ask(off, mine, Value::Null).await, is(200, ""));

    std::env::set_var("QRD_WEB_FILES", "Y");
    let limits = switches::web_limits();
    std::env::remove_var("QRD_WEB_FILES");
    assert_eq!((limits.files, limits.files_per_day), (4, 10 << 30));
    let on = app(switches::WebLimits {
        connect_per_min: 4,
        ..limits
    });
    let me = send(&on, "GET", "/web/api/me", None, IP, &h).await.2;
    assert_eq!(me["files"], true);
    for bad in [json!("Files"), json!("screen"), json!(true), json!("")] {
        assert_eq!(ask(on.clone(), mine, bad).await, is(400, "bad_request"));
    }
    let files = || json!("files");
    // No screen session, another account's device, one that does not exist.
    assert_eq!(ask(on.clone(), mine, files()).await, is(409, "no_session"));
    assert_eq!(ask(on.clone(), "987654321", files()).await.0, 404);
    // Too many of one kind leave the other alone.
    for want in [409, 409, 429, 429] {
        assert_eq!(ask(on.clone(), mine, files()).await.0, want);
    }
    for want in [200, 200, 200, 200, 429] {
        assert_eq!(ask(on.clone(), mine, Value::Null).await.0, want);
    }
}
