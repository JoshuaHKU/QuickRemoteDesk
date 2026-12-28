//! Tests of the two-step verification of accounts on the console (doc 83). Every refusal is
//! asked of the interface itself, not of what the page shows. A child of `web_tests`, whose
//! helpers it uses.

use super::*;

#[path = "totp_rules_tests.rs"]
mod rules;

/// A signed-in admin.
#[derive(Clone)]
struct Console {
    app: Router,
    cookie: String,
    csrf: String,
}

const CONSOLE: [(&str, &str); 2] = [
    ("origin", "https://console.example.test"),
    ("host", "console.example.test"),
];

impl Console {
    async fn open(t: &T, name: &str, more: Value) -> Self {
        let (s, h, b) = console_post(&t.console, "login", name, more).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        Self {
            app: t.console.clone(),
            cookie: cookie_of(&h),
            csrf: b["csrf"].as_str().unwrap().to_owned(),
        }
    }

    /// The write `action` on account `name`, exactly as given: no password unless `more` has it.
    async fn act(&self, action: &str, name: &str, more: Value) -> (StatusCode, Value) {
        let mut v = json!({"action": action, "name": name});
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let hs = [
            CONSOLE[0],
            CONSOLE[1],
            ("cookie", self.cookie.as_str()),
            ("x-qrd-csrf", self.csrf.as_str()),
        ];
        let (s, _, b) = send(
            &self.app,
            "POST",
            "/admin/api/action",
            Some(&v),
            &some_ip(),
            &hs,
        )
        .await;
        (s, b)
    }

    async fn yes(&self, action: &str, name: &str, more: Value) -> Value {
        let (s, b) = self.act(action, name, more).await;
        assert_eq!(s, StatusCode::OK, "{action} {name}: {b}");
        b
    }

    async fn no(&self, action: &str, name: &str, more: Value, why: &str) {
        let (s, b) = self.act(action, name, more).await;
        assert_ne!(s, StatusCode::OK, "{action} {name}: {why}");
        assert_eq!(b["error"], why, "{action} {name}");
    }

    async fn get(&self, uri: &str) -> Value {
        let hs = [("cookie", self.cookie.as_str())];
        send(&self.app, "GET", uri, None, IP, &hs).await.2
    }

    async fn state(&self, name: &str) -> String {
        let d = self.get(&format!("/admin/api/user/{name}")).await;
        d["totp"]["state"].as_str().unwrap().to_owned()
    }
}

/// Another address of the allow list each time: these tests ask more often than the limit of one
/// address lets through, which has tests of its own.
fn some_ip() -> String {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("203.0.113.{}", 30 + n % 200)
}

/// Signs in to the console and at the browser entrance; what each answers.
async fn try_both(t: &T, name: &str, more: &Value) -> [(StatusCode, String, bool); 2] {
    let mut v = json!({"username": name, "password": PW});
    v.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    let ip = some_ip();
    let (s, h, b) = send(
        &t.console,
        "POST",
        "/admin/api/login",
        Some(&v),
        &ip,
        &CONSOLE,
    )
    .await;
    let one = |s, h: HeaderMap, b: Value| {
        let e = b["error"].as_str().unwrap_or("").to_owned();
        (s, e, h.contains_key("set-cookie"))
    };
    let first = one(s, h, b);
    let hs = [("origin", ORIGIN)];
    let (s, h, b) = send(&t.app, "POST", "/web/api/login", Some(&v), &ip, &hs).await;
    [first, one(s, h, b)]
}

/// Some record of the operation log.
fn rec() -> crate::database::OpRecord {
    crate::database::OpRecord::own("test", IP, "test")
}

/// Password and the operator's code.
fn with(code: &str) -> Value {
    json!({"password": PW, "totp_code": code})
}

/// The same, and the account's name typed again.
fn off(name: &str, code: &str) -> Value {
    json!({"password": PW, "totp_code": code, "confirm": name})
}

/// Lets the codes of `name` that were used be used again, as if time had passed.
async fn later(t: &T, name: &str) {
    let g = user(t, name).await.guid;
    t.db.with_conn(|mut c| async move {
        sqlx::query("update qrd_totp set last_step = 0 where user_guid = ?")
            .bind(g)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
}

async fn run(t: &T, sql: &str) {
    let sql = sql.to_owned();
    t.db.with_conn(|mut c| async move {
        sqlx::query(&sql).execute(c.deref_mut()).await?;
        Ok(())
    })
    .await
    .unwrap();
}

/// `boss` with an authenticator, signed in to the console with it; its key.
async fn boss(t: &T) -> (Console, Vec<u8>) {
    let (key, rec) = enrol(t, "boss").await;
    let c = Console::open(t, "boss", json!({ "recovery": rec[0] })).await;
    (c, key)
}

/// An admin from before the rule for new ones (doc 86a).
async fn new_admin(t: &T, name: &str) {
    let h = account::hash_password(PW).unwrap();
    let g = t.db.insert_user(name, &h, true).await.unwrap();
    crate::totp_policy::from_before_for_test(&t.db, &g).await;
}

/// Binds `name` on the console; returns the key and the recovery codes.
async fn bind(c: &Console, name: &str, code_of_operator: &str) -> (Vec<u8>, Vec<String>) {
    let b = c.yes("user_totp_begin", name, with(code_of_operator)).await;
    let key = unbase32(b["enrol"]["secret"].as_str().unwrap());
    let b = c
        .yes("user_totp_confirm", name, json!({"code": code(&key, 0)}))
        .await;
    (key, serde_json::from_value(b["recovery"].clone()).unwrap())
}

/// Every write of the feature, with everything it needs but the operator's code.
const ALL: [&str; 10] = [
    "user_totp_begin",
    "user_totp_confirm",
    "user_totp_link",
    "user_totp_cancel",
    "user_totp_off",
    "user_totp_recovery",
    "user_totp_unlock",
    "user_totp_temp",
    "user_totp_temp_cancel",
    "user_totp_policy",
];

/// 1. An admin without an authenticator changes nobody's, their own included; with the password
///    but not the phone of an admin who has one, nothing works either.
#[tokio::test]
async fn the_operator_needs_an_authenticator_and_its_code() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    enrol(&t, "alice").await;
    let carol = Console::open(&t, "carol", json!({})).await;
    let everything = |n: &str| {
        json!({"password": PW, "confirm": n, "totp_code": "123456", "recovery": "AAAA-BBBB-CCCC-DDDD",
               "code": "123456", "lost": true, "scope": "admins", "days": 7})
    };
    for act in ALL {
        for who in ["alice", "boss"] {
            carol
                .no(act, who, everything(who), "operator_no_totp")
                .await;
        }
    }
    carol
        .no(
            "user_totp_begin",
            "carol",
            with("123456"),
            "operator_no_totp",
        )
        .await;
    // One who has it, without the code: the password alone, a recovery code, a wrong code.
    let (c, key) = boss(&t).await;
    for act in ALL.into_iter().filter(|a| *a != "user_totp_confirm") {
        let v = json!({"password": PW, "confirm": "alice", "scope": "admins", "days": 7});
        c.no(act, "alice", v, "totp_code_required").await;
        let v = json!({"password": PW, "confirm": "alice", "scope": "admins", "days": 7,
                       "recovery": "AAAA-BBBB-CCCC-DDDD"});
        c.no(act, "alice", v, "totp_code_required").await;
    }
    // Nothing was begun, so there is nothing to confirm.
    let v = json!({"password": PW, "code": "123456"});
    c.no("user_totp_confirm", "alice", v, "totp_not_started")
        .await;
    c.no(
        "user_totp_off",
        "alice",
        off("alice", &wrong_code(&key)),
        "wrong_code",
    )
    .await;
    // Without the password: a fresh session has no window, and the code does not open one.
    let fresh = Console::open(&t, "boss", json!({"code": code(&key, 0)})).await;
    later(&t, "boss").await;
    for act in ALL {
        let v =
            json!({"totp_code": code(&key, 0), "confirm": "alice", "scope": "admins", "days": 7});
        fresh.no(act, "alice", v, "elevate").await;
    }
    // Somebody who is no admin has no session here at all.
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_next").await, 0);
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_bind").await, 0);
    assert_eq!(c.state("alice").await, "on");
    // An authenticator taken away meanwhile ends it, also for what was begun.
    let b = c
        .yes("user_totp_begin", "alice", with(&code(&key, 0)))
        .await;
    let new = unbase32(b["enrol"]["secret"].as_str().unwrap());
    let g = user(&t, "boss").await.guid;
    run(&t, "update qrd_totp set state = 'pending' where user_guid = (select guid from user where name = 'boss')").await;
    run(&t, "delete from qrd_totp_mark").await;
    let op = totp::Operator {
        guid: g.clone(),
        name: "boss".into(),
        session: crate::database::token_hash(c.cookie.split_once('=').unwrap().1),
    };
    let target = totp::Target {
        guid: user(&t, "alice").await.guid,
        name: "alice".into(),
        strict: false,
    };
    let guard = &t.limits.totp;
    let now = qrd::now_secs();
    let r = totp::confirm_console(&t.db, guard, &op, &target, &code(&new, 0), &rec(), now).await;
    assert!(matches!(r, Err(TotpError::NoOwn)));
}

/// 2. After a code, further changes of ordinary accounts take none for five minutes, in that
///    session only; never for an admin, one's own account, or turning it off.
#[tokio::test]
async fn a_code_covers_ordinary_accounts_of_one_session() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let h = account::hash_password(PW).unwrap();
    t.db.insert_user("bob", &h, false).await.unwrap();
    let (c, key) = boss(&t).await;
    let b = c
        .yes("user_totp_link", "alice", with(&code(&key, -1)))
        .await;
    let left = b["windows"]["code"].as_u64().unwrap();
    assert!((290..=300).contains(&left), "{left}");
    let bare = json!({ "password": PW });
    for (act, who) in [
        ("user_totp_link", "bob"),
        ("user_totp_cancel", "bob"),
        ("user_totp_begin", "alice"),
    ] {
        c.yes(act, who, bare.clone()).await;
    }
    // Not off, not an admin, not oneself.
    let v = json!({"password": PW, "confirm": "alice"});
    c.no("user_totp_off", "alice", v, "totp_code_required")
        .await;
    for who in ["carol", "boss"] {
        c.no("user_totp_begin", who, bare.clone(), "totp_code_required")
            .await;
        // The password is asked for with every such change, inside the window too.
        let v = json!({"totp_code": code(&key, 0)});
        c.no("user_totp_begin", who, v, "elevate").await;
    }
    // Another session of the same admin.
    let other = Console::open(&t, "boss", json!({"code": code(&key, 0)})).await;
    other
        .no("user_totp_link", "bob", bare.clone(), "totp_code_required")
        .await;
    // An admin's change is covered by a code of its own only, and opens nothing for others.
    other
        .yes("user_totp_begin", "carol", with(&code(&key, 1)))
        .await;
    other
        .no("user_totp_begin", "bob", bare.clone(), "totp_code_required")
        .await;
    // The window belongs to the authenticator the code came from.
    c.yes("user_totp_link", "bob", bare.clone()).await;
    run(&t, "update qrd_totp set created_at = created_at + 1 where user_guid = (select guid from user where name = 'boss')").await;
    c.no("user_totp_link", "bob", bare.clone(), "totp_code_required")
        .await;
    run(&t, "update qrd_totp set created_at = created_at - 1 where user_guid = (select guid from user where name = 'boss')").await;
    c.yes("user_totp_link", "bob", bare.clone()).await;
    // Somebody who was an admin until just now is treated as one.
    t.db.set_user_admin(&user(&t, "carol").await.guid, false)
        .await
        .unwrap();
    c.no(
        "user_totp_link",
        "carol",
        bare.clone(),
        "totp_code_required",
    )
    .await;
    // Signing out closes it.
    let hs = [
        CONSOLE[0],
        CONSOLE[1],
        ("cookie", c.cookie.as_str()),
        ("x-qrd-csrf", c.csrf.as_str()),
    ];
    let v = json!({});
    send(&t.console, "POST", "/admin/api/logout", Some(&v), IP, &hs).await;
    let hs: HeaderMap = [(
        axum::http::header::COOKIE,
        c.cookie.parse::<axum::http::HeaderValue>().unwrap(),
    )]
    .into_iter()
    .collect();
    let created = totp::status(&t.db, &user(&t, "boss").await.guid)
        .await
        .unwrap()
        .created_at;
    assert_eq!(admin::coded_for_test(&hs, created), 0);
}

/// 3. While a new phone waits, the old one works; giving up changes nothing; of two
///    confirmations one succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_phone_works_until_the_new_one_is_confirmed() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let (old, rec) = enrol(&t, "alice").await;
    let g = user(&t, "alice").await.guid;
    let now = qrd::now_secs();
    let b = c
        .yes("user_totp_begin", "alice", with(&code(&key, 0)))
        .await;
    let dropped = unbase32(b["enrol"]["secret"].as_str().unwrap());
    totp::use_code(&t.db, &g, &code(&old, 0), now)
        .await
        .unwrap();
    totp::use_recovery(&t.db, &g, &rec[0], now).await.unwrap();
    assert_eq!(c.state("alice").await, "on");
    // Begun again: the first secret is dead. Another session cannot confirm, nor a bind code.
    let bare = json!({ "password": PW });
    let b = c.yes("user_totp_begin", "alice", bare).await;
    let new = unbase32(b["enrol"]["secret"].as_str().unwrap());
    let v = |k: &[u8]| json!({"password": PW, "code": code(k, 0)});
    c.no("user_totp_confirm", "alice", v(&dropped), "wrong_code")
        .await;
    let other = Console::open(&t, "boss", json!({"code": code(&key, 1)})).await;
    other
        .no("user_totp_confirm", "alice", v(&new), "totp_not_started")
        .await;
    totp::use_code(&t.db, &g, &code(&old, 1), now)
        .await
        .unwrap();
    let all = join_all((0..8).map(|_| c.act("user_totp_confirm", "alice", v(&new)))).await;
    let ok = all.iter().filter(|(s, _)| *s == StatusCode::OK).count();
    assert_eq!(ok, 1);
    let s = totp::status(&t.db, &g).await.unwrap();
    assert_eq!((s.on, s.recovery_left), (true, 10));
    // The old one, and the old recovery codes, are over.
    later(&t, "alice").await;
    let r = totp::use_code(&t.db, &g, &code(&old, 0), now).await;
    assert!(matches!(r, Err(TotpError::BadCode)));
    let r = totp::use_recovery(&t.db, &g, &rec[1], now).await;
    assert!(matches!(r, Err(TotpError::BadCode)));
    totp::use_code(&t.db, &g, &code(&new, 1), now)
        .await
        .unwrap();
    // One that waited too long.
    c.yes("user_totp_begin", "alice", json!({ "password": PW }))
        .await;
    run(&t, "update qrd_totp_next set expires_at = 1").await;
    c.no("user_totp_confirm", "alice", v(&new), "totp_not_started")
        .await;
}

/// 4. Lost: the old codes and sessions are over at once, and until a new phone is bound the
///    password opens neither the console nor the browser entrance, also for an admin.
#[tokio::test]
async fn a_lost_phone_closes_the_account_until_it_is_bound_again() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let (old, rec) = enrol(&t, "carol").await;
    assert_eq!(
        sign_in(&t, "carol", &code(&old, -1)).await.0,
        StatusCode::OK
    );
    let hers = Console::open(&t, "carol", json!({"code": code(&old, 0)})).await;
    // Not for one's own account.
    let v = json!({"password": PW, "totp_code": code(&key, 0), "lost": true});
    c.no("user_totp_begin", "boss", v, "self").await;
    let v = json!({"password": PW, "totp_code": code(&key, 0), "lost": true});
    let b = c.yes("user_totp_begin", "carol", v).await;
    assert_eq!(c.state("carol").await, "rebind");
    assert_eq!(console_me(&t, &hers.cookie).await, StatusCode::UNAUTHORIZED);
    let mine = "select count(*) from user_token t join user u on u.guid = t.user_guid
                where u.name = 'carol' and t.kind in ('web', 'webctl')";
    assert_eq!(count(&t.db, mine).await, 0);
    let closed = || async {
        for more in [
            json!({}),
            json!({"code": code(&old, 1)}),
            json!({"recovery": rec[0]}),
        ] {
            let [console, web] = try_both(&t, "carol", &more).await;
            assert_eq!(
                console,
                (StatusCode::FORBIDDEN, "totp_rebind".to_owned(), false)
            );
            assert_eq!(web, console);
        }
        // Without the password nothing is told.
        let v = json!({"username": "carol", "password": "wrong"});
        let (s, _, b) = post(&t, "/web/api/login", v).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("wrong_credentials"))
        );
    };
    closed().await;
    // A session made with the password in the meantime is no way in either, nor is the mark
    // needed for that.
    let u = user(&t, "carol").await;
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_mark m join user u on u.guid = m.user_guid where u.name = 'carol'").await, 1);
    run(&t, "delete from qrd_totp_mark").await;
    closed().await;
    assert!(!t.db.insert_web_session("tok", &u, "", None).await.unwrap());
    // The admin flag taken and given back does not help; neither does housekeeping.
    for on in [false, true] {
        t.db.set_user_admin(&u.guid, on).await.unwrap();
    }
    totp::purge(&t.db, qrd::now_secs() + 100).await.unwrap();
    closed().await;
    // The new phone opens it. (The flag change ended what was begun.)
    let new = unbase32(b["enrol"]["secret"].as_str().unwrap());
    let v = json!({"password": PW, "code": code(&new, 0)});
    c.no("user_totp_confirm", "carol", v, "totp_not_started")
        .await;
    later(&t, "boss").await;
    let (new, _) = bind(&c, "carol", &code(&key, 0)).await;
    let v = json!({"code": code(&new, 1)});
    assert_eq!(console_in(&t, "carol", v).await.0, StatusCode::OK);
    // Lost, with a link instead, and the server's command line always resets.
    let v = json!({"password": PW, "totp_code": code(&key, 1), "lost": true});
    c.yes("user_totp_link", "carol", v).await;
    closed().await;
    assert!(totp::reset(&t.db, &u.guid).await.unwrap());
    // Made an admin anew above, so not by the password alone any more (doc 86a).
    assert_eq!(both_say(&t, "carol").await, ["totp_must_bind"; 2]);
    crate::totp_policy::from_before_for_test(&t.db, &u.guid).await;
    assert_eq!(console_in(&t, "carol", json!({})).await.0, StatusCode::OK);
}

/// What the console and the browser entrance answer to the password alone.
async fn both_say(t: &T, name: &str) -> [String; 2] {
    try_both(t, name, &json!({})).await.map(|(s, why, cookie)| {
        assert_eq!(cookie, s == StatusCode::OK, "{name}: {why}");
        why
    })
}

/// The right password of an account whose phone was reported lost raises an alarm at the browser
/// entrance too, capped, and does not lock the account: once a new phone is bound the owner signs
/// in.
#[tokio::test]
async fn the_password_of_a_lost_phone_raises_an_alarm_and_locks_nothing() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    enrol(&t, "alice").await;
    let v = json!({"password": PW, "totp_code": code(&key, 0), "lost": true});
    c.yes("user_totp_begin", "alice", v).await;
    let cap = crate::ratelimit::WEB_ALARMS_PER_HOUR as i64;
    for _ in 0..cap + 5 {
        let v = json!({"username": "alice", "password": PW});
        let (ip, hs) = (some_ip(), [("origin", ORIGIN)]);
        let (s, _, b) = send(&t.app, "POST", "/web/api/login", Some(&v), &ip, &hs).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("totp_rebind"))
        );
    }
    let n = "select count(*) from audit_alarm where typ = 2007 and info like '%totp_rebind%'
             and info like '%\"at\":\"web\"%' and info like '%alice%'";
    eventually(&t.db, n, cap).await;
    later(&t, "boss").await;
    let (new, _) = bind(&c, "alice", &code(&key, 0)).await;
    assert_eq!(sign_in(&t, "alice", &code(&new, 1)).await.0, StatusCode::OK);
    assert_eq!(count(&t.db, n).await, cap);
}

/// 5. Making an account an admin keeps only what an admin with an authenticator turned on. An
///    authenticator from before that is known goes, and without one of one's own nobody clears
///    it that way.
#[tokio::test]
async fn the_admin_flag_is_no_way_around() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let flag = |on: bool, code: &str| json!({"on": on, "password": PW, "confirm": "alice", "totp_code": code});
    // Known origin: it stays through off and on again.
    let (mine, _) = bind(&c, "alice", &code(&key, -1)).await;
    let b = c
        .yes("user_admin", "alice", flag(true, &code(&key, 0)))
        .await;
    assert!(b["totp_cleared"].is_null() && b["enrol"].is_null(), "{b}");
    assert_eq!(c.state("alice").await, "on");
    let v = json!({"code": code(&mine, 1)});
    assert_eq!(console_in(&t, "alice", v).await.0, StatusCode::OK);
    c.yes("user_admin", "alice", flag(false, "")).await;
    // Unknown origin (bound with a code of the command line, or before v13).
    totp::reset(&t.db, &user(&t, "alice").await.guid)
        .await
        .unwrap();
    enrol(&t, "alice").await;
    let d = c.get("/admin/api/user/alice").await;
    assert_eq!(d["totp"]["by_admin"], false);
    let carol = Console::open(&t, "carol", json!({})).await;
    carol
        .no("user_admin", "alice", flag(true, ""), "operator_no_totp")
        .await;
    assert!(!user(&t, "alice").await.is_admin);
    assert_eq!(c.state("alice").await, "on");
    // By one who has it: cleared, and the binding begins in the same answer. Until it is done the
    // password alone opens nothing.
    let b = c
        .yes("user_admin", "alice", flag(true, &code(&key, 1)))
        .await;
    assert_eq!(b["totp_cleared"], true);
    assert_eq!(c.state("alice").await, "rebind");
    assert_eq!(console_in(&t, "alice", json!({})).await.1, "totp_rebind");
    let new = unbase32(b["enrol"]["secret"].as_str().unwrap());
    let v = json!({"code": code(&new, 0)});
    c.yes("user_totp_confirm", "alice", v).await;
    assert_eq!(c.state("alice").await, "on");
    let d = c.get("/admin/api/user/alice").await;
    assert_eq!(
        (&d["totp"]["by_admin"], &d["totp"]["enabled_by"]),
        (&json!(true), &json!("boss"))
    );
    // For 24 hours after the flag is gone the account is as strict as an admin's.
    c.yes("user_admin", "alice", flag(false, "")).await;
    let g = user(&t, "alice").await.guid;
    let now = qrd::now_secs();
    let end = now + totp::DEMOTED_SECS;
    assert!(totp::is_strict(&t.db, &g, end - 60).await.unwrap());
    assert!(!totp::is_strict(&t.db, &g, end + 60).await.unwrap());
}

const SETUP: &str = "/account/api/setup/";

async fn setup_post(t: &T, what: &str, v: Value) -> (StatusCode, Value) {
    let uri = format!("{SETUP}{what}");
    let (s, _, b) = send(&t.console, "POST", &uri, Some(&v), IP, &CONSOLE).await;
    (s, b)
}

/// 6. The link: once, 24 hours, revocable, with the password; its code is only behind the `#`.
#[tokio::test]
async fn a_setup_link_works_once_and_takes_the_password() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let link = |more: Value| {
        let c = c.clone();
        async move {
            let b = c.yes("user_totp_link", "alice", more).await;
            assert_eq!(b["valid_hours"], 24);
            b["bind_code"].as_str().unwrap().to_owned()
        }
    };
    let dead = |r: (StatusCode, Value)| {
        assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        assert_eq!(r.1["error"], "wrong_bind_code");
    };
    let bare = json!({ "password": PW });
    let first = link(with(&code(&key, 0))).await;
    assert_eq!(c.state("alice").await, "waiting");
    // Replaced by the next, and withdrawn.
    let second = link(bare.clone()).await;
    dead(setup_post(&t, "look", json!({ "bind_code": first })).await);
    let (s, b) = setup_post(&t, "look", json!({ "bind_code": second })).await;
    assert_eq!((s, &b["name"]), (StatusCode::OK, &json!("alice")));
    assert_eq!(b.as_object().unwrap().len(), 3, "nothing else: {b}");
    c.yes("user_totp_cancel", "alice", bare.clone()).await;
    dead(setup_post(&t, "look", json!({ "bind_code": second })).await);
    // The password is asked for, and a wrong one counts like a sign-in.
    let third = link(bare.clone()).await;
    for pw in [Value::Null, json!("wrong password")] {
        let v = json!({"bind_code": third, "password": pw});
        for what in ["begin", "confirm"] {
            let (s, b) = setup_post(&t, what, v.clone()).await;
            assert_eq!(
                (s, b["error"].as_str()),
                (StatusCode::FORBIDDEN, Some("wrong_password"))
            );
        }
    }
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_next").await, 0);
    let ip: IpAddr = IP.parse().unwrap();
    t.limits.login.clear("alice", ip);
    let v = json!({"bind_code": third, "password": PW});
    let (s, b) = setup_post(&t, "begin", v.clone()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    let new = unbase32(b["secret"].as_str().unwrap());
    let confirm = |k: &[u8]| {
        let mut v = v.clone();
        v["code"] = json!(code(k, 0));
        v
    };
    let mut v2 = v.clone();
    v2["code"] = json!(wrong_code(&new));
    let (s, b) = setup_post(&t, "confirm", v2).await;
    assert_eq!(
        (s, &b["error"]),
        (StatusCode::UNAUTHORIZED, &json!("wrong_code"))
    );
    let (s, b) = setup_post(&t, "confirm", confirm(&new)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["recovery"].as_array().unwrap().len(), 10);
    assert_eq!(c.state("alice").await, "on");
    let d = c.get("/admin/api/user/alice").await;
    assert_eq!(
        (&d["totp"]["by_admin"], &d["totp"]["enabled_by"]),
        (&json!(true), &json!("boss"))
    );
    for what in ["look", "begin", "confirm"] {
        dead(setup_post(&t, what, confirm(&new)).await);
    }
    // For a phone in use: a link of the console replaces it, and the old one works until then.
    let fourth = link(bare.clone()).await;
    let g = user(&t, "alice").await.guid;
    let now = qrd::now_secs();
    totp::use_code(&t.db, &g, &code(&new, 1), now)
        .await
        .unwrap();
    // 24 hours, and as long as whoever issued it may.
    let owner = |at| {
        let (db, f) = (t.db.clone(), fourth.clone());
        async move { totp::owner_of_code(&db, &f, at).await.unwrap() }
    };
    assert!(owner(now + totp::BIND_TTL_SECS - 5).await.is_some());
    assert!(owner(now + totp::BIND_TTL_SECS + 5).await.is_none());
    new_admin(&t, "carol").await;
    t.db.set_user_status("boss", 0).await.unwrap();
    assert!(owner(now).await.is_none(), "issuer disabled");
    dead(setup_post(&t, "begin", json!({"bind_code": fourth, "password": PW})).await);
    t.db.set_user_status("boss", 1).await.unwrap();
    assert!(owner(now).await.is_none(), "it does not come back");
    // Guesses run into the limit of the address, also for a live code afterwards.
    let mut limited = false;
    for n in 0..200 {
        let v = json!({ "bind_code": format!("AAAA-BBBB-CCCC-{n:04}") });
        limited |= setup_post(&t, "look", v).await.0 == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(limited);
    let (s, _) = setup_post(&t, "look", json!({ "bind_code": fourth })).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

/// The page itself: the console's headers and allow list, the scripts apart from it, and nothing
/// of a code in its address.
#[tokio::test]
async fn the_setup_page_stands_behind_the_console_gate() {
    let _e = Env::on();
    let t = setup().await;
    let (s, h, _) = send(&t.console, "GET", "/account/setup", None, IP, &[]).await;
    assert_eq!(s, StatusCode::OK);
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("default-src 'self'") && !csp.contains("unsafe"));
    assert_eq!(h["referrer-policy"], "no-referrer");
    let html = include_str!("admin_web/setup.html");
    assert!(!html.contains("onclick") && !html.contains("<style"));
    for (method, uri) in [
        ("GET", "/account/setup"),
        ("POST", "/account/api/setup/look"),
    ] {
        let v = json!({"bind_code": "x"});
        let body = (method == "POST").then_some(&v);
        let (s, _, _) = send(&t.console, method, uri, body, "198.51.100.9", &CONSOLE).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "not on the allow list");
    }
    std::env::remove_var("QRD_ADMIN_WEB");
    let (s, _, _) = send(&t.console, "GET", "/account/setup", None, IP, &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "the console is off");
}

/// Wrong passwords on the page lock the name like wrong passwords at the sign-in, and the other
/// way round.
#[tokio::test]
async fn the_setup_page_shares_the_lock_of_the_sign_in() {
    let _e = Env::on();
    let t = setup().await;
    let g = user(&t, "alice").await.guid;
    let bind = totp::issue_bind_code(&t.db, &g, qrd::now_secs())
        .await
        .unwrap();
    let ip: IpAddr = IP.parse().unwrap();
    let mut n = 0;
    while !t.limits.login.locked("alice", ip) {
        t.limits.login.note_failure("alice", ip);
        n += 1;
        assert!(n < 100);
    }
    let v = json!({"bind_code": bind, "password": PW});
    let (s, b) = setup_post(&t, "begin", v).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("locked"))
    );
}

/// Ten wrong codes lock an authenticator; an admin with one unlocks it, nobody else.
#[tokio::test]
async fn a_locked_authenticator_is_unlocked() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let (hers, _) = enrol(&t, "alice").await;
    let g = user(&t, "alice").await.guid;
    let id = totp::limit_key(&g, totp::status(&t.db, &g).await.unwrap().created_at);
    for _ in 0..crate::ratelimit::TOTP_MAX_FAILS {
        assert!(t.limits.totp.begin(&id));
    }
    assert_eq!(c.state("alice").await, "locked");
    let (_, _, b) = sign_in(&t, "alice", &code(&hers, 0)).await;
    assert_eq!(b["error"], "recovery_only");
    let v = json!({ "password": PW });
    c.no("user_totp_unlock", "alice", v, "totp_code_required")
        .await;
    c.yes("user_totp_unlock", "alice", with(&code(&key, 0)))
        .await;
    assert_eq!(c.state("alice").await, "on");
    assert_eq!(
        sign_in(&t, "alice", &code(&hers, 0)).await.0,
        StatusCode::OK
    );
}

/// One's own account: a code or a recovery code with the password, and the session that did it
/// stays while the others end.
#[tokio::test]
async fn ones_own_phone_is_replaced_and_turned_off() {
    let _e = Env::on();
    let t = setup().await;
    let (key, rec) = enrol(&t, "boss").await;
    let c = Console::open(&t, "boss", json!({ "recovery": rec[0] })).await;
    let other = Console::open(&t, "boss", json!({ "recovery": rec[1] })).await;
    let v = json!({"password": PW, "recovery": rec[0]});
    c.no("user_totp_begin", "boss", v, "wrong_recovery").await;
    let v = json!({"password": PW, "recovery": rec[2]});
    let b = c.yes("user_totp_begin", "boss", v).await;
    let new = unbase32(b["enrol"]["secret"].as_str().unwrap());
    let v = json!({"code": code(&new, -1)});
    c.yes("user_totp_confirm", "boss", v).await;
    assert_eq!(console_me(&t, &c.cookie).await, StatusCode::OK);
    assert_eq!(
        console_me(&t, &other.cookie).await,
        StatusCode::UNAUTHORIZED
    );
    c.no(
        "user_totp_recovery",
        "boss",
        with(&code(&key, 0)),
        "wrong_code",
    )
    .await;
    c.no("user_totp_link", "boss", with(&code(&new, 0)), "self")
        .await;
    let b = c
        .yes("user_totp_recovery", "boss", with(&code(&new, 0)))
        .await;
    let fresh: Vec<String> = serde_json::from_value(b["recovery"].clone()).unwrap();
    // Off, with the name typed again; the session was for a code and ends. Then it cannot be
    // turned on from here.
    let mut v = off("bos", "");
    v["recovery"] = json!(fresh[0]);
    c.no("user_totp_off", "boss", v.clone(), "confirm_mismatch")
        .await;
    v["confirm"] = json!("boss");
    c.yes("user_totp_off", "boss", v).await;
    let c = Console::open(&t, "boss", json!({})).await;
    c.no(
        "user_totp_begin",
        "boss",
        with("123456"),
        "operator_no_totp",
    )
    .await;
}

/// 7. Every change is in the operation log and told to the account and the admins; no secret is
///    in the log, the database, the notifications or an error.
#[tokio::test]
async fn changes_are_recorded_and_told_without_secrets() {
    let _e = Env::on();
    keep_the_log();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    // Channels of their own, so that it shows who was told.
    give_channel(&t).await;
    let (mine, rec) = bind(&c, "alice", &code(&key, 0)).await;
    let bare = json!({ "password": PW });
    let b = c.yes("user_totp_recovery", "alice", bare.clone()).await;
    let rec2: Vec<String> = serde_json::from_value(b["recovery"].clone()).unwrap();
    let b = c.yes("user_totp_link", "alice", bare.clone()).await;
    let link = b["bind_code"].as_str().unwrap().to_owned();
    let v = json!({"bind_code": link, "password": PW});
    let (_, b) = setup_post(&t, "begin", v.clone()).await;
    let secret = b["secret"].as_str().unwrap().to_owned();
    let new = unbase32(&secret);
    let mut refused = Vec::new();
    let bad = wrong_code(&new);
    let mut v2 = v.clone();
    v2["code"] = json!(bad);
    refused.push(setup_post(&t, "confirm", v2).await.1);
    let mut v2 = v.clone();
    v2["code"] = json!(code(&new, 0));
    let (_, b) = setup_post(&t, "confirm", v2.clone()).await;
    let rec3: Vec<String> = serde_json::from_value(b["recovery"].clone()).unwrap();
    refused.push(setup_post(&t, "confirm", v2).await.1);
    let v = json!({"password": PW, "lost": true});
    let b = c.yes("user_totp_begin", "alice", v).await;
    let secret2 = b["enrol"]["secret"].as_str().unwrap().to_owned();
    let v = json!({"password": PW, "code": wrong_code(&unbase32(&secret2))});
    refused.push(c.act("user_totp_confirm", "alice", v).await.1);
    c.yes("user_totp_link", "alice", bare.clone()).await;
    c.yes("user_totp_cancel", "alice", bare).await;
    refused.push(
        c.act("user_totp_off", "alice", off("alice", &wrong_code(&key)))
            .await
            .1,
    );
    c.yes("user_totp_off", "alice", off("alice", &code(&key, 1)))
        .await;
    for (act, n) in [
        ("user_totp_begin", 2),
        ("user_totp_confirm", 1),
        ("user_totp_recovery", 1),
        ("user_totp_link", 2),
        ("user_totp_cancel", 1),
        ("user_totp_off", 1),
        ("totp_setup", 1),
    ] {
        let sql = format!(
            "select count(*) from qrd_admin_oplog where action = '{act}' and result = 'ok' and target like 'alice%'"
        );
        assert_eq!(count(&t.db, &sql).await, n, "{act}");
    }
    assert_eq!(
        count(&t.db, "select count(*) from qrd_admin_oplog where action = 'user_totp_off' and result like 'failed%'").await,
        1
    );
    // The account hears what was done, by whom and from where.
    for what in ["recovery", "lost", "cancelled", "off"] {
        let sql = format!(
            "select count(*) from audit_alarm where typ = 2033 and info like '%\"what\":\"{what}\"%'
             and info like '%alice%' and info like '%boss%' and info like '%203.0.113.%'"
        );
        eventually(&t.db, &sql, 1).await;
        eventually_pushed(&t, &format!("totp|{what}|")).await;
        assert_eq!(pushed(&t, &format!("totp|{what}|")).await, 1);
    }
    let on = "select count(*) from audit_alarm where typ = 2009 and info like '%alice%'";
    eventually(&t.db, on, 2).await;
    // And the admins of every write.
    let told = "select count(*) from audit_alarm where typ = 2004 and info like '%user_totp_%'";
    eventually(&t.db, told, 8).await;
    let mut long = vec![
        secret.clone(),
        secret2,
        link.clone(),
        link.replace('-', ""),
        PW.to_owned(),
    ];
    for k in [&mine, &new] {
        long.push(k.iter().map(|b| format!("{b:02x}")).collect());
    }
    for r in rec.iter().chain(&rec2).chain(&rec3) {
        long.extend([r.clone(), r.replace('-', "")]);
    }
    let codes = [bad, code(&new, 0), code(&key, 0), code(&key, 1)];
    nothing_leaked(&t, &long, &codes, &refused);
    let keys = t.qrd.notified.lock().await;
    assert!(!keys.keys().any(|k| long.iter().any(|x| k.contains(x))));
}

/// 8. Not on a backup server, whoever asks; and the two new tables and columns are not mirrored.
#[tokio::test]
async fn a_backup_server_only_shows() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
    let mut got = Vec::new();
    for act in ALL {
        let v =
            json!({"password": PW, "totp_code": code(&key, 0), "confirm": "alice", "code": "1"});
        got.push(c.act(act, "alice", v).await.0);
    }
    crate::cluster::set_test_role(None);
    assert!(got.iter().all(|s| *s == StatusCode::CONFLICT), "{got:?}");
    let sql = "select count(*) from sqlite_master where type = 'trigger' and tbl_name in
               ('qrd_totp', 'qrd_totp_next', 'qrd_totp_bind', 'qrd_totp_recovery')";
    assert_eq!(count(&t.db, sql).await, 0);
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_next").await, 0);
}

/// 9. The server's command line still binds, and resets whatever state the account is in.
#[tokio::test]
async fn the_command_line_always_resets() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let g = user(&t, "alice").await.guid;
    let now = qrd::now_secs();
    let clean = || async {
        assert!(totp::reset(&t.db, &g).await.unwrap());
        let s = totp::status(&t.db, &g).await.unwrap();
        assert_eq!(s, totp::Status::default());
    };
    // On, a link waiting, a phone begun, lost, unreadable.
    enrol(&t, "alice").await;
    clean().await;
    c.yes("user_totp_link", "alice", with(&code(&key, 0))).await;
    clean().await;
    c.yes("user_totp_begin", "alice", json!({ "password": PW }))
        .await;
    clean().await;
    enrol(&t, "alice").await;
    c.yes(
        "user_totp_link",
        "alice",
        json!({"password": PW, "lost": true}),
    )
    .await;
    // Also binds, without resetting first.
    let bind = totp::issue_bind_code(&t.db, &g, now).await.unwrap();
    let (s, _) = setup_post(&t, "look", json!({ "bind_code": bind })).await;
    assert_eq!(s, StatusCode::OK);
    clean().await;
    enrol(&t, "alice").await;
    run(&t, "update qrd_totp set secret = x'00'").await;
    clean().await;
}

// ------------------------------------------------------------------ somebody in an admin's seat
//
// The attacker below has a signed-in session of `boss` and his password, not his phone. `erin` is
// another admin with an authenticator, `carol` one who has none.

/// Asks for the admin flag of `name`.
fn flag(name: &str, on: bool, code: &str) -> Value {
    json!({"on": on, "password": PW, "confirm": name, "totp_code": code})
}

const OTHER_PW: &str = "chosen by somebody else";

fn new_password() -> Value {
    json!({"password": PW, "new_password": OTHER_PW})
}

/// `erin`, an admin with an authenticator, signed in with it; her key.
async fn erin(t: &T) -> (Console, Vec<u8>) {
    new_admin(t, "erin").await;
    let (key, rec) = enrol(t, "erin").await;
    let c = Console::open(t, "erin", json!({ "recovery": rec[0] })).await;
    (c, key)
}

/// No secret, no codes.
fn gives_nothing(b: &Value) {
    let s = b.to_string();
    for k in ["enrol", "secret", "recovery\"", "bind_code"] {
        assert!(!s.contains(k), "{b}");
    }
}

/// "Make admin" on somebody who is one already begins no binding: not for an account that never
/// had an authenticator, nor for one reported lost. With a code it does not either: that code was
/// asked for nothing.
#[tokio::test]
async fn an_admin_made_admin_again_yields_no_secret() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let begun = "select count(*) from qrd_totp_next";
    for state in ["off", "rebind"] {
        assert_eq!(c.state("carol").await, state);
        for code in [String::new(), code(&key, 1)] {
            let b = c
                .yes("user_admin", "carol", flag("carol", true, &code))
                .await;
            gives_nothing(&b);
            assert_eq!(count(&t.db, begun).await, 0);
            let v = json!({"password": PW, "code": "123456"});
            c.no("user_totp_confirm", "carol", v, "totp_not_started")
                .await;
        }
        let g = user(&t, "carol").await.guid;
        enrol(&t, "carol").await;
        t.db.with_conn(|mut c| async move { Ok(totp::lose(&mut c, &g).await?) })
            .await
            .unwrap();
    }
    // Really made one, with the code: the binding begins.
    let v = flag("alice", true, &code(&key, 1));
    let b = c.yes("user_admin", "alice", v).await;
    assert!(b["enrol"]["secret"].is_string());
}

/// The whole chain: the secret of an admin, the flag away, a password of one's own, in at the
/// browser entrance, and back in the console once somebody returns the flag. Each step stands on
/// its own, so each is tried although the one before it failed.
#[tokio::test]
async fn an_admins_seat_does_not_yield_another_admin() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, _) = boss(&t).await;
    let (hers, key) = erin(&t).await;
    let h = user(&t, "carol").await.password;
    let first = c.yes("user_admin", "carol", flag("carol", true, "")).await;
    c.yes("user_admin", "carol", flag("carol", false, "")).await;
    c.no("user_passwd", "carol", new_password(), "totp_code_required")
        .await;
    // Stopped and started again, it is still the one who was an admin.
    c.yes("user_disable", "carol", json!({ "password": PW }))
        .await;
    c.no(
        "user_enable",
        "carol",
        json!({ "password": PW }),
        "totp_code_required",
    )
    .await;
    c.no("user_passwd", "carol", new_password(), "totp_code_required")
        .await;
    // Nor is it deleted and made anew under the same name with another password.
    let v = json!({"password": PW, "confirm": "carol"});
    c.no("user_delete", "carol", v, "totp_code_required").await;
    let v = json!({"password": PW, "new_password": OTHER_PW});
    c.no("user_create", "carol", v, "user_exists").await;
    for act in ["user_totp_begin", "user_totp_link", "user_totp_cancel"] {
        c.no(
            act,
            "carol",
            json!({ "password": PW }),
            "totp_code_required",
        )
        .await;
    }
    c.no(
        "user_admin",
        "carol",
        flag("carol", true, ""),
        "totp_code_required",
    )
    .await;
    let u = user(&t, "carol").await;
    assert_eq!((u.password, u.is_admin, u.status), (h, false, 0));
    gives_nothing(&first);
    // Somebody who has the code does all of it.
    hers.yes("user_enable", "carol", with(&code(&key, -1)))
        .await;
    let mut v = new_password();
    v["totp_code"] = json!(code(&key, 0));
    hers.yes("user_passwd", "carol", v).await;
    hers.yes("user_delete", "carol", off("carol", &code(&key, 1)))
        .await;
    // What was no admin's takes no code, as before.
    c.yes("user_passwd", "alice", new_password()).await;
    let v = json!({"password": PW, "confirm": "alice"});
    c.yes("user_delete", "alice", v).await;
}

/// The operator's phone is reported lost while his requests are under way: none of them gets
/// through without a code. Before and after they are refused; so they are in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_slips_through_while_the_operator_is_reported() {
    let _e = Env::on();
    let t = setup().await;
    let (hers, key) = erin(&t).await;
    new_admin(&t, "carol").await;
    let h = user(&t, "carol").await.password;
    for round in 0..6u64 {
        let g = user(&t, "boss").await.guid;
        totp::reset(&t.db, &g).await.unwrap();
        let (c, _) = boss(&t).await;
        later(&t, "erin").await;
        let mut v = with(&code(&key, 0));
        v["lost"] = json!(true);
        let report = async {
            tokio::time::sleep(Duration::from_millis(20 * round)).await;
            hers.yes("user_totp_link", "boss", v).await;
        };
        let tries = join_all((0..12u64).map(|n| {
            let c = c.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(25 * n)).await;
                if n % 2 == 0 {
                    c.act("user_admin", "alice", flag("alice", true, "")).await
                } else {
                    c.act("user_passwd", "carol", new_password()).await
                }
            }
        }));
        let (_, all) = tokio::join!(report, tries);
        for (s, b) in all {
            assert_ne!(s, StatusCode::OK, "round {round}: {b}");
        }
        assert!(!user(&t, "alice").await.is_admin, "round {round}");
        assert_eq!(user(&t, "carol").await.password, h, "round {round}");
    }
}

/// An account that becomes an admin while its password is being changed: what was asked for an
/// ordinary account is not enough any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_promoted_meanwhile_takes_a_code() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let u = user(&t, "alice").await;
    // The password window is open, so the request goes straight to the account.
    c.yes("user_totp_link", "alice", with(&code(&key, 0))).await;
    for wait in [3, 10, 25] {
        t.db.set_user_admin(&u.guid, false).await.unwrap();
        run(&t, "delete from qrd_admin_demoted").await;
        let v = json!({ "new_password": OTHER_PW });
        let (r, _) = tokio::join!(c.act("user_passwd", "alice", v), async {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            t.db.set_user_admin(&u.guid, true).await.unwrap();
        });
        assert_eq!(r.1["error"], "totp_code_required", "{wait}: {}", r.1);
        assert_eq!(user(&t, "alice").await.password, u.password);
    }
}

/// What an admin issued or began ends with him: reported lost, demoted, disabled, reset. It does
/// not come back when he does.
#[tokio::test]
async fn what_an_admin_issued_does_not_come_back_with_him() {
    let _e = Env::on();
    let t = setup().await;
    let (hers, key) = erin(&t).await;
    for how in ["lost", "demoted", "disabled", "reset"] {
        let g = user(&t, "boss").await.guid;
        totp::reset(&t.db, &g).await.unwrap();
        let (c, mine) = boss(&t).await;
        let b = c
            .yes("user_totp_link", "alice", with(&code(&mine, 0)))
            .await;
        let link = json!({"bind_code": b["bind_code"], "password": PW});
        let (s, b) = setup_post(&t, "begin", link.clone()).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let begun = unbase32(b["secret"].as_str().unwrap());
        new_admin(&t, how).await;
        later(&t, "boss").await;
        c.yes("user_totp_begin", how, with(&code(&mine, 0))).await;
        later(&t, "erin").await;
        match how {
            "lost" => {
                let mut v = with(&code(&key, 0));
                v["lost"] = json!(true);
                hers.yes("user_totp_link", "boss", v).await;
            }
            "demoted" => {
                hers.yes("user_admin", "boss", flag("boss", false, ""))
                    .await;
            }
            "disabled" => {
                hers.yes("user_disable", "boss", json!({ "password": PW }))
                    .await;
            }
            _ => {
                totp::reset(&t.db, &g).await.unwrap();
            }
        }
        for sql in [
            "select count(*) from qrd_totp_bind b join user u on u.guid = b.issued_by where u.name = 'boss'",
            "select count(*) from qrd_totp_next",
        ] {
            assert_eq!(count(&t.db, sql).await, 0, "{how}: {sql}");
        }
        // And he is back, with an authenticator.
        t.db.set_user_status("boss", 1).await.unwrap();
        t.db.set_user_admin(&g, true).await.unwrap();
        if !totp::status(&t.db, &g).await.unwrap().on {
            totp::reset(&t.db, &g).await.unwrap();
            enrol(&t, "boss").await;
        }
        let mut v = link.clone();
        v["code"] = json!(code(&begun, 0));
        for what in ["look", "confirm"] {
            let (s, b) = setup_post(&t, what, v.clone()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{how} {what}: {b}");
        }
        assert_eq!(hers.state("alice").await, "off", "{how}");
        t.limits.login.clear("alice", IP.parse().unwrap());
    }
}

/// On a backup server that became the primary, an account may have the mark alone. Made an admin,
/// it does not get in with the password: refused to an admin without an authenticator, and to be
/// bound first otherwise, also from the command line.
#[tokio::test]
async fn a_mark_alone_survives_the_admin_flag() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let g = user(&t, "alice").await.guid;
    let marked =
        "insert or replace into qrd_totp_mark select guid, 1 from user where name = 'alice'";
    run(&t, marked).await;
    let carol = Console::open(&t, "carol", json!({})).await;
    carol
        .no(
            "user_admin",
            "alice",
            flag("alice", true, ""),
            "operator_no_totp",
        )
        .await;
    assert!(!user(&t, "alice").await.is_admin);
    t.db.set_user_admin_keep_admin(&g, true).await.unwrap();
    let closed = console_in(&t, "alice", json!({})).await;
    assert_eq!(closed, no(StatusCode::FORBIDDEN, "totp_rebind"));
    // The command line's reset is what opens it.
    totp::reset(&t.db, &g).await.unwrap();
    assert_eq!(console_in(&t, "alice", json!({})).await.0, StatusCode::OK);
    t.db.set_user_admin(&g, false).await.unwrap();
    run(&t, marked).await;
    let (c, key) = boss(&t).await;
    let b = c
        .yes("user_admin", "alice", flag("alice", true, &code(&key, 0)))
        .await;
    assert!(b["enrol"]["secret"].is_string());
    assert_eq!(
        console_in(&t, "alice", json!({})).await,
        no(StatusCode::FORBIDDEN, "totp_rebind")
    );
}

/// The transaction of every such write asks by itself, whatever was judged before: a code where
/// the account takes one, and a session that is still good, with a code or without.
#[tokio::test]
async fn every_write_asks_again_in_its_transaction() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    new_admin(&t, "dave").await;
    t.db.set_user_status("dave", 0).await.unwrap();
    let (c, _) = boss(&t).await;
    let carol = user(&t, "carol").await.guid;
    let alice = user(&t, "alice").await.guid;
    let by = |coded: bool| totp::Write {
        op: totp::Operator {
            guid: Vec::new(),
            name: "boss".into(),
            session: crate::database::token_hash(c.cookie.split_once('=').unwrap().1),
        },
        coded,
    };
    let me = user(&t, "boss").await.guid;
    let all = |coded: bool| {
        let (db, mut w) = (t.db.clone(), by(coded));
        w.op.guid = me.clone();
        let (carol, alice) = (carol.clone(), alice.clone());
        async move {
            let code = |r: Result<(), TotpError>| r.map_or_else(|e| e.code(), |_| "ok");
            [
                code(db.set_user_password_console(&carol, "h", &w).await.unwrap()),
                code(
                    db.set_user_status_console("dave", 1, &w)
                        .await
                        .unwrap()
                        .map(|_| ()),
                ),
                code(
                    db.set_user_admin_console(&alice, true, &w, &rec())
                        .await
                        .unwrap()
                        .map(|_| ()),
                ),
                code(
                    db.delete_user_console(&carol, &w)
                        .await
                        .unwrap()
                        .map(|_| ()),
                ),
            ]
        }
    };
    assert_eq!(all(false).await, ["totp_code_required"; 4]);
    let mut w = by(false);
    w.op.guid = me.clone();
    let r = t.db.set_user_password_console(&me, "h", &w).await;
    assert!(matches!(r.unwrap(), Err(TotpError::CodeNeeded)));
    // He became the last one the rules rest on after the console had judged that he is not.
    let mut w = by(false);
    w.op.guid = me.clone();
    let r = t.db.set_user_status_console("boss", 0, &w).await.unwrap();
    assert!(matches!(r, Err(TotpError::CodeNeeded)), "{r:?}");
    let r = t.db.set_user_admin_console(&me, false, &w, &rec()).await;
    assert!(matches!(r.unwrap(), Err(TotpError::CodeNeeded)));
    let u = user(&t, "boss").await;
    assert_eq!((u.is_admin, u.status), (true, 1));
    // Another account's session is not the operator's.
    let mut w = by(true);
    w.op.guid = carol.clone();
    let r = t.db.set_user_password_console(&alice, "h", &w).await;
    assert!(matches!(r.unwrap(), Err(TotpError::SignedOut)));
    let g = me.clone();
    t.db.with_conn(|mut c| async move { Ok(totp::lose(&mut c, &g).await?) })
        .await
        .unwrap();
    for coded in [false, true] {
        assert_eq!(all(coded).await, ["not_signed_in"; 4]);
        let mut w = by(coded);
        w.op.guid = me.clone();
        let r = t.db.insert_user_console("eve", "h", &w).await.unwrap();
        assert!(matches!(r, Err(TotpError::SignedOut)));
        // Stopping somebody takes no code, but a session as well.
        let r = t.db.set_user_status_console("carol", 0, &w).await.unwrap();
        assert!(matches!(r, Err(TotpError::SignedOut)));
        let r = t.db.set_user_admin_console(&carol, false, &w, &rec()).await;
        assert!(matches!(r.unwrap(), Err(TotpError::SignedOut)));
    }
    let u = user(&t, "carol").await;
    assert_eq!((u.is_admin, u.status), (true, 1));
    // The password under which a link is confirmed is asked again too.
    let stale = user(&t, "alice").await;
    let now = qrd::now_secs();
    let link = totp::issue_bind_code(&t.db, &alice, now).await.unwrap();
    let e = totp::begin_bind(&t.db, &alice, "alice", &link, now)
        .await
        .unwrap();
    t.db.set_user_password(&alice, "another").await.unwrap();
    let (guard, first) = (&t.limits.totp, code(&unbase32(&e.secret), 0));
    let r = totp::confirm_limited(&t.db, guard, &stale, &link, &first, rec(), now).await;
    assert!(matches!(r, Err(TotpError::BadBindCode)));
    let fresh = user(&t, "alice").await;
    totp::confirm_limited(&t.db, guard, &fresh, &link, &first, rec(), now)
        .await
        .unwrap();
}

/// An unlocked browser, inside the password window: one's own password takes the old one every
/// time, and with an authenticator a code or a recovery code as well. Nothing else of one's own
/// is open to the window alone either, except what only takes away.
#[tokio::test]
async fn ones_own_password_takes_the_old_one_every_time() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (key, rec) = enrol(&t, "boss").await;
    let c = Console::open(&t, "boss", json!({ "recovery": rec[0] })).await;
    let open = |c: Console, v: Value| async move {
        let b = c.yes("user_totp_link", "alice", v).await;
        assert!(b["windows"]["l2"].as_u64().unwrap() > 200);
    };
    open(c.clone(), with(&code(&key, -1))).await;
    let h = user(&t, "boss").await.password;
    let new = |more: Value| {
        let mut v = json!({ "new_password": OTHER_PW });
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        v
    };
    c.no("user_passwd", "boss", new(json!({})), "elevate").await;
    // A code does not stand in for the password, and is not used up.
    let now = code(&key, 0);
    let v = new(json!({ "totp_code": now }));
    c.no("user_passwd", "boss", v, "elevate").await;
    let v = new(json!({"password": "not it", "totp_code": now}));
    c.no("user_passwd", "boss", v, "wrong_password").await;
    let v = new(json!({ "password": PW }));
    c.no("user_passwd", "boss", v, "totp_code_required").await;
    let v = new(with(&wrong_code(&key)));
    c.no("user_passwd", "boss", v, "wrong_code").await;
    let v = new(json!({"password": PW, "recovery": rec[0]}));
    c.no("user_passwd", "boss", v, "wrong_recovery").await;
    // The rest of what one can do to oneself.
    let bare = json!({"confirm": "boss", "code": "123456"});
    for act in [
        "user_totp_begin",
        "user_totp_off",
        "user_totp_recovery",
        "user_totp_unlock",
        "user_totp_cancel",
        "user_admin",
        "user_delete",
    ] {
        c.no(act, "boss", bare.clone(), "elevate").await;
    }
    let u = user(&t, "boss").await;
    assert_eq!((&u.password, u.is_admin), (&h, true));
    assert_eq!(console_me(&t, &c.cookie).await, StatusCode::OK);
    // A recovery code is for oneself only.
    let v = new(json!({"password": PW, "recovery": rec[1]}));
    c.no("user_passwd", "carol", v.clone(), "totp_code_required")
        .await;
    c.yes("user_passwd", "boss", v).await;
    assert_ne!(user(&t, "boss").await.password, h);
    assert_eq!(console_me(&t, &c.cookie).await, StatusCode::UNAUTHORIZED);
    // With a code.
    t.db.set_user_password(&u.guid, &h).await.unwrap();
    let c = Console::open(&t, "boss", json!({ "recovery": rec[2] })).await;
    c.yes("user_passwd", "boss", new(with(&now))).await;
    // Without an authenticator: the password.
    let c = Console::open(&t, "carol", json!({})).await;
    let v = json!({"password": PW, "new_password": OTHER_PW});
    c.yes("user_passwd", "alice", v).await;
    c.no("user_passwd", "carol", new(json!({})), "elevate")
        .await;
    c.yes("user_passwd", "carol", new(json!({ "password": PW })))
        .await;
}

/// Runs `f` until it has been polled `polls` times and drops it there, as the server does with a
/// request whose connection has gone. True if it was finished by then.
async fn hang_up_after<F: std::future::Future>(polls: usize, f: F) -> bool {
    let (mut f, mut n) = (Box::pin(f), 0);
    std::future::poll_fn(move |cx| {
        n += 1;
        match f.as_mut().poll(cx) {
            std::task::Poll::Ready(_) => std::task::Poll::Ready(true),
            _ if n >= polls => std::task::Poll::Ready(false),
            _ => std::task::Poll::Pending,
        }
    })
    .await
}

/// Waits until `sql` gives the same number for a while.
async fn settled(t: &T, sql: &str) -> i64 {
    let (mut last, mut same) = (-1, 0);
    while same < 20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let n = count(&t.db, sql).await;
        same = if n == last { same + 1 } else { 0 };
        last = n;
    }
    last
}

/// A console write whose client hangs up is made with its record and its alarm, or not at all.
#[tokio::test]
async fn a_write_is_recorded_whoever_hangs_up() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    c.yes("user_totp_link", "alice", with(&code(&key, 0))).await;
    let h = account::hash_password(PW).unwrap();
    let mut cut = 0;
    for i in 1..=60 {
        let name = format!("cut{i}");
        t.db.insert_user(&name, &h, false).await.unwrap();
        // Early every other time, the others later and later.
        let polls = if i % 2 == 0 { 1 } else { i };
        cut += i32::from(!hang_up_after(polls, c.act("user_disable", &name, json!({}))).await);
    }
    assert!(cut > 20, "requests cut off: {cut}");
    let off = "select count(*) from user where name like 'cut%' and status <> 1";
    let made = settled(&t, off).await;
    assert!(made > 5, "changes made: {made}");
    let logged = "select count(*) from user where name like 'cut%' and status <> 1 and name in
        (select target from qrd_admin_oplog where action = 'user_disable' and result = 'ok')";
    assert_eq!(settled(&t, logged).await, made, "in the operation log");
    let told = "select count(*) from audit_alarm where typ = 2004 and info like '%user_disable%'";
    assert_eq!(settled(&t, told).await, made, "alarms");
}

/// The same for the page behind a setup link.
#[tokio::test]
async fn a_confirmed_binding_is_recorded_whoever_hangs_up() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "boss").await;
    let c = Console::open(&t, "boss", json!({"code": code(&key, 0)})).await;
    let h = account::hash_password(PW).unwrap();
    for i in 1..=16 {
        let name = format!("cut{i}");
        t.db.insert_user(&name, &h, false).await.unwrap();
        later(&t, "boss").await;
        let b = c.yes("user_totp_link", &name, with(&code(&key, 0))).await;
        let link = b["bind_code"].as_str().unwrap().to_owned();
        let v = json!({"bind_code": link, "password": PW});
        let uri = format!("{SETUP}begin");
        let (_, _, b) = send(&t.console, "POST", &uri, Some(&v), &some_ip(), &CONSOLE).await;
        let new = unbase32(b["secret"].as_str().unwrap());
        let v = json!({"bind_code": link, "password": PW, "code": code(&new, 0)});
        let (uri, ip) = (format!("{SETUP}confirm"), some_ip());
        hang_up_after(
            i * 3,
            send(&t.console, "POST", &uri, Some(&v), &ip, &CONSOLE),
        )
        .await;
    }
    let on = "select count(*) from qrd_totp x join user u on u.guid = x.user_guid
              where u.name like 'cut%' and x.state = 'on'";
    let made = settled(&t, on).await;
    assert!(made > 2, "bound: {made}");
    let logged = "select count(*) from qrd_admin_oplog where action = 'totp_setup'";
    assert_eq!(settled(&t, logged).await, made, "in the operation log");
    let told = "select count(*) from audit_alarm where typ = 2009 and info like '%cut%'";
    assert_eq!(settled(&t, told).await, made, "alarms");
}

/// Two-step verification and the admin flag: a change that cannot be recorded is not made.
#[tokio::test]
async fn no_change_without_its_record() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let h = account::hash_password(PW).unwrap();
    for name in ["bound", "linked", "plain"] {
        t.db.insert_user(name, &h, false).await.unwrap();
    }
    new_admin(&t, "carol").await;
    enrol(&t, "bound").await;
    let begun = c
        .yes("user_totp_begin", "plain", with(&code(&key, 0)))
        .await;
    let first = unbase32(begun["enrol"]["secret"].as_str().unwrap());
    later(&t, "boss").await;
    let b = c
        .yes("user_totp_link", "linked", with(&code(&key, 0)))
        .await;
    let link = b["bind_code"].as_str().unwrap().to_owned();
    let v = json!({"bind_code": link, "password": PW});
    let (_, b) = setup_post(&t, "begin", v).await;
    let second = unbase32(b["secret"].as_str().unwrap());
    let g = user(&t, "bound").await.guid;
    let s = totp::status(&t.db, &g).await.unwrap();
    let guard = &t.limits.totp;
    let locked = totp::limit_key(&g, s.created_at);
    while guard.locked(&locked).is_none() {
        assert!(guard.begin(&locked));
    }

    let trigger = "create trigger no_log before insert on qrd_admin_oplog
                   begin select raise(abort, 'no room'); end";
    run(&t, trigger).await;
    let tables = [
        "select coalesce(group_concat(hex(user_guid) || state || created_at), '') from qrd_totp",
        "select coalesce(group_concat(hex(code_hash)), '') from qrd_totp_recovery",
        "select coalesce(group_concat(hex(code_hash)), '') from qrd_totp_bind",
        "select coalesce(group_concat(hex(secret)), '') from qrd_totp_next",
        "select group_concat(name || is_admin) from user",
    ];
    let all = || async {
        let mut out = vec![];
        for sql in tables {
            let v: String =
                t.db.with_conn(|mut c| async move {
                    Ok(sqlx::query(sql).fetch_one(c.deref_mut()).await?.get(0))
                })
                .await
                .unwrap();
            out.push(v);
        }
        out
    };
    let before = all().await;
    let refused = |act: &'static str, name: &'static str, more: Value| {
        let (t, c, key) = (&t, &c, &key);
        async move {
            later(t, "boss").await;
            let mut v = json!({"password": PW, "totp_code": code(key, 0), "confirm": name});
            v.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            let (s, b) = c.act(act, name, v).await;
            assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{act} {name}: {b}");
        }
    };
    refused("user_totp_begin", "bound", json!({})).await;
    refused("user_totp_begin", "bound", json!({"lost": true})).await;
    refused("user_totp_link", "bound", json!({})).await;
    refused("user_totp_recovery", "bound", json!({})).await;
    refused("user_totp_off", "bound", json!({})).await;
    refused("user_totp_unlock", "bound", json!({})).await;
    refused("user_totp_cancel", "linked", json!({})).await;
    let v = json!({"code": code(&first, 0)});
    refused("user_totp_confirm", "plain", v).await;
    refused("user_admin", "linked", json!({"on": true})).await;
    refused("user_admin", "carol", json!({"on": false})).await;
    let v = json!({"bind_code": link, "password": PW, "code": code(&second, 0)});
    let (s, _) = setup_post(&t, "confirm", v).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(all().await, before);
    assert!(guard.locked(&locked).is_some(), "still locked");

    run(&t, "drop trigger no_log").await;
    let v = json!({"bind_code": link, "password": PW, "code": code(&second, 0)});
    let (s, b) = setup_post(&t, "confirm", v).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// The page says that a used link may mean "it is on". The server does not: a used link and one
/// that never was get the same answers, with the right password or without.
#[tokio::test]
async fn a_used_link_tells_nothing() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let b = c.yes("user_totp_link", "alice", with(&code(&key, 0))).await;
    let link = b["bind_code"].as_str().unwrap().to_owned();
    let v = json!({"bind_code": link, "password": PW});
    let (_, b) = setup_post(&t, "begin", v).await;
    let new = unbase32(b["secret"].as_str().unwrap());
    let confirm = json!({"bind_code": link, "password": PW, "code": code(&new, 0)});
    let (s, _) = setup_post(&t, "confirm", confirm.clone()).await;
    assert_eq!(s, StatusCode::OK);
    for what in ["look", "begin", "confirm"] {
        for password in [PW, "not it"] {
            let mut v = confirm.clone();
            v["password"] = json!(password);
            let used = setup_post(&t, what, v.clone()).await;
            v["bind_code"] = json!("AAAA-BBBB-CCCC-DDDD");
            assert_eq!(used, setup_post(&t, what, v).await, "{what}");
            assert_eq!(used.0, StatusCode::UNAUTHORIZED);
            assert_eq!(used.1, json!({"error": "wrong_bind_code"}));
        }
    }
}

/// What a browser sends again by itself, after a connection that ended without an answer, is not
/// carried out twice, and the page can tell.
#[tokio::test]
async fn a_request_sent_again_is_not_carried_out_again() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let again = |id: &'static str, v: Value| {
        let c = c.clone();
        async move {
            let hs = [
                CONSOLE[0],
                CONSOLE[1],
                ("cookie", c.cookie.as_str()),
                ("x-qrd-csrf", c.csrf.as_str()),
                ("x-qrd-once", id),
            ];
            let uri = "/admin/api/action";
            let (s, _, b) = send(&c.app, "POST", uri, Some(&v), &some_ip(), &hs).await;
            (s, b["error"].as_str().unwrap_or("").to_owned())
        }
    };
    let mut v = with(&code(&key, 0));
    v["action"] = json!("user_totp_link");
    v["name"] = json!("alice");
    let first = again("0123456789abcdef-1", v.clone()).await;
    assert_eq!(first.0, StatusCode::OK);
    let second = again("0123456789abcdef-1", v.clone()).await;
    assert_eq!(second, (StatusCode::CONFLICT, "repeated".to_owned()));
    // Another submission is judged as such; the first one's code still counts for a while.
    v.as_object_mut().unwrap().remove("totp_code");
    assert_eq!(again("0123456789abcdef-2", v).await.0, StatusCode::OK);
    let logged = "select count(*) from qrd_admin_oplog where action = 'user_totp_link'";
    assert_eq!(count(&t.db, logged).await, 2);
}

/// A console request whose body is `n` spaces, sent in small pieces, with exactly these headers.
/// The answer, and how much of the body was read for it.
async fn send_spaces(t: &T, uri: &str, n: usize, headers: &[(&str, &str)]) -> (StatusCode, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    let pieces = (0..n).step_by(4096).map(move |at| {
        let piece = vec![b' '; 4096.min(n - at)];
        count.fetch_add(piece.len(), SeqCst);
        Ok::<_, std::io::Error>(piece)
    });
    let body = Body::wrap_stream(hbb_common::futures::stream::iter(pieces));
    let mut b = Request::builder().method("POST").uri(uri);
    for (k, v) in CONSOLE.iter().chain(headers) {
        b = b.header(*k, *v);
    }
    let mut req = b
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let from = SocketAddr::new(some_ip().parse().unwrap(), 40000);
    req.extensions_mut().insert(ConnectInfo(PeerAddr(from)));
    let r = t.console.clone().oneshot(req).await.unwrap();
    (r.status(), taken.load(SeqCst))
}

/// Nobody makes the server hold more than a route takes: what is announced too long is refused
/// unread, and what is not announced is cut off there.
#[tokio::test]
async fn a_body_too_long_is_refused_before_it_is_read() {
    let _e = Env::on();
    let t = setup().await;
    for (uri, most) in [
        ("/admin/api/login", 65536),
        ("/admin/api/totp/bind", 65536),
        ("/admin/api/totp/confirm", 65536),
        ("/admin/api/action", 65536),
        ("/admin/api/elevate", 65536),
        ("/admin/api/logout", 65536),
        ("/admin/api/release/reissue", 65536),
        ("/account/api/setup/look", 65536),
        ("/account/api/setup/begin", 65536),
        ("/account/api/setup/confirm", 65536),
        ("/admin/api/cert/upload", 131072),
    ] {
        for n in [most + 1, 1024 * 1024 - 1] {
            let long = n.to_string();
            let r = send_spaces(&t, uri, n, &[("content-length", &long)]).await;
            assert_eq!(r, (StatusCode::PAYLOAD_TOO_LARGE, 0), "{uri} {n}");
        }
        let r = send_spaces(&t, uri, 10, &[("transfer-encoding", "chunked")]).await;
        assert_eq!(r, (StatusCode::BAD_REQUEST, 0), "{uri} in chunks");
        // Neither: no body in HTTP/1.1, and no way around the limit in any other.
        let (s, taken) = send_spaces(&t, uri, 1024 * 1024, &[]).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{uri} without a length");
        assert!(taken <= most + 2 * 4096, "{uri}: {taken} read");
        // Just as long as may be: read to the end, and the route itself judges it.
        let long = most.to_string();
        let (s, taken) = send_spaces(&t, uri, most, &[("content-length", &long)]).await;
        assert_eq!(taken, most, "{uri}");
        assert_ne!(s, StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
    }
    // The upload of an installer: longer, and who sends it is asked before any of it is read.
    let long = (4 * 1024 * 1024).to_string();
    let uri = "/admin/api/release/upload";
    let r = send_spaces(&t, uri, 4 * 1024 * 1024, &[("content-length", &long)]).await;
    assert_eq!(r, (StatusCode::UNAUTHORIZED, 0));
}

/// A request without a body, and one as long as a route takes, are carried out.
#[tokio::test]
async fn no_body_and_the_longest_body_are_taken() {
    let _e = Env::on();
    let t = setup().await;
    let mut v = json!({"username": "boss", "password": PW, "pad": ""});
    let pad = 65536 - v.to_string().len();
    v["pad"] = json!("x".repeat(pad));
    assert_eq!(v.to_string().len(), 65536);
    let uri = "/admin/api/login";
    let (s, h, b) = send(&t.console, "POST", uri, Some(&v), IP, &CONSOLE).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (cookie, csrf) = (cookie_of(&h), b["csrf"].as_str().unwrap().to_owned());
    assert_eq!(console_me(&t, &cookie).await, StatusCode::OK);
    let hs = [
        CONSOLE[0],
        CONSOLE[1],
        ("cookie", cookie.as_str()),
        ("x-qrd-csrf", csrf.as_str()),
    ];
    let uri = "/admin/api/logout";
    let (s, _, _) = send(&t.console, "POST", uri, None, IP, &hs).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(console_me(&t, &cookie).await, StatusCode::UNAUTHORIZED);
}

/// One source that has the server hold all the request bodies it may leaves the others theirs:
/// their heartbeats, sign-ins and the console go on. What it held is given back when it hangs up.
#[tokio::test]
async fn one_source_does_not_take_the_others_bodies() {
    let _e = Env::on();
    let t = setup().await;
    let state = crate::api::ApiState::new(t.db.clone(), None, t.limits.clone());
    let app = crate::api::router(state, t.qrd.clone()).merge(t.console.clone());
    let from = |ip: &str| ConnectInfo(PeerAddr(SocketAddr::new(ip.parse().unwrap(), 40000)));
    let mb = hyper::body::Bytes::from(vec![b' '; 1024 * 1024 - 1]);
    // Address books that never end, 200 MB of them, from one IPv6 /64, and small ones for what
    // is left over.
    let (mut open, mut under_way) = (vec![], vec![]);
    for i in 0..240 {
        let (mut tx, body) = Body::channel();
        let mut req = Request::post("/api/ab")
            .header("content-type", "application/json")
            .header("content-length", "1048576")
            .body(body)
            .unwrap();
        let ip = format!("2001:db8:66:1::{:x}", i + 1);
        req.extensions_mut().insert(from(&ip));
        tx.try_send_data(if i < 200 { mb.clone() } else { mb.slice(..16) })
            .unwrap();
        open.push(tx);
        under_way.push(tokio::spawn(app.clone().oneshot(req)));
    }
    // Those over its share are answered; the rest wait for the end of their body.
    let busy = |under_way: &[tokio::task::JoinHandle<_>]| {
        under_way.iter().filter(|h| h.is_finished()).count()
    };
    let until = Instant::now() + Duration::from_secs(10);
    while busy(&under_way) < 206 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let v = json!({"id": "100000009", "uuid": "dQ=="});
    let other = "2001:db8:66:2::1";
    let (s, _, b) = send(&app, "POST", "/api/heartbeat", Some(&v), other, &[]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "a heartbeat, unsigned: {b}");
    let v = json!({"username": "boss", "password": PW});
    let uri = "/admin/api/login";
    let (s, _, b) = send(&app, "POST", uri, Some(&v), IP, &CONSOLE).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let v = json!({"username": "boss", "password": "wrong"});
    let (s, _, b) = send(&app, "POST", "/api/login", Some(&v), other, &[]).await;
    assert_ne!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    // It has no share left itself, whichever address of its network it uses.
    let same = "2001:db8:66:1:ffff::1";
    let (s, _, _) = send(&app, "POST", "/api/login", Some(&v), same, &[]).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    for h in &under_way {
        h.abort();
    }
    drop(open);
    for h in under_way {
        let _ = h.await;
    }
    let (s, _, b) = send(&app, "POST", "/api/login", Some(&v), same, &[]).await;
    assert_ne!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
}
