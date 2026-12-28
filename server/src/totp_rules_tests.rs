//! Tests of who has to have two-step verification, and of what replaces a phone for a moment
//! (doc 86a). A child of `totp_admin_tests`, whose helpers it uses.

use super::*;

use crate::database::NewSession;

const OK: StatusCode = StatusCode::OK;

/// An admin made after the rule, however that came about.
async fn made_admin(t: &T, name: &str) {
    let h = account::hash_password(PW).unwrap();
    let g = t.db.insert_user(name, &h, false).await.unwrap();
    t.db.set_user_admin(&g, true).await.unwrap();
}

/// C1, every way in: an admin made since cannot sign in with the password alone while another admin
/// has an authenticator; those from before can, and everybody can while nobody has one.
#[tokio::test]
async fn a_new_admin_is_bound_before_the_password_counts() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "old").await;
    made_admin(&t, "carol").await;
    // A server where nobody has an authenticator is as before. So is the browser entrance.
    assert_eq!(both_say(&t, "carol").await, ["", "totp_not_enabled"]);
    let seat = Console::open(&t, "carol", json!({})).await;
    let (c, key) = boss(&t).await;
    // From then on the open session is over too, and no write slips through it.
    let v = json!({"password": PW, "new_password": "another long one"});
    seat.no("user_create", "eve", v, "not_signed_in").await;
    assert_eq!(both_say(&t, "carol").await, ["totp_must_bind"; 2]);
    assert_eq!(both_say(&t, "old").await, ["", "totp_not_enabled"]);
    assert_eq!(both_say(&t, "alice").await[1], "totp_not_enabled");
    assert_eq!(both_say(&t, "boss").await, ["totp_required"; 2]);
    assert_eq!(c.state("carol").await, "needs");
    // What is typed as a code changes nothing, and a wrong password tells nothing.
    for v in [
        json!({"code": "123456"}),
        json!({"recovery": "AAAA-BBBB-CCCC-DDDD"}),
    ] {
        for (_, why, cookie) in try_both(&t, "carol", &v).await {
            assert_eq!((why.as_str(), cookie), ("totp_must_bind", false));
        }
    }
    for name in ["carol", "old", "nobody"] {
        let (s, _, b) = console_post(&t.console, "login", name, json!({"password": "wrong"})).await;
        assert_eq!(
            (s, &b["error"]),
            (StatusCode::UNAUTHORIZED, &json!("wrong_credentials"))
        );
    }
    // Another admin opens the account; then it signs in with a code.
    later(&t, "boss").await;
    let (ckey, _) = bind(&c, "carol", &code(&key, 0)).await;
    assert_eq!(both_say(&t, "carol").await, ["totp_required"; 2]);
    for (s, why, cookie) in try_both(&t, "carol", &json!({"code": code(&ckey, 1)})).await {
        // The same code twice: the console took it, so the entrance does not.
        assert!((s == OK && cookie) || why == "wrong_code", "{why}");
    }
}

/// C1: a flag taken away and given back does not bring back the time before the rule; nor does
/// turning the authenticator off.
#[tokio::test]
async fn an_old_admin_made_anew_is_a_new_one() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "old").await;
    let (c, key) = boss(&t).await;
    assert_eq!(both_say(&t, "old").await[0], "");
    // The answer of the console begins the binding; leaving it there leaves the account closed.
    let v = |on: bool, code: &str| json!({"password": PW, "confirm": "old", "on": on, "totp_code": code});
    c.yes("user_admin", "old", v(false, "")).await;
    later(&t, "boss").await;
    let b = c.yes("user_admin", "old", v(true, &code(&key, 0))).await;
    assert!(b["enrol"]["secret"].is_string());
    assert_eq!(both_say(&t, "old").await, ["totp_must_bind"; 2]);
    later(&t, "boss").await;
    bind(&c, "old", &code(&key, 0)).await;
    later(&t, "boss").await;
    c.yes("user_totp_off", "old", off("old", &code(&key, 0)))
        .await;
    assert_eq!(both_say(&t, "old").await, ["totp_must_bind"; 2]);
    // Through the command line as well, and there is always a way: a bind code.
    let g = user(&t, "old").await.guid;
    for on in [false, true] {
        t.db.set_user_admin(&g, on).await.unwrap();
    }
    assert!(totp::status(&t.db, &g).await.unwrap().must_bind);
    enrol(&t, "old").await;
    assert_eq!(both_say(&t, "old").await, ["totp_required"; 2]);
    totp::reset(&t.db, &g).await.unwrap();
    assert_eq!(both_say(&t, "old").await[0], "totp_must_bind");
}

/// C1: the rule ends with the last admin who could help. Turned off, reported lost, disabled or no
/// admin any more: nobody else is locked out by it.
#[tokio::test]
async fn nobody_is_locked_out_when_no_admin_can_help() {
    let _e = Env::on();
    let t = setup().await;
    made_admin(&t, "carol").await;
    let g = user(&t, "boss").await.guid;
    for how in ["reset", "lost", "disabled", "demoted"] {
        enrol(&t, "boss").await;
        assert_eq!(both_say(&t, "carol").await[0], "totp_must_bind", "{how}");
        match how {
            "reset" => assert!(totp::reset(&t.db, &g).await.unwrap()),
            "lost" => {
                let g = g.clone();
                let r =
                    t.db.with_conn(|mut c| async move { Ok(totp::lose(&mut c, &g).await?) });
                r.await.unwrap();
            }
            "disabled" => {
                t.db.set_user_status("boss", 0).await.unwrap();
            }
            _ => t.db.set_user_admin(&g, false).await.map(|_| ()).unwrap(),
        }
        assert_eq!(both_say(&t, "carol").await[0], "", "{how}");
        t.db.set_user_status("boss", 1).await.unwrap();
        totp::reset(&t.db, &g).await.unwrap();
    }
    t.db.set_user_admin(&g, true).await.unwrap();
    // Known to be on at the primary only (a backup server, or one that took over): it counts.
    run(
        &t,
        "insert into qrd_totp_mark select guid, 1 from user where name = 'boss'",
    )
    .await;
    assert_eq!(both_say(&t, "carol").await[0], "totp_must_bind");
    assert_eq!(both_say(&t, "boss").await[0], "totp_bind_here");
}

/// C1: the right password at a closed account raises the alarm, at both entrances, and counts
/// towards no lock; the QRDesk client signs in as ever.
#[tokio::test]
async fn a_closed_account_alarms_and_the_client_signs_in() {
    let _e = Env::on();
    let t = setup().await;
    made_admin(&t, "carol").await;
    enrol(&t, "boss").await;
    for _ in 0..12 {
        assert_eq!(both_say(&t, "carol").await, ["totp_must_bind"; 2]);
    }
    let like = "select count(*) > 0 from audit_alarm where info like '%totp_must_bind%' and typ = ";
    eventually(&t.db, &format!("{like}2003"), 1).await;
    eventually(&t.db, &format!("{like}2007"), 1).await;
    std::env::set_var("QRD_LOGIN_PLAIN", "loopback");
    let state = crate::api::ApiState::new(t.db.clone(), None, t.limits.clone());
    let api = crate::api::router(state, t.qrd.clone());
    let v = json!({"username": "carol", "password": PW, "id": "100000001", "uuid": "eA=="});
    let (s, _, b) = send(&api, "POST", "/api/login", Some(&v), "127.0.0.1", &[]).await;
    assert_eq!(s, OK);
    assert!(b["access_token"].is_string(), "{b}");
}

// ------------------------------------------------------------------ sign-in codes (C3)

/// Issues a sign-in code for `name` with a fresh code of `boss`.
async fn temp(t: &T, c: &Console, key: &[u8], name: &str) -> String {
    later(t, "boss").await;
    let b = c.yes("user_totp_temp", name, with(&code(key, 0))).await;
    assert_eq!(b["valid_minutes"], 60);
    b["temp_code"].as_str().unwrap().to_owned()
}

/// What the two entrances answer to password and sign-in code.
async fn with_temp(t: &T, name: &str, temp: &str) -> [String; 2] {
    let v = json!({ "temp": temp });
    try_both(t, name, &v).await.map(|(s, why, cookie)| {
        assert_eq!(cookie, s == OK, "{name}: {why}");
        why
    })
}

/// C3: one sign-in within an hour, at either entrance; the phone and the recovery codes stay as
/// they were, and the code does nothing but sign in.
#[tokio::test]
async fn a_sign_in_code_works_once() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let (ckey, rec) = enrol(&t, "carol").await;
    // The console first, so the entrance comes too late; then the other way round.
    let one = temp(&t, &c, &key, "carol").await;
    assert_eq!(with_temp(&t, "carol", &one).await, ["", "wrong_code"]);
    let two = temp(&t, &c, &key, "carol").await;
    let (s, _, _) = sign_in_with(&t, "carol", &two).await;
    assert_eq!(s, OK);
    assert_eq!(with_temp(&t, "carol", &two).await, ["wrong_code"; 2]);
    // Not in the place of another code, and not for a change on the console.
    let three = temp(&t, &c, &key, "carol").await;
    for k in ["code", "recovery"] {
        for (_, why, cookie) in try_both(&t, "carol", &json!({k: three})).await {
            assert_eq!((why.as_str(), cookie), ("wrong_code", false));
        }
    }
    let hers = Console::open(&t, "carol", json!({ "temp": three.to_lowercase() })).await;
    let four = temp(&t, &c, &key, "carol").await;
    for k in ["totp_code", "recovery", "temp"] {
        let (s, b) = hers
            .act("user_totp_begin", "alice", json!({"password": PW, k: four}))
            .await;
        let why = b["error"].as_str().unwrap();
        assert!(
            s != OK && ["wrong_code", "totp_code_required"].contains(&why),
            "{why}"
        );
    }
    // The phone and the recovery codes work as before.
    assert_eq!(sign_in(&t, "carol", &code(&ckey, 1)).await.0, OK);
    let v = json!({ "recovery": rec[0] });
    assert_eq!(console_in(&t, "carol", v).await.0, OK);
    // An hour, and the password goes with it.
    run(&t, "update qrd_totp_temp set expires_at = 1").await;
    assert_eq!(with_temp(&t, "carol", &four).await, ["wrong_code"; 2]);
    let five = temp(&t, &c, &key, "carol").await;
    let v = json!({"password": "wrong", "temp": five});
    let (_, _, b) = console_post(&t.console, "login", "carol", v).await;
    assert_eq!(b["error"], "wrong_credentials");
    // Somebody else's code, and one for an account without an authenticator.
    enrol(&t, "alice").await;
    assert_eq!(
        with_temp(&t, "alice", &five).await,
        ["not_admin", "wrong_code"]
    );
    later(&t, "boss").await;
    let h = account::hash_password(PW).unwrap();
    t.db.insert_user("bob", &h, false).await.unwrap();
    c.no(
        "user_totp_temp",
        "bob",
        with(&code(&key, 0)),
        "totp_not_enabled",
    )
    .await;
}

async fn sign_in_with(t: &T, name: &str, temp: &str) -> (StatusCode, HeaderMap, Value) {
    let v = json!({"username": name, "password": PW, "temp": temp});
    post(t, "/web/api/login", v).await
}

/// C3: issuing one takes what a change of the account's two-step verification takes, and not for
/// oneself. Nothing is stored otherwise.
#[tokio::test]
async fn a_sign_in_code_takes_the_operators_code() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    new_admin(&t, "dave").await;
    let (c, key) = boss(&t).await;
    enrol(&t, "carol").await;
    enrol(&t, "alice").await;
    let bare = json!({ "password": PW });
    for act in ["user_totp_temp", "user_totp_temp_cancel"] {
        for who in ["carol", "alice"] {
            c.no(act, who, bare.clone(), "totp_code_required").await;
            c.no(act, who, with(&wrong_code(&key)), "wrong_code").await;
        }
        // Without the password, although the window is open: for an admin every time.
        let v = json!({"totp_code": code(&key, 0)});
        c.no(act, "carol", v, "elevate").await;
        let d = Console::open(&t, "dave", json!({})).await;
        d.no(act, "carol", with("123456"), "operator_no_totp").await;
    }
    c.no("user_totp_temp", "boss", with(&code(&key, 0)), "self")
        .await;
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_temp").await, 0);
    // An ordinary account is covered by the code given within five minutes; an admin is not.
    c.yes("user_totp_temp", "alice", with(&code(&key, 0))).await;
    c.yes("user_totp_temp", "alice", bare.clone()).await;
    c.no("user_totp_temp", "carol", bare, "totp_code_required")
        .await;
}

fn nobody() -> crate::database::User {
    Default::default()
}

/// The code signs nobody in. Asked without the entrances, which would lock the account.
async fn refused(t: &T, guid: &[u8], temp: &str, how: &str) {
    let s = NewSession::browser("tok", &nobody(), "b");
    let r = totp::use_temp(&t.db, guid, temp, qrd::now_secs(), s).await;
    assert!(matches!(r, Err(TotpError::BadCode)), "{how}: {r:?}");
}

/// C3: whatever ends the issuer's say or the account's authenticator ends the code, and it stays
/// ended when that is undone.
#[tokio::test]
async fn a_sign_in_code_ends_with_its_issuer_and_the_phone() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    enrol(&t, "carol").await;
    let (_, mut key) = boss(&t).await;
    let g = |n: &'static str| async { user(&t, n).await.guid };
    let (boss, carol) = (g("boss").await, g("carol").await);
    let none = "select count(*) from qrd_totp_temp";
    for how in [
        "reset",
        "disabled",
        "demoted",
        "lost",
        "issuer reset",
        "rebound",
        "withdrawn",
        "again",
    ] {
        let c = Console::open(&t, "boss", json!({"code": code(&key, 0)})).await;
        let old = temp(&t, &c, &key, "carol").await;
        assert_eq!(
            c.get("/admin/api/user/carol").await["totp"]["temp"]["by"],
            "boss"
        );
        match how {
            "reset" => assert!(totp::reset(&t.db, &carol).await.unwrap()),
            "disabled" => {
                t.db.set_user_status("boss", 0).await.unwrap();
                refused(&t, &carol, &old, how).await;
                t.db.set_user_status("boss", 1).await.unwrap();
            }
            "demoted" => {
                for on in [false, true] {
                    t.db.set_user_admin(&boss, on).await.unwrap();
                }
            }
            "lost" => {
                let g = carol.clone();
                let r =
                    t.db.with_conn(|mut c| async move { Ok(totp::lose(&mut c, &g).await?) });
                r.await.unwrap();
            }
            "issuer reset" => assert!(totp::reset(&t.db, &boss).await.unwrap()),
            "rebound" => {
                later(&t, "boss").await;
                bind(&c, "carol", &code(&key, 0)).await;
            }
            "withdrawn" => {
                later(&t, "boss").await;
                c.yes("user_totp_temp_cancel", "carol", with(&code(&key, 0)))
                    .await;
            }
            _ => {
                let new = temp(&t, &c, &key, "carol").await;
                refused(&t, &carol, &old, how).await;
                assert_eq!(with_temp(&t, "carol", &new).await[0], "");
            }
        }
        assert_eq!(count(&t.db, none).await, 0, "{how}");
        for n in ["boss", "carol"] {
            let g = g(n).await;
            totp::reset(&t.db, &g).await.unwrap();
            let (k, _) = enrol(&t, n).await;
            if n == "boss" {
                key = k;
            }
        }
        refused(&t, &carol, &old, how).await;
    }
}

/// C3: wrong ones count with the wrong codes, and issuing one unlocks the account. The code is in
/// no record, alarm or notification.
#[tokio::test]
async fn sign_in_codes_share_the_limit_and_leave_no_trace() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let (akey, _) = enrol(&t, "alice").await;
    let now = qrd::now_secs();
    let g = user(&t, "alice").await.guid;
    for i in 0..10 {
        let (guard, a) = (&t.limits.totp, wrong_code(&akey));
        let r = if i % 2 == 0 {
            totp::limited(
                &t.db,
                guard,
                &g,
                totp::use_temp(
                    &t.db,
                    &g,
                    "AAAA-BBBB",
                    now,
                    NewSession::browser("tok", &nobody(), "b"),
                ),
            )
            .await
            .map(|_| ())
        } else {
            totp::limited(&t.db, guard, &g, totp::use_code(&t.db, &g, &a, now)).await
        };
        assert!(matches!(r, Err(TotpError::BadCode)), "{i}");
    }
    let (_, _, b) = sign_in_with(&t, "alice", "AAAA-BBBB").await;
    assert_eq!(b["error"], "recovery_only");
    let temp = temp(&t, &c, &key, "alice").await;
    assert_eq!(with_temp(&t, "alice", &temp).await[1], "");
    let said = "select count(*) from audit_alarm where typ = 2033 and info like '%\"temp\"%'";
    eventually(&t.db, said, 1).await;
    let how = "select count(*) from audit_alarm where typ = 2006 and info like '%\"temp\"%'";
    eventually(&t.db, how, 1).await;
    assert_eq!(count(&t.db, "select count(*) from qrd_admin_oplog where action = 'user_totp_temp' and target = 'alice'").await, 1);
    for (table, columns) in [
        ("audit_alarm", "info"),
        ("qrd_admin_oplog", "target || result || action"),
    ] {
        let sql = format!("select count(*) from {table} where instr({columns}, '{temp}') > 0");
        assert_eq!(count(&t.db, &sql).await, 0, "{table}");
    }
}

// ------------------------------------------------------------------ who has to have it (C2)

/// The policy as the console sets it, with everything the server asks for.
fn policy(scope: &str, days: i64, names: &[&str], code: &str) -> Value {
    json!({"scope": scope, "days": days, "names": names, "password": PW, "totp_code": code})
}

const POLICY: &str = "user_totp_policy";

/// C2: off at first. Inside the time given an account goes on and is reminded; afterwards it is
/// closed at every entrance and its console sessions end, until another admin opens it.
#[tokio::test]
async fn a_required_account_is_reminded_and_then_closed() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let shown = |c: Console| async move { c.get("/admin/api/users").await["policy"].clone() };
    assert_eq!(shown(c.clone()).await["scope"], "off");
    let carol = Console::open(&t, "carol", json!({})).await;
    assert!(carol.get("/admin/api/me").await["bind_by"].is_null());
    later(&t, "boss").await;
    let b = c
        .yes(POLICY, "", policy("admins", 7, &[], &code(&key, 0)))
        .await;
    assert_eq!(b["without"], json!(["carol"]));
    // Reminded, on signing in and on every page; nothing is closed yet.
    let week = 7 * 86400;
    let left = carol.get("/admin/api/me").await["bind_by"]
        .as_i64()
        .unwrap()
        - qrd::now_secs();
    assert!((week - 60..=week).contains(&left), "{left}");
    let (s, _, b) = console_post(&t.console, "login", "carol", json!({})).await;
    assert!(s == OK && b["bind_by"].is_i64(), "{b}");
    assert!(
        c.get("/admin/api/me").await["bind_by"].is_null(),
        "she has one"
    );
    assert_eq!(both_say(&t, "alice").await[1], "totp_not_enabled");
    // The time is over. An ordinary account is not covered.
    run(&t, "update qrd_totp_policy set due = 1").await;
    let v = json!({"password": PW, "new_password": "another long one"});
    carol.no("user_create", "eve", v, "not_signed_in").await;
    assert_eq!(both_say(&t, "carol").await, ["totp_must_bind"; 2]);
    assert_eq!(both_say(&t, "alice").await[1], "totp_not_enabled");
    assert_eq!(both_say(&t, "boss").await, ["totp_required"; 2]);
    // Another admin opens it.
    later(&t, "boss").await;
    bind(&c, "carol", &code(&key, 0)).await;
    assert_eq!(both_say(&t, "carol").await, ["totp_required"; 2]);
    // Everybody, or some, at once; and nobody again.
    for (scope, names, closed) in [
        ("all", vec![], true),
        ("some", vec!["alice"], true),
        ("some", vec!["boss"], false),
        ("off", vec![], false),
    ] {
        later(&t, "boss").await;
        c.yes(POLICY, "", policy(scope, 0, &names, &code(&key, 0)))
            .await;
        let want = if closed {
            "totp_must_bind"
        } else {
            "totp_not_enabled"
        };
        assert_eq!(both_say(&t, "alice").await[1], want, "{scope} {names:?}");
        assert_eq!(shown(c.clone()).await["names"], json!(names));
    }
    assert_eq!(
        count(&t.db, "select count(*) from qrd_totp_policy_user").await,
        0
    );
    let told = "select count(*) from qrd_admin_oplog where action = 'user_totp_policy' and target like 'admins (7 days)'";
    assert_eq!(count(&t.db, told).await, 1);
}

/// C2: takes the password and a code every time, from an admin who has it; and sound values.
#[tokio::test]
async fn setting_the_policy_takes_password_and_code() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    // A code given for an ordinary account does not cover this.
    c.yes("user_totp_link", "alice", with(&code(&key, -1)))
        .await;
    for scope in ["admins", "all", "off"] {
        c.no(POLICY, "", policy(scope, 0, &[], ""), "totp_code_required")
            .await;
        c.no(
            POLICY,
            "",
            policy(scope, 0, &[], &wrong_code(&key)),
            "wrong_code",
        )
        .await;
        let mut v = policy(scope, 0, &[], "");
        v["recovery"] = json!("AAAA-BBBB-CCCC-DDDD");
        c.no(POLICY, "", v, "totp_code_required").await;
        let mut v = policy(scope, 0, &[], &code(&key, 0));
        v["password"] = json!("");
        c.no(POLICY, "", v, "elevate").await;
        // An admin without it cannot make others have it, themselves included, nor take it back.
        let carol = Console::open(&t, "carol", json!({})).await;
        carol
            .no(
                POLICY,
                "",
                policy(scope, 0, &[], "123456"),
                "operator_no_totp",
            )
            .await;
    }
    for v in [
        policy("everybody", 0, &[], ""),
        policy("all", 1, &[], ""),
        policy("all", -7, &[], ""),
        policy("some", 7, &[], ""),
    ] {
        c.no(POLICY, "", v, "bad_value").await;
    }
    // A name that does not exist: nothing changes, the policy before included.
    c.yes(POLICY, "", policy("admins", 30, &[], &code(&key, 0)))
        .await;
    later(&t, "boss").await;
    let v = policy("some", 0, &["alice", "nobody"], &code(&key, 0));
    c.no(POLICY, "", v, "no_such_user").await;
    let p = c.get("/admin/api/users").await["policy"].clone();
    assert_eq!(
        (&p["scope"], &p["days"], &p["by"]),
        (&json!("admins"), &json!(30), &json!("boss"))
    );
    assert_eq!(
        count(&t.db, "select count(*) from qrd_totp_policy_user").await,
        0
    );
    // Judged again in the transaction: the seat may have gone meanwhile.
    let op = totp::Operator {
        guid: user(&t, "boss").await.guid,
        name: "boss".into(),
        session: "gone".into(),
    };
    let scope = crate::totp_policy::Scope::Off;
    let r = crate::totp_policy::set(&t.db, &op, scope, 0, &[], &rec(), 1).await;
    assert!(matches!(r, Err(TotpError::SignedOut)));
}

/// C2: required at once of everybody, and then the only admin who has it loses it: the others are
/// not locked out, and neither is that one.
#[tokio::test]
async fn a_policy_locks_nobody_out_when_no_admin_can_help() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    later(&t, "boss").await;
    c.yes(POLICY, "", policy("all", 0, &[], &code(&key, 0)))
        .await;
    assert_eq!(both_say(&t, "carol").await[0], "totp_must_bind");
    // One's own is not turned off behind one's back, either: the last one goes, the rule rests.
    totp::reset(&t.db, &user(&t, "boss").await.guid)
        .await
        .unwrap();
    for n in ["carol", "boss"] {
        assert_eq!(both_say(&t, n).await[0], "", "{n}");
    }
    enrol(&t, "carol").await;
    assert_eq!(both_say(&t, "boss").await[0], "totp_must_bind");
}

// ------------------------------------------------------------------ one's own phone (C4)

/// A browser signed in at the entrance.
struct Web<'a> {
    t: &'a T,
    cookie: String,
    csrf: String,
}

impl<'a> Web<'a> {
    async fn open(t: &'a T, name: &str, code: &str) -> Web<'a> {
        let (s, h, b) = sign_in(t, name, code).await;
        assert_eq!(s, OK, "{b}");
        let cookie = cookie_of(&h);
        let csrf = web::csrf_for(cookie.split_once('=').unwrap().1);
        Web { t, cookie, csrf }
    }

    async fn own(&self, what: &str, v: Value) -> (StatusCode, Value) {
        self.own_with(what, v, &self.csrf).await
    }

    async fn own_with(&self, what: &str, v: Value, csrf: &str) -> (StatusCode, Value) {
        let uri = format!("/web/api/own/{what}");
        let hs = [
            ("origin", ORIGIN),
            ("cookie", self.cookie.as_str()),
            ("x-qrd-csrf", csrf),
        ];
        let (s, _, b) = send(&self.t.app, "POST", &uri, Some(&v), &some_ip(), &hs).await;
        (s, b)
    }

    async fn no(&self, what: &str, v: Value, why: &str) {
        let (s, b) = self.own(what, v).await;
        assert!(s != OK && b["error"] == why, "{what}: {s} {b}, not {why}");
    }

    async fn alive(&self) -> bool {
        let hs = [("cookie", self.cookie.as_str())];
        let (s, _, _) = send(&self.t.app, "GET", "/web/api/me", None, &some_ip(), &hs).await;
        s == OK
    }
}

/// C4: an ordinary account moves to a new phone. The old one works until the new one is confirmed;
/// then every browser sign-in ends, and the client's stays.
#[tokio::test]
async fn an_account_replaces_its_own_phone() {
    let _e = Env::on();
    let t = setup().await;
    let (old, rec) = enrol(&t, "alice").await;
    let w = Web::open(&t, "alice", &code(&old, -1)).await;
    let (g, api) = (
        user(&t, "alice").await.guid,
        crate::database::TokenKind::Api,
    );
    let end = "2099-01-01 00:00:00";
    t.db.insert_token("client", api, "l", &g, "1", end)
        .await
        .unwrap();
    let (s, b) = w.own("begin", with_code(&code(&old, 0))).await;
    assert_eq!(s, OK, "{b}");
    let new = unbase32(b["secret"].as_str().unwrap());
    let bind_code = b["bind_code"].as_str().unwrap();
    // Not shown to the admins as a link of theirs.
    let (c, _) = boss(&t).await;
    assert!(c.get("/admin/api/user/alice").await["totp"]["link"].is_null());
    let confirm = |password: &'static str, c: String| {
        let v =
            json!({"username": "alice", "password": password, "bind_code": bind_code, "code": c});
        async move { v }
    };
    let v = confirm("wrong", code(&new, 0)).await;
    assert_eq!(
        post(&t, "/web/api/totp/confirm", v).await.2["error"],
        "wrong_credentials"
    );
    let v = confirm(PW, wrong_code(&new)).await;
    assert_eq!(
        post(&t, "/web/api/totp/confirm", v).await.2["error"],
        "wrong_code"
    );
    assert!(w.alive().await);
    assert_eq!(
        sign_in(&t, "alice", &code(&old, 1)).await.0,
        OK,
        "the old one still works"
    );
    let v = confirm(PW, code(&new, 0)).await;
    let (s, _, b) = post(&t, "/web/api/totp/confirm", v.clone()).await;
    assert_eq!(
        (s, b["recovery"].as_array().map(Vec::len)),
        (OK, Some(10)),
        "{b}"
    );
    assert!(!w.alive().await);
    let tokens = "select count(*) from user_token where kind not in ('web', 'webctl')";
    assert_eq!(count(&t.db, tokens).await, 1, "the client stays");
    assert_ne!(post(&t, "/web/api/totp/confirm", v).await.0, OK, "once");
    // The old phone and the old recovery codes are over.
    later(&t, "alice").await;
    assert_ne!(sign_in(&t, "alice", &code(&old, 0)).await.0, OK);
    let v = json!({"username": "alice", "password": PW, "recovery": rec[0]});
    assert_ne!(post(&t, "/web/api/login", v).await.0, OK);
    assert_eq!(sign_in(&t, "alice", &code(&new, 1)).await.0, OK);
    // Not an admin's doing: made an admin later, the account has to bind again.
    let mine = "select by_admin from qrd_totp t join user u on u.guid = t.user_guid where u.name = 'alice'";
    assert_eq!(count(&t.db, mine).await, 0);
    assert_eq!(
        count(
            &t.db,
            "select count(*) from qrd_admin_oplog where action = 'totp_setup' and admin = 'alice'"
        )
        .await,
        1
    );
}

fn with_code(code: &str) -> Value {
    json!({"password": PW, "code": code})
}

/// C4: neither the sign-in, nor the password, nor the code alone; not across sites; not for an
/// admin; and a sign-in code is none.
#[tokio::test]
async fn ones_own_changes_take_password_and_code() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let w = Web::open(&t, "alice", &code(&key, -1)).await;
    let stored = "select count(*) from qrd_totp_bind";
    for what in ["begin", "recovery"] {
        w.no(what, json!({ "password": PW }), "totp_code_required")
            .await;
        w.no(what, with_code(&wrong_code(&key)), "wrong_code").await;
        w.no(
            what,
            json!({"password": PW, "recovery": "AAAA-BBBB-CCCC-DDDD"}),
            "wrong_code",
        )
        .await;
        w.no(
            what,
            json!({"password": PW, "temp": "AAAA-BBBB"}),
            "totp_code_required",
        )
        .await;
        w.no(what, json!({ "code": code(&key, 0) }), "empty").await;
        w.no(
            what,
            json!({"password": "wrong", "code": code(&key, 0)}),
            "wrong_credentials",
        )
        .await;
        // Not to be locked by this test; that they count is the business of others.
        t.limits.web_login.clear("alice", IP.parse().unwrap());
        let (s, b) = w.own_with(what, with_code(&code(&key, 0)), "00").await;
        assert_eq!((s, &b["error"]), (StatusCode::FORBIDDEN, &json!("csrf")));
        let gone = Web {
            t: &t,
            cookie: "__Host-qrd_web=x".into(),
            csrf: web::csrf_for("x"),
        };
        gone.no(what, with_code(&code(&key, 0)), "not_signed_in")
            .await;
    }
    assert_eq!(count(&t.db, stored).await, 0);
    // An admin does this on the console.
    let (bkey, _) = enrol(&t, "boss").await;
    let b = Web::open(&t, "boss", &code(&bkey, -1)).await;
    for what in ["begin", "recovery"] {
        b.no(what, with_code(&code(&bkey, 0)), "use_console").await;
    }
    let hs = [("cookie", b.cookie.as_str())];
    let (_, _, me) = send(&t.app, "GET", "/web/api/me", None, IP, &hs).await;
    assert_eq!(me["own"], false);
    // What was begun ends with the old authenticator, and with the password.
    for how in ["reset", "admin", "password"] {
        let u = user(&t, "alice").await;
        totp::reset(&t.db, &u.guid).await.unwrap();
        let (key, _) = enrol(&t, "alice").await;
        let w = Web::open(&t, "alice", &code(&key, -1)).await;
        let (s, begun) = w.own("begin", with_code(&code(&key, 0))).await;
        assert_eq!(s, OK, "{how}: {begun}");
        let new = unbase32(begun["secret"].as_str().unwrap());
        let v = json!({"username": "alice", "password": PW, "bind_code": begun["bind_code"], "code": code(&new, 0)});
        match how {
            // The state alone, so that nothing else ends it.
            "reset" => run(&t, "update qrd_totp set state = 'off' where user_guid = (select guid from user where name = 'alice')").await,
            "admin" => {
                assert!(t.db.set_user_admin(&u.guid, true).await.is_ok());
                assert!(t.db.set_user_admin(&u.guid, false).await.is_ok());
            }
            _ => {
                let h = account::hash_password("another long one").unwrap();
                t.db.set_user_password(&u.guid, &h).await.unwrap();
            }
        }
        let (s, _, b) = post(&t, "/web/api/totp/confirm", v).await;
        assert_ne!(s, OK, "{how}: {b}");
    }
}

/// C4: new recovery codes. The old ones are void, the phone and the sign-ins stay, and the change
/// is recorded and told without the codes.
#[tokio::test]
async fn an_account_renews_its_recovery_codes() {
    let _e = Env::on();
    let t = setup().await;
    let (key, rec) = enrol(&t, "alice").await;
    let w = Web::open(&t, "alice", &code(&key, -1)).await;
    // One of the old ones is proof enough: the phone may be gone.
    let (s, b) = w
        .own("recovery", json!({"password": PW, "recovery": rec[0]}))
        .await;
    assert_eq!(s, OK, "{b}");
    let new: Vec<String> = serde_json::from_value(b["recovery"].clone()).unwrap();
    assert_eq!(new.len(), 10);
    assert!(w.alive().await);
    let by = |c: &str| json!({"username": "alice", "password": PW, "recovery": c});
    assert_ne!(post(&t, "/web/api/login", by(&rec[1])).await.0, OK);
    assert_eq!(post(&t, "/web/api/login", by(&new[0])).await.0, OK);
    assert_eq!(sign_in(&t, "alice", &code(&key, 0)).await.0, OK);
    let told = "select count(*) from audit_alarm where typ = 2033 and info like '%\"recovery\"%'";
    eventually(&t.db, told, 1).await;
    let logged = "select count(*) from qrd_admin_oplog where action = 'totp_own_recovery' and admin = 'alice' and target = 'alice'";
    assert_eq!(count(&t.db, logged).await, 1);
    for c in new.iter().chain(&rec) {
        let sql = format!("select count(*) from audit_alarm where instr(info, '{c}') > 0");
        assert_eq!(count(&t.db, &sql).await, 0);
    }
}

// ------------------------------------------------------------------ the rules cannot be shaken off

/// The admin `old`, without two-step verification, has the password only. While `boss` is the one
/// who has it, `old` cannot take `boss` out of the way in order to be rid of the policy.
#[tokio::test]
async fn the_password_alone_does_not_remove_an_admin_who_has_it() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "old").await;
    new_admin(&t, "plain").await;
    let (c, key) = boss(&t).await;
    later(&t, "boss").await;
    c.yes(POLICY, "", policy("admins", 7, &[], &code(&key, 0)))
        .await;
    let old = Console::open(&t, "old", json!({})).await;
    let sure = |name: &str| json!({"password": PW, "confirm": name, "on": false});
    let removals = ["user_disable", "user_admin", "user_delete"];
    for act in removals {
        old.no(act, "boss", sure("boss"), "operator_no_totp").await;
    }
    // Nor anything else that would end it.
    for act in [
        "user_totp_off",
        "user_totp_begin",
        "user_totp_link",
        "user_totp_recovery",
        "user_totp_temp",
    ] {
        let mut v = sure("boss");
        v["lost"] = json!(true);
        old.no(act, "boss", v, "operator_no_totp").await;
    }
    // A new password and ended sign-ins leave the authenticator where it was.
    old.yes("token_revoke", "", json!({"password": PW, "user": "boss"}))
        .await;
    let v = json!({"password": PW, "new_password": PW});
    old.yes("user_passwd", "boss", v).await;
    run(&t, "update qrd_totp_policy set due = 1").await;
    assert_eq!(both_say(&t, "old").await[0], "totp_must_bind");
    assert_eq!(both_say(&t, "boss").await[0], "totp_required");
    run(&t, "delete from qrd_totp_policy").await;
    // Known to be on at the server this one took over from: it holds the rules as well.
    let old = Console::open(&t, "old", json!({})).await;
    run(
        &t,
        "insert into qrd_totp_mark select guid, 1 from user where name = 'plain'",
    )
    .await;
    for act in removals {
        old.no(act, "plain", sure("plain"), "operator_no_totp")
            .await;
    }
    run(&t, "delete from qrd_totp_mark").await;
    // As ever: an admin who has none either; and whoever has it stops anybody without a code.
    old.yes("user_disable", "plain", sure("plain")).await;
    enrol(&t, "plain").await;
    t.db.set_user_status("plain", 1).await.unwrap();
    later(&t, "boss").await;
    let c = Console::open(&t, "boss", json!({"code": code(&key, 0)})).await;
    c.yes("user_disable", "plain", sure("plain")).await;
    t.db.set_user_status("plain", 1).await.unwrap();
    c.yes("user_admin", "plain", sure("plain")).await;
    // The command line does everything.
    let g = user(&t, "boss").await.guid;
    t.db.set_user_status_keep_admin("boss", 0).await.unwrap();
    t.db.set_user_admin_keep_admin(&g, false).await.unwrap();
    t.db.delete_user_keep_admin(&g).await.unwrap();
}

/// Disabling oneself as the last admin who has it ends the rules, so an open page of the console,
/// inside the password window too, is not enough: it takes a code.
#[tokio::test]
async fn the_last_one_who_holds_the_rules_needs_a_code_to_go() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let status = || async { user(&t, "boss").await.status };
    c.no(
        "user_disable",
        "boss",
        json!({ "password": PW }),
        "totp_code_required",
    )
    .await;
    // The password window is open now; the code is asked for all the same.
    c.no("user_disable", "boss", json!({}), "totp_code_required")
        .await;
    let bad = with(&wrong_code(&key));
    c.no("user_disable", "boss", bad, "wrong_code").await;
    assert_eq!(status().await, 1);
    assert!(!totp::rules_rest(&t.db).await.unwrap());
    // Whom it was about is on record for each of the three.
    let refused = "select count(*) from qrd_admin_oplog where action = 'user_disable' and target = 'boss' and result = 'failed 403'";
    assert_eq!(count(&t.db, refused).await, 3);
    c.yes("user_disable", "boss", with(&code(&key, 0))).await;
    assert_eq!(status().await, 0);
    assert!(totp::rules_rest(&t.db).await.unwrap());
    // His session is over; the other admin sees what was done.
    let v = json!({ "password": PW });
    c.no("user_disable", "carol", v, "not_signed_in").await;
    let logged = "select count(*) from qrd_admin_oplog where action = 'user_disable' and admin = 'boss' and target = 'boss' and result = 'ok'";
    eventually(&t.db, logged, 1).await;
}

/// Nobody else is made to look for a phone first: not whoever stops another admin, and not whoever
/// goes while another one still holds the rules.
#[tokio::test]
async fn disabling_anybody_else_takes_no_code() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, _) = boss(&t).await;
    let bare = json!({ "password": PW });
    c.yes("user_disable", "alice", bare.clone()).await;
    // An admin who has none, and then one who has it.
    c.yes("user_disable", "carol", bare.clone()).await;
    t.db.set_user_status("carol", 1).await.unwrap();
    enrol(&t, "carol").await;
    c.yes("user_disable", "carol", bare.clone()).await;
    t.db.set_user_status("carol", 1).await.unwrap();
    // Oneself, while carol holds the rules.
    c.yes("user_disable", "boss", bare).await;
    assert_eq!(user(&t, "boss").await.status, 0);
}

/// The page can say beforehand that the rules rest once this one has it no more, and that they do.
#[tokio::test]
async fn the_last_one_who_holds_the_rules_is_told() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    let at = |c: Console| async move {
        let me = c.get("/admin/api/user/boss").await["totp"]["last"].clone();
        (
            me,
            c.get("/admin/api/users").await["policy"]["rests"].clone(),
        )
    };
    assert_eq!(at(c.clone()).await, (json!(true), json!(false)));
    assert!(!totp::rules_rest(&t.db).await.unwrap());
    enrol(&t, "carol").await;
    assert_eq!(at(c.clone()).await, (json!(false), json!(false)));
    t.db.set_user_status("carol", 0).await.unwrap();
    assert_eq!(at(c.clone()).await, (json!(true), json!(false)));
    later(&t, "boss").await;
    let b = c
        .yes("user_totp_off", "boss", off("boss", &code(&key, 0)))
        .await;
    assert_eq!(b["rests"], true);
    assert!(totp::rules_rest(&t.db).await.unwrap());
    let c = Console::open(&t, "boss", json!({})).await;
    assert_eq!(at(c).await, (json!(false), json!(true)));
}

/// A refused change of the policy is on record with what was wanted, and without the code.
#[tokio::test]
async fn a_refused_policy_is_recorded_with_what_was_wanted() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let bad = wrong_code(&key);
    c.no(
        POLICY,
        "",
        policy("some", 7, &["alice"], &bad),
        "wrong_code",
    )
    .await;
    c.no(POLICY, "", policy("off", 0, &[], ""), "totp_code_required")
        .await;
    let v = policy("every\nbody", 3, &[], "");
    c.no(POLICY, "", v, "bad_value").await;
    for (target, result) in [
        ("some: alice (7 days)", "failed 403"),
        ("off", "failed 403"),
        ("every body (3 days)", "failed 400"),
    ] {
        let sql = format!("select count(*) from qrd_admin_oplog where action = '{POLICY}' and target = '{target}' and result = '{result}'");
        assert_eq!(count(&t.db, &sql).await, 1, "{target}");
    }
    let sql = format!("select count(*) from qrd_admin_oplog where instr(target, '{bad}') > 0");
    assert_eq!(count(&t.db, &sql).await, 0);
}

/// Beginning to replace one's own phone is on record; what cannot be recorded does not begin.
#[tokio::test]
async fn beginning_with_a_new_phone_is_recorded() {
    let _e = Env::on();
    let t = setup().await;
    let (key, _) = enrol(&t, "alice").await;
    let w = Web::open(&t, "alice", &code(&key, -1)).await;
    let (s, b) = w.own("begin", with_code(&code(&key, 0))).await;
    assert_eq!(s, OK, "{b}");
    let logged = "select count(*) from qrd_admin_oplog where action = 'totp_own_begin' and admin = 'alice' and target = 'alice' and result = 'ok'";
    assert_eq!(count(&t.db, logged).await, 1);
    let secret = b["secret"].as_str().unwrap();
    let sql = format!("select count(*) from qrd_admin_oplog where instr(target, '{secret}') > 0");
    assert_eq!(count(&t.db, &sql).await, 0);
    run(&t, "delete from qrd_totp_bind").await;
    run(&t, "create trigger full before insert on qrd_admin_oplog begin select raise(abort, 'full'); end").await;
    let (s, _) = w.own("begin", with_code(&code(&key, 1))).await;
    assert_ne!(s, OK);
    assert_eq!(count(&t.db, "select count(*) from qrd_totp_bind").await, 0);
}

/// New recovery codes end a sign-in code that waits, by whoever's doing.
#[tokio::test]
async fn new_recovery_codes_end_the_sign_in_code() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let (akey, _) = enrol(&t, "alice").await;
    let g = user(&t, "alice").await.guid;
    let w = Web::open(&t, "alice", &code(&akey, -1)).await;
    for how in ["admin", "own"] {
        let one = temp(&t, &c, &key, "alice").await;
        if how == "admin" {
            later(&t, "boss").await;
            c.yes("user_totp_recovery", "alice", with(&code(&key, 0)))
                .await;
        } else {
            let (s, b) = w.own("recovery", with_code(&code(&akey, 0))).await;
            assert_eq!(s, OK, "{b}");
        }
        assert_eq!(
            count(&t.db, "select count(*) from qrd_totp_temp").await,
            0,
            "{how}"
        );
        refused(&t, &g, &one, how).await;
    }
}

/// A sign-in that fails for a reason of the server's does not use the sign-in code up.
#[tokio::test]
async fn a_sign_in_code_is_kept_when_no_session_was_stored() {
    let _e = Env::on();
    let t = setup().await;
    new_admin(&t, "carol").await;
    let (c, key) = boss(&t).await;
    enrol(&t, "carol").await;
    for at in 0..2 {
        let one = temp(&t, &c, &key, "carol").await;
        run(&t, "create trigger full before insert on user_token begin select raise(abort, 'full'); end").await;
        for (s, _, cookie) in try_both(&t, "carol", &json!({ "temp": one })).await {
            assert_eq!((s, cookie), (StatusCode::INTERNAL_SERVER_ERROR, false));
        }
        run(&t, "drop trigger full").await;
        if at == 0 {
            assert_eq!(with_temp(&t, "carol", &one).await, ["", "wrong_code"]);
        } else {
            assert_eq!(sign_in_with(&t, "carol", &one).await.0, OK);
        }
    }
    // Nor does one that comes too late: the password was changed while it was on its way.
    let one = temp(&t, &c, &key, "carol").await;
    let mut u = user(&t, "carol").await;
    u.password = "another hash".into();
    let kept = "select count(*) from qrd_totp_temp";
    let on = totp::status(&t.db, &u.guid).await.unwrap().created_at;
    for s in [
        NewSession::browser("tok", &u, "b"),
        NewSession::console("tok", &u, "w", Some(on)),
    ] {
        let r = totp::use_temp(&t.db, &u.guid, &one, qrd::now_secs(), s).await;
        assert!(matches!(r, Ok(false)));
        assert_eq!(count(&t.db, kept).await, 1);
    }
}

/// A long list of names is cut between two names; how many there are in all, and the days, stay.
#[tokio::test]
async fn a_long_policy_is_recorded_with_how_many_there_are() {
    let _e = Env::on();
    let t = setup().await;
    let (c, key) = boss(&t).await;
    let long = |i: usize| format!("{i:03}{}", "n".repeat(61));
    let of = |n: usize| (0..n).map(long).collect::<Vec<_>>();
    let logged = |result: &'static str| {
        let db = t.db.clone();
        async move {
            db.with_conn(move |mut c| async move {
                let sql = "select target from qrd_admin_oplog where action = 'user_totp_policy'
                           and result = ? order by id desc limit 1";
                let q = sqlx::query_scalar::<_, String>(sql).bind(result);
                Ok(q.fetch_one(c.deref_mut()).await?)
            })
            .await
            .unwrap()
        }
    };
    let six = of(6).join(", ");
    // Refused: 500 names nobody has.
    let names = of(500);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let v = policy("some", 7, &names, &wrong_code(&key));
    c.no(POLICY, "", v, "wrong_code").await;
    let got = logged("failed 403").await;
    assert_eq!(got, format!("some: {six}, …, 500 in all (7 days)"));
    // Made: twelve accounts.
    let h = account::hash_password(PW).unwrap();
    let names = of(12);
    for n in &names {
        t.db.insert_user(n, &h, false).await.unwrap();
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    c.yes(POLICY, "", policy("some", 7, &names, &code(&key, 0)))
        .await;
    let got = logged("ok").await;
    assert_eq!(got, format!("some: {six}, …, 12 in all (7 days)"));
    // A list that fits is as it always was.
    later(&t, "boss").await;
    let v = policy("some", 0, &["alice", names[0], "boss"], &code(&key, 0));
    c.yes(POLICY, "", v).await;
    let want = format!("some: alice, {}, boss (0 days)", names[0]);
    assert_eq!(logged("ok").await, want);
}
