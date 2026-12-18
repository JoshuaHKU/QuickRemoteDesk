//! Cluster mirror tests: two in-process nodes on their own databases.

use super::net::{answer_changes, answer_snapshot, Puller, Transport};
use super::store::{self, Change, Role};
use super::*;
use crate::database::{Database, OpenMode, TokenKind};
use crate::qrd::QrdState;
use crate::ratelimit::Limits;
use async_trait::async_trait;
use hbb_common::tokio;
use sodiumoxide::crypto::sign;
use sqlx::Row;
use std::ops::DerefMut;
use std::sync::Arc;

struct Node {
    _dir: tempfile::TempDir,
    db: Database,
    qrd: QrdState,
    role: Role,
}

async fn node(sk: &sign::SecretKey, role: Role) -> Node {
    sodiumoxide::init().ok();
    let dir = tempfile::tempdir().unwrap();
    let url = dir.path().join("db_v2.sqlite3");
    let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
        .await
        .unwrap();
    store::set_origin(&db, role).await.unwrap();
    let pm = crate::peer::PeerMap::from_db(db.clone());
    let qrd = QrdState::new(
        db.clone(),
        pm,
        Some(sk.clone()),
        Arc::new(Limits::default()),
    )
    .await;
    Node {
        _dir: dir,
        db,
        qrd,
        role,
    }
}

async fn pair() -> (Node, Node) {
    let (_pk, sk) = sign::gen_keypair();
    (
        node(&sk, Role::Primary).await,
        node(&sk, Role::Backup).await,
    )
}

/// Calls the other node's answer functions directly, checking the request
/// signature and signing the answer as the handlers do.
struct Direct {
    db: Database,
    role: Role,
    sk: sign::SecretKey,
}

#[async_trait]
impl Transport for Direct {
    async fn call(
        &self,
        method: &str,
        pq: &str,
        auth: String,
        _body: Option<Vec<u8>>,
        _timeout: std::time::Duration,
    ) -> Result<(u16, String, Vec<u8>), String> {
        let pk = crate::tls_pinned::public_key(&self.sk);
        let nonce = verify_request(
            &pk,
            method,
            pq,
            _body.as_deref().unwrap_or(b""),
            &auth,
            crate::qrd::now_ms() / 1000,
            first_use,
        )
        .map_err(|r| r.as_str().to_owned())?;
        let (path, query) = pq.split_once('?').unwrap_or((pq, ""));
        let q: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
        let v = match path {
            "/api/qrd/cluster/changes" => answer_changes(
                &self.db,
                self.role,
                q["since"].parse().unwrap(),
                &q["log"],
                &q["nboot"],
                q["nseq"].parse().unwrap(),
                std::time::Duration::ZERO,
            )
            .await
            .map_err(|e| e.to_string())?,
            "/api/qrd/cluster/snapshot" => answer_snapshot(&self.db, self.role)
                .await
                .map_err(|e| e.to_string())?,
            _ => return Ok((404, String::new(), b"{}".to_vec())),
        };
        let body = v.to_string().into_bytes();
        let sig = sign::sign_detached(&response_message(&nonce, &body), &self.sk);
        Ok((200, base64::encode(sig.to_bytes()), body))
    }
}

/// `to` pulls from `from`.
fn puller(to: &Node, from: &Node) -> Puller {
    let sk = to.qrd.sk().unwrap().clone();
    Puller {
        state: to.qrd.clone(),
        role: to.role,
        transport: Arc::new(Direct {
            db: from.db.clone(),
            role: from.role,
            sk,
        }),
        nboot: String::new(),
        nseq: 0,
    }
}

async fn one_i64(db: &Database, sql: &str) -> i64 {
    let sql = sql.to_owned();
    db.with_conn(|mut c| async move {
        Ok(sqlx::query(&sql)
            .fetch_one(c.deref_mut())
            .await?
            .get::<i64, _>(0))
    })
    .await
    .unwrap()
}

async fn one_str(db: &Database, sql: &str) -> Option<String> {
    let sql = sql.to_owned();
    db.with_conn(|mut c| async move {
        Ok(sqlx::query(&sql)
            .fetch_optional(c.deref_mut())
            .await?
            .map(|r| r.get::<String, _>(0)))
    })
    .await
    .unwrap()
}

async fn exec(db: &Database, sql: &str) {
    let sql = sql.to_owned();
    db.with_conn(|mut c| async move {
        sqlx::query(&sql).execute(c.deref_mut()).await?;
        Ok(())
    })
    .await
    .unwrap()
}

const FUTURE: &str = "2099-01-01 00:00:00";

// ------------------------------------------------------------------ capture

#[tokio::test]
async fn triggers_log_each_local_write_once() {
    let (a, _b) = pair().await;
    let guid = a.db.insert_user("alice", "h1", false).await.unwrap();
    assert_eq!(
        one_i64(&a.db, "select count(*) from qrd_changelog where tbl='user'").await,
        1
    );
    let at1 = one_i64(&a.db, "select updated_at from user where name='alice'").await;
    assert!(at1 > 0);
    assert_eq!(
        one_str(&a.db, "select origin from user where name='alice'")
            .await
            .unwrap(),
        "P"
    );
    a.db.set_user_ab(&guid, "{}").await.unwrap();
    assert_eq!(
        one_i64(&a.db, "select count(*) from qrd_changelog where tbl='user'").await,
        2
    );
    assert!(one_i64(&a.db, "select updated_at from user where name='alice'").await > at1);
    // Web-console sessions stay local; api tokens are mirrored.
    a.db.insert_token("w1", TokenKind::Web, "l0", &guid, "", FUTURE)
        .await
        .unwrap();
    a.db.insert_token("t1", TokenKind::Api, "l1", &guid, "D1", FUTURE)
        .await
        .unwrap();
    assert_eq!(
        one_i64(
            &a.db,
            "select count(*) from qrd_changelog where tbl='user_token'"
        )
        .await,
        1
    );
    // Logout: a delete with a tombstone.
    assert!(a.db.delete_token("t1").await.unwrap());
    assert_eq!(
        one_i64(
            &a.db,
            "select count(*) from qrd_changelog where tbl='user_token' and op='D'"
        )
        .await,
        1
    );
    assert_eq!(
        one_i64(
            &a.db,
            "select count(*) from qrd_tombstone where tbl='user_token'"
        )
        .await,
        1
    );
    // Expired tokens are purged on each side by itself: no log entry.
    a.db.insert_token(
        "old",
        TokenKind::Api,
        "l2",
        &guid,
        "D2",
        "2000-01-01 00:00:00",
    )
    .await
    .unwrap();
    let before = one_i64(&a.db, "select count(*) from qrd_changelog").await;
    a.db.purge_expired_tokens().await.unwrap();
    assert_eq!(
        one_i64(&a.db, "select count(*) from qrd_changelog").await,
        before
    );
}

#[tokio::test]
async fn reopening_keeps_triggers_and_log_id() {
    let dir = tempfile::tempdir().unwrap();
    let url = dir.path().join("db_v2.sqlite3");
    let url = url.to_str().unwrap();
    let db = Database::open(url, OpenMode::Create).await.unwrap();
    let id = store::log_id(&db).await.unwrap();
    assert_eq!(id.len(), 16);
    drop(db);
    let db = Database::new(url).await.unwrap();
    assert_eq!(store::log_id(&db).await.unwrap(), id);
    assert_eq!(
        one_i64(
            &db,
            "select count(*) from sqlite_master where type='trigger' and name like 'qrd_cl_%'"
        )
        .await,
        store::trigger_sql().len() as i64
    );
}

// ------------------------------------------------------------------ round trips

#[tokio::test]
async fn backup_joins_by_snapshot_then_follows() {
    let (a, b) = pair().await;
    let g = a.db.insert_user("alice", "h1", false).await.unwrap();
    a.db.insert_token("t1", TokenKind::Api, "l1", &g, "D1", FUTURE)
        .await
        .unwrap();
    b.db.insert_user("local-admin", "x", true).await.unwrap();
    let mut pb = puller(&b, &a);
    let r = pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(r.snapshot);
    // The snapshot replaced the backup's own accounts.
    assert!(b
        .db
        .get_user_by_name("local-admin")
        .await
        .unwrap()
        .is_none());
    let u = b.db.get_user_by_name("alice").await.unwrap().unwrap();
    assert_eq!(u.guid, g);
    assert!(b
        .db
        .user_by_token("t1", &[TokenKind::Api])
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        one_i64(&b.db, "select count(*) from qrd_changelog").await,
        0
    );
    // Then increments; applied rows are not logged again on the backup.
    a.db.set_user_password(&g, "h2").await.unwrap();
    let r = pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(!r.snapshot && !r.reset);
    assert_eq!(
        b.db.get_user_by_name("alice")
            .await
            .unwrap()
            .unwrap()
            .password,
        "h2"
    );
    // Changing the password revoked the token on the primary, and so here.
    assert!(b
        .db
        .user_by_token("t1", &[TokenKind::Api])
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        one_i64(&b.db, "select count(*) from qrd_changelog").await,
        0
    );
    assert_eq!(
        one_i64(&a.db, "select updated_at from user where name='alice'").await,
        one_i64(&b.db, "select updated_at from user where name='alice'").await
    );
}

#[tokio::test]
async fn backup_changes_reach_the_primary() {
    let (a, b) = pair().await;
    let g = a.db.insert_user("alice", "h1", false).await.unwrap();
    puller(&b, &a)
        .pull_once(std::time::Duration::ZERO)
        .await
        .unwrap();
    // The primary's first pull only finds its place in the backup's log.
    let mut pa = puller(&a, &b);
    assert!(pa.pull_once(std::time::Duration::ZERO).await.unwrap().reset);
    // Signed in on the backup while the primary was away, renamed a device.
    b.db.insert_token("t9", TokenKind::Api, "l9", &g, "D9", FUTURE)
        .await
        .unwrap();
    b.db.insert_peer("DEV1", b"uuid-1", b"pk-1", "{}")
        .await
        .unwrap();
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(a
        .db
        .user_by_token("t9", &[TokenKind::Api])
        .await
        .unwrap()
        .is_some());
    assert!(a.db.get_peer("DEV1").await.unwrap().is_some());
    assert_eq!(
        one_str(&a.db, "select origin from peer where id='DEV1'")
            .await
            .unwrap(),
        "B"
    );
    // Nothing bounces back to the backup.
    assert_eq!(
        one_i64(
            &a.db,
            "select count(*) from qrd_changelog where tbl in ('peer','user_token')"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn deletes_win_over_older_updates() {
    let (a, b) = pair().await;
    let g = a.db.insert_user("alice", "h1", false).await.unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap(); // reset
                                                            // An edit on the backup, then (later) the primary deletes the account.
    b.db.set_user_ab(&g, "{\"x\":1}").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    a.db.delete_user(&g).await.unwrap();
    // The older edit must not bring the account back on the primary...
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(a.db.get_user_by_guid(&g).await.unwrap().is_none());
    // ...and the delete wins on the backup.
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(b.db.get_user_by_guid(&g).await.unwrap().is_none());
    // A newer edit after the delete would win (and recreate it): the rule
    // is "newer wins", deletes included.
    assert!(store::remote_wins(i64::MAX, "B", 0, "P"));
}

#[tokio::test]
async fn conflict_rule() {
    assert!(store::remote_wins(2, "B", 1, "P"));
    assert!(!store::remote_wins(1, "P", 2, "B"));
    assert!(store::remote_wins(5, "P", 5, "B"));
    assert!(!store::remote_wins(5, "B", 5, "P"));
    assert!(!store::remote_wins(5, "P", 5, "P"));
}

#[tokio::test]
async fn older_remote_row_is_skipped() {
    let (a, _b) = pair().await;
    a.db.insert_user("alice", "h-local", false).await.unwrap();
    let row = serde_json::json!({"guid": one_str(&a.db, "select hex(guid) from user").await.unwrap(),
        "name": "alice", "password": "h-old", "status": 1, "is_admin": 0, "updated_at": 1, "origin": "B"});
    let ch = Change {
        tbl: "user".into(),
        pk: row["guid"].as_str().unwrap().into(),
        op: "U".into(),
        at: 1,
        origin: "B".into(),
        row: Some(row),
    };
    let r = store::apply(&a.db, Role::Primary, vec![ch], None)
        .await
        .unwrap();
    assert_eq!(r.skipped, 1);
    assert_eq!(
        a.db.get_user_by_name("alice")
            .await
            .unwrap()
            .unwrap()
            .password,
        "h-local"
    );
}

/// Doc 29 (cluster audit F2): malformed values from the peer are skipped,
/// never written, and a malformed local row does not panic the next apply.
#[tokio::test]
async fn malformed_changes_are_skipped_not_fatal() {
    let (a, _b) = pair().await;
    a.db.insert_user("mallory", "h-local", false).await.unwrap();
    let guid = one_str(&a.db, "select hex(guid) from user").await.unwrap();
    let now = crate::qrd::now_ms();
    let user = |at: Value, ch_at: i64, origin: &str| Change {
        tbl: "user".into(),
        pk: guid.clone(),
        op: "U".into(),
        at: ch_at,
        origin: origin.into(),
        row: Some(
            serde_json::json!({"guid": guid, "name": "mallory", "password": "h-x",
            "status": 1, "is_admin": 0, "updated_at": at, "origin": "B"}),
        ),
    };
    use serde_json::Value;
    let bad = vec![
        user(serde_json::json!("x"), now, "B"),
        user(serde_json::json!(1.5), now, "B"),
        user(serde_json::json!(i64::MAX), i64::MAX, "B"),
        user(serde_json::json!(now + 3_600_000), now + 3_600_000, "B"),
        user(serde_json::json!(now), now, "Z"),
        user(serde_json::json!(now + 1), now, "B"),
    ];
    let n = bad.len();
    let r = store::apply(&a.db, Role::Primary, bad, None).await.unwrap();
    assert_eq!(r.skipped, n);
    assert_eq!(
        a.db.get_user_by_name("mallory")
            .await
            .unwrap()
            .unwrap()
            .password,
        "h-local"
    );
    // A peer row with a numeric created_at is refused too.
    let peer = Change {
        tbl: "peer".into(),
        pk: "DEVX".into(),
        op: "U".into(),
        at: now,
        origin: "B".into(),
        row: Some(serde_json::json!({"id": "DEVX", "created_at": 1})),
    };
    let r = store::apply(&a.db, Role::Primary, vec![peer], None)
        .await
        .unwrap();
    assert_eq!(r.skipped, 1);
    // A local row already malformed (an older build) reads as "oldest".
    exec(&a.db, "insert into qrd_repl_ctx values(1)").await;
    exec(
        &a.db,
        "update user set updated_at='junk' where name='mallory'",
    )
    .await;
    exec(&a.db, "delete from qrd_repl_ctx").await;
    let r = store::apply(
        &a.db,
        Role::Primary,
        vec![user(serde_json::json!(now), now, "B")],
        None,
    )
    .await
    .unwrap();
    assert_eq!(r.written, 1);
    assert_eq!(
        one_i64(
            &a.db,
            "select count(*) from user where typeof(updated_at)<>'integer'"
        )
        .await,
        0
    );
    // A local edit after a far-future value stays bounded.
    exec(&a.db, "insert into qrd_repl_ctx values(1)").await;
    exec(
        &a.db,
        "update user set updated_at=9223372036854775807 where name='mallory'",
    )
    .await;
    exec(&a.db, "delete from qrd_repl_ctx").await;
    exec(&a.db, "update user set status=0 where name='mallory'").await;
    assert_eq!(
        one_i64(
            &a.db,
            "select count(*) from user where typeof(updated_at)<>'integer'"
        )
        .await,
        0
    );
    assert!(
        one_i64(&a.db, "select updated_at from user where name='mallory'").await < now + 3_600_000
    );
}

#[tokio::test]
async fn peers_are_keyed_by_device_id() {
    let (a, b) = pair().await;
    a.db.insert_peer("DEV1", b"uuid-1", b"pk-1", "{}")
        .await
        .unwrap();
    b.db.insert_peer("DEV1", b"uuid-1", b"pk-1", "{}")
        .await
        .unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap(); // snapshot
    a.db.set_peer_info("DEV1", "{\"n\":1}").await.unwrap();
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        b.db.get_peer("DEV1").await.unwrap().unwrap().info,
        "{\"n\":1}"
    );
    assert_eq!(one_i64(&b.db, "select count(*) from peer").await, 1);
}

#[tokio::test]
async fn different_installation_keeps_the_first() {
    let (a, b) = pair().await;
    puller(&b, &a)
        .pull_once(std::time::Duration::ZERO)
        .await
        .unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap(); // reset
    a.db.insert_peer("DEV2", b"uuid-a", b"pk-a", "{}")
        .await
        .unwrap();
    exec(&a.db, "insert into qrd_repl_ctx values(1)").await;
    exec(
        &a.db,
        "update peer set created_at='2026-01-01 00:00:00' where id='DEV2'",
    )
    .await;
    exec(&a.db, "delete from qrd_repl_ctx").await;
    // B's row must be newer than A's (a same-millisecond tie goes to the
    // primary, and then there is no conflict to report).
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    b.db.insert_peer("DEV2", b"uuid-b", b"pk-b", "{}")
        .await
        .unwrap();
    let r = pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(r.applied.conflicts, vec!["DEV2".to_owned()], "{r:?}");
    assert_eq!(
        a.db.get_peer("DEV2").await.unwrap().unwrap().pk,
        b"pk-a".to_vec()
    );
}

#[tokio::test]
async fn primary_never_takes_a_snapshot() {
    let (a, b) = pair().await;
    a.db.insert_user("alice", "h1", false).await.unwrap();
    b.db.insert_user("bob", "h1", false).await.unwrap();
    let mut pa = puller(&a, &b);
    let r = pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(r.reset && !r.snapshot);
    assert!(a.db.get_user_by_name("alice").await.unwrap().is_some());
    // A log id that no longer matches (backup database replaced): reset again.
    store::meta_set(&a.db, net::CURSOR_KEY, "0000000000000000:3")
        .await
        .unwrap();
    assert!(pa.pull_once(std::time::Duration::ZERO).await.unwrap().reset);
    assert!(a.db.get_user_by_name("alice").await.unwrap().is_some());
}

#[tokio::test]
async fn same_role_on_both_sides_is_an_error() {
    let (_pk, sk) = sign::gen_keypair();
    let (a, b) = (
        node(&sk, Role::Primary).await,
        node(&sk, Role::Primary).await,
    );
    let e = puller(&a, &b)
        .pull_once(std::time::Duration::ZERO)
        .await
        .unwrap_err();
    assert!(e.contains("same role"), "{e}");
}

#[tokio::test]
async fn relay_list_flows_from_the_primary_only() {
    let (a, b) = pair().await;
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    exec(
        &a.db,
        "insert into qrd_relay(name, addr, created_at, updated_at) values('r1', 'h:41117', 1, 1)",
    )
    .await;
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        one_str(&b.db, "select addr from qrd_relay where name='r1'")
            .await
            .unwrap(),
        "h:41117"
    );
    exec(&b.db, "update qrd_relay set addr='evil:1' where name='r1'").await;
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        one_str(&a.db, "select addr from qrd_relay where name='r1'")
            .await
            .unwrap(),
        "h:41117"
    );
    exec(&a.db, "delete from qrd_relay where name='r1'").await;
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(one_i64(&b.db, "select count(*) from qrd_relay").await, 0);
}

#[tokio::test]
async fn audit_records_merge_both_ways() {
    let (a, b) = pair().await;
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    exec(
        &a.db,
        "insert into audit_alarm(device_id, typ, info, nonce) values('D1', 3, '{}', 'n1')",
    )
    .await;
    exec(
        &b.db,
        "insert into audit_conn(device_id, action, nonce) values('D2', 'open', 'n2')",
    )
    .await;
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        one_i64(&b.db, "select count(*) from audit_alarm where nonce='n1'").await,
        1
    );
    assert_eq!(
        one_i64(&a.db, "select count(*) from audit_conn where nonce='n2'").await,
        1
    );
    // An admin deals with the alarm on the backup.
    exec(&b.db, "update audit_alarm set handled_at='2026-12-13 10:00:00', handled_by='boss' where nonce='n1'").await;
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        one_str(&a.db, "select handled_by from audit_alarm where nonce='n1'")
            .await
            .unwrap(),
        "boss"
    );
    // Pulling again changes nothing (no duplicates).
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(one_i64(&a.db, "select count(*) from audit_alarm").await, 1);
    assert_eq!(one_i64(&b.db, "select count(*) from audit_conn").await, 1);
}

#[tokio::test]
async fn purged_log_forces_a_snapshot() {
    let (a, b) = pair().await;
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    for i in 0..3 {
        a.db.insert_user(&format!("u{i}"), "h", false)
            .await
            .unwrap();
    }
    // Everything older than 7 days is gone from the log.
    store::purge(&a.db, crate::qrd::now_ms() + store::LOG_KEEP_MS + 1000)
        .await
        .unwrap();
    let r = pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(r.snapshot);
    assert!(b.db.get_user_by_name("u2").await.unwrap().is_some());
}

#[tokio::test]
async fn big_batches_continue() {
    let (a, b) = pair().await;
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    for i in 0..(store::BATCH + 20) {
        exec(
            &a.db,
            &format!("insert into audit_conn(device_id, action, nonce) values('D', 'x', 'n{i}')"),
        )
        .await;
    }
    let r = pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(r.more);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        one_i64(&b.db, "select count(*) from audit_conn").await,
        store::BATCH + 20
    );
}

// ------------------------------------------------------------------ auth

#[test]
fn request_signatures() {
    sodiumoxide::init().ok();
    let (_pk, sk) = sign::gen_keypair();
    let pk = crate::tls_pinned::public_key(&sk);
    let n = "0123456789abcdef0123456789abcdef";
    let h = sign_request(&sk, "GET", "/api/qrd/cluster/changes?since=1", 1000, n, b"");
    assert_eq!(
        verify_request(
            &pk,
            "GET",
            "/api/qrd/cluster/changes?since=1",
            b"",
            &h,
            1030,
            |_| true
        )
        .unwrap(),
        n
    );
    // Another path, query, method or key does not verify.
    for (m, p) in [
        ("GET", "/api/qrd/cluster/changes?since=0"),
        ("POST", "/api/qrd/cluster/changes?since=1"),
    ] {
        assert_eq!(
            verify_request(&pk, m, p, b"", &h, 1000, |_| true),
            Err(Refusal::BadSignature)
        );
    }
    let (_pk2, sk2) = sign::gen_keypair();
    let pk2 = crate::tls_pinned::public_key(&sk2);
    assert_eq!(
        verify_request(
            &pk2,
            "GET",
            "/api/qrd/cluster/changes?since=1",
            b"",
            &h,
            1000,
            |_| true
        ),
        Err(Refusal::BadSignature)
    );
    assert_eq!(
        verify_request(
            &pk,
            "GET",
            "/api/qrd/cluster/changes?since=1",
            b"",
            &h,
            1061,
            |_| true
        ),
        Err(Refusal::Stale)
    );
    assert_eq!(
        verify_request(
            &pk,
            "GET",
            "/api/qrd/cluster/changes?since=1",
            b"",
            &h,
            1000,
            |_| false
        ),
        Err(Refusal::Replayed)
    );
    assert_eq!(
        verify_request(&pk, "GET", "/x", b"", "garbage", 1000, |_| true),
        Err(Refusal::Malformed)
    );
    // QRDC2: the body is covered (doc 29, cluster audit F7).
    let hb = sign_request(
        &sk,
        "POST",
        "/api/qrd/cluster/probe",
        1000,
        n,
        br#"{"ip":"203.0.113.1","port":41116}"#,
    );
    assert!(verify_request(
        &pk,
        "POST",
        "/api/qrd/cluster/probe",
        br#"{"ip":"203.0.113.1","port":41116}"#,
        &hb,
        1000,
        |_| true
    )
    .is_ok());
    assert_eq!(
        verify_request(
            &pk,
            "POST",
            "/api/qrd/cluster/probe",
            br#"{"ip":"203.0.113.9","port":22}"#,
            &hb,
            1000,
            |_| true
        ),
        Err(Refusal::BadSignature)
    );
    assert!(super::net::probe_port_allowed(41116));
    assert!(!super::net::probe_port_allowed(22));
    assert!(!super::net::probe_port_allowed(0));
    // F12: an extreme timestamp is stale, not an overflow.
    let extreme = format!("{}:{n}:AA==", i64::MIN);
    assert_eq!(
        verify_request(&pk, "GET", "/x", b"", &extreme, 1, |_| true),
        Err(Refusal::Stale)
    );
    let body = b"{\"a\":1}";
    let sig = base64::encode(sign::sign_detached(&response_message(n, body), &sk).to_bytes());
    assert!(verify_response(&pk, n, body, &sig));
    assert!(!verify_response(&pk, n, b"{\"a\":2}", &sig));
    assert!(!verify_response(
        &pk,
        "ffffffffffffffffffffffffffffffff",
        body,
        &sig
    ));
}

#[test]
fn source_addresses() {
    let peer: Vec<IpAddr> = vec![
        "2001:db8:1:2::10".parse().unwrap(),
        "203.0.113.7".parse().unwrap(),
    ];
    let ok = |s: &str| source_ok(s.parse().unwrap(), &peer, &[]);
    assert!(
        ok("2001:db8:1:2:abcd::99"),
        "same /64: a temporary address of the peer"
    );
    assert!(!ok("2001:db8:1:3::10"));
    assert!(ok("203.0.113.7"));
    assert!(ok("::ffff:203.0.113.7"));
    assert!(!ok("203.0.113.8"));
    let allow = vec!["192.168.1.0/24".parse().unwrap()];
    assert!(source_ok("192.168.1.252".parse().unwrap(), &peer, &allow));
}

#[test]
fn config_parsing() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
                .unwrap_or_default()
        }
    };
    let c = config_from(env(&[]), "/nonexistent").unwrap();
    assert_eq!(c.role, Role::Primary);
    assert!(c.peer.is_none());
    assert!(config_from(env(&[("QRD_ROLE", "backup")]), "/x").is_err());
    assert!(config_from(env(&[("QRD_ROLE", "second")]), "/x").is_err());
    assert!(config_from(env(&[("QRD_CLUSTER_PEER", "http://h:41120")]), "/x").is_err());
    assert!(config_from(env(&[("QRD_CLUSTER_PEER", "https://h:41120/api")]), "/x").is_err());
    let c = config_from(
        env(&[
            ("QRD_ROLE", "Backup"),
            ("QRD_CLUSTER_PEER", "https://h.example:41120/"),
            ("QRD_CLUSTER_ALLOW", "10.0.0.0/8, fd00::/8"),
        ]),
        "/x",
    )
    .unwrap();
    assert_eq!(c.role, Role::Backup);
    assert_eq!(c.peer.as_deref(), Some("https://h.example:41120"));
    assert_eq!(c.allow.len(), 2);
}

fn enable_test_cluster() {
    set_config(Config {
        role: Role::Primary,
        peer: Some("https://peer.invalid:41120".into()),
        allow: vec![],
        ca_pem: None,
        any_source: true,
    });
}

#[test]
fn used_nonces_are_shared() {
    enable_test_cluster();
    let key = format!("sealed-{}", crate::account::generate_token());
    note_nonce(NonceKind::Sealed, &key);
    let (boot, seq, keys) = nonces_since("", 0);
    assert!(keys.contains(&(NonceKind::Sealed as u8, key.clone())));
    assert!(!nonces_since(&boot, seq)
        .2
        .contains(&(NonceKind::Sealed as u8, key.clone())));
    let limits = Limits::default();
    mark_nonces(&limits, &keys);
    assert!(
        !limits.replay.first_use(&key),
        "a key used on the peer is used here too"
    );
}

#[tokio::test]
async fn handler_admission() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    enable_test_cluster();
    let (a, _b) = pair().await;
    let sk = a.qrd.sk().unwrap().clone();
    let api =
        crate::api::ApiState::new(a.db.clone(), Some(sk.clone()), Arc::new(Limits::default()));
    let app = crate::api::router(api.clone(), a.qrd.with_scheme("https"));
    let pq = "/api/qrd/cluster/changes?since=-1&log=&nboot=&nseq=0&wait=0";
    let n = crate::account::generate_token()[..32].to_owned();
    let h = sign_request(&sk, "GET", pq, crate::qrd::now_ms() / 1000, &n, b"");
    let req = |h: Option<&str>| {
        let mut b = Request::builder().uri(pq);
        if let Some(h) = h {
            b = b.header("x-qrd-cluster", h);
        }
        b.body(Body::empty()).unwrap()
    };
    let r = app.clone().oneshot(req(Some(&h))).await.unwrap();
    assert_eq!(r.status(), 200);
    let sig = r.headers()["x-qrd-cluster-sig"]
        .to_str()
        .unwrap()
        .to_owned();
    let body = hyper::body::to_bytes(r.into_body()).await.unwrap();
    assert!(verify_response(
        &crate::tls_pinned::public_key(&sk),
        &n,
        &body,
        &sig
    ));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["reset"], true);
    // The same request again is a replay; no header is refused too.
    assert_eq!(
        app.clone().oneshot(req(Some(&h))).await.unwrap().status(),
        401
    );
    assert_eq!(app.clone().oneshot(req(None)).await.unwrap().status(), 401);
    // Never on the plain listener.
    let plain = crate::api::router(api, a.qrd.with_scheme("http"));
    let n2 = crate::account::generate_token()[..32].to_owned();
    let h2 = sign_request(&sk, "GET", pq, crate::qrd::now_ms() / 1000, &n2, b"");
    assert_eq!(plain.oneshot(req(Some(&h2))).await.unwrap().status(), 426);
}

/// An answer that is signed but carries far more changes than the peer ever
/// sends: refused whole, the cursor stays (doc 29, cluster audit F8).
#[tokio::test]
async fn oversized_change_batches_are_refused() {
    struct Flood {
        sk: sign::SecretKey,
        log: String,
    }
    #[async_trait]
    impl Transport for Flood {
        async fn call(
            &self,
            _m: &str,
            _pq: &str,
            auth: String,
            _b: Option<Vec<u8>>,
            _t: std::time::Duration,
        ) -> Result<(u16, String, Vec<u8>), String> {
            let nonce = auth.split(':').nth(1).unwrap().to_owned();
            let ch =
                serde_json::json!({"tbl": "user", "pk": "00", "op": "D", "at": 1, "origin": "P"});
            let v = serde_json::json!({"log": self.log, "role": "P", "changes": vec![ch; 1001],
                "next": 99999, "last": 99999, "more": false, "reset": false});
            let body = v.to_string().into_bytes();
            let sig = sign::sign_detached(&response_message(&nonce, &body), &self.sk);
            Ok((200, base64::encode(sig.to_bytes()), body))
        }
    }
    let (a, b) = pair().await;
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap(); // snapshot: cursor set
    let before = store::meta_get(&b.db, super::net::CURSOR_KEY)
        .await
        .unwrap();
    let log = before
        .as_deref()
        .and_then(super::net::Cursor::parse)
        .map(|c| c.log)
        .unwrap_or_default();
    let mut flood = Puller {
        state: b.qrd.clone(),
        role: b.role,
        transport: Arc::new(Flood {
            sk: b.qrd.sk().unwrap().clone(),
            log,
        }),
        nboot: String::new(),
        nseq: 0,
    };
    let e = flood
        .pull_once(std::time::Duration::ZERO)
        .await
        .unwrap_err();
    assert!(e.contains("1001 changes"), "{e}");
    // F11: a log id that is not short hex is refused before it reaches the
    // cursor or the next URL.
    let mut odd = Puller {
        state: b.qrd.clone(),
        role: b.role,
        transport: Arc::new(Flood {
            sk: b.qrd.sk().unwrap().clone(),
            log: "a:b".into(),
        }),
        nboot: String::new(),
        nseq: 0,
    };
    let e = odd.pull_once(std::time::Duration::ZERO).await.unwrap_err();
    assert!(e.contains("malformed log"), "{e}");
    assert_eq!(
        store::meta_get(&b.db, super::net::CURSOR_KEY)
            .await
            .unwrap(),
        before
    );
    assert!(
        super::net::answer_limit("/api/qrd/cluster/changes?since=1")
            < super::net::answer_limit("/api/qrd/cluster/snapshot")
    );
}

// ------------------------------------------------------------------ S6b

/// Doc 29 cluster audit F4: the primary keeps its own password, name,
/// status and admin flag whatever the backup's row says, takes the rest
/// (address book), and ignores accounts the backup created or deleted.
#[tokio::test]
async fn primary_ignores_sensitive_account_columns_from_the_backup() {
    let (a, b) = pair().await;
    let g = a.db.insert_user("alice", "h1", false).await.unwrap();
    puller(&b, &a)
        .pull_once(std::time::Duration::ZERO)
        .await
        .unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap(); // reset
    exec(&b.db, "update user set password='evil', is_admin=1, status=1, name='mallory', ab='{\"x\":2}' where name='alice'").await;
    b.db.insert_user("intruder", "h", true).await.unwrap();
    let r = pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(r.applied.skipped >= 1, "{r:?}");
    let u = a.db.get_user_by_guid(&g).await.unwrap().unwrap();
    assert_eq!(
        (u.name.as_str(), u.password.as_str(), u.is_admin),
        ("alice", "h1", false)
    );
    assert_eq!(
        one_str(&a.db, "select ab from user where name='alice'")
            .await
            .unwrap(),
        "{\"x\":2}"
    );
    assert!(a.db.get_user_by_name("intruder").await.unwrap().is_none());
    // A delete from the backup does not remove the account either.
    b.db.delete_user(&g).await.unwrap();
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(a.db.get_user_by_guid(&g).await.unwrap().is_some());
    // The backup still takes everything from the primary.
    a.db.set_user_password(&g, "h2").await.unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(
        b.db.get_user_by_guid(&g).await.unwrap().unwrap().password,
        "h2"
    );
}

/// Doc 29 cluster audit F14: a device held in the rendezvous cache follows
/// mirrored rows (new guid, key, info), keeping its live address.
#[tokio::test]
async fn mirrored_peer_rows_reload_the_cache() {
    let (a, b) = pair().await;
    a.db.insert_peer("DEV1", b"uuid-1", b"pk-1", "{\"hostname\":\"h1\"}")
        .await
        .unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap(); // snapshot
                                                            // Doc 49 R-1: mirrored rows count toward QRD_MAX_PEERS.
    assert_eq!(b.qrd.peer_map().rows(), 1);
    let p = b.qrd.peer_map().get("DEV1").await.unwrap();
    p.write().await.info.ip = "198.51.100.7".into();
    // Re-created on the primary under a new guid with a new key.
    a.db.with_conn(|mut c| async move {
        sqlx::query("delete from peer where id='DEV1'")
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
    let g2 =
        a.db.insert_peer("DEV1", b"uuid-1", b"pk-2", "{\"hostname\":\"h2\"}")
            .await
            .unwrap();
    let r = pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(r.applied.peers, vec!["DEV1".to_owned()], "{r:?}");
    {
        let p = p.read().await;
        assert_eq!(p.guid, g2);
        assert_eq!(&p.pk[..], b"pk-2");
        assert_eq!(p.info.hostname, "h2");
        assert_eq!(p.info.ip, "198.51.100.7");
    }
    // Deleted there: the cache forgets guid and key (the device is asked for
    // its key at its next registration).
    a.db.with_conn(|mut c| async move {
        sqlx::query("delete from peer where id='DEV1'")
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(b.qrd.peer_map().rows(), 0);
    let p = p.read().await;
    assert!(p.guid.is_empty() && p.pk.is_empty());
}

/// S6b: the ID server list flows primary -> backup like the relay list;
/// a malformed snapshot row is dropped before the write transaction (F13).
#[tokio::test]
async fn id_server_list_is_mirrored_and_snapshot_rows_checked() {
    let (a, b) = pair().await;
    idsrv::add(&a.db, "st-server", "rd2.example.com:41116", "")
        .await
        .unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap(); // snapshot
    assert_eq!(idsrv::list(&b.db).await.unwrap().len(), 1);
    idsrv::add(
        &a.db,
        "third",
        "rd3.example.com:41116",
        "https://rd3.example.com:443",
    )
    .await
    .unwrap();
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let names: Vec<String> = idsrv::list(&b.db)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, vec!["st-server", "third"]);
    // A backup-side row never reaches the primary.
    idsrv::add(&b.db, "rogue", "rogue.example.com:1", "")
        .await
        .unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap(); // reset
    idsrv::set_enabled(&b.db, 1, false).await.unwrap();
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert!(idsrv::list(&a.db)
        .await
        .unwrap()
        .iter()
        .all(|s| s.name != "rogue" && s.enabled));
    // Snapshot rows go through the change checks.
    let mut snap = answer_snapshot(&a.db, Role::Primary).await.unwrap();
    snap["tables"]["user"] = serde_json::json!([{"guid": "00", "name": "bad", "password": "x", "updated_at": 1.5, "origin": "P"}]);
    store::apply_snapshot(&b.db, snap, ("peer_cursor".into(), "x:0".into()))
        .await
        .unwrap();
    assert!(b.db.get_user_by_name("bad").await.unwrap().is_none());
}
