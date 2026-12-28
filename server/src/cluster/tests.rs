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
    mode: crate::switches::RegProofMode,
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
                self.mode,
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
            mode: from.qrd.peer_map().proofs.mode(),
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
    let r = store::apply(&a.db, Role::Primary, store::Guard::Off, vec![ch], None)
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
    let r = store::apply(&a.db, Role::Primary, store::Guard::Off, bad, None)
        .await
        .unwrap();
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
    let r = store::apply(&a.db, Role::Primary, store::Guard::Off, vec![peer], None)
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
        store::Guard::Off,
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

/// Doc 66 §4: limits are set on the primary and hold on both; the backup cannot make any.
/// How sessions ran is counted by each server for itself (§3.2).
#[tokio::test]
async fn limits_flow_from_the_primary_only() {
    let _l = crate::templimit::TEST.lock().await;
    let (a, b) = pair().await;
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let mut pa = puller(&a, &b);
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    let ip = "192.0.2.239";
    let net = crate::templimit::parse_source(ip).unwrap();
    let now = crate::qrd::now_secs();
    let target = crate::templimit::Target::Source(net);
    crate::templimit::set(&a.db, &target, "why", "boss", now, now + 3600)
        .await
        .unwrap();
    exec(
        &a.db,
        "insert into qrd_path_stat(day, start, \"end\", bucket, why, n) values('2026-01-01', 'relay', 'relay', 1, '', 1)",
    )
    .await;
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let sql = "select value || reason from qrd_temp_limit";
    assert_eq!(one_str(&b.db, sql).await.unwrap(), "192.0.2.239/32why");
    crate::templimit::clear_for_test();
    crate::templimit::reload(&b.db).await;
    assert!(crate::templimit::source(ip.parse().unwrap()).is_some());
    assert_eq!(
        one_i64(&b.db, "select count(*) from qrd_path_stat").await,
        0
    );

    exec(&b.db, "update qrd_temp_limit set value = '0.0.0.0/0'").await;
    pa.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(one_str(&a.db, sql).await.unwrap(), "192.0.2.239/32why");
    crate::templimit::clear_for_test();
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

/// Doc 63 §3.7: browser-controller sessions and two-step data belong to one
/// server. The sender leaves them out of changes, deletions and snapshots, and
/// the receiver refuses a session that arrives all the same.
#[tokio::test]
async fn browser_sessions_and_two_step_data_stay_local() {
    let (a, b) = pair().await;
    let guid = a.db.insert_user("alice", "h1", false).await.unwrap();
    let web = "select count(*) from user_token where kind = 'webctl'";
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap(); // snapshot
    let log = "select count(*) from qrd_changelog where tbl <> 'user'";
    let before = one_i64(&a.db, log).await;
    a.db.insert_token("w1", TokenKind::WebCtl, "l1", &guid, "", FUTURE)
        .await
        .unwrap();
    crate::totp::issue_bind_code(&a.db, &guid, 1).await.unwrap();
    exec(
        &a.db,
        "insert into qrd_totp(user_guid, secret, state, created_at) select guid, x'00', 'on', 1 from user",
    )
    .await;
    assert!(a.db.delete_webctl_session("w1").await.unwrap());
    a.db.insert_token("w2", TokenKind::WebCtl, "l2", &guid, "", FUTURE)
        .await
        .unwrap();
    // Neither the inserts nor the delete were logged.
    assert_eq!(one_i64(&a.db, log).await, before);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let snap = answer_snapshot(&a.db, Role::Primary).await.unwrap();
    let text = snap.to_string();
    assert!(!text.contains("webctl") && !text.contains("\"qrd_totp\""));
    // A row planted by the peer, as a change and in a snapshot.
    exec(
        &a.db,
        "insert into user_token(token, user_guid, expires_at, kind) select 'planted-api', guid, '2099-01-01 00:00:00', 'api' from user",
    )
    .await;
    let snap = answer_snapshot(&a.db, Role::Primary).await.unwrap();
    let mut row = snap["tables"]["user_token"][0].clone();
    assert_eq!(row["kind"], "api");
    row["kind"] = serde_json::json!("webctl");
    let ch = store::Change {
        tbl: "user_token".into(),
        pk: row["token"].as_str().unwrap().to_owned(),
        op: "U".into(),
        at: row["updated_at"].as_i64().unwrap(),
        origin: "P".into(),
        row: Some(row.clone()),
    };
    let r = store::apply(&b.db, Role::Backup, store::Guard::Off, vec![ch], None)
        .await
        .unwrap();
    assert_eq!(r.skipped, 1, "{r:?}");
    assert_eq!(one_i64(&b.db, web).await, 0);
    let mut planted = snap;
    planted["tables"]["user_token"] = serde_json::json!([row]);
    store::apply_snapshot(&b.db, planted, ("peer_cursor".into(), "x:0".into()))
        .await
        .unwrap();
    assert_eq!(one_i64(&b.db, web).await, 0);
    assert_eq!(one_i64(&b.db, "select count(*) from qrd_totp").await, 0);
    // The backup's own session survives a snapshot while its account exists.
    b.db.insert_token("own", TokenKind::WebCtl, "l3", &guid, "", FUTURE)
        .await
        .unwrap();
    let mut snap = answer_snapshot(&a.db, Role::Primary).await.unwrap();
    store::apply_snapshot(&b.db, snap.clone(), ("peer_cursor".into(), "x:0".into()))
        .await
        .unwrap();
    assert_eq!(one_i64(&b.db, web).await, 1);
    snap["tables"]["user"] = serde_json::json!([]);
    snap["tables"]["user_token"] = serde_json::json!([]);
    store::apply_snapshot(&b.db, snap, ("peer_cursor".into(), "x:0".into()))
        .await
        .unwrap();
    assert_eq!(one_i64(&b.db, web).await, 0);
}

/// A change of role ends this server's browser-controller sessions; a restart
/// in the same role does not, and console sessions are left as they were.
#[tokio::test]
async fn a_role_change_ends_browser_sessions() {
    let (a, _b) = pair().await;
    let guid = a.db.insert_user("alice", "h1", true).await.unwrap();
    for (t, k) in [("w1", TokenKind::WebCtl), ("c1", TokenKind::Web)] {
        a.db.insert_token(t, k, t, &guid, "", FUTURE).await.unwrap();
    }
    let n = "select count(*) from user_token where kind = 'webctl'";
    store::set_origin(&a.db, Role::Primary).await.unwrap();
    assert_eq!(one_i64(&a.db, n).await, 1);
    store::set_origin(&a.db, Role::Backup).await.unwrap();
    assert_eq!(one_i64(&a.db, n).await, 0);
    let web = "select count(*) from user_token where kind = 'web'";
    assert_eq!(one_i64(&a.db, web).await, 1);
}

/// An account made an admin on the primary loses what was bound on this server
/// before, whether the change arrives by itself or in a snapshot; one that is
/// an admin already keeps its own.
#[tokio::test]
async fn a_mirrored_promotion_clears_two_step_data() {
    let (a, b) = pair().await;
    let guid = a.db.insert_user("alice", "h1", false).await.unwrap();
    a.db.insert_user("boss", "h1", true).await.unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let bound = "insert into qrd_totp(user_guid, secret, state, created_at) select guid, x'00', 'on', 1 from user";
    exec(&b.db, bound).await;
    let n = "select count(*) from qrd_totp";
    a.db.set_user_admin(&guid, true).await.unwrap();
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(one_i64(&b.db, n).await, 1);
    a.db.set_user_admin(&guid, false).await.unwrap();
    pb.pull_once(std::time::Duration::ZERO).await.unwrap();
    let demoted = "select count(*) from qrd_admin_demoted";
    assert_eq!(one_i64(&b.db, demoted).await, 1);
    // The same in a snapshot.
    exec(&b.db, "delete from qrd_totp").await;
    exec(&b.db, bound).await;
    a.db.set_user_admin(&guid, true).await.unwrap();
    let snap = answer_snapshot(&a.db, Role::Primary).await.unwrap();
    store::apply_snapshot(&b.db, snap, ("peer_cursor".into(), "x:0".into()))
        .await
        .unwrap();
    assert_eq!(one_i64(&b.db, n).await, 1);
    let left =
        "select count(*) from qrd_totp t join user u on u.guid = t.user_guid where u.name = 'boss'";
    assert_eq!(one_i64(&b.db, left).await, 1);
}

const MARKS: &str = "select count(*) from qrd_totp_mark";

/// Turns two-step verification on for `guid`, as it is done by hand.
async fn bind_totp(db: &Database, guid: &[u8]) {
    use crate::totp;
    let now = crate::qrd::now_secs();
    let code = totp::issue_bind_code(db, guid, now).await.unwrap();
    let e = totp::begin_bind(db, guid, "x", &code, now).await.unwrap();
    let mut key = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for b in e.secret.bytes() {
        let v = if b < b'A' { b - b'2' + 26 } else { b - b'A' };
        acc = ((acc << 5) | u32::from(v)) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((acc >> bits) as u8);
        }
    }
    let c = totp::code_at(&key, totp::step_of(now)).unwrap();
    totp::confirm_bind(db, guid, &code, &c, now).await.unwrap();
}

/// Doc 70 §7: that an account has two-step verification reaches the backup, the secret does not;
/// what is done on the backup never changes it, there or on the primary.
#[tokio::test]
async fn the_two_step_mark_flows_from_the_primary_only() {
    let _e = crate::admin_tests::ENV
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let keys = tempfile::tempdir().unwrap();
    std::env::set_var("QRD_SECRET_KEY", keys.path().join("secret.key"));
    let zero = std::time::Duration::ZERO;
    let (a, b) = pair().await;
    let boss = a.db.insert_user("boss", "h1", true).await.unwrap();
    let alice = a.db.insert_user("alice", "h1", false).await.unwrap();
    let mut pb = puller(&b, &a);
    let mut pa = puller(&a, &b);
    pb.pull_once(zero).await.unwrap(); // snapshot
    pa.pull_once(zero).await.unwrap(); // its start
    let elsewhere = |g: Vec<u8>| {
        let db = b.db.clone();
        async move { crate::totp::status(&db, &g).await.unwrap().elsewhere }
    };
    bind_totp(&a.db, &boss).await;
    pb.pull_once(zero).await.unwrap();
    assert!(elsewhere(boss.clone()).await && !elsewhere(alice.clone()).await);
    assert_eq!(one_i64(&b.db, "select count(*) from qrd_totp").await, 0);
    assert!(!crate::totp::status(&a.db, &boss).await.unwrap().elsewhere);
    // Bound on the backup, reset there, bound for an account that the primary does not have so.
    bind_totp(&b.db, &boss).await;
    assert!(!elsewhere(boss.clone()).await, "bound here now");
    assert!(crate::totp::reset(&b.db, &boss).await.unwrap());
    assert!(elsewhere(boss.clone()).await);
    bind_totp(&b.db, &alice).await;
    assert_eq!(one_i64(&b.db, MARKS).await, 1);
    // A mirrored promotion clears what is bound here, not the mark.
    bind_totp(&a.db, &alice).await;
    pb.pull_once(zero).await.unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 2);
    a.db.set_user_admin(&alice, true).await.unwrap();
    assert_eq!(one_i64(&a.db, MARKS).await, 1, "the primary drops its own");
    pb.pull_once(zero).await.unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 1);
    assert_eq!(one_i64(&b.db, "select count(*) from qrd_totp").await, 0);
    // Nothing planted on the backup reaches the primary.
    exec(&b.db, "insert into qrd_totp_mark values(x'0102', 1)").await;
    exec(&b.db, "delete from qrd_totp_mark where enabled_at > 1").await;
    pa.pull_once(zero).await.unwrap();
    assert_eq!(one_i64(&a.db, MARKS).await, 1);
    // Repeated changes and a snapshot leave one row an account.
    exec(
        &a.db,
        "update qrd_totp_mark set enabled_at = enabled_at + 1",
    )
    .await;
    pb.pull_once(zero).await.unwrap();
    let snap = answer_snapshot(&a.db, Role::Primary).await.unwrap();
    store::apply_snapshot(&b.db, snap, ("peer_cursor".into(), "x:0".into()))
        .await
        .unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 1);
    assert!(elsewhere(boss.clone()).await);
    // Reset, and deleted, on the primary.
    pb.pull_once(zero).await.unwrap();
    crate::totp::reset(&a.db, &boss).await.unwrap();
    pb.pull_once(zero).await.unwrap();
    assert!(!elsewhere(boss.clone()).await);
    bind_totp(&a.db, &alice).await;
    a.db.delete_user(&alice).await.unwrap();
    pb.pull_once(zero).await.unwrap();
    assert_eq!(one_i64(&a.db, MARKS).await, 0);
    assert_eq!(one_i64(&b.db, MARKS).await, 0);
    std::env::remove_var("QRD_SECRET_KEY");
}

/// Accounts with two-step verification on but no mark get it when the primary starts, and the
/// backup hears of it: bound on a backup that was promoted, or while an older version ran.
#[tokio::test]
async fn missing_marks_are_made_when_the_primary_starts() {
    let _e = crate::admin_tests::ENV
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let keys = tempfile::tempdir().unwrap();
    std::env::set_var("QRD_SECRET_KEY", keys.path().join("secret.key"));
    let zero = std::time::Duration::ZERO;
    let (a, b) = pair().await;
    let boss = a.db.insert_user("boss", "h1", true).await.unwrap();
    a.db.insert_user("carol", "h1", true).await.unwrap();
    let mut pb = puller(&b, &a);
    pb.pull_once(zero).await.unwrap();
    // Bound on the backup only: no mark, and none made while it is the backup.
    bind_totp(&b.db, &boss).await;
    store::set_origin(&b.db, Role::Backup).await.unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 0);
    store::set_origin(&b.db, Role::Primary).await.unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 1);
    store::set_origin(&b.db, Role::Primary).await.unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 1, "once");
    // On the primary, by a version that knows no marks; one half-way there does not count.
    exec(&a.db, "insert into qrd_totp(user_guid, secret, state, created_at) select guid, x'00', case name when 'boss' then 'on' else 'pending' end, 1 from user").await;
    store::set_origin(&a.db, Role::Primary).await.unwrap();
    assert_eq!(one_i64(&a.db, MARKS).await, 1);
    store::set_origin(&b.db, Role::Backup).await.unwrap();
    exec(&b.db, "delete from qrd_totp_mark").await;
    pb.pull_once(zero).await.unwrap();
    assert_eq!(one_i64(&b.db, MARKS).await, 1, "through the change log");
    std::env::remove_var("QRD_SECRET_KEY");
}

/// Whichever server is upgraded to v10 first, the backup has the marks once both are.
#[tokio::test]
async fn marks_arrive_in_either_order_of_upgrade() {
    let zero = std::time::Duration::ZERO;
    let bound = "insert into qrd_totp(user_guid, secret, state, created_at) select guid, x'00', 'on', 1 from user";
    async fn back_to_v9(n: &Node) {
        exec(&n.db, "drop table qrd_totp_mark").await;
        exec(&n.db, "delete from schema_version where version > 9").await;
    }
    for backup_first in [true, false] {
        let (a, b) = pair().await;
        a.db.insert_user("boss", "h1", true).await.unwrap();
        let mut pb = puller(&b, &a);
        let mut pa = puller(&a, &b);
        pb.pull_once(zero).await.unwrap();
        pa.pull_once(zero).await.unwrap();
        // Bound under v9: no mark, no change logged.
        exec(&a.db, bound).await;
        if backup_first {
            back_to_v9(&b).await;
            b.db.migrate().await.unwrap();
            // The primary does not know the table yet.
            pb.pull_once(zero).await.unwrap();
            pb.pull_once(zero).await.unwrap();
            assert_eq!(one_i64(&b.db, MARKS).await, 0);
            back_to_v9(&a).await;
            a.db.migrate().await.unwrap();
        } else {
            back_to_v9(&a).await;
            a.db.migrate().await.unwrap();
            // The backup takes the snapshot, but has no such table.
            pb.pull_once(zero).await.unwrap();
            back_to_v9(&b).await;
            b.db.migrate().await.unwrap();
        }
        // A change on the backup that the primary has not fetched is not lost by the upgrade.
        let log = store::log_id(&b.db).await.unwrap();
        exec(
            &b.db,
            "insert into audit_alarm(device_id, typ, info, nonce) values('d', 1, '', 'n1')",
        )
        .await;
        let r = pa.pull_once(zero).await.unwrap();
        assert!(!r.reset, "backup first: {backup_first}, log {log}");
        let n = "select count(*) from audit_alarm where nonce = 'n1'";
        assert_eq!(one_i64(&a.db, n).await, 1);
        assert!(pb.pull_once(zero).await.unwrap().snapshot);
        assert_eq!(one_i64(&b.db, MARKS).await, 1, "{backup_first}");
    }
}

// ------------------------------------------------------------------ new device keys (doc 72 §6.5)

const OLD: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const NEW: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const NOW: std::time::Duration = std::time::Duration::ZERO;

/// The pair on `change`; the primary has the proven device DEV1 of account `alice`, both know it,
/// and each has read the other's log.
async fn guarded_pair() -> (Node, Node, Puller, Puller) {
    let (a, b) = pair().await;
    for n in [&a, &b] {
        n.qrd.peer_map().proofs.set_change(true);
    }
    let g = a.db.insert_user("alice", "h1", false).await.unwrap();
    a.db.insert_peer("DEV1", b"uuid-1", &[1; 32], "{}")
        .await
        .unwrap();
    a.db.with_conn(|mut c| async move {
        sqlx::query("update peer set user = ?")
            .bind(&g)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
    a.qrd.peer_map().proofs.registered("DEV1", &[1; 32], true);
    exec(
        &a.db,
        &format!("insert into qrd_device_proof(device_id, pk, proven_at, last_at) values('DEV1', x'{OLD}', 1, 1)"),
    )
    .await;
    let (mut pa, mut pb) = (puller(&a, &b), puller(&b, &a));
    pb.pull_once(NOW).await.unwrap(); // snapshot
    pa.pull_once(NOW).await.unwrap(); // reset
    tick().await;
    (a, b, pa, pb)
}

async fn tick() {
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
}

/// Key, uuid and account of DEV1 on `n`.
async fn dev1(n: &Node) -> Option<String> {
    one_str(
        &n.db,
        "select lower(hex(pk)) || ' ' || cast(uuid as text) || ' ' || coalesce(
           (select name from user where guid = peer.user), '-') from peer where id = 'DEV1'",
    )
    .await
}

fn is(pk: &str, rest: &str) -> Option<String> {
    Some(format!("{pk} {rest}"))
}

async fn alarms(n: &Node, typ: i64) -> i64 {
    one_i64(
        &n.db,
        &format!("select count(*) from audit_alarm where typ = {typ}"),
    )
    .await
}

/// What a backup server of an older version accepted: another key, uuid and no account.
async fn replaced_on(b: &Node) {
    exec(
        &b.db,
        &format!("update peer set pk = x'{NEW}', uuid = cast('uuid-2' as blob), user = null, note = 'mine'"),
    )
    .await;
}

#[tokio::test]
async fn the_primary_keeps_a_proven_key_and_sends_it_back() {
    let (a, b, mut pa, mut pb) = guarded_pair().await;
    replaced_on(&b).await;
    let r = pa.pull_once(NOW).await.unwrap();
    assert_eq!(r.applied.refused, [refused(Some(2))]);
    assert_eq!(r.applied.conflicts.len(), 0);
    assert_eq!(dev1(&a).await, is(OLD, "uuid-1 alice"));
    // The rest of the row was taken; the device in memory did not change either.
    let note = "select note from peer where id = 'DEV1'";
    assert_eq!(one_str(&a.db, note).await.unwrap(), "mine");
    let mem = a.qrd.peer_map().get("DEV1").await.unwrap();
    assert_eq!(mem.read().await.pk, vec![1u8; 32]);
    assert_eq!(alarms(&a, crate::qrd::ALARM_BACKUP_KEY).await, 1);
    pb.pull_once(NOW).await.unwrap();
    assert_eq!(dev1(&b).await, is(OLD, "uuid-1 alice"));
    // And that is the end of it.
    assert_eq!(pa.pull_once(NOW).await.unwrap().applied.written, 0);
    assert_eq!(alarms(&a, crate::qrd::ALARM_BACKUP_KEY).await, 1);

    // The key alone, too.
    tick().await;
    exec(&b.db, &format!("update peer set pk = x'{NEW}'")).await;
    assert_eq!(
        pa.pull_once(NOW).await.unwrap().applied.refused,
        [refused(Some(2))]
    );
    assert_eq!(dev1(&a).await, is(OLD, "uuid-1 alice"));
    // Refused each time, but one alarm an hour.
    assert_eq!(alarms(&a, crate::qrd::ALARM_BACKUP_KEY).await, 1);
    // Other changes of the device pass: here its account.
    pb.pull_once(NOW).await.unwrap();
    tick().await;
    exec(&b.db, "update peer set user = null").await;
    assert_eq!(pa.pull_once(NOW).await.unwrap().applied.refused.len(), 0);
    assert_eq!(dev1(&a).await, is(OLD, "uuid-1 -"));
}

fn refused(pk: Option<u8>) -> store::Refused {
    store::Refused {
        id: "DEV1".to_owned(),
        pk: pk.map_or_else(Vec::new, |b| vec![b; 32]),
    }
}

/// The device changed its key on the primary and the backup changes the row before it heard of
/// that: not taken, and no reason for an alarm.
#[tokio::test]
async fn a_key_changed_a_moment_ago_raises_no_alarm() {
    let (a, b, mut pa, _pb) = guarded_pair().await;
    exec(&a.db, &format!("update peer set pk = x'{NEW}'")).await;
    let proofs = &a.qrd.peer_map().proofs;
    proofs.key_replaced("DEV1", &[1; 32], &[2; 32], &[1; 32]);
    exec(&a.db, &format!("update qrd_device_proof set pk = x'{NEW}'")).await;
    tick().await;
    exec(&b.db, "update peer set note = 'mine'").await;
    let r = pa.pull_once(NOW).await.unwrap();
    assert_eq!(r.applied.refused, [refused(Some(1))]);
    assert_eq!(dev1(&a).await, is(NEW, "uuid-1 alice"));
    assert_eq!(alarms(&a, crate::qrd::ALARM_BACKUP_KEY).await, 0);
}

/// A released device can be deleted on the backup server when `QRD_REG_PROOF` is `record`.
#[tokio::test]
async fn with_record_a_released_device_can_be_deleted_on_the_backup() {
    for change in [true, false] {
        let (a, b, mut pa, mut pb) = guarded_pair().await;
        released_on(&a).await;
        tick().await;
        pb.pull_once(NOW).await.unwrap();
        a.qrd.peer_map().proofs.set_change(change);
        tick().await;
        exec(&b.db, "delete from peer").await;
        pa.pull_once(NOW).await.unwrap();
        assert_eq!(dev1(&a).await.is_some(), change);
    }
}

/// The backup was away for long and takes a snapshot: the machine with the old key loses its
/// route all the same.
#[tokio::test]
async fn a_release_in_a_snapshot_cuts_the_old_machine() {
    let (a, b, _pa, mut pb) = guarded_pair().await;
    let live = b.qrd.peer_map().get("DEV1").await.unwrap();
    live.write().await.socket_addr = "192.0.2.8:9".parse().unwrap();
    released_on(&a).await;
    exec(&a.db, "delete from qrd_changelog").await;
    store::meta_del(&b.db, &[super::net::CURSOR_KEY])
        .await
        .unwrap();
    pb.pull_once(NOW).await.unwrap();
    assert_eq!(dev1(&b).await, is(NEW, "uuid-2 -"));
    assert_eq!(live.read().await.socket_addr.port(), 0);
    assert!(b.qrd.peer_map().proofs.rekey.is_cut("DEV1"));
}

#[tokio::test]
async fn the_primary_keeps_a_proven_device_the_backup_deleted() {
    let (a, b, mut pa, mut pb) = guarded_pair().await;
    exec(&b.db, "delete from peer").await;
    assert_eq!(
        pa.pull_once(NOW).await.unwrap().applied.refused,
        [refused(None)]
    );
    assert_eq!(dev1(&a).await, is(OLD, "uuid-1 alice"));
    let marks = "select count(*) from qrd_tombstone where tbl = 'peer'";
    assert_eq!(one_i64(&a.db, marks).await, 0);
    pb.pull_once(NOW).await.unwrap();
    assert_eq!(dev1(&b).await, is(OLD, "uuid-1 alice"));
}

#[tokio::test]
async fn without_a_proof_or_with_record_the_backup_may_change_a_key() {
    for change in [true, false] {
        let (a, b, mut pa, _pb) = guarded_pair().await;
        let proofs = &a.qrd.peer_map().proofs;
        if change {
            proofs.forget(&["DEV1".to_owned()]);
            exec(&a.db, "delete from qrd_device_proof").await;
        } else {
            proofs.set_change(false);
        }
        // The same installation: another one is a conflict, as ever.
        exec(&b.db, &format!("update peer set pk = x'{NEW}'")).await;
        assert_eq!(pa.pull_once(NOW).await.unwrap().applied.refused.len(), 0);
        assert_eq!(dev1(&a).await, is(NEW, "uuid-1 alice"));
        exec(&b.db, "delete from peer").await;
        pa.pull_once(NOW).await.unwrap();
        assert_eq!(dev1(&a).await, None);
    }
}

/// The primary cannot tell who has proved a key: then all have.
#[tokio::test]
async fn with_unreadable_proofs_the_primary_keeps_every_key() {
    let (a, b, mut pa, _pb) = guarded_pair().await;
    exec(&a.db, "delete from qrd_device_proof").await;
    a.qrd.peer_map().proofs.set_unreadable();
    replaced_on(&b).await;
    assert_eq!(
        pa.pull_once(NOW).await.unwrap().applied.refused,
        [refused(Some(2))]
    );
    assert_eq!(dev1(&a).await, is(OLD, "uuid-1 alice"));
}

/// The new key asks on the primary and is released there.
async fn released_on(a: &Node) {
    let pm = a.qrd.peer_map();
    pm.proofs.rekey.ask(crate::rekey::Ask {
        id: "DEV1".to_owned(),
        pk: [2; 32],
        uuid: b"uuid-2".to_vec().into(),
        ip: "192.0.2.9".to_owned(),
        name: "new".to_owned(),
        platform: String::new(),
        at: crate::qrd::now_secs(),
        n: 1,
        vouched: false,
    });
    crate::rekey::release(pm, "DEV1", &[2; 32], None, "192.0.2.1")
        .await
        .unwrap();
}

/// A release reaches the backup, whichever of the two rows it reads first, and also when the
/// backup had changed the device meanwhile.
#[tokio::test]
async fn a_release_reaches_the_backup_in_either_order() {
    for (first, touched) in [
        ("qrd_rekey_ok", false),
        ("peer", false),
        ("qrd_rekey_ok", true),
        ("", false),
    ] {
        let (a, b, mut pa, mut pb) = guarded_pair().await;
        exec(
            &b.db,
            "insert or ignore into qrd_device_owner(device_id, user_guid)
             select id, user from peer",
        )
        .await;
        let live = b.qrd.peer_map().get("DEV1").await.unwrap();
        live.write().await.socket_addr = "192.0.2.8:9".parse().unwrap();
        tick().await;
        released_on(&a).await;
        if touched {
            // The machine before it registered here from elsewhere.
            tick().await;
            exec(&b.db, "update peer set info = '{\"ip\":\"192.0.2.77\"}'").await;
        }
        if !first.is_empty() {
            // One row by itself, as at the end of a batch.
            let v = answer_changes(
                &a.db,
                Role::Primary,
                0,
                &store::log_id(&a.db).await.unwrap(),
                "",
                0,
                NOW,
                crate::switches::RegProofMode::Change,
            )
            .await
            .unwrap();
            let ch: Vec<Change> = v["changes"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Change::from_json)
                .filter(|c| c.tbl == first)
                .collect();
            assert!(!ch.is_empty(), "{first}: {v}");
            store::apply(&b.db, Role::Backup, store::Guard::Off, ch, None)
                .await
                .unwrap();
        }
        let r = pb.pull_once(NOW).await.unwrap();
        assert_eq!(dev1(&b).await, is(NEW, "uuid-2 -"), "{first} {touched}");
        if first.is_empty() {
            assert_eq!(r.applied.conflicts.len(), 0);
            assert_eq!(r.applied.released, ["DEV1"]);
            let l = live.read().await;
            assert_eq!((&l.pk[..], l.socket_addr.port()), (&[2u8; 32][..], 0));
        }
        let owners = "select count(*) from qrd_device_owner";
        assert_eq!(one_i64(&b.db, owners).await, 0, "{first}");
        // Whatever the backup did meanwhile does not undo it.
        pa.pull_once(NOW).await.unwrap();
        assert_eq!(dev1(&a).await, is(NEW, "uuid-2 -"), "{first} {touched}");
        pb.pull_once(NOW).await.unwrap();
        assert_eq!(dev1(&b).await, is(NEW, "uuid-2 -"), "{first} {touched}");
        // The account comes with the device's own binding.
        tick().await;
        exec(&a.db, "update peer set user = (select guid from user)").await;
        pb.pull_once(NOW).await.unwrap();
        assert_eq!(dev1(&b).await, is(NEW, "uuid-2 alice"));
    }
}

/// The backup still had the key before the release and stored that again: also on `record`.
#[tokio::test]
async fn a_release_is_not_undone_by_the_backup() {
    let (a, b, mut pa, mut pb) = guarded_pair().await;
    released_on(&a).await;
    a.qrd.peer_map().proofs.set_change(false);
    tick().await;
    exec(&b.db, "update peer set info = '{\"n\":1}'").await;
    assert_eq!(
        pa.pull_once(NOW).await.unwrap().applied.refused,
        [refused(Some(1))]
    );
    assert_eq!(dev1(&a).await, is(NEW, "uuid-2 -"));
    // The backup only had not heard of it yet.
    assert_eq!(alarms(&a, crate::qrd::ALARM_BACKUP_KEY).await, 0);
    pb.pull_once(NOW).await.unwrap();
    assert_eq!(dev1(&b).await, is(NEW, "uuid-2 -"));
    tick().await;
    // Nor does a deletion, with `change`.
    a.qrd.peer_map().proofs.set_change(true);
    exec(&b.db, "delete from peer").await;
    pa.pull_once(NOW).await.unwrap();
    assert_eq!(dev1(&a).await, is(NEW, "uuid-2 -"));
}

#[tokio::test]
async fn a_release_comes_with_a_snapshot() {
    let (a, b) = pair().await;
    a.db.insert_peer("DEV1", b"uuid-1", &[1; 32], "{}")
        .await
        .unwrap();
    b.db.insert_peer("DEV1", b"uuid-1", &[1; 32], "{}")
        .await
        .unwrap();
    released_on(&a).await;
    let r = puller(&b, &a).pull_once(NOW).await.unwrap();
    assert!(r.snapshot);
    assert_eq!(dev1(&b).await, is(NEW, "uuid-2 -"));
    let n = "select count(*) from qrd_rekey_ok";
    assert_eq!(one_i64(&b.db, n).await, 1);
    // Requests are the primary's own.
    let n = "select count(*) from qrd_rekey_pending";
    assert_eq!(one_i64(&b.db, n).await, 0);
}

/// Each tells the other its schema and mode; and what that means for `change`.
#[tokio::test]
async fn change_needs_the_other_server_to_know_the_rules() {
    use crate::svcconfig::change_blocked;
    let (a, b, _pa, mut pb) = guarded_pair().await;
    let answer = |mode| {
        let db = a.db.clone();
        async move {
            answer_changes(&db, Role::Primary, -1, "", "", 0, NOW, mode)
                .await
                .unwrap()
        }
    };
    let v = answer(crate::switches::RegProofMode::Change).await;
    assert_eq!(v["schema"], crate::database::SCHEMA_VERSION);
    assert_eq!(v["reg_proof"], "change");
    pb.pull_once(NOW).await.unwrap();

    let peer = |state, schema: Option<i64>, mode: Option<&str>| Status {
        state,
        peer_schema: schema,
        peer_reg_proof: mode.map(str::to_owned),
        ..Default::default()
    };
    let (p, bk) = (Role::Primary, Role::Backup);
    for (role, st, want) in [
        (p, None, None),
        (
            p,
            Some(peer("lost", Some(12), Some("change"))),
            Some("peer_unknown"),
        ),
        (p, Some(peer("ok", None, None)), Some("peer_too_old")),
        (
            p,
            Some(peer("ok", Some(11), Some("record"))),
            Some("peer_too_old"),
        ),
        (
            p,
            Some(peer("ok", Some(12), Some("record"))),
            Some("peer_mode_differs"),
        ),
        (p, Some(peer("ok", Some(12), Some("change"))), None),
        // The backup goes first.
        (bk, Some(peer("ok", Some(12), Some("record"))), None),
        (bk, Some(peer("ok", None, None)), Some("peer_too_old")),
    ] {
        assert_eq!(
            change_blocked(&a.db, role, st.as_ref()).await,
            want,
            "{st:?}"
        );
    }
    // Nobody has proved a key: there is nothing it would protect. The backup never knows.
    exec(&a.db, "update qrd_device_proof set pk = x'09'").await;
    assert_eq!(change_blocked(&a.db, p, None).await, Some("none_proven"));
    let st = peer("ok", Some(12), Some("record"));
    assert_eq!(change_blocked(&b.db, bk, Some(&st)).await, None);
}
