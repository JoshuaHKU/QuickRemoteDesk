//! What `upgrade.sh` cannot do itself (doc 66 §1): look at the database, try the schema upgrade
//! on a copy, and ask a running server whether it still answers. Every command prints one fact
//! a line, `name value`, for the script to read. Only `rehearse` and `settle` write.
//!
//! `upgrade.sh` 自己做不了的事（设计 66 §1）：查看数据库、在副本上试一次结构升级、确认运行中的服务是否
//! 仍在应答。每条命令每行输出一项 `名称 值`，供脚本读取。只有 `rehearse` 和 `settle` 会写。

use crate::database::{db_file_path, peek_schema_version, schema_of, Database, SCHEMA_VERSION};
use crate::{cluster, qrd};
use hbb_common::{
    bail,
    futures::future::join_all,
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message, RegisterPeer, RendezvousMessage, TestNatRequest},
    tcp::FramedStream,
    tokio::{
        net::{TcpStream, UdpSocket},
        task::spawn_blocking,
        time::timeout,
    },
    ResultType,
};
use serde_json::Value;
use sodiumoxide::crypto::sign;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    ConnectOptions, Connection, Row, SqliteConnection,
};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// What `upgrade.sh` asks for before it goes by these commands; raised when one of them changes.
pub const API: &str = "api 4";

const CAPS: &str = "/api/qrd/caps";
/// For one connection, and again for its answer.
const ANSWER: Duration = Duration::from_secs(3);
const ANSWER_MAX: u64 = 1024 * 1024;

async fn read_only(db: &str) -> ResultType<SqliteConnection> {
    if !db_file_path(db).is_file() {
        bail!("no database at {db}");
    }
    let opts = SqliteConnectOptions::from_str(db)?
        .read_only(true)
        .busy_timeout(Duration::from_secs(5));
    Ok(opts.connect().await?)
}

/// The admins who need a code for the console: `admin_totp`, how many unused recovery codes are
/// left, and the name. And those who cannot sign in until they bind an authenticator here,
/// because they have one on the primary server (`qrd_totp_mark`): `admin_bind` and the name.
/// Nothing for a database from before two-step verification.
///
/// 登录管理台需要验证码的管理员：`admin_totp`、剩余恢复码数量、账号名。以及要先在本机绑定才能登录的：
/// 他们在主服务器上开启了两步验证（`qrd_totp_mark`），输出 `admin_bind` 和账号名。数据库还没有两步验
/// 证时不输出。
pub async fn admins(db: &str) -> ResultType<Vec<String>> {
    let mut c = read_only(db).await?;
    let tables: Vec<String> = sqlx::query_scalar(
        "select name from sqlite_master
         where type = 'table' and name in ('qrd_totp', 'qrd_totp_mark')",
    )
    .fetch_all(&mut c)
    .await?;
    let has = |t: &str| tables.iter().any(|x| x == t);
    if !has("qrd_totp") {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = sqlx::query(
        "select u.name, (select count(*) from qrd_totp_recovery r
                         where r.user_guid = u.guid and r.used_at is null)
         from user u join qrd_totp t on t.user_guid = u.guid
         where u.is_admin = 1 and u.status = 1 and t.state = 'on' order by u.name",
    )
    .fetch_all(&mut c)
    .await?
    .iter()
    .map(|r| {
        let (name, left): (String, i64) = (r.get(0), r.get(1));
        format!("admin_totp {left} {}", qrd::cli_safe(&name))
    })
    .collect();
    // From schema 10 on.
    if has("qrd_totp_mark") {
        let names: Vec<String> = sqlx::query_scalar(
            "select u.name from user u join qrd_totp_mark m on m.user_guid = u.guid
             where u.is_admin = 1 and u.status = 1 and u.guid not in
               (select user_guid from qrd_totp where state = 'on') order by u.name",
        )
        .fetch_all(&mut c)
        .await?;
        let line = |n: &String| format!("admin_bind {}", qrd::cli_safe(n));
        out.extend(names.iter().map(line));
    }
    Ok(out)
}

/// The facts about a database: its schema and the one this program needs, whether it is sound
/// (`full` only; that reads all of it), whether it belongs to a pair of servers, and how many
/// browser sessions are running.
///
/// 数据库的情况：它的结构版本和本程序需要的版本、是否完好（只在 `full` 时检查，要读完整个库）、是否
/// 属于主备中的一台、有多少网页会话正在进行。
pub async fn look(db: &str, full: bool) -> ResultType<Vec<String>> {
    let schema = peek_schema_version(db).await?;
    facts(&mut read_only(db).await?, schema, full).await
}

/// The lines of [`look`] over a connection that is open already.
async fn facts(c: &mut SqliteConnection, schema: i64, full: bool) -> ResultType<Vec<String>> {
    let mut out = vec![
        format!("schema {schema}"),
        format!("expected {SCHEMA_VERSION}"),
    ];
    if full {
        let r: String = sqlx::query_scalar("pragma integrity_check(1)")
            .fetch_one(&mut *c)
            .await?;
        out.push(format!("integrity {}", r.replace('\n', " ")));
    }
    // An older database may not have the table yet: then nothing is mirrored.
    let state: Option<String> =
        sqlx::query_scalar("select v from qrd_cluster_meta where k = 'status'")
            .fetch_optional(&mut *c)
            .await
            .unwrap_or_default();
    let origin: Option<String> =
        sqlx::query_scalar("select v from qrd_cluster_meta where k = 'origin'")
            .fetch_optional(&mut *c)
            .await
            .unwrap_or_default();
    let state: Value = state
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mirror = state["peer"].as_str().is_some_and(|p| !p.is_empty())
        || origin.as_deref() == Some(cluster::store::Role::Backup.letter());
    out.push(format!("mirror {}", if mirror { "yes" } else { "no" }));
    let count = "select
          (select count(*) from audit_alarm where typ = ?1 and created_at > datetime('now', '-1 day')
             and json_extract(info, '$.event') = 'start')
        - (select count(*) from audit_alarm e where typ = ?1
             and json_extract(info, '$.event') = 'end' and exists (
               select 1 from audit_alarm s where s.typ = ?1
                 and s.created_at > datetime('now', '-1 day')
                 and json_extract(s.info, '$.event') = 'start'
                 and json_extract(s.info, '$.session') = json_extract(e.info, '$.session')))";
    let live: i64 = sqlx::query_scalar(count)
        .bind(qrd::ALARM_WEB_SESSION)
        .fetch_one(&mut *c)
        .await
        .unwrap_or(0);
    out.push(format!("web_sessions {}", live.max(0)));
    Ok(out)
}

/// A consistent copy of a database in use; `to` must not exist.
///
/// 给正在使用的数据库做一份一致的副本；`to` 必须还不存在。
pub async fn copy(db: &str, to: &str) -> ResultType<()> {
    let mut c = read_only(db).await?;
    sqlx::query("vacuum into ?")
        .bind(to)
        .execute(&mut c)
        .await?;
    Ok(())
}

/// Brings the copy `db` to this program's schema as a start would, then looks at it.
///
/// 像启动时那样把副本 `db` 升级到本程序的结构，再检查一遍。
pub async fn rehearse(db: &str) -> ResultType<Vec<String>> {
    drop(Database::open_cli(db, true).await?);
    look(db, true).await
}

/// Makes `db` a single file: what is in its log goes into it, and nothing is left beside it, so
/// that it can be replaced by a rename. The schema stays. Then looks at all of it.
///
/// 把 `db` 收成单独一个文件：日志并入主文件，旁边不留任何文件，之后就能用一次改名替换。不升级结构。
/// 完成后做一次完整检查。
pub async fn settle(db: &str) -> ResultType<Vec<String>> {
    if !db_file_path(db).is_file() {
        bail!("no database at {db}");
    }
    let mut c = SqliteConnectOptions::from_str(db)?
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5))
        .connect()
        .await?;
    let busy: i64 = sqlx::query("pragma wal_checkpoint(truncate)")
        .fetch_one(&mut c)
        .await?
        .get(0);
    // Over this connection: one that only reads would leave an (empty) log behind.
    let schema = schema_of(&mut c, db).await?;
    let out = facts(&mut c, schema, true).await?;
    // The last one to close removes the log.
    c.close().await?;
    let left =
        |f: &str| std::path::Path::new(&format!("{}{f}", db_file_path(db).display())).exists();
    if busy != 0 || left("-wal") || left("-journal") {
        bail!("{db} is in use");
    }
    Ok(out)
}

/// Doc 72 §6.6, for a database just restored from an older copy: forgets which devices have proved
/// their key, as a key replaced since the copy was made would otherwise be refused. `proofs N`.
///
/// 设计 72 §6.6，用于刚从旧副本恢复的数据库：忘掉哪些设备证明过密钥，否则在那之后换过的密钥会被拒绝。
pub async fn proof_reset(db: &str) -> ResultType<Vec<String>> {
    if !db_file_path(db).is_file() {
        bail!("no database at {db}");
    }
    let mut c = SqliteConnectOptions::from_str(db)?
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .busy_timeout(Duration::from_secs(5))
        .connect()
        .await?;
    let n = crate::regproof::reset_on(&mut c).await?;
    c.close().await?;
    Ok(vec![format!("proofs {n}")])
}

/// What answers at each address: `caps` (the account API, its answer signed with `key`),
/// `signal` (the signalling protocol), `open` (something else) or `closed`. An address that
/// begins with `udp:` is asked over UDP: `signal`, `registers` or `silent`.
///
/// 每个地址上是谁在应答：`caps` 是账号接口，且应答确由 `key` 签名；`signal` 是信令协议；`open` 是其他；
/// `closed` 是连不上。以 `udp:` 开头的地址用 UDP 问，结果是 `signal`、`registers`
/// 或 `silent`。
pub async fn probe(key: &str, addrs: &[String]) -> ResultType<Vec<String>> {
    let key = base64::decode(key.trim())
        .ok()
        .and_then(|b| sign::PublicKey::from_slice(&b));
    let Some(key) = key else {
        bail!("this is not a server public key");
    };
    let asked = addrs.iter().map(|a| {
        let key = &key;
        async move {
            let kind = match a.strip_prefix("udp:") {
                Some(a) => ask_udp(a).await,
                None => match local_addr(a) {
                    Some(at) => ask(at, key).await,
                    None => "closed",
                },
            };
            format!("{a} {kind}")
        }
    });
    Ok(join_all(asked).await)
}

/// The address to connect to for one that is listened on, as `ss` writes it.
fn local_addr(listened: &str) -> Option<SocketAddr> {
    let (host, port) = listened.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    // "%eth0" and the like.
    let host = host.split('%').next()?;
    let ip = match host {
        "*" | "0.0.0.0" => IpAddr::from([127, 0, 0, 1]),
        // Usually takes IPv4 too, but need not.
        "::" => IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
        h => h.parse().ok()?,
    };
    Some(SocketAddr::new(ip, port))
}

/// What answers over TCP at `at`; see [`probe`].
///
/// `at` 上用 TCP 应答的是什么，见 [`probe`]。
async fn ask(at: SocketAddr, key: &sign::PublicKey) -> &'static str {
    let Ok(Ok(s)) = timeout(ANSWER, TcpStream::connect(at)).await else {
        return "closed";
    };
    if signals(s, at).await {
        return "signal";
    }
    if caps_signed(at, key).await.unwrap_or(false) {
        return "caps";
    }
    "open"
}

/// An ID no device can have: the server asks for its key, whatever is switched off, and stores
/// nothing (`handle_udp`).
///
/// 任何设备都不可能用的 ID：不管关了什么开关，服务端都会应答（索要密钥），并且什么也不保存。
pub(crate) const NO_ID: &str = "-";

/// `signal` when the NAT test is answered over UDP; `registers` when only registrations are, as
/// with `UDP_PUNCH=N`; else `silent`.
///
/// UDP 上的 NAT 检测有应答就是 `signal`；只应答注册（`UDP_PUNCH=N` 时如此）是 `registers`；都没有是
/// `silent`。
async fn ask_udp(listened: &str) -> &'static str {
    let answers = async {
        let at = local_addr(listened)?;
        let any = if at.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let s = UdpSocket::bind(any).await.ok()?;
        s.connect(at).await.ok()?;
        let mut nat = RendezvousMessage::new();
        nat.set_test_nat_request(TestNatRequest::default());
        let mut reg = RendezvousMessage::new();
        reg.set_register_peer(RegisterPeer {
            id: NO_ID.to_owned(),
            ..Default::default()
        });
        let mut b = [0u8; 1500];
        for (m, kind) in [(nat, "signal"), (reg, "registers")] {
            let m = m.write_to_bytes().ok()?;
            // A datagram may be lost.
            for _ in 0..3 {
                s.send(&m).await.ok()?;
                let Ok(r) = timeout(Duration::from_secs(1), s.recv(&mut b)).await else {
                    continue;
                };
                let b = &b[..r.ok()?];
                return match kind {
                    "signal" => is_nat_answer(b),
                    _ => is_register_answer(b),
                }
                .then_some(kind);
            }
        }
        None
    };
    answers.await.unwrap_or("silent")
}

fn is_register_answer(b: &[u8]) -> bool {
    let m = RendezvousMessage::parse_from_bytes(b)
        .ok()
        .and_then(|m| m.union);
    matches!(m, Some(rendezvous_message::Union::RegisterPeerResponse(_)))
}

fn is_nat_answer(b: &[u8]) -> bool {
    matches!(
        RendezvousMessage::parse_from_bytes(b).map(|m| m.union),
        Ok(Some(rendezvous_message::Union::TestNatResponse(_)))
    )
}

/// Whether the signalling protocol answers on this connection.
///
/// 这条连接上是否有信令协议应答。
async fn signals(s: TcpStream, at: SocketAddr) -> bool {
    let mut s = FramedStream::from(s, at);
    // What another protocol sends must not be taken for the length of a large frame.
    s.codec_mut().set_max_packet_length(4096);
    let mut m = RendezvousMessage::new();
    m.set_test_nat_request(TestNatRequest::default());
    if s.send(&m).await.is_err() {
        return false;
    }
    let Some(Ok(b)) = s.next_timeout(ANSWER.as_millis() as u64).await else {
        return false;
    };
    is_nat_answer(&b)
}

/// Whether the account API answers there with the signature of `key`. The certificate is not looked
/// at, so only the signature tells this server from another program on the port.
///
/// 那里的账号接口应答是否由 `key` 签名。这里不看证书，所以只有签名能分辨端口上是不是本服务端。
async fn caps_signed(at: SocketAddr, key: &sign::PublicKey) -> Option<bool> {
    let r = spawn_blocking(move || get_caps(at)).await.ok()?.ok()?;
    let end = r.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&r[..end]).ok()?;
    let of = |k: &str| {
        head.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.trim())
    };
    let sig = sign::Signature::from_bytes(&base64::decode(of("x-qrd-sig")?).ok()?).ok()?;
    let msg = qrd::response_message(CAPS, of("x-qrd-ts")?, &r[end + 4..]);
    Some(sign::verify_detached(&sig, &msg, key))
}

/// The answer to one GET over TLS, as it came. The certificate is not looked at: this asks this
/// host, and the caller goes by the signature on the answer. With `rustls` on every platform,
/// because not every system library reads the key-bound certificate.
///
/// 用 TLS 取一次应答，原样返回。不看证书：问的是本机，是否可信由调用者按应答上的签名判断。
fn get_caps(at: SocketAddr) -> std::io::Result<Vec<u8>> {
    let cfg = rustls::ClientConfig::builder()
        .with_safe_defaults()
        .with_custom_certificate_verifier(Arc::new(crate::certrenew::Capture))
        .with_no_client_auth();
    // Any name will do, and rustls 0.20 takes no address.
    let name = rustls::ServerName::try_from("localhost")
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let sock = std::net::TcpStream::connect_timeout(&at, ANSWER)?;
    sock.set_read_timeout(Some(ANSWER))?;
    sock.set_write_timeout(Some(ANSWER))?;
    let mut s = rustls::StreamOwned::new(conn, sock);
    // HTTP/1.0: the body comes in one piece and ends with the connection.
    write!(s, "GET {CAPS} HTTP/1.0\r\nHost: {at}\r\n\r\n")?;
    let mut out = Vec::new();
    match s.take(ANSWER_MAX).read_to_end(&mut out) {
        // Closed without a goodbye. A cut-off answer has no good signature anyway.
        Err(e) if e.kind() != std::io::ErrorKind::UnexpectedEof => Err(e),
        _ => Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::OpenMode;
    use std::ops::DerefMut;

    #[test]
    fn addresses_as_ss_writes_them() {
        for (s, at) in [
            ("0.0.0.0:21116", "127.0.0.1:21116"),
            ("*:21116", "127.0.0.1:21116"),
            ("[::]:21116", "[::1]:21116"),
            ("192.0.2.4%eth0:1", "192.0.2.4:1"),
            ("[2001:db8::4]:7", "[2001:db8::4]:7"),
        ] {
            assert_eq!(local_addr(s), Some(at.parse().unwrap()), "{s}");
        }
        assert_eq!(local_addr("21116"), None);
        assert_eq!(local_addr("host:21116"), None);
    }

    #[tokio::test]
    async fn admins_who_need_a_code_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.sqlite3").to_str().unwrap().to_owned();
        let db = Database::open(&path, OpenMode::Create).await.unwrap();
        assert!(admins(&path).await.unwrap().is_empty());
        for (name, admin) in [("ann", true), ("bob", true), ("cid", false), ("dan", true)] {
            db.insert_user(name, "h", admin).await.unwrap();
        }
        let run = |sql: &'static str| {
            let db = db.clone();
            async move {
                let mut c = db.conn().await.unwrap();
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        };
        run("insert into qrd_totp(user_guid, secret, state, created_at)
             select guid, x'00', case name when 'bob' then 'pending' else 'on' end, 1 from user")
        .await;
        run(
            "insert into qrd_totp_recovery(user_guid, code_hash, used_at)
             select guid, x'01', null from user union all select guid, x'02', 5 from user",
        )
        .await;
        run("update user set status = 0 where name = 'dan'").await;
        assert_eq!(admins(&path).await.unwrap(), ["admin_totp 1 ann"]);
        // On at the primary server: bob has begun here only, eve has not at all.
        db.insert_user("eve", "h", true).await.unwrap();
        run("insert or replace into qrd_totp_mark select guid, 1 from user").await;
        let want = ["admin_totp 1 ann", "admin_bind bob", "admin_bind eve"];
        assert_eq!(admins(&path).await.unwrap(), want);
        run("drop table qrd_totp_mark").await;
        assert_eq!(admins(&path).await.unwrap(), want[..1]);
        run("drop table qrd_totp").await;
        assert!(admins(&path).await.unwrap().is_empty());
        assert!(admins("/nowhere").await.is_err());
    }

    #[tokio::test]
    async fn a_copy_is_upgraded_and_the_original_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
        let (one, two) = (path("one.sqlite3"), path("two.sqlite3"));
        assert!(look(&one, true).await.is_err(), "not there");
        let db = Database::open(&one, OpenMode::Create).await.unwrap();
        db.with_conn(|mut c| async move {
            for sql in [
                "drop table qrd_path_stat",
                "drop table qrd_temp_limit",
                "drop table qrd_totp_mark",
                "drop table qrd_device_proof",
                "drop table qrd_rekey_pending",
                "drop table qrd_rekey_ok",
                "drop table qrd_selfcheck",
                "delete from schema_version where version >= 9",
                "insert into audit_alarm(device_id, typ, info, nonce) values
                   ('', 2025, '{\"session\":\"a\",\"event\":\"start\"}', '1'),
                   ('', 2025, '{\"session\":\"a\",\"event\":\"end\"}', '2'),
                   ('', 2025, '{\"session\":\"b\",\"event\":\"start\"}', '3'),
                   ('', 2025, '{\"session\":\"c\",\"event\":\"refused\"}', '4')",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
            Ok(())
        })
        .await
        .unwrap();
        copy(&one, &two).await.unwrap();
        assert!(copy(&one, &two).await.is_err(), "never over something");
        let expected = format!("expected {SCHEMA_VERSION}");
        let old = [
            "schema 8",
            &expected,
            "integrity ok",
            "mirror no",
            "web_sessions 1",
        ];
        assert_eq!(look(&one, true).await.unwrap(), old);
        assert_eq!(
            rehearse(&two).await.unwrap()[0],
            format!("schema {SCHEMA_VERSION}")
        );
        assert_eq!(look(&one, true).await.unwrap(), old);
        // With its log, as after a crash, and still at its own schema.
        drop(db);
        let mut c = SqliteConnectOptions::from_str(&one)
            .unwrap()
            .connect()
            .await
            .unwrap();
        for sql in ["pragma journal_mode = wal", "create table t(x)"] {
            sqlx::query(sql).execute(&mut c).await.unwrap();
        }
        let three = path("three.sqlite3");
        for f in ["", "-wal"] {
            std::fs::copy(format!("{one}{f}"), format!("{three}{f}")).unwrap();
        }
        drop(c);
        assert_eq!(settle(&three).await.unwrap(), old);
        assert!(!std::path::Path::new(&format!("{three}-wal")).exists());
        let mut c = read_only(&three).await.unwrap();
        sqlx::query("select x from t")
            .fetch_all(&mut c)
            .await
            .unwrap();
        assert!(settle(&path("none")).await.is_err());
        let db = Database::open_cli(&two, false).await.unwrap();
        let role = cluster::store::Role::Backup.letter();
        cluster::store::meta_set(&db, "origin", role).await.unwrap();
        let v = look(&two, false).await.unwrap();
        assert_eq!(v[2], "mirror yes");
    }

    #[tokio::test]
    async fn proofs_are_forgotten_in_a_restored_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.sqlite3").to_str().unwrap().to_owned();
        assert!(proof_reset(&path).await.is_err(), "not there");
        let db = Database::open(&path, OpenMode::Create).await.unwrap();
        let run = |sql: &'static str| {
            let db = &db;
            async move {
                let mut c = db.conn().await.unwrap();
                sqlx::query(sql).execute(c.deref_mut()).await.unwrap();
            }
        };
        run(
            "insert into qrd_device_proof(device_id, pk, proven_at, last_at)
             values('a', x'01', 1, 1), ('b', x'02', 1, 1)",
        )
        .await;
        run("insert into qrd_cluster_meta(k, v) values('clean_stop', '1')").await;
        assert_eq!(proof_reset(&path).await.unwrap(), ["proofs 2"]);
        assert_eq!(proof_reset(&path).await.unwrap(), ["proofs 0"]);
        let left: i64 = sqlx::query_scalar(
            "select (select count(*) from qrd_device_proof)
                  + (select count(*) from qrd_cluster_meta where k = 'clean_stop')",
        )
        .fetch_one(db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
        assert_eq!(left, 0);
        // One of before there were proofs, and one of build 81.
        run("drop table qrd_rekey_pending").await;
        assert_eq!(proof_reset(&path).await.unwrap(), ["proofs 0"]);
        run("drop table qrd_device_proof").await;
        assert_eq!(proof_reset(&path).await.unwrap(), ["proofs 0"]);
    }

    /// A server without UDP hole punching is told from one that does not answer at all.
    #[tokio::test]
    async fn registrations_only() {
        assert!(!crate::rendezvous_server::registrable_id(NO_ID));
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1500];
            loop {
                let (n, from) = s.recv_from(&mut b).await.unwrap();
                let m = RendezvousMessage::parse_from_bytes(&b[..n]).unwrap();
                if matches!(m.union, Some(rendezvous_message::Union::RegisterPeer(_))) {
                    let mut m = RendezvousMessage::new();
                    m.set_register_peer_response(Default::default());
                    s.send_to(&m.write_to_bytes().unwrap(), from).await.unwrap();
                }
            }
        });
        assert_eq!(ask_udp(&at.to_string()).await, "registers");
    }

    #[tokio::test]
    async fn nobody_there_or_somebody_else() {
        let (pk, _) = sign::gen_keypair();
        let key = base64::encode(pk);
        assert!(probe("not a key", &[]).await.is_err());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = l.local_addr().unwrap().to_string();
        let gone = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().to_string()
        };
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        let v = probe(&key, &[open.clone(), gone.clone()]).await.unwrap();
        assert_eq!(v, [format!("{open} open"), format!("{gone} closed")]);
        let v = probe(&key, &[format!("udp:{gone}")]).await.unwrap();
        assert_eq!(v, [format!("udp:{gone} silent")]);
    }
}
