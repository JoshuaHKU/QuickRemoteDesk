//! Runs `tests/upgrade_test.sh`: `upgrade.sh` with stand-ins for systemd, and the real
//! `QRDesk-utils` for the databases made here (doc 66 §1.5).
#![cfg(unix)]

use hbb_common::tokio;
use qrdeskserver::database::{Database, OpenMode};
use std::ops::DerefMut;
use std::process::Command;

/// The cases, in shares that run at the same time, and every ninth of the steps at which an
/// upgrade can be cut off: the power fails there, or the step does. There is always a whole
/// database, and the next run gets to the end.
#[tokio::test]
async fn upgrades_and_ways_back() {
    let share = |part, n| (1..=n).map(move |k| (part, format!("{k}/{n}"), 9, 1));
    run(share("cases", 10).chain(share("steps", 6)).collect()).await;
}

/// All of those steps; takes several minutes, so by itself:
/// `cargo test --test upgrade_script -- --ignored`
#[tokio::test]
#[ignore = "takes several minutes"]
async fn cut_off_at_every_step() {
    for from in 1..=3 {
        let share = |k| ("steps", format!("{k}/6"), 3, from);
        run((1..=6).map(share).collect()).await;
    }
}

/// Part, share, and which steps: every how many, from which on.
type Share = (&'static str, String, u32, u32);

async fn run(shares: Vec<Share>) {
    let dir = tempfile::tempdir().unwrap();
    for (name, old) in [("new.sqlite3", false), ("old.sqlite3", true)] {
        let path = dir.path().join(name);
        let db = Database::open(path.to_str().unwrap(), OpenMode::Create)
            .await
            .unwrap();
        db.with_conn(move |mut c| async move {
            // One file, so that the script's copies of it are complete.
            let mut sql = vec!["pragma wal_checkpoint(truncate)"];
            if !old {
                // A device that has proved its key (doc 72 §6.6).
                sql.insert(
                    0,
                    "insert into qrd_device_proof(device_id, pk, proven_at, last_at)
                     values('p', x'01', 1, 1)",
                );
            }
            if old {
                // As version 8 left it.
                sql = vec![
                    "drop table qrd_path_stat",
                    "drop table qrd_temp_limit",
                    "drop table qrd_totp_mark",
                    "drop table qrd_device_proof",
                    "drop table qrd_rekey_pending",
                    "drop table qrd_rekey_ok",
                    "drop table qrd_selfcheck",
                    "delete from schema_version where version >= 9",
                    // An admin who needs a code from now on.
                    "insert into user(guid, name, password, is_admin) values(x'01', 'dana', 'x', 1)",
                    "insert into qrd_totp(user_guid, secret, state, created_at) values(x'01', x'00', 'on', 1)",
                    "pragma wal_checkpoint(truncate)",
                ];
            }
            for s in sql {
                sqlx::query(s).execute(c.deref_mut()).await?;
            }
            Ok(())
        })
        .await
        .unwrap();
    }
    // Under a name of its own: cargo replaces the built one when another working copy is built
    // into the same target directory, and that may be of another version.
    // 用自己的名字固定住：别的工作副本编译到同一个 target 目录时，cargo 会把原来那个换掉，版本可能不同。
    let built = env!("CARGO_BIN_EXE_QRDesk-utils");
    let utils = dir.path().join("QRDesk-utils");
    std::fs::hard_link(built, &utils)
        .or_else(|_| std::fs::copy(built, &utils).map(drop))
        .unwrap();
    let script = |(part, share, every, from): &Share| {
        Command::new("bash")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/upgrade_test.sh"
            ))
            .arg(dir.path())
            .arg(&utils)
            .args([part, share.as_str()])
            .env("EVERY", every.to_string())
            .env("FROM", from.to_string())
            .output()
            .unwrap()
    };
    let fakes = script(&("fakes", "1/1".to_owned(), 1, 1));
    let said = String::from_utf8_lossy(&fakes.stderr);
    assert!(fakes.status.success(), "{said}");
    let done: Vec<_> = std::thread::scope(|s| {
        let all: Vec<_> = shares.iter().map(|x| s.spawn(|| script(x))).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    for out in &done {
        print!("{}", String::from_utf8_lossy(&out.stdout));
        print!("{}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(done.iter().all(|out| out.status.success()));
}
