//! Write-only secrets (doc 17 §4.7): DNS provider keys and the like.
//!
//! Stored in `qrd_secret`, sealed with XChaCha20-Poly1305 under `secret.key`
//! (32 random bytes, mode 0600, in the data directory, created on first use;
//! `QRD_SECRET_KEY` names another path).
//! The slot name (`kind`, e.g. `ddns:3`) is the associated data, so a sealed
//! value cannot be moved to another slot. The console and the CLI only ever
//! write a secret or show its last four characters (`hint`); only the server
//! itself opens one, to call the provider.
//!
//! This keeps provider keys out of a database copied on its own (a support
//! ticket, a backup restored elsewhere). It does not protect against someone
//! who can read the whole data directory: they also have `id_ed25519`.
//!
//! 只写不读的机密（DNS 服务商密钥等），用 `secret.key` 加密后存进数据库。
//! 槽位名参与认证，密文不能挪到别的槽位使用；管理台和命令行只能写入，或看到
//! 末四位，只有服务自己会解开。
//! 能防：数据库单独外流。不能防：整个数据目录被读走，那时服务器私钥也在里面。

use crate::common::write_secret_new;
use crate::database::Database;
use hbb_common::{anyhow::anyhow, bail, ResultType};
use sodiumoxide::crypto::aead::xchacha20poly1305_ietf as aead;
use sqlx::Row;
use std::{
    io::ErrorKind,
    ops::DerefMut,
    path::{Path, PathBuf},
    time::Duration,
};

/// The key file, relative to the data directory (the working directory).
pub const KEY_FILE: &str = "secret.key";
/// Longest secret accepted.
pub const MAX_LEN: usize = 1024;

/// `QRD_SECRET_KEY` overrides the key file's path (tests use a temp dir).
fn key_path() -> PathBuf {
    match std::env::var("QRD_SECRET_KEY") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => PathBuf::from(KEY_FILE),
    }
}

/// Last four characters of a secret, for display.
pub fn hint(secret: &str) -> String {
    let c: Vec<char> = secret.chars().collect();
    if c.len() <= 4 {
        return "****".to_owned();
    }
    c[c.len() - 4..].iter().collect()
}

/// The 32-byte secret-box key from `key_path()`; with `create`, a missing
/// file is created with a fresh random key.
///
/// 只有 `create` 为真时才新建密钥文件。读取失败绝不另建新钥，否则旧机密再也解不开。
pub(crate) fn load_key(create: bool) -> ResultType<aead::Key> {
    load_key_at(&key_path(), create)
}

fn load_key_at(p: &Path, create: bool) -> ResultType<aead::Key> {
    let read = || -> std::io::Result<ResultType<aead::Key>> {
        let b = std::fs::read(p)?;
        Ok(aead::Key::from_slice(&b)
            .ok_or_else(|| anyhow!("{} must hold exactly 32 bytes", p.display())))
    };
    match read() {
        Ok(k) => k,
        Err(e) if e.kind() == ErrorKind::NotFound && create => {
            if publish_key(p, &aead::gen_key().0, |a, b| std::fs::hard_link(a, b))
                .map_err(|e| anyhow!("cannot create {}: {e}", p.display()))?
            {
                hbb_common::log::info!("created {}", p.display());
            }
            // What is there now, whoever made it.
            read().map_err(|e| anyhow!("cannot read {}: {e}", p.display()))?
        }
        Err(e) => bail!("cannot read {}: {e}", p.display()),
    }
}

/// Puts a new key file at `p`, unless there is one: the server and `QRDesk-utils` may both be
/// the first to need it, and only one key may come of that. False if another was first.
///
/// The key is written to a file of its own, and only gets its name once all of it is on the
/// disk. A hard link does that in one step and, unlike a rename, never replaces a file. So
/// nobody ever reads half a key, not even after a power cut; that may only leave a
/// `secret.key.new-*` behind, which nothing reads.
///
/// **Such a file may be the key itself under a second name** (one inode, if the power failed
/// after the link was made). `rm` takes only the name away; `shred`, or anything else that
/// writes to it, destroys the key. [`remove_left`] removes the names.
///
/// 把新密钥放到 `p`，已经有了就不动：服务端和 `QRDesk-utils` 可能同时第一次用到密钥，只能产生一份。
/// 被别人抢先时返回 false。
///
/// 先写进单独的文件，全部落盘后才给它正式的名字。用硬链接：一步完成，而且与改名不同，绝不会覆盖已有
/// 文件。所以任何时候都读不到半截密钥，断电后也一样；断电最多留下一个没有程序读的 `secret.key.new-*`。
///
/// **残留的这个文件可能就是正式密钥的另一个名字**（断电发生在建好链接之后，两者是同一个 inode）。`rm` 只去掉
/// 名字，没有危险；`shred` 或其他写入操作会毁掉正式密钥。[`remove_left`] 会去掉这些名字。
fn publish_key(
    p: &Path,
    k: &[u8],
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let mut name = p.file_name().ok_or(ErrorKind::InvalidInput)?.to_owned();
    let unique = sodiumoxide::randombytes::randombytes(8);
    name.push(format!("{NEW}{}", sodiumoxide::hex::encode(unique)));
    let tmp = p.with_file_name(name);
    // Without links there is no way that is as safe: a file made under its own name can, after a
    // power cut, have the right length and nothing but zeros in it.
    // 不支持硬链接时没有同样安全的办法：直接以正式名字创建，断电后文件可能长度正确而内容全是零。
    let linked = write_secret_new(&tmp, k).and_then(|_| match link(&tmp, p) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => Err(std::io::Error::new(
            e.kind(),
            format!(
                "{e}. This needs a hard link, which some file systems do not have (FAT, exFAT, \
                 some network shares). Keep the data directory on ext4, XFS, Btrfs, APFS or \
                 NTFS, or name a file on one of them with QRD_SECRET_KEY"
            ),
        )),
        r => r,
    });
    std::fs::remove_file(&tmp).ok();
    let first = match linked {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
    };
    // What is sealed with the key must not outlive its name.
    // 名字也要落盘：不能用密钥加密的内容还在，密钥文件却没了。
    #[cfg(unix)]
    {
        let dir = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(first)
}

/// Between the name of the key file and what makes a new one's name unique.
const NEW: &str = ".new-";
/// What is younger may still be in the hands of the process that made it.
const LEFT_AFTER: Duration = Duration::from_secs(600);

/// Removes the names that a power cut left while a key was made. Only names: see `publish_key`.
pub(crate) fn remove_left() {
    remove_left_at(&key_path(), LEFT_AFTER);
    // The server's own key is made in the same way: `common::publish_new`.
    // 服务器自己的密钥也是这样建的。
    remove_left_at(Path::new("id_ed25519"), LEFT_AFTER);
    remove_left_at(Path::new("id_ed25519.pub"), LEFT_AFTER);
}

fn remove_left_at(p: &Path, older: Duration) {
    let (Some(name), Some(dir)) = (p.file_name().and_then(|n| n.to_str()), p.parent()) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let ours = |n: &str| {
        let id = n.strip_prefix(name).and_then(|n| n.strip_prefix(NEW));
        id.is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = || {
            let made = e.metadata().and_then(|m| m.modified()).ok()?;
            made.elapsed().ok().filter(|t| *t >= older)
        };
        if !e.file_name().to_str().is_some_and(ours) || old().is_none() {
            continue;
        }
        // Never a write: it may be the key itself.
        // 绝不写入：它可能就是密钥本身。
        match std::fs::remove_file(e.path()) {
            Ok(()) => hbb_common::log::info!("removed {}, left over", e.path().display()),
            Err(x) => hbb_common::log::warn!("cannot remove {}: {x}", e.path().display()),
        }
    }
}

/// Seals `plain` for slot `kind` (nonce || ciphertext).
///
/// 槽位名 `kind` 作为附加认证数据：同一段密文换个槽位就解不开。
pub fn seal_with(key: &aead::Key, kind: &str, plain: &str) -> Vec<u8> {
    let n = aead::gen_nonce();
    let mut out = n.0.to_vec();
    out.extend(aead::seal(plain.as_bytes(), Some(kind.as_bytes()), &n, key));
    out
}

/// Opens a value sealed by [`seal_with`] for the same slot.
pub fn open_with(key: &aead::Key, kind: &str, sealed: &[u8]) -> ResultType<String> {
    if sealed.len() < aead::NONCEBYTES {
        bail!("secret {kind}: too short");
    }
    let (n, c) = sealed.split_at(aead::NONCEBYTES);
    let n = aead::Nonce::from_slice(n).ok_or_else(|| anyhow!("secret {kind}: bad nonce"))?;
    let p = aead::open(c, Some(kind.as_bytes()), &n, key)
        .map_err(|_| anyhow!("secret {kind}: cannot be opened (secret.key replaced?)"))?;
    Ok(String::from_utf8(p)?)
}

/// Stores (or replaces) the secret of slot `kind`.
pub async fn put(db: &Database, kind: &str, plain: &str) -> ResultType<()> {
    // Keys never start or end with blanks; a pasted newline or space would
    // only break the signature.
    let plain = plain.trim();
    if plain.is_empty() || plain.len() > MAX_LEN {
        bail!("secret must be 1..={MAX_LEN} bytes");
    }
    let key = load_key(true)?;
    let sealed = seal_with(&key, kind, plain);
    let h = hint(plain);
    let now = crate::qrd::now_ms();
    let kind = kind.to_owned();
    db.with_conn(|mut c| async move {
        sqlx::query(
            "insert into qrd_secret(kind, ciphertext, hint, updated_at) values(?,?,?,?)
             on conflict(kind) do update set ciphertext=excluded.ciphertext,
             hint=excluded.hint, updated_at=excluded.updated_at",
        )
        .bind(&kind)
        .bind(&sealed)
        .bind(&h)
        .bind(now)
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

/// The hint (last four characters) of slot `kind`, if it is set.
pub async fn hint_of(db: &Database, kind: &str) -> ResultType<Option<String>> {
    let kind = kind.to_owned();
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("select hint from qrd_secret where kind=?")
            .bind(&kind)
            .fetch_optional(c.deref_mut())
            .await?
            .map(|r| {
                r.try_get::<Option<String>, _>(0)
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            }))
    })
    .await
}

/// The plain secret of slot `kind`. Server-internal only: never returned by an
/// API or printed by the CLI.
pub async fn get(db: &Database, kind: &str) -> ResultType<Option<String>> {
    let k = kind.to_owned();
    let row: Option<Vec<u8>> = db
        .with_conn(|mut c| async move {
            Ok(
                sqlx::query("select ciphertext from qrd_secret where kind=?")
                    .bind(&k)
                    .fetch_optional(c.deref_mut())
                    .await?
                    .and_then(|r| r.try_get::<Vec<u8>, _>(0).ok()),
            )
        })
        .await?;
    match row {
        None => Ok(None),
        Some(b) => Ok(Some(open_with(&load_key(false)?, kind, &b)?)),
    }
}

/// Removes slot `kind`.
pub async fn remove(db: &Database, kind: &str) -> ResultType<()> {
    let kind = kind.to_owned();
    db.with_conn(|mut c| async move {
        sqlx::query("delete from qrd_secret where kind=?")
            .bind(&kind)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_round_trip_and_slot_binding() {
        sodiumoxide::init().ok();
        let k = aead::gen_key();
        let s = seal_with(&k, "ddns:1", "LTAIsecretvalue");
        assert_eq!(open_with(&k, "ddns:1", &s).unwrap(), "LTAIsecretvalue");
        // Another slot, another key, or a flipped byte: refused.
        assert!(open_with(&k, "ddns:2", &s).is_err());
        assert!(open_with(&aead::gen_key(), "ddns:1", &s).is_err());
        let mut bad = s.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open_with(&k, "ddns:1", &bad).is_err());
        assert!(open_with(&k, "ddns:1", &s[..10]).is_err());
    }

    fn names(d: &Path) -> Vec<String> {
        let all = std::fs::read_dir(d).unwrap();
        all.map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Everybody who is the first to need the key gets the same one, and nobody sees a part
    /// of it.
    #[test]
    fn one_key_for_all_who_come_first() {
        sodiumoxide::init().unwrap();
        for _ in 0..50 {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join(KEY_FILE);
            let start = std::sync::Barrier::new(8);
            let keys: Vec<_> = std::thread::scope(|s| {
                let one = || {
                    start.wait();
                    load_key_at(&p, true).unwrap()
                };
                let all: Vec<_> = (0..8).map(|_| s.spawn(one)).collect();
                all.into_iter().map(|t| t.join().unwrap()).collect()
            });
            let there = std::fs::read(&p).unwrap();
            assert!(keys.iter().all(|k| k.0[..] == there[..]));
            assert_eq!(names(d.path()), [KEY_FILE]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn a_key_file_that_is_there_is_never_written() {
        sodiumoxide::init().unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(KEY_FILE);
        assert!(load_key_at(&p, false).is_err() && names(d.path()).is_empty());
        // Whole, cut short, empty.
        for n in [32, 31, 0] {
            let old = vec![7u8; n];
            std::fs::write(&p, &old).unwrap();
            for create in [true, false] {
                assert_eq!(load_key_at(&p, create).is_ok(), n == 32);
            }
            // As when it turned up after the look for it.
            assert!(!publish_key(&p, &[1; 32], |a, b| std::fs::hard_link(a, b)).unwrap());
            assert_eq!(std::fs::read(&p).unwrap(), old);
            assert_eq!(names(d.path()), [KEY_FILE]);
        }
    }

    /// What a power cut leaves is not taken for the key.
    #[test]
    fn half_a_key_is_no_key() {
        sodiumoxide::init().unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(KEY_FILE);
        let left = d.path().join("secret.key.new-0011223344556677");
        write_secret_new(&left, &[7; 11]).unwrap();
        assert!(load_key_at(&p, false).is_err());
        let k = load_key_at(&p, true).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), k.0);
        assert_eq!(std::fs::read(&left).unwrap(), [7; 11]);
        // No directory to put it in: an error, and no key that is only in memory.
        assert!(load_key_at(&d.path().join("none").join(KEY_FILE), true).is_err());
    }

    /// One of them is the key under a second name, as after a power cut.
    #[test]
    fn what_is_left_goes_and_the_key_stays() {
        sodiumoxide::init().unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(KEY_FILE);
        let k = load_key_at(&p, true).unwrap();
        let at = |n: &str| d.path().join(n);
        std::fs::hard_link(&p, at("secret.key.new-0011223344556677")).unwrap();
        std::fs::write(at("secret.key.new-8899aabbccddeeff"), "half").unwrap();
        for other in [
            "secret.key.new-mine",
            "secret.key.old",
            "x.new-0011223344556677",
        ] {
            std::fs::write(at(other), "").unwrap();
        }
        // Somebody may be making one just now.
        remove_left_at(&p, LEFT_AFTER);
        assert_eq!(names(d.path()).len(), 6);
        remove_left_at(&p, Duration::ZERO);
        let mut left = names(d.path());
        left.sort();
        let want = [
            KEY_FILE,
            "secret.key.new-mine",
            "secret.key.old",
            "x.new-0011223344556677",
        ];
        assert_eq!(left, want);
        assert_eq!(std::fs::read(&p).unwrap(), k.0);
    }

    #[test]
    fn without_hard_links_it_says_so() {
        sodiumoxide::init().unwrap();
        let d = tempfile::tempdir().unwrap();
        let no = |_: &Path, _: &Path| Err(ErrorKind::PermissionDenied.into());
        let e = publish_key(&d.path().join(KEY_FILE), &[1; 32], no).unwrap_err();
        assert!(e.to_string().contains("hard link") && e.to_string().contains("QRD_SECRET_KEY"));
        assert!(names(d.path()).is_empty());
    }

    #[test]
    fn hint_shows_last_four_only() {
        assert_eq!(hint("abcdefgh"), "efgh");
        assert_eq!(hint("abcd"), "****");
        assert_eq!(hint("密钥值是这个"), "值是这个");
    }
}
