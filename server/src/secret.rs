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

use crate::database::Database;
use hbb_common::{anyhow::anyhow, bail, ResultType};
use sodiumoxide::crypto::aead::xchacha20poly1305_ietf as aead;
use sqlx::Row;
use std::{ops::DerefMut, path::PathBuf};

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
fn load_key(create: bool) -> ResultType<aead::Key> {
    let p = key_path();
    match std::fs::read(&p) {
        Ok(b) => aead::Key::from_slice(&b)
            .ok_or_else(|| anyhow!("{} must hold exactly 32 bytes", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            let k = aead::gen_key();
            write_new_key(&p, &k.0)?;
            hbb_common::log::info!("created {}", p.display());
            Ok(k)
        }
        Err(e) => bail!("cannot read {}: {e}", p.display()),
    }
}

/// Writes a new key file; fails if one already exists (`create_new`), and on
/// Unix it is created 0600 so only the service account can read it.
#[cfg(unix)]
fn write_new_key(p: &std::path::Path, k: &[u8]) -> ResultType<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(k)?;
    f.sync_all()?;
    Ok(())
}

/// Writes a new key file (no permission handling off Unix).
#[cfg(not(unix))]
fn write_new_key(p: &std::path::Path, k: &[u8]) -> ResultType<()> {
    std::fs::write(p, k)?;
    Ok(())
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

    #[test]
    fn hint_shows_last_four_only() {
        assert_eq!(hint("abcdefgh"), "efgh");
        assert_eq!(hint("abcd"), "****");
        assert_eq!(hint("密钥值是这个"), "值是这个");
    }
}
