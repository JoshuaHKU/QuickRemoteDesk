//! LOCAL FORK: accounts for the address book and device grouping.
//!
//! Upstream has no user table -- accounts are a RustDesk Server Pro feature
//! served by a separate web API. This is the minimum that makes the client's
//! existing login dialog and address book work against the open-source server.
//!
//! Password hashing is **Argon2id**, via libsodium's `pwhash`, not
//! sha256-with-salt. This server is reachable from the internet; a leaked table
//! of fast hashes is effectively a leaked table of passwords, and Argon2's
//! memory cost is what makes offline cracking expensive.
//!
//! libsodium comes from `sodiumoxide`, which hbbs already depends on for its
//! signing keys.
//!
//! legacy 1.8.0: hashing runs on the blocking pool behind `ratelimit::HashGate`;
//! a new database gets a random admin password instead of admin/admin;
//! a login issues an api token and an rdv token (the signalling credential).
//!
//! 账号与密码。密码用 Argon2id 散列：本服务面向公网，快速散列一旦泄露就等于
//! 密码泄露。散列在 `HashGate` 限流下计算；新库的管理员密码随机生成；每次登录
//! 签发两个令牌：api 令牌用于接口，rdv 令牌只用于信令。

use crate::database::{Database, User};
use crate::ratelimit::{HashBusy, HashGate};
use hbb_common::{bail, log, tokio, ResultType};
use sodiumoxide::crypto::pwhash::argon2id13;
use sodiumoxide::randombytes;

/// How long a login stays valid. Long enough not to nag, short enough that an
/// abandoned device eventually stops being able to reach the address book.
pub const TOKEN_TTL_DAYS: i64 = 30;

/// The account created on an empty database, so a fresh server is usable without
/// first SSH-ing in.
pub const DEFAULT_ADMIN_NAME: &str = "admin";
/// The password legacy 1.7.0 and earlier gave that account. legacy 1.8.0 no longer sets it,
/// but an older deployment may still have it: then it is accepted from loopback
/// only.
pub const DEFAULT_ADMIN_PASSWORD: &str = "admin";

/// Whether `password` is the legacy default and `ip` is not the server
/// itself: such a password is refused for logins and (doc 29, 29b B6) for the
/// re-entered password of admin console writes.
///
/// 旧版默认密码只允许在服务器本机使用，从其他地址登录或确认操作都拒绝。
pub fn default_password_refused(password: &str, ip: std::net::IpAddr) -> bool {
    password == DEFAULT_ADMIN_PASSWORD && !crate::switches::is_loopback(ip)
}
/// Where a new database's generated admin password is written (0600), relative
/// to the data directory. Deleted after that account's first password change.
pub const INITIAL_ADMIN_FILE: &str = "initial-admin-password";
/// Minimum length for any newly set password (existing ones are not affected).
pub const MIN_PASSWORD_LEN: usize = 10;

/// Interactive limits: ~64 MB and a few tenths of a second per hash. Enough to
/// make bulk offline cracking painful without stalling a login. The stored
/// string records the parameters, so raising these later does not invalidate
/// existing hashes.
///
/// 交互登录用的强度：每次约 64 MB、零点几秒，批量离线破解代价高而登录不卡。参数写在散列里，以后
/// 调高不影响已有散列。
fn hash_limits() -> (argon2id13::OpsLimit, argon2id13::MemLimit) {
    (
        argon2id13::OPSLIMIT_INTERACTIVE,
        argon2id13::MEMLIMIT_INTERACTIVE,
    )
}

/// Argon2id hash of `password`, as a printable `$argon2id$...` string.
///
/// 密码的 Argon2id 散列，格式为可打印的 `$argon2id$...`。
pub fn hash_password(password: &str) -> ResultType<String> {
    let (ops, mem) = hash_limits();
    let Ok(hashed) = argon2id13::pwhash(password.as_bytes(), ops, mem) else {
        bail!("failed to hash password");
    };
    // The result is a NUL-padded fixed-size buffer; store it as the printable
    // prefix so the column holds a normal `$argon2id$...` string.
    let end = hashed
        .0
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(hashed.0.len());
    Ok(String::from_utf8_lossy(&hashed.0[..end]).to_string())
}

/// True if `password` matches a hash made by [`hash_password`].
///
/// 存储的散列格式不对时一律判“密码错误”，不会因为数据损坏而放行。
pub fn verify_password(password: &str, encoded: &str) -> bool {
    // Rebuild the fixed-size buffer libsodium expects, NUL-padded.
    let mut buf = [0u8; argon2id13::HASHEDPASSWORDBYTES];
    let bytes = encoded.as_bytes();
    if bytes.len() >= buf.len() {
        return false;
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    match argon2id13::HashedPassword::from_slice(&buf) {
        // A malformed stored hash must fail closed, never open.
        None => false,
        Some(h) => argon2id13::pwhash_verify(&h, password.as_bytes()),
    }
}

/// A fresh random token: 32 bytes as lowercase hex.
///
/// 新的随机令牌：32 字节，小写十六进制。
pub fn generate_token() -> String {
    randombytes::randombytes(32)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Expiry timestamp (UTC, database format) for a token issued now.
pub fn token_expiry() -> String {
    let t = chrono::Utc::now() + chrono::Duration::days(TOKEN_TTL_DAYS);
    t.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Unambiguous characters only (no 0/O, 1/I/L): the password is read off a
/// terminal and typed into a login dialog.
const PW_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";

/// A random password for the initial admin account.
pub fn generate_admin_password() -> String {
    let n = PW_ALPHABET.len();
    // Rejection sampling, so every character is equally likely.
    let limit = 256 - (256 % n);
    let mut out = String::with_capacity(20);
    while out.len() < 20 {
        for b in randombytes::randombytes(32) {
            if (b as usize) < limit && out.len() < 20 {
                out.push(PW_ALPHABET[b as usize % n] as char);
            }
        }
    }
    out
}

/// Password policy for a new password; `Err` carries the reason.
///
/// 新密码的规则检查；`Err` 说明原因。
pub fn check_new_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    Ok(())
}

/// Writes `content` and a newline to `path` as a new file, readable only by
/// the owner (0600 on Unix); an existing file is removed first.
///
/// 把内容写成只有属主可读（Unix 0600）的新文件，已有的同名文件先删除。
fn write_private(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(content.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

/// Create the admin account if the user table is empty.
///
/// Only on an *empty* table: once anyone has made an account, silently adding a
/// well-known one would be a backdoor. legacy 1.8.0: the password is random and goes
/// to `INITIAL_ADMIN_FILE` (0600) in the data directory; only the path is
/// logged. The file is written first, so a failure leaves no account nobody
/// knows the password of.
///
/// 只在用户表为空时创建管理员；已有账号时再悄悄加一个，就成了后门。
/// 先写密码文件再建账号，失败时不会留下没人知道密码的账号。
pub async fn ensure_default_admin(db: &Database) -> ResultType<()> {
    ensure_default_admin_in(db, std::path::Path::new(".")).await
}

/// [`ensure_default_admin`] with the password file written under `dir`.
pub async fn ensure_default_admin_in(db: &Database, dir: &std::path::Path) -> ResultType<()> {
    if !db.list_users().await?.is_empty() {
        return Ok(());
    }
    let pw = generate_admin_password();
    let hash = {
        let pw = pw.clone();
        tokio::task::spawn_blocking(move || hash_password(&pw)).await??
    };
    let path = dir.join(INITIAL_ADMIN_FILE);
    if let Err(e) = write_private(&path, &pw) {
        bail!("cannot write {}: {e}", path.display());
    }
    db.insert_user(DEFAULT_ADMIN_NAME, &hash, true).await?;
    log::warn!(
        "created account '{}'; its password is in {} -- sign in, then change it \
         (QRDesk-utils user passwd {})",
        DEFAULT_ADMIN_NAME,
        std::fs::canonicalize(&path).unwrap_or(path).display(),
        DEFAULT_ADMIN_NAME
    );
    Ok(())
}

/// Enabled admins whose password is still the legacy pre-1.8 default. Logged as an
/// error at startup and shown by `doctor`.
pub async fn default_password_admins(db: &Database) -> ResultType<Vec<String>> {
    default_password_admins_with(db, None).await
}

/// [`default_password_admins`], each Argon2 run through `gate` when given
/// (the web console's self-check must not bypass the hash workers' limit).
/// Errs if no permit comes within the gate's wait.
pub async fn default_password_admins_with(
    db: &Database,
    gate: Option<&HashGate>,
) -> ResultType<Vec<String>> {
    let admins: Vec<User> = db
        .list_users()
        .await?
        .into_iter()
        .filter(|u| u.is_admin && u.status == 1)
        .collect();
    let mut out = Vec::new();
    for u in admins {
        let enc = u.password.clone();
        let check = move || verify_password(DEFAULT_ADMIN_PASSWORD, &enc);
        let still_default = match gate {
            Some(g) => match g.run(check).await {
                Ok(v) => v,
                Err(HashBusy) => bail!("password hashing busy, try again"),
            },
            None => tokio::task::spawn_blocking(check).await.unwrap_or(false),
        };
        if still_default {
            out.push(u.name);
        }
    }
    Ok(out)
}

/// After a successful password change: the generated-password file has served
/// its purpose once the admin account has a password of its own.
pub fn on_password_changed(name: &str) {
    if name == DEFAULT_ADMIN_NAME {
        let _ = std::fs::remove_file(INITIAL_ADMIN_FILE);
    }
}

/// Why a credential check could not give an answer.
#[derive(Debug)]
pub enum AuthError {
    /// No hash permit within the wait: answer 429.
    Busy,
    Db(hbb_common::anyhow::Error),
}

impl From<HashBusy> for AuthError {
    fn from(_: HashBusy) -> Self {
        AuthError::Busy
    }
}

/// Longest account name accepted, in bytes. Room for the console's 64
/// characters whatever the script, and for the 100 of the table's column.
pub const NAME_MAX_BYTES: usize = 400;

/// Whether no account can have this name. Sign-ins refuse it before anything is
/// counted under it, so nobody can fill the counting tables with huge keys.
///
/// 不可能是账号名的超长名字。登录时在计数之前就拒绝，免得有人用巨大的键塞满计数表。
pub fn name_too_long(name: &str) -> bool {
    name.len() > NAME_MAX_BYTES
}

/// Look up a user by password.
///
/// Returns `None` for unknown name, wrong password, or disabled account --
/// deliberately indistinguishable to the caller, so the error cannot be used to
/// enumerate valid usernames. Every branch costs one Argon2 run through `gate`.
///
/// 账号不存在、密码错误、账号停用对调用者一律相同，且都花一次 Argon2 的时间，
/// 因此无法借此试探有哪些用户名。
pub async fn authenticate(
    db: &Database,
    gate: &HashGate,
    name: &str,
    password: &str,
) -> Result<Option<User>, AuthError> {
    let user = db.get_user_by_name(name).await.map_err(AuthError::Db)?;
    let pw = password.to_owned();
    let Some(user) = user else {
        // Hash anyway, so a missing user does not answer measurably faster than
        // a wrong password.
        gate.run(move || {
            let _ = hash_password(&pw);
        })
        .await?;
        return Ok(None);
    };
    let enc = user.password.clone();
    let ok = gate.run(move || verify_password(&pw, &enc)).await?;
    if !ok || user.status != 1 {
        return Ok(None);
    }
    Ok(Some(user))
}

/// The token pair of one login: `api` (Bearer) and `rdv` (signalling).
pub struct IssuedTokens {
    pub api: String,
    pub rdv: String,
}

/// Issue the two tokens of one login (api and rdv), sharing a login id so logout
/// and revocation remove both.
///
/// 两个令牌共用一个登录编号，登出或吊销时一起失效。
pub async fn issue_tokens(db: &Database, user: &User, device_id: &str) -> ResultType<IssuedTokens> {
    let api = generate_token();
    let rdv = generate_token();
    let login_id = generate_token();
    let exp = token_expiry();
    db.insert_login(&api, &rdv, &login_id, &user.guid, device_id, &exp)
        .await?;
    Ok(IssuedTokens { api, rdv })
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_password_only_from_the_server_itself() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(default_password_refused("admin", ip("192.168.1.5")));
        assert!(default_password_refused("admin", ip("2001:db8::1")));
        assert!(!default_password_refused("admin", ip("127.0.0.1")));
        assert!(!default_password_refused("admin", ip("::1")));
        assert!(!default_password_refused("Admin", ip("192.168.1.5")));
    }

    use super::*;

    #[test]
    fn hash_roundtrip() {
        sodiumoxide::init().ok();
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2id$"), "unexpected format: {h}");
        assert!(verify_password("correct horse battery staple", &h));
        assert!(!verify_password("wrong", &h));
    }

    /// Two hashes of the same password must differ: identical output would mean
    /// the salt is not random, and a precomputed table would work.
    #[test]
    fn salted_per_call() {
        sodiumoxide::init().ok();
        let a = hash_password("same").unwrap();
        let b = hash_password("same").unwrap();
        assert_ne!(a, b);
        assert!(verify_password("same", &a));
        assert!(verify_password("same", &b));
    }

    /// A corrupt or truncated stored hash must fail closed. Failing open here
    /// would turn a damaged row into an account anyone can log into.
    #[test]
    fn malformed_hash_fails_closed() {
        sodiumoxide::init().ok();
        assert!(!verify_password("anything", ""));
        assert!(!verify_password("anything", "not-a-hash"));
        assert!(!verify_password("anything", "$argon2id$truncated"));
    }

    #[test]
    fn admin_password_shape() {
        sodiumoxide::init().ok();
        let a = generate_admin_password();
        assert_eq!(a.len(), 20);
        assert!(a.bytes().all(|b| PW_ALPHABET.contains(&b)));
        assert_ne!(a, generate_admin_password());
        assert!(check_new_password(&a).is_ok());
        assert!(check_new_password("short").is_err());
        assert!(check_new_password("123456789").is_err());
        assert!(check_new_password("1234567890").is_ok());
    }

    /// Empty database -> random password in a 0600 file, never admin/admin.
    #[hbb_common::tokio::test]
    async fn new_database_gets_random_admin_password() {
        sodiumoxide::init().ok();
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db.sqlite3");
        let db = Database::open(url.to_str().unwrap(), crate::database::OpenMode::Create)
            .await
            .unwrap();
        ensure_default_admin_in(&db, dir.path()).await.unwrap();
        let f = dir.path().join(INITIAL_ADMIN_FILE);
        let pw = std::fs::read_to_string(&f).unwrap().trim().to_owned();
        assert_eq!(pw.len(), 20);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let gate = HashGate::default();
        assert!(authenticate(&db, &gate, "admin", &pw)
            .await
            .unwrap()
            .is_some());
        assert!(authenticate(&db, &gate, "admin", "admin")
            .await
            .unwrap()
            .is_none());
        assert!(default_password_admins(&db).await.unwrap().is_empty());
        // Through a gate: same answer; no permit within the wait -> error.
        assert!(default_password_admins_with(&db, Some(&gate))
            .await
            .unwrap()
            .is_empty());
        let tight = HashGate::new(1, std::time::Duration::from_millis(20));
        let held = tight.permit().await.unwrap();
        assert!(default_password_admins_with(&db, Some(&tight))
            .await
            .is_err());
        drop(held);
        assert!(default_password_admins_with(&db, Some(&tight))
            .await
            .unwrap()
            .is_empty());
        // Second call on a non-empty table does nothing.
        std::fs::remove_file(&f).unwrap();
        ensure_default_admin_in(&db, dir.path()).await.unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn tokens_are_unique_and_sized() {
        sodiumoxide::init().ok();
        let a = generate_token();
        let b = generate_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
}
