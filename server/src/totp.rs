//! Two-step verification of accounts (doc 63 §3.7): RFC 6238 codes, single-use
//! recovery codes, and the bind code an admin issues for the first binding.
//!
//! * Codes are RFC 6238 with SHA-1, 6 digits and 30 seconds; one step either
//!   side is accepted, and a step is never accepted twice (`last_step`).
//! * The secret is sealed with `secret.key` for the slot `totp:<account guid>`,
//!   so a row copied to another account cannot be opened. Recovery and bind
//!   codes are stored as hashes bound to the account.
//! * Every check and the write that uses the code up share one
//!   `begin immediate` transaction, so of two requests carrying the same code
//!   only one succeeds, whichever process they reach.
//! * Without a bind code nobody can bind an authenticator: a stolen password
//!   alone must not let the thief register their own phone first.
//! * On the console (doc 83) only an admin who has two-step verification changes that of an
//!   account. [`change`] and [`confirm_console`] ask for that again inside the transaction that
//!   writes; the code itself is asked for in `admin/totp.rs`.
//! * A new secret waits in `qrd_totp_next` until a code of it is given. Until then the old one
//!   works, unless the old phone was reported lost: then nothing of the account works on the
//!   console and in the browser until it is bound again (`must_rebind`).
//! * An ordinary account replaces its own phone and recovery codes at the browser entrance, with its
//!   password and a code of the old phone or a recovery code ([`begin_own`], [`renew_own`]).
//! * For somebody without the phone and without recovery codes an admin issues a sign-in code (doc
//!   86a): it signs in once, within an hour, and does nothing else.
//! * Secrets and codes are local to this server. Only the fact that an account has two-step
//!   verification on the primary is mirrored (`qrd_totp_mark`, written by the primary alone), so
//!   that the backup server's console does not open with the password alone.
//!
//! No secret or code may appear in a log line or an error text of this module.
//!
//! 账号的两步验证（设计 63 §3.7）：RFC 6238 验证码、一次性恢复码、首次绑定用的绑定码。
//!
//! * 验证码按 RFC 6238：SHA-1、6 位、30 秒，前后各容 1 步；同一步不会被接受两次（`last_step`）。
//! * 密钥用 `secret.key` 加密，槽位为 `totp:<账号 guid>`，整行挪给别的账号就解不开。恢复码和
//!   绑定码只存与账号绑定的散列。
//! * 核对与作废在同一个 `begin immediate` 事务里：两个请求带同一个码，无论到哪个进程，只有
//!   一个成功。
//! * 没有绑定码就不能绑定验证器：只偷到密码的人不能抢先登记自己的手机。
//! * 在管理台上（设计 83），只有自己开了两步验证的管理员才能改账号的两步验证。[`change`] 和
//!   [`confirm_console`] 在写入的同一事务里再查一次；验证码本身由 `admin/totp.rs` 核对。
//! * 新密钥在 `qrd_totp_next` 里等待，直到有人给出它的验证码；在那之前旧的继续有效。报告旧手机丢失的
//!   除外：重新绑定之前，这个账号在管理台和浏览器里都不能登录（`must_rebind`）。
//! * 普通账号在网页入口自己换手机、换恢复码，要密码加旧手机的验证码或恢复码（[`begin_own`]、
//!   [`renew_own`]）。
//! * 手机不在身边又没有恢复码的人，由管理员签发临时登录码（设计 86a）：一小时内登录一次，不能做别的。
//! * 密钥和各种码只属于本服务器。同步到备用服务器的只有“该账号在主服务器上已开启”这个事实
//!   （`qrd_totp_mark`，只由主服务器写），免得在备用服务器的管理台只凭密码就能登录。
//!
//! 本模块的日志和错误文字里不得出现密钥或任何一种码。

use crate::cluster::store;
use crate::database::{finish_tx, Database, DbConn, NewSession, OpRecord};
use crate::{secret, totp_policy};
use hbb_common::log;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sodiumoxide::{crypto::hash::sha256, randombytes, utils::memcmp};
use sqlx::{Error as SqlxError, Row};
use std::{collections::HashMap, ops::DerefMut};

/// Seconds per time step (RFC 6238 X).
pub const STEP_SECS: i64 = 30;
/// Digits of a code.
pub const DIGITS: usize = 6;
/// Steps accepted before and after the current one.
pub const SKEW_STEPS: i64 = 1;
/// Length of a new secret (RFC 4226 §4 recommends 160 bits).
const SECRET_BYTES: usize = 20;
/// Recovery codes handed out when two-step verification is turned on.
pub const RECOVERY_CODES: usize = 10;
/// Random bytes in a recovery or bind code (80 bits, 16 base32 characters).
const CODE_BYTES: usize = 10;
/// How long an account that was an admin is still treated as one ([`is_strict`]).
pub const DEMOTED_SECS: i64 = 24 * 3600;
/// How long a bind code is valid.
pub const BIND_TTL_SECS: i64 = 24 * 3600;
/// How long a secret shown on the console waits for its first code.
pub const SCAN_TTL_SECS: i64 = 15 * 60;
/// How long a sign-in code from an admin is valid.
pub const TEMP_TTL_SECS: i64 = 3600;
/// The issuer an authenticator app shows.
const ISSUER: &str = "QRDesk";

/// Why a two-step operation was refused. No variant carries a code or secret.
#[derive(Debug)]
pub enum TotpError {
    /// Two-step verification is not on for this account.
    NotOn,
    /// It is on already: reset it before binding again.
    AlreadyOn,
    /// Wrong, expired or already used code.
    BadCode,
    /// Unknown, expired or used bind code, or one of another account.
    BadBindCode,
    /// `confirm` without a `begin`.
    NotPending,
    /// No such account.
    NoAccount,
    /// The admin who asks for the change has no two-step verification.
    NoOwn,
    /// The account became an admin, or stopped being one, since the request was judged.
    Changed,
    /// The operator's console session ended while the request was under way.
    SignedOut,
    /// The change takes a code of the operator, and none was checked for it.
    CodeNeeded,
    /// Too many wrong codes: only recovery codes are accepted for now.
    RecoveryOnly,
    /// The same while binding, when there are no recovery codes yet: only a new secret helps.
    StartOver,
    /// The stored secret cannot be opened (`secret.key` lost or replaced).
    Unreadable,
    Db(hbb_common::anyhow::Error),
}

impl TotpError {
    /// The error code the HTTP answers and the CLI use.
    pub fn code(&self) -> &'static str {
        match self {
            TotpError::NotOn => "totp_not_enabled",
            TotpError::AlreadyOn => "totp_already_enabled",
            TotpError::BadCode => "wrong_code",
            TotpError::BadBindCode => "wrong_bind_code",
            TotpError::NotPending => "totp_not_started",
            TotpError::NoAccount => "no_such_user",
            TotpError::RecoveryOnly => "recovery_only",
            TotpError::StartOver => "totp_start_over",
            TotpError::NoOwn => "operator_no_totp",
            TotpError::Changed => "target_changed",
            TotpError::SignedOut => "not_signed_in",
            TotpError::CodeNeeded => "totp_code_required",
            TotpError::Unreadable => "totp_unreadable",
            TotpError::Db(_) => "db",
        }
    }
}

impl From<hbb_common::anyhow::Error> for TotpError {
    fn from(e: hbb_common::anyhow::Error) -> Self {
        TotpError::Db(e)
    }
}

// ------------------------------------------------------------------ algorithm

/// RFC 4226 HOTP value of `counter`, reduced to `digits` digits.
///
/// RFC 4226：由计数器 `counter` 算出的 HOTP 值，取 `digits` 位。
fn hotp(key: &[u8], counter: u64, digits: usize) -> Option<u32> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).ok()?;
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let at = (*h.last()? & 0x0f) as usize;
    let b: [u8; 4] = h.get(at..at + 4)?.try_into().ok()?;
    Some((u32::from_be_bytes(b) & 0x7fff_ffff) % 10u32.checked_pow(digits as u32)?)
}

/// The time step `now` (Unix seconds) falls in.
pub fn step_of(now: i64) -> i64 {
    now.div_euclid(STEP_SECS)
}

/// The code of time step `step`, zero-padded.
///
/// 第 `step` 个时间片的验证码，不足位数时前面补零。
pub fn code_at(key: &[u8], step: i64) -> Option<String> {
    let v = hotp(key, u64::try_from(step).ok()?, DIGITS)?;
    Some(format!("{v:0width$}", width = DIGITS))
}

/// The step around `now` whose code is `code`, among those after `last_step`.
/// Every candidate is compared, in constant time.
///
/// `now` 前后可接受的各步里，验证码等于 `code` 且晚于 `last_step` 的那一步。
/// 逐个比较，且用固定时间比较。
fn matching_step(key: &[u8], code: &str, now: i64, last_step: i64) -> Option<i64> {
    if code.len() != DIGITS {
        return None;
    }
    let mid = step_of(now);
    let mut found = None;
    for step in mid - SKEW_STEPS..=mid + SKEW_STEPS {
        let Some(want) = code_at(key, step) else {
            continue;
        };
        if memcmp(want.as_bytes(), code.as_bytes()) && step > last_step && found.is_none() {
            found = Some(step);
        }
    }
    found
}

/// RFC 4648 base32 without padding: what authenticator apps read.
fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in data {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// A code as the user may type it: spaces and dashes dropped, upper case.
fn normalized(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

/// A random recovery or bind code, shown as `XXXX-XXXX-XXXX-XXXX`.
///
/// 随机生成的恢复码或绑定码，显示为 `XXXX-XXXX-XXXX-XXXX`。
fn new_code() -> String {
    let raw = base32(&randombytes::randombytes(CODE_BYTES));
    raw.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// What the database holds of a recovery or bind code: SHA-256 over its use,
/// the account and the code. A fast hash is enough for 80 random bits.
///
/// 数据库里存的散列：用途、账号、码一起算 SHA-256。码本身有 80 位随机，不需要慢散列。
fn code_hash(purpose: &str, guid: &[u8], code: &str) -> Vec<u8> {
    let mut m = format!("QRD-TOTP-{purpose}\n{}\n", hex(guid)).into_bytes();
    m.extend_from_slice(normalized(code).as_bytes());
    sha256::hash(&m).0.to_vec()
}

const RECOVERY: &str = "RECOVERY";
const BIND: &str = "BIND";
const TEMP: &str = "TEMP";
/// `qrd_totp_bind.purpose` of a code that may replace an authenticator in use.
const REPLACE: &str = "replace";
/// The same of one an account got for itself, by showing that it has the old one.
const OWN: &str = "own";

/// The slot name a secret is sealed for: binds the ciphertext to the account.
///
/// 密封密钥时用的名称，让密文只能用于这个账号，换到别的账号下就打不开。
fn slot(guid: &[u8]) -> String {
    format!("totp:{}", hex(guid))
}

/// Opens a stored secret. The reason goes to the log (it names the account's
/// guid, never the secret); the caller only learns `Unreadable`.
///
/// 解开保存的密钥。原因只写日志（写账号的 guid，不写密钥）；调用者只得到 `Unreadable`。
fn open_secret(guid: &[u8], sealed: &[u8]) -> Result<Vec<u8>, TotpError> {
    let r = secret::load_key(false).and_then(|k| secret::open_with(&k, &slot(guid), sealed));
    match r {
        Ok(s) => unhex(&s).ok_or(TotpError::Unreadable),
        Err(e) => {
            log::error!("two-step verification: {e}");
            Err(TotpError::Unreadable)
        }
    }
}

// ------------------------------------------------------------------ state

/// An account's two-step verification as shown to admins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub on: bool,
    /// Unused recovery codes.
    pub recovery_left: i64,
    /// Unix milliseconds of the enrolment. The wrong-code counter is kept per
    /// enrolment, so a reset and new binding starts with a clean one.
    pub created_at: i64,
    /// Off here, but on at the primary server, says the mirror: the password alone must not do.
    ///
    /// 本机没有开启，但镜像表明主服务器上已开启：不能只凭密码放行。
    pub elsewhere: bool,
    /// Off, but only because the phone was reported lost: the password alone must not do.
    ///
    /// 没有开启，但只是因为手机报失：不能只凭密码放行。
    pub must_rebind: bool,
    /// Off, and to be turned on by another admin first: the password alone must not do
    /// (`totp_policy`).
    ///
    /// 没有开启，要先由另一位管理员开通：不能只凭密码放行（见 `totp_policy`）。
    pub must_bind: bool,
    /// Off, and the policy wants it on by then (Unix seconds).
    pub bind_by: Option<i64>,
}

/// The two-step state of account `guid` (default: off).
pub async fn status(db: &Database, guid: &[u8]) -> hbb_common::ResultType<Status> {
    let g = guid.to_vec();
    db.with_conn(|mut c| async move {
        let r = sqlx::query(
            "select t.state, t.created_at,
                    (select count(*) from qrd_totp_recovery r
                     where r.user_guid = t.user_guid and r.used_at is null), t.must_rebind
             from qrd_totp t where t.user_guid = ?",
        )
        .bind(&g)
        .fetch_optional(c.deref_mut())
        .await?;
        let mut s = match r {
            None => Status::default(),
            Some(r) => {
                let on = r.try_get::<String, _>(0)? == "on";
                Status {
                    on,
                    created_at: r.try_get(1)?,
                    recovery_left: r.try_get(2)?,
                    must_rebind: !on && r.try_get::<bool, _>(3)?,
                    ..Status::default()
                }
            }
        };
        if !s.on {
            s.elsewhere = sqlx::query("select 1 from qrd_totp_mark where user_guid = ?")
                .bind(&g)
                .fetch_optional(c.deref_mut())
                .await?
                .is_some();
            let (needs, due) = (totp_policy::needs(), totp_policy::due());
            let sql = format!("select {needs}, {due} from user u where u.guid = ?");
            let r = sqlx::query(&sql).bind(&g);
            if let Some(r) = r.fetch_optional(c.deref_mut()).await? {
                s.must_bind = r.try_get(0)?;
                s.bind_by = r.try_get(1)?;
            }
        }
        Ok(s)
    })
    .await
}

/// Gives every account that has two-step verification on here the mark it lacks, unless this is a
/// backup server. Returns how many. Two ways lead there: an authenticator bound on a backup
/// server that is the primary now, and one bound while a version before the marks ran on this
/// database. Without the mark the backup server would let the password alone in.
///
/// 给本机已开启两步验证却没有标记的账号补上标记，备用服务器除外；返回补了几个。有两种来历：在备用服务器
/// 上绑定，而它后来成了主服务器；或者没有标记功能的旧版在这个库上运行期间绑定。缺了标记，备用服务器就
/// 会只凭密码放行。
pub(crate) async fn fill_marks(db: &Database) -> hbb_common::ResultType<u64> {
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if store::is_backup_db(&mut c).await? {
                return Ok(0);
            }
            Ok::<_, SqlxError>(
                sqlx::query(
                    "insert into qrd_totp_mark(user_guid, enabled_at)
                     select t.user_guid, coalesce(t.enabled_at, t.created_at) from qrd_totp t
                     where t.state = 'on' and t.user_guid in (select guid from user)
                       and t.user_guid not in (select user_guid from qrd_totp_mark)",
                )
                .execute(c.deref_mut())
                .await?
                .rows_affected(),
            )
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await
}

/// A live bind code of an account.
struct BindCode {
    /// It may replace an authenticator that is still in use.
    replace: bool,
    /// The admin who issued it on the console; `None` for the server's command line.
    by: Option<String>,
    expires_at: i64,
}

/// The live bind code `code` of the account. One that was issued on the console only lives as
/// long as its issuer is an enabled admin with two-step verification; one the account got for
/// itself as long as the old authenticator is there.
///
/// 账号的有效绑定码。在管理台签发的，只在签发人仍是启用的、开了两步验证的管理员时有效；账号为自己取得
/// 的，只在旧验证器还在时有效。
async fn bind_code(
    c: &mut DbConn,
    guid: &[u8],
    code_hash: &[u8],
    now: i64,
) -> Result<Option<BindCode>, SqlxError> {
    let r = sqlx::query(
        "select b.purpose, b.issued_by, b.expires_at, u.name from qrd_totp_bind b
         left join user u on u.guid = b.issued_by
         where b.code_hash = ? and b.user_guid = ? and b.expires_at > ?",
    )
    .bind(code_hash.to_vec())
    .bind(guid.to_vec())
    .bind(now)
    .fetch_optional(c.deref_mut())
    .await?;
    let Some(r) = r else {
        return Ok(None);
    };
    let issuer: Option<Vec<u8>> = r.try_get(1)?;
    let purpose: String = r.try_get(0)?;
    let own = purpose == OWN;
    if own {
        if !matches!(row(c, guid).await?, Some((s, _, _)) if s == "on") {
            return Ok(None);
        }
    } else if let Some(g) = &issuer {
        if !has_own(c, g).await? {
            return Ok(None);
        }
    }
    Ok(Some(BindCode {
        replace: own || purpose == REPLACE,
        // Not the doing of an admin: made an admin later, the account has to bind again.
        // 不是管理员开通的：以后设为管理员时要重新绑定。
        by: r.try_get::<Option<String>, _>(3)?.filter(|_| !own),
        expires_at: r.try_get(2)?,
    }))
}

/// Whether the account is an enabled admin with two-step verification: who may change that of
/// others.
///
/// 该账号是否为启用的、开了两步验证的管理员：只有这样的人能改别人的两步验证。
async fn has_own(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    Ok(sqlx::query(
        "select 1 from user u join qrd_totp t on t.user_guid = u.guid
         where u.guid = ? and u.is_admin = 1 and u.status = 1 and t.state = 'on'",
    )
    .bind(guid.to_vec())
    .fetch_optional(c.deref_mut())
    .await?
    .is_some())
}

/// The account's row: (state, sealed secret, last accepted step).
async fn row(c: &mut DbConn, guid: &[u8]) -> Result<Option<(String, Vec<u8>, i64)>, SqlxError> {
    sqlx::query("select state, secret, last_step from qrd_totp where user_guid = ?")
        .bind(guid.to_vec())
        .fetch_optional(c.deref_mut())
        .await?
        .map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?)))
        .transpose()
}

/// Stores the hash of a new bind code, in the caller's transaction. It takes the place of any
/// earlier one, and of a binding begun but not confirmed.
///
/// 在调用者的事务里存入新绑定码的散列。之前的码，以及开始了但没确认的绑定，都作废。
async fn store_bind_code(
    c: &mut DbConn,
    guid: &[u8],
    hash: &[u8],
    now: i64,
    by: Option<&[u8]>,
    replace: bool,
) -> Result<(), SqlxError> {
    drop_pending(c, guid).await?;
    sqlx::query(
        "insert into qrd_totp_bind(code_hash, user_guid, expires_at, issued_by, purpose, created_at)
         values(?, ?, ?, ?, ?, ?)",
    )
    .bind(hash.to_vec())
    .bind(guid.to_vec())
    .bind(now + BIND_TTL_SECS)
    .bind(by.map(<[u8]>::to_vec))
    .bind(if replace { REPLACE } else { "bind" })
    .bind(now)
    .execute(c.deref_mut())
    .await?;
    Ok(())
}

/// Drops the account's bind code and a binding begun but not confirmed. True if there was any.
async fn drop_pending(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    let mut n = 0;
    for sql in [
        "delete from qrd_totp_bind where user_guid = ?",
        "delete from qrd_totp_next where user_guid = ?",
    ] {
        n += sqlx::query(sql)
            .bind(guid.to_vec())
            .execute(c.deref_mut())
            .await?
            .rows_affected();
    }
    Ok(n > 0)
}

/// Ends what the account issued or began for others as an admin: its setup links, its sign-in
/// codes, the bindings begun with them, and those it began on the console. For when it is reported lost, reset,
/// demoted, disabled or deleted. [`bind_code`] refuses such a link while the issuer may not issue;
/// without this it would come back with the issuer.
///
/// 结束该账号以管理员身份为别人签发或开始的一切：绑定链接、临时登录码、用这些链接开始的绑定、它在管理台上开始的
/// 绑定。用于报失、重置、取消管理员、停用和删除。签发人没有资格期间，[`bind_code`] 会拒绝这些链接；若
/// 不在这里删除，签发人恢复后链接也跟着恢复。
pub(crate) async fn drop_issued(c: &mut DbConn, guid: &[u8]) -> Result<(), SqlxError> {
    for sql in [
        "delete from qrd_totp_next where code_hash in
           (select code_hash from qrd_totp_bind where issued_by = ?)",
        "delete from qrd_totp_next where by_admin = 1
           and begun_by = (select name from user where guid = ?)",
        "delete from qrd_totp_bind where issued_by = ?",
        "delete from qrd_totp_temp where issued_by = ?",
    ] {
        sqlx::query(sql)
            .bind(guid.to_vec())
            .execute(c.deref_mut())
            .await?;
    }
    Ok(())
}

/// Issues a bind code for `guid` from the server's command line, whose access to the server is
/// proof enough. It replaces any earlier one and is valid for 24 hours. Refused while two-step
/// verification is on. The code itself is returned once; the database keeps only its hash.
///
/// 由服务器上的命令行给账号签发绑定码；能登录服务器即是证明。替换之前的码，24 小时有效，两步验证已
/// 开启时拒绝。绑定码原文只在这里返回一次，数据库只存散列。
pub async fn issue_bind_code(db: &Database, guid: &[u8], now: i64) -> Result<String, TotpError> {
    let code = new_code();
    let (g, h) = (guid.to_vec(), code_hash(BIND, guid, &code));
    let r = db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if !exists(&mut c, &g).await? {
                    return Ok(Err(TotpError::NoAccount));
                }
                if matches!(row(&mut c, &g).await?, Some((s, _, _)) if s == "on") {
                    return Ok(Err(TotpError::AlreadyOn));
                }
                store_bind_code(&mut c, &g, &h, now, None, false).await?;
                Ok::<_, SqlxError>(Ok(()))
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await?;
    r.map(|_| code)
}

async fn exists(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    Ok(sqlx::query("select 1 from user where guid = ?")
        .bind(guid.to_vec())
        .fetch_optional(c.deref_mut())
        .await?
        .is_some())
}

/// The account a bind code belongs to and until when it is valid (Unix seconds). For the page a
/// link leads to, which knows nothing but the code.
///
/// 绑定码所属的账号和有效期（Unix 秒）。供链接打开的页面使用，它只知道绑定码。
pub(crate) async fn owner_of_code(
    db: &Database,
    code: &str,
    now: i64,
) -> Result<Option<(Vec<u8>, i64)>, TotpError> {
    let code = code.to_owned();
    Ok(db
        .with_conn(|mut c| async move {
            // The hash is bound to the account, so each account that has a code is tried. Few do.
            // 散列与账号绑定，所以逐个试有绑定码的账号；这样的账号很少。
            let all = sqlx::query("select user_guid, code_hash from qrd_totp_bind")
                .fetch_all(c.deref_mut())
                .await?;
            for r in all {
                let (g, h): (Vec<u8>, Vec<u8>) = (r.try_get(0)?, r.try_get(1)?);
                if memcmp(&h, &code_hash(BIND, &g, &code)) {
                    let b = bind_code(&mut c, &g, &h, now).await?;
                    return Ok(b.map(|b| (g, b.expires_at)));
                }
            }
            Ok(None)
        })
        .await?)
}

/// A secret waiting for confirmation, to be shown to the user once.
pub struct Enrolment {
    /// Base32, for typing into the app.
    pub secret: String,
    /// `otpauth://` address, for a QR code.
    pub uri: String,
}

/// A new secret: as stored, and as shown to the user once.
fn new_secret(guid: &[u8], name: &str) -> Result<(Vec<u8>, Enrolment), TotpError> {
    let raw = randombytes::randombytes(SECRET_BYTES);
    let sealed = secret::seal_with(&secret::load_key(true)?, &slot(guid), &hex(&raw));
    let secret = base32(&raw);
    let label: String = url::form_urlencoded::byte_serialize(name.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let uri = format!(
        "otpauth://totp/{ISSUER}:{label}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}"
    );
    Ok((sealed, Enrolment { secret, uri }))
}

/// Whose request a waiting secret answers, and so who may confirm it.
///
/// 待确认的密钥是应谁的请求生成的，也就是谁能确认它。
#[derive(Clone, Copy)]
enum For<'a> {
    /// Whoever has this bind code (its hash).
    Code(&'a [u8]),
    /// The console session (its token's hash) that began.
    Session(&'a str),
}

/// Stores the secret that waits for confirmation, in the caller's transaction, in the place of
/// an earlier one. What the account has stays as it is.
///
/// 在调用者的事务里存入待确认的密钥，替换之前待确认的。账号现有的两步验证不变。
async fn store_next(
    c: &mut DbConn,
    guid: &[u8],
    sealed: &[u8],
    who: For<'_>,
    by: Option<&str>,
    expires_at: i64,
) -> Result<(), SqlxError> {
    let (code, session) = match who {
        For::Code(h) => (Some(h.to_vec()), None),
        For::Session(s) => (None, Some(s.to_owned())),
    };
    sqlx::query(
        "insert or replace into qrd_totp_next
           (user_guid, secret, created_at, expires_at, code_hash, session, by_admin, begun_by)
         values(?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(guid.to_vec())
    .bind(sealed.to_vec())
    .bind(crate::qrd::now_ms())
    .bind(expires_at)
    .bind(code)
    .bind(session)
    .bind(by.is_some())
    .bind(by.unwrap_or("").to_owned())
    .execute(c.deref_mut())
    .await?;
    Ok(())
}

/// First half of binding: with a live bind code, stores a new secret that waits for its first
/// code (replacing an earlier waiting one) and returns it. The bind code is used up
/// by [`confirm_bind`], not here, so an interrupted binding can start over.
///
/// 绑定的前半步：绑定码有效时，保存一个待确认的新密钥并返回（替换之前待确认的）。
/// 绑定码在 [`confirm_bind`] 才作废，中途断开可以重来。
pub async fn begin_bind(
    db: &Database,
    guid: &[u8],
    name: &str,
    code: &str,
    now: i64,
) -> Result<Enrolment, TotpError> {
    let (sealed, shown) = new_secret(guid, name)?;
    let (g, h) = (guid.to_vec(), code_hash(BIND, guid, code));
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            let on = matches!(row(&mut c, &g).await?, Some((s, _, _)) if s == "on");
            let b = bind_code(&mut c, &g, &h, now).await?;
            if on && !b.as_ref().is_some_and(|b| b.replace) {
                return Ok(Err(TotpError::AlreadyOn));
            }
            let Some(b) = b else {
                return Ok(Err(TotpError::BadBindCode));
            };
            store_next(
                &mut c,
                &g,
                &sealed,
                For::Code(&h),
                b.by.as_deref(),
                b.expires_at,
            )
            .await?;
            Ok::<_, SqlxError>(Ok(()))
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await??;
    Ok(shown)
}

/// Whether `user` still is as it was when its password was checked: that password, enabled, no
/// admin, two-step verification on. In the caller's transaction.
async fn own_still(c: &mut DbConn, user: &crate::database::User) -> Result<bool, SqlxError> {
    Ok(sqlx::query(
        "select 1 from user u join qrd_totp t on t.user_guid = u.guid
         where u.guid = ? and u.password = ? and u.status = 1 and u.is_admin = 0
           and t.state = 'on'",
    )
    .bind(&user.guid)
    .bind(&user.password)
    .fetch_optional(c.deref_mut())
    .await?
    .is_some())
}

/// An ordinary account begins to replace its own phone (doc 86a §4). The caller has checked its
/// password and a code of the old phone, or a recovery code. Returns a bind code of its own, good
/// for [`SCAN_TTL_SECS`], and the new secret; [`confirm_limited`] takes both from here. The old
/// phone works until then. Recorded in the same transaction, or not begun.
///
/// 普通账号开始更换自己的手机（设计 86a §4）。密码和旧手机的验证码（或恢复码）由调用者核对过。返回一个
/// 只给它自己用、[`SCAN_TTL_SECS`] 内有效的绑定码和新密钥，之后走 [`confirm_limited`]。在那之前旧手机继
/// 续有效。记录在同一事务里写入，写不进就不开始。
pub(crate) async fn begin_own(
    db: &Database,
    user: &crate::database::User,
    record: OpRecord,
    now: i64,
) -> Result<(String, Enrolment), TotpError> {
    let code = new_code();
    let (sealed, shown) = new_secret(&user.guid, &user.name)?;
    let (user, h) = (user.clone(), code_hash(BIND, &user.guid, &code));
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if !own_still(&mut c, &user).await? {
                return Ok(Err(TotpError::Changed));
            }
            let g = &user.guid;
            drop_pending(&mut c, g).await?;
            sqlx::query(
                "insert into qrd_totp_bind(code_hash, user_guid, expires_at, issued_by, purpose, created_at)
                 values(?, ?, ?, ?, ?, ?)",
            )
            .bind(&h)
            .bind(g)
            .bind(now + SCAN_TTL_SECS)
            .bind(g)
            .bind(OWN)
            .bind(now)
            .execute(c.deref_mut())
            .await?;
            let end = now + SCAN_TTL_SECS;
            store_next(&mut c, g, &sealed, For::Code(&h), None, end).await?;
            record.write(&mut c).await?;
            Ok::<_, SqlxError>(Ok(()))
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await??;
    Ok((code, shown))
}

/// New recovery codes for an ordinary account by its own doing, proved like [`begin_own`] and
/// recorded in the same transaction. The phone and the sign-ins stay.
///
/// 普通账号自己换一批恢复码，证明与 [`begin_own`] 相同，记录写在同一事务里。手机和已有的登录不变。
pub(crate) async fn renew_own(
    db: &Database,
    user: &crate::database::User,
    record: OpRecord,
) -> Result<Vec<String>, TotpError> {
    let (codes, hashes) = new_recovery(&user.guid);
    let user = user.clone();
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if !own_still(&mut c, &user).await? {
                return Ok(Err(TotpError::Changed));
            }
            renew_recovery(&mut c, &user.guid, &hashes).await?;
            record.write(&mut c).await?;
            Ok::<_, SqlxError>(Ok(()))
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await??;
    Ok(codes)
}

/// What a confirmed binding yields.
pub(crate) struct Confirmed {
    /// The new recovery codes, shown once; only hashes are kept.
    pub codes: Vec<String>,
    /// There was an authenticator before.
    pub replaced: bool,
}

/// Ten new recovery codes and their hashes.
fn new_recovery(guid: &[u8]) -> (Vec<String>, Vec<Vec<u8>>) {
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_code()).collect();
    let hashes = codes.iter().map(|c| code_hash(RECOVERY, guid, c)).collect();
    (codes, hashes)
}

/// The recovery codes of the account become these.
async fn store_recovery(c: &mut DbConn, guid: &[u8], hashes: &[Vec<u8>]) -> Result<(), SqlxError> {
    sqlx::query("delete from qrd_totp_recovery where user_guid = ?")
        .bind(guid.to_vec())
        .execute(c.deref_mut())
        .await?;
    for h in hashes {
        sqlx::query("insert into qrd_totp_recovery(user_guid, code_hash) values(?, ?)")
            .bind(guid.to_vec())
            .bind(h.clone())
            .execute(c.deref_mut())
            .await?;
    }
    Ok(())
}

/// New recovery codes in the place of the old ones. Whoever asks for them no longer trusts what was
/// handed out before, so a sign-in code that waits ends too.
///
/// 换一批恢复码。要换，就是不再信任之前给出去的东西，所以未用的临时登录码也一起失效。
async fn renew_recovery(c: &mut DbConn, guid: &[u8], hashes: &[Vec<u8>]) -> Result<(), SqlxError> {
    drop_temp(c, guid).await?;
    store_recovery(c, guid, hashes).await
}

/// Second half of binding, in the caller's transaction: a code of the waiting secret proves the
/// app has it. The secret takes the place of the old one, the bind code and the code's step are
/// used up, and the account's console and browser sessions end, except `keep`. The waiting row
/// goes with it, so of two confirmations only one finds it. True if there was one before.
///
/// 绑定的后半步，在调用者的事务里：用待确认密钥算出的验证码证明应用已录入。新密钥替换旧的，绑定码和
/// 这个验证码所在的步作废，该账号的管理台和浏览器会话结束（`keep` 除外）。待确认的那一行同时删除，所
/// 以两个确认只有一个能找到它。原来就有验证器时返回 true。
async fn confirm(
    c: &mut DbConn,
    guid: &[u8],
    who: For<'_>,
    code: &str,
    hashes: &[Vec<u8>],
    keep: &str,
    now: i64,
) -> Result<Result<bool, TotpError>, SqlxError> {
    let old = row(c, guid).await?;
    let was_on = matches!(&old, Some((s, _, _)) if s == "on");
    if let For::Code(h) = who {
        let b = bind_code(c, guid, h, now).await?;
        if was_on && !b.as_ref().is_some_and(|b| b.replace) {
            return Ok(Err(TotpError::AlreadyOn));
        }
        // Nothing begun is told apart from a dead code, as before.
        // 与以前一样，“没有开始”与“绑定码已失效”分开答复。
        if next_created(c, guid).await? == 0 {
            return Ok(Err(TotpError::NotPending));
        }
        if b.is_none() {
            return Ok(Err(TotpError::BadBindCode));
        }
    }
    let (code_hash, session) = match who {
        For::Code(h) => (Some(h.to_vec()), None),
        For::Session(s) => (None, Some(s.to_owned())),
    };
    let next = sqlx::query(
        "select secret, created_at, by_admin, begun_by from qrd_totp_next
         where user_guid = ? and expires_at > ? and code_hash is ? and session is ?",
    )
    .bind(guid.to_vec())
    .bind(now)
    .bind(code_hash)
    .bind(session)
    .fetch_optional(c.deref_mut())
    .await?;
    let Some(next) = next else {
        return Ok(Err(TotpError::NotPending));
    };
    let sealed: Vec<u8> = next.try_get(0)?;
    let key = match open_secret(guid, &sealed) {
        Ok(k) => k,
        Err(e) => return Ok(Err(e)),
    };
    let Some(step) = matching_step(&key, code, now, 0) else {
        return Ok(Err(TotpError::BadCode));
    };
    sqlx::query(
        "insert or replace into qrd_totp(user_guid, secret, state, last_step, created_at,
                                         enabled_at, by_admin, enabled_by, must_rebind)
         values(?, ?, 'on', ?, ?, ?, ?, ?, 0)",
    )
    .bind(guid.to_vec())
    .bind(sealed)
    .bind(step)
    .bind(next.try_get::<i64, _>(1)?)
    .bind(crate::qrd::now_ms())
    .bind(next.try_get::<bool, _>(2)?)
    .bind(next.try_get::<String, _>(3)?)
    .execute(c.deref_mut())
    .await?;
    drop_pending(c, guid).await?;
    drop_temp(c, guid).await?;
    end_sessions(c, guid, keep).await?;
    store_recovery(c, guid, hashes).await?;
    if !store::is_backup_db(c).await? {
        sqlx::query("insert or replace into qrd_totp_mark(user_guid, enabled_at) values(?, ?)")
            .bind(guid.to_vec())
            .bind(crate::qrd::now_ms())
            .execute(c.deref_mut())
            .await?;
    }
    Ok(Ok(was_on))
}

/// Ends the account's console and browser sessions, except the one whose token hash is `keep`.
/// Sign-ins of the QRDesk client stay.
///
/// 结束该账号的管理台和浏览器会话，令牌散列为 `keep` 的除外。QRDesk 客户端的登录不受影响。
async fn end_sessions(c: &mut DbConn, guid: &[u8], keep: &str) -> Result<u64, SqlxError> {
    Ok(sqlx::query(
        "delete from user_token where user_guid = ? and kind in ('web', 'webctl') and token <> ?",
    )
    .bind(guid.to_vec())
    .bind(keep.to_owned())
    .execute(c.deref_mut())
    .await?
    .rows_affected())
}

/// When the waiting secret of the account was made (Unix ms), 0 for none: with the guid the key
/// its wrong codes are counted under.
async fn next_created(c: &mut DbConn, guid: &[u8]) -> Result<i64, SqlxError> {
    Ok(
        sqlx::query_scalar("select created_at from qrd_totp_next where user_guid = ?")
            .bind(guid.to_vec())
            .fetch_optional(c.deref_mut())
            .await?
            .unwrap_or(0),
    )
}

/// [`confirm`] for whoever has the bind code; returns the new recovery codes.
///
/// 凭绑定码确认；返回新的恢复码。
pub async fn confirm_bind(
    db: &Database,
    guid: &[u8],
    bind_code: &str,
    code: &str,
    now: i64,
) -> Result<Vec<String>, TotpError> {
    Ok(confirm_code(db, guid, None, bind_code, code, None, now)
        .await?
        .codes)
}

/// `password` is the hash the account's password was checked against, if it was: the transaction
/// asks whether that still is the password of an enabled account. `record` is written in it.
///
/// `password` 是刚才核对密码时用的散列（核对过才有）：事务里再查它是否仍是一个启用账号的密码。
/// `record` 也在该事务里写入。
async fn confirm_code(
    db: &Database,
    guid: &[u8],
    password: Option<&str>,
    bind_code: &str,
    code: &str,
    record: Option<OpRecord>,
    now: i64,
) -> Result<Confirmed, TotpError> {
    let password = password.map(str::to_owned);
    let (codes, hashes) = new_recovery(guid);
    let (g, h, code) = (
        guid.to_vec(),
        code_hash(BIND, guid, bind_code),
        normalized(code),
    );
    let replaced = db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if let Some(p) = &password {
                    let same = "select 1 from user where guid = ? and password = ? and status = 1";
                    let same = sqlx::query(same).bind(&g).bind(p);
                    if same.fetch_optional(c.deref_mut()).await?.is_none() {
                        return Ok(Err(TotpError::BadBindCode));
                    }
                }
                let r = confirm(&mut c, &g, For::Code(&h), &code, &hashes, "", now).await?;
                if let (Ok(_), Some(record)) = (&r, &record) {
                    record.write(&mut c).await?;
                }
                Ok::<_, SqlxError>(r)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await??;
    Ok(Confirmed { codes, replaced })
}

// ------------------------------------------------------------------ changes on the console

/// The signed-in admin who asks for a change on the console.
#[derive(Clone)]
pub(crate) struct Operator {
    pub guid: Vec<u8>,
    pub name: String,
    /// Hash of the console session's token.
    pub session: String,
}

/// A console write that changes who can sign in: who asks, and whether a code of theirs was
/// checked for this very request. The writing transaction asks the rest itself
/// ([`refuse_write`]).
///
/// 管理台上一次会改变“谁能登录”的写操作：操作者是谁，这次请求有没有核对过他的验证码。其余条件由写入的
/// 事务自己查（[`refuse_write`]）。
#[derive(Clone)]
pub(crate) struct Write {
    pub op: Operator,
    pub coded: bool,
}

/// Asked first in the transaction of such a write. The session must still be good: that ends with
/// a report of a lost phone, a reset, a demotion, a changed password. `takes_code` is judged in
/// the same transaction; an operator who has two-step verification must then have given a code.
/// One who never had it is asked for none, as everywhere.
///
/// 这类写操作的事务首先查这一项。会话必须仍然有效：报失、重置、取消管理员、改密码都会结束它。
/// `takes_code` 在同一事务里判断；为真时，开了两步验证的操作者必须给过验证码。从未开启过的不要求，与别处
/// 一致。
pub(crate) async fn refuse_write(
    c: &mut DbConn,
    by: &Write,
    takes_code: bool,
) -> Result<Option<TotpError>, SqlxError> {
    if !signed_in(c, &by.op).await? {
        return Ok(Some(TotpError::SignedOut));
    }
    if takes_code && !by.coded && has_own(c, &by.op.guid).await? {
        return Ok(Some(TotpError::CodeNeeded));
    }
    Ok(None)
}

/// Asked in the transaction that disables or deletes an account or takes its admin flag away on
/// the console. An admin the rules rest on (`totp_policy::is_holder`) is out of the way for good
/// after that, and with the last one the policy and the rule for new admins end. So only somebody
/// who has two-step verification may do it, or the password of an admin without it would be enough
/// to be rid of both.
///
/// Stopping somebody else takes no code, so that it can be done at once. The one exception is the
/// last admin the rules rest on: that can only be the operator's own account, for he has two-step
/// verification himself, and an open console page must not be enough to end the rules (doc 89c).
///
/// 管理台停用、删除账号或取消管理员的事务要查这一项。规则靠有资格的管理员维持
/// （`totp_policy::is_holder`），最后一位没有了，强制设置和新管理员的规则就都失效。所以只有自己开启了两
/// 步验证的人能这样做，否则凭一个未开启的管理员的密码就能摆脱这两条规则。
///
/// 制止别人不要求验证码，好让人能立即动手。唯一的例外是维持规则的最后一位：操作者自己也开启了两步验证，所以那只
/// 能是他本人的账号；只凭一个打开着的管理台页面，不应当就能让规则失效（文档 89c）。
pub(crate) async fn refuse_removal(
    c: &mut DbConn,
    by: &Write,
    guid: &[u8],
) -> Result<Option<TotpError>, SqlxError> {
    if totp_policy::is_holder(c, guid).await? && !has_own(c, &by.op.guid).await? {
        return Ok(Some(TotpError::NoOwn));
    }
    if !by.coded && totp_policy::is_last(c, guid).await? {
        return Ok(Some(TotpError::CodeNeeded));
    }
    Ok(None)
}

/// Nobody is left who could turn two-step verification on for others, so nobody has to have it: see
/// `totp_policy`. For the hints of the command line and the console.
///
/// 没有人能为别人开启两步验证，因此谁也不必开启（见 `totp_policy`）。供命令行和管理台提示。
pub async fn rules_rest(db: &Database) -> hbb_common::ResultType<bool> {
    totp_policy::rest(db).await
}

/// Whether the operator's console session still is good, and theirs.
async fn signed_in(c: &mut DbConn, op: &Operator) -> Result<bool, SqlxError> {
    let u = crate::database::web_session_in(c, &op.session).await?;
    Ok(u.is_some_and(|u| u.guid == op.guid))
}

/// The account a change is about, as it was judged: `strict` decided what the operator had to
/// prove, so the transaction refuses when that is no longer so.
///
/// 要改的账号，以及判断时的情况：`strict` 决定了操作者要证明什么，所以事务里若已不是这样就拒绝。
#[derive(Clone)]
pub(crate) struct Target {
    pub guid: Vec<u8>,
    pub name: String,
    pub strict: bool,
}

/// A change of an account's two-step verification on the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// Shows a new secret, for [`confirm_console`]. `lost`: the old phone and the recovery codes
    /// stop working at once.
    Scan {
        lost: bool,
    },
    /// Issues a bind code for the account holder.
    Link {
        lost: bool,
    },
    /// Withdraws the bind code.
    Cancel,
    Off,
    /// New recovery codes in the place of the old ones.
    Recovery,
    /// Issues a sign-in code for the account holder, in the place of an earlier one.
    Temp,
    /// Withdraws it.
    TempCancel,
}

/// What a [`Change`] yields, for the operator's eyes once.
pub(crate) enum Yield {
    Nothing,
    Secret(Enrolment),
    BindCode(String),
    Recovery(Vec<String>),
    TempCode(String),
}

/// Whether changes of the account take the operator's password and a fresh code every time: an
/// admin, or an account that was one within [`DEMOTED_SECS`], so that nobody takes the admin flag
/// away for a moment to get around that. The time is stored, a restart changes nothing.
///
/// 改这个账号是否每次都要操作者的密码和新的验证码：管理员，以及 [`DEMOTED_SECS`] 内曾是管理员的账号，
/// 免得有人先取消管理员再下手。时间记在库里，重启后仍有效。
pub(crate) async fn strict_in(
    c: &mut DbConn,
    guid: &[u8],
    now: i64,
) -> Result<Option<bool>, SqlxError> {
    sqlx::query_scalar(
        "select u.is_admin = 1
                or exists(select 1 from qrd_admin_demoted d where d.user_guid = u.guid and d.at > ?)
         from user u where u.guid = ?",
    )
    .bind(now - DEMOTED_SECS)
    .bind(guid.to_vec())
    .fetch_optional(c.deref_mut())
    .await
}

/// [`strict_in`], for what the console asks for. The transaction asks again.
pub(crate) async fn is_strict(db: &Database, guid: &[u8], now: i64) -> Result<bool, TotpError> {
    let g = guid.to_vec();
    db.with_conn(|mut c| async move { Ok(strict_in(&mut c, &g, now).await?) })
        .await?
        .ok_or(TotpError::NoAccount)
}

/// The operator's part of [`may_change`], which is all there is when no account is changed.
pub(crate) async fn may_still(
    c: &mut DbConn,
    op: &Operator,
) -> Result<Option<TotpError>, SqlxError> {
    if !has_own(c, &op.guid).await? {
        return Ok(Some(TotpError::NoOwn));
    }
    if !signed_in(c, op).await? {
        return Ok(Some(TotpError::SignedOut));
    }
    Ok(None)
}

/// Asked again inside every writing transaction: the operator still is an admin with two-step
/// verification, signed in, and the account still is what the proof was asked for.
///
/// 每个写入事务里都再查一次：操作者仍是开了两步验证的管理员，会话仍有效，账号仍与要求证明时一样。
async fn may_change(
    c: &mut DbConn,
    op: &Operator,
    t: &Target,
    now: i64,
) -> Result<Option<TotpError>, SqlxError> {
    if let Some(e) = may_still(c, op).await? {
        return Ok(Some(e));
    }
    Ok(match strict_in(c, &t.guid, now).await? {
        None => Some(TotpError::NoAccount),
        Some(s) if s != t.strict => Some(TotpError::Changed),
        Some(_) => None,
    })
}

/// [`may_change`] and the record by themselves, for a change that is not in the database and comes
/// right after.
///
/// 只做 [`may_change`] 的检查并写记录，用于不在数据库里、紧接着进行的修改。
pub(crate) async fn may_record(
    db: &Database,
    op: &Operator,
    t: &Target,
    record: &OpRecord,
    now: i64,
) -> Result<(), TotpError> {
    let (op, t, record) = (op.clone(), t.clone(), record.clone());
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if let Some(e) = may_change(&mut c, &op, &t, now).await? {
                return Ok(Err(e));
            }
            record.write(&mut c).await?;
            Ok::<_, SqlxError>(Ok(()))
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await?
}

/// The old phone is gone or not safe: the secret, the recovery codes, bind codes and sessions of
/// the account go, and what it issued ([`drop_issued`]); until it is bound again the password
/// alone opens nothing. The mark stays
/// (or is made): it keeps the backup server closed too, and a server one version older, which
/// does not know `must_rebind`.
///
/// 旧手机丢了或不安全：删除密钥、恢复码、绑定码和会话，以及它签发的链接（[`drop_issued`]）；重新绑定之前，只凭密码什么都打不开。标记保留
/// （没有就补上）：备用服务器和不认识 `must_rebind` 的上一版服务端也因此不会只凭密码放行。
pub(crate) async fn lose(c: &mut DbConn, guid: &[u8]) -> Result<(), SqlxError> {
    sqlx::query(
        "insert or replace into qrd_totp(user_guid, secret, state, last_step, created_at, must_rebind)
         values(?, x'', 'lost', 0, ?, 1)",
    )
    .bind(guid.to_vec())
    .bind(crate::qrd::now_ms())
    .execute(c.deref_mut())
    .await?;
    store_recovery(c, guid, &[]).await?;
    drop_pending(c, guid).await?;
    drop_temp(c, guid).await?;
    drop_issued(c, guid).await?;
    end_sessions(c, guid, "").await?;
    if !store::is_backup_db(c).await? {
        sqlx::query("insert or ignore into qrd_totp_mark(user_guid, enabled_at) values(?, ?)")
            .bind(guid.to_vec())
            .bind(crate::qrd::now_ms())
            .execute(c.deref_mut())
            .await?;
    }
    Ok(())
}

/// Makes a change on the console, in one transaction with [`may_change`] and with its record: what
/// cannot be recorded is not changed. The caller has checked
/// the operator's code, and the password where it is needed.
///
/// 在管理台上修改，与 [`may_change`] 的检查和操作记录在同一事务里：记录写不进就不改。操作者的验证码（以及需要时的密码）由调用者
/// 核对过。
pub(crate) async fn change(
    db: &Database,
    op: &Operator,
    target: &Target,
    what: Change,
    record: &OpRecord,
    now: i64,
) -> Result<Yield, TotpError> {
    let (mut sealed, mut hashes) = (Vec::new(), Vec::new());
    let out = match what {
        Change::Scan { .. } => {
            let (s, shown) = new_secret(&target.guid, &target.name)?;
            sealed = s;
            Yield::Secret(shown)
        }
        Change::Link { .. } => {
            let code = new_code();
            hashes = vec![code_hash(BIND, &target.guid, &code)];
            Yield::BindCode(code)
        }
        Change::Recovery => {
            let (codes, h) = new_recovery(&target.guid);
            hashes = h;
            Yield::Recovery(codes)
        }
        Change::Temp => {
            let code = new_code();
            hashes = vec![code_hash(TEMP, &target.guid, &code)];
            Yield::TempCode(code)
        }
        Change::Cancel | Change::Off | Change::TempCancel => Yield::Nothing,
    };
    let (op, t, record) = (op.clone(), target.clone(), record.clone());
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if let Some(e) = may_change(&mut c, &op, &t, now).await? {
                return Ok(Err(e));
            }
            let g = &t.guid;
            let old = sqlx::query("select state, must_rebind from qrd_totp where user_guid = ?")
                .bind(g.clone())
                .fetch_optional(c.deref_mut())
                .await?;
            let (mut on, mut rebind) = (false, false);
            if let Some(r) = old {
                on = r.try_get::<String, _>(0)? == "on";
                rebind = !on && r.try_get(1)?;
            }
            if let Change::Scan { lost: true } | Change::Link { lost: true } = what {
                if !on && !rebind {
                    return Ok(Err(TotpError::NotOn));
                }
                lose(&mut c, g).await?;
                on = false;
            }
            match what {
                Change::Scan { .. } => {
                    let who = For::Session(&op.session);
                    let end = now + SCAN_TTL_SECS;
                    store_next(&mut c, g, &sealed, who, Some(&op.name), end).await?;
                }
                Change::Link { .. } => {
                    store_bind_code(&mut c, g, &hashes[0], now, Some(&op.guid), on).await?;
                }
                Change::Cancel => {
                    drop_pending(&mut c, g).await?;
                }
                Change::Off => {
                    if !on && !rebind {
                        return Ok(Err(TotpError::NotOn));
                    }
                    clear(&mut c, g).await?;
                }
                Change::Recovery => {
                    if !on {
                        return Ok(Err(TotpError::NotOn));
                    }
                    renew_recovery(&mut c, g, &hashes).await?;
                }
                Change::Temp => {
                    // It takes the place of the 6 digits, so there have to be some.
                    // 它代替的是 6 位数字，所以账号必须已开启。
                    if !on {
                        return Ok(Err(TotpError::NotOn));
                    }
                    store_temp(&mut c, g, &hashes[0], &op.guid, now).await?;
                }
                Change::TempCancel => drop_temp(&mut c, g).await?,
            }
            record.write(&mut c).await?;
            Ok::<_, SqlxError>(Ok(()))
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await??;
    Ok(out)
}

/// [`confirm`] for the console session that began. That session stays when it is the account's
/// own: it has just shown that the new authenticator works.
///
/// 由开始绑定的那个管理台会话确认。改的是自己的账号时，这个会话保留：它刚证明了新验证器可用。
async fn confirm_session(
    db: &Database,
    op: &Operator,
    target: &Target,
    code: &str,
    record: &OpRecord,
    now: i64,
) -> Result<Confirmed, TotpError> {
    let (codes, hashes) = new_recovery(&target.guid);
    let (op, t, code) = (op.clone(), target.clone(), normalized(code));
    let record = record.clone();
    let replaced = db
        .with_conn_detached(move |mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r = async {
                if let Some(e) = may_change(&mut c, &op, &t, now).await? {
                    return Ok(Err(e));
                }
                let who = For::Session(&op.session);
                let r = confirm(&mut c, &t.guid, who, &code, &hashes, &op.session, now).await?;
                if r.is_ok() {
                    record.write(&mut c).await?;
                }
                Ok::<_, SqlxError>(r)
            }
            .await;
            finish_tx(&mut c, r).await
        })
        .await??;
    Ok(Confirmed { codes, replaced })
}

/// What the console shows of an account's two-step verification.
#[derive(Clone, Debug, Default)]
pub(crate) struct Card {
    pub on: bool,
    pub must_rebind: bool,
    pub elsewhere: bool,
    /// Without two-step verification the account could not sign in (`totp_policy::needs`).
    pub required: bool,
    /// The rules rest on this account alone (`totp_policy::last`).
    pub last: bool,
    /// See [`Status`].
    pub must_bind: bool,
    pub bind_by: Option<i64>,
    /// Turned on by an admin who had it, so that it stays when the account becomes an admin.
    pub by_admin: bool,
    pub enabled_by: String,
    /// Unix milliseconds.
    pub enabled_at: Option<i64>,
    pub created_at: i64,
    pub recovery_left: i64,
    /// Unix seconds of the last code or recovery code taken.
    pub last_used: Option<i64>,
    /// The bind code that waits: who issued it, when, and until when (Unix seconds).
    pub link: Option<(String, i64, i64)>,
    /// The same of the sign-in code.
    pub temp: Option<(String, i64, i64)>,
}

/// The [`Card`] of every account, or of `only`.
pub(crate) async fn cards(
    db: &Database,
    only: Option<&[u8]>,
    now: i64,
) -> hbb_common::ResultType<HashMap<Vec<u8>, Card>> {
    let only = only.map(<[u8]>::to_vec);
    db.with_conn(|mut c| async move {
        let (needs, due) = (totp_policy::needs(), totp_policy::due());
        let last = totp_policy::last();
        let rows = sqlx::query(&format!(
            "select u.guid, coalesce(t.state, '') state, coalesce(t.must_rebind, 0) must_rebind,
                    coalesce(t.by_admin, 0) by_admin, coalesce(t.enabled_by, '') enabled_by,
                    t.enabled_at, coalesce(t.created_at, 0) created_at,
                    coalesce(t.last_step, 0) last_step,
                    exists(select 1 from qrd_totp_mark m where m.user_guid = u.guid) marked,
                    (select count(*) from qrd_totp_recovery r
                     where r.user_guid = u.guid and r.used_at is null) recovery_left,
                    (select max(r.used_at) from qrd_totp_recovery r
                     where r.user_guid = u.guid) recovery_used,
                    {needs} needs, {due} bind_by, {last} last,
                    b.expires_at link_end, coalesce(b.created_at, 0) link_at,
                    coalesce((select i.name from user i where i.guid = b.issued_by), '') link_by,
                    p.expires_at temp_end, coalesce(p.created_at, 0) temp_at,
                    coalesce((select i.name from user i where i.guid = p.issued_by), '') temp_by
             from user u left join qrd_totp t on t.user_guid = u.guid
             left join qrd_totp_bind b on b.user_guid = u.guid and b.expires_at > ?
                                       and b.purpose <> 'own'
             left join qrd_totp_temp p on p.user_guid = u.guid and p.expires_at > ?
             where ? is null or u.guid = ?",
        ))
        .bind(now)
        .bind(now)
        .bind(&only)
        .bind(&only)
        .fetch_all(c.deref_mut())
        .await?;
        let mut out = HashMap::new();
        for r in rows {
            let on = r.try_get::<String, _>("state")? == "on";
            let must_rebind = !on && r.try_get::<i64, _>("must_rebind")? != 0;
            let last = r.try_get::<i64, _>("last_step")? * STEP_SECS;
            let last = last.max(
                r.try_get::<Option<i64>, _>("recovery_used")?
                    .unwrap_or_default(),
            );
            let link: Option<i64> = r.try_get("link_end")?;
            let temp: Option<i64> = r.try_get("temp_end")?;
            let card = Card {
                on,
                must_rebind,
                elsewhere: !on && !must_rebind && r.try_get::<i64, _>("marked")? != 0,
                required: r.try_get::<i64, _>("needs")? != 0,
                last: r.try_get::<i64, _>("last")? != 0,
                must_bind: !on && r.try_get::<i64, _>("needs")? != 0,
                bind_by: r.try_get::<Option<i64>, _>("bind_by")?.filter(|_| !on),
                by_admin: on && r.try_get::<i64, _>("by_admin")? != 0,
                enabled_by: r.try_get("enabled_by")?,
                enabled_at: r.try_get("enabled_at")?,
                created_at: r.try_get("created_at")?,
                recovery_left: r.try_get("recovery_left")?,
                last_used: (on && last > 0).then_some(last),
                link: match link {
                    Some(end) => Some((r.try_get("link_by")?, r.try_get("link_at")?, end)),
                    None => None,
                },
                temp: match temp {
                    Some(end) => Some((r.try_get("temp_by")?, r.try_get("temp_at")?, end)),
                    None => None,
                },
            };
            out.insert(r.try_get("guid")?, card);
        }
        Ok(out)
    })
    .await
}

// ------------------------------------------------------------------ checking codes

/// Checks a code from the authenticator and uses up its step.
///
/// The transaction takes the write lock before reading `last_step`, so a
/// second request with the same code sees the step already used.
///
/// 核对验证码，并作废它所在的步。事务先取得写锁再读 `last_step`，带同一个码的第二个请求
/// 一定看到该步已用过。
pub async fn use_code(db: &Database, guid: &[u8], code: &str, now: i64) -> Result<(), TotpError> {
    let (g, code) = (guid.to_vec(), normalized(code));
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            let (sealed, last) = match row(&mut c, &g).await? {
                Some((s, sealed, last)) if s == "on" => (sealed, last),
                _ => return Ok(Err(TotpError::NotOn)),
            };
            let key = match open_secret(&g, &sealed) {
                Ok(k) => k,
                Err(e) => return Ok(Err(e)),
            };
            let Some(step) = matching_step(&key, &code, now, last) else {
                return Ok(Err(TotpError::BadCode));
            };
            let n = sqlx::query(
                "update qrd_totp set last_step = ? where user_guid = ? and last_step < ?",
            )
            .bind(step)
            .bind(&g)
            .bind(step)
            .execute(c.deref_mut())
            .await?
            .rows_affected();
            Ok::<_, SqlxError>(if n == 1 {
                Ok(())
            } else {
                Err(TotpError::BadCode)
            })
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await?
}

/// The key an enrolment's wrong codes are counted under.
pub(crate) fn limit_key(guid: &[u8], created_at: i64) -> String {
    format!("{}|{created_at}", base64::encode(guid))
}

/// Runs `check` on an authenticator code under the per-enrolment limit of wrong
/// codes. Over the limit it does not run at all ([`TotpError::RecoveryOnly`]).
///
/// 在每次绑定的错误次数限制下核对验证码；超过上限时根本不核对。
pub(crate) async fn limited<T>(
    db: &Database,
    guard: &crate::ratelimit::TotpGuard,
    guid: &[u8],
    check: impl std::future::Future<Output = Result<T, TotpError>>,
) -> Result<T, TotpError> {
    let created = status(db, guid).await?.created_at;
    limited_by(guard, &limit_key(guid, created), check).await
}

async fn limited_by<T>(
    guard: &crate::ratelimit::TotpGuard,
    key: &str,
    check: impl std::future::Future<Output = Result<T, TotpError>>,
) -> Result<T, TotpError> {
    if !guard.begin(key) {
        return Err(TotpError::RecoveryOnly);
    }
    let r = check.await;
    if !matches!(r, Err(TotpError::BadCode)) {
        guard.undo(key);
    }
    r
}

/// A confirmation under the same limit, counted for the waiting secret. Over it the binding has to
/// begin again ([`TotpError::StartOver`]), with the bind code it had: there are no recovery codes
/// of the new secret yet.
///
/// 在同一限制下确认，按待确认的密钥计数。超过上限就得从头绑定（[`TotpError::StartOver`]），原绑定码仍
/// 可用；这时新密钥还没有恢复码。
async fn limited_next<T>(
    db: &Database,
    guard: &crate::ratelimit::TotpGuard,
    guid: &[u8],
    check: impl std::future::Future<Output = Result<T, TotpError>>,
) -> Result<T, TotpError> {
    let g = guid.to_vec();
    let created = db
        .with_conn(|mut c| async move { Ok(next_created(&mut c, &g).await?) })
        .await?;
    limited_by(guard, &limit_key(guid, created), check)
        .await
        .map_err(|e| match e {
            TotpError::RecoveryOnly => TotpError::StartOver,
            e => e,
        })
}

/// [`confirm_bind`] under the limit of wrong codes ([`limited_next`]), for `user` as it was when
/// its password was checked. It is recorded in the same transaction, or not made.
///
/// 在错误次数限制（[`limited_next`]）下执行 [`confirm_bind`]；`user` 是核对密码时读到的账号。
/// 记录在同一事务里写入，写不进就不生效。
pub(crate) async fn confirm_limited(
    db: &Database,
    guard: &crate::ratelimit::TotpGuard,
    user: &crate::database::User,
    bind_code: &str,
    code: &str,
    record: OpRecord,
    now: i64,
) -> Result<Confirmed, TotpError> {
    let (password, record) = (Some(user.password.as_str()), Some(record));
    let check = confirm_code(db, &user.guid, password, bind_code, code, record, now);
    limited_next(db, guard, &user.guid, check).await
}

/// Confirms on the console what [`Change::Scan`] began, under the limit of wrong codes.
///
/// 在错误次数限制下，在管理台确认 [`Change::Scan`] 开始的绑定。
pub(crate) async fn confirm_console(
    db: &Database,
    guard: &crate::ratelimit::TotpGuard,
    op: &Operator,
    target: &Target,
    code: &str,
    record: &OpRecord,
    now: i64,
) -> Result<Confirmed, TotpError> {
    let check = confirm_session(db, op, target, code, record, now);
    limited_next(db, guard, &target.guid, check).await
}

/// Checks a recovery code and uses it up (one conditional update). Works
/// without the secret, so it still helps when `secret.key` is gone.
///
/// 核对并作废一个恢复码（一条带条件的更新语句）。不需要密钥，`secret.key` 丢失时也能用。
pub async fn use_recovery(
    db: &Database,
    guid: &[u8],
    code: &str,
    now: i64,
) -> Result<(), TotpError> {
    let (g, h) = (guid.to_vec(), code_hash(RECOVERY, guid, code));
    let n = db
        .with_conn_detached(move |mut c| async move {
            Ok(sqlx::query(
                "update qrd_totp_recovery set used_at = ?
                 where user_guid = ? and code_hash = ? and used_at is null
                   and exists(select 1 from qrd_totp t
                              where t.user_guid = qrd_totp_recovery.user_guid and t.state = 'on')",
            )
            .bind(now)
            .bind(&g)
            .bind(&h)
            .execute(c.deref_mut())
            .await?
            .rows_affected())
        })
        .await?;
    if n == 1 {
        Ok(())
    } else {
        Err(TotpError::BadCode)
    }
}

/// Stores the hash of a new sign-in code, in the caller's transaction and in the place of an earlier
/// one.
async fn store_temp(
    c: &mut DbConn,
    guid: &[u8],
    hash: &[u8],
    by: &[u8],
    now: i64,
) -> Result<(), SqlxError> {
    sqlx::query(
        "insert or replace into qrd_totp_temp(user_guid, code_hash, issued_by, created_at, expires_at)
         values(?, ?, ?, ?, ?)",
    )
    .bind(guid.to_vec())
    .bind(hash.to_vec())
    .bind(by.to_vec())
    .bind(now)
    .bind(now + TEMP_TTL_SECS)
    .execute(c.deref_mut())
    .await?;
    Ok(())
}

async fn drop_temp(c: &mut DbConn, guid: &[u8]) -> Result<(), SqlxError> {
    sqlx::query("delete from qrd_totp_temp where user_guid = ?")
        .bind(guid.to_vec())
        .execute(c.deref_mut())
        .await?;
    Ok(())
}

/// Signs in with a code from an admin: checks it, stores the session and uses the code up, in one
/// transaction. The account must have two-step verification on, and whoever issued the code must
/// still be allowed to: an enabled admin who has it. Runs under [`limited`] like the 6 digits.
/// False when the session was not stored because the account changed meanwhile; then, as after an
/// error, the code stays.
///
/// 用管理员签发的临时登录码登录：核对、保存会话、作废临时码，在同一事务里。账号必须仍开启两步验证，签发人
/// 必须仍有资格：启用的、开了两步验证的管理员。与 6 位数字一样在 [`limited`] 的错误次数限制下执行。账号
/// 其间有变、会话没有保存时返回 false；这时和出错时一样，临时码保留。
pub(crate) async fn use_temp(
    db: &Database,
    guid: &[u8],
    code: &str,
    now: i64,
    session: NewSession,
) -> Result<bool, TotpError> {
    let (g, h) = (guid.to_vec(), code_hash(TEMP, guid, code));
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if !matches!(row(&mut c, &g).await?, Some((s, _, _)) if s == "on") {
                return Ok(Err(TotpError::NotOn));
            }
            let by: Option<Vec<u8>> = sqlx::query_scalar(
                "select issued_by from qrd_totp_temp
                 where user_guid = ? and code_hash = ? and expires_at > ?",
            )
            .bind(&g)
            .bind(&h)
            .bind(now)
            .fetch_optional(c.deref_mut())
            .await?;
            let good = match by {
                Some(by) => has_own(&mut c, &by).await?,
                None => false,
            };
            if !good {
                return Ok(Err(TotpError::BadCode));
            }
            let stored = session.store(&mut c).await?;
            if stored {
                drop_temp(&mut c, &g).await?;
            }
            Ok::<_, SqlxError>(Ok(stored))
        }
        .await;
        finish_tx(&mut c, r).await
    })
    .await?
}

/// Drops everything two-step of an account inside the caller's transaction:
/// secret, recovery and bind codes, console and browser sessions. True if there was any.
///
/// The mark is the primary's to remove. A backup server that dropped it here would let the
/// password alone open its console from then on.
///
/// 在调用者的事务里清除账号的密钥、恢复码、绑定码、管理台会话和浏览器会话。标记只能由主服务器删除：
/// 备用服务器若在这里删掉它，此后在备用服务器上只凭密码就能登录管理台。
async fn clear(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    drop_issued(c, guid).await?;
    drop_temp(c, guid).await?;
    let mut n = 0;
    for sql in [
        "delete from qrd_totp where user_guid = ?",
        "delete from qrd_totp_recovery where user_guid = ?",
        "delete from qrd_totp_bind where user_guid = ?",
        "delete from qrd_totp_next where user_guid = ?",
        "delete from user_token where user_guid = ? and kind in ('web', 'webctl')",
    ] {
        n += sqlx::query(sql)
            .bind(guid.to_vec())
            .execute(c.deref_mut())
            .await?
            .rows_affected();
    }
    if !store::is_backup_db(c).await? {
        n += sqlx::query("delete from qrd_totp_mark where user_guid = ?")
            .bind(guid.to_vec())
            .execute(c.deref_mut())
            .await?
            .rows_affected();
    }
    Ok(n > 0)
}

/// Must run in the transaction that changed an account's admin flag, on every
/// path that does (console, CLI, cluster mirror); true if two-step verification was cleared.
///
/// An account made an admin keeps an authenticator only if an admin who had one saw to it; where
/// one from before that was recorded came from nobody can tell, so it goes. One reported lost
/// stays so: otherwise the password alone would open the console. Codes issued and bindings begun
/// for the ordinary account end in any case, and so do its browser sessions. An account that
/// stops being an admin is treated as one for [`DEMOTED_SECS`] ([`strict_in`]). Either way it is no
/// longer an admin from before v14, who may sign in without two-step verification (`totp_policy`).
///
/// 凡是修改管理员标志的事务（管理台、命令行、集群镜像）都必须调用；清除了两步验证时返回 true。成为管理员
/// 的账号，只有由开了两步验证的管理员开通的验证器才保留；没有这项记录的查不清来源，清除。已报失的保持
/// 报失状态，否则只凭密码就能进管理台。按普通账号签发的绑定码、开始了的绑定以及浏览器会话一律结束。不
/// 再是管理员的账号，[`DEMOTED_SECS`] 内仍按管理员对待（[`strict_in`]）。无论哪种变化，它都不再算 v14 之前
/// 就有的管理员，那些人没开两步验证也能登录（`totp_policy`）。
pub(crate) async fn admin_flag_changed(
    c: &mut DbConn,
    guid: &[u8],
    on: bool,
) -> Result<bool, SqlxError> {
    totp_policy::not_from_before(c, guid).await?;
    if on {
        let keep = sqlx::query(
            "select 1 from qrd_totp where user_guid = ?
             and case state when 'on' then by_admin else must_rebind end = 1",
        )
        .bind(guid.to_vec())
        .fetch_optional(c.deref_mut())
        .await?
        .is_some();
        if !keep {
            // Bound at another server that was the primary then: what it was is not known here,
            // but the password alone was not enough, and it must not become so now.
            // 在当时的主服务器上绑定过：本机不知道是什么样的绑定，但原来只凭密码不够，现在也不能变成够。
            if mark_alone(c, guid).await? && !store::is_backup_db(c).await? {
                lose(c, guid).await?;
                return Ok(true);
            }
            return clear(c, guid).await;
        }
        drop_pending(c, guid).await?;
        drop_temp(c, guid).await?;
        end_sessions(c, guid, "").await?;
        return Ok(false);
    }
    drop_temp(c, guid).await?;
    sqlx::query("insert or replace into qrd_admin_demoted(user_guid, at) values(?, ?)")
        .bind(guid.to_vec())
        .bind(crate::qrd::now_secs())
        .execute(c.deref_mut())
        .await?;
    drop_issued(c, guid).await?;
    Ok(false)
}

/// Whether the mark is all that is known of the account's two-step verification: it was turned on
/// where this server's database did not see it.
///
/// 该账号的两步验证在本机是否只剩标记：它是在别的服务器上开启的。
async fn mark_alone(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    Ok(sqlx::query(
        "select 1 from qrd_totp_mark m where m.user_guid = ?
         and not exists(select 1 from qrd_totp t where t.user_guid = m.user_guid
                        and (t.state = 'on' or t.must_rebind = 1))",
    )
    .bind(guid.to_vec())
    .fetch_optional(c.deref_mut())
    .await?
    .is_some())
}

/// Before the console makes the account an admin: whether that will clear an authenticator in use,
/// here or at the server this one took over from (see [`admin_flag_changed`]). Clearing it is a change of somebody's two-step verification, so
/// `by` must have it; `Err` if not.
///
/// 管理台把账号设为管理员之前：这会不会清除正在使用的验证器，包括在本机所接替的那台服务器上绑定的（见
/// [`admin_flag_changed`]）。清除就是改
/// 别人的两步验证，所以 `by` 自己必须开启；没有开启则返回 `Err`。
pub(crate) async fn promotion_clears(
    c: &mut DbConn,
    guid: &[u8],
    by: &[u8],
) -> Result<Result<bool, TotpError>, SqlxError> {
    let clears =
        sqlx::query("select 1 from qrd_totp where user_guid = ? and state = 'on' and by_admin = 0")
            .bind(guid.to_vec())
            .fetch_optional(c.deref_mut())
            .await?
            .is_some()
            || mark_alone(c, guid).await?;
    if clears && !has_own(c, by).await? {
        return Ok(Err(TotpError::NoOwn));
    }
    Ok(Ok(clears))
}

/// Turns two-step verification off: drops the secret, recovery and bind codes
/// and ends the account's console and browser sessions. False when there was nothing.
///
/// 重置两步验证：删除密钥、恢复码、绑定码，并结束该账号的管理台会话和浏览器会话。原本就没有时返回 false。
pub async fn reset(db: &Database, guid: &[u8]) -> hbb_common::ResultType<bool> {
    let g = guid.to_vec();
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async { Ok::<_, SqlxError>(clear(&mut c, &g).await?) }.await;
        finish_tx(&mut c, r).await
    })
    .await
}

/// Housekeeping: expired bind codes and unconfirmed secrets, and rows of accounts that are gone (the
/// mirror deletes accounts on a backup server without touching these tables).
///
/// 定期清理：过期的绑定码和没有确认的密钥，以及账号已不存在的行（备用服务器按镜像删账号时不动这几张表）。
pub async fn purge(db: &Database, now: i64) -> hbb_common::ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query("delete from qrd_totp_bind where expires_at <= ?")
            .bind(now)
            .execute(c.deref_mut())
            .await?;
        for t in ["qrd_totp_next", "qrd_totp_temp"] {
            sqlx::query(&format!("delete from {t} where expires_at <= ?"))
                .bind(now)
                .execute(c.deref_mut())
                .await?;
        }
        for t in [
            "qrd_totp",
            "qrd_totp_recovery",
            "qrd_totp_bind",
            "qrd_totp_next",
            "qrd_totp_exempt",
            "qrd_totp_policy_user",
            "qrd_totp_temp",
        ] {
            sqlx::query(&format!(
                "delete from {t} where user_guid not in (select guid from user)"
            ))
            .execute(c.deref_mut())
            .await?;
        }
        sqlx::query(
            "delete from qrd_admin_demoted where at <= ?
             or user_guid not in (select guid from user)",
        )
        .bind(now - DEMOTED_SECS)
        .execute(c.deref_mut())
        .await?;
        sqlx::query(
            "delete from qrd_device_owner where device_id not in (select id from peer)
             or user_guid not in (select guid from user)",
        )
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

/// The account named `name`, for the admin actions and the CLI.
pub async fn guid_of(db: &Database, name: &str) -> Result<Vec<u8>, TotpError> {
    match db.get_user_by_name(name).await? {
        Some(u) => Ok(u.guid),
        None => Err(TotpError::NoAccount),
    }
}

impl std::fmt::Display for TotpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TotpError::Db(e) => write!(f, "database error: {e}"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for TotpError {}

/// Binds the account `guid`; the secret and its recovery codes. Bound a while ago, so that the
/// code of this moment is not used up.
#[cfg(test)]
pub(crate) async fn enrolled_for_test(db: &Database, guid: &[u8]) -> (Vec<u8>, Vec<String>) {
    let past = crate::qrd::now_secs() - 90;
    let bind = issue_bind_code(db, guid, past).await.unwrap();
    let e = begin_bind(db, guid, "x", &bind, past).await.unwrap();
    let key = crate::web_tests::unbase32(&e.secret);
    let code = code_at(&key, step_of(past)).unwrap();
    let codes = confirm_bind(db, guid, &bind, &code, past).await.unwrap();
    (key, codes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B, SHA-1 (8 digits), and RFC 4226 Appendix D.
    #[test]
    fn rfc_vectors() {
        let key = b"12345678901234567890";
        for (t, want) in [
            (59, 94287082),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            assert_eq!(hotp(key, step_of(t) as u64, 8), Some(want), "{t}");
            // Our six digits are the last six of the eight.
            let six = format!("{:06}", want % 1_000_000);
            assert_eq!(code_at(key, step_of(t)), Some(six.clone()));
            assert_eq!(matching_step(key, &six, t, 0), Some(step_of(t)));
        }
        let hotps = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (n, want) in hotps.iter().enumerate() {
            assert_eq!(hotp(key, n as u64, 6), Some(*want));
        }
    }

    #[test]
    fn only_near_and_unused_steps_match() {
        let key = b"12345678901234567890";
        let now = 1_700_000_000;
        let s = step_of(now);
        for (d, ok) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
            let c = code_at(key, s + d).unwrap();
            assert_eq!(matching_step(key, &c, now, 0).is_some(), ok, "{d}");
            assert_eq!(matching_step(key, &c, now, s + d), None, "used {d}");
        }
        for bad in ["", "12345", "1234567", "abcdef"] {
            assert_eq!(matching_step(key, bad, now, 0), None);
        }
    }

    #[test]
    fn base32_and_codes() {
        // RFC 4648 section 10, without padding.
        for (raw, want) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(raw.as_bytes()), want);
        }
        assert_eq!(unhex(&hex(&[0, 171, 255])), Some(vec![0, 171, 255]));
        assert_eq!(unhex("zz"), None);
        let c = new_code();
        assert_eq!(c.len(), 19, "XXXX-XXXX-XXXX-XXXX");
        assert_ne!(c, new_code());
        // Bound to its use and account; typing style does not matter.
        let h = code_hash(BIND, b"a", &c);
        assert_eq!(
            h,
            code_hash(BIND, b"a", &c.to_lowercase().replace('-', " "))
        );
        assert_ne!(h, code_hash(BIND, b"b", &c));
        assert_ne!(h, code_hash(RECOVERY, b"a", &c));
    }
}
