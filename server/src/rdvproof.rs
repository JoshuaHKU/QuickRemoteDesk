//! One-time proofs instead of the
//! raw rdv token on the signalling channel.
//!
//! Since legacy server 1.8 (before 1.0); current as of 1.0 b71.
//!
//! PunchHoleRequest / RequestRelay / ListPeersRequest travel as plaintext TCP
//! or UDP. With the raw rdv token in them, one captured connection was enough
//! to reach every device of the account without a password until the token
//! expired. A legacy 1.8 client that knows this server supports proofs (login answer
//! `rdv_proof: "p1"`, caps feature `p1`) sends instead, in the same
//! `account_token` string field (no proto change):
//!
//! ```text
//! p1:<kid>:<ts>:<nonce>:<mac>
//!   h     = sha256(rdv_token)                  -- what user_token.token stores (hex)
//!   kid   = hex(h[0..8])                        -- finds the row
//!   k     = sha256("QRD1K" || h)                -- HMAC key; kid reveals nothing of it
//!   mac   = hex(HMAC-SHA256(k, "QRD1P\n" target "\n" ts "\n" nonce))
//!   ts    = unix seconds, nonce = 32 hex chars (16 random bytes)
//!   target = the device ID asked for, or "*list" for ListPeers
//! ```
//!
//! Accepted when |now - ts| <= 120 s, the (kid, nonce) pair has not been seen
//! in the last 240 s, the mac matches a live rdv row of an enabled account,
//! and the target is the one in the request. A captured proof is therefore
//! good for one use, for that one device, for two minutes.
//!
//! p2 (QRD 1.0 b35) adds the requester's device ID, so the server
//! can tell the target *which* device asks and hand it that device's
//! registered public key; the target then requires the controller to sign the
//! session challenge with the matching private key before it skips the
//! password. A proof captured on the wire is useless without that key.
//!
//! ```text
//! p2:<kid>:<ts>:<nonce>:<from>:<mac>
//!   mac  = hex(HMAC-SHA256(k, "QRD2P\n" from "\n" target "\n" ts "\n" nonce))
//!   from = the requester's device ID (1-64 of [A-Za-z0-9_-])
//! ```
//!
//! Servers advertise p2 with caps feature `p2`; the login answer keeps saying
//! `p1` so older clients never pick a format they cannot build.
//!
//! Residual risk: whoever has a copy of the database can compute k
//! and forge proofs -- the same as a leaked rdv token, but still no Bearer.
//! Backups are age-encrypted (see `backup.rs`).
//!
//! 用一次性证明代替账号令牌原文，在信令通道上证明“我属于某账号”。
//! 信令是明文的；以前直接带令牌，被截获一次就能免密连到该账号的所有设备。
//! 现在的证明只对一台目标设备有效，120 秒内有效且只能用一次；p2 还写明发起
//! 设备，由目标设备要求对方用该设备的私钥签名，单截获证明没有用。
//! 剩余风险：拿到数据库副本的人能算出 HMAC 密钥并伪造 p1 / p2 证明。

use crate::database::{token_hash, Database, User};
use hbb_common::{
    log,
    sodiumoxide::crypto::{auth::hmacsha256, hash::sha256},
};

/// Prefix that marks a one-time signalling proof (vs. a raw token).
pub const PREFIX: &str = "p1:";
/// Prefix of a proof that also names the requesting device.
pub const PREFIX2: &str = "p2:";
/// Target name used by proofs for ListPeers.
pub const LIST_TARGET: &str = "*list";
/// Accepted clock skew either side; the replay cache remembers twice this.
pub const MAX_SKEW_SECS: i64 = 120;

/// A parsed signalling proof: key id, timestamp, nonce and MAC.
#[derive(Debug, PartialEq, Eq)]
pub struct Proof {
    pub kid: String,
    pub ts: i64,
    pub nonce: String,
    pub mac: String,
    /// p2: the requesting device's ID, covered by the mac.
    pub from: Option<String>,
}

/// Whether `s` is a signalling proof of either version (it may still be wrong).
pub fn is_proof(s: &str) -> bool {
    s.starts_with(PREFIX) || s.starts_with(PREFIX2)
}

/// A device ID as a p2 proof may name it: 1-64 ASCII letters, digits, `-`
/// or `_`.
pub(crate) fn valid_device_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Exactly `len` lowercase hex digits.
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `Some` when `s` has the p1 or p2 shape (it may still be wrong).
pub fn parse(s: &str) -> Option<Proof> {
    let (rest, v2) = match s.strip_prefix(PREFIX) {
        Some(r) => (r, false),
        None => (s.strip_prefix(PREFIX2)?, true),
    };
    let mut it = rest.split(':');
    let (kid, ts, nonce) = (it.next()?, it.next()?, it.next()?);
    let from = if v2 {
        let f = it.next()?;
        if !valid_device_id(f) {
            return None;
        }
        Some(f.to_owned())
    } else {
        None
    };
    let mac = it.next()?;
    if it.next().is_some() || !is_hex(kid, 16) || !is_hex(nonce, 32) || !is_hex(mac, 64) {
        return None;
    }
    if ts.is_empty() || ts.len() > 12 || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Proof {
        kid: kid.to_owned(),
        ts: ts.parse().ok()?,
        nonce: nonce.to_owned(),
        mac: mac.to_owned(),
        from,
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex text to bytes; `None` on odd length or a non-hex digit.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// HMAC key from the stored token hash (hex).
fn key_from_hash(h_hex: &str) -> Option<hmacsha256::Key> {
    let h = unhex(h_hex)?;
    let mut m = b"QRD1K".to_vec();
    m.extend_from_slice(&h);
    Some(hmacsha256::Key(sha256::hash(&m).0))
}

/// The bytes a proof's HMAC covers: `QRD1P` (p1) or `QRD2P` with the
/// requester's ID (p2), then target, timestamp and nonce, newline-separated.
fn mac_input(from: Option<&str>, target: &str, ts: i64, nonce: &str) -> Vec<u8> {
    match from {
        None => format!("QRD1P\n{target}\n{ts}\n{nonce}").into_bytes(),
        Some(f) => format!("QRD2P\n{f}\n{target}\n{ts}\n{nonce}").into_bytes(),
    }
}

/// The mac a holder of the token with stored hash `h_hex` would send.
pub fn mac_for(h_hex: &str, target: &str, ts: i64, nonce: &str) -> Option<String> {
    mac_for_from(h_hex, None, target, ts, nonce)
}

/// [`mac_for`] with an optional requester ID (p2 when `from` is given).
fn mac_for_from(
    h_hex: &str,
    from: Option<&str>,
    target: &str,
    ts: i64,
    nonce: &str,
) -> Option<String> {
    let k = key_from_hash(h_hex)?;
    Some(hex(&hmacsha256::authenticate(
        &mac_input(from, target, ts, nonce),
        &k,
    )
    .0))
}

/// A p2 proof from the raw token (client side; tests and the shared vector).
pub fn make2(rdv_token: &str, from: &str, target: &str, ts: i64, nonce: &str) -> String {
    let h = token_hash(rdv_token);
    let mac = mac_for_from(&h, Some(from), target, ts, nonce).unwrap_or_default();
    format!("{PREFIX2}{}:{ts}:{nonce}:{from}:{mac}", &h[..16])
}

/// Builds a proof from the raw token (the client side; here for tests and the
/// shared test vector).
pub fn make(rdv_token: &str, target: &str, ts: i64, nonce: &str) -> String {
    let h = token_hash(rdv_token);
    let mac = mac_for(&h, target, ts, nonce).unwrap_or_default();
    format!("{PREFIX}{}:{ts}:{nonce}:{mac}", &h[..16])
}

/// Constant-time check of `p.mac` against the row with stored hash `h_hex`.
///
/// 用固定时间比较，不让攻击者靠响应时间逐字节猜 MAC。
fn mac_ok(h_hex: &str, target: &str, p: &Proof) -> bool {
    let (Some(k), Some(given)) = (key_from_hash(h_hex), unhex(&p.mac)) else {
        return false;
    };
    let Some(tag) = hmacsha256::Tag::from_slice(&given) else {
        return false;
    };
    hmacsha256::verify(
        &tag,
        &mac_input(p.from.as_deref(), target, p.ts, &p.nonce),
        &k,
    )
}

/// Why a proof was refused (logged, never sent to the client).
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    Stale,
    Replayed,
    Unknown,
}

/// Checks the time window and the mac against the candidate rows (normally
/// one: rows whose hash starts with `kid`). The replay cache is consulted only
/// after the mac checks out, so garbage cannot fill it.
///
/// 校验时间窗口和 MAC。只有 MAC 正确才查重放缓存，垃圾请求占不满缓存。
pub fn verify(
    p: &Proof,
    target: &str,
    now: i64,
    candidates: &[(String, User)],
    first_use: impl FnOnce(&str) -> bool,
) -> Result<User, Refused> {
    if (now - p.ts).abs() > MAX_SKEW_SECS {
        return Err(Refused::Stale);
    }
    let Some((_, user)) = candidates.iter().find(|(h, _)| mac_ok(h, target, p)) else {
        return Err(Refused::Unknown);
    };
    if !first_use(&format!("p1:{}:{}", p.kid, p.nonce)) {
        return Err(Refused::Replayed);
    }
    Ok(user.clone())
}

/// Refused proofs are logged at most once a minute, with how many were
/// refused since: a stream of forged proofs must not fill the log.
fn warn_refused(what: &str) {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static LAST: Mutex<Option<(Instant, u64)>> = Mutex::new(None);
    let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
    match &mut *g {
        Some((at, n)) if at.elapsed() < Duration::from_secs(60) => *n += 1,
        slot => {
            let more = slot.map(|(_, n)| n).unwrap_or(0);
            if more > 0 {
                log::warn!("signalling: {what} (and {more} more refused in the last minute)");
            } else {
                log::warn!("signalling: {what}");
            }
            *slot = Some((Instant::now(), 0));
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The account behind a signalling credential: a p1 proof for `target`, or
/// (while `QRD_RDV_RAW` allows it) a raw token of the signalling kinds.
/// `Err` only when the database could not answer, so callers can tell "no
/// account" from "could not check" (ListPeers answers empty on the latter).
///
/// 查出信令凭证对应的账号。只有数据库答不上来才返回 `Err`，
/// 调用者因此能区分“没有这个账号”和“没法核对”。
pub async fn signalling_lookup(
    db: &Database,
    credential: &str,
    target: &str,
) -> Result<Option<User>, ()> {
    if credential.is_empty() {
        return Ok(None);
    }
    if is_proof(credential) {
        let Some(p) = parse(credential) else {
            warn_refused("malformed proof");
            return Ok(None);
        };
        let rows = db.rdv_rows_by_kid(&p.kid).await.map_err(|e| {
            log::warn!("signalling: proof lookup failed: {e}");
        })?;
        return Ok(
            match verify(&p, target, now_secs(), &rows, |k| {
                // Only after the mac checked out, so forged proofs cannot
                // spend a credential's budget; over it counts as a replay.
                let fresh = crate::ratelimit::RDV_PROOFS_PER_KID.allow(&p.kid)
                    && crate::ratelimit::RDV_PROOFS.first_use(k);
                if fresh {
                    crate::cluster::note_nonce(crate::cluster::NonceKind::Proof, k);
                }
                fresh
            }) {
                Ok(u) => Some(u),
                Err(r) => {
                    warn_refused(&format!("proof refused ({r:?}) for target {target}"));
                    None
                }
            },
        );
    }
    if !crate::switches::rdv_raw() {
        return Ok(None);
    }
    db.user_by_token(credential, crate::switches::signalling_kinds())
        .await
        .map_err(|e| {
            log::warn!("signalling: token lookup failed: {e}");
        })
}

/// `signalling_lookup` where a database error counts as "no account": a
/// password prompt, never a wrong grant.
///
/// 数据库出错时按“没有账号”处理：最多多要一次密码，绝不误放行。
pub async fn signalling_user(db: &Database, credential: &str, target: &str) -> Option<User> {
    signalling_lookup(db, credential, target)
        .await
        .ok()
        .flatten()
}

/// Rate-limit key for a signalling credential: proofs are unique per request,
/// so they are counted by the token they stand for.
pub fn credential_key(credential: &str) -> String {
    match parse(credential) {
        Some(p) => format!("p1:{}", p.kid),
        None => credential.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shared with the client (src/hbbs_http/qrd_auth.rs): both sides must
    /// produce exactly this string.
    pub const VECTOR_TOKEN: &str = "qrd-test-rdv-token-0123456789abcdef";
    pub const VECTOR_TARGET: &str = "123456789";
    pub const VECTOR_TS: i64 = 1_800_000_000;
    pub const VECTOR_NONCE: &str = "000102030405060708090a0b0c0d0e0f";
    pub const VECTOR: &str = "p1:d086ca02902800b8:1800000000:000102030405060708090a0b0c0d0e0f:b84cb5a99001acbb37f50a52c533460bed1cfea5423d7c283ef7ba733d7ac3c4";

    fn refused(r: Result<User, Refused>) -> Refused {
        match r {
            Err(e) => e,
            Ok(u) => panic!("accepted for {}", u.name),
        }
    }

    fn user(name: &str) -> User {
        User {
            name: name.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn shape() {
        let s = make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE);
        let p = parse(&s).unwrap();
        assert_eq!(p.kid.len(), 16);
        assert_eq!(&token_hash(VECTOR_TOKEN)[..16], p.kid);
        assert!(parse("p1:zz").is_none());
        assert!(parse(&format!("{s}:extra")).is_none());
        assert!(parse(&s.replace("p1:", "p2:")).is_none());
        assert!(
            parse(&s.to_uppercase().replacen("P1:", "p1:", 1)).is_none(),
            "hex must be lower case"
        );
        // Computed independently (Python hashlib/hmac) from the spec above; the
        // client test asserts the same string.
        assert_eq!(s, VECTOR);
        println!("vector: {s}");
    }

    /// p2 vector, computed independently (Python hashlib/hmac); the client
    /// test (qrd_auth.rs) asserts the same string.
    pub const VECTOR2: &str = "p2:d086ca02902800b8:1800000000:000102030405060708090a0b0c0d0e0f:987654321:43fb2a0aa751424e6f0c534866b499ec23196216087aafbf580e75799fdaa463";

    #[test]
    fn shape_p2() {
        let s = make2(
            VECTOR_TOKEN,
            "987654321",
            VECTOR_TARGET,
            VECTOR_TS,
            VECTOR_NONCE,
        );
        assert_eq!(s, VECTOR2);
        let p = parse(&s).unwrap();
        assert_eq!(p.from.as_deref(), Some("987654321"));
        assert!(is_proof(&s));
        // Device id rules: no ':' (it would shift the fields), 1-64 chars of
        // [A-Za-z0-9_-].
        assert!(parse(&s.replace(":987654321:", "::")).is_none());
        assert!(parse(&s.replace(":987654321:", ":a.b:")).is_none());
        assert!(parse(&s.replace(":987654321:", &format!(":{}:", "x".repeat(65)))).is_none());
        assert!(parse(&s.replace(":987654321:", ":my-pc_1:")).is_some());
        // The mac covers `from`: verification against the wrong id fails.
        let h = token_hash(VECTOR_TOKEN);
        let rows = vec![(h, user("alice"))];
        assert!(verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, |_| true).is_ok());
        let forged = parse(&s.replace(":987654321:", ":987654322:")).unwrap();
        assert_eq!(
            refused(verify(&forged, VECTOR_TARGET, VECTOR_TS, &rows, |_| true)),
            Refused::Unknown
        );
        // A p1 mac relabelled as p2 does not verify either.
        let p1 = parse(&make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE)).unwrap();
        let relabelled = Proof {
            from: Some("987654321".into()),
            ..p1
        };
        assert_eq!(
            refused(verify(&relabelled, VECTOR_TARGET, VECTOR_TS, &rows, |_| {
                true
            })),
            Refused::Unknown
        );
        // Rate limits count the token, whatever the version.
        assert_eq!(credential_key(&s), credential_key(VECTOR));
    }

    #[test]
    fn verification_rules() {
        let h = token_hash(VECTOR_TOKEN);
        let rows = vec![(h.clone(), user("alice"))];
        let s = make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE);
        let p = parse(&s).unwrap();
        let fresh = |_: &str| true;
        assert_eq!(
            verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, fresh)
                .unwrap()
                .name,
            "alice"
        );
        // Window edges.
        assert!(verify(&p, VECTOR_TARGET, VECTOR_TS + 120, &rows, fresh).is_ok());
        assert_eq!(
            refused(verify(&p, VECTOR_TARGET, VECTOR_TS + 121, &rows, fresh)),
            Refused::Stale
        );
        assert_eq!(
            refused(verify(&p, VECTOR_TARGET, VECTOR_TS - 121, &rows, fresh)),
            Refused::Stale
        );
        // Another target, another token, a tampered mac.
        assert_eq!(
            refused(verify(&p, "987654321", VECTOR_TS, &rows, fresh)),
            Refused::Unknown
        );
        assert_eq!(
            refused(verify(&p, LIST_TARGET, VECTOR_TS, &rows, fresh)),
            Refused::Unknown
        );
        let other = vec![(token_hash("another"), user("bob"))];
        assert_eq!(
            refused(verify(&p, VECTOR_TARGET, VECTOR_TS, &other, fresh)),
            Refused::Unknown
        );
        let mut bad = parse(&s).unwrap();
        bad.mac
            .replace_range(0..1, if bad.mac.starts_with('0') { "1" } else { "0" });
        assert_eq!(
            refused(verify(&bad, VECTOR_TARGET, VECTOR_TS, &rows, fresh)),
            Refused::Unknown
        );
        // Replay: the cache is asked only after the mac is right.
        let cache = crate::ratelimit::ReplayCache::default();
        assert!(verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, |k| cache.first_use(k)).is_ok());
        assert_eq!(
            refused(verify(&p, VECTOR_TARGET, VECTOR_TS, &rows, |k| cache.first_use(k))),
            Refused::Replayed
        );
        let mut asked = false;
        let _ = verify(&bad, VECTOR_TARGET, VECTOR_TS, &rows, |_| {
            asked = true;
            true
        });
        assert!(!asked, "a wrong mac must not reach the replay cache");
    }

    #[test]
    fn rate_limit_key_is_per_token() {
        let a = make(VECTOR_TOKEN, VECTOR_TARGET, VECTOR_TS, VECTOR_NONCE);
        let b = make(
            VECTOR_TOKEN,
            "999",
            VECTOR_TS + 1,
            "ffffffffffffffffffffffffffffffff",
        );
        assert_eq!(credential_key(&a), credential_key(&b));
        assert_eq!(credential_key("raw-token"), "raw-token");
    }
}
