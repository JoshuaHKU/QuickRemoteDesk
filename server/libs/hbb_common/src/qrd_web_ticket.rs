//! QRDesk (doc 63 §3.6): the one-time ticket of a browser session, and the page's signature.
//!
//! A browser has no registered device key, so it cannot use the same-account proof
//! (`qrd_grant`). Instead the ID server signs a ticket that says who connects to which device
//! with which throw-away page key, and the page signs the login with that key. The target
//! checks both. A ticket alone is worth nothing to whoever copies it: the login signature
//! also covers the target's challenge and the fingerprint T of this very handshake.
//!
//! ```text
//! wire  = 0x01 || length of body (u16 BE) || body || ed25519 by the server key (64)
//! body  = "QRDB1\n" target "\n" session "\n" b64(account) "\n" b64(page key) "\n"
//!         b64(nonce) "\n" browser IP "\n" expiry (unix seconds)
//! login = ed25519 by the page key over
//!         "QRDB1L\n" target "\n" challenge "\n" hex(T) "\n" b64(nonce)
//! ```
//!
//! There is exactly one accepted spelling of every ticket: base64 is the standard alphabet with
//! padding, numbers and addresses are in their shortest form, lines end in 0x0A and the last one
//! has none. What the caller still has to do: be sure the feature is switched on, use each
//! ticket once (below), and close the connection on any error. Falling back to another way of
//! logging in would undo all of this.
//!
//! Using a ticket once is the caller's work, because it needs a table of used nonces. At login,
//! under one lock held from the first step to the last:
//!
//! 1. refuse if `now > ticket.remember_until()`: a prompt or a slow page may have kept the
//!    connection waiting since [`verify_ticket`], and the nonce may be forgotten by now;
//! 2. check the page's signature with [`verify_login`];
//! 3. insert the nonce with `until = ticket.remember_until()`, and refuse if it is already there.
//!
//! Checking and inserting in two separate locks would let two connections use one ticket.
//! Inserting before step 2 would let whoever copied the ticket use it up. Only entries with
//! `until < now` may be dropped: never drop others to make room, refuse the login instead.
//!
//! This file and `testdata/qrd_web_ticket.json` are kept identical in the client's and the
//! server's copy of hbb_common; a test compares them.
//!
//! 浏览器会话的一次性票据与页面签名（文档 63 §3.6）。
//!
//! 浏览器没有登记过的设备密钥，用不了同账号证明（`qrd_grant`）。所以由 ID 服务器签一张票据，
//! 写明谁、用哪把临时页面公钥、连哪台设备，再由页面用这把密钥给登录签名，被控端两样都核对。
//! 只抄到票据没有用：登录签名还包含被控端的挑战和这一次握手的指纹 T。格式见上。
//!
//! 每张票据只有一种合法写法：base64 用标准字母表并带填充，数字和地址用最短写法，行尾是 0x0A，
//! 最后一行没有行尾。调用者还要做到：确认开关已打开；每张票据只用一次（见下）；出现任何错误都
//! 断开。改走别的登录方式等于让这些全部失效。
//!
//! “只用一次”要有一张已用 nonce 表，由调用者负责。登录时在同一把锁内依次完成，中途不放锁：
//!
//! 1. `now > ticket.remember_until()` 就拒绝：[`verify_ticket`] 之后可能因弹窗或网页太慢等了很久，
//!    这时 nonce 可能已被清掉；
//! 2. 用 [`verify_login`] 核对页面签名；
//! 3. 插入 nonce，`until = ticket.remember_until()`；已经存在就拒绝。
//!
//! 核对和插入分两次加锁，两条连接就能共用一张票据；在第 2 步之前插入，抄到票据的人就能抢先把它
//! 作废。只能清理 `until < now` 的记录；不得为腾地方清掉别的记录，宁可拒绝登录。
//!
//! 本文件和 `testdata/qrd_web_ticket.json` 在客户端与服务端两份 hbb_common 中必须一致，有测试比对。

use crate::base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sodiumoxide::crypto::sign;
use std::{convert::TryInto, net::IpAddr};

/// First line of a ticket. The server key also signs device keys, grants, certificates and
/// cluster requests, so no text it signs may be taken for another.
///
/// 票据的首行。服务器密钥还签设备公钥、同账号授权、证书和集群请求，首行不同才不会互相冒充。
pub const DOMAIN: &str = "QRDB1";
/// First line of what the page signs.
pub const LOGIN_DOMAIN: &str = "QRDB1L";
pub const VERSION: u8 = 1;
/// Life of a ticket from the moment it is issued.
pub const TTL_SECS: i64 = 120;
/// How far the target's clock may be from the server's, either way (as in `qrd_grant`).
pub const MAX_SKEW_SECS: i64 = 300;
pub const NONCE_LEN: usize = 16;
/// Longest accepted body. The longest valid one is about 620 bytes.
pub const MAX_BODY: usize = 1024;
/// Longest accepted wire form.
pub const MAX_LEN: usize = HEAD + MAX_BODY + sign::SIGNATUREBYTES;
/// Longest session name.
const MAX_SESSION: usize = 64;
/// Longest device ID in bytes, as in the server's `registrable_id`. A client's own IDs stay
/// within it: digits, or up to 16 characters of which the first is ASCII (61 bytes).
///
/// 设备编号的最大字节数，与服务端 `registrable_id` 相同。客户端能取的编号都不会超过：纯数字，或最多
/// 16 个字符且首字符是 ASCII（61 字节）。
const MAX_TARGET: usize = 64;
/// Account names are at most 64 characters, so 256 bytes.
const MAX_ACCOUNT: usize = 256;
const MAX_CHALLENGE: usize = 128;
const HEAD: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebTicket {
    /// The device this ticket is for.
    pub target: String,
    /// A random name for the browser session (not its cookie). The target uses `web:<session>`
    /// as the controller's ID, whatever the page claims to be.
    ///
    /// 会话代号，随机生成，不是登录 Cookie。被控端以 `web:<session>` 作为控制端编号，不采信网页
    /// 自报的编号。
    pub session: String,
    pub account: String,
    pub page_pk: [u8; 32],
    pub nonce: [u8; NONCE_LEN],
    /// The browser's address as the server saw it, for the target's IP lists and audit.
    pub ip: IpAddr,
    /// Unix seconds.
    pub exp: i64,
}

/// A session name, which the server makes: ASCII letters, digits, `-` and `_`, 1 to 64 of them.
fn is_session(s: &str) -> bool {
    (1..=MAX_SESSION).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A device ID, 1 to 64 bytes. Wider than the server's rule for new IDs on purpose: IDs may
/// hold Unicode letters, and the server keeps devices whose older ID breaks that rule. Only
/// what could end a line or hide in one is refused: control characters (C0, DEL, C1) and the
/// Unicode line and paragraph separators.
///
/// 设备编号，1 到 64 字节。有意比服务端对新编号的规则宽：编号可以含 Unicode 字母，服务端也保留
/// 不合新规则的旧编号。只拒绝能断行或藏在行里的字符：控制字符（C0、DEL、C1）和 Unicode 的行、段
/// 分隔符。
fn is_target(s: &str) -> bool {
    (1..=MAX_TARGET).contains(&s.len())
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

impl WebTicket {
    /// The rules every ticket obeys, applied when signing and again when reading.
    ///
    /// 每张票据都要满足的规则，签发时查一次，读取时再查一次。
    fn check(&self) -> Result<(), &'static str> {
        if !is_target(&self.target) {
            return Err("web ticket: bad device ID");
        }
        if !is_session(&self.session) {
            return Err("web ticket: bad session name");
        }
        if self.account.is_empty()
            || self.account.len() > MAX_ACCOUNT
            || self.account.chars().any(char::is_control)
        {
            return Err("web ticket: bad account name");
        }
        // An IPv4 address written as IPv6 would slip past the target's IPv4 lists.
        // 写成 IPv6 的 IPv4 地址会绕过被控端的 IPv4 名单。
        if self.ip.to_canonical() != self.ip {
            return Err("web ticket: bad address");
        }
        if self.exp <= 0 {
            return Err("web ticket: bad expiry");
        }
        Ok(())
    }

    /// The signed text.
    pub fn body(&self) -> String {
        format!(
            "{DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.target,
            self.session,
            B64.encode(&self.account),
            B64.encode(self.page_pk),
            B64.encode(self.nonce),
            self.ip,
            self.exp
        )
    }

    /// Reads a body. Only the exact text [`body`](Self::body) makes is accepted, so a field
    /// cannot be spelled in two ways or hide an extra line.
    ///
    /// 解析正文。只接受与 [`body`](Self::body) 生成的逐字节相同的文本，字段不能有第二种写法，
    /// 也不能夹带多余的行。
    fn parse(body: &[u8]) -> Result<Self, &'static str> {
        const BAD: &str = "web ticket: malformed";
        let text = std::str::from_utf8(body).map_err(|_| BAD)?;
        let lines: Vec<&str> = text.split('\n').collect();
        let [domain, target, session, account, page_pk, nonce, ip, exp] = lines[..] else {
            return Err(BAD);
        };
        if domain != DOMAIN {
            return Err("web ticket: not a web ticket");
        }
        let bytes = |s: &str| B64.decode(s).map_err(|_| BAD);
        let ticket = Self {
            target: target.to_owned(),
            session: session.to_owned(),
            account: String::from_utf8(bytes(account)?).map_err(|_| BAD)?,
            page_pk: bytes(page_pk)?.try_into().map_err(|_| BAD)?,
            nonce: bytes(nonce)?.try_into().map_err(|_| BAD)?,
            ip: ip.parse().map_err(|_| BAD)?,
            exp: exp.parse().map_err(|_| BAD)?,
        };
        ticket.check()?;
        if ticket.body() != text {
            return Err(BAD);
        }
        Ok(ticket)
    }

    /// Until when the target has to remember the nonce of a used ticket: after this the ticket
    /// is refused as expired anyway. See the top of this file for the steps and their order.
    ///
    /// 用过的 nonce 要记到什么时候：过了这一刻，票据本身也会因过期被拒。步骤和顺序见文件开头。
    pub fn remember_until(&self) -> i64 {
        self.exp.saturating_add(MAX_SKEW_SECS)
    }
}

/// Signs a ticket (server side). Refuses what [`verify_ticket`] would refuse to read.
///
/// 服务端签发票据。[`verify_ticket`] 读不了的内容不签。
pub fn sign_ticket(sk: &sign::SecretKey, ticket: &WebTicket) -> Result<Vec<u8>, &'static str> {
    ticket.check()?;
    let body = ticket.body();
    if body.len() > MAX_BODY {
        return Err("web ticket: too long");
    }
    let mut out = Vec::with_capacity(HEAD + body.len() + sign::SIGNATUREBYTES);
    out.push(VERSION);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body.as_bytes());
    out.extend_from_slice(&sign::sign_detached(body.as_bytes(), sk).to_bytes());
    Ok(out)
}

/// Checks a ticket (target side) before anything in it is used: size, the server's signature,
/// the text, that it is for `target`, and the time. `server_pk` is the raw 32-byte server key.
/// Success does not log anyone in; the page still has to prove its key with [`verify_login`].
///
/// 被控端核对票据，通过之前不使用其中任何内容：长度、服务器签名、正文写法、目标是本机、时间。
/// 通过并不等于登录成功，页面还要用 [`verify_login`] 证明持有密钥。
pub fn verify_ticket(
    server_pk: &[u8],
    wire: &[u8],
    target: &str,
    now: i64,
) -> Result<WebTicket, &'static str> {
    if wire.len() > MAX_LEN {
        return Err("web ticket: too long");
    }
    if wire.len() < HEAD + sign::SIGNATUREBYTES {
        return Err("web ticket: truncated");
    }
    if wire[0] != VERSION {
        return Err("web ticket: unknown version");
    }
    let (body, sig) = wire[HEAD..].split_at(wire.len() - HEAD - sign::SIGNATUREBYTES);
    if usize::from(u16::from_be_bytes([wire[1], wire[2]])) != body.len() {
        return Err("web ticket: wrong length");
    }
    let Some(pk) = sign::PublicKey::from_slice(server_pk) else {
        return Err("web ticket: no server key configured");
    };
    let sig = sign::Signature::from_bytes(sig).map_err(|_| "web ticket: bad signature")?;
    if !sign::verify_detached(&sig, body, &pk) {
        return Err("web ticket: bad signature");
    }
    let ticket = WebTicket::parse(body)?;
    if ticket.target != target {
        return Err("web ticket: for another device");
    }
    if now > ticket.exp.saturating_add(MAX_SKEW_SECS) {
        return Err("web ticket: expired");
    }
    if ticket.exp > now.saturating_add(TTL_SECS + MAX_SKEW_SECS) {
        return Err("web ticket: too far in the future");
    }
    Ok(ticket)
}

/// What the page signs. `transcript` is T, the fingerprint of the v2 handshake (doc 44): both
/// ends compute it and it differs for every connection.
///
/// 页面签名的内容。`transcript` 是 T，即加密 v2 握手的指纹（文档 44），两端各自算出，每条连接不同。
pub fn login_text(
    target: &str,
    challenge: &str,
    transcript: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> Result<String, &'static str> {
    // One line each, so that no two sets of values give the same text.
    // 每项各占一行，不同的取值才不会拼出相同的文本。
    if !is_target(target) {
        return Err("web login: bad device ID");
    }
    if challenge.is_empty()
        || challenge.len() > MAX_CHALLENGE
        || challenge.chars().any(char::is_control)
    {
        return Err("web login: bad challenge");
    }
    let t: String = transcript.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{LOGIN_DOMAIN}\n{target}\n{challenge}\n{t}\n{}",
        B64.encode(nonce)
    ))
}

/// The page's signature, `LoginRequest.qrd_web_sig`.
pub fn sign_login(
    page_sk: &sign::SecretKey,
    target: &str,
    challenge: &str,
    transcript: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, &'static str> {
    let text = login_text(target, challenge, transcript, nonce)?;
    Ok(sign::sign_detached(text.as_bytes(), page_sk)
        .to_bytes()
        .to_vec())
}

/// Checks the page's signature against a ticket that [`verify_ticket`] returned. `challenge`
/// and `transcript` must be the target's own values for this connection, never the peer's word.
///
/// 用 [`verify_ticket`] 返回的票据核对页面签名。`challenge` 和 `transcript` 必须是被控端自己在这条
/// 连接上的值，不能采信对方报来的。
pub fn verify_login(
    ticket: &WebTicket,
    challenge: &str,
    transcript: &[u8; 32],
    sig: &[u8],
) -> Result<(), &'static str> {
    let text = login_text(&ticket.target, challenge, transcript, &ticket.nonce)?;
    let sig = sign::Signature::from_bytes(sig).map_err(|_| "web login: bad signature")?;
    if !sign::verify_detached(&sig, text.as_bytes(), &sign::PublicKey(ticket.page_pk)) {
        return Err("web login: bad signature");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{protobuf::Message as _, rendezvous_proto as rdv};
    use serde_json::Value;

    const NOW: i64 = 1_800_000_000;
    const T: [u8; 32] = [7; 32];

    fn key(n: u8) -> (sign::PublicKey, sign::SecretKey) {
        sign::keypair_from_seed(&sign::Seed([n; 32]))
    }

    fn ticket() -> WebTicket {
        WebTicket {
            target: "222222222".into(),
            session: "s-1".into(),
            account: "tester".into(),
            page_pk: key(2).0 .0,
            nonce: [9; NONCE_LEN],
            ip: "192.0.2.1".parse().unwrap(),
            exp: NOW + TTL_SECS,
        }
    }

    /// Signs any text as a ticket, past the checks of `sign_ticket`.
    fn sign_raw(body: &[u8]) -> Vec<u8> {
        let mut w = vec![VERSION];
        w.extend_from_slice(&(body.len() as u16).to_be_bytes());
        w.extend_from_slice(body);
        w.extend_from_slice(&sign::sign_detached(body, &key(1).1).to_bytes());
        w
    }

    fn verify(wire: &[u8]) -> Result<WebTicket, &'static str> {
        verify_ticket(&key(1).0 .0, wire, "222222222", NOW)
    }

    #[test]
    fn ticket_round_trip_and_time_limits() {
        let t = ticket();
        let w = sign_ticket(&key(1).1, &t).unwrap();
        assert_eq!(verify(&w), Ok(t.clone()));
        let at = |now| verify_ticket(&key(1).0 .0, &w, "222222222", now);
        // now <= exp + 300 and exp <= now + 420 (doc 63 §3.6).
        assert!(at(t.exp + 300).is_ok());
        assert_eq!(at(t.exp + 301), Err("web ticket: expired"));
        assert!(at(t.exp - 420).is_ok());
        assert_eq!(at(t.exp - 421), Err("web ticket: too far in the future"));
        assert_eq!(t.remember_until(), t.exp + 300);
        // No overflow at the ends of the range.
        assert!(at(i64::MAX).is_err() && at(i64::MIN).is_err());
        let far = WebTicket { exp: i64::MAX, ..t };
        assert!(verify(&sign_ticket(&key(1).1, &far).unwrap()).is_err());
    }

    #[test]
    fn forged_ticket_is_refused() {
        // Signed by someone else, or no server key to check with.
        let w = sign_ticket(&key(3).1, &ticket()).unwrap();
        assert_eq!(verify(&w), Err("web ticket: bad signature"));
        let w = sign_ticket(&key(1).1, &ticket()).unwrap();
        assert!(verify_ticket(&[], &w, "222222222", NOW).is_err());
        assert!(verify_ticket(&[0; 32], &w, "222222222", NOW).is_err());
        // Any changed bit, wherever it is.
        for i in 0..w.len() * 8 {
            let mut bad = w.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert!(verify(&bad).is_err(), "bit {}", i);
        }
    }

    /// Changing one field of a real ticket needs a new signature.
    #[test]
    fn another_device_account_or_page_key_is_refused() {
        let w = sign_ticket(&key(1).1, &ticket()).unwrap();
        assert_eq!(
            verify_ticket(&key(1).0 .0, &w, "333333333", NOW),
            Err("web ticket: for another device")
        );
        let sig = &w[w.len() - sign::SIGNATUREBYTES..];
        let swaps: [fn(&mut WebTicket); 6] = [
            |t| t.target = "333333333".into(),
            |t| t.account = "someone".into(),
            |t| t.session = "s-2".into(),
            |t| t.page_pk = key(4).0 .0,
            |t| t.ip = "192.0.2.2".parse().unwrap(),
            |t| t.exp += 60,
        ];
        for (i, swap) in swaps.iter().enumerate() {
            let mut t = ticket();
            swap(&mut t);
            let target = t.target.clone();
            let mut bad = sign_ticket(&key(1).1, &t).unwrap();
            let n = bad.len() - sign::SIGNATUREBYTES;
            bad[n..].copy_from_slice(sig);
            assert_eq!(
                verify_ticket(&key(1).0 .0, &bad, &target, NOW),
                Err("web ticket: bad signature"),
                "swap {i}"
            );
        }
    }

    #[test]
    fn truncated_and_oversized_are_refused() {
        let w = sign_ticket(&key(1).1, &ticket()).unwrap();
        for n in 0..w.len() {
            assert!(verify(&w[..n]).is_err(), "{} bytes", n);
        }
        let mut long = w.clone();
        long.push(0);
        assert_eq!(verify(&long), Err("web ticket: wrong length"));
        assert_eq!(
            verify(&vec![VERSION; MAX_LEN + 1]),
            Err("web ticket: too long")
        );
        // Correctly signed, but longer than any ticket may be.
        assert_eq!(
            verify(&sign_raw(&[b'a'; MAX_BODY + 1])),
            Err("web ticket: too long")
        );
        // The longest valid ticket fits.
        let big = WebTicket {
            target: "2".repeat(MAX_TARGET),
            session: "s".repeat(MAX_SESSION),
            account: "\u{1F600}".repeat(MAX_ACCOUNT / 4),
            ip: "2001:db8:1111:2222:3333:4444:5555:6666".parse().unwrap(),
            exp: i64::MAX,
            ..ticket()
        };
        assert!(big.body().len() <= MAX_BODY);
        assert!(sign_ticket(&key(1).1, &big).is_ok());
    }

    /// Texts the server key did sign, but that are no ticket or are spelled differently.
    #[test]
    fn only_the_canonical_spelling_is_read() {
        let good = ticket().body();
        assert!(verify(&sign_raw(good.as_bytes())).is_ok());
        let pk = B64.encode(key(2).0 .0);
        for (from, to) in [
            ("QRDB1\n", "QRDB2\n"),
            ("QRDB1\n", "QRDB1L\n"),
            ("QRDB1\n", "QRDG1\n"),
            ("QRDB1\n", "QRDB1\r\n"),
            ("s-1", ""),
            ("s-1", "s 1"),
            ("s-1", "s-1\nx"),
            ("192.0.2.1", "::ffff:192.0.2.1"),
            ("192.0.2.1", "192.0.2.1:80"),
            ("192.0.2.1", "2001:DB8::1"),
            ("192.0.2.1", ""),
            ("1800000120", "+1800000120"),
            ("1800000120", "01800000120"),
            ("1800000120", "1800000120\n"),
            ("1800000120", "-1"),
            (pk.as_str(), pk.trim_end_matches('=')),
            (pk.as_str(), "AAAA"),
            // "tester" without its last character, and an account with a line break.
            ("dGVzdGVy", "dGVzdGV"),
            ("dGVzdGVy", "YQpi"),
        ] {
            assert!(good.contains(from), "{}", from);
            let bad = good.replacen(from, to, 1);
            assert!(
                verify(&sign_raw(bad.as_bytes())).is_err(),
                "{} -> {}",
                from,
                to
            );
        }
        assert!(verify(&sign_raw(b"")).is_err());
        assert!(verify(&sign_raw(&[0xff; 80])).is_err());
    }

    #[test]
    fn what_cannot_be_read_is_not_signed() {
        let bad: [fn(&mut WebTicket); 9] = [
            |t| t.target.clear(),
            |t| t.target = "2\n2".into(),
            |t| t.target = "2".repeat(MAX_TARGET + 1),
            |t| t.session = "a b".into(),
            |t| t.account.clear(),
            |t| t.account = "a\u{7}".into(),
            |t| t.account = "a".repeat(MAX_ACCOUNT + 1),
            |t| t.ip = "::ffff:192.0.2.1".parse().unwrap(),
            |t| t.exp = 0,
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut t = ticket();
            change(&mut t);
            assert!(sign_ticket(&key(1).1, &t).is_err(), "case {}", i);
        }
    }

    /// The same IDs pass, or do not, when signing a ticket, reading one and signing a login.
    #[test]
    fn device_ids_follow_one_rule() {
        let all = |id: &str| {
            let t = WebTicket {
                target: id.into(),
                ..ticket()
            };
            [
                sign_ticket(&key(1).1, &t).is_ok(),
                verify_ticket(&key(1).0 .0, &sign_raw(t.body().as_bytes()), id, NOW) == Ok(t),
                login_text(id, "abc123", &T, &[9; NONCE_LEN]).is_ok(),
            ]
        };
        let longest = format!("a{}", "\u{1F600}".repeat(15));
        for id in [
            "310000004",
            "a中文1234",
            "cafe\u{301}12",
            "ab\u{200d}cdef",
            // Shapes only an older server let in.
            "_old.id1",
            "old id 1",
            longest.as_str(),
        ] {
            assert_eq!(all(id), [true; 3], "{:?}", id);
        }
        for id in [
            "",
            "ab\ncdef",
            "abcdef\n",
            "ab\rcdef",
            "ab\tcdef",
            "ab\0cdef",
            "ab\u{7f}cdef",
            "ab\u{85}cdef",
            "ab\u{2028}cdef",
            "ab\u{2029}cdef",
            &"中".repeat(22),
        ] {
            assert_eq!(all(id), [false; 3], "{:?}", id);
        }
    }

    #[test]
    fn login_signature_is_bound_to_this_connection() {
        let t = ticket();
        let sig = sign_login(&key(2).1, &t.target, "abc123", &T, &t.nonce).unwrap();
        assert_eq!(verify_login(&t, "abc123", &T, &sig), Ok(()));
        // Another challenge or another handshake.
        assert!(verify_login(&t, "abc124", &T, &sig).is_err());
        assert!(verify_login(&t, "abc123", &[8; 32], &sig).is_err());
        // Another ticket: device, page key or nonce.
        let other: [fn(&mut WebTicket); 3] = [
            |t| t.target = "333333333".into(),
            |t| t.page_pk = key(4).0 .0,
            |t| t.nonce = [1; NONCE_LEN],
        ];
        for change in other {
            let mut o = ticket();
            change(&mut o);
            assert!(verify_login(&o, "abc123", &T, &sig).is_err());
        }
        // Signed with a key the ticket does not name.
        let wrong = sign_login(&key(4).1, &t.target, "abc123", &T, &t.nonce).unwrap();
        assert!(verify_login(&t, "abc123", &T, &wrong).is_err());
        // Missing, cut short, too long.
        for bad in [&sig[..0], &sig[..63], &[&sig[..], &[0]].concat()[..]] {
            assert!(verify_login(&t, "abc123", &T, bad).is_err());
        }
        // Values that would shift the lines of the signed text.
        for challenge in ["", "a\nb", &"a".repeat(MAX_CHALLENGE + 1)] {
            assert!(sign_login(&key(2).1, &t.target, challenge, &T, &t.nonce).is_err());
            assert!(verify_login(&t, challenge, &T, &sig).is_err());
        }
    }

    /// One key must not vouch for the other kind of text, even if both were the same key.
    #[test]
    fn ticket_and_login_signatures_do_not_mix() {
        let (pk, sk) = key(1);
        let t = WebTicket {
            page_pk: pk.0,
            ..ticket()
        };
        let w = sign_ticket(&sk, &t).unwrap();
        let ticket_sig = &w[w.len() - sign::SIGNATUREBYTES..];
        assert!(verify_login(&t, "abc123", &T, ticket_sig).is_err());
        let text = login_text(&t.target, "abc123", &T, &t.nonce).unwrap();
        assert!(verify(&sign_raw(text.as_bytes())).is_err());
    }

    fn hex(v: &Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        hex(v).try_into().unwrap()
    }

    /// The fixed data, made by another implementation (tools/gen-web-ticket-vectors.py) and
    /// shared with the web core.
    #[test]
    fn fixed_vectors() {
        let v: Value =
            serde_json::from_str(include_str!("../testdata/qrd_web_ticket.json")).unwrap();
        let (spk, ssk) = sign::keypair_from_seed(&sign::Seed(arr(&v["server_seed"])));
        assert_eq!(spk.0[..], hex(&v["server_pk"])[..]);
        let accept = v["accept"].as_array().unwrap();
        assert_eq!(accept.len(), 4);
        for c in accept {
            let s = |k: &str| c[k].as_str().unwrap().to_owned();
            let (page_pk, page_sk) = sign::keypair_from_seed(&sign::Seed(arr(&c["page_seed"])));
            let t = WebTicket {
                target: s("target"),
                session: s("session"),
                account: s("account"),
                page_pk: page_pk.0,
                nonce: arr(&c["nonce"]),
                ip: s("ip").parse().unwrap(),
                exp: c["exp"].as_i64().unwrap(),
            };
            let wire = hex(&c["ticket"]);
            assert_eq!(t.page_pk, arr::<32>(&c["page_pk"]));
            assert_eq!(t.body(), s("body"));
            assert_eq!(sign_ticket(&ssk, &t).unwrap(), wire);
            let now = c["now"].as_i64().unwrap();
            assert_eq!(verify_ticket(&spk.0, &wire, &t.target, now), Ok(t.clone()));
            let (challenge, tr) = (s("challenge"), arr(&c["transcript"]));
            assert_eq!(
                login_text(&t.target, &challenge, &tr, &t.nonce).unwrap(),
                s("login_text")
            );
            let sig = hex(&c["login_sig"]);
            assert_eq!(
                sign_login(&page_sk, &t.target, &challenge, &tr, &t.nonce).unwrap(),
                sig
            );
            assert_eq!(verify_login(&t, &challenge, &tr, &sig), Ok(()));
        }
        let reject = v["reject"].as_array().unwrap();
        assert!(reject.len() >= 10);
        for c in reject {
            let r = verify_ticket(
                &spk.0,
                &hex(&c["ticket"]),
                c["target"].as_str().unwrap(),
                c["now"].as_i64().unwrap(),
            );
            assert_eq!(r.err(), c["error"].as_str(), "{}", c["name"]);
        }
        // Signatures that do not belong to the first ticket and connection.
        let c = &accept[0];
        let t = verify_ticket(
            &spk.0,
            &hex(&c["ticket"]),
            c["target"].as_str().unwrap(),
            c["now"].as_i64().unwrap(),
        )
        .unwrap();
        let reject = v["reject_login"].as_array().unwrap();
        assert!(reject.len() >= 4);
        for r in reject {
            assert!(
                verify_login(
                    &t,
                    c["challenge"].as_str().unwrap(),
                    &arr(&c["transcript"]),
                    &hex(&r["login_sig"])
                )
                .is_err(),
                "{}",
                r["name"]
            );
        }
    }

    /// In the full repository, this file, its data and rendezvous.proto are the same on both
    /// sides. The build host has only the server's half; there is nothing to compare there.
    #[test]
    fn client_and_server_copies_are_identical() {
        let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo = here.join("../../..");
        if !repo.join(".git").exists() {
            return;
        }
        for file in [
            "src/qrd_web_ticket.rs",
            "testdata/qrd_web_ticket.json",
            "protos/rendezvous.proto",
        ] {
            let mine = std::fs::read(here.join(file)).unwrap();
            for side in ["client", "server"] {
                let other = repo.join(side).join("libs/hbb_common").join(file);
                assert!(
                    std::fs::read(&other).unwrap() == mine,
                    "{:?} differs",
                    other
                );
            }
        }
    }

    /// `PunchHole` as a version without the ticket reads and writes it: the new field does not
    /// disturb the others, and its absence reads as empty.
    #[test]
    fn punch_hole_is_compatible_with_older_versions() {
        use crate::protobuf::reflect::{FileDescriptor, ReflectValueBox};
        let mut file = rdv::file_descriptor().proto().clone();
        let m = file
            .message_type
            .iter_mut()
            .find(|m| m.name() == "PunchHole")
            .unwrap();
        let n = m.field.len();
        m.field.retain(|f| f.name() != "qrd_web_ticket");
        assert_eq!(m.field.len(), n - 1);
        let old = FileDescriptor::new_dynamic(file, &[])
            .unwrap()
            .message_by_package_relative_name("PunchHole")
            .unwrap();

        let mut ph = rdv::PunchHole {
            relay_server: "relay.example:21117".into(),
            force_relay: true,
            qrd_relay_alts: vec!["alt.example".into()],
            ..Default::default()
        };
        let before = ph.write_to_bytes().unwrap();
        // Old to new, and the bytes without the field are what they always were.
        let from_old = old
            .parse_from_bytes(&before)
            .unwrap()
            .write_to_bytes_dyn()
            .unwrap();
        assert_eq!(from_old, before);
        let read = rdv::PunchHole::parse_from_bytes(&from_old).unwrap();
        assert_eq!(read, ph);
        assert!(read.qrd_web_ticket.is_empty());
        // New to old.
        ph.qrd_web_ticket = sign_ticket(&key(1).1, &ticket()).unwrap().into();
        let seen = old.parse_from_bytes(&ph.write_to_bytes().unwrap()).unwrap();
        let get = |name: &str| {
            old.field_by_name(name)
                .unwrap()
                .get_singular_field_or_default(&*seen)
                .to_box()
        };
        assert_eq!(
            get("relay_server"),
            ReflectValueBox::String("relay.example:21117".into())
        );
        assert_eq!(get("force_relay"), ReflectValueBox::Bool(true));
        assert!(old.field_by_name("qrd_web_ticket").is_none());
    }
}
