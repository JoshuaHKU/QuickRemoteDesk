//! Session encryption v2 (doc 44; doc 63 §3.3, §3.6) in pure Rust, for the browser.
//!
//! The same algorithms as `hbb_common::tcp::Encrypt`, whose C library does not build for the
//! browser. `web/native` checks the two against each other. No I/O, and randomness comes from the
//! caller. Whatever is not v2 is an error: there is no code here that could fall back to v1 or to
//! plain text, so nobody on the way can talk the page into it.
//!
//! 浏览器用的会话加密 v2，纯 Rust 实现。算法与 `hbb_common::tcp::Encrypt` 相同（那边用的 C 库编不进
//! 浏览器），由 `web/native` 互相核对。不做 I/O，随机数由外部传入。只要不是 v2 就报错：这里没有
//! 退回旧加密或明文的代码，中间人无法诱使网页退回。

#[cfg(any(test, feature = "vectors"))]
pub mod vectors;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use blake2::digest::{consts::U32, FixedOutput, KeyInit as _, Mac, Update};
use blake2::{Blake2b, Blake2bMac};
use crypto_secretbox::{aead::Aead, XSalsa20Poly1305};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qrd_proto::{
    message::{IdPk, PublicKey},
    protobuf::Message as _,
};
use rand_core::CryptoRngCore;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// The only version spoken here.
pub const VERSION: u32 = 2;
/// Added to every frame.
pub const OVERHEAD: usize = 16;

/// Every one of them is final: the caller ends the connection and must not go on in another way.
///
/// 每一种都是终局：调用者必须断开，不能换别的办法继续。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not signed by the key that should have signed it.
    Signature,
    /// Signed, but for another device.
    WrongId,
    Malformed,
    /// The device does not offer v2.
    OldVersion,
    /// A frame was changed, repeated, lost or moved.
    Decrypt,
}

/// BLAKE2b-256 over `parts`, keyed or not (libsodium `generichash` with 32 bytes of output).
fn hash(key: Option<&[u8; 32]>, parts: &[&[u8]]) -> [u8; 32] {
    match key {
        None => {
            let mut h = <Blake2b<U32> as Default>::default();
            parts.iter().for_each(|p| Update::update(&mut h, p));
            h.finalize_fixed().into()
        }
        Some(k) => {
            // A 32-byte key always fits.
            let mut h = <Blake2bMac<U32> as blake2::digest::KeyInit>::new_from_slice(k)
                .expect("key length");
            parts.iter().for_each(|p| Mac::update(&mut h, p));
            h.finalize_fixed().into()
        }
    }
}

/// One end of an encrypted session. Each direction has its own key, and the nonce is a counter
/// that goes up before use, so a frame that was repeated, dropped, moved or sent back does not
/// open.
///
/// 会话的一端。两个方向各有密钥，随机数是先加后用的计数，所以重放、丢失、调换顺序或原样发回的帧都
/// 解不开。
pub struct Session {
    tx: XSalsa20Poly1305,
    rx: XSalsa20Poly1305,
    sent: u64,
    received: u64,
    failed: bool,
    transcript: [u8; 32],
}

/// The counter in the first 8 bytes, little-endian. Never the same twice under one key: [`Session`]
/// raises it before every use, and each direction has its own key.
///
/// 计数放在前 8 字节，小端。同一把密钥下绝不重复：[`Session`] 每次使用前先加一，两个方向各有密钥。
fn nonce(n: u64) -> crypto_secretbox::Nonce {
    let mut b = [0u8; 24];
    b[..8].copy_from_slice(&n.to_le_bytes());
    b.into()
}

impl Session {
    /// Both directions' keys from the session key and everything both ends saw of the handshake.
    ///
    /// 由会话密钥和两端看到的全部握手内容派生两个方向的密钥。
    pub fn new(k: &[u8; 32], transcript: &[&[u8]], controller: bool) -> Self {
        let t = hash(None, transcript);
        let c2s = Zeroizing::new(hash(Some(k), &[b"qrd-enc-2 c2s", &t]));
        let s2c = Zeroizing::new(hash(Some(k), &[b"qrd-enc-2 s2c", &t]));
        let (tx, rx) = if controller { (c2s, s2c) } else { (s2c, c2s) };
        Self {
            tx: XSalsa20Poly1305::new((&*tx).into()),
            rx: XSalsa20Poly1305::new((&*rx).into()),
            sent: 0,
            received: 0,
            failed: false,
            transcript: t,
        }
    }

    /// T, the fingerprint of this handshake; the page signs it (doc 63 §3.6).
    pub fn transcript(&self) -> &[u8; 32] {
        &self.transcript
    }

    /// Encrypts the next frame. Frames must be sent in the order they were sealed.
    ///
    /// 加密下一帧；必须按加密的顺序发送。
    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        self.sent += 1;
        self.tx
            .encrypt(&nonce(self.sent), plain)
            .expect("sealing in memory")
    }

    /// `Ok(None)` is an empty frame: keep-alive, not counted. After one frame that does not open,
    /// all later ones are refused too; the caller has to close the connection.
    ///
    /// `Ok(None)` 是保活用的空帧，不计数。有一帧解不开，此后全部拒绝，调用者必须断开连接。
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if self.failed {
            return Err(Error::Decrypt);
        }
        if frame.is_empty() {
            return Ok(None);
        }
        self.received += 1;
        self.rx
            .decrypt(&nonce(self.received), frame)
            .map(Some)
            .map_err(|_| {
                self.failed = true;
                Error::Decrypt
            })
    }
}

/// Splits libsodium's combined form (signature, then message) and checks it. `verify_strict`
/// also refuses weak public keys, as libsodium does.
///
/// 拆开 libsodium 的“签名 + 正文”并验签。`verify_strict` 与 libsodium 一样拒绝弱公钥。
pub fn verify_combined<'a>(signed: &'a [u8], pk: &[u8; 32]) -> Result<&'a [u8], Error> {
    if signed.len() < 64 {
        return Err(Error::Malformed);
    }
    let (sig, msg) = signed.split_at(64);
    let sig = Signature::from_slice(sig).map_err(|_| Error::Signature)?;
    VerifyingKey::from_bytes(pk)
        .and_then(|k| k.verify_strict(msg, &sig))
        .map_err(|_| Error::Signature)?;
    Ok(msg)
}

/// An ed25519 signature without the message, as libsodium's `sign_detached`.
///
/// 不带正文的 ed25519 签名，与 libsodium 的 `sign_detached` 相同。
pub fn sign_detached(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(msg).to_bytes()
}

/// A key that `pk` signed for `id`, and the encryption version next to it.
fn id_pk(signed: &[u8], pk: &[u8; 32], id: &str) -> Result<([u8; 32], u32), Error> {
    let m = IdPk::parse_from_bytes(verify_combined(signed, pk)?).map_err(|_| Error::Malformed)?;
    // Without this a server-signed key of any other device would do.
    // 不核对编号的话，服务器给任何其他设备签的公钥都能冒充。
    if m.id != id {
        return Err(Error::WrongId);
    }
    let key = m.pk[..].try_into().map_err(|_| Error::Malformed)?;
    Ok((key, m.qrd_enc))
}

/// The key of `target` as the server vouches for it: signed by `server_pk` and for this ID.
///
/// 服务器为 `target` 担保的设备公钥：必须由 `server_pk` 签名，且编号相符。
pub fn device_key(server_pk: &[u8; 32], target: &str, signed: &[u8]) -> Result<[u8; 32], Error> {
    id_pk(signed, server_pk, target).map(|(k, _)| k)
}

/// The controller's half of the handshake. `signed_id` is the device's first message: its
/// session key, signed by the device. Makes the key of this session and returns the `PublicKey`
/// message, which goes out in the clear.
///
/// 控制端的握手。`signed_id` 是设备的第一条消息，即设备签名的临时公钥。生成本次会话的密钥，返回要
/// 明文发出的 `PublicKey` 消息。
pub fn controller(
    rng: &mut impl CryptoRngCore,
    device_pk: &[u8; 32],
    target: &str,
    signed_id: &[u8],
) -> Result<(PublicKey, Session), Error> {
    let (their_pk, offered) = id_pk(signed_id, device_pk, target)?;
    if offered < VERSION {
        return Err(Error::OldVersion);
    }
    let mut k = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *k);
    let mut eph = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *eph);
    controller_with(&k, &eph, &their_pk, signed_id)
}

/// The part without randomness, for the fixed vectors.
pub fn controller_with(
    k: &[u8; 32],
    eph: &[u8; 32],
    their_pk: &[u8; 32],
    signed_id: &[u8],
) -> Result<(PublicKey, Session), Error> {
    let sk = crypto_box::SecretKey::from_bytes(*eph);
    let asym = sk.public_key().to_bytes();
    // The zero nonce is safe only because `eph` is made for this one message.
    // 全零随机数之所以安全，只因 `eph` 只用于这一条消息。
    let sym = crypto_box::SalsaBox::new(&(*their_pk).into(), &sk)
        .encrypt(&nonce(0), &k[..])
        .map_err(|_| Error::Malformed)?;
    let s = Session::new(k, &[signed_id, &asym, &sym], true);
    let m = PublicKey {
        asymmetric_value: asym.to_vec().into(),
        symmetric_value: sym.into(),
        qrd_enc: VERSION,
        ..Default::default()
    };
    Ok((m, s))
}

/// The device's half, for the simulated device.
#[cfg(any(test, feature = "host"))]
pub fn controlled(sk: &[u8; 32], signed_id: &[u8], m: &PublicKey) -> Result<Session, Error> {
    if m.qrd_enc != VERSION {
        return Err(Error::OldVersion);
    }
    let (asym, sym) = (&m.asymmetric_value, &m.symmetric_value);
    let pk: [u8; 32] = asym[..].try_into().map_err(|_| Error::Malformed)?;
    let k = crypto_box::SalsaBox::new(&pk.into(), &(*sk).into())
        .decrypt(&nonce(0), &sym[..])
        .map_err(|_| Error::Decrypt)?;
    let k: [u8; 32] = k[..].try_into().map_err(|_| Error::Malformed)?;
    Ok(Session::new(&k, &[signed_id, asym, sym], false))
}

/// `sha256(sha256(password ‖ salt) ‖ challenge)`, as the native client proves a device password.
///
/// 与原生客户端相同的设备密码证明。
pub fn password_proof(password: &str, salt: &str, challenge: &str) -> [u8; 32] {
    let h1 = Zeroizing::new(<[u8; 32]>::from(
        Sha256::new()
            .chain_update(password)
            .chain_update(salt)
            .finalize(),
    ));
    Sha256::new()
        .chain_update(&h1[..])
        .chain_update(challenge)
        .finalize()
        .into()
}

/// The page's throw-away key: made for one connection, kept in memory only, gone with it. The
/// server puts its public half into the ticket (doc 63 §3.6).
///
/// 页面的临时密钥：每次连接新生成，只在内存里，用完即毁。服务器把公钥写进票据。
pub struct PageKey(Zeroizing<[u8; 32]>);

impl PageKey {
    pub fn new(rng: &mut impl CryptoRngCore) -> Self {
        let mut s = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *s);
        Self(s)
    }

    /// For the fixed vectors and tests only: a real key must come from [`PageKey::new`].
    ///
    /// 只用于固定向量和测试；真正的密钥必须由 [`PageKey::new`] 生成。
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(Zeroizing::new(seed))
    }

    /// The public half, for the server's ticket.
    pub fn public(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.0).verifying_key().to_bytes()
    }

    /// Signs the login: this device, its challenge, this very handshake, this ticket.
    ///
    /// 给登录签名：包含这台设备、它的挑战、这一次握手和这张票据。
    pub fn sign_login(
        &self,
        target: &str,
        challenge: &str,
        transcript: &[u8; 32],
        nonce: &[u8; 16],
    ) -> Result<[u8; 64], Error> {
        let text = login_text(target, challenge, transcript, nonce)?;
        Ok(sign_detached(&self.0, text.as_bytes()))
    }
}

/// The text of the page's signature, as in `hbb_common::qrd_web_ticket::login_text`. The parts
/// must stay on one line each: only then do two sets of values never give the same text.
///
/// 页面签名的文本，与 `hbb_common::qrd_web_ticket::login_text` 相同。各项必须各占一行，不同的取值才
/// 不会拼出相同的文本。
pub fn login_text(
    target: &str,
    challenge: &str,
    transcript: &[u8; 32],
    nonce: &[u8; 16],
) -> Result<String, Error> {
    let bad = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    if !(1..=64).contains(&target.len())
        || target.chars().any(bad)
        || !(1..=128).contains(&challenge.len())
        || challenge.chars().any(char::is_control)
    {
        return Err(Error::Malformed);
    }
    let t: String = transcript.iter().map(|b| format!("{b:02x}")).collect();
    let n = B64.encode(nonce);
    Ok(format!("QRDB1L\n{target}\n{challenge}\n{t}\n{n}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(v: &Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn fixed_vectors() {
        let digest = vectors::run(include_str!("../../../vectors/e2e-v2.json"));
        // The built module prints the same line: see web/test/unit.mjs.
        println!("vectors {digest}");
    }

    /// The vector of `qrd_enc_v2_vector` in client/libs/hbb_common/src/tcp.rs.
    #[test]
    fn product_vector() {
        let t: [&[u8]; 3] = [b"signed id", &[1; 32], &[2; 48]];
        assert_eq!(
            hex(&Session::new(&[7; 32], &t, true).seal(b"hi")),
            "556577079b60df616ec2fc8f9909901841e7"
        );
        assert_eq!(
            hex(&Session::new(&[7; 32], &t, false).seal(b"hi")),
            "66db1ebfc94bd361f9bfd0d55ddb8f6922fe"
        );
    }

    /// The data that the client, the server and tools/gen-web-ticket-vectors.py share.
    #[test]
    fn login_signature_of_the_ticket_vectors() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../../client/libs/hbb_common/testdata/qrd_web_ticket.json"
        ))
        .unwrap();
        let all = v["accept"].as_array().unwrap();
        assert!(!all.is_empty());
        for c in all {
            let key = PageKey::from_seed(unhex(&c["page_seed"]).try_into().unwrap());
            assert_eq!(key.public()[..], unhex(&c["page_pk"]));
            let (target, challenge) = (c["target"].as_str(), c["challenge"].as_str());
            let t: [u8; 32] = unhex(&c["transcript"]).try_into().unwrap();
            let n: [u8; 16] = unhex(&c["nonce"]).try_into().unwrap();
            let (target, challenge) = (target.unwrap(), challenge.unwrap());
            assert_eq!(
                login_text(target, challenge, &t, &n).unwrap(),
                c["login_text"].as_str().unwrap()
            );
            assert_eq!(
                key.sign_login(target, challenge, &t, &n).unwrap()[..],
                unhex(&c["login_sig"])
            );
        }
    }

    #[test]
    fn a_line_cannot_be_smuggled_into_the_login_text() {
        for (target, challenge) in [
            ("1\n2", "c"),
            ("", "c"),
            ("1", ""),
            ("1", "a\nb"),
            ("1\u{2028}2", "c"),
        ] {
            assert!(login_text(target, challenge, &[0; 32], &[0; 16]).is_err());
        }
    }
}
