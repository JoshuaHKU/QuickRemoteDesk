//! QRDesk b47 (doc 22): TLS certificates authenticated by the server key.
//!
//! The account API is HTTPS. A CA-issued certificate names a domain, so a
//! client that knows its server only by IP address could not verify it. The
//! server therefore also serves a self-signed "key-bound" certificate: it
//! carries a private extension holding an ed25519 signature, made with the
//! server's `id_ed25519`, over the certificate's public key. A client that
//! has the server's public key (the `key` option the user enters anyway)
//! accepts that certificate without looking at its names.
//!
//! Extension (non-critical), OID [`OID_ARCS`], `extnValue` contents:
//!
//! ```text
//! "QRD1" || not_after (u64 BE, unix seconds) || ed25519 signature (64)
//! ```
//!
//! signed message: `"QRD-TLS1\n" || sha256(SubjectPublicKeyInfo DER) || not_after (u64 BE)`.
//!
//! The TLS handshake itself still proves possession of the certificate's
//! private key (rustls checks the handshake signature with the certificate's
//! public key), so a copied certificate is useless without the server.
//!
//! This file is identical in client/libs/hbb_common and server/libs/hbb_common.
//! It parses only what it needs from the certificate DER and has no
//! dependencies beyond sha2 and sodiumoxide.
//!
//! 与服务器密钥绑定的 TLS 证书（文档 22）。只知道服务器 IP 时，普通证书的域名无法
//! 核对，所以服务器另备一张自签名证书，扩展字段里有服务器私钥 `id_ed25519` 对证书公钥
//! 的签名。客户端用已有的服务器公钥核对签名，不看域名。
//! 握手本身仍要证明持有证书私钥，只复制证书没有用。
//! 本文件在客户端和服务端两份 hbb_common 中必须保持一致。

use sha2::{Digest, Sha256};
use sodiumoxide::crypto::sign;

/// `2.25.22889926539105073` (2.25 = UUID-style arc; the number is
/// "QRDTLS1" as a big-endian integer).
pub const OID_ARCS: [u64; 3] = [2, 25, 22889926539105073];
const MAGIC: &[u8; 4] = b"QRD1";
const CONTEXT: &[u8] = b"QRD-TLS1\n";
/// Length of the extension contents.
pub const EXT_LEN: usize = 4 + 8 + 64;

/// DER encoding of an OID's contents (no tag and length).
pub fn oid_der(arcs: &[u64]) -> Vec<u8> {
    let mut out = vec![];
    if arcs.len() < 2 {
        return out;
    }
    let mut enc = |mut v: u64| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        out.extend_from_slice(&tmp);
    };
    enc(arcs[0] * 40 + arcs[1]);
    for &a in &arcs[2..] {
        enc(a);
    }
    out
}

/// The message the server key signs.
pub fn message(spki_der: &[u8], not_after: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(CONTEXT.len() + 32 + 8);
    m.extend_from_slice(CONTEXT);
    m.extend_from_slice(&Sha256::digest(spki_der));
    m.extend_from_slice(&not_after.to_be_bytes());
    m
}

/// Extension contents for a certificate whose public key is `spki_der`.
pub fn extension(spki_der: &[u8], not_after: u64, sk: &sign::SecretKey) -> Vec<u8> {
    let sig = sign::sign_detached(&message(spki_der, not_after), sk);
    let mut v = Vec::with_capacity(EXT_LEN);
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(&not_after.to_be_bytes());
    v.extend_from_slice(sig.as_ref());
    v
}

// ------------------------------------------------------------------ DER

/// One TLV: (tag, header+contents, contents).
fn tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let tag = *buf.first()?;
    let first = *buf.get(1)?;
    let (len, hdr) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | *buf.get(2 + i)? as usize;
        }
        (l, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    // (tag, whole element, contents, rest)
    Some((tag, &buf[..end], &buf[hdr..end], &buf[end..]))
}

/// What a client needs from a certificate: the SubjectPublicKeyInfo DER and
/// the contents of our extension, if present.
pub struct Parsed<'a> {
    pub spki: &'a [u8],
    pub ext: Option<&'a [u8]>,
}

/// Parses an X.509 certificate just far enough. `None` if it is malformed.
pub fn parse(cert_der: &[u8]) -> Option<Parsed<'_>> {
    let (t, _, cert, _) = tlv(cert_der)?;
    if t != 0x30 {
        return None;
    }
    let (t, _, tbs, _) = tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = tbs;
    // [0] EXPLICIT version (optional)
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.3;
    }
    // serial, signature, issuer, validity, subject
    for _ in 0..5 {
        rest = tlv(rest)?.3;
    }
    let (t, spki, _, r) = tlv(rest)?;
    if t != 0x30 {
        return None;
    }
    rest = r;
    let want = oid_der(&OID_ARCS);
    let mut ext = None;
    while !rest.is_empty() {
        let (t, _, inner, r) = tlv(rest)?;
        rest = r;
        if t != 0xa3 {
            continue; // [1] / [2] unique ids
        }
        let (t, _, exts, _) = tlv(inner)?;
        if t != 0x30 {
            return None;
        }
        let mut e = exts;
        while !e.is_empty() {
            let (t, _, one, r) = tlv(e)?;
            e = r;
            if t != 0x30 {
                return None;
            }
            let (t, _, oid, mut f) = tlv(one)?;
            if t != 0x06 {
                return None;
            }
            if f.first() == Some(&0x01) {
                f = tlv(f)?.3; // critical BOOLEAN
            }
            let (t, _, val, _) = tlv(f)?;
            if t != 0x04 {
                return None;
            }
            if oid == want.as_slice() {
                ext = Some(val);
            }
        }
    }
    Some(Parsed { spki, ext })
}

/// Why a certificate is not accepted as key-bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    /// Not an X.509 certificate we can read.
    Malformed,
    /// No key-bound extension: an ordinary certificate.
    NoBinding,
    /// The extension is present but its signature is not from this key.
    WrongKey,
    /// The binding has expired.
    Expired,
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PinError::Malformed => "certificate cannot be parsed",
            PinError::NoBinding => "certificate is not bound to a server key",
            PinError::WrongKey => "certificate is bound to a different server key",
            PinError::Expired => "certificate binding has expired",
        })
    }
}

/// Checks that `cert_der` is bound to the server key `pk` and not expired at
/// `now` (unix seconds). Returns the binding's expiry.
///
/// 核对证书确实由服务器密钥 `pk` 签名绑定，且在 `now` 时没有过期。
pub fn verify(cert_der: &[u8], pk: &[u8], now: u64) -> Result<u64, PinError> {
    let p = parse(cert_der).ok_or(PinError::Malformed)?;
    let ext = p.ext.ok_or(PinError::NoBinding)?;
    if ext.len() != EXT_LEN || &ext[..4] != MAGIC {
        return Err(PinError::Malformed);
    }
    let mut na = [0u8; 8];
    na.copy_from_slice(&ext[4..12]);
    let not_after = u64::from_be_bytes(na);
    let pk = sign::PublicKey::from_slice(pk).ok_or(PinError::WrongKey)?;
    let sig = sign::Signature::from_bytes(&ext[12..]).map_err(|_| PinError::Malformed)?;
    if !sign::verify_detached(&sig, &message(p.spki, not_after), &pk) {
        return Err(PinError::WrongKey);
    }
    if now > not_after {
        return Err(PinError::Expired);
    }
    Ok(not_after)
}

/// Upper-case hex SHA-256 of a certificate DER, `AA:BB:…` style, for people
/// comparing what a browser shows. Keep the upper case: fingerprints already
/// handed out are written that way.
///
/// 证书 DER 的 SHA-256，大写十六进制，`AA:BB:…` 形式，供人与浏览器显示的指纹核对。
/// 保持大写：已经给出去的指纹就是大写。
pub fn fingerprint(cert_der: &[u8]) -> String {
    Sha256::digest(cert_der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_encoding() {
        // 1.2.840.113549 -> 2a 86 48 86 f7 0d (well-known RSA arc).
        assert_eq!(
            oid_der(&[1, 2, 840, 113549]),
            vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]
        );
        let d = oid_der(&OID_ARCS);
        assert_eq!(d[0], 2 * 40 + 25);
        assert!(d.len() > 2);
    }

    #[test]
    fn message_and_extension_round_trip() {
        let (pk, sk) = sign::gen_keypair();
        let spki = b"fake spki";
        let ext = extension(spki, 1_900_000_000, &sk);
        assert_eq!(ext.len(), EXT_LEN);
        let sig = sign::Signature::from_bytes(&ext[12..]).unwrap();
        assert!(sign::verify_detached(
            &sig,
            &message(spki, 1_900_000_000),
            &pk
        ));
        assert!(!sign::verify_detached(
            &sig,
            &message(spki, 1_900_000_001),
            &pk
        ));
        assert!(!sign::verify_detached(
            &sig,
            &message(b"other", 1_900_000_000),
            &pk
        ));
    }

    #[test]
    fn malformed_input_is_rejected_not_panicking() {
        for b in [
            &b""[..],
            &[0x30],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x03, 0x30, 0x01],
        ] {
            assert!(parse(b).is_none());
            assert_eq!(verify(b, &[0u8; 32], 0), Err(PinError::Malformed));
        }
    }
}
