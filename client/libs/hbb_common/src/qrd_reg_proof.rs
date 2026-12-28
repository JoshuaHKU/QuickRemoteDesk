//! QRDesk doc 72 §1.3: a device proves, when it registers, that it holds the private key of the
//! public key it registers. The server hands out a challenge (it keeps nothing about it); the
//! device signs the text below and sends it in `RegisterPk`.
//!
//! What the text binds, and why:
//! - the ID, the uuid and the key: a proof is for one registration of one device;
//! - the challenge: made from the time and the sender's address, so a proof cannot be replayed
//!   later or from elsewhere;
//! - the server's public key: a proof given to one server is worth nothing at another;
//! - the old key: once the key has changed, the same message no longer fits.
//!
//! It does not stop somebody who can alter packets on the way: he can hand the device a challenge
//! made for his own address. Such a person can take a device offline anyway; sessions are still
//! protected by the device's key.
//!
//! The client's and the server's copy of this file are the same; keep them so.
//!
//! 设备登记时证明自己持有所登记公钥的私钥。服务端给出挑战（自己不保存），设备对下面的文本签名后放进
//! `RegisterPk`。文本绑定：编号、uuid 与公钥（只对这一次登记有效）；挑战（由时间和来源地址算出，不能
//! 过后重放，也不能换地方用）；服务器公钥（给一台服务器的证明拿到另一台无效）；旧公钥（换过一次后同
//! 一条消息就不再成立）。它防不住能在链路上改数据报的人：那种人可以把自己地址的挑战递给真设备去签；
//! 不过那种人本来就能让设备离线，而会话仍由设备密钥保护。客户端与服务端的这份文件相同，请保持一致。

use sha2::{Digest, Sha256};
use sodiumoxide::{
    base64::{encode, Variant::Original},
    crypto::sign,
};

/// `RegisterPk.qrd_proof_v` of a device that can prove.
pub const PROOF_V: u32 = 1;
/// Bytes of a challenge.
pub const CHALLENGE_LEN: usize = 17;

const NEW_KEY: &str = "QRDR1";
const OLD_KEY: &str = "QRDO1";

/// What one registration says. `old_pk` is empty when the key has not changed.
#[derive(Clone, Copy)]
pub struct RegText<'a> {
    pub id: &'a str,
    pub uuid: &'a [u8],
    pub pk: &'a [u8],
    pub old_pk: &'a [u8],
    pub challenge: &'a [u8],
    pub server_pk: &'a [u8],
}

impl RegText<'_> {
    /// `None` when a field does not have its form. A line break in the ID would let one text be
    /// read as another.
    ///
    /// 字段形式不对时为 `None`。编号里若有换行，一段文本就可能被读成另一段。
    fn build(&self, prefix: &str) -> Option<Vec<u8>> {
        let key = |k: &[u8]| k.len() == sign::PUBLICKEYBYTES;
        if self.id.is_empty()
            || self.id.chars().any(char::is_control)
            || !key(self.pk)
            || !key(self.server_pk)
            || !(self.old_pk.is_empty() || key(self.old_pk))
            || self.challenge.len() != CHALLENGE_LEN
        {
            return None;
        }
        let b64 = |b: &[u8]| encode(b, Original);
        Some(
            [
                prefix,
                self.id,
                &b64(&Sha256::digest(self.uuid)),
                &b64(self.pk),
                &b64(self.old_pk),
                &b64(self.challenge),
                &b64(self.server_pk),
            ]
            .join("\n")
            .into_bytes(),
        )
    }

    fn sign(&self, prefix: &str, sk: &[u8]) -> Option<Vec<u8>> {
        let sk = sign::SecretKey::from_slice(sk)?;
        let sig = sign::sign_detached(&self.build(prefix)?, &sk);
        Some(sig.as_ref().to_vec())
    }

    /// `RegisterPk.qrd_sig`, by the key being registered (`pk`).
    pub fn sign_new(&self, sk: &[u8]) -> Option<Vec<u8>> {
        self.sign(NEW_KEY, sk)
    }

    /// `RegisterPk.qrd_old_sig`, by the key that was replaced (`old_pk`).
    pub fn sign_old(&self, sk: &[u8]) -> Option<Vec<u8>> {
        if self.old_pk.is_empty() {
            return None;
        }
        self.sign(OLD_KEY, sk)
    }

    /// Whether `sig` is `pk`'s signature. libsodium refuses keys of small order (the all-zero key
    /// is one), for which a signature could be made without any private key.
    ///
    /// `sig` 是否为 `pk` 的签名。低阶公钥（全零就是其一）没有私钥也能造出签名，libsodium 会拒绝。
    pub fn verify_new(&self, sig: &[u8]) -> bool {
        self.verify(NEW_KEY, self.pk, sig)
    }

    /// Whether `sig` is `old_pk`'s signature.
    pub fn verify_old(&self, sig: &[u8]) -> bool {
        self.verify(OLD_KEY, self.old_pk, sig)
    }

    fn verify(&self, prefix: &str, pk: &[u8], sig: &[u8]) -> bool {
        let (Some(text), Some(pk), Ok(sig)) = (
            self.build(prefix),
            sign::PublicKey::from_slice(pk),
            sign::Signature::from_bytes(sig),
        ) else {
            return false;
        };
        sign::verify_detached(&sig, &text, &pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_fits_only_what_was_signed() {
        let (pk, sk) = sign::gen_keypair();
        let (old_pk, old_sk) = sign::gen_keypair();
        let (srv, _) = sign::gen_keypair();
        let (other, other_sk) = sign::gen_keypair();
        let t = RegText {
            id: "123456789",
            uuid: b"uuid",
            pk: &pk.0,
            old_pk: &old_pk.0,
            challenge: &[7; CHALLENGE_LEN],
            server_pk: &srv.0,
        };
        let sig = t.sign_new(&sk.0).unwrap();
        let old = t.sign_old(&old_sk.0).unwrap();
        assert!(t.verify_new(&sig) && t.verify_old(&old));
        // One is not good for the other, nor is another key's.
        assert!(!t.verify_new(&old) && !t.verify_old(&sig));
        assert!(!t.verify_new(&t.sign_new(&other_sk.0).unwrap()));
        assert!(!t.verify_old(&t.sign_old(&sk.0).unwrap()));
        for changed in [
            RegText {
                id: "123456780",
                ..t
            },
            RegText { uuid: b"uuie", ..t },
            RegText { pk: &other.0, ..t },
            RegText { old_pk: &[], ..t },
            RegText {
                old_pk: &other.0,
                ..t
            },
            RegText {
                challenge: &[8; CHALLENGE_LEN],
                ..t
            },
            RegText {
                server_pk: &other.0,
                ..t
            },
        ] {
            assert!(!changed.verify_new(&sig) && !changed.verify_old(&old));
        }
    }

    #[test]
    fn malformed_fields_are_refused() {
        let (pk, sk) = sign::gen_keypair();
        let t = RegText {
            id: "123456789",
            uuid: b"uuid",
            pk: &pk.0,
            old_pk: &[],
            challenge: &[7; CHALLENGE_LEN],
            server_pk: &pk.0,
        };
        let sig = t.sign_new(&sk.0).unwrap();
        assert!(t.verify_new(&sig));
        assert!(t.sign_old(&sk.0).is_none() && !t.verify_old(&sig));
        assert!(!t.verify_new(&[]) && !t.verify_new(&sig[1..]) && !t.verify_new(&[0; 200]));
        for bad in [
            RegText { id: "", ..t },
            RegText { id: "1\n2", ..t },
            RegText {
                pk: &pk.0[1..],
                ..t
            },
            RegText {
                old_pk: &[1; 33],
                ..t
            },
            RegText {
                challenge: &[7; 16],
                ..t
            },
            RegText {
                server_pk: &[],
                ..t
            },
        ] {
            assert!(bad.sign_new(&sk.0).is_none() && !bad.verify_new(&sig));
        }
        // Keys of small order: with these, R = S = 0-like signatures would fit any text.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        for weak in [[0u8; 32], identity] {
            let mut forged = [0u8; 64];
            forged[..32].copy_from_slice(&identity);
            assert!(!RegText { pk: &weak, ..t }.verify_new(&forged));
            assert!(!RegText { pk: &weak, ..t }.verify_new(&[0; 64]));
        }
    }

    /// The exact text: a change here breaks every device already out there.
    #[test]
    fn text_is_fixed() {
        let t = RegText {
            id: "123456789",
            uuid: b"",
            pk: &[0; 32],
            old_pk: &[],
            challenge: &[0; CHALLENGE_LEN],
            server_pk: &[255; 32],
        };
        assert_eq!(
            String::from_utf8(t.build(NEW_KEY).unwrap()).unwrap(),
            "QRDR1\n123456789\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n\
             AAAAAAAAAAAAAAAAAAAAAAA=\n\
             //////////////////////////////////////////8="
        );
        assert!(t.build(OLD_KEY).unwrap().starts_with(b"QRDO1\n"));
    }
}
