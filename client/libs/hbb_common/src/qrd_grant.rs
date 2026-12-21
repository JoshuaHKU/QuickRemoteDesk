//! QRDesk (doc 29 P0-1): the same-account grant, signed by the ID server.
//!
//! When the ID server decides that a connection request comes from a device of
//! the same account as the target, it forwards `same_account` together with the
//! requesting device's ID and public key in `PunchHole`, `RequestRelay` or
//! `FetchLocalAddr`. The target then skips the password if the controller signs
//! the login challenge with that key (`LoginRequest.qrd_same_sig`).
//!
//! Those signalling messages are not authenticated by themselves: the UDP ones
//! can be forged by anyone who can reach the target's signalling socket, and a
//! forged message could name the forger's own key. The grant closes that hole:
//! the server signs (target, requester ID, requester key, time) with its own
//! key, and the target checks the signature with the server key it is
//! configured with (`key=`). Without a valid grant the target falls back to the
//! password, which is the safe direction.
//!
//! Wire form: 8 bytes big-endian seconds since the epoch, then the 64-byte
//! detached ed25519 signature over [`message`]. This file is kept identical in
//! the client's and the server's copy of hbb_common.
//!
//! 同账号免密的授权，由 ID 服务器签名（文档 29 P0-1）。信令消息本身没有认证，UDP 可以
//! 伪造，伪造者能填上自己的公钥冒充同账号设备。所以服务器用自己的密钥对“目标设备、
//! 发起设备、发起设备公钥、时间”签名，被控端用配置的 `key=` 核对；没有有效授权就改为
//! 要求输入密码。本文件在两份 hbb_common 中必须保持一致。

use crate::base64::{self, Engine as _};
use sodiumoxide::crypto::sign;

/// Domain separation: the server key also signs `IdPk` and cluster requests.
pub const DOMAIN: &str = "QRDG1";
/// How far the grant's time may be from the target's clock, either way.
pub const MAX_SKEW_SECS: i64 = 300;
/// Length of an encoded grant.
pub const LEN: usize = 8 + sign::SIGNATUREBYTES;

/// The signed text.
pub fn message(target: &str, requester_id: &str, requester_pk: &[u8], ts: i64) -> Vec<u8> {
    format!(
        "{DOMAIN}\n{target}\n{requester_id}\n{}\n{ts}",
        base64::engine::general_purpose::STANDARD.encode(requester_pk)
    )
    .into_bytes()
}

/// Signs a grant (server side).
///
/// 服务端签发授权。
pub fn sign_grant(
    sk: &sign::SecretKey,
    target: &str,
    requester_id: &str,
    requester_pk: &[u8],
    ts: i64,
) -> Vec<u8> {
    let sig = sign::sign_detached(&message(target, requester_id, requester_pk, ts), sk);
    let mut out = Vec::with_capacity(LEN);
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(&sig.to_bytes());
    out
}

/// Checks a grant (target side). `server_pk` is the raw 32-byte server key.
///
/// 被控端核对授权：签名、目标是本机、发起设备及其公钥一致，且时间在允许误差内。
pub fn verify_grant(
    server_pk: &[u8],
    grant: &[u8],
    target: &str,
    requester_id: &str,
    requester_pk: &[u8],
    now: i64,
) -> Result<(), &'static str> {
    if grant.is_empty() {
        return Err("no server grant");
    }
    if grant.len() != LEN {
        return Err("malformed server grant");
    }
    if target.is_empty() || requester_id.is_empty() {
        return Err("grant without device IDs");
    }
    if requester_pk.len() != sign::PUBLICKEYBYTES {
        return Err("grant without requester key");
    }
    let Some(pk) = sign::PublicKey::from_slice(server_pk) else {
        return Err("no server key configured");
    };
    let mut tsb = [0u8; 8];
    tsb.copy_from_slice(&grant[..8]);
    let ts = i64::from_be_bytes(tsb);
    if (now - ts).abs() > MAX_SKEW_SECS {
        return Err("server grant expired");
    }
    let Ok(sig) = sign::Signature::from_bytes(&grant[8..]) else {
        return Err("malformed server grant");
    };
    if !sign::verify_detached(&sig, &message(target, requester_id, requester_pk, ts), &pk) {
        return Err("server grant does not verify");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_round_trip_and_rejections() {
        let (spk, ssk) = sign::gen_keypair();
        let (rpk, _) = sign::gen_keypair();
        let (other, _) = sign::gen_keypair();
        let now = 1_800_000_000;
        let g = sign_grant(&ssk, "222222222", "111111111", &rpk.0, now);
        assert_eq!(g.len(), LEN);
        let ok = |g: &[u8], t: &str, r: &str, k: &[u8], n: i64| verify_grant(&spk.0, g, t, r, k, n);
        assert_eq!(ok(&g, "222222222", "111111111", &rpk.0, now), Ok(()));
        assert_eq!(ok(&g, "222222222", "111111111", &rpk.0, now + 300), Ok(()));
        assert!(ok(&g, "222222222", "111111111", &rpk.0, now + 301).is_err());
        assert!(ok(&g, "222222222", "111111111", &rpk.0, now - 301).is_err());
        // Another target, requester or key.
        assert!(ok(&g, "333333333", "111111111", &rpk.0, now).is_err());
        assert!(ok(&g, "222222222", "444444444", &rpk.0, now).is_err());
        assert!(ok(&g, "222222222", "111111111", &other.0, now).is_err());
        // Signed by another server key.
        let (_, bad) = sign::gen_keypair();
        let g2 = sign_grant(&bad, "222222222", "111111111", &rpk.0, now);
        assert!(ok(&g2, "222222222", "111111111", &rpk.0, now).is_err());
        // Empty, truncated, tampered time.
        assert_eq!(
            ok(&[], "222222222", "111111111", &rpk.0, now),
            Err("no server grant")
        );
        assert!(ok(&g[..70], "222222222", "111111111", &rpk.0, now).is_err());
        let mut g3 = g.clone();
        g3[7] ^= 1;
        assert!(ok(&g3, "222222222", "111111111", &rpk.0, now).is_err());
        // No server key configured.
        assert!(verify_grant(&[], &g, "222222222", "111111111", &rpk.0, now).is_err());
        // Empty IDs never pass, even when signed.
        let g4 = sign_grant(&ssk, "", "111111111", &rpk.0, now);
        assert!(ok(&g4, "", "111111111", &rpk.0, now).is_err());
    }

    /// Pins the signed text, so the client and server copies cannot drift.
    #[test]
    fn grant_message_format() {
        assert_eq!(
            message("2", "1", &[0u8; 3], 7),
            b"QRDG1\n2\n1\nAAAA\n7".to_vec()
        );
    }
}
