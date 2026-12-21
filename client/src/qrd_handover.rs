//! QRDesk 1.0 b63 (doc 52): hand a remote session over from the login window
//! to the user's desktop without asking for a password again.
//!
//! On macOS a login ends every process of the login-window session, our
//! `--server` included, so the controller's connection drops while the user's
//! own `--server` starts. Before it goes, the login-window side gives each
//! controller a ticket (`QrdSessionSwitch.handover`); the controller reconnects
//! with it (`LoginRequest.qrd_handover`) and the desktop side lets it in.
//!
//! The ticket is signed with this device's key, which both sides share (the
//! user's `--server` syncs its config from the root service). It names the
//! host and the controller, expires after [`TICKET_SECS`] and is taken once
//! (remembered in memory only: a restarted process relies on the expiry).
//! It only ever travels inside the encrypted session to a controller that was
//! already let in, so it widens nothing: it lets the same controller back in
//! for a minute and a half.
//!
//! 把远程会话从登录界面交接到用户桌面，不必再次输入密码。
//!
//! macOS 登录时会结束登录界面会话的全部进程，包括本程序的 `--server`，控制端的连接随之断开，而
//! 用户自己的 `--server` 才刚启动。登录界面一侧在退出前给每个控制端发一张票据，控制端带着它重
//! 连，桌面一侧据此放行。
//!
//! 安全边界：票据用本设备密钥签名（两侧共用同一把），写明被控端和控制端，[`TICKET_SECS`] 秒后过
//! 期，只能用一次。它只在加密会话内发给已经放行的控制端，因此没有扩大权限，只是让同一个控制端在
//! 一分半钟内回来。任何一项不符就按没有票据处理，走正常登录。
//!
//! “用过一次”的记录只在进程内存中，进程重启后清空，此时只剩有效期限制。

use hbb_common::sodiumoxide::crypto::sign;
use std::collections::HashMap;
use std::sync::Mutex;

/// How long a ticket stays valid. A login takes 5-15 s; the slack covers a
/// slow desktop start and the controller's retry cadence.
///
/// 票据的有效期。登录需要 5–15 秒，余量留给启动较慢的桌面和控制端的重试间隔。
pub const TICKET_SECS: i64 = 90;

const MAGIC: &str = "QRD1H";
const NONCE_LEN: usize = 16;

fn payload(host: &str, peer: &str, expires: i64, nonce: &[u8]) -> String {
    format!("{MAGIC}\n{host}\n{peer}\n{expires}\n{}", hex(nonce))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A ticket for `peer` to come back to `host` (ID of this device), valid from
/// `now` (Unix seconds) for [`TICKET_SECS`]: payload, a NUL, the signature.
///
/// 给 `peer` 回到 `host`（本设备 ID）用的票据，自 `now` 起 [`TICKET_SECS`] 秒内有效，格式为：内
/// 容、一个 NUL、签名。只能发给已经放行的控制端。
pub fn make(sk: &[u8], host: &str, peer: &str, now: i64) -> Option<Vec<u8>> {
    let sk = sign::SecretKey::from_slice(sk)?;
    let nonce = hbb_common::sodiumoxide::randombytes::randombytes(NONCE_LEN);
    let p = payload(host, peer, now + TICKET_SECS, &nonce);
    let sig = sign::sign_detached(p.as_bytes(), &sk);
    let mut out = p.into_bytes();
    out.push(0);
    out.extend_from_slice(&sig.to_bytes());
    Some(out)
}

/// Whether `ticket` is a good, unexpired ticket of `host` for `peer`, signed
/// with `pk`. Returns its nonce (what [`take`] records), else `None`.
///
/// `ticket` 是否是 `host` 发给 `peer`、由 `pk` 签名且未过期的票据。返回其随机数，否则 `None`。
/// 通过后还必须调用 [`take`]，否则同一张票据可以反复使用。
pub fn check(pk: &[u8], ticket: &[u8], host: &str, peer: &str, now: i64) -> Option<String> {
    let pk = sign::PublicKey::from_slice(pk)?;
    let cut = ticket.iter().position(|b| *b == 0)?;
    let (p, sig) = (&ticket[..cut], &ticket[cut + 1..]);
    let sig = sign::Signature::from_bytes(sig).ok()?;
    if !sign::verify_detached(&sig, p, &pk) {
        return None;
    }
    let p = std::str::from_utf8(p).ok()?;
    let mut it = p.split('\n');
    if it.next()? != MAGIC || it.next()? != host || it.next()? != peer {
        return None;
    }
    let expires: i64 = it.next()?.parse().ok()?;
    let nonce = it.next()?;
    if it.next().is_some() || nonce.len() != NONCE_LEN * 2 {
        return None;
    }
    // Not expired, and not issued further ahead than a ticket can be.
    if now > expires || expires - now > TICKET_SECS {
        return None;
    }
    Some(nonce.to_owned())
}

lazy_static::lazy_static! {
    // nonce -> expiry of the tickets already used in this process.
    static ref TAKEN: Mutex<HashMap<String, i64>> = Default::default();
}

/// Record the use of a checked ticket; `false` if it was used before.
///
/// 记录一张已核对票据的使用；用过则返回 `false`。
pub fn take(nonce: &str, now: i64) -> bool {
    let mut taken = TAKEN.lock().unwrap();
    taken.retain(|_, exp| *exp + TICKET_SECS >= now);
    if taken.contains_key(nonce) {
        return false;
    }
    taken.insert(nonce.to_owned(), now + TICKET_SECS);
    true
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// On the host, at login: a ticket for `peer` with this device's key and ID.
///
/// 在被控端登录时：用本设备的密钥和 ID 给 `peer` 开票据。
pub fn make_here(peer: &str) -> Option<Vec<u8>> {
    let kp = hbb_common::config::Config::get_key_pair();
    make(&kp.0, &hbb_common::config::Config::get_id(), peer, now())
}

/// On the host's desktop side: let `peer` in on `ticket`? Checks and takes it.
///
/// 在被控端桌面一侧：是否凭 `ticket` 放行 `peer`。核对并标记为已用。
pub fn accept_here(ticket: &[u8], peer: &str) -> bool {
    if ticket.is_empty() {
        return false;
    }
    let kp = hbb_common::config::Config::get_key_pair();
    let now = now();
    match check(
        &kp.1,
        ticket,
        &hbb_common::config::Config::get_id(),
        peer,
        now,
    ) {
        Some(nonce) => take(&nonce, now),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) = sign::gen_keypair();
        (pk.0.to_vec(), sk.0.to_vec())
    }

    #[test]
    fn ticket_lets_the_named_controller_back_once() {
        let (pk, sk) = keys();
        let t = make(&sk, "111", "222", 1000).unwrap();
        let n = check(&pk, &t, "111", "222", 1010).expect("good ticket");
        assert!(take(&n, 1010));
        assert!(!take(&n, 1011), "second use refused");
    }

    #[test]
    fn ticket_is_bound_to_key_ids_and_time() {
        let (pk, sk) = keys();
        let (other_pk, _) = keys();
        let t = make(&sk, "111", "222", 1000).unwrap();
        assert!(
            check(&other_pk, &t, "111", "222", 1010).is_none(),
            "other key"
        );
        assert!(check(&pk, &t, "999", "222", 1010).is_none(), "other host");
        assert!(
            check(&pk, &t, "111", "999", 1010).is_none(),
            "other controller"
        );
        assert!(
            check(&pk, &t, "111", "222", 1000 + TICKET_SECS + 1).is_none(),
            "expired"
        );
        assert!(
            check(&pk, &t, "111", "222", 1000 - TICKET_SECS).is_none(),
            "from the future"
        );
        let mut bad = t.clone();
        let i = bad.iter().position(|b| *b == b'\n').unwrap() + 1;
        bad[i] = b'9'; // 111 -> 911
        assert!(check(&pk, &bad, "911", "222", 1010).is_none(), "tampered");
        assert!(check(&pk, b"", "111", "222", 1010).is_none());
        assert!(check(&pk, b"QRD1H\n111", "111", "222", 1010).is_none());
    }
}
