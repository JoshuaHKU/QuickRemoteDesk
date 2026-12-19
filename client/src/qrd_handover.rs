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
//! host and the controller, expires after [`TICKET_SECS`] and is taken once.
//! It only ever travels inside the encrypted session to a controller that was
//! already let in, so it widens nothing: it lets the same controller back in
//! for a minute and a half.

use hbb_common::sodiumoxide::crypto::sign;
use std::collections::HashMap;
use std::sync::Mutex;

/// How long a ticket stays valid. A login takes 5-15 s; the slack covers a
/// slow desktop start and the controller's retry cadence.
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
pub fn make_here(peer: &str) -> Option<Vec<u8>> {
    let kp = hbb_common::config::Config::get_key_pair();
    make(&kp.0, &hbb_common::config::Config::get_id(), peer, now())
}

/// On the host's desktop side: let `peer` in on `ticket`? Checks and takes it.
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
