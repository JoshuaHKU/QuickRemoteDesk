//! The compatibility switches of the legacy 1.8 rollout. Since QRDesk 1.0
//! b27 the login and signalling switches default to their strictest value
//! (every QRDesk client seals its login and sends one-time proofs); the
//! permissive values remain only for an operator who needs them.
//!
//! Read on every use, like the legacy 1.6/legacy 1.7 switches (`QRD_HEARTBEAT`, ...): they
//! come from the environment or `.env`, both fixed for the life of the process,
//! and reading them is cheap next to the work they guard. Names are looked up
//! case-insensitively and with `_` or `-` (see `common::get_arg_opt`).
//!
//! Yes/no switches accept `Y`/`YES`/`1`/`TRUE`/`ON` and `N`/`NO`/`0`/`FALSE`/`OFF`
//! (any case); anything else means the switch's default, with a warning in
//! the log (once per name and value).
//!
//! Since 1.0 the two device-trust switches are strict by default as well:
//! `QRD_SIG_NONCE` is `Y` (device requests must carry a signed nonce) and
//! `QRD_RDV_P1` is `N` (a same-account grant must name the requesting device).
//! Only builds before b35 need them relaxed.
//!
//! 兼容旧客户端用的开关，默认都是最严格的值，放宽只留给确有需要的管理员。
//! 取值写错时按默认值（即严格值）处理并告警一次，拼写错误不会让安全性降低。

use crate::common::get_arg_or;
use crate::database::TokenKind;
use ipnetwork::IpNetwork;
use std::{net::IpAddr, str::FromStr};

/// A yes/no switch: `name`'s value parsed as described in the module docs;
/// unset or unrecognised gives `default`.
fn yn(name: &str, default: bool) -> bool {
    let d = if default { "Y" } else { "N" };
    let v = get_arg_or(name, d.to_owned());
    match parse_yn(&v) {
        Some(b) => b,
        None => {
            warn_unrecognised(name, &v, d);
            default
        }
    }
}

/// `Some(true|false)` for a recognised yes/no value, `None` otherwise.
fn parse_yn(v: &str) -> Option<bool> {
    match v.trim().to_uppercase().as_str() {
        "Y" | "YES" | "1" | "TRUE" | "ON" => Some(true),
        "N" | "NO" | "0" | "FALSE" | "OFF" => Some(false),
        _ => None,
    }
}

/// Log once per (name, value) that a switch's value was not understood and
/// which value is used instead: a typo must not silently change security.
fn warn_unrecognised(name: &str, value: &str, used: &str) {
    lazy_static::lazy_static! {
        static ref WARNED: std::sync::Mutex<std::collections::HashSet<String>> = Default::default();
    }
    let key = format!("{name}={value}");
    let mut w = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if w.len() < 64 && w.insert(key) {
        hbb_common::log::warn!(
            "{name}={:?} is not a recognised value; using {used}",
            crate::qrd::log_safe(value, 40)
        );
    }
}

/// Value of `QRD_LOGIN_PLAIN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginPlain {
    /// Plaintext login bodies are accepted from anywhere.
    Yes,
    /// Plaintext login bodies are accepted only from a loopback address.
    Loopback,
    /// Only the sealed login request is accepted.
    No,
}

/// `QRD_LOGIN_PLAIN=Y|loopback|N` (default N since 1.0 b27: every QRDesk client
/// seals its login): whether `/api/login` and `/api/password` accept a
/// plaintext body (instead of the sealed login request). `Y`/`yes`/`1`/`on`
/// accept it from any address, `loopback` (or `local`) only from a loopback
/// source; anything else, including unset, is `N`.
pub fn login_plain() -> LoginPlain {
    let v = get_arg_or("QRD_LOGIN_PLAIN", "N".to_owned());
    match v.trim().to_lowercase().as_str() {
        "loopback" | "local" => LoginPlain::Loopback,
        "y" | "yes" | "1" | "on" => LoginPlain::Yes,
        "n" | "no" | "0" | "off" | "false" => LoginPlain::No,
        _ => {
            warn_unrecognised("QRD_LOGIN_PLAIN", &v, "N");
            LoginPlain::No
        }
    }
}

/// `QRD_LISTPEERS_TOKEN=Y|N` (default Y since 1.0 b27): `Y` refuses a
/// ListPeers request that carries no valid credential; `N` answers an
/// anonymous caller with the unfiltered view.
pub fn listpeers_token() -> bool {
    yn("QRD_LISTPEERS_TOKEN", true)
}

/// `QRD_RDV_ONLY=Y|N` (default Y since 1.0 b27): signalling accepts only rdv
/// tokens (the dedicated signalling credential); `N` also accepts the API token.
/// See [`signalling_kinds`].
pub fn rdv_only() -> bool {
    yn("QRD_RDV_ONLY", true)
}

/// `QRD_RDV_RAW=Y|N` (default N since 1.0 b27: every QRDesk client sends
/// one-time signalling proofs): `Y` also accepts a raw token in signalling
/// (where a one-time proof is expected; see rdvproof.rs).
pub fn rdv_raw() -> bool {
    yn("QRD_RDV_RAW", false)
}

/// `QRD_RDV_P1=Y|N` (default N): whether a same-account grant may rest on a
/// credential that does not name the requesting device (a p1 proof or a raw
/// token, from clients before b35). `N` requires p2, whose requester must then
/// prove its device key to the target. Set `Y` only while devices on builds
/// before b35 must still reach each other without a password.
pub fn rdv_p1() -> bool {
    yn("QRD_RDV_P1", false)
}

/// Token kinds accepted on the signalling paths (same_account, ListPeers,
/// legacy RegisterPk binding).
pub fn signalling_kinds() -> &'static [TokenKind] {
    if rdv_only() {
        &[TokenKind::Rdv]
    } else {
        &[TokenKind::Rdv, TokenKind::Api]
    }
}

/// `QRD_RELAY_REQUIRE_KEY=Y|N` (default N for now; doc 29c §5 decision 10):
/// `Y` refuses a RequestRelay to the ID server that carries no licence key,
/// as PunchHoleRequest already is. Clients send the key in this message
/// from b48; b47 and older send it only to the relay itself, so `Y` cuts
/// their relayed sessions. Has no effect when the server runs without a key.
pub fn relay_require_key() -> bool {
    yn("QRD_RELAY_REQUIRE_KEY", false)
}

/// `QRD_SIG_NONCE=Y|N` (default Y): `Y` refuses device-signed requests in the
/// old QRD1Q format (b17–b34 clients), whose signature covers no nonce and so
/// can be replayed within the timestamp window. Set `N` only while such
/// clients must still use the device API (heartbeat, update check).
pub fn sig_nonce() -> bool {
    yn("QRD_SIG_NONCE", true)
}

/// Value of `QRD_PLAIN_API`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlainApi {
    /// The plain-HTTP port serves the whole API.
    Full,
    /// Only the device endpoints listed in `listener::plain_allowed`
    /// (caps, health, heartbeat, sysinfo, update check/report/download).
    Updates,
    /// The plain-HTTP port is not opened at all.
    Off,
}

/// `QRD_PLAIN_API=full|updates|off` (default off since 1.0 b31: every QRDesk
/// client uses the HTTPS API): what the plain-HTTP API port (`<port-2>`) still
/// serves. `full` (also `y`/`yes`) serves everything; `updates` only the
/// device endpoints, answering anything else with "HTTPS required"; any other
/// value is `off`. `updates` and `full` remain for an operator who sets them.
pub fn plain_api() -> PlainApi {
    let v = get_arg_or("QRD_PLAIN_API", "off".to_owned());
    let p = parse_plain_api(&v);
    if p == PlainApi::Off
        && !matches!(
            v.trim().to_lowercase().as_str(),
            "off" | "n" | "no" | "0" | "false" | ""
        )
    {
        warn_unrecognised("QRD_PLAIN_API", &v, "off");
    }
    p
}

/// The value of `QRD_PLAIN_API`; anything unrecognised is `off` (fail closed).
pub fn parse_plain_api(v: &str) -> PlainApi {
    match v.trim().to_lowercase().as_str() {
        "updates" => PlainApi::Updates,
        "full" | "y" | "yes" => PlainApi::Full,
        _ => PlainApi::Off,
    }
}

/// `TRUSTED_PROXIES` (no `QRD_` prefix): comma/space separated IPs or CIDRs
/// whose `X-Forwarded-For` is believed. Empty (default): nobody's. Invalid
/// entries are skipped. QRDeskRelay reads the same variable on its own.
pub fn trusted_proxies() -> Vec<IpNetwork> {
    parse_nets(&get_arg_or("TRUSTED_PROXIES", String::new()))
}

/// Parses comma/space separated IPs or CIDRs; invalid entries are skipped.
pub fn parse_nets(s: &str) -> Vec<IpNetwork> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .filter_map(|x| IpNetwork::from_str(x).ok())
        .collect()
}

/// `QRD_ADMIN_WEB=Y|N` (default N): serve the read-only web console
/// under `/admin` on the HTTPS listener. Off, every `/admin` path is 404.
pub fn admin_web() -> bool {
    yn("QRD_ADMIN_WEB", false)
}

/// Where the console may be reached from when `QRD_ADMIN_WEB_ALLOW` is unset:
/// loopback only (since 1.0 b31). Behind SNAT, docker's userland proxy
/// or a same-host reverse proxy, remote clients arrive with a private or
/// loopback source address, so private ranges are never allowed implicitly:
/// set e.g. `QRD_ADMIN_WEB_ALLOW=192.168.0.0/16` for LAN access.
pub const ADMIN_WEB_DEFAULT_ALLOW: &str = "127.0.0.0/8,::1/128";

/// `QRD_ADMIN_WEB_ALLOW` (comma/space separated IPs or CIDRs): client
/// addresses the console answers. Unset or empty: [`ADMIN_WEB_DEFAULT_ALLOW`].
/// Set but with nothing parseable: nobody (fail closed on a typo).
pub fn admin_web_allow() -> Vec<IpNetwork> {
    let v = get_arg_or("QRD_ADMIN_WEB_ALLOW", String::new());
    if v.trim().is_empty() {
        parse_nets(ADMIN_WEB_DEFAULT_ALLOW)
    } else {
        parse_nets(&v)
    }
}

/// `::ffff:a.b.c.d` -> `a.b.c.d`, so one rule covers both spellings.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// 127.0.0.0/8, ::1 and ::ffff:127.0.0.1.
pub fn is_loopback(ip: IpAddr) -> bool {
    canonical_ip(ip).is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_forms() {
        for s in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback(s.parse().unwrap()), "{s}");
        }
        for s in ["192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "0.0.0.0"] {
            assert!(!is_loopback(s.parse().unwrap()), "{s}");
        }
    }

    #[test]
    fn plain_api_values() {
        assert_eq!(parse_plain_api("updates"), PlainApi::Updates);
        assert_eq!(parse_plain_api(" FULL "), PlainApi::Full);
        assert_eq!(parse_plain_api("off"), PlainApi::Off);
        assert_eq!(parse_plain_api(""), PlainApi::Off);
        assert_eq!(parse_plain_api("bogus"), PlainApi::Off);
    }

    #[test]
    fn plain_api_default_is_off() {
        // Nothing in the test environment sets QRD_PLAIN_API.
        if std::env::var("QRD_PLAIN_API").is_err() {
            assert_eq!(plain_api(), PlainApi::Off);
        }
    }

    #[test]
    fn admin_default_allow_is_loopback_only() {
        let n = parse_nets(ADMIN_WEB_DEFAULT_ALLOW);
        let ok = |s: &str| {
            let ip = canonical_ip(s.parse().unwrap());
            n.iter().any(|x| x.contains(ip))
        };
        for s in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(ok(s), "{s}");
        }
        for s in [
            "192.168.1.10",
            "10.0.0.5",
            "172.17.0.1",
            "203.0.113.1",
            "fd00::1",
        ] {
            assert!(!ok(s), "{s}");
        }
    }

    #[test]
    fn yes_no_values() {
        for v in ["Y", "yes", " 1 ", "True", "ON"] {
            assert_eq!(parse_yn(v), Some(true), "{v}");
        }
        for v in ["n", "NO", "0", "false", "off"] {
            assert_eq!(parse_yn(v), Some(false), "{v}");
        }
        for v in ["", "maybe", "Y1", "enable"] {
            assert_eq!(parse_yn(v), None, "{v}");
        }
    }

    /// The defaults of the real switches are checked under api_tests' lock
    /// (`strict_defaults`); here only the fallback on a value not understood.
    #[test]
    fn unrecognised_value_gives_default() {
        assert!(yn("QRD_TEST_UNSET_SWITCH_XYZ", true));
        std::env::set_var("QRD_TEST_BOGUS_SWITCH_XYZ", "perhaps");
        assert!(yn("QRD_TEST_BOGUS_SWITCH_XYZ", true));
        assert!(!yn("QRD_TEST_BOGUS_SWITCH_XYZ", false));
        std::env::remove_var("QRD_TEST_BOGUS_SWITCH_XYZ");
    }

    #[test]
    fn nets() {
        let n = parse_nets("10.0.0.1, 192.0.2.0/24 ::1 bogus");
        assert_eq!(n.len(), 3);
    }
}
