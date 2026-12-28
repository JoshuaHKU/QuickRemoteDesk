//! "Test connection" for the first-run wizard and the
//! Network settings tab.
//!
//! Checks, in order, without touching the saved configuration:
//!
//! 1. **ID server** (TCP): connect, then send a `PunchHoleRequest` for an ID that
//!    cannot exist, carrying the Key. QRDeskServer checks the Key first and
//!    answers `LICENSE_MISMATCH` when it is wrong, so any other answer means the
//!    Key is accepted.
//! 2. **Relay** (TCP): connect to the relay port.
//! 3. **Relay UDP**: a KCP SYN to the relay port (as `tools/udpprobe.py`). A
//!    missing answer is only a warning: sessions still work over TCP.
//! 4. **Account API** (HTTPS): `GET /api/qrd/caps`; the certificate must verify
//!    (issued by a CA, or from b47 on bound to the Key) and the answer must be
//!    signed by the server key matching the Key.
//!
//! The result is JSON for the Dart side:
//! `{"ok": bool, "items": [{"name", "state": "ok|warn|fail", "reason", "detail"}]}`.
//! `reason` is a short code the UI translates (`qrd_test_<reason>`).
//!
//! 首次向导和网络设置里的“测试连接”。只检查，不改已保存的配置：
//! 1. ID 服务器：用给定的 Key 对一个不可能存在的 ID 请求打洞。服务端先验 Key，所以
//!    除 `LICENSE_MISMATCH` 以外的回答都说明 Key 正确；
//! 2. 中继 TCP 端口；
//! 3. 中继 UDP：没有回应只算警告，会话还可以走 TCP；
//! 4. 账号 API：证书要么由 CA 签发，要么绑定这个 Key；回答必须由这个 Key 签名。

use crate::hbbs_http::qrd_api;
use hbb_common::{
    config::{RELAY_PORT, RENDEZVOUS_PORT},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    socket_client::{self, check_port},
    tokio::{self, net::UdpSocket, time::timeout},
};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TCP_TIMEOUT_MS: u64 = 5_000;
const READ_TIMEOUT_MS: u64 = 5_000;
const MAX_SKEW_SECS: i64 = 300;

/// Outcome of one check.
#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Ok,
    Warn,
    Fail,
}

/// One check result: name, state, reason code and free-text detail.
#[derive(Debug, Clone)]
pub struct Item {
    pub name: &'static str,
    pub state: State,
    pub reason: &'static str,
    pub detail: String,
    /// API item only (11 #9): the server's version and the days its TLS
    /// certificate has left, from the signed caps answer.
    pub server_version: String,
    pub cert_days: Option<i64>,
    /// API item only (b45): the server's relays as this device reaches them
    /// (`qrd_relay_probe::list_json`); null when the server lists none.
    pub relays: Value,
    /// API item only (b47): "ca" (a CA-issued certificate) or "key" (the
    /// server's certificate, accepted because it is bound to the Key).
    pub tls: &'static str,
}

impl Item {
    fn new(
        name: &'static str,
        state: State,
        reason: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name,
            state,
            reason,
            detail: detail.into(),
            server_version: String::new(),
            cert_days: None,
            relays: Value::Null,
            tls: "",
        }
    }
    /// The item as the settings dialog reads it.
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "state": match self.state { State::Ok => "ok", State::Warn => "warn", State::Fail => "fail" },
            "reason": self.reason,
            "detail": self.detail,
            "server_version": self.server_version,
            "cert_days": self.cert_days,
            "relays": self.relays,
            "tls": self.tls,
        })
    }
}

/// Host part of `host[:port]` (IPv6 in brackets kept as is).
fn host_only(addr: &str) -> &str {
    if addr.starts_with('[') {
        return addr.split(']').next().map(|h| &h[1..]).unwrap_or(addr);
    }
    match addr.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => h,
        _ => addr,
    }
}

/// Whether the host part of `addr` is a literal IP.
pub fn is_ip_host(addr: &str) -> bool {
    host_only(addr).parse::<std::net::IpAddr>().is_ok()
}

/// Whether `api` is an https address by IP. From b47 on that works too, with a
/// certificate bound to the Key; a CA-issued one needs a domain.
pub fn api_host_is_ip(api: &str) -> bool {
    url::Url::parse(api)
        .ok()
        .filter(|u| u.scheme() == "https")
        .and_then(|u| u.host().map(|h| !matches!(h, url::Host::Domain(_))))
        .unwrap_or(false)
}

/// The addresses a test uses, derived the way the client derives them when it
/// runs (relay = ID port + 1, API = https on ID port + 4) unless given.
pub fn targets(host: &str, relay: &str, api: &str) -> (String, String, String) {
    let id = check_port(host.trim(), RENDEZVOUS_PORT);
    let relay = if relay.trim().is_empty() {
        crate::increase_port(&id, 1)
    } else {
        check_port(relay.trim(), RELAY_PORT)
    };
    let api = crate::common::get_api_server(api.trim().to_owned(), host.trim().to_owned());
    (id, relay, api)
}

/// ID server check: a punch request for an ID that cannot exist, sent with
/// the Key under test. Any answer proves a rendezvous server; a
/// `LICENSE_MISMATCH` answer means the Key is wrong.
///
/// 对一个不可能存在的 ID 请求打洞：有回答就是 ID 服务器，`LICENSE_MISMATCH` 表示 Key 不对。
async fn test_id(id_addr: &str, key: &str) -> Item {
    let mut conn = match socket_client::connect_tcp(id_addr.to_owned(), TCP_TIMEOUT_MS).await {
        Ok(c) => c,
        Err(e) => return Item::new("id", State::Fail, "id_unreachable", e.to_string()),
    };
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        // Not a valid device ID (letters, too long), so it is never forwarded.
        id: "qrd-test-not-a-device".to_owned(),
        licence_key: key.to_owned(),
        ..Default::default()
    });
    if let Err(e) = conn.send(&msg).await {
        return Item::new("id", State::Fail, "id_unreachable", e.to_string());
    }
    match conn.next_timeout(READ_TIMEOUT_MS).await {
        Some(Ok(bytes)) => match RendezvousMessage::parse_from_bytes(&bytes) {
            Ok(m) => match m.union {
                Some(rendezvous_message::Union::PunchHoleResponse(ph))
                    if ph.failure.enum_value()
                        == Ok(punch_hole_response::Failure::LICENSE_MISMATCH) =>
                {
                    Item::new("id", State::Fail, "key_mismatch", "")
                }
                Some(_) => Item::new("id", State::Ok, "", id_addr),
                None => Item::new("id", State::Fail, "not_qrd", "empty answer"),
            },
            Err(e) => Item::new("id", State::Fail, "not_qrd", e.to_string()),
        },
        Some(Err(e)) => Item::new("id", State::Fail, "id_unreachable", e.to_string()),
        None => Item::new("id", State::Fail, "no_answer", id_addr),
    }
}

/// Relay check: a TCP connect to its port.
async fn test_relay_tcp(relay_addr: &str) -> Item {
    match socket_client::connect_tcp(relay_addr.to_owned(), TCP_TIMEOUT_MS).await {
        Ok(_) => Item::new("relay", State::Ok, "", relay_addr),
        Err(e) => Item::new("relay", State::Fail, "relay_unreachable", e.to_string()),
    }
}

/// kcp-sys SYN: conv, src_session, dst_session (u32 LE), flag = SYN, reserved,
/// then the connection data "FRR1" + fec_k. Same bytes as tools/udpprobe.py.
fn kcp_syn() -> Vec<u8> {
    let mut p = Vec::with_capacity(19);
    p.extend_from_slice(&7u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&[1, 0]);
    p.extend_from_slice(b"FRR1");
    p.push(0);
    p
}

/// Relay UDP check: up to three KCP SYNs; any answer longer than a header means
/// UDP gets through. A failure is only a warning (TCP relay still works).
///
/// UDP 不通只算警告：会话仍可以经 TCP 中继。
async fn test_relay_udp(relay_addr: &str) -> Item {
    let udp_port = relay_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(RELAY_PORT as u16);
    // Doc 29c C-10: bounded lookup; IPv4 first, else IPv6 (F-16: an
    // IPv6-only relay was reported as "no IPv4 address"), as relay legs do.
    let target = match crate::qrd_relay::lookup_host_timeout(relay_addr).await {
        Ok(all) => match crate::qrd_relay::pick_udp_addr(all) {
            Some(a) => a,
            None => return Item::new("relay_udp", State::Warn, "udp_blocked", "no address"),
        },
        Err(e) => return Item::new("relay_udp", State::Warn, "udp_blocked", e.to_string()),
    };
    let local = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = match UdpSocket::bind(local).await {
        Ok(s) => s,
        Err(e) => return Item::new("relay_udp", State::Warn, "udp_blocked", e.to_string()),
    };
    let pkt = kcp_syn();
    let mut buf = [0u8; 2048];
    for _ in 0..3 {
        if sock.send_to(&pkt, target).await.is_err() {
            break;
        }
        if let Ok(Ok((n, _))) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
            if n > 12 {
                return Item::new("relay_udp", State::Ok, "", format!("{udp_port}/udp"));
            }
        }
    }
    Item::new(
        "relay_udp",
        State::Warn,
        "udp_blocked",
        format!("{udp_port}/udp"),
    )
}

/// Seconds since the Unix epoch (0 if the clock is before it).
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// Classify a TLS / connect error from reqwest into a reason code.
pub fn classify_http_error(e: &str) -> &'static str {
    let l = e.to_lowercase();
    // b47: hbb_common::qrd_tlspin::PinError texts.
    if l.contains("bound to a different server key") {
        return "cert_key_mismatch";
    }
    if l.contains("notvalidforname")
        || l.contains("not valid for")
        || l.contains("hostname mismatch")
    {
        "cert_name"
    } else if l.contains("certificate") || l.contains("unknownissuer") || l.contains("tls") {
        "cert_invalid"
    } else {
        "api_unreachable"
    }
}

/// Is the `/api/qrd/caps` answer signed by `key` and from a QRDeskServer?
///
/// The signature is checked before the body is parsed, so nothing in an unsigned answer
/// is believed.
///
/// 先看签名头和时间（最多差 `MAX_SKEW_SECS`），再验签名，最后才解析内容：没有通过
/// 签名的回答，内容一概不信。
pub fn check_caps(
    key: &str,
    ts: &str,
    sig: &str,
    body: &[u8],
    now: i64,
    asked: Option<(&str, &str)>,
) -> Result<(), &'static str> {
    if ts.is_empty() || sig.is_empty() {
        return Err("not_qrd");
    }
    match ts.parse::<i64>() {
        Ok(t) if (now - t).abs() <= MAX_SKEW_SECS => {}
        Ok(_) => return Err("clock_skew"),
        Err(_) => return Err("not_qrd"),
    }
    let good = match asked {
        Some((id, nonce)) => {
            qrd_api::verify_with_v2(key, "/api/qrd/caps", ts, id, nonce, sig, body)
        }
        None => qrd_api::verify_with(key, "/api/qrd/caps", ts, sig, body),
    };
    if !good {
        return Err("key_mismatch");
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| "not_qrd")?;
    if v["server"].as_str() != Some("QRDeskServer") {
        return Err("not_qrd");
    }
    Ok(())
}

/// API check: `GET /api/qrd/caps` over the strict TLS client bound to the Key;
/// the answer must be signed by that Key. Also reports the server version,
/// certificate kind / days and a measurement of each relay the server lists.
///
/// 证书必须由 CA 签发或绑定这个 Key，回答必须由这个 Key 签名；任何一项不过都算失败。
async fn test_api(api: &str, host: &str, key: &str) -> Item {
    if api.is_empty() {
        return Item::new("api", State::Fail, "api_unreachable", "");
    }
    let _ = host;
    // b47 (doc 22): an address by IP is fine -- the server's key-bound
    // certificate is checked against the Key being tested.
    let url = format!("{}/api/qrd/caps", api.trim_end_matches('/'));
    let client = match crate::hbbs_http::create_api_client_async_with_key(&url, key) {
        Ok(c) => c,
        Err(e) => return Item::new("api", State::Fail, "api_unreachable", e.to_string()),
    };
    // Who we are is told only to the server in use, never to one that is just being tried.
    let signed = (key == hbb_common::config::Config::get_option("key")
        && api == qrd_api::base_url())
    .then(qrd_api::sign_caps_request)
    .flatten();
    let resp = match qrd_api::with_signature(client.get(&url), signed.as_ref())
        .timeout(Duration::from_secs(8))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            // reqwest hides the TLS cause in the source chain.
            let mut msg = e.to_string();
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                msg.push_str(": ");
                msg.push_str(&s.to_string());
                src = s.source();
            }
            return Item::new("api", State::Fail, classify_http_error(&msg), msg);
        }
    };
    if !resp.status().is_success() {
        return Item::new(
            "api",
            State::Fail,
            "not_qrd",
            format!("HTTP {}", resp.status().as_u16()),
        );
    }
    let header = |k: &str| {
        resp.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let (ts, sig) = (header("x-qrd-ts"), header("x-qrd-sig"));
    let sig_v2 = qrd_api::is_sig_v2(resp.headers());
    // b47: which kind of certificate was accepted ("ca" / "key").
    let tls = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|i| i.peer_certificate())
        .map(tls_kind)
        .unwrap_or("");
    let body = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return Item::new("api", State::Fail, "api_unreachable", e.to_string()),
    };
    let asked = signed
        .as_ref()
        .filter(|_| sig_v2)
        .map(|s| (s.id.as_str(), s.nonce.as_str()));
    match check_caps(key, &ts, &sig, &body, now_secs(), asked) {
        Ok(()) => {
            let mut it = Item::new("api", State::Ok, "", api);
            (it.server_version, it.cert_days) = caps_extras(&body);
            it.tls = tls;
            if tls == "key" {
                // The CA certificate's days do not apply to this connection.
                it.cert_days = None;
            }
            // b45: each relay the server lists, measured from here.
            #[cfg(not(target_os = "ios"))]
            {
                let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                let relays = crate::qrd_relay_probe::parse_relays(&v["relays"]);
                if !relays.is_empty() {
                    let m = crate::qrd_relay_probe::measure_list(relays).await;
                    it.relays = crate::qrd_relay_probe::list_json(&m);
                }
            }
            it
        }
        Err(r) => Item::new("api", State::Fail, r, api),
    }
}

/// b47: "key" for a certificate bound to a server key, else "ca".
pub fn tls_kind(cert_der: &[u8]) -> &'static str {
    match hbb_common::qrd_tlspin::parse(cert_der) {
        Some(p) if p.ext.is_some() => "key",
        _ => "ca",
    }
}

/// `version` and `cert_days` of a verified caps answer (older servers send
/// no `cert_days`).
fn caps_extras(body: &[u8]) -> (String, Option<i64>) {
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    (
        v["version"].as_str().unwrap_or("").to_owned(),
        v["cert_days"].as_i64().filter(|d| *d >= 0),
    )
}

/// Run every server check of the first-run wizard and return the results in order.
pub async fn run(host: &str, key: &str, relay: &str, api: &str) -> Vec<Item> {
    if host.trim().is_empty() {
        return vec![Item::new("id", State::Fail, "no_host", "")];
    }
    if crate::common::get_rs_pk(key.trim()).is_none() {
        return vec![Item::new("id", State::Fail, "bad_key", "")];
    }
    let key = key.trim();
    let (id_addr, relay_addr, api_url) = targets(host, relay, api);
    let (a, b, c, d) = tokio::join!(
        test_id(&id_addr, key),
        test_relay_tcp(&relay_addr),
        test_relay_udp(&relay_addr),
        test_api(&api_url, host, key),
    );
    let items = vec![a, b, c, d];
    log::info!(
        "qrd_test_server {host}: {:?}",
        items
            .iter()
            .map(|i| (i.name, &i.state, i.reason))
            .collect::<Vec<_>>()
    );
    items
}

/// Results as JSON for Flutter.
pub fn to_json(items: &[Item]) -> String {
    let ok = items.iter().all(|i| i.state != State::Fail);
    json!({ "ok": ok, "items": items.iter().map(|i| i.to_json()).collect::<Vec<_>>() }).to_string()
}

/// `run` on its own runtime, returning the `to_json` result.
#[tokio::main(flavor = "current_thread")]
pub async fn run_blocking(host: String, key: String, relay: String, api: String) -> String {
    to_json(&run(&host, &key, &relay, &api).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::sodiumoxide::crypto::{hash::sha256, sign};

    #[test]
    fn key_bound_errors_and_kind() {
        // hbb_common::qrd_tlspin::PinError::WrongKey as reqwest reports it.
        assert_eq!(
            classify_http_error("error sending request: client error (Connect): certificate is bound to a different server key"),
            "cert_key_mismatch"
        );
        assert_eq!(
            classify_http_error("invalid peer certificate: UnknownIssuer"),
            "cert_invalid"
        );
        assert_eq!(tls_kind(b"not a certificate"), "ca");
    }

    #[test]
    fn caps_extras_read_version_and_cert_days() {
        let (v, d) = caps_extras(br#"{"server":"QRDeskServer","version":"1.0.0","cert_days":68}"#);
        assert_eq!((v.as_str(), d), ("1.0.0", Some(68)));
        let (v, d) = caps_extras(br#"{"server":"QRDeskServer","version":"1.0.0"}"#);
        assert_eq!((v.as_str(), d), ("1.0.0", None));
        assert_eq!(caps_extras(br#"{"cert_days":-1}"#).1, None);
        assert_eq!(caps_extras(b"junk"), (String::new(), None));
    }

    #[test]
    fn host_parsing() {
        assert_eq!(host_only("example.net:41116"), "example.net");
        assert_eq!(host_only("example.net"), "example.net");
        assert_eq!(host_only("192.0.2.1:41116"), "192.0.2.1");
        assert_eq!(host_only("[2001:db8::1]:41116"), "2001:db8::1");
        assert!(is_ip_host("192.0.2.1:41116"));
        assert!(is_ip_host("[2001:db8::1]:41116"));
        assert!(!is_ip_host("example.net:41116"));
        assert!(api_host_is_ip("https://192.0.2.1:41120"));
        assert!(api_host_is_ip("https://[2001:db8::1]:41120"));
        assert!(!api_host_is_ip("https://rs.example:41120"));
        assert!(!api_host_is_ip("http://192.0.2.1:41118"));
    }

    #[test]
    fn derived_targets() {
        let (id, relay, api) = targets("rs.example:41116", "", "");
        assert_eq!(id, "rs.example:41116");
        assert_eq!(relay, "rs.example:41117");
        assert_eq!(api, "https://rs.example:41120");
        let (id, relay, _) = targets("rs.example", "relay.example", "");
        assert_eq!(id, format!("rs.example:{RENDEZVOUS_PORT}"));
        assert_eq!(relay, format!("relay.example:{RELAY_PORT}"));
        let (_, _, api) = targets("rs.example:41116", "", "https://api.example");
        assert_eq!(api, "https://api.example");
    }

    #[test]
    fn http_error_reasons() {
        assert_eq!(
            classify_http_error("invalid peer certificate: NotValidForName"),
            "cert_name"
        );
        assert_eq!(
            classify_http_error("invalid peer certificate: UnknownIssuer"),
            "cert_invalid"
        );
        assert_eq!(
            classify_http_error("error trying to connect: Connection refused"),
            "api_unreachable"
        );
    }

    #[test]
    fn caps_signature_and_key() {
        let (pk, sk) = sign::gen_keypair();
        let (pk2, _) = sign::gen_keypair();
        let key = crate::encode64(pk.0);
        let wrong = crate::encode64(pk2.0);
        let body = br#"{"server":"QRDeskServer","api":3,"features":[]}"#;
        let now = 1_800_000_000i64;
        let ts = now.to_string();
        let hexd: String = sha256::hash(body)
            .0
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        let msg = format!("QRD1R\n/api/qrd/caps\n{ts}\n{hexd}");
        let sig = crate::encode64(sign::sign_detached(msg.as_bytes(), &sk).to_bytes());
        assert_eq!(check_caps(&key, &ts, &sig, body, now, None), Ok(()));
        assert_eq!(
            check_caps(&wrong, &ts, &sig, body, now, None),
            Err("key_mismatch")
        );
        assert_eq!(
            check_caps(&key, &ts, &sig, body, now + 3600, None),
            Err("clock_skew")
        );
        assert_eq!(check_caps(&key, "", "", body, now, None), Err("not_qrd"));
        // The kind that is bound to who asked, and to this very request.
        let v2 = qrd_api::response_message_v2("/api/qrd/caps", &ts, "111", "n1", body);
        let sig2 = crate::encode64(sign::sign_detached(&v2, &sk).to_bytes());
        let asked = |a| check_caps(&key, &ts, &sig2, body, now, a);
        assert_eq!(asked(Some(("111", "n1"))), Ok(()));
        assert_eq!(asked(Some(("222", "n1"))), Err("key_mismatch"));
        assert_eq!(asked(Some(("111", "n2"))), Err("key_mismatch"));
        assert_eq!(asked(None), Err("key_mismatch"));
        let other = br#"{"server":"other","api":3}"#;
        let hexo: String = sha256::hash(other)
            .0
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        let msgo = format!("QRD1R\n/api/qrd/caps\n{ts}\n{hexo}");
        let sigo = crate::encode64(sign::sign_detached(msgo.as_bytes(), &sk).to_bytes());
        assert_eq!(
            check_caps(&key, &ts, &sigo, other, now, None),
            Err("not_qrd")
        );
    }

    #[test]
    fn no_built_in_server() {
        assert!(hbb_common::config::RENDEZVOUS_SERVERS.is_empty());
        assert!(hbb_common::config::RS_PUB_KEY.is_empty());
    }

    #[test]
    fn empty_input_fails_fast() {
        let r = run_blocking("".into(), "".into(), "".into(), "".into());
        assert!(r.contains("\"no_host\""));
        let r = run_blocking(
            "rs.example".into(),
            "not-a-key".into(),
            "".into(),
            "".into(),
        );
        assert!(r.contains("\"bad_key\""));
    }

    /// Live check, run by hand: QRD_TEST_HOST=host:port QRD_TEST_KEY=... cargo test
    /// --lib qrd_server_test::tests::live -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live() {
        let host = std::env::var("QRD_TEST_HOST").unwrap_or_default();
        let key = std::env::var("QRD_TEST_KEY").unwrap_or_default();
        println!("{}", run_blocking(host, key, "".into(), "".into()));
    }

    /// A local fake ID server: answers the first frame with `answer` (raw
    /// bytes; `None` closes the connection instead). Returns its address.
    async fn fake_id(answer: Option<Vec<u8>>) -> String {
        let l = hbb_common::tcp::new_listener("127.0.0.1:0", false)
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, a) = l.accept().await.unwrap();
            let mut f = hbb_common::tcp::FramedStream::from(s, a);
            let _ = f.next().await;
            if let Some(b) = answer {
                let _ = f.send_bytes(b.into()).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        addr.to_string()
    }

    /// A port nothing listens on.
    fn closed_port() -> String {
        format!("127.0.0.1:{}", crate::common::qrd_unused_port())
    }

    fn answer(u: rendezvous_message::Union) -> Vec<u8> {
        let mut m = RendezvousMessage::new();
        m.union = Some(u);
        m.write_to_bytes().unwrap()
    }

    #[hbb_common::tokio::test]
    async fn id_check_branches() {
        let it = test_id(&closed_port(), "k").await;
        assert_eq!(
            (it.state.clone(), it.reason),
            (State::Fail, "id_unreachable")
        );

        let mismatch = answer(rendezvous_message::Union::PunchHoleResponse(
            PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            },
        ));
        let it = test_id(&fake_id(Some(mismatch)).await, "k").await;
        assert_eq!((it.state.clone(), it.reason), (State::Fail, "key_mismatch"));

        // Any other answer (here: ID does not exist) means the key was accepted.
        let offline = answer(rendezvous_message::Union::PunchHoleResponse(
            PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            },
        ));
        let it = test_id(&fake_id(Some(offline)).await, "k").await;
        assert_eq!(it.state, State::Ok);

        // Something that is not a rendezvous message: not our server.
        let it = test_id(&fake_id(Some(vec![0xff; 7])).await, "k").await;
        assert_eq!((it.state.clone(), it.reason), (State::Fail, "not_qrd"));

        // Hung up without answering.
        let it = test_id(&fake_id(None).await, "k").await;
        assert_eq!(it.state, State::Fail);
        assert!(
            ["no_answer", "id_unreachable"].contains(&it.reason),
            "{}",
            it.reason
        );
    }

    #[hbb_common::tokio::test]
    async fn relay_check_branches() {
        let it = test_relay_tcp(&closed_port()).await;
        assert_eq!(
            (it.state.clone(), it.reason),
            (State::Fail, "relay_unreachable")
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let it = test_relay_tcp(&l.local_addr().unwrap().to_string()).await;
        assert_eq!(it.state, State::Ok);

        // UDP: a relay that answers the SYN is ok; silence is only a warning.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            if let Ok((_, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&[0u8; 24], from).await;
            }
        });
        let it = test_relay_udp(&echo_addr).await;
        assert_eq!(it.state, State::Ok);
        let mute = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let it = test_relay_udp(&mute.local_addr().unwrap().to_string()).await;
        assert_eq!((it.state.clone(), it.reason), (State::Warn, "udp_blocked"));
    }

    /// With no server configured nothing has a target to talk to.
    /// Only meaningful under an empty config (run-tests.sh uses a throwaway
    /// HOME); skipped on a machine with a configured QRDesk.
    #[test]
    fn empty_server_has_no_targets() {
        use hbb_common::config::Config;
        if !Config::get_option("custom-rendezvous-server").is_empty() {
            eprintln!("skipped: a server is configured in this HOME");
            return;
        }
        assert!(Config::get_rendezvous_servers().is_empty());
        assert_eq!(Config::get_rendezvous_server(), "");
        assert_eq!(
            crate::common::get_api_server(String::new(), String::new()),
            ""
        );
    }

    /// 11 #8: the start-up probes the rendezvous loop runs return at once
    /// with no server, without dialling anything or writing the config.
    #[test]
    fn empty_server_probes_do_not_dial() {
        use hbb_common::config::Config;
        if !Config::get_option("custom-rendezvous-server").is_empty() {
            eprintln!("skipped: a server is configured in this HOME");
            return;
        }
        let t = std::time::Instant::now();
        assert!(matches!(crate::common::test_nat_type_(), Ok(false)));
        crate::common::test_rendezvous_server_();
        assert!(
            t.elapsed() < std::time::Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(Config::get_option("local-ip-addr"), "");
        assert_eq!(Config::get_nat_type(), 0);
    }

    #[test]
    fn kcp_syn_bytes() {
        let p = kcp_syn();
        assert_eq!(p.len(), 19);
        assert_eq!(&p[..4], &[7, 0, 0, 0]);
        assert_eq!(p[12], 1);
        assert_eq!(&p[14..18], b"FRR1");
    }
}
