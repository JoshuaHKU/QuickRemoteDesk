//! 13 P4: punching a new direct path inside a running session.
//!
//! A session that ended up on the relay (or whose network changed) can try
//! UDP hole punching again without the rendezvous server brokering it: the
//! two sides swap their UDP endpoints over the session's own (authenticated)
//! control frames and punch at the same time.
//!
//! - IPv6: the global address the kernel picks for the route out (no NAT).
//! - IPv4: the public mapping of a fresh UDP socket, as the rendezvous server
//!   saw it (`TestNatResponse.qrd_addr`, QRDeskServer b42+; an older server
//!   answers without it and IPv4 is skipped).
//!
//! Protocol (JSON control frames, see `qrd_pathfinder`):
//! - controller `req` gains `"p": {"v4": "ip:port", "v6": "[ip]:port"}`;
//! - controlled `offer` gains `"p": {"v4": …, "v6": …, "s": "<hex secret>"}`.
//!
//! Both sides `connect` one socket per address family to the other side's
//! endpoint and send empty datagrams until one arrives. The controller then
//! opens KCP (the controlled side accepts) and presents
//! `qrd_candidates::preamble(secret)` as on a private candidate. Peers that do
//! not know `"p"` ignore it, so either side may be older.

use crate::qrd_candidates::{preamble, preamble_ok, Conn, SECRET_LEN};
use hbb_common::{
    anyhow::anyhow,
    bail,
    config::{Config, RENDEZVOUS_PORT},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    socket_client::check_port,
    tokio::{
        self,
        net::UdpSocket,
        time::{timeout, Instant},
    },
    AddrMangle, ResultType,
};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

/// How long the controller punches before giving up on one endpoint.
pub const PUNCH_WAIT: Duration = Duration::from_secs(5);
/// How long the controlled side keeps a punch socket open: the controller
/// tries private candidates first (`qrd_pathfinder::CONNECT_WAIT`), then
/// punches.
pub const ACCEPT_WAIT: Duration = Duration::from_secs(10);
/// Asking the rendezvous server for our public UDP mapping.
const REFLECT_WAIT: Duration = Duration::from_millis(900);

/// Re-punching is on unless UDP is off altogether or `qrd-repunch = N`.
pub fn enabled() -> bool {
    !crate::is_udp_disabled() && Config::get_option("qrd-repunch") != "N"
}

/// Our UDP endpoints for one attempt; each socket serves one peer endpoint.
#[derive(Default)]
pub struct Local {
    /// A fresh IPv4 socket and its public mapping as the rendezvous server saw it.
    pub v4: Option<(Arc<UdpSocket>, SocketAddr)>,
    /// The IPv6 punch socket and its local address (reachable as is).
    pub v6: Option<(Arc<UdpSocket>, SocketAddr)>,
}

impl Local {
    /// No endpoint at all (nothing to punch with).
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }

    /// `{"v4": …, "v6": …}` with the families we have.
    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        if let Some((_, a)) = &self.v4 {
            m.insert("v4".into(), json!(a.to_string()));
        }
        if let Some((_, a)) = &self.v6 {
            m.insert("v6".into(), json!(a.to_string()));
        }
        Value::Object(m)
    }
}

/// The peer's endpoints from a `"p"` object, each checked for its family.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Remote {
    /// The peer's public IPv4 endpoint.
    pub v4: Option<SocketAddr>,
    /// The peer's global IPv6 endpoint.
    pub v6: Option<SocketAddr>,
}

impl Remote {
    /// Reads `{"v4": …, "v6": …}`; an endpoint of the wrong family or not
    /// usable as a public endpoint is dropped.
    pub fn from_json(v: &Value) -> Self {
        let get = |k: &str| -> Option<SocketAddr> {
            v.get(k)?
                .as_str()?
                .parse::<SocketAddr>()
                .ok()
                .filter(usable_remote)
        };
        Remote {
            v4: get("v4").filter(|a| a.is_ipv4()),
            v6: get("v6").filter(|a| a.is_ipv6()),
        }
    }

    /// No endpoint at all (nothing to punch with).
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

/// A public IPv4 address: not private, CGNAT, loopback, link-local,
/// documentation, multicast, broadcast or reserved.
pub fn public_v4(v: &Ipv4Addr) -> bool {
    let o = v.octets();
    !(v.is_private()
        || v.is_loopback()
        || v.is_link_local()
        || v.is_unspecified()
        || v.is_multicast()
        || v.is_broadcast()
        || v.is_documentation()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xc0) == 64))
}

/// What we will punch towards: a public IPv4 or global IPv6 endpoint.
pub fn usable_remote(a: &SocketAddr) -> bool {
    a.port() != 0
        && match a.ip() {
            IpAddr::V4(v) => public_v4(&v),
            IpAddr::V6(v) => v.to_ipv4_mapped().is_none() && crate::is_usable_ipv6(&v),
        }
}

/// Our endpoints for the families wanted (and allowed by the punch switches).
pub async fn gather(want_v4: bool, want_v6: bool) -> Local {
    let v6 = async {
        if !want_v6 || !crate::get_ipv6_punch_enabled() {
            return None;
        }
        crate::test_ipv6().await;
        let (s, _) = crate::get_ipv6_socket().await?;
        let a = s.local_addr().ok()?;
        Some((s, a))
    };
    let v4 = async {
        if !want_v4 || !crate::get_udp_punch_enabled() {
            return None;
        }
        reflexive_v4().await
    };
    let (v4, v6) = hbb_common::futures::join!(v4, v6);
    Local { v4, v6 }
}

/// A fresh IPv4 UDP socket and its public mapping, from the rendezvous server.
async fn reflexive_v4() -> Option<(Arc<UdpSocket>, SocketAddr)> {
    let (server, _, _) = crate::get_rendezvous_server(1_000).await;
    if server.is_empty() {
        return None;
    }
    let target = check_port(server, RENDEZVOUS_PORT);
    let server = tokio::net::lookup_host(target)
        .await
        .ok()?
        .find(|a| a.is_ipv4())?;
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .await
        .ok()?;
    let mut msg = RendezvousMessage::new();
    msg.set_test_nat_request(TestNatRequest::default());
    let data = msg.write_to_bytes().ok()?;
    let deadline = Instant::now() + REFLECT_WAIT;
    let mut gap = Duration::from_millis(60);
    let mut buf = [0u8; 1500];
    loop {
        sock.send_to(&data, server).await.ok();
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let wait = gap.min(deadline - now);
        let until = now + wait;
        // Read everything that arrives within this gap.
        while let Ok(Ok((n, from))) = tokio::time::timeout_at(until, sock.recv_from(&mut buf)).await
        {
            if from != server {
                continue;
            }
            let Ok(m) = RendezvousMessage::parse_from_bytes(&buf[..n]) else {
                continue;
            };
            if let Some(rendezvous_message::Union::TestNatResponse(r)) = m.union {
                let Some(a) = reflexive_from(&r.qrd_addr) else {
                    log::info!("repunch: the server does not report UDP addresses");
                    return None;
                };
                return Some((Arc::new(sock), a));
            }
        }
        gap = (gap * 2).min(Duration::from_millis(300));
    }
}

/// The public address in a `TestNatResponse.qrd_addr`, if it is one.
pub fn reflexive_from(b: &[u8]) -> Option<SocketAddr> {
    if b.is_empty() {
        return None;
    }
    let a = AddrMangle::decode(b);
    match a.ip() {
        IpAddr::V4(v) if a.port() != 0 && public_v4(&v) => Some(a),
        _ => None,
    }
}

/// Socket / peer endpoint / path label for each family both sides have.
pub fn pairs(local: Local, remote: Remote) -> Vec<(Arc<UdpSocket>, SocketAddr, &'static str)> {
    let mut v = Vec::new();
    if let (Some((s, _)), Some(r)) = (local.v6, remote.v6) {
        v.push((s, r, "IPv6"));
    }
    if let (Some((s, _)), Some(r)) = (local.v4, remote.v4) {
        v.push((s, r, "UDP"));
    }
    v
}

/// A new per-attempt secret.
pub fn new_secret() -> Vec<u8> {
    hbb_common::sodiumoxide::randombytes::randombytes(SECRET_LEN)
}

/// Mask for logs (same as candidate addresses).
fn mask(a: &SocketAddr) -> String {
    crate::qrd_candidates::mask_ip(a.ip())
}

/// Controller side: punch to `peer`, open KCP, present the preamble.
pub async fn connect(
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    secret: Vec<u8>,
    label: &'static str,
) -> ResultType<Conn> {
    let tm = std::time::Instant::now();
    sock.connect(peer).await?;
    match timeout(PUNCH_WAIT, crate::punch_udp(sock.clone(), false)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            log::info!("repunch: {} punch to {} failed: {}", label, mask(&peer), e);
            return Err(e);
        }
        Err(_) => {
            log::info!(
                "repunch: {} punch to {}: nothing back within {:?}",
                label,
                mask(&peer),
                PUNCH_WAIT
            );
            bail!("{} punch timed out", label);
        }
    }
    let (kcp, mut s) = crate::kcp_stream::KcpStream::connect_qrd_data(
        sock,
        Duration::from_millis(400),
        3,
        crate::kcp_stream::QrdKcpOpts::from_config(),
        hbb_common::bytes::Bytes::new(),
    )
    .await?;
    s.send_raw(preamble(&secret)).await?;
    log::info!(
        "repunch: {} path to {} in {:?}",
        label,
        mask(&peer),
        tm.elapsed()
    );
    Ok((s, Some(kcp), label))
}

/// Controlled side: punch to `peer`, accept KCP, check the preamble.
pub async fn accept(
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    secret: Vec<u8>,
    label: &'static str,
) -> ResultType<(hbb_common::Stream, crate::kcp_stream::KcpStream)> {
    sock.connect(peer).await?;
    let first = match timeout(ACCEPT_WAIT, crate::punch_udp(sock.clone(), true)).await {
        Ok(Ok(Some(f))) => f,
        Ok(Ok(None)) => bail!("no datagram"),
        Ok(Err(e)) => return Err(e),
        Err(_) => bail!("{} punch from {}: nobody came", label, mask(&peer)),
    };
    let (kcp, mut s) = crate::kcp_stream::KcpStream::accept_fast(
        sock,
        Duration::from_secs(2),
        &first,
        crate::kcp_stream::QrdKcpOpts::from_config(),
    )
    .await?;
    match s.next_timeout(2_000).await {
        Some(Ok(f)) if preamble_ok(&f, &secret) => {
            log::info!("repunch: {} path from {}", label, mask(&peer));
            Ok((s, kcp))
        }
        _ => Err(anyhow!(
            "{} path from {} without a valid preamble",
            label,
            mask(&peer)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_endpoints_are_punched() {
        for ok in ["8.8.8.8:5000", "[2400:cb00::1]:5000"] {
            assert!(usable_remote(&ok.parse().unwrap()), "{}", ok);
        }
        for bad in [
            "192.168.1.2:5000",
            "10.0.0.1:5000",
            "100.64.1.1:5000",
            "127.0.0.1:5000",
            "169.254.1.1:5000",
            "0.0.0.0:5000",
            "224.0.0.1:5000",
            "255.255.255.255:5000",
            "203.0.113.5:5000",
            "8.8.8.8:0",
            "[::1]:5000",
            "[fe80::1]:5000",
            "[fd00::1]:5000",
            "[2001:db8::1]:5000",
            "[::ffff:8.8.8.8]:5000",
        ] {
            assert!(!usable_remote(&bad.parse().unwrap()), "{}", bad);
        }
    }

    #[test]
    fn remote_keeps_each_family_in_its_slot() {
        let r = Remote::from_json(&json!({"v4": "8.8.8.8:1", "v6": "[2400:cb00::1]:2"}));
        assert_eq!(r.v4, Some("8.8.8.8:1".parse().unwrap()));
        assert_eq!(r.v6, Some("[2400:cb00::1]:2".parse().unwrap()));
        let swapped = Remote::from_json(&json!({"v4": "[2400:cb00::1]:2", "v6": "8.8.8.8:1"}));
        assert!(swapped.is_empty());
        assert!(Remote::from_json(&json!({"v4": "10.0.0.1:1", "v6": 7})).is_empty());
        assert!(Remote::from_json(&Value::Null).is_empty());
    }

    #[test]
    fn reflexive_address_must_be_public_ipv4() {
        let enc = |s: &str| AddrMangle::encode(s.parse().unwrap());
        assert_eq!(
            reflexive_from(&enc("8.8.8.8:4000")),
            Some("8.8.8.8:4000".parse().unwrap())
        );
        assert_eq!(reflexive_from(&enc("192.168.1.1:4000")), None);
        assert_eq!(reflexive_from(&[]), None);
    }

    /// Both ends over loopback (the address checks are for the offer; here
    /// the sockets are paired directly): punch, KCP, preamble.
    #[tokio::test]
    async fn punch_and_kcp_over_loopback() {
        let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let secret = new_secret();
        let s2 = secret.clone();
        let ctl = tokio::spawn(async move { accept(b, aa, s2, "UDP").await });
        let (mut s, kcp, label) = connect(a, ba, secret, "UDP").await.unwrap();
        assert_eq!(label, "UDP");
        assert!(kcp.is_some());
        let (mut peer, _k) = ctl.await.unwrap().unwrap();
        s.send_raw(b"hello".to_vec()).await.unwrap();
        let got = peer.next_timeout(2_000).await.unwrap().unwrap();
        assert_eq!(&got[..], b"hello");
    }

    #[tokio::test]
    async fn wrong_secret_is_refused() {
        let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let ctl = tokio::spawn(async move { accept(b, aa, new_secret(), "UDP").await });
        let _c = connect(a, ba, new_secret(), "UDP").await.unwrap();
        assert!(ctl.await.unwrap().is_err());
    }
}
