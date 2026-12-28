//! Doc 60 step 1: how the NAT in front of us treats UDP.
//!
//! The upstream NAT test (`common::test_nat_type`) compares two TCP connections, but
//! hole punching here is UDP, and many NATs treat the two differently. This module asks
//! the rendezvous server for the public address of one UDP socket from two of its ports
//! (`port` and `port - 1`; QRDeskServer answers UDP on the second since doc 60). The same
//! public port both times means a peer can be told where to send; a different one means
//! the port it is told is wrong, and only a peer with an open port can be reached.
//!
//! An older server, or a router that does not forward UDP `port - 1`, leaves the kind
//! unknown; callers then keep what they did before (the TCP result).
//!
//! 文档 60 第 1 步：我方 NAT 怎样对待 UDP。上游的检测比较两次 TCP 连接，而这里打洞用的是 UDP，
//! 两者在很多 NAT 上处理不同。这里用同一个 UDP socket 向服务端的两个端口（`port` 与 `port - 1`）
//! 各问一次公网地址：两次端口相同，对方就能按告知的端口打过来；不同则告知的端口是错的，只有开放了
//! 端口的对方才连得上。旧服务端或路由器没有转发 `port - 1` 时结果为未知，调用者照旧用 TCP 的结果。

use hbb_common::{
    config::RENDEZVOUS_PORT,
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    socket_client::check_port,
    tokio::{self, net::UdpSocket, time::Instant},
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Mutex,
    time::Duration,
};

/// Asking the rendezvous server for our public UDP mapping.
const REFLECT_WAIT: Duration = Duration::from_millis(900);
/// After the first answer, how much longer the second port may take.
const SECOND_WAIT: Duration = Duration::from_millis(250);
/// A result is used this long, on the network it was measured on.
const FRESH: Duration = Duration::from_secs(3600);

/// The UDP port mapping of the NAT in front of us (RFC 4787 terms).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mapping {
    /// Not measured.
    #[default]
    Unknown,
    /// One public port for every destination (endpoint-independent, or no NAT).
    Fixed,
    /// Another public port per destination ("symmetric").
    Varies,
}

impl Mapping {
    /// The word used in control frames and in the log.
    pub fn name(self) -> &'static str {
        match self {
            Mapping::Unknown => "unknown",
            Mapping::Fixed => "fixed",
            Mapping::Varies => "varies",
        }
    }

    /// Reads [`Mapping::name`]; anything else is unknown.
    pub fn from_name(s: &str) -> Self {
        match s {
            "fixed" => Mapping::Fixed,
            "varies" => Mapping::Varies,
            _ => Mapping::Unknown,
        }
    }
}

lazy_static::lazy_static! {
    /// The last known result, the network it belongs to and when it was measured.
    static ref LAST: Mutex<Option<(Mapping, String, Instant)>> = Mutex::new(None);
}

/// The mapping measured last on the present network, if recent.
pub fn current() -> Mapping {
    match LAST.lock().unwrap().as_ref() {
        Some((m, net, at))
            if at.elapsed() < FRESH && *net == crate::qrd_pathfinder::net_fingerprint() =>
        {
            *m
        }
        _ => Mapping::Unknown,
    }
}

/// Remembers a result; an unknown one never replaces a known one.
fn note(m: Mapping) {
    if m == Mapping::Unknown {
        return;
    }
    let before = current();
    *LAST.lock().unwrap() = Some((m, crate::qrd_pathfinder::net_fingerprint(), Instant::now()));
    if before != m {
        log::info!("UDP NAT: public port {}", m.name());
    }
}

/// The NAT type to use for a UDP punch: the UDP result when there is one, else `tcp`
/// (`NatType` as a number).
///
/// UDP 打洞该用的 NAT 类型：有 UDP 结果就用它，否则用 TCP 的结果。
pub fn for_udp(tcp: i32) -> i32 {
    decide(current(), tcp)
}

/// [`for_udp`] without the global state.
fn decide(udp: Mapping, tcp: i32) -> i32 {
    match udp {
        Mapping::Unknown => tcp,
        Mapping::Fixed => NatType::ASYMMETRIC as i32,
        Mapping::Varies => NatType::SYMMETRIC as i32,
    }
}

/// Measures now with a socket of its own, unless punching is off (then nothing changes).
pub async fn refresh() {
    if !crate::qrd_repunch::enabled() {
        return;
    }
    let any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    if let Ok(s) = UdpSocket::bind(any).await {
        reflexive(&s).await;
    }
}

/// The public IPv4 address of `sock` as the rendezvous server sees it, and how the port
/// behaves. Only answers from the server's own address count. `None` on a timeout or
/// with a server that does not report addresses. The address is valid for this socket
/// only.
///
/// `sock` 的公网 IPv4 地址（由服务端告知）和端口特性。只收服务端地址发来的应答；超时或服务端不支持时
/// 返回 `None`。返回的地址只对这个 socket 有效，打洞必须用同一个。
pub async fn reflexive(sock: &UdpSocket) -> Option<(SocketAddr, Mapping)> {
    let (server, _, _) = crate::get_rendezvous_server(1_000).await;
    if server.is_empty() {
        return None;
    }
    let first = tokio::net::lookup_host(check_port(server, RENDEZVOUS_PORT))
        .await
        .ok()?
        .find(|a| a.is_ipv4())?;
    let second = SocketAddr::new(first.ip(), first.port().wrapping_sub(1));
    let r = ask(sock, first, second, public).await;
    if let Some((_, m)) = &r {
        note(*m);
    }
    r
}

/// Whether the server's answer is an address a peer could use.
fn public(a: &SocketAddr) -> bool {
    matches!(a.ip(), IpAddr::V4(v) if a.port() != 0 && crate::qrd_repunch::public_v4(&v))
}

/// Asks both server ports until the first has answered and the second has too or had
/// [`SECOND_WAIT`] for it.
async fn ask(
    sock: &UdpSocket,
    first: SocketAddr,
    second: SocketAddr,
    ok: fn(&SocketAddr) -> bool,
) -> Option<(SocketAddr, Mapping)> {
    let mut msg = RendezvousMessage::new();
    msg.set_test_nat_request(TestNatRequest::default());
    let data = msg.write_to_bytes().ok()?;
    let mut end = Instant::now() + REFLECT_WAIT;
    let mut gap = Duration::from_millis(60);
    let (mut mine, mut other): (Option<SocketAddr>, Option<SocketAddr>) = (None, None);
    let mut buf = [0u8; 1500];
    while mine.is_none() || other.is_none() {
        if mine.is_none() {
            sock.send_to(&data, first).await.ok();
        }
        if other.is_none() {
            sock.send_to(&data, second).await.ok();
        }
        let now = Instant::now();
        if now >= end {
            break;
        }
        let until = now + gap.min(end - now);
        // Read everything that arrives within this gap.
        loop {
            let (n, from) = match tokio::time::timeout_at(until, sock.recv_from(&mut buf)).await {
                Ok(Ok(x)) => x,
                // Windows reports an ICMP "unreachable" for an earlier datagram here.
                Ok(Err(_)) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    if Instant::now() >= until {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            };
            if from != first && from != second {
                continue;
            }
            let Some(rendezvous_message::Union::TestNatResponse(r)) =
                RendezvousMessage::parse_from_bytes(&buf[..n])
                    .ok()
                    .and_then(|m| m.union)
            else {
                continue;
            };
            let a = if r.qrd_addr.is_empty() {
                None
            } else {
                Some(hbb_common::AddrMangle::decode(&r.qrd_addr)).filter(ok)
            };
            if from == second {
                other = other.or(a);
            } else if let Some(a) = a {
                if mine.is_none() {
                    mine = Some(a);
                    end = end.min(Instant::now() + SECOND_WAIT);
                }
            } else {
                log::info!("UDP NAT: the server does not report a public IPv4 address");
                return None;
            }
            if mine.is_some() && other.is_some() {
                break;
            }
        }
        gap = (gap * 2).min(Duration::from_millis(300));
    }
    let a = mine?;
    let m = match other {
        None => Mapping::Unknown,
        Some(b) if a == b => Mapping::Fixed,
        Some(_) => Mapping::Varies,
    };
    Some((a, m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::AddrMangle;

    /// A server port that tells everyone they are `says`; `None` never answers.
    async fn server(says: Option<&'static str>) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((_, from)) = s.recv_from(&mut buf).await {
                let Some(says) = says else { continue };
                let mut m = RendezvousMessage::new();
                m.set_test_nat_response(TestNatResponse {
                    qrd_addr: AddrMangle::encode(says.parse().unwrap()).into(),
                    ..Default::default()
                });
                s.send_to(&m.write_to_bytes().unwrap(), from).await.ok();
            }
        });
        at
    }

    async fn kind(a: Option<&'static str>, b: Option<&'static str>) -> Option<(String, Mapping)> {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        ask(&s, server(a).await, server(b).await, public)
            .await
            .map(|(a, m)| (a.to_string(), m))
    }

    #[tokio::test]
    async fn qrd_nat_two_ports_tell_the_kind() {
        let x = || "8.8.8.8:4000".to_owned();
        assert_eq!(
            kind(Some("8.8.8.8:4000"), Some("8.8.8.8:4000")).await,
            Some((x(), Mapping::Fixed))
        );
        assert_eq!(
            kind(Some("8.8.8.8:4000"), Some("8.8.8.8:4001")).await,
            Some((x(), Mapping::Varies))
        );
        // An older server: only the main port answers, after a short extra wait.
        let t = Instant::now();
        assert_eq!(
            kind(Some("8.8.8.8:4000"), None).await,
            Some((x(), Mapping::Unknown))
        );
        assert!(
            t.elapsed() < Duration::from_millis(700),
            "{:?}",
            t.elapsed()
        );
        // A private or CGNAT address is of no use to a peer.
        assert_eq!(kind(Some("192.168.1.1:4000"), None).await, None);
        assert_eq!(kind(None, Some("8.8.8.8:4000")).await, None);
    }

    #[test]
    fn qrd_nat_udp_result_wins_over_tcp() {
        let (sym, asym) = (NatType::SYMMETRIC as i32, NatType::ASYMMETRIC as i32);
        assert_eq!(decide(Mapping::Unknown, sym), sym);
        assert_eq!(decide(Mapping::Fixed, sym), asym);
        assert_eq!(decide(Mapping::Varies, asym), sym);
        for m in [Mapping::Unknown, Mapping::Fixed, Mapping::Varies] {
            assert_eq!(Mapping::from_name(m.name()), m);
        }
    }
}
