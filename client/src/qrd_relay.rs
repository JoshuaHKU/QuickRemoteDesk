//! legacy 1.9: relay legs over KCP/UDP.
//!
//! legacy server 1.9.1 also listens for KCP on the relay's port number (UDP).
//! Both sides of a relayed session -- the controller in `Client::create_relay`
//! and the controlled side in `server::create_relay_connection_` -- open their
//! leg with `connect_best`: a TCP connect and a KCP handshake start together,
//! and KCP is used when its handshake succeeds within `KCP_BUDGET_MS`.
//!
//! Nothing is sent on either transport before that choice: `RequestRelay` on
//! both would register the uuid twice and pair the side with itself. The TCP
//! connection that loses is closed without having sent a byte, which the relay
//! drops at once.
//!
//! A relay that does not answer over UDP (older server, UDP blocked) is
//! remembered for `FORGET_AFTER`, so it costs the wait once, not on every
//! connection. The handshake itself takes at most `KCP_BUDGET_MS`; once TCP is
//! ready, KCP (name lookup included) gets `KCP_WAIT_AFTER_TCP` more and no longer.
//!
//! Options (either side): `qrd-relay-kcp=N` turns it off;
//! `qrd-relay-kcp-fec=<k>` (0..=16, default 0 = off) adds one XOR parity
//! datagram per k on this leg. The relay mirrors whatever the client asks for.
//!
//! 经 KCP/UDP 连中继（旧版 1.9 起）。会话两端各自用 `connect_best` 连自己那条中继腿：TCP 连接和
//! KCP 握手同时开始，KCP 在时限内成功就用 KCP，否则用 TCP。
//!
//! 关键前提：选定之前，两条传输上都不能发 `RequestRelay`——两边都发会把同一个 uuid 登记两次，
//! 让这一端与自己配成一对。落选的 TCP 一个字节都没发就关闭，中继会立即丢弃它。
//!
//! 中继不应答 UDP（旧版服务端或 UDP 被封）时记住 `FORGET_AFTER`，期间直接用 TCP。
//! 选项（任一端）：`qrd-relay-kcp=N` 关闭；`qrd-relay-kcp-fec` 设纠错分组大小，默认 0 为关。

use crate::kcp_stream::{KcpStream, QrdKcpOpts};
use hbb_common::{
    bytes::Bytes,
    config::Config,
    log,
    tokio::{self, net::UdpSocket},
    ResultType, Stream,
};
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The relay's hello, carried in the KCP SYN: `FRR1 || fec_k`.
const HELLO: &[u8; 4] = b"FRR1";
const SYN_TIMEOUT_MS: u64 = 250;
const SYN_ATTEMPTS: u32 = 2;
/// Upper bound of the KCP attempt (SYN_ATTEMPTS x SYN_TIMEOUT_MS).
pub const KCP_BUDGET_MS: u64 = SYN_TIMEOUT_MS * SYN_ATTEMPTS as u64;
const FORGET_AFTER: Duration = Duration::from_secs(600);
/// How long `connect_best` still waits for KCP once TCP is ready.
const KCP_WAIT_AFTER_TCP: Duration = Duration::from_millis(KCP_BUDGET_MS + 300);
/// Doc 29c C-10: a DNS answer that takes longer is treated as no answer.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

lazy_static::lazy_static! {
    /// Relay target -> when its UDP side last failed to answer.
    static ref NO_UDP: Mutex<HashMap<String, Instant>> = Default::default();
}

#[cfg(test)]
thread_local! {
    /// The relay is on this machine and does answer over UDP: a busy machine must not make this
    /// thread's connections fall back to TCP.
    pub static PATIENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How long KCP may take once TCP is ready, for this thread's connections.
    static AFTER_TCP: std::cell::Cell<Duration> = const { std::cell::Cell::new(KCP_WAIT_AFTER_TCP) };
}

/// How long a KCP handshake may take, and how long it may take once TCP is ready.
fn waits() -> (Duration, Duration) {
    #[cfg(test)]
    if PATIENT.with(|p| p.get()) {
        return (Duration::from_secs(120), Duration::from_secs(120));
    }
    #[cfg(test)]
    let after_tcp = AFTER_TCP.with(|w| w.get());
    #[cfg(not(test))]
    let after_tcp = KCP_WAIT_AFTER_TCP;
    (Duration::from_millis(SYN_TIMEOUT_MS), after_tcp)
}

/// Whether relay over UDP (KCP) may be used for this connection.
pub fn enabled() -> bool {
    Config::get_option("qrd-relay-kcp") != "N"
}

/// FEC group size for the KCP leg from `qrd-relay-kcp-fec` (0 = off, at most 16).
fn fec_k() -> u8 {
    Config::get_option("qrd-relay-kcp-fec")
        .trim()
        .parse::<u8>()
        .map(|k| k.min(16))
        .unwrap_or(0)
}

/// Whether `target` failed over UDP within `FORGET_AFTER` (expired entries dropped).
fn remembered_failure(target: &str) -> bool {
    // The port may have been that of another test's relay.
    #[cfg(test)]
    if PATIENT.with(|p| p.get()) {
        return false;
    }
    let mut m = NO_UDP.lock().unwrap();
    m.retain(|_, t| t.elapsed() < FORGET_AFTER);
    m.contains_key(target)
}

/// Marks `target` as not answering over UDP, so the next relay skips KCP.
fn remember_failure(target: &str) {
    NO_UDP
        .lock()
        .unwrap()
        .insert(target.to_owned(), Instant::now());
}

/// `lookup_host` bounded by [`LOOKUP_TIMEOUT`] (doc 29c C-10: a hanging
/// resolver held up relay legs, the background probe and the settings test).
pub async fn lookup_host_timeout(target: &str) -> ResultType<Vec<SocketAddr>> {
    match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host(target)).await {
        Ok(r) => Ok(r?.collect()),
        Err(_) => hbb_common::bail!(
            "DNS lookup of {} took more than {} s",
            target,
            LOOKUP_TIMEOUT.as_secs()
        ),
    }
}

/// The address a KCP leg goes to among `all` (a lookup's answer): IPv4
/// first (IPv4-mapped IPv6 counts as IPv4), else the first IPv6 address.
pub fn pick_udp_addr(all: impl IntoIterator<Item = SocketAddr>) -> Option<SocketAddr> {
    let all: Vec<SocketAddr> = all
        .into_iter()
        .map(|a| match a {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                None => a,
            },
            _ => a,
        })
        .collect();
    all.iter()
        .find(|a| a.is_ipv4())
        .or_else(|| all.first())
        .copied()
}

/// The address a KCP leg to `target` goes to: IPv4 first.
async fn kcp_addr(target: &str) -> ResultType<SocketAddr> {
    pick_udp_addr(lookup_host_timeout(target).await?)
        .ok_or_else(|| hbb_common::anyhow::anyhow!("no address for {}", target))
}

/// [`kcp_leg`] with a plain error (tests).
#[cfg(test)]
async fn connect_kcp_with(target: &str, k: u8) -> ResultType<(Stream, KcpStream, u8)> {
    kcp_leg(target, k).await.map_err(KcpFail::into_inner)
}

/// Why a KCP leg was not made (doc 29c C-10 / F-06). Only `NoAnswer` says
/// anything about the relay; the others are this machine's problem.
/// The inner errors are read through `Debug` in the log lines (which the
/// dead-code lint does not count) and by the tests.
///
/// KCP 腿没建成的原因。只有 `NoAnswer` 说明中继有问题；其余是本机的问题，不能因此把中继记成
/// “不应答 UDP”。
#[derive(Debug)]
#[allow(dead_code)]
enum KcpFail {
    /// Name lookup, socket bind or connect failed here.
    Local(hbb_common::anyhow::Error),
    /// The handshake went out and the relay did not complete it.
    NoAnswer(hbb_common::anyhow::Error),
}

impl KcpFail {
    /// The underlying error, whichever side failed (tests only).
    #[cfg(test)]
    fn into_inner(self) -> hbb_common::anyhow::Error {
        match self {
            Self::Local(e) | Self::NoAnswer(e) => e,
        }
    }

    /// Whether the relay should be remembered as not answering over UDP.
    fn blames_relay(&self) -> bool {
        matches!(self, Self::NoAnswer(_))
    }
}

/// KCP leg to the relay at `target` ("host:port"): its IPv4 address if it
/// has one, else its IPv6 address (b45: relays listen on both; an older
/// relay does not answer over IPv6 and TCP is used).
///
/// 到中继 `target` 的 KCP 腿：有 IPv4 就用 IPv4，否则用 IPv6（旧版中继不应答 IPv6，会退回 TCP）。
async fn kcp_leg(target: &str, k: u8) -> Result<(Stream, KcpStream, u8), KcpFail> {
    let addr = kcp_addr(target).await.map_err(KcpFail::Local)?;
    let udp = kcp_socket(addr).await.map_err(KcpFail::Local)?;
    kcp_handshake(udp, k).await.map_err(KcpFail::NoAnswer)
}

/// KCP leg to a known address (no lookup).
async fn connect_kcp_addr(addr: SocketAddr, k: u8) -> ResultType<(Stream, KcpStream, u8)> {
    let udp = kcp_socket(addr).await?;
    kcp_handshake(udp, k).await
}

/// A UDP socket of `addr`'s family, connected to it.
async fn kcp_socket(addr: SocketAddr) -> ResultType<UdpSocket> {
    let local = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let udp = UdpSocket::bind(local).await?;
    udp.connect(addr).await?;
    Ok(udp)
}

/// KCP handshake over the connected socket; the hello carries the FEC group
/// size `k`, which is returned with the stream.
async fn kcp_handshake(udp: UdpSocket, k: u8) -> ResultType<(Stream, KcpStream, u8)> {
    let opts = QrdKcpOpts {
        fec_k: k,
        ..Default::default()
    };
    let mut hello = HELLO.to_vec();
    hello.push(k);
    let (kcp, stream) = KcpStream::connect_qrd_data(
        Arc::new(udp),
        waits().0,
        SYN_ATTEMPTS,
        opts,
        Bytes::from(hello),
    )
    .await?;
    Ok((stream, kcp, k))
}

/// b45 (relay measurement): whether the relay at `addr` answers a KCP
/// handshake. The leg is dropped at once; the relay forgets it when no
/// `RequestRelay` follows.
pub async fn kcp_reachable(addr: SocketAddr) -> bool {
    connect_kcp_addr(addr, 0).await.is_ok()
}

/// The leg to the relay: KCP if the relay answers over UDP in time, else the
/// TCP connection `tcp` makes. Returns the stream, the KCP endpoint to keep
/// alive for the session, and the path type ("Relay-UDP" or "Relay").
/// The caller sends `RequestRelay` on the returned stream, and `tcp` must not
/// have sent it. With WebSocket or a proxy only TCP is used.
///
/// 连中继：中继及时应答 UDP 就用 KCP，否则用 `tcp` 连成的 TCP。返回数据流、会话期间必须一直
/// 持有的 KCP 端点，以及路径类型。使用 WebSocket 或代理时只走 TCP。
/// 调用者要在返回的流上发 `RequestRelay`，且不能提前在 `tcp` 里发。
pub async fn connect_best<F>(
    target: &str,
    tcp: F,
) -> ResultType<(Stream, Option<KcpStream>, &'static str)>
where
    F: Future<Output = ResultType<Stream>> + Send,
{
    use hbb_common::futures::{future::Either, FutureExt};
    if !enabled()
        || hbb_common::config::use_ws()
        || Config::is_proxy()
        || remembered_failure(target)
    {
        return tcp.await.map(|s| (s, None, "Relay"));
    }
    let tm = Instant::now();
    let kcp = kcp_leg(target, fec_k()).boxed();
    let tcp = tcp.boxed();
    // Doc 29c C-10 / F-06: only a relay that got the handshake and did not
    // answer is remembered; a local failure says nothing about it.
    let kcp_lost = |e: KcpFail| {
        if e.blames_relay() {
            log::info!(
                "relay {} did not answer over UDP ({:?}), using TCP",
                target,
                e
            );
            remember_failure(target);
        } else {
            log::info!(
                "relay {}: local error before the UDP handshake ({:?}), using TCP",
                target,
                e
            );
        }
    };
    let kcp_won = |r: (Stream, KcpStream, u8)| {
        log::info!(
            "relay leg to {} over KCP (UDP), fec {}, in {:?}",
            target,
            r.2,
            tm.elapsed()
        );
        Ok((r.0, Some(r.1), "Relay-UDP"))
    };
    match hbb_common::futures::future::select(kcp, tcp).await {
        Either::Left((Ok(r), _tcp)) => kcp_won(r),
        Either::Left((Err(e), tcp)) => {
            kcp_lost(e);
            tcp.await.map(|s| (s, None, "Relay"))
        }
        // TCP is ready: the KCP handshake gets what is left of its budget,
        // plus a margin, and no more (a slow DNS answer could hold it ~3 s).
        Either::Right((tcp_res, kcp)) => {
            let wait = waits().1;
            match tokio::time::timeout(wait, kcp).await {
                Ok(Ok(r)) => kcp_won(r),
                Ok(Err(e)) => {
                    kcp_lost(e);
                    tcp_res.map(|s| (s, None, "Relay"))
                }
                Err(_) => {
                    log::info!(
                        "relay {}: no KCP result {:?} after TCP was ready, using TCP",
                        target,
                        wait
                    );
                    tcp_res.map(|s| (s, None, "Relay"))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::qrd_fake_net::recv_from;
    use hbb_common::rendezvous_proto::{RendezvousMessage, RequestRelay};

    fn request(uuid: &str) -> RendezvousMessage {
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        m
    }

    /// Lossy, delayed UDP hop in front of `upstream`; returns its address.
    async fn lossy_hop(upstream: SocketAddr, loss: f64, delay_ms: u64) -> SocketAddr {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        // Not 127.0.0.1: the upstream may be a real relay off this machine.
        let back = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        back.connect(upstream).await.unwrap();
        let addr = front.local_addr().unwrap();
        let client: Arc<Mutex<Option<SocketAddr>>> = Default::default();
        let drop_it = move |seed: &mut u64| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            (*seed % 10_000) as f64 / 10_000.0 < loss
        };
        {
            let (front, back, client) = (front.clone(), back.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let mut seed: u64 = 0x9E3779B97F4A7C15;
                loop {
                    let (n, from) = recv_from(&front, &mut buf).await;
                    *client.lock().unwrap() = Some(from);
                    if drop_it(&mut seed) {
                        continue;
                    }
                    let (d, b) = (buf[..n].to_vec(), back.clone());
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        let _ = b.send(&d).await;
                    });
                }
            });
        }
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut seed: u64 = 0x2545F4914F6CDD1D;
            loop {
                let (n, _) = recv_from(&back, &mut buf).await;
                if drop_it(&mut seed) {
                    continue;
                }
                let Some(to) = *client.lock().unwrap() else {
                    continue;
                };
                let (d, f) = (buf[..n].to_vec(), front.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let _ = f.send_to(&d, to).await;
                });
            }
        });
        addr
    }

    /// Against a real QRDeskRelay (1.9.1) on `QRD_RELAY` (host:port, started
    /// without a key). The sending leg goes through a lossy hop
    /// (`QRD_LOSS` % each way, 20 ms each way); the receiving leg is a clean
    /// KCP leg. 30 frames/s x 12 KB; prints send -> ack latency.
    /// `QRD_FEC=<k>` turns FEC on for both legs. (Never via Config::set_option:
    /// that writes the real config of the app installed on this machine.)
    #[tokio::test]
    #[ignore]
    async fn relay_kcp_under_loss() {
        let relay: SocketAddr = std::env::var("QRD_RELAY")
            .expect("QRD_RELAY")
            .parse()
            .unwrap();
        let loss: f64 = std::env::var("QRD_LOSS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15.0)
            / 100.0;
        let k: u8 = std::env::var("QRD_FEC")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let hop = lossy_hop(relay, loss, 20).await;
        let uuid = format!("bench-{}", std::process::id());
        let (mut a, ka, fa) = connect_kcp_with(&hop.to_string(), k).await.unwrap();
        a.send(&request(&uuid)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (mut b, kb, _) = connect_kcp_with(&relay.to_string(), k).await.unwrap();
        b.send(&request(&uuid)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let rx = tokio::spawn(async move {
            while let Some(Ok(f)) = b.next_timeout(3000).await {
                if b.send_raw(f[..8].to_vec()).await.is_err() {
                    break;
                }
            }
            drop(kb);
        });
        let frames = 180u64;
        let mut sent = Vec::new();
        let mut lat = Vec::new();
        let start = Instant::now();
        let mut next = 0u64;
        let mut tick = tokio::time::interval(Duration::from_millis(33));
        while lat.len() < frames as usize && start.elapsed() < Duration::from_secs(25) {
            tokio::select! {
                _ = tick.tick(), if next < frames => {
                    let mut f = next.to_be_bytes().to_vec();
                    f.resize(12_000, 0x5a);
                    sent.push(Instant::now());
                    a.send_raw(f).await.unwrap();
                    next += 1;
                }
                r = a.next_timeout(100) => {
                    if let Some(Ok(x)) = r {
                        let seq = u64::from_be_bytes(x[..8].try_into().unwrap()) as usize;
                        lat.push(sent[seq].elapsed().as_millis() as u64);
                    }
                }
            }
        }
        let wall = start.elapsed();
        lat.sort_unstable();
        let pct = |p: f64| lat[((lat.len() as f64 - 1.0) * p) as usize];
        eprintln!(
            "relay KCP fec_k={}, {:.0}% loss each way on one leg, +40 ms RTT: {}/{} acked in {:?}; p50 {} ms, p90 {} ms, p99 {} ms, max {} ms; goodput {:.2} Mbps",
            fa, loss * 100.0, lat.len(), frames, wall, pct(0.5), pct(0.9), pct(0.99), lat[lat.len() - 1],
            lat.len() as f64 * 12_000.0 * 8.0 / 1e6 / wall.as_secs_f64()
        );
        assert_eq!(lat.len(), frames as usize);
        drop(ka);
        rx.abort();
    }

    #[tokio::test]
    async fn silent_relay_falls_back_to_tcp_and_is_remembered() {
        // A UDP socket that never answers stands in for an old relay; TCP to
        // the same port number succeeds.
        let (tcp_l, udp) = crate::client::qrd_fake_net::tcp_and_udp(Ipv4Addr::LOCALHOST).await;
        let port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _keep = tcp_l.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        // The handshake has to be over before `connect_best` gives it up, or nothing is remembered.
        // On a busy computer that is not so with the limits there are.
        assert!(KCP_WAIT_AFTER_TCP > Duration::from_millis(KCP_BUDGET_MS));
        assert!(KCP_WAIT_AFTER_TCP < Duration::from_secs(1));
        AFTER_TCP.with(|w| w.set(Duration::from_secs(120)));
        let target = format!("127.0.0.1:{}", port);
        let t = Instant::now();
        let (_s, kcp, typ) = connect_best(&target, async {
            hbb_common::socket_client::connect_tcp(format!("127.0.0.1:{}", port), 30_000).await
        })
        .await
        .unwrap();
        assert_eq!(typ, "Relay");
        assert!(kcp.is_none());
        // By the end of the handshake and not of the wait above.
        assert!(t.elapsed() < Duration::from_secs(20));
        assert!(remembered_failure(&target));
        drop(udp);
    }

    /// Doc 29c C-10 / F-06: a KCP leg that fails before sending anything
    /// (here: a target the resolver rejects at once) falls back to TCP
    /// without marking the relay as UDP-less.
    #[tokio::test]
    async fn local_kcp_error_is_not_remembered() {
        let tcp_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _keep = tcp_l.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let target = "127.0.0.1"; // no port: lookup_host fails locally
        let (_s, kcp, typ) = connect_best(target, async {
            hbb_common::socket_client::connect_tcp(format!("127.0.0.1:{}", port), 3_000).await
        })
        .await
        .unwrap();
        assert_eq!(typ, "Relay");
        assert!(kcp.is_none());
        assert!(!remembered_failure(target));
        assert!(matches!(
            kcp_leg(target, 0).await,
            Err(e) if !e.blames_relay()
        ));
    }

    #[test]
    fn pick_udp_addr_prefers_ipv4() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let table: [(Vec<SocketAddr>, Option<SocketAddr>); 5] = [
            (vec![], None),
            (
                vec![a("[2001:db8::1]:7"), a("192.0.2.1:7")],
                Some(a("192.0.2.1:7")),
            ),
            // Only IPv6 (F-16): used, not dropped.
            (
                vec![a("[2001:db8::1]:7"), a("[2001:db8::2]:7")],
                Some(a("[2001:db8::1]:7")),
            ),
            (vec![a("[::ffff:192.0.2.9]:7")], Some(a("192.0.2.9:7"))),
            (
                vec![a("192.0.2.1:7"), a("192.0.2.2:7")],
                Some(a("192.0.2.1:7")),
            ),
        ];
        for (all, want) in table {
            assert_eq!(pick_udp_addr(all.clone()), want, "{all:?}");
        }
    }

    #[tokio::test]
    async fn lookup_is_bounded() {
        assert_eq!(LOOKUP_TIMEOUT, Duration::from_secs(3));
        let a = lookup_host_timeout("127.0.0.1:5").await.unwrap();
        assert_eq!(a, vec!["127.0.0.1:5".parse::<SocketAddr>().unwrap()]);
        assert!(lookup_host_timeout("127.0.0.1").await.is_err());
    }
}

#[cfg(test)]
mod probe_relay_tests {
    use super::*;

    /// A KCP leg to the relay at `QRD_RELAY` (host:port) answers the path
    /// path probe (legacy server 1.9.1's kcp-sys endpoint replies to PINGs).
    #[tokio::test]
    #[ignore]
    async fn relay_answers_probe() {
        let relay = std::env::var("QRD_RELAY").expect("QRD_RELAY");
        let (_s, kcp, _) = connect_kcp_with(&relay, 0).await.unwrap();
        let p = kcp
            .probe(40, 1000, Duration::from_millis(5))
            .await
            .expect("probe answered");
        eprintln!(
            "relay {} probe: {:?}, loss {:.1}%",
            relay,
            p,
            p.loss() * 100.0
        );
        assert!(p.received > 0);
    }
}
