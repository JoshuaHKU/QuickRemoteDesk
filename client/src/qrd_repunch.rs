//! 13 P4: punching a new direct path inside a running session.
//!
//! A session that ended up on the relay (or whose network changed) can try
//! UDP hole punching again without the rendezvous server brokering it: the
//! two sides swap their UDP endpoints over the session's own (authenticated)
//! control frames and punch at the same time.
//!
//! - IPv6: the global address the kernel picks for the route out (no NAT).
//! - IPv4: the public mapping of a fresh UDP socket, as the rendezvous server
//!   saw it (`qrd_nat::reflexive`, QRDeskServer b42+; an older server answers
//!   without it and IPv4 is skipped), and a port opened on our router if there
//!   is one (`qrd_port_map`).
//!
//! Protocol (JSON control frames, see `qrd_pathfinder`):
//! - controller `req` gains `"p": {"v4": "ip:port", "v6": "[ip]:port"}`;
//! - controlled `offer` gains `"p": {"v4": …, "v6": …, "s": "<hex secret>"}`;
//! - doc 60, both: `"v4m"` a forwarded port, `"n"` how our NAT assigns ports
//!   (`qrd_nat::Mapping`), `"a": 1` "I can do authenticated punches".
//!
//! Authenticated punch (both sides sent `"a"`): the datagrams carry a MAC made
//! with the secret, so the peer is recognised wherever it comes from. That
//! matters when its NAT uses another port than the one it was told: a side
//! with an open port learns the real one from the first valid datagram. A
//! socket is `connect`ed only then. The controlled side answers nothing else.
//!
//! Older peers: both sides `connect` one socket per address family to the other
//! side's endpoint and send empty datagrams until one arrives.
//!
//! Either way the controller then opens KCP (the controlled side accepts) and
//! presents `qrd_candidates::preamble(secret)` as on a private candidate. Peers
//! that do not know `"p"` ignore it, so either side may be older.
//!
//! 会话进行中重新打洞（文档 13 P4）。已落在中继上、或网络变了的会话，不经服务端撮合再试一次
//! UDP 直连：两端在会话自己的、已验证身份的控制帧里交换 UDP 端点，然后同时打洞。
//!
//! - IPv6 用系统选路得到的全局地址；IPv4 用一个新 UDP socket 的公网映射，由服务端告知
//!   （旧版服务端不告知，就跳过 IPv4）；若在路由器上开了端口（`qrd_port_map`），也一并告诉对方。
//! - 带验证的打洞（文档 60，两端都声明 `"a"` 时使用）：打洞包带有用一次性密钥算出的校验码，对方从
//!   哪个地址来都认得。对方的 NAT 换了端口时，有开放端口的一方从第一个有效包学到真实端口，这时才
//!   `connect`。被控端对其他包一律不应答。
//! - 被控端在应答里给一个一次性密钥；打通后控制端开 KCP，并先出示这个密钥，否则被控端丢弃。
//! - 失败只是没有得到备用路径，会话照旧走原来的路。不认识 `"p"` 的旧版会忽略它。

use crate::{
    qrd_candidates::{preamble, preamble_ok, Conn, SECRET_LEN},
    qrd_nat::Mapping,
    qrd_port_map::PortMap,
};
use hbb_common::{
    anyhow::anyhow,
    bail,
    bytes::BytesMut,
    config::{Config, LocalConfig},
    log,
    sodiumoxide::crypto::shorthash,
    tokio::{
        self,
        net::UdpSocket,
        time::{timeout, Instant},
    },
    ResultType,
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
/// All of [`gather`]'s IPv4 part: the controller waits 3 s for the offer.
const GATHER_WAIT: Duration = Duration::from_millis(2000);

/// Re-punching is on unless UDP is off altogether, `qrd-repunch = N`, or this device is set
/// to use a proxy or WebSocket: its traffic and its public address must not bypass those.
///
/// 除非整体关闭了 UDP、设置了 `qrd-repunch = N`，或本机设为使用代理 / WebSocket，否则会话中会重新打洞。
/// 后两种情况下，流量和公网地址都不能绕过代理。
pub fn enabled() -> bool {
    !crate::is_udp_disabled()
        && !hbb_common::config::use_ws()
        && !Config::is_proxy()
        && Config::get_option("qrd-repunch") != "N"
}

/// Whether IPv4 is punched too. On unless switched off by hand. `get_udp_punch_enabled`
/// says "off" for a self-hosted server while the option is unset; that default is about
/// starting a connection, where a failed punch costs time. Here the session is already
/// running, and with it re-punching never tried IPv4 at all.
///
/// 是否也打 IPv4：除非用户手工关闭，否则打。`get_udp_punch_enabled` 在选项未设置且用自建服务器时
/// 返回“关”，那是针对建立连接的（打洞失败要耽误时间）；这里会话已在运行，沿用它就从来不会试 IPv4。
fn v4_enabled() -> bool {
    LocalConfig::get_option(hbb_common::config::keys::OPTION_ENABLE_UDP_PUNCH) != "N"
}

/// Our UDP endpoints for one attempt; each socket serves one peer.
#[derive(Default)]
pub struct Local {
    /// A fresh IPv4 socket and its public mapping as the rendezvous server saw it.
    pub v4: Option<(Arc<UdpSocket>, SocketAddr)>,
    /// The same socket through a port opened on our router.
    pub v4_mapped: Option<SocketAddr>,
    /// The IPv6 punch socket and its local address (reachable as is).
    pub v6: Option<(Arc<UdpSocket>, SocketAddr)>,
    /// How our NAT assigns ports.
    pub nat: Mapping,
    /// Keeps the router's port open; hold it as long as the path is used.
    pub guard: Option<PortMap>,
}

impl Local {
    /// No endpoint at all (nothing to punch with).
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }

    /// The `"p"` object with what we have.
    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        if let Some((_, a)) = &self.v4 {
            m.insert("v4".into(), json!(a.to_string()));
        }
        if let Some(a) = &self.v4_mapped {
            m.insert("v4m".into(), json!(a.to_string()));
        }
        if let Some((_, a)) = &self.v6 {
            m.insert("v6".into(), json!(a.to_string()));
        }
        m.insert("n".into(), json!(self.nat.name()));
        m.insert("a".into(), json!(1));
        Value::Object(m)
    }
}

/// The peer's endpoints from a `"p"` object, each checked for its family.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Remote {
    /// The peer's public IPv4 endpoint.
    pub v4: Option<SocketAddr>,
    /// A port opened on the peer's router.
    pub v4_mapped: Option<SocketAddr>,
    /// The peer's global IPv6 endpoint.
    pub v6: Option<SocketAddr>,
    /// How the peer's NAT assigns ports, as far as it knows.
    pub nat: Mapping,
    /// The peer can do authenticated punches.
    pub auth: bool,
}

impl Remote {
    /// Reads the `"p"` object; an endpoint of the wrong family or not usable
    /// as a public endpoint is dropped.
    ///
    /// 读取对方给的端点。对方虽已通过身份验证，仍要逐个检查：协议族不对、不是公网地址的一律丢弃，
    /// 防止被引导去向内网地址发包。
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
            v4_mapped: get("v4m").filter(|a| a.is_ipv4()),
            v6: get("v6").filter(|a| a.is_ipv6()),
            nat: Mapping::from_name(v["n"].as_str().unwrap_or_default()),
            auth: v["a"] == 1,
        }
    }

    /// No endpoint at all (nothing to punch with).
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v4_mapped.is_none() && self.v6.is_none()
    }
}

/// A public IPv4 address: not private, CGNAT, loopback, link-local,
/// documentation, multicast, broadcast or reserved.
///
/// 公网 IPv4：排除私网、CGNAT、回环、链路本地、文档、多播、广播和保留地址。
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
///
/// 允许打洞的目标：端口非零的公网 IPv4 或全局 IPv6；映射成 IPv6 的 IPv4 不算。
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
        if !want_v4 || !v4_enabled() {
            return None;
        }
        timeout(GATHER_WAIT, gather_v4()).await.ok().flatten()
    };
    let (v4, v6) = hbb_common::futures::join!(v4, v6);
    let mut l = Local {
        v6,
        nat: crate::qrd_nat::current(),
        ..Default::default()
    };
    if let Some((sock, a, mapped)) = v4 {
        l.v4 = Some((sock, a));
        if let Some((port, guard)) = mapped {
            l.v4_mapped = Some(SocketAddr::new(a.ip(), port));
            l.guard = guard;
        }
    }
    l
}

/// The IPv4 socket, its public address, and the port opened for it on the router (with
/// what keeps it open, if we asked for it). The router's word is not needed for the
/// address: a forwarded port is on the public address the server sees.
///
/// IPv4 socket、它的公网地址，以及路由器上为它开的端口。公网地址以服务端看到的为准，不采信路由器的说法。
async fn gather_v4() -> Option<(Arc<UdpSocket>, SocketAddr, Option<(u16, Option<PortMap>)>)> {
    let (sock, fixed) = crate::qrd_port_map::bind_v4().await?;
    let port = sock.local_addr().ok()?.port();
    // In a task of its own: if the router is too slow for us the mapping still completes,
    // is then dropped, and so removed again.
    let map = tokio::spawn(crate::qrd_port_map::map(port, fixed.is_some()));
    let (seen, map) = hbb_common::futures::join!(
        crate::qrd_nat::reflexive(&sock),
        timeout(GATHER_WAIT - Duration::from_millis(300), map)
    );
    let map = map.ok().and_then(|m| m.ok()).flatten();
    let mapped = match (fixed, map) {
        (Some(p), map) => Some((p, map)),
        (None, Some(m)) => Some((m.external, Some(m))),
        (None, None) => None,
    };
    Some((Arc::new(sock), seen?.0, mapped))
}

/// One socket to punch with: the addresses the peer may be at, and the path label.
pub type Pair = (Arc<UdpSocket>, Vec<SocketAddr>, &'static str);

/// A [`Pair`] for each family both sides have. An older peer gets its one address.
pub fn pairs(local: &Local, remote: Remote) -> Vec<Pair> {
    let mut v = Vec::new();
    if let (Some((s, _)), Some(r)) = (&local.v6, remote.v6) {
        v.push((s.clone(), vec![r], "IPv6"));
    }
    if let Some((s, _)) = &local.v4 {
        let mut to: Vec<_> = remote.v4.into_iter().collect();
        if remote.auth {
            to.extend(remote.v4_mapped.filter(|m| !to.contains(m)));
        }
        if !to.is_empty() {
            v.push((s.clone(), to, "UDP"));
        }
    }
    v
}

/// A new per-attempt secret.
///
/// 每次尝试使用新的密钥。
pub fn new_secret() -> Vec<u8> {
    hbb_common::sodiumoxide::randombytes::randombytes(SECRET_LEN)
}

/// Mask for logs (same as candidate addresses).
fn mask(a: &SocketAddr) -> String {
    crate::qrd_candidates::mask_ip(a.ip())
}

// ---------------------------------------------------------------------------
// Authenticated punch (doc 60)

/// Length of a punch datagram. Shorter than a KCP header, so one that arrives late is
/// dropped by the KCP receive loop.
const PUNCH_LEN: usize = 13;
const PUNCH_MAGIC: &[u8; 4] = b"QRP1";

/// Which side sends a punch datagram; it is part of the MAC, so a datagram cannot be
/// reflected back at its sender.
///
/// 哪一方发的打洞包；算进校验码，包不能被弹回给发送者。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Controller = 1,
    Controlled = 2,
}

/// `QRP1 || flags || SipHash-2-4(secret, "QRP1" || side || flags)`. Flag 1: "I have heard
/// you". The secret is random and used for one attempt, so the datagrams need no nonce; a
/// replay from elsewhere only does what someone on the path can do anyway, and the session's
/// own encryption and control-frame authentication are untouched by it.
///
/// 打洞包：标识、标志位、用本次密钥算出的校验码。发送方身份算在内，包不能被原样弹回。密钥随机且只用
/// 一次，所以不另加随机数；重放最多做到路径上的人本来就能做的事，会话自身的加密和验证不受影响。
fn punch_packet(secret: &[u8], side: Side, heard: bool) -> Option<[u8; PUNCH_LEN]> {
    let key = shorthash::Key::from_slice(secret)?;
    let mut m = PUNCH_MAGIC.to_vec();
    m.extend_from_slice(&[side as u8, heard as u8]);
    let mac = shorthash::shorthash(&m, &key);
    let mut d = [0u8; PUNCH_LEN];
    d[..4].copy_from_slice(PUNCH_MAGIC);
    d[4] = heard as u8;
    d[5..].copy_from_slice(&mac.0);
    Some(d)
}

/// Comparison that takes the same time wherever the first difference is.
///
/// 比较耗时与首个差异的位置无关。
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Punches from an unconnected `sock` until the way is open in both directions, then
/// connects it to the address the peer really uses (it need not be one of `to`).
///
/// The controller is done when the peer says it has heard us from here. The controlled
/// side is done at the first KCP datagram, returned, from an address that has sent a valid
/// punch; until then it answers every valid punch, since it cannot know which of the
/// controller's addresses works in both directions.
///
/// 用未 `connect` 的 socket 打洞，直到两个方向都通，再 `connect` 到对方真实使用的地址（不一定在 `to`
/// 里）。控制端收到“我听到你了”即完成；被控端收到第一个 KCP 包才完成，且只认先前发来过有效打洞包的
/// 地址，在此之前对每个有效打洞包都应答，因为它无法知道控制端的哪个地址是双向都通的。
async fn punch(
    sock: &UdpSocket,
    to: &[SocketAddr],
    secret: &[u8],
    side: Side,
    wait: Duration,
) -> ResultType<(SocketAddr, BytesMut)> {
    let other = match side {
        Side::Controller => Side::Controlled,
        Side::Controlled => Side::Controller,
    };
    let packet =
        |s: Side, h: bool| punch_packet(secret, s, h).ok_or_else(|| anyhow!("bad punch secret"));
    let (hello, heard) = (packet(side, false)?, packet(side, true)?);
    let (theirs, theirs_heard) = (packet(other, false)?, packet(other, true)?);
    let end = Instant::now() + wait;
    let mut gap = Duration::from_millis(20);
    // Addresses that proved themselves, the latest last.
    let mut proven: Vec<SocketAddr> = Vec::new();
    let mut next = Instant::now();
    let mut buf = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= end {
            if proven.is_empty() {
                bail!("nothing back within {:?}", wait);
            }
            bail!("heard the peer, but it never answered");
        }
        if now >= next {
            match proven.last() {
                Some(a) => {
                    sock.send_to(&heard, a).await.ok();
                }
                None => {
                    for a in to {
                        sock.send_to(&hello, a).await.ok();
                    }
                }
            }
            next = now + gap;
            gap = (gap * 3 / 2).min(Duration::from_millis(200));
        }
        let (n, from) = match tokio::time::timeout_at(next.min(end), sock.recv_from(&mut buf)).await
        {
            Err(_) => continue,
            Ok(Ok(x)) => x,
            // An ICMP "unreachable" for one of our datagrams (Windows): normal
            // while the peer's side is not open yet.
            Ok(Err(_)) => {
                hbb_common::sleep(0.005).await;
                continue;
            }
        };
        let d = &buf[..n];
        let is_heard = same(d, &theirs_heard);
        if is_heard || same(d, &theirs) {
            if !proven.contains(&from) {
                // Only the peer can add an address; a few are enough for it.
                if proven.len() >= 8 {
                    proven.remove(0);
                }
            } else {
                proven.retain(|a| *a != from);
            }
            proven.push(from);
            sock.send_to(&heard, from).await.ok();
            if is_heard && side == Side::Controller {
                sock.connect(from).await?;
                return Ok((from, BytesMut::new()));
            }
        } else if side == Side::Controlled && n > PUNCH_LEN && proven.contains(&from) {
            sock.connect(from).await?;
            return Ok((from, BytesMut::from(d)));
        }
    }
}

/// Controller side: punch to the peer, open KCP, present the preamble. Returns the
/// connection and the address the peer answered from.
///
/// 控制端：向对方打洞，通了就开 KCP 并出示开头帧。返回连接和对方实际应答的地址。
pub async fn connect(
    (sock, to, label): Pair,
    secret: Vec<u8>,
    auth: bool,
) -> ResultType<(Conn, SocketAddr)> {
    let tm = std::time::Instant::now();
    let shown = to.iter().map(mask).collect::<Vec<_>>().join(", ");
    let res = if auth {
        punch(&sock, &to, &secret, Side::Controller, PUNCH_WAIT)
            .await
            .map(|x| x.0)
    } else {
        connect_plain(&sock, &to).await
    };
    let peer = match res {
        Ok(p) => p,
        Err(e) => {
            log::info!("repunch: {} punch to {}: {}", label, shown, e);
            bail!("{} {}", label, e);
        }
    };
    if !to.contains(&peer) {
        log::info!(
            "repunch: {} peer answered from a port it did not announce",
            label
        );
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
    Ok(((s, Some(kcp), label), peer))
}

/// The punch older peers know: one address, empty datagrams.
///
/// 旧版对端用的打洞方式：一个地址，空数据报。
async fn connect_plain(sock: &Arc<UdpSocket>, to: &[SocketAddr]) -> ResultType<SocketAddr> {
    let peer = *to.first().ok_or_else(|| anyhow!("no address"))?;
    sock.connect(peer).await?;
    match timeout(PUNCH_WAIT, crate::punch_udp(sock.clone(), false)).await {
        Ok(r) => r.map(|_| peer),
        Err(_) => bail!("nothing back within {:?}", PUNCH_WAIT),
    }
}

/// Controlled side: punch to the peer, accept KCP, check the preamble. Without a
/// valid one it is an error and the connection never joins the session.
///
/// 被控端：向对方打洞，接受 KCP 并校验开头帧；开头帧不对或没有就报错，连接不会进入会话。
pub async fn accept(
    (sock, to, label): Pair,
    secret: Vec<u8>,
    auth: bool,
) -> ResultType<(hbb_common::Stream, crate::kcp_stream::KcpStream)> {
    let shown = to.iter().map(mask).collect::<Vec<_>>().join(", ");
    let (peer, first) = if auth {
        punch(&sock, &to, &secret, Side::Controlled, ACCEPT_WAIT)
            .await
            .map_err(|e| anyhow!("{} punch from {}: {}", label, shown, e))?
    } else {
        let peer = *to.first().ok_or_else(|| anyhow!("no address"))?;
        sock.connect(peer).await?;
        match timeout(ACCEPT_WAIT, crate::punch_udp(sock.clone(), true)).await {
            Ok(Ok(Some(f))) => (peer, f),
            Ok(Ok(None)) => bail!("no datagram"),
            Ok(Err(e)) => return Err(e),
            Err(_) => bail!("{} punch from {}: nobody came", label, shown),
        }
    };
    if !to.contains(&peer) {
        log::info!(
            "repunch: {} peer came from a port it did not announce",
            label
        );
    }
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
    fn qrd_only_public_endpoints_are_punched() {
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
    fn qrd_remote_keeps_each_family_in_its_slot() {
        let r = Remote::from_json(&json!({"v4": "8.8.8.8:1", "v6": "[2400:cb00::1]:2"}));
        assert_eq!(r.v4, Some("8.8.8.8:1".parse().unwrap()));
        assert_eq!(r.v6, Some("[2400:cb00::1]:2".parse().unwrap()));
        let swapped = Remote::from_json(&json!({"v4": "[2400:cb00::1]:2", "v6": "8.8.8.8:1"}));
        assert!(swapped.is_empty());
        assert!(Remote::from_json(&json!({"v4": "10.0.0.1:1", "v6": 7})).is_empty());
        assert!(Remote::from_json(&Value::Null).is_empty());
    }

    async fn sock() -> (Arc<UdpSocket>, SocketAddr) {
        let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a = s.local_addr().unwrap();
        (s, a)
    }

    /// Punch, KCP, preamble, then data both ways.
    async fn works(a: Pair, b: Pair, auth: bool) -> SocketAddr {
        let secret = new_secret();
        let s2 = secret.clone();
        let ctl = tokio::spawn(async move { accept(b, s2, auth).await });
        let ((mut s, kcp, label), peer) = connect(a, secret, auth).await.unwrap();
        assert_eq!(label, "UDP");
        assert!(kcp.is_some());
        let (mut p, _k) = ctl.await.unwrap().unwrap();
        s.send_raw(b"hello".to_vec()).await.unwrap();
        assert_eq!(&p.next_timeout(2_000).await.unwrap().unwrap()[..], b"hello");
        p.send_raw(vec![7; 50_000]).await.unwrap();
        assert_eq!(s.next_timeout(2_000).await.unwrap().unwrap().len(), 50_000);
        peer
    }

    /// Both ends over loopback (the address checks are for the offer; here
    /// the sockets are paired directly), in both versions of the punch.
    #[tokio::test]
    async fn qrd_punch_and_kcp_over_loopback() {
        for auth in [false, true] {
            let ((a, aa), (b, ba)) = (sock().await, sock().await);
            let got = works((a, vec![ba], "UDP"), (b, vec![aa], "UDP"), auth).await;
            assert_eq!(got, ba);
        }
    }

    /// Doc 60: a NAT that uses another port than announced. The side with the open port
    /// learns it, whichever side that is; the plain punch cannot do this.
    #[tokio::test]
    async fn qrd_punch_learns_an_unannounced_port() {
        // The controller comes from elsewhere; the controlled side has two addresses,
        // of which only the second (the forwarded port) works.
        let ((a, _), (b, ba), (_dead, da)) = (sock().await, sock().await, sock().await);
        let got = works((a, vec![da, ba], "UDP"), (b, vec![da], "UDP"), true).await;
        assert_eq!(got, ba);
        // The controlled side comes from elsewhere.
        let ((a, aa), (b, ba), (_dead, da)) = (sock().await, sock().await, sock().await);
        let got = works((a, vec![da], "UDP"), (b, vec![aa], "UDP"), true).await;
        assert_eq!(got, ba);
    }

    /// Through a NAT that gives the controller one source port per destination: the
    /// controlled side hears it from two, and only one of them is used in the end.
    #[tokio::test]
    async fn qrd_punch_two_sources_settle_on_one() {
        let ((a, aa), (b, ba)) = (sock().await, sock().await);
        // Two public addresses of B, each with its own port towards it.
        let mut fronts = Vec::new();
        for _ in 0..2 {
            let (front, fa) = sock().await;
            let (back, _) = sock().await;
            tokio::spawn(async move {
                let (mut x, mut y) = ([0u8; 2048], [0u8; 2048]);
                loop {
                    tokio::select! {
                        r = front.recv_from(&mut x) => {
                            if let Ok((n, _)) = r { back.send_to(&x[..n], ba).await.ok(); }
                        }
                        r = back.recv_from(&mut y) => {
                            if let Ok((n, _)) = r { front.send_to(&y[..n], aa).await.ok(); }
                        }
                    }
                }
            });
            fronts.push(fa);
        }
        let (_dead, da) = sock().await;
        let got = works((a, fronts.clone(), "UDP"), (b, vec![da], "UDP"), true).await;
        assert!(fronts.contains(&got));
    }

    /// Only the holder of the secret is answered, and only from an address it has
    /// punched from is a connection taken.
    #[tokio::test]
    async fn qrd_punch_ignores_strangers() {
        let ((x, _), (b, ba), (_dead, da)) = (sock().await, sock().await, sock().await);
        let secret = new_secret();
        let s2 = secret.clone();
        let t = tokio::spawn(async move {
            punch(&b, &[da], &s2, Side::Controlled, Duration::from_millis(600)).await
        });
        let own = punch_packet(&secret, Side::Controlled, true).unwrap();
        let wrong = punch_packet(&new_secret(), Side::Controller, false).unwrap();
        // Another secret, its own datagram reflected, junk, something like KCP.
        for d in [
            &own[..],
            &wrong[..],
            &[0u8; 13][..],
            &[1u8; 40][..],
            &[][..],
        ] {
            x.send_to(d, ba).await.unwrap();
        }
        let mut buf = [0u8; 64];
        let back = timeout(Duration::from_millis(400), x.recv_from(&mut buf)).await;
        assert!(back.is_err(), "answered a stranger");
        assert!(t.await.unwrap().is_err());
        assert!(punch_packet(b"short", Side::Controller, true).is_none());
        // Shorter than a KCP header: the KCP loop drops late ones.
        assert!(PUNCH_LEN < 14);
    }

    #[tokio::test]
    async fn qrd_punch_wrong_secret_is_refused() {
        for auth in [false, true] {
            let ((a, aa), (b, ba)) = (sock().await, sock().await);
            let ctl =
                tokio::spawn(async move { accept((b, vec![aa], "UDP"), new_secret(), auth).await });
            let c = connect((a, vec![ba], "UDP"), new_secret(), auth).await;
            assert_eq!(c.is_err(), auth);
            // The plain controller only finds out from the other side.
            assert!(ctl.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn qrd_punch_pairs_and_versions() {
        let (s, _) = sock().await;
        let local = Local {
            v4: Some((s, "8.8.8.8:1".parse().unwrap())),
            v4_mapped: Some("8.8.8.8:41130".parse().unwrap()),
            nat: Mapping::Fixed,
            ..Default::default()
        };
        let j = local.to_json();
        assert_eq!(
            j,
            json!({"v4": "8.8.8.8:1", "v4m": "8.8.8.8:41130", "n": "fixed", "a": 1})
        );
        let new = Remote::from_json(&j);
        assert!(new.auth && new.nat == Mapping::Fixed);
        assert_eq!(pairs(&local, new)[0].1.len(), 2);
        // An older peer gets one address, and a forwarded port must be public too.
        let old = Remote::from_json(&json!({"v4": "8.8.8.8:1", "v4m": "8.8.8.8:2"}));
        assert!(!old.auth);
        assert_eq!(pairs(&local, old)[0].1, vec!["8.8.8.8:1".parse().unwrap()]);
        let bad = Remote::from_json(&json!({"v4m": "192.168.1.1:22", "a": 1}));
        assert!(bad.is_empty() && pairs(&local, bad).is_empty());
    }

    /// One end of a punch between two machines, for tests behind real NATs. Run by hand on
    /// both with `QRD_PUNCH="controller|controlled,<own port>,<peer>[+<peer>],<hex secret>"`.
    #[tokio::test]
    #[ignore]
    async fn qrd_punch_between_hosts() {
        let v = std::env::var("QRD_PUNCH").unwrap();
        let f: Vec<_> = v.split(',').collect();
        let s = Arc::new(UdpSocket::bind(format!("0.0.0.0:{}", f[1])).await.unwrap());
        let to = f[2].split('+').map(|a| a.parse().unwrap()).collect();
        let secret = hex::decode(f[3]).unwrap();
        if f[0] == "controller" {
            let ((mut s, _kcp, _), peer) = connect((s, to, "UDP"), secret, true).await.unwrap();
            let t = Instant::now();
            for _ in 0..20 {
                s.send_raw(vec![7; 100_000]).await.unwrap();
            }
            assert_eq!(&s.next_timeout(20_000).await.unwrap().unwrap()[..], b"done");
            println!("punched to {peer}, 2 MB in {:?}", t.elapsed());
        } else {
            let (mut s, _kcp) = accept((s, to, "UDP"), secret, true).await.unwrap();
            for _ in 0..20 {
                assert_eq!(
                    s.next_timeout(20_000).await.unwrap().unwrap().len(),
                    100_000
                );
            }
            s.send_raw(b"done".to_vec()).await.unwrap();
            hbb_common::sleep(1.0).await;
            println!("accepted");
        }
    }
}
