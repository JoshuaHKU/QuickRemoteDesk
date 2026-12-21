//! legacy server 1.9.1: the relay also accepts KCP
//! over UDP, on the same port number as its TCP listener.
//!
//! Each leg of a relayed session (controller <-> relay, relay <-> controlled
//! side) is a transport of its own: a KCP leg is terminated here and handed to
//! `make_pair_` as an ordinary framed stream, so pairing, the licence key
//! check, rate limits, the blacklist and the usage table are the TCP ones, and
//! a KCP leg pairs with a TCP leg just as well. Loss on a leg is repaired on
//! that leg's round trip instead of the end-to-end one, and without TCP's
//! congestion back-off.
//!
//! A session starts with a kcp-sys SYN whose connection data is the hello
//! `FRR1 || fec_k`. With `fec_k > 0` every datagram of the session, the SYN
//! included, carries the 5-byte XOR-FEC header of QRDesk's KCP stream
//! (`kcp_stream.rs` in the client); the FEC codec below is a copy of that one
//! and `fec_wire_vector` pins the format on both sides. The client chooses FEC
//! (off by default); the relay mirrors it.
//!
//! Switches (env or .env): `QRD_RELAY_UDP=Y|N` (default Y),
//! `QRD_RELAY_UDP_FEC=Y|N` (default Y: accept sessions that ask for FEC).
//!
//! Abuse limits: UDP sources can be spoofed, so a session is only created for
//! a well-formed hello from a non-blocked IP, at most `PER_IP_NEW` new sessions
//! per IP per `PER_IP_WINDOW`, at most `MAX_SESSIONS` in all, and a session that
//! does not complete the handshake within `ACCEPT_TIMEOUT` is dropped. The
//! SYN-ACK is no larger than the SYN, so the port is no amplifier.
//!
//! legacy 1.9.2: leg round-trip times. Each KCP leg's pump
//! measures its own leg with kcp-sys PINGs (the far endpoint answers them
//! itself), and once two KCP legs are paired, the relay answers a client's
//! path probe (`FRP1` PING) with a PONG that also carries the *other* leg's
//! round trip (`PL || u32 BE ms`, right after the probe's sequence number). The
//! controller adds it to its own leg to get the relay path end to end. Older
//! clients ignore the extra bytes: they are inside the echoed padding.
//!
//! 中继在与 TCP 相同的端口号上接受 KCP（UDP）。每一段各自是独立的传输，在这里
//! 终结后按普通数据流配对，密钥核对、限速、黑名单与 TCP 完全相同，KCP 段也能
//! 与 TCP 段配对。丢包在本段内修复，不用等端到端重传。
//! 防滥用：UDP 来源可以伪造，所以只有格式正确的首包才建会话，并限制每个来源的
//! 新建数、总会话数和握手时间；应答不比请求大，不能被用来放大流量。

use hbb_common::{
    bytes::BytesMut,
    bytes_codec::BytesCodec,
    log,
    tcp::{DynTcpStream, FramedStream},
    tokio::{
        self,
        net::UdpSocket,
        sync::{mpsc, oneshot},
    },
    tokio_util::codec::Framed,
};
use kcp_sys::{
    endpoint::{KcpEndpoint, KcpPacketReceiver, KcpPakcetSender},
    packet_def::KcpPacket,
};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// First bytes of a relay-over-UDP session's opening datagram.
pub const HELLO: &[u8; 4] = b"FRR1";
/// Size of a KCP segment header.
pub(crate) const KCP_HDR: usize = 14;
const SYN_FLAG: u8 = 0x01;
const MAX_SESSIONS: usize = 256;
/// New sessions accepted per source IP within `PER_IP_WINDOW`.
pub(crate) const PER_IP_NEW: usize = 8;
/// Live sessions per source (doc 43 SC-02): above it the client falls back to
/// the TCP relay, and the rest of the table stays free for others.
const PER_IP_LIVE: usize = 64;
const PER_IP_WINDOW: Duration = Duration::from_secs(30);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Datagrams waiting for one session task; full means dropped (29b A5).
const SESSION_QUEUE: usize = 256;

// Leg timing. kcp-sys flags: PING 0x20, PONG 0x40 (a PONG is the PING
// echoed with PONG added).
const F_PING: u8 = 0x20;
const F_PONG: u8 = 0x40;
/// Client path probes (path selection by measured quality).
const PROBE_MAGIC: &[u8; 4] = b"FRP1";
/// The relay's own leg pings.
const LEG_MAGIC: &[u8; 4] = b"FRS1";
/// Where the peer-leg time goes in a probe reply: after magic and seq.
const PEER_AT: usize = KCP_HDR + 8;
/// Leg round-trip value meaning "not measured yet".
pub const RTT_UNKNOWN: u32 = u32::MAX;
const LEG_BURST: u32 = 5;
const LEG_BURST_GAP: Duration = Duration::from_millis(20);
const LEG_GAP: Duration = Duration::from_secs(2);
const LEG_SAMPLES: usize = 8;

/// One KCP leg's round-trip time and, once paired, the other leg's.
#[derive(Clone)]
pub struct LegRtt {
    pub own: Arc<AtomicU32>,
    pub peer: Arc<Mutex<Option<Arc<AtomicU32>>>>,
}

impl LegRtt {
    fn new() -> Self {
        Self {
            own: Arc::new(AtomicU32::new(RTT_UNKNOWN)),
            peer: Arc::new(Mutex::new(None)),
        }
    }

    /// The paired leg's round-trip time in ms, or `RTT_UNKNOWN` before pairing.
    fn peer_ms(&self) -> u32 {
        self.peer
            .lock()
            .ok()
            .and_then(|p| p.as_ref().map(|a| a.load(Ordering::Relaxed)))
            .unwrap_or(RTT_UNKNOWN)
    }
}

/// The relay's answer to a client path probe, or None if `d` is not one.
fn probe_reply(d: &[u8], peer_ms: u32) -> Option<Vec<u8>> {
    if d.len() < PEER_AT + 6 || d[12] & F_PING == 0 || d[12] & F_PONG != 0 {
        return None;
    }
    if &d[KCP_HDR..KCP_HDR + 4] != PROBE_MAGIC {
        return None;
    }
    let mut r = d.to_vec();
    r[12] |= F_PONG;
    r[PEER_AT..PEER_AT + 2].copy_from_slice(b"PL");
    r[PEER_AT + 2..PEER_AT + 6].copy_from_slice(&peer_ms.to_be_bytes());
    Some(r)
}

/// This leg's own pings and their replies.
struct LegTimer {
    seq: u32,
    sent: VecDeque<(u32, tokio::time::Instant)>,
    samples: VecDeque<u32>,
    next_at: tokio::time::Instant,
}

impl LegTimer {
    fn new() -> Self {
        Self {
            seq: 0,
            sent: VecDeque::new(),
            samples: VecDeque::new(),
            next_at: tokio::time::Instant::now() + LEG_BURST_GAP,
        }
    }

    /// Builds the next leg ping (32 bytes after the KCP conv header) and
    /// schedules the one after: a quick burst first, then every `LEG_GAP`.
    fn ping(&mut self, hdr: &[u8; 12]) -> Vec<u8> {
        let mut p = Vec::with_capacity(32);
        p.extend_from_slice(hdr);
        p.push(F_PING);
        p.push(0);
        p.extend_from_slice(LEG_MAGIC);
        p.extend_from_slice(&self.seq.to_be_bytes());
        p.resize(32, 0);
        let now = tokio::time::Instant::now();
        self.sent.push_back((self.seq, now));
        if self.sent.len() > 16 {
            self.sent.pop_front();
        }
        self.seq += 1;
        self.next_at = now
            + if self.seq < LEG_BURST {
                LEG_BURST_GAP
            } else {
                LEG_GAP
            };
        p
    }

    /// Consumes a reply to our own ping; the median of recent samples goes
    /// to `own`.
    fn on_reply(&mut self, d: &[u8], hdr: &Option<[u8; 12]>, own: &AtomicU32) -> bool {
        if d.len() < KCP_HDR + 8 || d[12] & F_PONG == 0 || &d[KCP_HDR..KCP_HDR + 4] != LEG_MAGIC {
            return false;
        }
        if hdr.map(|h| d[..12] == h).unwrap_or(false) {
            let seq = u32::from_be_bytes([d[18], d[19], d[20], d[21]]);
            if let Some(i) = self.sent.iter().position(|(s, _)| *s == seq) {
                let (_, t) = self.sent.remove(i).unwrap();
                self.samples.push_back(t.elapsed().as_millis() as u32);
                if self.samples.len() > LEG_SAMPLES {
                    self.samples.pop_front();
                }
                let mut v: Vec<u32> = self.samples.iter().copied().collect();
                v.sort_unstable();
                own.store(v[v.len() / 2], Ordering::Relaxed);
            }
        }
        true
    }
}

/// `QRD_RELAY_UDP=N` turns relay over UDP (KCP) off; default on.
pub fn enabled() -> bool {
    !crate::common::get_arg_or("QRD_RELAY_UDP", "Y".to_owned())
        .trim()
        .eq_ignore_ascii_case("N")
}

fn fec_allowed() -> bool {
    !crate::common::get_arg_or("QRD_RELAY_UDP_FEC", "Y".to_owned())
        .trim()
        .eq_ignore_ascii_case("N")
}

/// A KCP leg ready for `make_pair_`. `guard` keeps the KCP endpoint and its
/// UDP pump alive; drop it together with `stream`.
pub struct Accepted {
    pub stream: FramedStream,
    pub addr: SocketAddr,
    pub fec_k: u8,
    pub guard: SessionGuard,
    pub rtt: LegRtt,
}

/// Keeps a KCP session alive; dropping it stops the session's UDP pump.
pub struct SessionGuard {
    _endpoint: KcpEndpoint,
    stop: Option<oneshot::Sender<()>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

/// If `pkt` is the first datagram of a relay session, its FEC group size
/// (0 = no FEC). Anything else is not allowed to create state.
///
/// 不是合法的会话首包就返回 `None`，这样的包不能让中继留下任何状态。
pub fn parse_hello(pkt: &[u8]) -> Option<u8> {
    let plain = |p: &[u8], k: u8| {
        p.len() == KCP_HDR + HELLO.len() + 1
            && p[12] & SYN_FLAG != 0
            && &p[KCP_HDR..KCP_HDR + 4] == HELLO
            && p[KCP_HDR + 4] == k
    };
    if plain(pkt, 0) {
        return Some(0);
    }
    if pkt.len() > FEC_HDR && pkt[0] == FEC_MAGIC {
        let (index, count) = (pkt[3], pkt[4]);
        if (1..=16).contains(&count) && index < count && plain(&pkt[FEC_HDR..], count) {
            return Some(count);
        }
    }
    None
}

/// Live sessions from `ip`'s source.
fn live_from(entries: impl Iterator<Item = IpAddr>, ip: IpAddr) -> usize {
    let src = crate::conngate::source_key(ip);
    entries
        .filter(|e| crate::conngate::source_key(*e) == src)
        .count()
}

/// Sessions opened from `ip`'s source within `PER_IP_WINDOW`. Doc 29 (29b
/// A5): an IPv6 source is its /64, or a host could take a new address for
/// every session.
fn recent_from(entries: impl Iterator<Item = (IpAddr, Instant)>, ip: IpAddr) -> usize {
    let src = crate::conngate::source_key(ip);
    entries
        .filter(|(e, created)| {
            created.elapsed() < PER_IP_WINDOW && crate::conngate::source_key(*e) == src
        })
        .count()
}

struct Entry {
    tx: mpsc::Sender<Vec<u8>>,
    ip: IpAddr,
    created: Instant,
}

/// Where a session's replies go, and from which local address.
#[derive(Clone, Copy)]
struct Reply {
    to: SocketAddr,
    from: Option<Local6>,
}

/// The local IPv6 address (and interface) a datagram arrived on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Local6 {
    pub(crate) addr: std::net::Ipv6Addr,
    pub(crate) ifindex: u32,
}

/// The relay's UDP socket. Bound to the wildcard `[::]`, the kernel picks the
/// source address of a reply by routing; on a host with several IPv6 addresses
/// (SLAAC and DHCPv6, say) that need not be the address the client sent to,
/// and the client's connected socket drops the reply (b45, the IPv6-only
/// second relay). Each datagram's destination is read with `IPV6_PKTINFO` and
/// replies are sent from it. IPv4 (and mapped) traffic is unchanged.
pub(crate) struct RelaySocket {
    udp: Arc<UdpSocket>,
    pktinfo: bool,
}

impl RelaySocket {
    /// Wraps the socket and turns on `IPV6_RECVPKTINFO` for an IPv6 socket
    /// (logged when the platform cannot).
    pub(crate) fn new(udp: Arc<UdpSocket>) -> Self {
        let pktinfo =
            udp.local_addr().map(|a| a.is_ipv6()).unwrap_or(false) && pktinfo::enable(&udp);
        if !pktinfo && udp.local_addr().map(|a| a.is_ipv6()).unwrap_or(false) {
            log::warn!(
                "relay udp: IPV6_RECVPKTINFO unavailable, replies use the kernel's source address"
            );
        }
        Self { udp, pktinfo }
    }

    /// One datagram, its source and (with pktinfo) the local IPv6 address it
    /// was sent to.
    pub(crate) async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, Option<Local6>)> {
        if !self.pktinfo {
            let (n, a) = self.udp.recv_from(buf).await?;
            return Ok((n, a, None));
        }
        loop {
            self.udp.readable().await?;
            match self.udp.try_io(tokio::io::Interest::READABLE, || {
                pktinfo::recv(&self.udp, buf)
            }) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
    }

    /// Sends to `to`, from the local address `from` when pktinfo is on and the
    /// destination is IPv6; otherwise the kernel picks the source.
    pub(crate) async fn send_to(
        &self,
        buf: &[u8],
        to: SocketAddr,
        from: Option<Local6>,
    ) -> std::io::Result<usize> {
        let from = from.filter(|_| self.pktinfo && to.is_ipv6());
        let Some(from) = from else {
            return self.udp.send_to(buf, to).await;
        };
        loop {
            self.udp.writable().await?;
            match self.udp.try_io(tokio::io::Interest::WRITABLE, || {
                pktinfo::send(&self.udp, buf, to, from)
            }) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
    }
}

/// A destination worth pinning: a real (not mapped, not wildcard) IPv6 address.
fn pin(addr: std::net::Ipv6Addr, ifindex: u32) -> Option<Local6> {
    if addr.is_unspecified() || addr.to_ipv4_mapped().is_some() {
        return None;
    }
    Some(Local6 { addr, ifindex })
}

/// `IPV6_PKTINFO` via raw `recvmsg` / `sendmsg`: learn the local address a
/// datagram arrived at and send the reply from that same address.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pktinfo {
    use super::{pin, Local6};
    use hbb_common::tokio::net::UdpSocket;
    use std::{
        io,
        mem::{size_of, zeroed},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
        os::fd::AsRawFd,
    };

    /// Turns on `IPV6_RECVPKTINFO`; `false` if the kernel refused.
    pub(super) fn enable(udp: &UdpSocket) -> bool {
        let on: libc::c_int = 1;
        // SAFETY: `on` outlives the call and the length passed is its size.
        unsafe {
            libc::setsockopt(
                udp.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                &on as *const _ as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    }

    /// Non-blocking `recvmsg`: length, source, and the destination address
    /// from the `IPV6_PKTINFO` control message (if any).
    pub(super) fn recv(
        udp: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Local6>)> {
        // SAFETY: every pointer in `msg` (name, iov, control) is to a live local
        // or to `buf`, with its real size, so the kernel writes in bounds; the
        // zeroed C structs are valid as all-zero. `cbuf` is u64 for cmsghdr's
        // alignment, and headers come only from CMSG_FIRSTHDR / CMSG_NXTHDR,
        // which stay within `msg_controllen`.
        // 传给内核的指针都指向存活的缓冲区并带真实长度；控制消息只用
        // CMSG_* 宏遍历，不会越界。
        unsafe {
            let mut name: libc::sockaddr_storage = zeroed();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut cbuf = [0u64; 16];
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
            msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = size_of::<[u64; 16]>() as _;
            let n = libc::recvmsg(udp.as_raw_fd(), &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let from = to_socket_addr(&name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "address family"))?;
            let mut local = None;
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::IPPROTO_IPV6 && (*c).cmsg_type == libc::IPV6_PKTINFO {
                    let pi =
                        std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::in6_pktinfo);
                    local = pin(Ipv6Addr::from(pi.ipi6_addr.s6_addr), pi.ipi6_ifindex as u32);
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            Ok((n as usize, from, local))
        }
    }

    /// `sendmsg` to an IPv6 `to` with the source address set to `from`
    /// (the interface index only for a link-local source).
    pub(super) fn send(
        udp: &UdpSocket,
        buf: &[u8],
        to: SocketAddr,
        from: Local6,
    ) -> io::Result<usize> {
        let SocketAddr::V6(to6) = to else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not IPv6"));
        };
        // SAFETY: as in `recv`; the kernel only reads. `cbuf` (64 bytes) holds
        // the one IPV6_PKTINFO message (CMSG_SPACE of 20 bytes), so
        // CMSG_FIRSTHDR is not null and the write is in bounds.
        // 同 `recv`，内核只读；`cbuf` 放得下这一条控制消息，写入不会越界。
        unsafe {
            let mut name: libc::sockaddr_in6 = zeroed();
            name.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            name.sin6_port = to6.port().to_be();
            name.sin6_addr.s6_addr = to6.ip().octets();
            name.sin6_flowinfo = to6.flowinfo();
            name.sin6_scope_id = to6.scope_id();
            #[cfg(target_os = "macos")]
            {
                name.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
            }
            let mut iov = libc::iovec {
                iov_base: buf.as_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut cbuf = [0u64; 8];
            let space = libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as u32) as usize;
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
            msg.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::IPPROTO_IPV6;
            (*c).cmsg_type = libc::IPV6_PKTINFO;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as _;
            let mut pi: libc::in6_pktinfo = zeroed();
            pi.ipi6_addr.s6_addr = from.addr.octets();
            // Only link-local sources need the interface; for the rest the
            // routing table picks it, as for any other send.
            let ll = (from.addr.segments()[0] & 0xffc0) == 0xfe80;
            pi.ipi6_ifindex = if ll { from.ifindex as _ } else { 0 };
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in6_pktinfo, pi);
            let n = libc::sendmsg(udp.as_raw_fd(), &msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    /// A `sockaddr_storage` filled by the kernel as a `SocketAddr` (IPv4/IPv6
    /// only).
    ///
    /// # Safety
    /// `s` must hold a valid address of the family it names.
    unsafe fn to_socket_addr(s: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match s.ss_family as libc::c_int {
            libc::AF_INET6 => {
                // SAFETY: the family says IPv6 and `s` is large enough and aligned.
                let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                    a.sin6_flowinfo,
                    a.sin6_scope_id,
                )))
            }
            libc::AF_INET => {
                // SAFETY: as above, for IPv4.
                let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                    u16::from_be(a.sin_port),
                )))
            }
            _ => None,
        }
    }
}

/// Platforms without `IPV6_PKTINFO` support here: never enabled, so the
/// kernel picks the reply's source address.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod pktinfo {
    use super::Local6;
    use hbb_common::tokio::net::UdpSocket;
    use std::{io, net::SocketAddr};
    pub(super) fn enable(_: &UdpSocket) -> bool {
        false
    }
    pub(super) fn recv(
        _: &UdpSocket,
        _: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Local6>)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub(super) fn send(_: &UdpSocket, _: &[u8], _: SocketAddr, _: Local6) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Receive loop of the relay's UDP socket: routes datagrams to sessions by
/// source address and starts a session for each valid hello.
pub async fn serve(
    udp: Arc<UdpSocket>,
    blocked: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    out: mpsc::Sender<Accepted>,
) {
    let udp = Arc::new(RelaySocket::new(udp));
    let mut sessions: HashMap<SocketAddr, Entry> = HashMap::new();
    let mut buf = vec![0u8; 2048];
    let mut last_sweep = Instant::now();
    let mut last_refusal: Option<Instant> = None;
    loop {
        let (n, addr, local) = match udp.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                // ICMP port-unreachable from a vanished client surfaces here
                // on some platforms; it is not fatal for the socket.
                log::debug!("relay udp recv_from: {}", e);
                continue;
            }
        };
        // On a dual-stack socket IPv4 clients arrive as ::ffff:a.b.c.d. Keys,
        // limits and logs use the plain IPv4 form; replies go to `wire`.
        let wire = addr;
        let addr = hbb_common::try_into_v4(addr);
        if last_sweep.elapsed() > Duration::from_secs(5) {
            sessions.retain(|_, e| !e.tx.is_closed());
            last_sweep = Instant::now();
        }
        let pkt = &buf[..n];
        if let Some(e) = sessions.get(&addr) {
            match e.tx.try_send(pkt.to_vec()) {
                Ok(()) => continue,
                // Full: drop the datagram, as the network would.
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    sessions.remove(&addr);
                }
            }
        }
        let Some(fec_k) = parse_hello(pkt) else {
            continue;
        };
        if fec_k > 0 && !fec_allowed() {
            continue;
        }
        let ip = addr.ip();
        if blocked(ip) {
            continue;
        }
        sessions.retain(|_, e| !e.tx.is_closed());
        let recent = recent_from(sessions.values().map(|e| (e.ip, e.created)), ip);
        let live = live_from(sessions.values().map(|e| e.ip), ip);
        if sessions.len() >= MAX_SESSIONS || recent >= PER_IP_NEW || live >= PER_IP_LIVE {
            // Anyone can send hellos: one line a minute.
            if last_refusal.map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                last_refusal = Some(Instant::now());
                log::warn!(
                    "relay udp: refusing a session from {} ({} live, {} from it, {} new from it; logged once a minute)",
                    addr,
                    sessions.len(),
                    live,
                    recent
                );
            }
            continue;
        }
        let (tx, rx) = mpsc::channel(SESSION_QUEUE);
        sessions.insert(
            addr,
            Entry {
                tx,
                ip,
                created: Instant::now(),
            },
        );
        tokio::spawn(session(
            udp.clone(),
            addr,
            Reply {
                to: wire,
                from: local,
            },
            fec_k,
            pkt.to_vec(),
            rx,
            out.clone(),
        ));
    }
}

/// KCP settings for relay legs.
pub(crate) fn kcp_factory() -> kcp_sys::endpoint::KcpConfigFactory {
    // Same tuning as the client's QrdKcpOpts default (turbo, resend 2,
    // 10 ms tick).
    Box::new(|conv| {
        let mut c = kcp_sys::ffi_safe::KcpConfig::new_turbo(conv);
        c.resend = Some(2);
        c.interval = Some(10);
        c
    })
}

/// One KCP leg over UDP: feeds the (FEC-decoded) datagrams into a KCP
/// endpoint, pumps its output back to `peer`, and hands the resulting
/// stream to the relay's pairing via `out`.
async fn session(
    udp: Arc<RelaySocket>,
    peer: SocketAddr,
    wire: Reply,
    fec_k: u8,
    first: Vec<u8>,
    rx: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Accepted>,
) {
    let mut endpoint = KcpEndpoint::new();
    endpoint.set_kcp_config_factory(kcp_factory());
    endpoint.run().await;
    let input = endpoint.input_sender();
    let Some(output) = endpoint.output_receiver() else {
        return;
    };
    let (stop_tx, stop_rx) = oneshot::channel();
    let mut dec = FecDecoder::new();
    for d in dec.push(&first, fec_k > 0) {
        if d.len() >= KCP_HDR {
            let _ = input.send(BytesMut::from(&d[..]).into()).await;
        }
    }
    let rtt = LegRtt::new();
    tokio::spawn(pump(
        udp,
        wire,
        fec_k,
        rx,
        input,
        output,
        stop_rx,
        dec,
        rtt.clone(),
    ));
    let conn_id = match tokio::time::timeout(ACCEPT_TIMEOUT, endpoint.accept()).await {
        Ok(Ok(c)) => c,
        _ => {
            log::debug!("relay udp: handshake from {} did not complete", peer);
            let _ = stop_tx.send(());
            return;
        }
    };
    let ok = endpoint
        .conn_data(&conn_id)
        .map(|d| d.len() == 5 && &d[..4] == HELLO && d[4] == fec_k)
        .unwrap_or(false);
    let Some(stream) = (if ok {
        kcp_sys::stream::KcpStream::new(&endpoint, conn_id)
    } else {
        None
    }) else {
        let _ = stop_tx.send(());
        return;
    };
    let stream = FramedStream(
        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
        peer,
        None,
        0,
    );
    let guard = SessionGuard {
        _endpoint: endpoint,
        stop: Some(stop_tx),
    };
    let _ = out
        .send(Accepted {
            stream,
            addr: peer,
            fec_k,
            guard,
            rtt,
        })
        .await;
}

/// Moves datagrams between the shared socket and one session's KCP endpoint,
/// adding / removing the FEC layer.
#[allow(clippy::too_many_arguments)]
async fn pump(
    udp: Arc<RelaySocket>,
    peer: Reply,
    fec_k: u8,
    mut rx: mpsc::Receiver<Vec<u8>>,
    input: KcpPakcetSender,
    mut output: KcpPacketReceiver,
    mut stop: oneshot::Receiver<()>,
    mut dec: FecDecoder,
    rtt: LegRtt,
) {
    let fec = fec_k > 0;
    let mut enc = FecEncoder::new(fec_k);
    let flush = Duration::from_millis(FEC_FLUSH_MS);
    let mut flush_at: Option<tokio::time::Instant> = None;
    // Leg timing: this leg's KCP header, learnt from our own output, and its timer.
    let mut hdr: Option<[u8; 12]> = None;
    let mut timer = LegTimer::new();
    loop {
        let sleep = async {
            match flush_at {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        // Datagrams this turn wants to send, through the FEC layer.
        let mut send: Vec<Vec<u8>> = Vec::new();
        tokio::select! {
            _ = &mut stop => break,
            Some(data) = output.recv() => {
                let data: KcpPacket = data;
                let data = data.inner();
                if data.len() >= KCP_HDR {
                    let mut h = [0u8; 12];
                    h.copy_from_slice(&data[..12]);
                    hdr = Some(h);
                }
                send.push(data.to_vec());
            }
            _ = tokio::time::sleep_until(timer.next_at), if hdr.is_some() => {
                if let Some(h) = hdr {
                    send.push(timer.ping(&h));
                }
            }
            _ = sleep => {
                flush_at = None;
                if let Some(p) = enc.finish() {
                    let _ = udp.send_to(&p, peer.to, peer.from).await;
                }
            }
            r = rx.recv() => {
                let Some(pkt) = r else { break };
                for d in dec.push(&pkt, fec) {
                    if d.len() < KCP_HDR {
                        continue;
                    }
                    if timer.on_reply(&d, &hdr, &rtt.own) {
                        continue;
                    }
                    if let Some(r) = probe_reply(&d, rtt.peer_ms()) {
                        send.push(r);
                        continue;
                    }
                    let _ = input.send(BytesMut::from(&d[..]).into()).await;
                }
            }
        }
        let mut dead = false;
        for data in send {
            let (pkt, parity) = enc.push(&data);
            if udp.send_to(&pkt, peer.to, peer.from).await.is_err() {
                dead = true;
                break;
            }
            if let Some(p) = parity {
                let _ = udp.send_to(&p, peer.to, peer.from).await;
                flush_at = None;
            } else if fec && flush_at.is_none() {
                flush_at = Some(tokio::time::Instant::now() + flush);
            }
        }
        if dead {
            break;
        }
    }
    if dec.repaired > 0 {
        log::debug!(
            "relay udp {}: FEC repaired {} datagrams without retransmission",
            peer.to,
            dec.repaired
        );
    }
}

// ---------------------------------------------------------------------------
// XOR FEC, copied from QRDesk `src/kcp_stream.rs`. Keep the two in
// step: `fec_wire_vector` below and its twin in the client pin the format.
//   [0xF1][group u16 BE][index u8][count u8] payload
// index < count: data; index == count: parity = XOR of (len u16 BE || data).
// ---------------------------------------------------------------------------

const FEC_MAGIC: u8 = 0xF1;
const FEC_HDR: usize = 5;
const FEC_FLUSH_MS: u64 = 5;
const FEC_KEEP_GROUPS: usize = 64;

/// Adds one XOR parity datagram per group of `k` data datagrams.
pub(crate) struct FecEncoder {
    k: u8,
    group: u16,
    count: u8,
    parity: Vec<u8>,
}

impl FecEncoder {
    /// An encoder with group size `k` (0 = FEC off, datagrams pass through).
    pub(crate) fn new(k: u8) -> Self {
        Self {
            k,
            group: 0,
            count: 0,
            parity: Vec::new(),
        }
    }

    fn hdr(group: u16, index: u8, count: u8) -> [u8; FEC_HDR] {
        let g = group.to_be_bytes();
        [FEC_MAGIC, g[0], g[1], index, count]
    }

    /// Frames `data`; returns it and, when a group completes, its parity datagram.
    pub(crate) fn push(&mut self, data: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
        if self.k == 0 {
            return (data.to_vec(), None);
        }
        let mut out = Vec::with_capacity(FEC_HDR + data.len());
        out.extend_from_slice(&Self::hdr(self.group, self.count, self.k));
        out.extend_from_slice(data);
        xor_into(&mut self.parity, data);
        self.count += 1;
        let parity = if self.count >= self.k {
            self.finish()
        } else {
            None
        };
        (out, parity)
    }

    /// Parity for a partly filled group (flushed after a short idle).
    pub(crate) fn finish(&mut self) -> Option<Vec<u8>> {
        if self.count == 0 {
            return None;
        }
        let mut out = Vec::with_capacity(FEC_HDR + self.parity.len());
        out.extend_from_slice(&Self::hdr(self.group, self.count, self.count));
        out.extend_from_slice(&self.parity);
        self.parity.clear();
        self.count = 0;
        self.group = self.group.wrapping_add(1);
        Some(out)
    }
}

/// XORs a 2-byte big-endian length plus `data` into the parity accumulator,
/// growing it as needed (so payloads of different lengths can be recovered).
fn xor_into(acc: &mut Vec<u8>, data: &[u8]) {
    let need = 2 + data.len();
    if acc.len() < need {
        acc.resize(need, 0);
    }
    let l = (data.len() as u16).to_be_bytes();
    acc[0] ^= l[0];
    acc[1] ^= l[1];
    for (a, b) in acc[2..].iter_mut().zip(data) {
        *a ^= *b;
    }
}

#[derive(Default)]
struct FecGroup {
    data: HashMap<u8, Vec<u8>>,
    parity: Option<(u8, Vec<u8>)>,
    repaired: bool,
}

/// Recovers one lost datagram per group from its parity.
pub(crate) struct FecDecoder {
    groups: VecDeque<(u16, FecGroup)>,
    repaired: u64,
}

impl FecDecoder {
    /// An empty decoder.
    pub(crate) fn new() -> Self {
        Self {
            groups: Default::default(),
            repaired: 0,
        }
    }

    /// The FEC group `id`, created if new; only the newest `FEC_KEEP_GROUPS` are
    /// kept.
    fn group(&mut self, id: u16) -> &mut FecGroup {
        if let Some(i) = self.groups.iter().position(|g| g.0 == id) {
            return &mut self.groups[i].1;
        }
        if self.groups.len() >= FEC_KEEP_GROUPS {
            self.groups.pop_front();
        }
        self.groups.push_back((id, FecGroup::default()));
        &mut self.groups.back_mut().unwrap().1
    }

    /// Takes one received datagram; returns the payloads now deliverable.
    pub(crate) fn push(&mut self, pkt: &[u8], fec: bool) -> Vec<Vec<u8>> {
        if !fec {
            return vec![pkt.to_vec()];
        }
        if pkt.len() <= FEC_HDR || pkt[0] != FEC_MAGIC {
            return vec![];
        }
        let id = u16::from_be_bytes([pkt[1], pkt[2]]);
        let (index, count) = (pkt[3], pkt[4]);
        let body = &pkt[FEC_HDR..];
        let mut out = Vec::new();
        let g = self.group(id);
        if index < count {
            if g.data.contains_key(&index) {
                return out;
            }
            g.data.insert(index, body.to_vec());
            out.push(body.to_vec());
        } else if index == count && g.parity.is_none() {
            g.parity = Some((count, body.to_vec()));
        } else {
            return out;
        }
        if !g.repaired {
            if let Some((count, parity)) = &g.parity {
                if g.data.len() + 1 == *count as usize {
                    let mut acc = parity.clone();
                    for d in g.data.values() {
                        xor_into(&mut acc, d);
                    }
                    if acc.len() >= 2 {
                        let len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
                        if len > 0 && 2 + len <= acc.len() {
                            let missing = (0..*count).find(|i| !g.data.contains_key(i));
                            if let Some(m) = missing {
                                let d = acc[2..2 + len].to_vec();
                                g.data.insert(m, d.clone());
                                g.repaired = true;
                                out.push(d);
                                self.repaired += 1;
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b45 fix: on a wildcard IPv6 socket the destination of each datagram is
    /// learnt, and a reply sent from it reaches a connected client.
    #[tokio::test]
    async fn replies_from_the_address_the_client_used() {
        let Ok(srv) = UdpSocket::bind("[::]:0").await else {
            return;
        };
        let port = srv.local_addr().unwrap().port();
        let srv = RelaySocket::new(Arc::new(srv));
        let Ok(cli) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        cli.connect(("::1", port)).await.unwrap();
        cli.send(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from, local) =
            tokio::time::timeout(Duration::from_secs(2), srv.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"ping");
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert_eq!(local.map(|l| l.addr), Some(std::net::Ipv6Addr::LOCALHOST));
        }
        srv.send_to(b"pong", from, local).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"pong");
        // IPv4 through the same dual-stack socket: no pinning, plain send.
        let Ok(c4) = UdpSocket::bind("127.0.0.1:0").await else {
            return;
        };
        c4.connect(("127.0.0.1", port)).await.unwrap();
        c4.send(b"v4").await.unwrap();
        let (_, from, local) = srv.recv_from(&mut buf).await.unwrap();
        assert!(local.is_none());
        srv.send_to(b"ok", from, local).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), c4.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ok");
    }

    #[test]
    fn new_sessions_are_counted_per_64() {
        let now = Instant::now();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let live: Vec<(IpAddr, Instant)> = (1..=8)
            .map(|i| (ip(&format!("2001:db8:5:6::{i}")), now))
            .chain([(ip("2001:db8:5:7::1"), now), (ip("198.51.100.4"), now)])
            .collect();
        // A ninth address of the same /64 counts the eight before it.
        assert_eq!(
            recent_from(live.iter().copied(), ip("2001:db8:5:6::ffff")),
            PER_IP_NEW
        );
        assert_eq!(recent_from(live.iter().copied(), ip("2001:db8:5:7::2")), 1);
        assert_eq!(
            recent_from(live.iter().copied(), ip("::ffff:198.51.100.4")),
            1
        );
        assert_eq!(recent_from(live.iter().copied(), ip("198.51.100.5")), 0);
        let ips = || live.iter().map(|(a, _)| *a);
        assert_eq!(live_from(ips(), ip("2001:db8:5:6::ffff")), 8);
        assert_eq!(live_from(ips(), ip("198.51.100.4")), 1);
    }

    /// The same vector is asserted in QRDesk `kcp_stream.rs`
    /// (`fec_tests::fec_wire_vector`); a change on one side fails both.
    #[test]
    fn fec_wire_vector() {
        let mut enc = FecEncoder::new(2);
        let (a, p0) = enc.push(b"abc");
        let (b, p1) = enc.push(b"de");
        assert_eq!(a, [0xF1, 0, 0, 0, 2, b'a', b'b', b'c']);
        assert_eq!(b, [0xF1, 0, 0, 1, 2, b'd', b'e']);
        assert!(p0.is_none());
        // parity = (00 03 'a' 'b' 'c') ^ (00 02 'd' 'e' 00)
        assert_eq!(
            p1.unwrap(),
            [0xF1, 0, 0, 2, 2, 0, 1, b'a' ^ b'd', b'b' ^ b'e', b'c']
        );
    }

    #[test]
    fn single_loss_is_repaired() {
        let data: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 50 + i as usize * 31]).collect();
        for lost in 0..4 {
            let mut enc = FecEncoder::new(4);
            let mut dec = FecDecoder::new();
            let mut wire = vec![];
            for d in &data {
                let (p, par) = enc.push(d);
                wire.push(p);
                wire.extend(par);
            }
            let mut got = vec![];
            for (i, p) in wire.iter().enumerate() {
                if i != lost {
                    got.extend(dec.push(p, true));
                }
            }
            got.sort();
            let mut want = data.clone();
            want.sort();
            assert_eq!(got, want);
            assert_eq!(dec.repaired, 1);
        }
    }

    fn syn(k: u8) -> Vec<u8> {
        let mut p = vec![7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, SYN_FLAG, 0];
        p.extend_from_slice(HELLO);
        p.push(k);
        p
    }

    #[test]
    fn hello_parsing() {
        assert_eq!(parse_hello(&syn(0)), Some(0));
        let mut enc = FecEncoder::new(4);
        assert_eq!(parse_hello(&enc.push(&syn(4)).0), Some(4));
        // FEC header and hello disagree on k.
        let mut enc = FecEncoder::new(4);
        assert_eq!(parse_hello(&enc.push(&syn(3)).0), None);
        // Plain hello that claims FEC.
        assert_eq!(parse_hello(&syn(4)), None);
        // Not a SYN.
        let mut p = syn(0);
        p[12] = 0x08;
        assert_eq!(parse_hello(&p), None);
        // Wrong magic, short, empty.
        let mut p = syn(0);
        p[KCP_HDR] = b'X';
        assert_eq!(parse_hello(&p), None);
        assert_eq!(parse_hello(&[0xF1, 0, 0, 0, 1]), None);
        assert_eq!(parse_hello(&[]), None);
    }
}
