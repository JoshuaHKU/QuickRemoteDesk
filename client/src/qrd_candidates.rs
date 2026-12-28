//! legacy 1.9: private-address candidates.
//!
//! The controlled side only ever told the controller its *public* address.
//! Two sites joined by a VPN, or two machines behind different exits of one
//! network, could reach each other privately, but went through the relay over
//! the public internet instead (measured: 52 ms and 31 593 TCP retransmissions
//! in 3 minutes, where Parsec found an 11 ms private path).
//!
//! Now the controlled side also listens on a fresh TCP port on all interfaces
//! and reports `private IPv4:port` candidates plus a 16-byte secret in
//! `PunchHoleSent`; the server passes them (private ranges only, at most 4) in
//! `PunchHoleResponse`; the controller races them against the existing
//! attempts. A connection to the candidate listener must first send one frame,
//! `"FRC1" || secret`, before it is handed to the normal session entry point,
//! so a stranger on the LAN never gets a session (or its `same_account` flag)
//! through this port. Identity is still checked with the server-signed key.
//!
//! legacy 1.9: the same port number is also bound for UDP and serves one KCP
//! session (upstream's `KcpStream`, turbo mode: 1200-byte MTU, 10 ms tick,
//! fast resend after 2 duplicate acks, no congestion window). On a lossy path
//! TCP halves its window and stalls for an RTO on every loss; measured on the
//! win-1 VPN path (15 % random loss) it delivered a median 142 kbps where
//! Parsec's UDP stream held 0.9 Mbps. The controller tries KCP and TCP to each
//! candidate and prefers KCP; the same preamble guards both. Nothing changes
//! on the wire to the server: a candidate address now just means "TCP and
//! UDP on this port". Old controlled sides have no UDP socket there, so the
//! KCP handshake fails and TCP is used. `qrd-candidate-kcp = N` turns it off
//! on either side.
//!
//! 候选内网地址（旧版 1.9 起）。被控端过去只把公网地址告诉控制端，两端本可经 VPN 或内网
//! 直连，却绕道公网中继。
//!
//! 现在被控端另开一个 TCP 端口，把“内网 IPv4:端口”和 16 字节密钥放进 `PunchHoleSent`；
//! 服务端只转发内网段、最多 4 个；控制端拿它们与原有的几种连法赛跑。
//!
//! 安全边界：连到候选端口的一方必须先发 `"FRC1" || 密钥` 这一帧，才会交给正常的会话入口，
//! 所以局域网里的陌生人拿不到会话，也拿不到 `same_account` 标志。对端身份仍靠服务端签名的
//! 公钥核对，与走哪条路无关。
//!
//! 同一端口号还绑一个 UDP，供一条 KCP 会话使用（丢包线路上比 TCP 好得多），优先于 TCP；
//! UDP 绑不上或对端是旧版时退回 TCP。任一端设 `qrd-candidate-kcp = N` 即关闭。

use hbb_common::{log, AddrMangle};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Most private addresses offered or tried per connection.
pub const MAX_CANDIDATES: usize = 4;
/// Length of the per-request secret a candidate connection must present.
pub const SECRET_LEN: usize = 16;
const MAGIC: &[u8; 4] = b"FRC1";
/// How long a connection to the candidate listener has to present the preamble.
const PREAMBLE_TIMEOUT_MS: u64 = 2000;
/// QRD (doc 29c C-2): the largest frame read while waiting for the preamble
/// (which is a few dozen bytes).
const PREAMBLE_MAX_FRAME: usize = 64 << 10;
/// Connections a candidate listener waits on for a preamble at once.
const MAX_PENDING_PREAMBLES: usize = 16;
/// Controller side: per-candidate connect timeout. A private path either
/// answers within a few RTTs or does not exist.
pub const CONNECT_TIMEOUT_MS: u64 = 1500;

/// Segment size for private-path connections. Private paths are usually VPNs
/// or overlays with a reduced MTU (measured win-1 -> mac-1: 1400-1427 bytes;
/// Tailscale: 1280), and they rarely return ICMP "fragmentation needed", so
/// full 1460-byte segments were silently dropped and retransmitted (6.1 % of
/// all bytes in the first 92 test). 1240 fits a 1280 MTU and costs ~3 % of
/// headers. Override with the `qrd-candidate-mss` option (536..=1460, 0 = off).
pub const DEFAULT_MSS: u32 = 1240;

/// How long a TCP candidate that connected first waits for KCP to the same
/// address before it is used instead.
pub const KCP_GRACE_MS: u64 = 500;

/// KCP candidates are on unless `qrd-candidate-kcp = N`.
pub fn kcp_enabled() -> bool {
    hbb_common::config::Config::get_option("qrd-candidate-kcp") != "N"
}

/// MSS to use on private-network (VPN) candidate paths, if configured.
pub fn candidate_mss() -> Option<u32> {
    match hbb_common::config::Config::get_option("qrd-candidate-mss").trim() {
        "" => Some(DEFAULT_MSS),
        "0" => None,
        v => v.parse::<u32>().ok().filter(|v| (536..=1460).contains(v)),
    }
}

/// When it takes effect depends on the system: see `clamp_mss` and `clamp_mss_early`.
///
/// 限制该连接的 TCP 分段大小。何时生效因系统而异，见 `clamp_mss` 与 `clamp_mss_early`。
#[cfg(unix)]
pub fn set_mss(socket: &impl std::os::unix::io::AsRawFd, mss: u32) -> std::io::Result<()> {
    let v: hbb_common::libc::c_int = mss as _;
    // SAFETY: `socket` is borrowed for the whole call, so its fd is open; the option
    // value points at the live local `v`, and the length passed is exactly its size.
    let rc = unsafe {
        hbb_common::libc::setsockopt(
            socket.as_raw_fd(),
            hbb_common::libc::IPPROTO_TCP,
            hbb_common::libc::TCP_MAXSEG,
            &v as *const _ as *const hbb_common::libc::c_void,
            std::mem::size_of::<hbb_common::libc::c_int>() as _,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn clamp(socket: &impl std::os::unix::io::AsRawFd) {
    if let Some(mss) = candidate_mss() {
        if let Err(e) = set_mss(socket, mss) {
            log::warn!("candidates: TCP_MAXSEG {mss} refused: {e}");
        }
    }
}

/// Caps the segments *we send* on a connected socket. macOS only accepts a
/// useful TCP_MAXSEG after the connection is up (XNU bounds it by the current
/// segment size), so it is set right after connect / accept. The controlled
/// side sends the video, so its setting covers the heavy direction even when
/// the controller cannot clamp (Windows has no settable TCP_MAXSEG).
/// Linux: too late here, see `clamp_mss_early`.
pub fn clamp_mss(stream: &hbb_common::tokio::net::TcpStream) {
    #[cfg(all(unix, not(target_os = "linux")))]
    clamp(stream);
    #[cfg(not(all(unix, not(target_os = "linux"))))]
    let _ = stream;
}

/// Linux takes TCP_MAXSEG at the handshake only: on the socket before it connects, or on the
/// listener, for the connections it accepts. It then caps both directions.
#[cfg(target_os = "linux")]
fn clamp_mss_early(socket: &impl std::os::unix::io::AsRawFd) {
    clamp(socket);
}

/// RFC 1918 and CGNAT (100.64/10: Tailscale and similar overlays). Same table
/// as the server's filter.
///
/// 候选地址只认 RFC 1918 和 CGNAT（100.64/10，Tailscale 等叠加网络）；IPv6 一律不算。
/// 与服务端的过滤表相同。
pub fn is_private_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(_) => false,
    }
}

/// First bytes on a candidate TCP connection, proving both sides belong to the same session.
///
/// 候选连接上的开头字节，证明两端属于同一会话。
pub fn preamble(secret: &[u8]) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.extend_from_slice(secret);
    v
}

/// Constant-time check of a received preamble frame.
///
/// 校验收到的开头帧；比较耗时与内容无关，不泄露密钥猜对了几个字节。长度不符一律拒绝。
pub fn preamble_ok(frame: &[u8], secret: &[u8]) -> bool {
    if secret.len() != SECRET_LEN || frame.len() != MAGIC.len() + SECRET_LEN {
        return false;
    }
    let want = preamble(secret);
    want.iter()
        .zip(frame)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// What the controller may use from a PunchHoleResponse: decoded, re-checked
/// (private, non-zero port), capped. Empty without a proper secret.
///
/// 控制端从 PunchHoleResponse 里能用的候选地址。不信任服务端给的内容：重新检查是否内网地址、
/// 端口非零，并限制个数；没有合格的密钥就一个都不用。
pub fn from_response(cands: &[hbb_common::bytes::Bytes], secret: &[u8]) -> Vec<SocketAddr> {
    if secret.len() != SECRET_LEN {
        return Vec::new();
    }
    cands
        .iter()
        .map(|c| AddrMangle::decode(c))
        .filter(|a| a.port() != 0 && is_private_candidate(a.ip()))
        .take(MAX_CANDIDATES)
        .collect()
}

/// Private IPv4 addresses of the interfaces that are up, in interface order.
pub fn local_private_v4() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for i in crate::qrd_ifaces::get().iter() {
        for n in &i.ipv4 {
            let ip = n.addr;
            if !ip.is_loopback()
                && !ip.is_link_local()
                && is_private_candidate(IpAddr::V4(ip))
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out.truncate(MAX_CANDIDATES);
    out
}

/// legacy 1.9: whether `ip` sits on one of this machine's own IPv4 subnets,
/// i.e. a real LAN neighbour rather than an address reached through a VPN or
/// another router. Point-to-point (/32) and /0 interfaces never count.
///
/// `ip` 是否在本机某个 IPv4 子网里，即真正的局域网邻居，而不是经 VPN 或其他路由器才到得了的
/// 地址。点对点（/32）和 /0 接口不算。
pub fn on_link(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else {
        return false;
    };
    crate::qrd_ifaces::get()
        .iter()
        .flat_map(|i| i.ipv4.iter())
        .any(|n| same_subnet(n.addr, n.prefix_len, ip))
}

/// Whether `ip` is another host on `local/prefix_len` (not `local` itself; /0,
/// /32 and loopback never match).
fn same_subnet(local: Ipv4Addr, prefix_len: u8, ip: Ipv4Addr) -> bool {
    if prefix_len == 0 || prefix_len >= 32 || local == ip || local.is_loopback() {
        return false;
    }
    let mask = u32::MAX << (32 - prefix_len as u32);
    u32::from(local) & mask == u32::from(ip) & mask
}

/// legacy 1.9, controlled side: once a session that came in over a routed
/// private path (VPN) had to scale its capture down, stop offering private
/// candidates to that peer's public address for AVOID_FOR, so the next
/// sessions go through the relay. The 100 and 101 tests: win-1's VPN probed
/// clean and fell over within 20-40 s of 4K video, every time.
/// 1.9 b108: also set when the frame rate had to drop to 10 fps or less
/// (resolution now drops last), and kept across restarts in the local option
/// `qrd-avoid-routed` (`ip=unix secs,...`): the 107 upgrade restart forgot
/// it and the laptop went over its collapsing VPN path again.
///
/// 被控端：某个会话经路由的内网路径（VPN）进来，后来过载到只能缩小画面或帧率降到 10 帧以下，
/// 就在这段时间内不再向对方那个公网地址提供内网候选，后续会话走中继。记录保存在本机选项
/// `qrd-avoid-routed` 里，重启后仍有效。
pub const AVOID_FOR: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

lazy_static::lazy_static! {
    static ref AVOID: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> = Default::default();
    static ref ROUTED_SESSIONS: std::sync::Mutex<std::collections::HashMap<i32, IpAddr>> = Default::default();
}

const AVOID_OPT: &str = "qrd-avoid-routed";

/// Unix seconds; 0 if the clock is before 1970.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// QRDesk b33: the avoid list names peers by a salted hash of their
/// public IP, not the IP itself (it is persisted in the local config). The
/// salt is this install's uuid, so the tag cannot be looked up across
/// machines.
///
/// 避让名单里存的是对方公网 IP 的加盐散列，不存 IP 本身（名单会写进本机配置）。盐是本机安装的
/// uuid，因此不能跨机器比对。
pub fn avoid_tag(ip: IpAddr) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"qrd-avoid-routed\0");
    if !cfg!(test) {
        h.update(hbb_common::get_uuid());
    }
    h.update(ip.to_string().as_bytes());
    hex::encode(&h.finalize()[..8])
}

/// Whether `s` is an [`avoid_tag`] (16 hex chars) rather than a raw IP
/// from an older config.
fn is_tag(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// QRDesk b33: a public IP for the log, last part hidden
/// (`203.0.113.x`, `2001:db8:1::x`).
pub fn mask_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.x", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let g = v6.segments();
            format!("{:x}:{:x}:{:x}::x", g[0], g[1], g[2])
        }
    }
}

/// Parse `tag=unix secs,...` into marks still within AVOID_FOR. Entries
/// written by b32 and earlier carry the IP itself and are turned into tags.
fn parse_avoid(v: &str, now_unix: u64) -> Vec<(String, u64)> {
    v.split(',')
        .filter_map(|e| {
            let (k, ts) = e.split_once('=')?;
            let k = k.trim();
            let tag = if is_tag(k) {
                k.to_ascii_lowercase()
            } else {
                avoid_tag(k.parse::<IpAddr>().ok()?)
            };
            let ts: u64 = ts.trim().parse().ok()?;
            let age = now_unix.checked_sub(ts)?;
            (age < AVOID_FOR.as_secs()).then_some((tag, age))
        })
        .collect()
}

/// Load the persisted marks once per process.
fn load_avoid(a: &mut std::collections::HashMap<String, std::time::Instant>) {
    static LOADED: std::sync::Once = std::sync::Once::new();
    LOADED.call_once(|| {
        if cfg!(test) {
            return;
        }
        let v = hbb_common::config::LocalConfig::get_option(AVOID_OPT);
        for (ip, age) in parse_avoid(&v, unix_now()) {
            if let Some(t) =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(age))
            {
                a.entry(ip).or_insert(t);
            }
        }
        if !a.is_empty() {
            log::info!(
                "candidates: {} relay-only peer(s) remembered from before the restart",
                a.len()
            );
        }
    });
}

/// Persists the avoid list as `tag=unix_ts,...` (skipped in tests).
fn save_avoid(a: &std::collections::HashMap<String, std::time::Instant>) {
    if cfg!(test) {
        return;
    }
    let now = unix_now();
    let v: Vec<String> = a
        .iter()
        .map(|(ip, t)| format!("{}={}", ip, now.saturating_sub(t.elapsed().as_secs())))
        .collect();
    hbb_common::config::LocalConfig::set_option_fresh(AVOID_OPT.to_owned(), v.join(","));
}

/// Private candidates are not offered to `peer` right now.
pub fn avoiding(peer: IpAddr) -> bool {
    let mut a = AVOID.lock().unwrap();
    load_avoid(&mut a);
    a.retain(|_, t| t.elapsed() < AVOID_FOR);
    a.contains_key(&avoid_tag(peer))
}

/// Connection `conn_id` runs over a routed private path from `peer`.
pub fn track_routed(conn_id: i32, peer: IpAddr) {
    ROUTED_SESSIONS.lock().unwrap().insert(conn_id, peer);
}

/// Forget the path bookkeeping of a closed connection.
pub fn untrack_routed(conn_id: i32) {
    ROUTED_SESSIONS.lock().unwrap().remove(&conn_id);
}

/// The link to `conn_ids` was overloaded: the capture was scaled down, or
/// (1.9 b108) the frame rate had to drop to 10 fps or less.
///
/// 这些连接的线路过载了（画面被缩小，或帧率降到 10 帧以下）。只有经路由的内网路径进来的连接才
/// 会被记入避让名单，其他连接忽略。
pub fn on_capture_downscale(conn_ids: impl IntoIterator<Item = i32>) {
    let peers: Vec<IpAddr> = {
        let r = ROUTED_SESSIONS.lock().unwrap();
        conn_ids
            .into_iter()
            .filter_map(|id| r.get(&id).copied())
            .collect()
    };
    if peers.is_empty() {
        return;
    }
    let mut a = AVOID.lock().unwrap();
    load_avoid(&mut a);
    a.retain(|_, t| t.elapsed() < AVOID_FOR);
    let mut added = false;
    for p in peers {
        if a.insert(avoid_tag(p), std::time::Instant::now()).is_none() {
            added = true;
            log::info!(
                "candidates: routed private path from {} overloaded; relay only for {:?}",
                mask_ip(p),
                AVOID_FOR
            );
        }
    }
    if added {
        save_avoid(&a);
    }
}

/// Controlled side: one listener per punch request.
pub struct Offer {
    pub candidates: Vec<hbb_common::bytes::Bytes>,
    pub secret: hbb_common::bytes::Bytes,
    /// The TCP listener lives in this task: once it has ended, the port is closed.
    #[cfg(test)]
    tcp_task: hbb_common::tokio::task::JoinHandle<()>,
    #[cfg(test)]
    has_udp: bool,
}

/// Starts the candidate listener and returns what to put in `PunchHoleSent`,
/// or `None` when this machine has no private address (or binding fails).
/// The listener accepts until `timeout_ms`; the first connection that presents
/// the preamble becomes a normal session (`create_tcp_connection`, with this
/// request's `meta`), and the listener closes.
///
/// 启动候选监听，返回要放进 `PunchHoleSent` 的内容；本机没有内网地址、绑定失败，或该对端正在
/// 避让期时返回 `None`（照旧走打洞和中继）。
/// 监听到 `timeout_ms` 为止；第一条给出正确开头帧的连接带着本次请求的 `meta` 成为正常会话，
/// 随后监听关闭。不在同一子网的连接记下 `qrd_routed_peer`，供过载时避让。
pub async fn offer(
    server: crate::server::ServerPtr,
    meta: crate::server::ConnectionMeta,
    peer: IpAddr,
    timeout_ms: u64,
) -> Option<Offer> {
    if avoiding(peer) {
        log::info!(
            "candidates: not offered to {}: its private path overloaded recently",
            mask_ip(peer)
        );
        return None;
    }
    offer_with(timeout_ms, move |s, addr| {
        let (server, mut meta) = (server.clone(), meta.clone());
        if !on_link(addr.ip()) {
            meta.qrd_routed_peer = Some(peer);
        }
        async move {
            let waiting = crate::server::Waiting::new();
            if let Err(e) = crate::server::create_tcp_connection(server, s, addr, true, meta).await
            {
                log::warn!("candidates: session from {} failed: {}", addr, e);
            }
            waiting
        }
    })
    .await
}

/// `offer` with the session entry point as a parameter (tests use a probe). What that returns is kept
/// until everything has been delivered.
pub async fn offer_with<F, Fut>(timeout_ms: u64, on_session: F) -> Option<Offer>
where
    F: Fn(hbb_common::Stream, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send,
{
    offer_within(timeout_ms, PREAMBLE_TIMEOUT_MS, on_session).await
}

/// `preamble_ms`: how long a TCP connection gets for its preamble.
async fn offer_within<F, Fut>(timeout_ms: u64, preamble_ms: u64, on_session: F) -> Option<Offer>
where
    F: Fn(hbb_common::Stream, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send,
{
    let ips = local_private_v4();
    if ips.is_empty() {
        return None;
    }
    let listener = match hbb_common::tokio::net::TcpListener::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        0,
    ))
    .await
    {
        Ok(l) => l,
        Err(e) => {
            log::debug!("candidates: cannot listen: {}", e);
            return None;
        }
    };
    #[cfg(target_os = "linux")]
    clamp_mss_early(&listener);
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(_) => return None,
    };
    let secret = hbb_common::sodiumoxide::randombytes::randombytes(SECRET_LEN);
    let candidates: Vec<hbb_common::bytes::Bytes> = ips
        .iter()
        .map(|ip| AddrMangle::encode(SocketAddr::new(IpAddr::V4(*ip), port)).into())
        .collect();
    // Same port number for KCP. UDP and TCP ports are separate
    // namespaces, so this is almost always free; if not, TCP alone it is.
    let udp = if kcp_enabled() {
        match hbb_common::tokio::net::UdpSocket::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port,
        ))
        .await
        {
            Ok(u) => Some(u),
            Err(e) => {
                log::debug!("candidates: no UDP on port {}: {}", port, e);
                None
            }
        }
    } else {
        None
    };
    log::debug!(
        "candidates: listening on port {} ({}) for {:?}",
        port,
        if udp.is_some() { "TCP+KCP" } else { "TCP" },
        ips
    );
    let deadline =
        hbb_common::tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    #[cfg(test)]
    let has_udp = udp.is_some();
    if let Some(udp) = udp {
        hbb_common::tokio::spawn(kcp_accept_once(
            udp,
            deadline,
            secret.clone(),
            on_session.clone(),
        ));
    }
    let task_secret = secret.clone();
    let _tcp_task = hbb_common::tokio::spawn(async move {
        use std::sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc,
        };
        // Each connection reads its preamble in its own task, so one that
        // says nothing cannot hold up the real one; the first valid wins.
        let won = Arc::new(AtomicBool::new(false));
        let won_note = Arc::new(hbb_common::tokio::sync::Notify::new());
        let pending = Arc::new(AtomicUsize::new(0));
        loop {
            let accepted = hbb_common::tokio::select! {
                r = hbb_common::tokio::time::timeout_at(deadline, listener.accept()) => r,
                _ = won_note.notified() => {
                    // One session per offer: close the port now, not when
                    // the (possibly hours-long) session ends.
                    return;
                }
            };
            let (stream, addr) = match accepted {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => {
                    log::debug!("candidates: accept failed: {}", e);
                    continue;
                }
                Err(_) => {
                    log::debug!("candidates: nobody came on port {}", port);
                    return;
                }
            };
            if pending.load(Ordering::SeqCst) >= MAX_PENDING_PREAMBLES {
                log::debug!(
                    "candidates: dropped a connection from {}: too many waiting",
                    mask_ip(addr.ip())
                );
                continue;
            }
            pending.fetch_add(1, Ordering::SeqCst);
            let (won, won_note, pending) = (won.clone(), won_note.clone(), pending.clone());
            let (secret, on_session) = (task_secret.clone(), on_session.clone());
            hbb_common::tokio::spawn(async move {
                stream.set_nodelay(true).ok();
                clamp_mss(&stream);
                let local = stream.local_addr().unwrap_or(addr);
                let mut s = hbb_common::Stream::from(stream, local);
                s.set_max_packet_length(PREAMBLE_MAX_FRAME);
                let r = s.next_timeout(preamble_ms).await;
                pending.fetch_sub(1, Ordering::SeqCst);
                match r {
                    Some(Ok(frame)) if preamble_ok(&frame, &secret) => {
                        // A session sets its own pre-login limit; a spare path
                        // joins a session that is already logged in.
                        s.set_max_packet_length(usize::MAX);
                        if won.swap(true, Ordering::SeqCst) {
                            log::debug!(
                                "candidates: a second valid connection from {} dropped",
                                mask_ip(addr.ip())
                            );
                            return;
                        }
                        won_note.notify_one();
                        log::info!(
                            "candidates: {} connected via private address {}",
                            mask_ip(addr.ip()),
                            mask_ip(local.ip())
                        );
                        on_session(s, addr).await;
                    }
                    // QRD (doc 29c C-12): since b49 the controller closes
                    // the path it did not choose without a preamble.
                    None => log::info!(
                        "candidates: a connection from {} closed or sent nothing (not chosen)",
                        mask_ip(addr.ip())
                    ),
                    _ => {
                        log::warn!(
                            "candidates: dropped a connection from {} without a valid preamble",
                            mask_ip(addr.ip())
                        );
                    }
                }
            });
        }
    });
    Some(Offer {
        candidates,
        secret: secret.into(),
        #[cfg(test)]
        tcp_task: _tcp_task,
        #[cfg(test)]
        has_udp,
    })
}

/// Controlled side, KCP candidate: the first datagram on the candidate's UDP port
/// fixes the peer (the socket is connected to it), then a KCP session is
/// accepted and must present the preamble like a TCP candidate. One attempt
/// per offer: a stranger who gets in first only makes the controller fall
/// back to TCP.
///
/// 被控端的 KCP 候选：第一个数据报就定下对端（socket 随即 connect 到它），再接受一条 KCP
/// 会话，同样必须给出开头帧。每次提议只有一次机会：陌生人抢先也只会让控制端退回 TCP，拿不到
/// 会话。
async fn kcp_accept_once<F, Fut>(
    udp: hbb_common::tokio::net::UdpSocket,
    deadline: hbb_common::tokio::time::Instant,
    secret: Vec<u8>,
    on_session: F,
) where
    F: Fn(hbb_common::Stream, SocketAddr) -> Fut + Send + 'static,
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send,
{
    let mut buf = vec![0u8; 1500];
    let (n, from) = loop {
        match hbb_common::tokio::time::timeout_at(deadline, udp.recv_from(&mut buf)).await {
            Ok(Ok(x)) => break x,
            // Windows: too long, so none of ours.
            Ok(Err(e)) if hbb_common::udp::is_about_one_datagram(&e) => {}
            _ => return,
        }
    };
    if n < 8 {
        log::warn!(
            "candidates: dropped a short datagram from {}",
            mask_ip(from.ip())
        );
        return;
    }
    if let Err(e) = udp.connect(from).await {
        log::debug!("candidates: KCP connect to {} failed: {}", from, e);
        return;
    }
    let left = deadline
        .saturating_duration_since(hbb_common::tokio::time::Instant::now())
        .max(std::time::Duration::from_millis(PREAMBLE_TIMEOUT_MS));
    let (kcp, mut s) = match crate::kcp_stream::KcpStream::accept_fast(
        std::sync::Arc::new(udp),
        left,
        &buf[..n],
        crate::kcp_stream::QrdKcpOpts::from_config(),
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            log::debug!("candidates: KCP accept from {} failed: {}", from, e);
            return;
        }
    };
    s.set_max_packet_length(PREAMBLE_MAX_FRAME);
    match s.next_timeout(PREAMBLE_TIMEOUT_MS).await {
        Some(Ok(frame)) if preamble_ok(&frame, &secret) => {
            s.set_max_packet_length(usize::MAX);
            log::info!(
                "candidates: {} connected over KCP (UDP)",
                mask_ip(from.ip())
            );
            let _until_delivered = on_session(s, from).await;
            // The KCP endpoint (and its UDP pump) lives as long as the session, and until its last
            // words have arrived.
            kcp.finish().await;
        }
        None => log::info!(
            "candidates: a KCP session from {} closed or sent nothing (not chosen)",
            mask_ip(from.ip())
        ),
        _ => log::warn!(
            "candidates: dropped a KCP session from {} without a valid preamble",
            mask_ip(from.ip())
        ),
    }
}

/// How long a finished relay waits for a still-running private candidate.
pub const PREFER_GRACE_MS: u64 = 500;

/// Controller side: prefer a private path over the relay. Plain
/// "first to succeed" let the relay win whenever it happened to be quicker to
/// set up (93 test: relay ready in 6-11 ms, the candidate a few ms later, so it
/// was cancelled), giving the relay's worse path for the whole session.
/// - a candidate succeeds first: use it;
/// - the others (relay, IPv6) succeed first: wait up to `grace` for a
///   candidate, use it if it comes, else keep the relay;
/// - all candidates fail: the others decide, as before.
///
/// 控制端：内网路径优先于中继。只按“谁先连上用谁”，中继常因早几毫秒而胜出，整个会话就一直走
/// 较差的路。
/// - 候选先成功：直接用；
/// - 其他路径先成功：最多再等 `grace`，候选来了用候选，否则用已连上的；
/// - 候选全部失败：由其他路径决定。
pub async fn prefer_candidates<'a, T, E>(
    candidates: Vec<hbb_common::futures::future::BoxFuture<'a, Result<T, E>>>,
    others: Vec<hbb_common::futures::future::BoxFuture<'a, Result<T, E>>>,
    grace: std::time::Duration,
) -> Result<T, E>
where
    T: Send + 'a,
    E: Send + 'a,
{
    use hbb_common::futures::future::select_ok;
    if candidates.is_empty() {
        return select_ok(others).await.map(|x| x.0);
    }
    if others.is_empty() {
        return select_ok(candidates).await.map(|x| x.0);
    }
    let mut c = select_ok(candidates);
    let mut o = select_ok(others);
    hbb_common::tokio::select! {
        r = &mut c => match r {
            Ok((v, _)) => Ok(v),
            Err(_) => o.await.map(|x| x.0),
        },
        r = &mut o => match r {
            Ok((v, _)) => match hbb_common::tokio::time::timeout(grace, &mut c).await {
                Ok(Ok((cv, _))) => {
                    log::info!("candidates: preferred path arrived within {:?}", grace);
                    Ok(cv)
                }
                _ => Ok(v),
            },
            Err(_) => c.await.map(|x| x.0),
        },
    }
}

/// A connected path: stream, its KCP endpoint if over UDP, and a path label.
pub type Conn = (
    hbb_common::Stream,
    Option<crate::kcp_stream::KcpStream>,
    &'static str,
);

/// The path label of a connected path ([`choose_path`] logs it).
pub trait PathLabel {
    fn path_label(&self) -> &'static str;
}

impl PathLabel for Conn {
    fn path_label(&self) -> &'static str {
        self.2
    }
}

/// QRD (doc 29c C-5): a connected path with the address it went to (`None`
/// for the relay).
impl PathLabel
    for (
        hbb_common::Stream,
        Option<crate::kcp_stream::KcpStream>,
        &'static str,
        Option<SocketAddr>,
    )
{
    fn path_label(&self) -> &'static str {
        self.2
    }
}

/// `qrd-path-prefer`: `auto` (measure, the default), `relay`, `private`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathPrefer {
    Auto,
    Relay,
    Private,
}

#[cfg(test)]
thread_local! {
    /// The preference for this thread: the tests do not touch the real setting.
    pub static PREFER: std::cell::Cell<Option<PathPrefer>> = const { std::cell::Cell::new(None) };
}

/// Path preference from `qrd-path-prefer` (auto / private / relay); any other
/// value means auto.
///
/// 由 `qrd-path-prefer` 决定；不认识的值一律当作 auto。
pub fn path_prefer() -> PathPrefer {
    #[cfg(test)]
    if let Some(p) = PREFER.with(|p| p.get()) {
        return p;
    }
    match hbb_common::config::Config::get_option("qrd-path-prefer").trim() {
        "relay" => PathPrefer::Relay,
        "private" => PathPrefer::Private,
        _ => PathPrefer::Auto,
    }
}

/// How long a failed LAN-direct attempt is remembered (see LAN_DIRECT_FAILS).
const PATH_VERDICT_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

// QRDesk 1.0 b17: LAN addresses a direct connection could not reach.
// The server says `is_local` whenever both ends share a public IP -- which
// two networks behind one carrier NAT also do (win-1 and a MacBook on a
// phone hotspot) -- and the controller then waited the full 1 s direct
// timeout before asking for the relay, on every connection. A failure is
// remembered per peer and LAN IP for PATH_VERDICT_TTL; a success clears it.
lazy_static::lazy_static! {
    /// LAN addresses a direct connection could not reach, by peer and address (see above).
    ///
    /// 连不通的局域网直连地址。两端公网 IP 相同时服务端就说 `is_local`，但同一运营商 NAT 后面的
    /// 两个网络也满足，于是每次连接都要白等 1 秒直连超时才去请求中继。失败按“对端 + 局域网 IP”
    /// 记一段时间，成功即清除。
    static ref LAN_DIRECT_FAILS: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> = Default::default();
}

/// Key under which the result of a LAN-direct attempt to `peer` at `addr` is remembered.
pub fn lan_direct_key(peer: &str, addr: &SocketAddr) -> String {
    format!("{}|{}", peer, addr.ip())
}

/// How long ago the direct LAN connection for `key` failed, if within the TTL.
pub fn lan_direct_failed_at(key: &str, now: std::time::Instant) -> Option<std::time::Duration> {
    let mut v = LAN_DIRECT_FAILS.lock().ok()?;
    v.retain(|_, t| now.saturating_duration_since(*t) < PATH_VERDICT_TTL);
    v.get(key).map(|t| now.saturating_duration_since(*t))
}

/// Remember whether a LAN-direct attempt succeeded, so the next connection can skip a dead address.
pub fn remember_lan_direct(key: &str, ok: bool) {
    if let Ok(mut v) = LAN_DIRECT_FAILS.lock() {
        if ok {
            v.remove(key);
        } else {
            v.insert(key.to_owned(), std::time::Instant::now());
        }
    }
}

/// Controller side: which of a private candidate path and the relay (or
/// another non-candidate path) starts the session.
///
/// QRDesk 1.0 b32: no measuring in front of the login any more --
/// the session starts on the first path that is up, and the path finder
/// (`qrd_pathfinder`) measures and switches while the session runs:
///
/// - a candidate that connects first is taken at once;
/// - a relay that connects first is taken at once when the relay won last
///   time for this peer on this network (`qrd_pathfinder::remembered`, 7
///   days), otherwise it waits up to `grace` for a candidate.
///
/// `qrd-path-prefer=private` prefers the candidates (the others are used only when they fail).
/// With "always relay" the caller passes no candidates: see `LoginConfigHandler::qrd_relay_only`.
///
/// 控制端：由候选内网路径还是中继（或其他非候选路径）开始会话。登录前不再测速，先通的先用，
/// 会话进行中由 `qrd_pathfinder` 测量并切换：
/// - 候选先通：立即采用；
/// - 中继先通：若上次在这个网络上对这个对端也是中继胜出，立即采用；否则最多等候选 `grace`。
/// `qrd-path-prefer=private` 优先候选（不通时才用其他）。“总是中继”时调用者不会传入候选，见
/// `LoginConfigHandler::qrd_relay_only`。
pub async fn choose_path<'a, T: PathLabel + Send + 'a>(
    candidates: Vec<hbb_common::futures::future::BoxFuture<'a, hbb_common::ResultType<T>>>,
    others: Vec<hbb_common::futures::future::BoxFuture<'a, hbb_common::ResultType<T>>>,
    grace: std::time::Duration,
    peer: &str,
) -> hbb_common::ResultType<T> {
    use hbb_common::futures::{future::select_ok, FutureExt};
    use hbb_common::tokio::time::timeout;
    if candidates.is_empty() {
        return select_ok(others).await.map(|x| x.0);
    }
    if others.is_empty() {
        return select_ok(candidates).await.map(|x| x.0);
    }
    if path_prefer() == PathPrefer::Private {
        log::info!("path: qrd-path-prefer=private");
        return prefer_candidates(candidates, others, grace).await;
    }
    let mut c = select_ok(candidates).boxed();
    let mut o = select_ok(others).boxed();
    let remembered = if peer.is_empty() {
        None
    } else {
        crate::qrd_pathfinder::remembered(peer)
    };
    hbb_common::tokio::select! {
        r = &mut c => match r {
            Ok((cv, _)) => Ok(cv),
            Err(_) => o.await.map(|x| x.0),
        },
        r = &mut o => match r {
            Ok((ov, _)) => {
                if let Some((kind, age)) = &remembered {
                    if kind == "relay" {
                        log::info!(
                            "path: taking {} at once (the relay won {} s ago)",
                            ov.path_label(),
                            age.as_secs()
                        );
                        return Ok(ov);
                    }
                }
                match timeout(grace, &mut c).await {
                    Ok(Ok((cv, _))) => {
                        log::info!("candidates: preferred path arrived within {:?}", grace);
                        Ok(cv)
                    }
                    _ => Ok(ov),
                }
            }
            Err(_) => c.await.map(|x| x.0),
        },
    }
}

/// Controller side: TCP to one candidate, without the preamble yet.
async fn dial(addr: SocketAddr) -> hbb_common::ResultType<hbb_common::Stream> {
    let socket = hbb_common::tokio::net::TcpSocket::new_v4()?;
    #[cfg(target_os = "linux")]
    clamp_mss_early(&socket);
    let stream = hbb_common::tokio::time::timeout(
        std::time::Duration::from_millis(CONNECT_TIMEOUT_MS),
        socket.connect(addr),
    )
    .await
    .map_err(|_| hbb_common::anyhow::anyhow!("candidate {} timed out", addr))??;
    stream.set_nodelay(true).ok();
    clamp_mss(&stream);
    let local = stream.local_addr()?;
    Ok(hbb_common::Stream::from(stream, local))
}

/// Controller side: KCP over UDP to one candidate, without the preamble yet.
async fn dial_kcp(
    addr: SocketAddr,
) -> hbb_common::ResultType<(hbb_common::Stream, crate::kcp_stream::KcpStream)> {
    let udp = hbb_common::tokio::net::UdpSocket::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        0,
    ))
    .await?;
    udp.connect(addr).await?;
    // legacy 1.9: kcp-sys sends a SYN once; on the lossy VPN of the 99 test
    // one lost SYN or SYN-ACK failed the whole KCP path. Three tries of
    // 400 ms each fit in the same budget as the single 1.5 s one.
    let (kcp, s) = crate::kcp_stream::KcpStream::connect_qrd_data(
        std::sync::Arc::new(udp),
        std::time::Duration::from_millis(CONNECT_TIMEOUT_MS / 4),
        3,
        crate::kcp_stream::QrdKcpOpts::from_config(),
        hbb_common::bytes::Bytes::new(),
    )
    .await?;
    Ok((s, kcp))
}

/// Controller side: the preamble that turns a dialled connection into the
/// session (the controlled side waits `PREAMBLE_TIMEOUT_MS` for it).
async fn present(s: &mut hbb_common::Stream, secret: &[u8]) -> hbb_common::ResultType<()> {
    s.send_raw(preamble(secret)).await
}

/// Controller side: connect to one candidate and present the preamble
/// (tests; sessions use [`connect_best`]).
#[cfg(test)]
pub async fn connect(
    addr: SocketAddr,
    secret: Vec<u8>,
) -> hbb_common::ResultType<hbb_common::Stream> {
    let mut s = dial(addr).await?;
    present(&mut s, &secret).await?;
    log::debug!("candidates: connected to private address {}", addr);
    Ok(s)
}

/// Controller side: KCP over UDP to one candidate, then the preamble (tests).
#[cfg(test)]
pub async fn connect_kcp(
    addr: SocketAddr,
    secret: Vec<u8>,
) -> hbb_common::ResultType<(hbb_common::Stream, crate::kcp_stream::KcpStream)> {
    let (mut s, kcp) = dial_kcp(addr).await?;
    present(&mut s, &secret).await?;
    log::debug!("candidates: connected to private address {} over KCP", addr);
    Ok((s, kcp))
}

/// Controller side: the best path to one candidate. KCP and TCP race; KCP
/// wins outright, or within `KCP_GRACE_MS` of TCP connecting first.
/// Returns the stream, the KCP endpoint to keep alive, and the path type
/// ("LAN-UDP" or "LAN").
///
/// QRD (doc 29c C-12): both are only dialled while they race; the preamble
/// goes out on the winner alone. Presenting on each as it connected gave the
/// controlled side two valid connections for one offer (TCP, then KCP within
/// the grace), and the one the controller dropped started a second session
/// that died in the handshake. The loser is now closed without a preamble,
/// which every controlled side (b47 included) drops after at most
/// `PREAMBLE_TIMEOUT_MS`. The preamble itself and its deadline are unchanged:
/// the winner presents within `KCP_GRACE_MS` of connecting.
///
/// 控制端：取到一个候选地址的最好路径。KCP 与 TCP 赛跑；KCP 先通直接用，TCP 先通则再等 KCP
/// `KCP_GRACE_MS`。返回数据流、需要一直持有的 KCP 端点和路径类型。
///
/// 赛跑时只拨号，开头帧只在胜出的那条上发。若两条都发，被控端会为一次提议开出两个会话，被放弃
/// 的那个死在握手里。落选的连接不发开头帧就关闭，被控端最多 `PREAMBLE_TIMEOUT_MS` 后丢弃它。
pub async fn connect_best(
    addr: SocketAddr,
    secret: Vec<u8>,
) -> hbb_common::ResultType<(
    hbb_common::Stream,
    Option<crate::kcp_stream::KcpStream>,
    &'static str,
)> {
    use hbb_common::futures::FutureExt;
    let tcp = async move { dial(addr).await.map(|s| (s, None, "LAN")) }.boxed();
    let (mut s, kcp, typ) = if !kcp_enabled() {
        tcp.await?
    } else {
        let kcp = async move { dial_kcp(addr).await.map(|(s, k)| (s, Some(k), "LAN-UDP")) }.boxed();
        prefer_candidates(
            vec![kcp],
            vec![tcp],
            std::time::Duration::from_millis(KCP_GRACE_MS),
        )
        .await?
    };
    present(&mut s, &secret).await?;
    log::debug!(
        "candidates: connected to private address {}{}",
        addr,
        if kcp.is_some() { " over KCP" } else { "" }
    );
    Ok((s, kcp, typ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use hbb_common::tokio;

    #[test]
    fn lan_direct_failure_is_remembered_until_success_or_expiry() {
        let a: SocketAddr = "192.168.1.20:62524".parse().unwrap();
        let k = lan_direct_key("t8-test-peer", &a);
        // The port changes every connection; the key must not.
        assert_eq!(
            k,
            lan_direct_key("t8-test-peer", &"192.168.1.20:1".parse().unwrap())
        );
        let now = std::time::Instant::now();
        assert!(lan_direct_failed_at(&k, now).is_none());
        remember_lan_direct(&k, false);
        assert!(lan_direct_failed_at(&k, std::time::Instant::now()).is_some());
        assert!(lan_direct_failed_at(
            &k,
            std::time::Instant::now() + PATH_VERDICT_TTL + std::time::Duration::from_secs(1)
        )
        .is_none());
        remember_lan_direct(&k, false);
        remember_lan_direct(&k, true);
        assert!(lan_direct_failed_at(&k, std::time::Instant::now()).is_none());
    }

    #[test]
    fn private_ranges() {
        for s in [
            "10.0.0.1",
            "172.16.5.4",
            "172.31.255.1",
            "192.168.1.10",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            assert!(is_private_candidate(s.parse().unwrap()), "{s}");
        }
        for s in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
        ] {
            assert!(!is_private_candidate(s.parse().unwrap()), "{s}");
        }
    }

    #[test]
    fn subnet_check() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert!(same_subnet(ip("192.168.1.10"), 24, ip("192.168.1.7")));
        assert!(!same_subnet(ip("192.168.1.10"), 24, ip("192.168.2.20")));
        assert!(same_subnet(ip("10.0.0.5"), 16, ip("10.0.200.1")));
        // Point-to-point tunnels, /0 and our own address are never neighbours.
        assert!(!same_subnet(ip("10.0.0.5"), 32, ip("10.0.0.5")));
        assert!(!same_subnet(ip("10.0.0.5"), 0, ip("10.1.1.1")));
        assert!(!same_subnet(ip("192.168.1.10"), 24, ip("192.168.1.10")));
        assert!(!on_link("8.8.8.8".parse().unwrap()));
        assert!(!on_link("fd00::1".parse().unwrap()));
    }

    #[test]
    fn overload_memory() {
        let peer: IpAddr = "203.0.113.77".parse().unwrap();
        let other: IpAddr = "203.0.113.78".parse().unwrap();
        assert!(!avoiding(peer));
        // A downscale with no routed session watching changes nothing.
        on_capture_downscale([90001]);
        assert!(!avoiding(peer));
        track_routed(90001, peer);
        on_capture_downscale([90001, 90002]);
        assert!(avoiding(peer));
        assert!(!avoiding(other));
        untrack_routed(90001);
        AVOID.lock().unwrap().remove(&avoid_tag(peer));
        assert!(!avoiding(peer));
    }

    #[test]
    fn qrd_avoid_marks_survive_parsing() {
        let now = 2_000_000_000u64;
        let v = format!(
            "203.0.113.7={},198.51.100.9={},bad,10.0.0.1=x,2001:db8::1={}",
            now - 3600,
            now - AVOID_FOR.as_secs() - 1,
            now - 10
        );
        let got = parse_avoid(&v, now);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], (avoid_tag("203.0.113.7".parse().unwrap()), 3600));
        assert_eq!(got[1], (avoid_tag("2001:db8::1".parse().unwrap()), 10));
        // Tags round-trip, and no IP is left in what gets saved.
        let t = avoid_tag("203.0.113.7".parse().unwrap());
        assert!(is_tag(&t) && !t.contains("203"));
        assert_eq!(
            parse_avoid(&format!("{}={}", t, now - 5), now),
            vec![(t, 5)]
        );
        assert_eq!(mask_ip("203.0.113.7".parse().unwrap()), "203.0.113.x");
        assert_eq!(mask_ip("2001:db8:1:2::9".parse().unwrap()), "2001:db8:1::x");
        // A mark from the future (clock moved back) is dropped, not kept forever.
        assert!(parse_avoid(&format!("203.0.113.7={}", now + 5), now).is_empty());
    }

    #[test]
    fn preamble_check() {
        let secret = vec![9u8; SECRET_LEN];
        let p = preamble(&secret);
        assert_eq!(p.len(), 20);
        assert!(preamble_ok(&p, &secret));
        let mut bad = p.clone();
        bad[19] ^= 1;
        assert!(!preamble_ok(&bad, &secret));
        assert!(!preamble_ok(&p[..19], &secret));
        assert!(!preamble_ok(b"GET / HTTP/1.1\r\n\r\n12", &secret));
        assert!(!preamble_ok(&p, &[9u8; 8]));
    }

    #[test]
    fn response_filtering() {
        let enc =
            |s: &str| -> hbb_common::bytes::Bytes { AddrMangle::encode(s.parse().unwrap()).into() };
        let got = from_response(
            &[
                enc("192.168.1.10:5000"),
                enc("8.8.8.8:5000"),
                enc("10.1.1.1:0"),
                enc("100.100.0.1:5000"),
            ],
            &[1u8; SECRET_LEN],
        );
        assert_eq!(
            got,
            vec![
                "192.168.1.10:5000".parse().unwrap(),
                "100.100.0.1:5000".parse::<SocketAddr>().unwrap()
            ]
        );
        assert!(from_response(&[enc("192.168.1.1:5000")], &[1u8; 4]).is_empty());
    }

    /// An offer that takes KCP too: with other tests running, the UDP port of the
    /// same number may be taken. `None` without a private address.
    async fn offer_with_kcp<F, Fut>(timeout_ms: u64, on_session: F) -> Option<Offer>
    where
        F: Fn(hbb_common::Stream, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        for _ in 0..50 {
            let o = offer_with(timeout_ms, on_session.clone()).await?;
            if o.has_udp || !kcp_enabled() {
                return Some(o);
            }
            o.tcp_task.abort();
        }
        panic!("no port free for both TCP and UDP");
    }

    /// End to end on this machine's own private address: a wrong secret is
    /// dropped, the right one becomes the session, and the listener is gone
    /// afterwards.
    #[hbb_common::tokio::test]
    async fn listener_requires_the_secret() {
        hbb_common::sodiumoxide::init().ok();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let Some(o) = offer_with(5000, move |mut s, addr| {
            let tx = tx.clone();
            async move {
                let first = s
                    .next_timeout(1000)
                    .await
                    .and_then(|r| r.ok())
                    .map(|b| b.to_vec());
                let _ = tx.send((addr, first));
            }
        })
        .await
        else {
            eprintln!("no private address on this machine; skipped");
            return;
        };
        let target = AddrMangle::decode(&o.candidates[0]);
        assert!(is_private_candidate(target.ip()));
        // Wrong secret: no session.
        let mut bad = connect(target, vec![0u8; SECRET_LEN]).await.unwrap();
        let _ = bad.send_raw(b"hello".to_vec()).await;
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
                .await
                .is_err()
        );
        // Right secret: the session gets the stream, positioned after the preamble.
        let mut good = connect(target, o.secret.to_vec()).await.unwrap();
        good.send_raw(b"first frame".to_vec()).await.unwrap();
        let (_, first) = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.as_deref(), Some(&b"first frame"[..]));
        // One session per offer: the port is closed now, long before the offer's
        // time is up. Seen from the task that owns the listener: another test
        // may get the number at once, and a connection to it then succeeds.
        tokio::time::timeout(std::time::Duration::from_millis(1000), o.tcp_task)
            .await
            .expect("the listener is closed")
            .unwrap();
        // So whoever answers there now, it is no second session.
        let _again = connect(target, o.secret.to_vec()).await;
        let second = tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv());
        assert!(!matches!(second.await, Ok(Some(_))));
    }

    /// A connection that never sends its preamble does not hold up the real
    /// one behind it.
    #[hbb_common::tokio::test]
    async fn silent_connection_does_not_block_the_listener() {
        hbb_common::sodiumoxide::init().ok();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        // The silent ones are given a minute each.
        let Some(o) = offer_within(60_000, 60_000, move |_s, addr| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(addr);
            }
        })
        .await
        else {
            eprintln!("no private address on this machine; skipped");
            return;
        };
        let target = AddrMangle::decode(&o.candidates[0]);
        let mut silent = Vec::new();
        for _ in 0..3 {
            silent.push(tokio::net::TcpStream::connect(target).await.unwrap());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _good = connect(target, o.secret.to_vec()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(20), rx.recv())
            .await
            .expect("the valid connection waits for the silent ones")
            .unwrap();
        drop(silent);
    }

    /// QRD (doc 29c C-2): a connection that announces a huge frame instead of
    /// the preamble is dropped at once and does not take the offer; the real
    /// connection behind it gets the session, and past the preamble the
    /// session reads frames larger than the preamble limit.
    #[hbb_common::tokio::test]
    async fn oversized_preamble_frame_is_dropped() {
        use hbb_common::bytes::BufMut;
        use hbb_common::tokio::io::AsyncWriteExt;
        hbb_common::sodiumoxide::init().ok();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let Some(o) = offer_with(5000, move |mut s, addr| {
            let tx = tx.clone();
            async move {
                let first = s
                    .next_timeout(2000)
                    .await
                    .and_then(|r| r.ok())
                    .map(|b| b.len());
                let _ = tx.send((addr, first));
            }
        })
        .await
        else {
            eprintln!("no private address on this machine; skipped");
            return;
        };
        let target = AddrMangle::decode(&o.candidates[0]);
        // Header for a ~1 GiB frame, then a little payload.
        let mut bad = tokio::net::TcpStream::connect(target).await.unwrap();
        let mut head = hbb_common::bytes::BytesMut::new();
        head.put_u32_le((0x3FFF_FFFFu32 << 2) | 0x3);
        bad.write_all(&head).await.unwrap();
        bad.write_all(&[0u8; 1024]).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
                .await
                .is_err()
        );
        let mut good = connect(target, o.secret.to_vec()).await.unwrap();
        let big = PREAMBLE_MAX_FRAME * 4;
        good.send_raw(vec![1u8; big]).await.unwrap();
        let (_, first) = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, Some(big));
    }

    /// KCP candidate end to end on this machine's private address: KCP is preferred
    /// over TCP to the same candidate, carries the session past the preamble,
    /// and a wrong secret over KCP gets nothing.
    #[hbb_common::tokio::test]
    async fn kcp_candidate_end_to_end() {
        hbb_common::sodiumoxide::init().ok();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let Some(o) = offer_with_kcp(5000, move |mut s, addr| {
            let tx = tx.clone();
            async move {
                let first = s
                    .next_timeout(1500)
                    .await
                    .and_then(|r| r.ok())
                    .map(|b| b.to_vec());
                let _ = tx.send((addr, first));
            }
        })
        .await
        else {
            eprintln!("no private address on this machine; skipped");
            return;
        };
        let target = AddrMangle::decode(&o.candidates[0]);
        let (mut s, kcp, typ) = connect_best(target, o.secret.to_vec()).await.unwrap();
        assert_eq!(typ, "LAN-UDP");
        assert!(kcp.is_some());
        s.send_raw(b"over kcp".to_vec()).await.unwrap();
        // The TCP attempt may also have reached the listener (and then been
        // dropped by the controller); the KCP session is the one with data.
        let mut got = false;
        for _ in 0..2 {
            match tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv()).await {
                Ok(Some((_, Some(f)))) if f == b"over kcp" => {
                    got = true;
                    break;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        assert!(got, "KCP session did not deliver the first frame");
        // QRD (doc 29c C-12): one offer, one session -- the TCP connection
        // the controller did not choose never presented the preamble.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(PREAMBLE_TIMEOUT_MS + 500),
                rx.recv()
            )
            .await
            .is_err(),
            "a second session was started"
        );
        drop(kcp);
        // A second offer, wrong secret over KCP: no session.
        let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel();
        let o2 = offer_with_kcp(3000, move |_s, addr| {
            let tx2 = tx2.clone();
            async move {
                let _ = tx2.send(addr);
            }
        })
        .await
        .unwrap();
        let t2 = AddrMangle::decode(&o2.candidates[0]);
        let (_bad, _k) = connect_kcp(t2, vec![0u8; SECRET_LEN]).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(800), rx2.recv())
                .await
                .is_err()
        );
    }

    /// QRD (doc 29c C-12): TCP connects first and KCP comes within the grace:
    /// only KCP gets the preamble; the TCP connection is closed without one.
    /// A stand-in controlled side on loopback answers the KCP handshake 200 ms
    /// late, so the order does not depend on this machine's addresses.
    #[hbb_common::tokio::test]
    async fn preamble_only_on_the_chosen_path() {
        use std::sync::Arc;
        hbb_common::sodiumoxide::init().ok();
        let secret = vec![7u8; SECRET_LEN];
        // One number for both; another test may hold the UDP one.
        let mut both = None;
        for _ in 0..50 {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = tcp.local_addr().unwrap();
            match tokio::net::UdpSocket::bind(target).await {
                Ok(udp) => {
                    both = Some((tcp, udp, target));
                    break;
                }
                // Windows says "denied" for a number the system has reserved.
                Err(e) => assert!(
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ),
                    "{e}"
                ),
            }
        }
        let (tcp, udp, target) = both.expect("a port free for both TCP and UDP");
        // TCP side: the first frame of the first connection, if any.
        let tcp_side = tokio::spawn(async move {
            let (st, a) = tcp.accept().await.unwrap();
            let mut s = hbb_common::Stream::from(st, a);
            s.next_timeout(PREAMBLE_TIMEOUT_MS)
                .await
                .and_then(|r| r.ok())
                .map(|b| b.to_vec())
        });
        // KCP side: answer the first SYN late, then read the first frame.
        let kcp_side = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            udp.connect(from).await.unwrap();
            let (k, mut s) = crate::kcp_stream::KcpStream::accept_fast(
                Arc::new(udp),
                std::time::Duration::from_secs(2),
                &buf[..n],
                crate::kcp_stream::QrdKcpOpts::default(),
            )
            .await
            .unwrap();
            let f = s
                .next_timeout(PREAMBLE_TIMEOUT_MS)
                .await
                .and_then(|r| r.ok())
                .map(|b| b.to_vec());
            (f, k)
        });
        if !kcp_enabled() {
            eprintln!("qrd-candidate-kcp is off; skipped");
            return;
        }
        let (s, kcp, typ) = connect_best(target, secret.clone()).await.unwrap();
        assert_eq!(typ, "LAN-UDP");
        assert!(kcp.is_some());
        let (kf, _k) = kcp_side.await.unwrap();
        assert!(preamble_ok(&kf.expect("no frame over KCP"), &secret));
        // The TCP loser saw no frame at all.
        assert_eq!(tcp_side.await.unwrap(), None);
        drop((s, kcp));
    }

    /// KCP candidate under loss (run by hand: `cargo test --lib kcp_under_loss --
    /// --ignored --nocapture`). A UDP relay drops `QRD_LOSS` % (default 15)
    /// in each direction and delays 20 ms one way, roughly the win-1 VPN path
    /// of the 95 test. 30 fps x 12 KB frames (~2.9 Mbps) for 6 s; each frame
    /// is acknowledged by the receiver; prints the send -> ack latency.
    #[hbb_common::tokio::test]
    #[ignore]
    async fn kcp_under_loss() {
        use hbb_common::tokio::net::UdpSocket;
        use std::sync::Arc;
        let loss: f64 = std::env::var("QRD_LOSS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15.0)
            / 100.0;
        let mut opts = crate::kcp_stream::QrdKcpOpts::default();
        if let Some(k) = std::env::var("QRD_FEC").ok().and_then(|v| v.parse().ok()) {
            opts.fec_k = k;
        }
        if let Some(r) = std::env::var("QRD_RESEND")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            opts.resend = r;
        }
        let lo = |p| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
        let server = UdpSocket::bind(lo(0)).await.unwrap();
        let relay = Arc::new(UdpSocket::bind(lo(0)).await.unwrap());
        let client = UdpSocket::bind(lo(0)).await.unwrap();
        let (server_addr, relay_addr, client_addr) = (
            server.local_addr().unwrap(),
            relay.local_addr().unwrap(),
            client.local_addr().unwrap(),
        );
        client.connect(relay_addr).await.unwrap();
        // Relay: client <-> server, random loss, 20 ms delay each way.
        {
            let relay = relay.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2000];
                let mut seed: u64 = 0x9E3779B97F4A7C15;
                loop {
                    let (n, from) = crate::client::qrd_fake_net::recv_from(&relay, &mut buf).await;
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    if (seed % 10_000) as f64 / 10_000.0 < loss {
                        continue;
                    }
                    let to = if from == client_addr {
                        server_addr
                    } else {
                        client_addr
                    };
                    let data = buf[..n].to_vec();
                    let r = relay.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        let _ = r.send_to(&data, to).await;
                    });
                }
            });
        }
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            server.connect(from).await.unwrap();
            let (k, mut s) = crate::kcp_stream::KcpStream::accept_fast(
                Arc::new(server),
                std::time::Duration::from_secs(5),
                &buf[..n],
                opts,
            )
            .await
            .unwrap();
            // Ack every frame with its 8-byte sequence number.
            while let Some(Ok(f)) = s.next_timeout(3000).await {
                if s.send_raw(f[..8].to_vec()).await.is_err() {
                    break;
                }
            }
            drop(k);
        });
        let (k, mut c) = crate::kcp_stream::KcpStream::connect_fast(
            Arc::new(client),
            std::time::Duration::from_secs(5),
            opts,
        )
        .await
        .unwrap();
        let frames = 180u64;
        let sent: Arc<std::sync::Mutex<Vec<std::time::Instant>>> = Default::default();
        let mut lat = Vec::new();
        let start = std::time::Instant::now();
        let mut next = 0u64;
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(33));
        while lat.len() < frames as usize && start.elapsed() < std::time::Duration::from_secs(20) {
            tokio::select! {
                _ = tick.tick(), if next < frames => {
                    let mut f = next.to_be_bytes().to_vec();
                    f.resize(12_000, 0x5a);
                    sent.lock().unwrap().push(std::time::Instant::now());
                    c.send_raw(f).await.unwrap();
                    next += 1;
                }
                r = c.next_timeout(100) => {
                    if let Some(Ok(a)) = r {
                        let seq = u64::from_be_bytes(a[..8].try_into().unwrap()) as usize;
                        lat.push(sent.lock().unwrap()[seq].elapsed().as_millis() as u64);
                    }
                }
            }
        }
        let wall = start.elapsed();
        lat.sort_unstable();
        let pct = |p: f64| lat[((lat.len() as f64 - 1.0) * p) as usize];
        eprintln!(
            "KCP fec_k={} resend={}, {:.0}% loss each way, 40 ms RTT: {}/{} frames acked in {:?}; latency p50 {} ms, p90 {} ms, p99 {} ms, max {} ms; goodput {:.2} Mbps",
            opts.fec_k,
            opts.resend,
            loss * 100.0,
            lat.len(),
            frames,
            wall,
            pct(0.5),
            pct(0.9),
            pct(0.99),
            lat[lat.len() - 1],
            lat.len() as f64 * 12_000.0 * 8.0 / 1e6 / wall.as_secs_f64()
        );
        assert_eq!(lat.len(), frames as usize);
        drop(k);
        srv.abort();
    }

    fn delayed(
        ms: u64,
        v: Result<&'static str, &'static str>,
    ) -> hbb_common::futures::future::BoxFuture<'static, Result<&'static str, &'static str>> {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            v
        })
    }

    #[hbb_common::tokio::test]
    async fn private_path_is_preferred() {
        let g = std::time::Duration::from_millis(300);
        // Relay ready first, candidate shortly after: the candidate wins.
        assert_eq!(
            prefer_candidates(
                vec![delayed(60, Ok("lan"))],
                vec![delayed(10, Ok("relay"))],
                g
            )
            .await,
            Ok("lan")
        );
        // Candidate first.
        assert_eq!(
            prefer_candidates(
                vec![delayed(5, Ok("lan"))],
                vec![delayed(50, Ok("relay"))],
                g
            )
            .await,
            Ok("lan")
        );
        // Candidate fails: the relay.
        assert_eq!(
            prefer_candidates(
                vec![delayed(5, Err("x"))],
                vec![delayed(50, Ok("relay"))],
                g
            )
            .await,
            Ok("relay")
        );
        // Candidate too slow: the relay, after the grace only.
        let t = std::time::Instant::now();
        assert_eq!(
            prefer_candidates(
                vec![delayed(2000, Ok("lan"))],
                vec![delayed(10, Ok("relay"))],
                g
            )
            .await,
            Ok("relay")
        );
        let el = t.elapsed();
        assert!(
            el >= std::time::Duration::from_millis(300)
                && el < std::time::Duration::from_millis(600),
            "{el:?}"
        );
        // Relay fails: the candidate decides.
        assert_eq!(
            prefer_candidates(vec![delayed(80, Ok("lan"))], vec![delayed(5, Err("r"))], g).await,
            Ok("lan")
        );
        // No candidates: unchanged behaviour.
        assert_eq!(
            prefer_candidates(vec![], vec![delayed(5, Ok("relay"))], g).await,
            Ok("relay")
        );
    }

    #[cfg(unix)]
    #[hbb_common::tokio::test]
    async fn mss_is_clamped() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        // Our side dials.
        let c = tokio::net::TcpSocket::new_v4().unwrap();
        #[cfg(target_os = "linux")]
        clamp_mss_early(&c);
        let c = c.connect(a).await.unwrap();
        clamp_mss(&c);
        assert_clamped(&c);
        // Our side accepts.
        #[cfg(target_os = "linux")]
        clamp_mss_early(&l);
        let _c = tokio::net::TcpStream::connect(a).await.unwrap();
        let _ = l.accept().await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        clamp_mss(&s);
        assert_clamped(&s);
    }

    #[cfg(unix)]
    fn assert_clamped(c: &hbb_common::tokio::net::TcpStream) {
        use std::os::unix::io::AsRawFd;
        let mut v: hbb_common::libc::c_int = 0;
        let mut len = std::mem::size_of::<hbb_common::libc::c_int>() as hbb_common::libc::socklen_t;
        let r = unsafe {
            hbb_common::libc::getsockopt(
                c.as_raw_fd(),
                hbb_common::libc::IPPROTO_TCP,
                hbb_common::libc::TCP_MAXSEG,
                &mut v as *mut _ as *mut hbb_common::libc::c_void,
                &mut len,
            )
        };
        assert_eq!(r, 0);
        assert!(v as u32 <= DEFAULT_MSS, "mss {} not clamped", v);
    }

    #[test]
    fn local_addresses_are_private() {
        for ip in local_private_v4() {
            assert!(is_private_candidate(IpAddr::V4(ip)));
        }
    }
}
