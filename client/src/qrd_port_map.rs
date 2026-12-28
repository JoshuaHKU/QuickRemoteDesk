//! Doc 60 step 1: a UDP port the peer can reach although we are behind a router.
//!
//! Two ways, both off by default:
//! - `qrd-udp-ports` = `41130` or `41130-41133`: ports the user forwarded by hand (also
//!   through two routers in a row). A punch socket binds the first free one, so every
//!   simultaneous direct session needs a port of its own.
//! - `qrd-port-map` = `Y`: ask the router, by NAT-PMP, PCP or UPnP IGD, whichever it
//!   speaks. A mapping lives [`LEASE`], is renewed while its path is in use and removed
//!   afterwards; a router that only makes permanent mappings is not used, so nothing is
//!   left behind when this process dies.
//!
//! What a mapping gives away is one UDP port on which `qrd_repunch` answers nothing until
//! it has seen the secret of a running, authenticated session.
//!
//! The router is not trusted: only the default gateway is asked, its answers are read with
//! size and time limits, and the addresses it names must be its own (a forged UPnP
//! `LOCATION` cannot make us send requests elsewhere). IPv6 is left alone: there is
//! usually no NAT, and a firewall opens for punches from both sides.
//!
//! 文档 60 第 1 步：在路由器后面仍能被对方连到的 UDP 端口。两种方式，都默认关闭：
//! `qrd-udp-ports` 是用户手工转发好的端口（隔着两层路由器也行），打洞 socket 绑定第一个空闲的，所以
//! 每个同时进行的直连会话要占一个；`qrd-port-map=Y` 则向路由器申请（NAT-PMP、PCP、UPnP）。映射有
//! 期限，使用期间续期，用完撤销；只会建永久映射的路由器不用，进程意外退出也不留下东西。
//!
//! 映射只暴露一个 UDP 端口，`qrd_repunch` 在见到本次会话的密钥之前不作任何应答。
//!
//! 不信任路由器：只问默认网关，应答限大小、限时，它给出的地址必须是它自己（伪造的 UPnP `LOCATION`
//! 不能让我们向别处发请求）。IPv6 不处理：通常没有 NAT，双方同时打洞即可穿过防火墙。

use hbb_common::{
    bail,
    config::Config,
    log,
    sodiumoxide::randombytes::randombytes,
    tokio::{
        self,
        net::UdpSocket,
        sync::oneshot,
        time::{timeout, Instant},
    },
    ResultType,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    sync::Mutex,
    time::Duration,
};

/// Lifetime asked for a mapping; renewed at half of it.
const LEASE: Duration = Duration::from_secs(600);
/// When to try again after a failed renewal.
const RENEW_AGAIN: Duration = Duration::from_secs(30);
/// A router's answer to one NAT-PMP / PCP datagram.
const PMP_WAIT: Duration = Duration::from_millis(250);
/// UPnP: discovery, and each HTTP request.
const SSDP_WAIT: Duration = Duration::from_millis(1200);
const HTTP_WAIT: Duration = Duration::from_millis(1500);
/// Largest UPnP answer read.
const HTTP_MAX: usize = 256 << 10;
/// All of [`map`], so that a slow router cannot hold up a punch.
const MAP_WAIT: Duration = Duration::from_millis(1500);
/// What a router speaks is looked up again after this long (sooner on a new network).
const ROUTER_FRESH: Duration = Duration::from_secs(1800);
/// NAT-PMP and PCP port of the gateway.
const PMP_PORT: u16 = 5351;
/// Lowest port accepted in `qrd-udp-ports`, and the most ports in one range.
const MIN_PORT: u16 = 1024;
const MAX_PORTS: u16 = 64;

/// Whether the router may be asked for a port.
pub fn enabled() -> bool {
    Config::get_option("qrd-port-map") == "Y"
}

/// The ports the user forwarded by hand.
pub fn fixed_ports() -> Option<RangeInclusive<u16>> {
    parse_ports(&Config::get_option("qrd-udp-ports"))
}

/// Reads `41130` or `41130-41133`.
pub fn parse_ports(s: &str) -> Option<RangeInclusive<u16>> {
    let (a, b) = match s.trim().split_once('-') {
        Some((a, b)) => (a.trim().parse().ok()?, b.trim().parse().ok()?),
        None => {
            let p: u16 = s.trim().parse().ok()?;
            (p, p)
        }
    };
    (a >= MIN_PORT && a <= b && b - a < MAX_PORTS).then_some(a..=b)
}

/// A new IPv4 socket for one punch: on the first free forwarded port (then the port is
/// returned too), else on any port.
///
/// 打洞用的新 IPv4 socket：先绑定空闲的已转发端口（一并返回端口号），没有再用任意端口。
pub async fn bind_v4() -> Option<(UdpSocket, Option<u16>)> {
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    if let Some(ports) = fixed_ports() {
        for p in ports.clone() {
            if let Ok(s) = UdpSocket::bind(SocketAddr::new(any, p)).await {
                return Some((s, Some(p)));
            }
        }
        log::info!("port map: UDP {:?} all in use, using another port", ports);
    }
    let s = UdpSocket::bind(SocketAddr::new(any, 0)).await.ok()?;
    Some((s, None))
}

/// How the router can be asked.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Method {
    NatPmp,
    Pcp,
    /// Control URL and service type of its WAN connection service.
    Upnp {
        url: String,
        service: String,
    },
}

/// The default gateway, our address towards it and what it speaks.
#[derive(Clone, Debug)]
struct Router {
    gw: Ipv4Addr,
    local: Ipv4Addr,
    method: Option<Method>,
    /// Its public address, when it told one.
    external: Option<Ipv4Addr>,
}

lazy_static::lazy_static! {
    /// The router found last, the network it is on and when.
    static ref ROUTER: Mutex<Option<(Router, String, Instant)>> = Mutex::new(None);
}

/// What is known about the router, for the log: `none`, `nat-pmp`, `pcp`, `upnp` or empty
/// when not looked up; and whether it is itself behind another NAT.
pub fn known() -> (&'static str, Option<bool>) {
    match cached() {
        None => ("", None),
        Some(r) => (
            match r.method {
                None => "none",
                Some(Method::NatPmp) => "nat-pmp",
                Some(Method::Pcp) => "pcp",
                Some(Method::Upnp { .. }) => "upnp",
            },
            r.external.map(|e| !crate::qrd_repunch::public_v4(&e)),
        ),
    }
}

/// The router found last, unless that is too long ago or the computer is on another network now.
fn cached() -> Option<Router> {
    let g = ROUTER.lock().unwrap();
    let (r, net, at) = g.as_ref()?;
    (at.elapsed() < ROUTER_FRESH && *net == crate::qrd_pathfinder::net_fingerprint())
        .then(|| r.clone())
}

/// Finds out what the router speaks unless that is known. Makes no mapping.
///
/// 查明路由器支持哪种方式（已知就直接返回）。只查询，不建立映射。
async fn router() -> Option<Router> {
    if let Some(r) = cached() {
        return Some(r);
    }
    let net = crate::qrd_pathfinder::net_fingerprint();
    let (local, gw) = gateway().await?;
    let mut r = Router {
        gw,
        local,
        method: None,
        external: None,
    };
    let pmp = SocketAddr::new(IpAddr::V4(gw), PMP_PORT);
    if let Some(e) = natpmp_external(pmp).await {
        (r.method, r.external) = (Some(Method::NatPmp), Some(e));
    } else if pcp_announce(pmp, local).await {
        r.method = Some(Method::Pcp);
    } else if let Some((url, service)) = upnp_find(gw, local).await {
        r.external = upnp_external(&url, &service).await;
        r.method = Some(Method::Upnp { url, service });
    }
    log::info!(
        "port map: the router speaks {}{}",
        match &r.method {
            None => "none of NAT-PMP, PCP, UPnP",
            Some(Method::NatPmp) => "NAT-PMP",
            Some(Method::Pcp) => "PCP",
            Some(Method::Upnp { .. }) => "UPnP",
        },
        match r.external {
            Some(e) if !crate::qrd_repunch::public_v4(&e) => ", but is itself behind another NAT",
            _ => "",
        }
    );
    *ROUTER.lock().unwrap() = Some((r.clone(), net, Instant::now()));
    Some(r)
}

/// Looks the router up in the background, so that [`map`] finds it ready.
pub fn prime() {
    tokio::spawn(async {
        router().await;
    });
}

/// Our address on the route out, and the gateway of that interface.
async fn gateway() -> Option<(Ipv4Addr, Ipv4Addr)> {
    let s = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    // Connecting a UDP socket sends nothing; it only picks the route. A documentation
    // address: no packet ever goes there.
    s.connect("192.0.2.1:9").await.ok()?;
    let IpAddr::V4(local) = s.local_addr().ok()?.ip() else {
        return None;
    };
    // Never a public address: those are not home routers.
    let gw = next_hop(local).await?;
    crate::qrd_candidates::is_private_candidate(IpAddr::V4(gw)).then_some((local, gw))
}

/// The router on the way out. The interface list cannot tell on macOS: it learns gateways
/// by capturing packets, which needs root.
#[cfg(target_os = "macos")]
async fn next_hop(_local: Ipv4Addr) -> Option<Ipv4Addr> {
    let out = tokio::process::Command::new("/sbin/route")
        .args(["-n", "get", "192.0.2.1"])
        .output()
        .await
        .ok()?;
    route_gateway(&String::from_utf8_lossy(&out.stdout))
}

/// The `gateway:` line of `route -n get`.
#[cfg(any(target_os = "macos", test))]
fn route_gateway(text: &str) -> Option<Ipv4Addr> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix("gateway:"))?
        .trim()
        .parse()
        .ok()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn next_hop(_local: Ipv4Addr) -> Option<Ipv4Addr> {
    proc_gateway(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// The default route with the lowest metric in `/proc/net/route` (addresses are hex in
/// this machine's byte order).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn proc_gateway(text: &str) -> Option<Ipv4Addr> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
                return None;
            }
            let gw = Ipv4Addr::from(u32::from_str_radix(f[2], 16).ok()?.to_ne_bytes());
            let metric: u32 = f[6].parse().ok()?;
            (!gw.is_unspecified()).then_some((metric, gw))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gw)| gw)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
async fn next_hop(local: Ipv4Addr) -> Option<Ipv4Addr> {
    let ifaces = crate::qrd_ifaces::get();
    let i = ifaces
        .iter()
        .find(|i| i.ipv4.iter().any(|n| n.addr == local))?;
    match i.gateway.as_ref()?.ip_addr {
        IpAddr::V4(g) => Some(g),
        _ => None,
    }
}

/// A mapping of an external port to one of ours. Dropping it removes it from the router.
///
/// 一条端口映射。对象释放时从路由器撤销。
pub struct PortMap {
    /// The router's port.
    pub external: u16,
    _stop: oneshot::Sender<()>,
}

/// Maps a UDP port of the router to our `port`, the same number if it can be had;
/// `exact`: only the same number will do. `None` when that is switched off, not possible,
/// or useless because the router is behind another NAT (unless `exact`, where the user
/// forwarded that port on the outer router).
///
/// 把路由器的一个 UDP 端口映射到本机 `port`，尽量同号；`exact` 表示必须同号。没有打开、做不到，或路由器
/// 自己也在另一层 NAT 后面（映射了也没用）时返回 `None`；`exact` 时例外，外层路由器由用户手工转发。
pub async fn map(port: u16, exact: bool) -> Option<PortMap> {
    if !enabled() {
        return None;
    }
    let r = match timeout(MAP_WAIT, router()).await {
        Ok(r) => r?,
        Err(_) => {
            // Slow router: let the lookup finish for the next round.
            prime();
            return None;
        }
    };
    let method = r.method.clone()?;
    if !exact
        && r.external
            .is_some_and(|e| !crate::qrd_repunch::public_v4(&e))
    {
        return None;
    }
    let nonce = randombytes(12);
    let external = match timeout(MAP_WAIT, request(&r, &method, port, port, &nonce, LEASE)).await {
        Ok(Ok(e)) => e,
        Ok(Err(e)) => {
            log::info!("port map: the router refused UDP {port}: {e}");
            return None;
        }
        Err(_) => {
            log::info!("port map: no answer from the router for UDP {port}");
            // It may have made the mapping all the same.
            detached(async move {
                remove(&r, &method, port, port, &nonce).await;
            });
            return None;
        }
    };
    log::info!("port map: router port UDP {external} -> {port}");
    let (stop, mut stopped) = oneshot::channel();
    detached(async move {
        let mut wait = LEASE / 2;
        // Ends when the guard is dropped (`stopped` completes with an error).
        while exact_or(external, port, exact) && timeout(wait, &mut stopped).await.is_err() {
            wait = LEASE / 2;
            if let Err(e) = request(&r, &method, port, external, &nonce, LEASE).await {
                log::info!("port map: renewing UDP {external} failed: {e}");
                wait = RENEW_AGAIN;
            }
        }
        remove(&r, &method, port, external, &nonce).await;
        log::info!("port map: UDP {external} released");
    });
    exact_or(external, port, exact).then_some(PortMap {
        external,
        _stop: stop,
    })
}

/// Runs `f` on a thread with a runtime of its own. A session's runtime ends with the
/// session, before a task on it could tell the router to close the port.
///
/// 在单独的线程和运行时上执行 `f`。会话的运行时随会话一起结束，放在上面的任务来不及通知路由器撤销端口。
fn detached(f: impl std::future::Future<Output = ()> + Send + 'static) {
    let run = move || match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(f),
        Err(e) => log::warn!("port map: no runtime: {e}"),
    };
    if let Err(e) = std::thread::Builder::new()
        .name("qrd-port-map".into())
        .spawn(run)
    {
        log::warn!("port map: no thread: {e}");
    }
}

/// Whether the port the router gave will do.
fn exact_or(external: u16, port: u16, exact: bool) -> bool {
    !exact || external == port
}

/// Makes or renews a mapping; returns the external port.
///
/// 建立或续期映射，返回外部端口。
async fn request(
    r: &Router,
    method: &Method,
    port: u16,
    external: u16,
    nonce: &[u8],
    lease: Duration,
) -> ResultType<u16> {
    let pmp = SocketAddr::new(IpAddr::V4(r.gw), PMP_PORT);
    let secs = lease.as_secs() as u32;
    match method {
        Method::NatPmp => {
            let q = natpmp_request(port, external, secs);
            ask(pmp, &q, |d| natpmp_reply(d, port))
                .await
                .unwrap_or_else(|| Err(hbb_common::anyhow::anyhow!("no answer")))
        }
        Method::Pcp => {
            let q = pcp_request(r.local, port, external, secs, nonce);
            ask(pmp, &q, |d| pcp_reply(d, port, nonce))
                .await
                .unwrap_or_else(|| Err(hbb_common::anyhow::anyhow!("no answer")))
        }
        Method::Upnp { url, service } => {
            // Another device may hold that port: then try others.
            let mut e = external;
            for _ in 0..3 {
                match upnp_add(url, service, r.local, port, e, secs).await {
                    Err(err) if err.to_string().contains("718") => {
                        let b = randombytes(2);
                        e = 20_000 + u16::from_be_bytes([b[0], b[1]]) % 40_000;
                    }
                    x => return x.map(|_| e),
                }
            }
            bail!("no free port")
        }
    }
}

/// Removes a mapping (best effort: it runs out by itself).
///
/// 撤销映射；尽力而为，到期也会自动失效。
async fn remove(r: &Router, method: &Method, port: u16, external: u16, nonce: &[u8]) {
    let pmp = SocketAddr::new(IpAddr::V4(r.gw), PMP_PORT);
    match method {
        Method::NatPmp => {
            ask(pmp, &natpmp_request(port, 0, 0), |d| {
                (d.len() >= 2 && d[1] == 129).then_some(())
            })
            .await;
        }
        Method::Pcp => {
            let q = pcp_request(r.local, port, external, 0, nonce);
            ask(pmp, &q, |d| pcp_reply(d, port, nonce).map(|_| ())).await;
        }
        Method::Upnp { url, service } => {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
                 <NewProtocol>UDP</NewProtocol>"
            );
            soap(url, service, "DeletePortMapping", &args).await.ok();
        }
    }
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886) and PCP (RFC 6887)

/// Sends `q` to the router up to twice; the first answer from it that `read` takes.
async fn ask<T>(to: SocketAddr, q: &[u8], read: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    let s = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    // Connected: datagrams from anyone else never arrive.
    s.connect(to).await.ok()?;
    let mut buf = [0u8; 1100];
    for _ in 0..2 {
        s.send(q).await.ok()?;
        let end = Instant::now() + PMP_WAIT;
        while let Ok(r) = tokio::time::timeout_at(end, s.recv(&mut buf)).await {
            // An error is the router's ICMP "port unreachable": it speaks neither.
            let n = r.ok()?;
            if let Some(x) = read(&buf[..n]) {
                return Some(x);
            }
        }
    }
    None
}

/// The router's public address by NAT-PMP; an answer means it speaks NAT-PMP.
async fn natpmp_external(gw: SocketAddr) -> Option<Ipv4Addr> {
    ask(gw, &[0, 0], natpmp_external_reply).await
}

fn natpmp_external_reply(d: &[u8]) -> Option<Ipv4Addr> {
    (d.len() >= 12 && d[0] == 0 && d[1] == 128 && d[2..4] == [0, 0])
        .then(|| Ipv4Addr::new(d[8], d[9], d[10], d[11]))
        .filter(|a| !a.is_unspecified())
}

fn natpmp_request(port: u16, external: u16, secs: u32) -> Vec<u8> {
    let mut q = vec![0, 1, 0, 0];
    q.extend_from_slice(&port.to_be_bytes());
    q.extend_from_slice(&external.to_be_bytes());
    q.extend_from_slice(&secs.to_be_bytes());
    q
}

/// The external port, or the router's refusal; None if `d` is no answer for `port`.
fn natpmp_reply(d: &[u8], port: u16) -> Option<ResultType<u16>> {
    if d.len() < 4 || d[0] != 0 || d[1] != 129 {
        return None;
    }
    let code = u16::from_be_bytes([d[2], d[3]]);
    if code != 0 {
        return Some(Err(hbb_common::anyhow::anyhow!("NAT-PMP result {code}")));
    }
    if d.len() < 16 || u16::from_be_bytes([d[8], d[9]]) != port {
        return None;
    }
    let e = u16::from_be_bytes([d[10], d[11]]);
    (e != 0).then_some(Ok(e))
}

/// The 24-byte PCP request header.
fn pcp_header(op: u8, local: Ipv4Addr, secs: u32) -> Vec<u8> {
    let mut q = vec![2, op, 0, 0];
    q.extend_from_slice(&secs.to_be_bytes());
    q.extend_from_slice(&local.to_ipv6_mapped().octets());
    q
}

/// Whether the router speaks PCP (an ANNOUNCE it answers).
async fn pcp_announce(gw: SocketAddr, local: Ipv4Addr) -> bool {
    ask(gw, &pcp_header(0, local, 0), |d| {
        (d.len() >= 24 && d[0] == 2 && d[1] == 0x80).then(|| d[3] == 0)
    })
    .await
    .unwrap_or(false)
}

fn pcp_request(local: Ipv4Addr, port: u16, external: u16, secs: u32, nonce: &[u8]) -> Vec<u8> {
    let mut q = pcp_header(1, local, secs);
    q.extend_from_slice(nonce);
    // UDP, 3 reserved bytes, ports, no suggested external address.
    q.extend_from_slice(&[17, 0, 0, 0]);
    q.extend_from_slice(&port.to_be_bytes());
    q.extend_from_slice(&external.to_be_bytes());
    q.extend_from_slice(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
    q
}

/// As [`natpmp_reply`]; the nonce ties the answer to our request.
///
/// 同 [`natpmp_reply`]；随机数把应答与我们的请求对应起来。
fn pcp_reply(d: &[u8], port: u16, nonce: &[u8]) -> Option<ResultType<u16>> {
    if d.len() < 60 || d[0] != 2 || d[1] != 0x81 || &d[24..36] != nonce {
        return None;
    }
    if d[3] != 0 {
        return Some(Err(hbb_common::anyhow::anyhow!("PCP result {}", d[3])));
    }
    if d[36] != 17 || u16::from_be_bytes([d[40], d[41]]) != port {
        return None;
    }
    let e = u16::from_be_bytes([d[42], d[43]]);
    (e != 0).then_some(Ok(e))
}

// ---------------------------------------------------------------------------
// UPnP IGD

/// The router's control URL and service type. Only the gateway's own answers count and
/// the URLs must point back at it.
///
/// 找路由器的控制地址和服务类型。只认网关自己的应答，且地址必须指回网关本身。
async fn upnp_find(gw: Ipv4Addr, local: Ipv4Addr) -> Option<(String, String)> {
    let s = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), 0))
        .await
        .ok()?;
    let group: SocketAddr = "239.255.255.250:1900".parse().ok()?;
    let q = |host: &SocketAddr| {
        format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {host}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
        )
    };
    let direct = SocketAddr::new(IpAddr::V4(gw), 1900);
    for to in [&direct, &group] {
        s.send_to(q(to).as_bytes(), to).await.ok();
    }
    let end = Instant::now() + SSDP_WAIT;
    let mut buf = [0u8; 2048];
    while let Ok(r) = tokio::time::timeout_at(end, s.recv_from(&mut buf)).await {
        let Ok((n, from)) = r else { continue };
        if from.ip() != IpAddr::V4(gw) {
            continue;
        }
        let Some(loc) = ssdp_location(&buf[..n], gw) else {
            continue;
        };
        let Ok(xml) = http(&loc, None).await else {
            continue;
        };
        if let Some(x) = upnp_service(&xml, &loc, gw) {
            return Some(x);
        }
    }
    None
}

/// Whether `url` is plain HTTP on the gateway itself.
///
/// `url` 是否为网关本身的普通 HTTP 地址；防止伪造的应答让我们访问别处。
fn on_gateway(url: &url::Url, gw: Ipv4Addr) -> bool {
    url.scheme() == "http" && url.host_str() == Some(&gw.to_string())
}

/// The LOCATION of an SSDP answer.
fn ssdp_location(d: &[u8], gw: Ipv4Addr) -> Option<String> {
    let t = std::str::from_utf8(d).ok()?;
    let v = t.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
    })?;
    let u = url::Url::parse(v).ok()?;
    on_gateway(&u, gw).then(|| u.to_string())
}

/// Text of the first `<tag>` in `xml`.
fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let a = xml.find(&format!("<{name}>"))? + name.len() + 2;
    let b = xml[a..].find(&format!("</{name}>"))? + a;
    Some(xml[a..b].trim())
}

/// The WAN connection service in a device description.
fn upnp_service(xml: &str, base: &str, gw: Ipv4Addr) -> Option<(String, String)> {
    for block in xml.split("<service>").skip(1) {
        let block = block.split("</service>").next()?;
        let Some(kind) = tag(block, "serviceType") else {
            continue;
        };
        let wan = [
            "WANIPConnection:1",
            "WANIPConnection:2",
            "WANPPPConnection:1",
        ]
        .iter()
        .any(|k| kind == format!("urn:schemas-upnp-org:service:{k}"));
        if !wan {
            continue;
        }
        let Some(u) = tag(block, "controlURL")
            .and_then(|c| url::Url::parse(base).ok()?.join(c).ok())
            .filter(|u| on_gateway(u, gw))
        else {
            continue;
        };
        return Some((u.to_string(), kind.to_owned()));
    }
    None
}

/// GET, or POST with a SOAP action and body; the answer's text. No proxy, no redirects.
///
/// 读取有大小和时间上限；不走代理、不跟随重定向，请求不会离开网关。
async fn http(url: &str, post: Option<(&str, String)>) -> ResultType<String> {
    let c = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_WAIT)
        .http1_title_case_headers()
        .build()?;
    let soap = post.is_some();
    let mut r = match post {
        None => c.get(url),
        Some((action, body)) => c
            .post(url)
            .header("Content-Type", "text/xml; charset=\"utf-8\"")
            .header("SOAPAction", format!("\"{action}\""))
            .body(body),
    }
    .send()
    .await?;
    let status = r.status();
    let mut b = Vec::new();
    while let Some(c) = r.chunk().await? {
        if b.len() + c.len() > HTTP_MAX {
            bail!("answer too large");
        }
        b.extend_from_slice(&c);
    }
    let t = String::from_utf8_lossy(&b).into_owned();
    if !status.is_success() {
        match tag(&t, "errorCode").filter(|_| soap) {
            Some(e) => bail!("UPnP error {}", e.chars().take(5).collect::<String>()),
            None => bail!("HTTP {status}"),
        }
    }
    Ok(t)
}

async fn soap(url: &str, service: &str, action: &str, args: &str) -> ResultType<String> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope \
         xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
    );
    http(url, Some((&format!("{service}#{action}"), body))).await
}

async fn upnp_external(url: &str, service: &str) -> Option<Ipv4Addr> {
    let t = soap(url, service, "GetExternalIPAddress", "").await.ok()?;
    tag(&t, "NewExternalIPAddress")?.parse().ok()
}

/// A router that answers 725 ("only permanent leases") is refused by the caller.
///
/// 只支持永久映射的路由器（错误 725）由调用者按失败处理。
async fn upnp_add(
    url: &str,
    service: &str,
    local: Ipv4Addr,
    port: u16,
    external: u16,
    secs: u32,
) -> ResultType<()> {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol><NewInternalPort>{port}</NewInternalPort>\
         <NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>QRDesk</NewPortMappingDescription>\
         <NewLeaseDuration>{secs}</NewLeaseDuration>"
    );
    soap(url, service, "AddPortMapping", &args)
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 1);

    #[test]
    fn qrd_port_map_reads_the_port_option() {
        assert_eq!(parse_ports(" 41130 "), Some(41130..=41130));
        assert_eq!(parse_ports("41130 - 41133"), Some(41130..=41133));
        for bad in [
            "",
            "0",
            "80",
            "1023",
            "70000",
            "41133-41130",
            "2000-3000",
            "a",
            "41130-",
            "-5",
            "41130,41131",
        ] {
            assert_eq!(parse_ports(bad), None, "{bad}");
        }
    }

    #[test]
    fn qrd_port_map_finds_the_gateway() {
        let mac = "   route to: 192.0.2.1\n    gateway: 192.168.77.1\n  interface: en0\n";
        assert_eq!(route_gateway(mac), Some(GW));
        // Straight out of a VPN interface: no router to ask.
        assert_eq!(route_gateway("  interface: utun4\n"), None);
        let hex = |a: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(a));
        let row = |dst: &str, gw: String, metric: u32| {
            format!("eth0 {dst} {gw} 0003 0 0 {metric} 00000000 0 0 0\n")
        };
        let linux = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
            .to_owned()
            + &row("00000000", hex([192, 168, 77, 9]), 600)
            + &row("00000000", hex([192, 168, 77, 1]), 100)
            + &row("004DA8C0", hex([0, 0, 0, 0]), 0);
        assert_eq!(proc_gateway(&linux), Some(GW));
        assert_eq!(proc_gateway("header\n"), None);
    }

    #[test]
    fn qrd_port_map_natpmp_messages() {
        assert_eq!(
            natpmp_request(0x1234, 0x5678, 600),
            [0, 1, 0, 0, 0x12, 0x34, 0x56, 0x78, 0, 0, 2, 0x58]
        );
        let ok = [
            0, 129, 0, 0, 0, 0, 0, 9, 0x12, 0x34, 0x99, 0x01, 0, 0, 2, 0x58,
        ];
        assert_eq!(natpmp_reply(&ok, 0x1234).unwrap().unwrap(), 0x9901);
        // For another port, cut short, another opcode: not ours.
        assert!(natpmp_reply(&ok, 1).is_none());
        assert!(natpmp_reply(&ok[..15], 0x1234).is_none());
        assert!(natpmp_reply(&[0, 128, 0, 0], 0x1234).is_none());
        assert!(natpmp_reply(&[0, 129, 0, 2], 0x1234).unwrap().is_err());
        let ext = [0, 128, 0, 0, 0, 0, 0, 1, 8, 8, 4, 4];
        assert_eq!(natpmp_external_reply(&ext), Some(Ipv4Addr::new(8, 8, 4, 4)));
        assert_eq!(natpmp_external_reply(&ext[..11]), None);
    }

    #[test]
    fn qrd_port_map_pcp_messages() {
        let nonce = [7u8; 12];
        let q = pcp_request(Ipv4Addr::new(192, 168, 77, 5), 41130, 41131, 600, &nonce);
        assert_eq!(q.len(), 60);
        assert_eq!(q[..8], [2, 1, 0, 0, 0, 0, 2, 0x58]);
        assert_eq!(q[18..24], [0xff, 0xff, 192, 168, 77, 5]);
        // The answer has the same layout after its header.
        let mut a = q.clone();
        a[1] = 0x81;
        assert_eq!(pcp_reply(&a, 41130, &nonce).unwrap().unwrap(), 41131);
        assert!(pcp_reply(&a, 41130, &[8u8; 12]).is_none());
        assert!(pcp_reply(&a, 41129, &nonce).is_none());
        assert!(pcp_reply(&a[..59], 41130, &nonce).is_none());
        a[3] = 8;
        assert!(pcp_reply(&a, 41130, &nonce).unwrap().is_err());
    }

    #[test]
    fn qrd_port_map_upnp_stays_on_the_gateway() {
        let loc = |u: &str| {
            ssdp_location(
                format!("HTTP/1.1 200 OK\r\nLocation: {u}\r\nST: x\r\n\r\n").as_bytes(),
                GW,
            )
        };
        assert_eq!(
            loc("http://192.168.77.1:5000/d.xml").as_deref(),
            Some("http://192.168.77.1:5000/d.xml")
        );
        for bad in [
            "http://192.168.77.9:5000/d.xml",
            "http://192.168.77.1@evil.example/d.xml",
            "https://192.168.77.1/d.xml",
            "file:///etc/passwd",
        ] {
            assert_eq!(loc(bad), None, "{bad}");
        }
        let xml = |c: &str| {
            format!(
                "<root><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1\
                 </serviceType><controlURL>/l3</controlURL></service><service>\
                 <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
                 <controlURL>{c}</controlURL></service></root>"
            )
        };
        let base = "http://192.168.77.1:5000/d.xml";
        assert_eq!(
            upnp_service(&xml("/ctl/IPConn"), base, GW).unwrap().0,
            "http://192.168.77.1:5000/ctl/IPConn"
        );
        assert_eq!(
            upnp_service(&xml("http://10.0.0.9/x"), base, GW),
            None,
            "a control URL elsewhere"
        );
        assert_eq!(upnp_service("<service>", base, GW), None);
    }

    /// One HTTP answer per connection; returns what was asked.
    async fn http_once(answer: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ctl", l.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
                let t = String::from_utf8_lossy(&got).into_owned();
                if n == 0 || t.contains("</s:Envelope>") {
                    s.write_all(answer.as_bytes()).await.unwrap();
                    return t;
                }
            }
        });
        (url, h)
    }

    #[tokio::test]
    async fn qrd_port_map_upnp_requests() {
        let svc = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let me = Ipv4Addr::new(192, 168, 77, 5);
        let (url, h) = http_once("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        upnp_add(&url, svc, me, 41130, 41131, 600).await.unwrap();
        let q = h.await.unwrap();
        for part in [
            "WANIPConnection:1#AddPortMapping\"",
            "<NewExternalPort>41131</NewExternalPort>",
            "<NewInternalPort>41130</NewInternalPort>",
            "<NewInternalClient>192.168.77.5</NewInternalClient>",
            "<NewLeaseDuration>600</NewLeaseDuration>",
        ] {
            assert!(q.contains(part), "{part} missing in {q}");
        }
        // The router's error number is passed on (718 makes `request` try another port).
        let (url, _h) = http_once(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 34\r\n\r\n\
             <errorCode>718</errorCode>........",
        )
        .await;
        let e = upnp_add(&url, svc, me, 41130, 41131, 600)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("718"), "{e}");
    }

    /// A NAT-PMP router: mapped, then given back with lifetime 0.
    #[tokio::test]
    async fn qrd_port_map_natpmp_round_trip() {
        let gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = gw.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, from) = gw.recv_from(&mut buf).await.unwrap();
            let mut a = vec![0, 129, 0, 0, 0, 0, 0, 1];
            a.extend_from_slice(&buf[4..6]);
            a.extend_from_slice(&50001u16.to_be_bytes());
            a.extend_from_slice(&buf[8..12]);
            gw.send_to(&a, from).await.unwrap();
            buf[..n].to_vec()
        });
        let got = ask(at, &natpmp_request(41130, 41130, 600), |d| {
            natpmp_reply(d, 41130)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got, 50001);
        assert_eq!(h.await.unwrap().len(), 12);
    }

    /// What the router here speaks. Asks it, but makes no mapping; run by hand:
    /// `cargo test --lib --features flutter -- --ignored --nocapture qrd_port_map_real`.
    #[tokio::test]
    #[ignore]
    async fn qrd_port_map_real_router_lookup() {
        let t = Instant::now();
        println!("{:?} in {:?}", router().await, t.elapsed());
    }
}
