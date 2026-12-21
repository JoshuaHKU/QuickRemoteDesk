//! Which address to publish (doc 17 §4.4, §4.5).
//!
//! IPv6 from an interface: list the addresses with their kernel flags
//! (netlink `RTM_GETADDR` on Linux), keep global unicast ones that are neither
//! temporary, deprecated, tentative nor failed DAD, put SLAAC-stable / static
//! first, DHCPv6 next, longer preferred lifetime first, then apply the
//! configured selection (`@N` or a regex, as in ddns-go). The pick is then
//! checked outbound: a request bound to it must reach an echo service that
//! sees the same address (or the translated one, which is what gets published).
//!
//! 决定发布哪个地址。IPv6 从网卡取：只要稳定的公网地址，排除临时、废弃和检测
//! 失败的；选中后还要用它向外连一次，确认外面看到的确实是这个地址（或转换后的
//! 地址，那就发布转换后的）。

use hbb_common::tokio;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Default echo services (ddns-go's Chinese lists), https only.
pub const DEFAULT_V4_URLS: [&str; 5] = [
    "https://myip.ipip.net",
    "https://ddns.oray.com/checkip",
    "https://ip.3322.net",
    "https://4.ipw.cn",
    "https://v4.yinghualuo.cn/bejson",
];
/// Default IPv6 echo services.
pub const DEFAULT_V6_URLS: [&str; 4] = [
    "https://speed.neu6.edu.cn/getIP.php",
    "https://v6.ident.me",
    "https://6.ipw.cn",
    "https://v6.yinghualuo.cn/bejson",
];
/// Largest echo answer read.
const ECHO_MAX: usize = 64 * 1024;
const ECHO_TIMEOUT: Duration = Duration::from_secs(10);

// Kernel address flags (linux/if_addr.h), as `V6Addr::flags` carries them;
// `V6Addr::kind` reads them.
pub const IFA_F_TEMPORARY: u32 = 0x01;
pub const IFA_F_DADFAILED: u32 = 0x08;
pub const IFA_F_DEPRECATED: u32 = 0x20;
pub const IFA_F_TENTATIVE: u32 = 0x40;
pub const IFA_F_PERMANENT: u32 = 0x80;
pub const IFA_F_MANAGETEMPADDR: u32 = 0x100;
/// `preferred` / `valid` of an address that never expires.
pub const FOREVER: u32 = u32::MAX;

/// One IPv6 address of an interface, as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V6Addr {
    pub iface: String,
    pub ip: Ipv6Addr,
    pub prefix: u8,
    pub flags: u32,
    /// Preferred / valid lifetimes in seconds (`FOREVER` = never expires).
    pub preferred: u32,
    pub valid: u32,
}

/// What an address is, for the label shown next to it and for ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// SLAAC (including `mngtmpaddr` / stable-privacy) or static.
    Stable,
    /// A /128 handed out by DHCPv6.
    Dhcp6,
    Temporary,
    Deprecated,
    /// Still in (or failed) duplicate address detection.
    Tentative,
    /// Link-local, ULA, documentation or anything outside 2000::/3.
    Local,
}

impl Kind {
    /// Short machine name for the API and the CLI.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Stable => "stable",
            Kind::Dhcp6 => "dhcpv6",
            Kind::Temporary => "temporary",
            Kind::Deprecated => "deprecated",
            Kind::Tentative => "tentative",
            Kind::Local => "local",
        }
    }
    /// Whether the address may be published.
    pub fn usable(self) -> bool {
        matches!(self, Kind::Stable | Kind::Dhcp6)
    }
}

/// Global unicast (2000::/3), not documentation (2001:db8::/32) and not one
/// of the special ranges `netguard` refuses.
pub fn v6_global(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000 && !crate::netguard::blocked_ip(IpAddr::V6(ip))
}

/// A public IPv4 address: not private, CGNAT, loopback, link-local, reserved.
pub fn v4_public(ip: Ipv4Addr) -> bool {
    !crate::netguard::blocked_ip(IpAddr::V4(ip))
}

impl V6Addr {
    /// How usable the address is for DDNS: not global, still in duplicate
    /// address detection, temporary (privacy), deprecated, a DHCPv6 /128, or
    /// stable.
    pub fn kind(&self) -> Kind {
        if !v6_global(self.ip) {
            Kind::Local
        } else if self.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED) != 0 {
            Kind::Tentative
        } else if self.flags & IFA_F_TEMPORARY != 0 {
            Kind::Temporary
        } else if self.flags & IFA_F_DEPRECATED != 0 || self.preferred == 0 {
            Kind::Deprecated
        } else if self.prefix == 128 && self.flags & IFA_F_PERMANENT == 0 {
            Kind::Dhcp6
        } else {
            Kind::Stable
        }
    }
}

/// Usable addresses of `iface` (all interfaces when empty), best first.
pub fn candidates(all: &[V6Addr], iface: &str) -> Vec<V6Addr> {
    let mut v: Vec<V6Addr> = all
        .iter()
        .filter(|a| iface.is_empty() || a.iface == iface)
        .filter(|a| a.kind().usable())
        .cloned()
        .collect();
    // Stable before DHCPv6; static or managed SLAAC (`mngtmpaddr`) before
    // other stable ones; longer preferred lifetime first (static = forever).
    // sort_by is stable: kernel order breaks ties.
    let key = |a: &V6Addr| {
        (
            a.kind() != Kind::Stable,
            a.flags & (IFA_F_MANAGETEMPADDR | IFA_F_PERMANENT) == 0,
        )
    };
    v.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        ka.cmp(&kb).then(b.preferred.cmp(&a.preferred))
    });
    v
}

/// Applies the selection rule: empty = the first candidate, `@N` = the N-th
/// (from 1, as in ddns-go), anything else = the first one matching the regex.
pub fn select(cands: &[V6Addr], rule: &str) -> Result<Option<Ipv6Addr>, String> {
    let rule = rule.trim();
    if rule.is_empty() {
        return Ok(cands.first().map(|a| a.ip));
    }
    if let Some(n) = rule.strip_prefix('@') {
        let n: usize = n.parse().map_err(|_| format!("bad selection {rule}"))?;
        if n == 0 {
            return Err("@N counts from 1".to_owned());
        }
        return Ok(cands.get(n - 1).map(|a| a.ip));
    }
    let re = compile_rule(rule)?;
    Ok(cands
        .iter()
        .find(|a| re.is_match(&a.ip.to_string()))
        .map(|a| a.ip))
}

/// A selection regex: at most 200 characters, and it must compile.
pub fn compile_rule(rule: &str) -> Result<regex::Regex, String> {
    if rule.chars().count() > 200 {
        return Err("selection regex longer than 200 characters".to_owned());
    }
    regex::RegexBuilder::new(rule)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("bad selection regex: {e}"))
}

/// Checks a selection rule without addresses (for saving a configuration).
pub fn valid_rule(rule: &str) -> Result<(), String> {
    select(&[], rule).map(|_| ())
}

// ------------------------------------------------------------------ listing

/// Every IPv6 address of every interface.
pub fn list_v6() -> Vec<V6Addr> {
    #[cfg(target_os = "linux")]
    {
        match netlink::dump_v6() {
            Ok(v) => return v,
            Err(e) => hbb_common::log::warn!("ddns: netlink address dump failed: {e}"),
        }
    }
    // Elsewhere (and as a fallback) there are no flags: every global address
    // counts as stable.
    local_ip_address::list_afinet_netifas()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(name, ip)| match ip {
            IpAddr::V6(ip) => Some(V6Addr {
                iface: name,
                ip,
                prefix: 64,
                flags: IFA_F_PERMANENT,
                preferred: FOREVER,
                valid: FOREVER,
            }),
            _ => None,
        })
        .collect()
}

/// Every IPv4 address of every interface.
pub fn list_v4() -> Vec<(String, Ipv4Addr)> {
    local_ip_address::list_afinet_netifas()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(name, ip)| match ip {
            IpAddr::V4(ip) => Some((name, ip)),
            _ => None,
        })
        .collect()
}

/// Parses a netlink `RTM_GETADDR` dump (native byte order). Returns the
/// addresses found and whether the dump is complete (`NLMSG_DONE` seen).
pub fn parse_addr_dump(
    buf: &[u8],
    name_of: &dyn Fn(u32) -> String,
) -> Result<(Vec<V6Addr>, bool), String> {
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const RTM_NEWADDR: u16 = 20;
    const AF_INET6: u8 = 10;
    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;
    const IFA_CACHEINFO: u16 = 6;
    const IFA_FLAGS: u16 = 8;
    let u16_at = |b: &[u8], i: usize| -> u16 { u16::from_ne_bytes([b[i], b[i + 1]]) };
    let u32_at =
        |b: &[u8], i: usize| -> u32 { u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) };
    let mut out = vec![];
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let len = u32_at(buf, off) as usize;
        let typ = u16_at(buf, off + 4);
        if len < 16 || off + len > buf.len() {
            return Err("truncated netlink message".to_owned());
        }
        match typ {
            NLMSG_DONE => return Ok((out, true)),
            NLMSG_ERROR => return Err("netlink error".to_owned()),
            RTM_NEWADDR if len >= 24 => {
                let m = &buf[off + 16..off + len];
                if m[0] == AF_INET6 {
                    let prefix = m[1];
                    let mut flags = m[2] as u32;
                    let index = u32_at(m, 4);
                    let (mut addr, mut local) = (None, None);
                    let (mut preferred, mut valid) = (FOREVER, FOREVER);
                    let mut a = 8usize;
                    while a + 4 <= m.len() {
                        let alen = u16_at(m, a) as usize;
                        let atyp = u16_at(m, a + 2);
                        if alen < 4 || a + alen > m.len() {
                            break;
                        }
                        let d = &m[a + 4..a + alen];
                        match atyp {
                            IFA_ADDRESS | IFA_LOCAL if d.len() == 16 => {
                                let mut o = [0u8; 16];
                                o.copy_from_slice(d);
                                if atyp == IFA_ADDRESS {
                                    addr = Some(Ipv6Addr::from(o));
                                } else {
                                    local = Some(Ipv6Addr::from(o));
                                }
                            }
                            IFA_CACHEINFO if d.len() >= 8 => {
                                preferred = u32_at(d, 0);
                                valid = u32_at(d, 4);
                            }
                            IFA_FLAGS if d.len() >= 4 => flags = u32_at(d, 0),
                            _ => {}
                        }
                        a += (alen + 3) & !3;
                    }
                    if let Some(ip) = local.or(addr) {
                        out.push(V6Addr {
                            iface: name_of(index),
                            ip,
                            prefix,
                            flags,
                            preferred,
                            valid,
                        });
                    }
                }
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok((out, false))
}

#[cfg(target_os = "linux")]
mod netlink {
    use super::*;

    /// The interface name for a kernel index (`if_indextoname`); the number
    /// itself when the interface is gone.
    fn if_name(index: u32) -> String {
        let mut b = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: the buffer is IF_NAMESIZE long, as if_indextoname requires.
        let p = unsafe { libc::if_indextoname(index, b.as_mut_ptr()) };
        if p.is_null() {
            return index.to_string();
        }
        // SAFETY: on success the buffer holds a NUL-terminated name.
        unsafe { std::ffi::CStr::from_ptr(b.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    struct Fd(libc::c_int);
    impl Drop for Fd {
        fn drop(&mut self) {
            // SAFETY: we own the descriptor.
            unsafe { libc::close(self.0) };
        }
    }

    /// Every IPv6 address of every interface, with flags and lifetimes, from
    /// an `RTM_GETADDR` netlink dump (2 s receive timeout).
    pub fn dump_v6() -> Result<Vec<V6Addr>, String> {
        // SAFETY: plain socket(2).
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let fd = Fd(fd);
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: valid timeval for SO_RCVTIMEO.
        unsafe {
            libc::setsockopt(
                fd.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        // nlmsghdr (16) + ifaddrmsg (8)
        let mut req = [0u8; 24];
        req[0..4].copy_from_slice(&24u32.to_ne_bytes());
        req[4..6].copy_from_slice(&(libc::RTM_GETADDR as u16).to_ne_bytes());
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
        req[6..8].copy_from_slice(&flags.to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[16] = libc::AF_INET6 as u8;
        // SAFETY: sending a fully initialised buffer.
        let n = unsafe { libc::send(fd.0, req.as_ptr() as *const libc::c_void, req.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut all = vec![];
        let mut buf = vec![0u8; 64 * 1024];
        for _ in 0..1000 {
            // SAFETY: receiving into our own buffer of the given length.
            let n =
                unsafe { libc::recv(fd.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let (mut v, done) = parse_addr_dump(&buf[..n as usize], &if_name)?;
            all.append(&mut v);
            if done || n == 0 {
                return Ok(all);
            }
        }
        Err("netlink dump did not end".to_owned())
    }
}

// ------------------------------------------------------------------ echo

/// The first address of the wanted family found in an echo answer.
pub fn ip_in_text(text: &str, v6: bool) -> Option<IpAddr> {
    if v6 {
        text.split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.'))
            .filter(|w| w.contains(':'))
            .find_map(|w| w.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
    } else {
        text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .find_map(|w| w.parse::<Ipv4Addr>().ok())
            .map(IpAddr::V4)
    }
}

/// Echo URLs: https only, at most 10.
pub fn valid_urls(urls: &[String]) -> Result<(), String> {
    if urls.len() > 10 {
        return Err("at most 10 echo URLs".to_owned());
    }
    for u in urls {
        let p = url::Url::parse(u).map_err(|_| format!("bad URL {u}"))?;
        if p.scheme() != "https" || p.host_str().is_none() {
            return Err(format!("echo URLs must be https: {u}"));
        }
    }
    Ok(())
}

/// Asks one echo service which address it sees, optionally from `bind`.
async fn echo_one(url: &str, v6: bool, bind: Option<IpAddr>) -> Result<IpAddr, String> {
    let c = crate::netguard::check(url).await.map_err(|r| r.reason())?;
    let addrs: Vec<_> = c
        .addrs
        .iter()
        .filter(|a| a.is_ipv6() == v6)
        .cloned()
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "{} has no IPv{} address",
            c.host,
            if v6 { 6 } else { 4 }
        ));
    }
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(ECHO_TIMEOUT)
        .local_address(bind);
    if c.host.parse::<IpAddr>().is_err() {
        b = b.resolve_to_addrs(&c.host, &addrs);
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let mut r = client
        .get(c.url.clone())
        .send()
        .await
        .map_err(|e| format!("{}: {}", c.host, e.without_url()))?;
    if !r.status().is_success() {
        return Err(format!("{}: HTTP {}", c.host, r.status().as_u16()));
    }
    let mut body = vec![];
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|e| format!("{}: {}", c.host, e.without_url()))?
    {
        body.extend_from_slice(&chunk);
        if body.len() >= ECHO_MAX {
            body.truncate(ECHO_MAX);
            break;
        }
    }
    ip_in_text(&String::from_utf8_lossy(&body), v6)
        .ok_or_else(|| format!("{}: no address in the answer", c.host))
}

/// Tries the echo services in order; the first answer wins.
pub async fn echo(urls: &[String], v6: bool, bind: Option<IpAddr>) -> Result<IpAddr, String> {
    let mut errs = vec![];
    for u in urls {
        match echo_one(u, v6, bind).await {
            Ok(ip) => return Ok(ip),
            Err(e) => errs.push(e),
        }
    }
    Err(if errs.is_empty() {
        "no echo URL configured".to_owned()
    } else {
        errs.join("; ")
    })
}

/// The result of checking a candidate outbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    /// The echo service saw the candidate itself.
    Same,
    /// It saw another address (NPTv6 / NAT66 upstream): publish that one.
    Translated(Ipv6Addr),
    /// No echo service could be reached from the candidate.
    Unreachable(String),
}

/// Judges an echo answer for candidate `cand`.
pub fn judge_outbound(cand: Ipv6Addr, seen: Result<IpAddr, String>) -> Outbound {
    match seen {
        Ok(IpAddr::V6(s)) if s == cand => Outbound::Same,
        Ok(IpAddr::V6(s)) if v6_global(s) => Outbound::Translated(s),
        Ok(other) => Outbound::Unreachable(format!("echo saw unusable address {other}")),
        Err(e) => Outbound::Unreachable(e),
    }
}

/// Checks a candidate outbound.
pub async fn verify_outbound(cand: Ipv6Addr, urls: &[String]) -> Outbound {
    judge_outbound(cand, echo(urls, true, Some(IpAddr::V6(cand))).await)
}

/// Lets the async runtime breathe between interface dumps (netlink is
/// blocking but quick).
pub async fn list_v6_async() -> Vec<V6Addr> {
    tokio::task::spawn_blocking(list_v6)
        .await
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(ip: &str, prefix: u8, flags: u32, preferred: u32) -> V6Addr {
        V6Addr {
            iface: "eth0".into(),
            ip: ip.parse().unwrap(),
            prefix,
            flags,
            preferred,
            valid: preferred.max(1),
        }
    }

    /// The kinds of address a home-broadband Linux host like 252 carries.
    fn host_252() -> Vec<V6Addr> {
        vec![
            // temporary (privacy) address, newest first as the kernel lists them
            a(
                "240e:3b0:1:2:aaaa:bbbb:cccc:dddd",
                64,
                IFA_F_TEMPORARY,
                3000,
            ),
            // an old temporary one, deprecated
            a(
                "240e:3b0:1:2:1111:2222:3333:4444",
                64,
                IFA_F_TEMPORARY | IFA_F_DEPRECATED,
                0,
            ),
            // the stable SLAAC address (mngtmpaddr noprefixroute)
            a(
                "240e:3b0:1:2:20c:29ff:fe12:3456",
                64,
                IFA_F_MANAGETEMPADDR | 0x200,
                3500,
            ),
            // a DHCPv6 /128
            a("240e:3b0:1:2::1234", 128, 0, 3600),
            // the previous prefix, deprecated after a renumbering
            a(
                "240e:3b0:9:9:20c:29ff:fe12:3456",
                64,
                IFA_F_MANAGETEMPADDR,
                0,
            ),
            // still in DAD
            a("240e:3b0:1:2::99", 128, IFA_F_TENTATIVE, 3600),
            a("fe80::20c:29ff:fe12:3456", 64, IFA_F_PERMANENT, FOREVER),
            a("fd00::5", 64, 0, 3600),
            a("2001:db8::1", 64, IFA_F_PERMANENT, FOREVER),
        ]
    }

    #[test]
    fn kinds_of_252_addresses() {
        let k: Vec<_> = host_252().iter().map(|x| x.kind().name()).collect();
        assert_eq!(
            k,
            [
                "temporary",
                "temporary",
                "stable",
                "dhcpv6",
                "deprecated",
                "tentative",
                "local",
                "local",
                "local"
            ]
        );
    }

    #[test]
    fn auto_picks_stable_slaac_then_dhcpv6() {
        let c = candidates(&host_252(), "eth0");
        let ips: Vec<String> = c.iter().map(|x| x.ip.to_string()).collect();
        assert_eq!(
            ips,
            ["240e:3b0:1:2:20c:29ff:fe12:3456", "240e:3b0:1:2::1234"]
        );
        assert_eq!(
            select(&c, "").unwrap().unwrap().to_string(),
            "240e:3b0:1:2:20c:29ff:fe12:3456"
        );
        // ddns-go would publish the first global address: the temporary one.
        assert_eq!(
            select(&c, "@2").unwrap().unwrap().to_string(),
            "240e:3b0:1:2::1234"
        );
        assert_eq!(select(&c, "@3").unwrap(), None);
        assert!(select(&c, "@0").is_err());
        assert!(select(&c, "@x").is_err());
        assert_eq!(
            select(&c, "::1234$").unwrap().unwrap().to_string(),
            "240e:3b0:1:2::1234"
        );
        assert!(select(&c, "(").is_err());
        assert!(valid_rule(&"a".repeat(201)).is_err());
        // Another interface: nothing.
        assert!(candidates(&host_252(), "wlan0").is_empty());
        // Static beats SLAAC with a finite lifetime.
        let mut v = host_252();
        v.push(a("2408:8000::10", 64, IFA_F_PERMANENT, FOREVER));
        assert_eq!(
            candidates(&v, "").first().unwrap().ip.to_string(),
            "2408:8000::10"
        );
    }

    #[test]
    fn outbound_verdicts() {
        let c: Ipv6Addr = "240e:3b0:1:2::1234".parse().unwrap();
        assert_eq!(judge_outbound(c, Ok(IpAddr::V6(c))), Outbound::Same);
        let t: Ipv6Addr = "2408:1::1234".parse().unwrap();
        assert_eq!(
            judge_outbound(c, Ok(IpAddr::V6(t))),
            Outbound::Translated(t)
        );
        assert!(matches!(
            judge_outbound(c, Ok("fd00::1".parse().unwrap())),
            Outbound::Unreachable(_)
        ));
        assert!(matches!(
            judge_outbound(c, Err("x".into())),
            Outbound::Unreachable(_)
        ));
    }

    #[test]
    fn public_v4_only() {
        for bad in [
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
        ] {
            assert!(!v4_public(bad.parse().unwrap()), "{bad}");
        }
        assert!(v4_public("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn addresses_in_echo_answers() {
        assert_eq!(
            ip_in_text("当前 IP：1.2.3.4  来自于：中国", false),
            Some("1.2.3.4".parse().unwrap())
        );
        assert_eq!(
            ip_in_text("{\"ip\":\"240e:3b0::1\",\"x\":1}", true),
            Some("240e:3b0::1".parse().unwrap())
        );
        assert_eq!(ip_in_text("Time 12:30 no address", true), None);
        assert_eq!(ip_in_text("v 1.2.3", false), None);
        assert!(valid_urls(&["https://6.ipw.cn".into()]).is_ok());
        assert!(valid_urls(&["http://6.ipw.cn".into()]).is_err());
        assert!(valid_urls(&["file:///etc/passwd".into()]).is_err());
    }

    fn nl_msg(typ: u16, body: &[u8]) -> Vec<u8> {
        let len = 16 + body.len();
        let mut v = vec![];
        v.extend((len as u32).to_ne_bytes());
        v.extend(typ.to_ne_bytes());
        v.extend(0u16.to_ne_bytes());
        v.extend(1u32.to_ne_bytes());
        v.extend(0u32.to_ne_bytes());
        v.extend(body);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn rta(typ: u16, data: &[u8]) -> Vec<u8> {
        let mut v = vec![];
        v.extend(((4 + data.len()) as u16).to_ne_bytes());
        v.extend(typ.to_ne_bytes());
        v.extend(data);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    #[test]
    fn netlink_dump_parsing() {
        let ip: Ipv6Addr = "240e:3b0:1:2::1234".parse().unwrap();
        let mut body = vec![10u8, 128, 0x40, 0];
        body.extend(7u32.to_ne_bytes());
        body.extend(rta(1, &ip.octets()));
        let mut ci = vec![];
        ci.extend(1800u32.to_ne_bytes());
        ci.extend(3600u32.to_ne_bytes());
        ci.extend([0u8; 8]);
        body.extend(rta(6, &ci));
        body.extend(rta(8, &IFA_F_MANAGETEMPADDR.to_ne_bytes()));
        let mut buf = nl_msg(20, &body);
        // An IPv4 entry is skipped.
        let mut v4 = vec![2u8, 24, 0, 0];
        v4.extend(2u32.to_ne_bytes());
        v4.extend(rta(1, &[192, 168, 1, 2]));
        buf.extend(nl_msg(20, &v4));
        let (v, done) = parse_addr_dump(&buf, &|i| format!("if{i}")).unwrap();
        assert!(!done);
        assert_eq!(
            v,
            vec![V6Addr {
                iface: "if7".into(),
                ip,
                prefix: 128,
                // IFA_FLAGS replaces the 8-bit header flags.
                flags: IFA_F_MANAGETEMPADDR,
                preferred: 1800,
                valid: 3600,
            }]
        );
        buf.extend(nl_msg(3, &[0, 0, 0, 0]));
        assert!(parse_addr_dump(&buf, &|i| i.to_string()).unwrap().1);
        assert!(parse_addr_dump(&buf[..buf.len() - 3], &|i| i.to_string()).is_err());
    }
}
