//! SSRF guard for user-configured
//! notification URLs (WeCom / Bark / webhook).
//!
//! Since legacy server 1.8.0 (before 1.0); current as of 1.0 b71.
//!
//! A signed-in user chooses where the server POSTs. Without a guard that is a
//! way to make the server reach its own plain ports, the router's admin page
//! (via hairpin NAT on our own domain), cloud metadata or anything else on the
//! LAN. Rules:
//!
//! - only `http` / `https`; every address the host resolves to must be public
//!   (one private answer rejects the whole URL);
//! - our own host names (the relay host from `-r`, plus `QRD_SELF_HOSTS`) and
//!   the addresses they resolve to are refused;
//! - `NOTIFY_ALLOW_HOSTS` lists host names exempt from the address rules (for
//!   a deliberately local receiver);
//! - the request goes to exactly the checked addresses (`resolve_to_addrs`, so
//!   no DNS rebinding between check and use), with no proxy, no redirects and
//!   a 5 s timeout.
//!
//! 防 SSRF：通知地址由用户填写，不能让服务器借此去访问自己的端口、路由器、
//! 云元数据或局域网。规则：只许 http / https；解析出的每个地址都必须是公网
//! 地址，有一个不是就整条拒绝；不许指向本服务自己；实际请求只连检查过的
//! 地址（防止检查后 DNS 改指向），不走代理、不跟随跳转、5 秒超时。

use crate::common::get_arg_or;
use hbb_common::{log, tokio};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const SELF_TTL: Duration = Duration::from_secs(3600);

/// Why a URL was refused. `code()` is what the API returns (`bad_url`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    Scheme,
    SelfHost,
    Unresolved,
    Blocked(IpAddr),
}

impl Refused {
    /// Short machine-readable reason, returned to the client.
    pub fn code(&self) -> &'static str {
        "bad_url"
    }
    /// Short reason for logs and the API `detail`; never contains the URL
    /// (WeCom and Bark keys live in it).
    pub fn reason(&self) -> String {
        match self {
            Refused::Malformed => "not a valid URL".into(),
            Refused::Scheme => "only http and https are allowed".into(),
            Refused::SelfHost => "points at this server".into(),
            Refused::Unresolved => "host does not resolve".into(),
            Refused::Blocked(_) => "resolves to a private or reserved address".into(),
        }
    }
}

/// A URL that passed the check, with the addresses the request must use.
#[derive(Debug, Clone)]
pub struct Checked {
    pub url: url::Url,
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

// ------------------------------------------------------------------ address rules

/// IPv4 addresses a notification may not be sent to: anything not globally
/// routable (private, loopback, link-local, CGNAT, reserved, ...).
///
/// 通知不得发往的 IPv4：一切非公网可路由的地址（私网、回环、链路本地、CGNAT、保留等），防 SSRF。
fn blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

/// IPv6 counterpart of `blocked_ip` (also used by the rendezvous server's
/// IPv6 forwarding filter).
///
/// IPv6 版本（信令服务转发 IPv6 地址时也用它过滤）；内嵌 IPv4 的地址按其中的 IPv4 判断。
pub(crate) fn blocked_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Embedded IPv4: mapped ::ffff:a.b.c.d, compatible ::a.b.c.d, NAT64
    // 64:ff9b::/96, 6to4 2002:ab:cd::/16 -- judged by the IPv4 inside.
    let v4 = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if s[..5] == [0, 0, 0, 0, 0] && (s[5] == 0xffff || s[5] == 0) {
        return blocked_v4(v4(s[6], s[7]));
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return blocked_v4(v4(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return blocked_v4(v4(s[1], s[2]));
    }
    (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
        || (s[0] == 0x2001 && s[1] == 0) // 2001::/32 Teredo
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // 100::/64 discard
}

/// Private, loopback, link-local, CGNAT, reserved, multicast or otherwise not
/// a public unicast address.
///
/// 私网、回环、链路本地、运营商 NAT、保留、组播等，凡不是公网单播地址都算。
pub fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => blocked_v6(v6),
    }
}

// ------------------------------------------------------------------ configuration

/// Comma/space separated host names, lower-cased, trailing dot dropped.
fn host_list(s: &str) -> HashSet<String> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect()
}

/// `NOTIFY_ALLOW_HOSTS`: host names exempt from the address rules.
fn allow_hosts() -> HashSet<String> {
    host_list(&get_arg_or("NOTIFY_ALLOW_HOSTS", String::new()))
}

/// The host of `host`, `host:port`, `[v6]:port` or `scheme://host:port/...`,
/// lower-cased without a trailing dot; `None` when empty.
fn host_of(r: &str) -> Option<String> {
    let r = r.trim();
    let r = r.split_once("://").map(|x| x.1).unwrap_or(r);
    let r = r.split('/').next().unwrap_or("");
    let h = if let Some(rest) = r.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if r.matches(':').count() == 1 {
        r.split(':').next().unwrap_or("")
    } else {
        r
    };
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty() && h != "auto").then_some(h)
}

/// Our own host names: `QRD_SELF_HOSTS`, the relays of `-r` and (doc 29,
/// 29b C3) of the relay list in the database (where they are now, for `auto`
/// ones), and the cluster peer. Since 252 dropped `-r` the database list is
/// where its own relay host is named.
///
/// 本机自己的主机名（`QRD_SELF_HOSTS`、`-r` 与数据库里的中继、集群对端），同样不允许作为通知目
/// 标。
fn self_hosts() -> HashSet<String> {
    let mut out = host_list(&get_arg_or("QRD_SELF_HOSTS", String::new()));
    for r in crate::common::get_arg("relay-servers").split(',') {
        out.extend(host_of(r));
    }
    for e in crate::relays::entries() {
        out.extend(host_of(&e.relay.addr));
        if let Some(a) = &e.addr {
            out.extend(host_of(a));
        }
    }
    if let Some(p) = crate::cluster::config().peer {
        out.extend(host_of(&p));
    }
    out
}

lazy_static::lazy_static! {
    /// Addresses our own host names resolve to, refreshed hourly.
    static ref SELF_ADDRS: Mutex<(Option<Instant>, HashSet<IpAddr>)> = Mutex::new((None, HashSet::new()));
}

/// Resolves `host:port` within `RESOLVE_TIMEOUT`; empty on failure or timeout.
async fn lookup(host: &str, port: u16) -> Vec<SocketAddr> {
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(it)) => it.collect(),
        _ => Vec::new(),
    }
}

/// Addresses of [`self_hosts`], cached for `SELF_TTL`. A refresh that
/// resolves nothing keeps the previous answer.
async fn self_addrs() -> HashSet<IpAddr> {
    {
        let g = SELF_ADDRS.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.map(|t| t.elapsed() < SELF_TTL).unwrap_or(false) {
            return g.1.clone();
        }
    }
    let mut set = HashSet::new();
    for h in self_hosts() {
        if let Ok(ip) = h.parse::<IpAddr>() {
            set.insert(ip);
            continue;
        }
        for a in lookup(&h, 0).await {
            set.insert(a.ip());
        }
    }
    let mut g = SELF_ADDRS.lock().unwrap_or_else(|e| e.into_inner());
    // Keep the old answer when a refresh comes back empty (resolver hiccup).
    if !set.is_empty() || g.0.is_none() {
        g.1 = set;
    }
    g.0 = Some(Instant::now());
    g.1.clone()
}

/// Unwraps `::ffff:a.b.c.d` so it compares equal to the plain IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

// ------------------------------------------------------------------ the check

/// Syntax-only part: scheme, host present. Used by `check` and by tests.
fn parse(raw: &str) -> Result<(url::Url, String, u16), Refused> {
    let u = url::Url::parse(raw.trim()).map_err(|_| Refused::Malformed)?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(Refused::Scheme);
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(Refused::Malformed);
    }
    let host = match u.host() {
        Some(url::Host::Domain(d)) => d.trim_end_matches('.').to_ascii_lowercase(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(Refused::Malformed),
    };
    let port = u.port_or_known_default().ok_or(Refused::Malformed)?;
    Ok((u, host, port))
}

/// Judges resolved addresses; split out so the rules are testable without DNS.
///
/// 只要有一个地址不合规就拒绝整个 URL，不会挑“好的”那个去连。
fn judge(
    host: &str,
    addrs: &[SocketAddr],
    allowed: &HashSet<String>,
    own_hosts: &HashSet<String>,
    own_addrs: &HashSet<IpAddr>,
) -> Result<(), Refused> {
    if own_hosts.contains(host) {
        return Err(Refused::SelfHost);
    }
    if addrs.is_empty() {
        return Err(Refused::Unresolved);
    }
    if allowed.contains(host) {
        return Ok(());
    }
    for a in addrs {
        let ip = canonical(a.ip());
        if blocked_ip(ip) {
            return Err(Refused::Blocked(ip));
        }
        if own_addrs.contains(&ip) {
            return Err(Refused::SelfHost);
        }
    }
    Ok(())
}

/// Parses `raw`, resolves its host and checks every answer.
///
/// 解析 `raw` 的主机名并检查每个结果；请求必须使用返回的地址，防止二次解析被换掉。
pub async fn check(raw: &str) -> Result<Checked, Refused> {
    let (url, host, port) = parse(raw)?;
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => lookup(&host, port).await,
    };
    judge(
        &host,
        &addrs,
        &allow_hosts(),
        &self_hosts(),
        &self_addrs().await,
    )?;
    Ok(Checked { url, host, addrs })
}

/// A client bound to the checked addresses: no proxy, no redirects, 5 s.
/// Built per send because `resolve` is a whole-client setting.
///
/// 把连接钉在刚检查过的地址上，避免检查与使用之间 DNS 被换掉。
pub fn client_for(c: &Checked) -> reqwest::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(SEND_TIMEOUT);
    if c.host.parse::<IpAddr>().is_err() {
        b = b.resolve_to_addrs(&c.host, &c.addrs);
    }
    b.build()
}

/// Logs a refusal without the URL.
pub fn log_refused(kind: &str, r: &Refused) {
    log::warn!("qrd: notify via {kind} refused: {}", r.reason());
}

#[cfg(test)]
mod tests {
    #[test]
    fn host_of_forms() {
        assert_eq!(
            host_of("Relay.Example.COM.:41117").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            host_of("[2001:db8::1]:41117").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(host_of("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(
            host_of("https://peer.example.net:41120").as_deref(),
            Some("peer.example.net")
        );
        assert_eq!(
            host_of("relay.example.org").as_deref(),
            Some("relay.example.org")
        );
        assert_eq!(host_of("auto"), None);
        assert_eq!(host_of(" "), None);
    }

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn address_classes() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.50.20",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "198.18.0.1",
            "198.19.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.8",
            "192.0.2.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::127.0.0.1",
            "64:ff9b::a00:1",
            "2002:c0a8:101::1",
            "2001:0:4136:e378::1",
            "2001:db8::1",
        ] {
            assert!(blocked_ip(ip(s)), "{s} must be blocked");
        }
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "100.128.0.1",
            "198.20.0.1",
            "223.5.5.5",
            "2606:4700:4700::1111",
            "2400:3200::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!blocked_ip(ip(s)), "{s} must be allowed");
        }
    }

    #[test]
    fn blocked_v6_prefix_edges() {
        let v6 = |s: &str| -> Ipv6Addr { s.parse().unwrap() };
        for s in [
            "2001::1",             // Teredo 2001:0::/32
            "2001:0:ffff:ffff::1", // still Teredo
            "2001:db8:ffff::1",    // documentation
            "2002:a00:1::1",       // 6to4 of 10.0.1.0
            "2002:7f00:1::1",      // 6to4 of 127.0.0.1
            "2002:a9fe:a9fe::1",   // 6to4 of 169.254.169.254
            "2002::1",             // 6to4 of 0.0.0.0
            "fec0::1",             // site-local
            "febf:ffff::1",        // top of fe80::/10
            "100::1",              // discard 100::/64
            "::a00:1",             // IPv4-compatible 10.0.0.1
            "64:ff9b::7f00:1",     // NAT64 of 127.0.0.1
        ] {
            assert!(blocked_v6(v6(s)), "{s} must be blocked");
        }
        for s in [
            "2001:1::1",       // just above Teredo
            "2001:db9::1",     // just above documentation
            "2003::1",         // just above 6to4
            "2002:808:808::1", // 6to4 of 8.8.8.8: judged by the IPv4 inside
            "100:0:0:1::1",    // outside 100::/64
            "fbff::1",         // below fc00::/7
        ] {
            assert!(!blocked_v6(v6(s)), "{s} must be allowed");
        }
        assert!(blocked_v6(v6("ff00::1")), "multicast");
    }

    #[test]
    fn syntax() {
        assert_eq!(parse("ftp://x.example/").unwrap_err(), Refused::Scheme);
        assert_eq!(parse("file:///etc/passwd").unwrap_err(), Refused::Scheme);
        assert_eq!(parse("not a url").unwrap_err(), Refused::Malformed);
        assert_eq!(
            parse("http://u:p@x.example/").unwrap_err(),
            Refused::Malformed
        );
        // Decimal / octal / hex IPv4 forms are normalised by the url crate.
        assert_eq!(parse("http://2130706433/").unwrap().1, "127.0.0.1");
        assert_eq!(parse("http://0177.0.0.1/").unwrap().1, "127.0.0.1");
        assert_eq!(parse("http://0x7f.1/").unwrap().1, "127.0.0.1");
        let (_, h, p) = parse("https://Hook.Example.COM./x").unwrap();
        assert_eq!((h.as_str(), p), ("hook.example.com", 443));
    }

    fn sa(s: &str) -> SocketAddr {
        SocketAddr::new(ip(s), 443)
    }

    #[test]
    fn judging() {
        let none: HashSet<String> = HashSet::new();
        let noip: HashSet<IpAddr> = HashSet::new();
        let own: HashSet<String> = ["home.example".to_owned()].into();
        let own_ip: HashSet<IpAddr> = [ip("9.9.9.9")].into();
        // One private answer among public ones rejects.
        assert!(matches!(
            judge(
                "h.example",
                &[sa("8.8.8.8"), sa("10.0.0.1")],
                &none,
                &none,
                &noip
            ),
            Err(Refused::Blocked(_))
        ));
        assert!(judge("h.example", &[sa("8.8.8.8")], &none, &none, &noip).is_ok());
        assert_eq!(
            judge("h.example", &[], &none, &none, &noip),
            Err(Refused::Unresolved)
        );
        // Our own name and our own public address.
        assert_eq!(
            judge("home.example", &[sa("8.8.8.8")], &none, &own, &noip),
            Err(Refused::SelfHost)
        );
        assert_eq!(
            judge("x.example", &[sa("9.9.9.9")], &none, &none, &own_ip),
            Err(Refused::SelfHost)
        );
        assert_eq!(
            judge("x.example", &[sa("::ffff:9.9.9.9")], &none, &none, &own_ip),
            Err(Refused::SelfHost)
        );
        // Allow-list exempts address rules but not the self-host rule.
        let allow: HashSet<String> =
            ["lan-hook.local".to_owned(), "home.example".to_owned()].into();
        assert!(judge("lan-hook.local", &[sa("192.168.1.5")], &allow, &none, &noip).is_ok());
        assert_eq!(
            judge("home.example", &[sa("8.8.8.8")], &allow, &own, &noip),
            Err(Refused::SelfHost)
        );
    }

    #[test]
    fn relay_hosts_are_self() {
        assert_eq!(
            host_list(" a.example, B.example. c"),
            ["a.example", "b.example", "c"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        );
    }

    #[hbb_common::tokio::test]
    async fn literal_private_ip_rejected_without_dns() {
        assert!(matches!(
            check("http://127.0.0.1:41114/api/health").await,
            Err(Refused::Blocked(_))
        ));
        assert!(matches!(
            check("http://[::1]/").await,
            Err(Refused::Blocked(_))
        ));
        assert!(matches!(
            check("http://2130706433/").await,
            Err(Refused::Blocked(_))
        ));
        assert!(matches!(
            check("http://localhost/").await,
            Err(Refused::Blocked(_)) | Err(Refused::Unresolved)
        ));
    }
}
