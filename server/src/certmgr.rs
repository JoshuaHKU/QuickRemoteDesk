//! Certificates on the console (doc 34 §4, §5): what the server holds, how
//! long each has left, the expiry alarms, and (phase 3) renewal of the API
//! certificate through a CSR signed by the private CA on the release Mac.
//!
//! These certificates are watched:
//! * `api` -- the CA-issued certificate of the HTTPS API (41120), the one
//!   clients that connect by name verify;
//! * `pinned` -- the key-bound certificate (`tls_pinned`), renewed by the
//!   server itself;
//! * `web` -- the browser entrance's own certificate, only while `QRD_WEB=Y`;
//! * `ca` -- the private CA root at the end of the API chain (compiled into
//!   internal clients as `QRD_API_CA`; never replaced here).
//!
//! 管理台的证书页：服务器持有哪些证书、各剩多少天、到期告警，以及 API 证书的
//! 续期入口。私有 CA 根证书已编进内部客户端，这里只监视、从不更换。

use hbb_common::log;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// One parsed certificate.
#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    /// SHA-256 of the DER, colon-separated upper-case hex.
    pub fp: String,
    pub self_signed: bool,
    pub is_ca: bool,
}

/// Colon-separated SHA-256 of `der`.
pub fn fingerprint(der: &[u8]) -> String {
    sodiumoxide::crypto::hash::sha256::hash(der)
        .0
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn cn(name: &x509_parser::x509::X509Name) -> String {
    name.iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(|s| s.to_owned())
        .unwrap_or_else(|| name.to_string())
}

/// Parses one DER certificate.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push(d.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    let ip = match b.len() {
                        4 => <[u8; 4]>::try_from(*b)
                            .ok()
                            .map(|a| std::net::IpAddr::from(a).to_string()),
                        16 => <[u8; 16]>::try_from(*b)
                            .ok()
                            .map(|a| std::net::IpAddr::from(a).to_string()),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        names.push(ip);
                    }
                }
                _ => {}
            }
        }
    }
    let is_ca = c
        .basic_constraints()
        .ok()
        .flatten()
        .map(|b| b.value.ca)
        .unwrap_or(false);
    Some(CertInfo {
        subject: cn(c.subject()),
        issuer: cn(c.issuer()),
        names,
        not_before: c.validity().not_before.timestamp(),
        not_after: c.validity().not_after.timestamp(),
        fp: fingerprint(der),
        self_signed: c.subject().as_raw() == c.issuer().as_raw(),
        is_ca,
    })
}

/// The two listeners with a CA-issued certificate of their own (doc 63 §3.6).
/// Each has its own files, reload signal, load record, accepted CAs and
/// self-check port, so nothing done for one reaches the other.
///
/// 各有一张 CA 签发证书的两个监听端口：文件、重载信号、加载记录、认可的 CA 和自检端口全部分开，
/// 对一个做的事不会影响另一个。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The HTTPS API (41120).
    Api,
    /// The browser entrance (`QRD_WEB_PORT`).
    Web,
}

impl Slot {
    pub fn as_str(self) -> &'static str {
        match self {
            Slot::Api => "api",
            Slot::Web => "web",
        }
    }

    /// The directory this server manages the pair in.
    pub fn dir(self) -> PathBuf {
        match self {
            Slot::Api => managed_dir(),
            Slot::Web => web_dir(),
        }
    }

    /// The pair in use.
    pub fn paths(self) -> (PathBuf, PathBuf) {
        match self {
            Slot::Api => crate::listener::tls_paths(),
            Slot::Web => crate::listener::web_tls_paths(),
        }
    }

    /// The paths are fixed by the service file: nothing is published here.
    ///
    /// 证书路径由服务文件指定，这里不发布任何证书。
    pub fn locked(self) -> bool {
        match self {
            Slot::Api => api_source(&self.paths().0) == "env",
            Slot::Web => web_env_locked(),
        }
    }
}

/// `QRD_WEB_TLS_DIR`, else `<data>/tls-web`.
fn web_dir() -> PathBuf {
    if let Some(d) = crate::common::get_arg_opt("QRD_WEB_TLS_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("tls-web")
}

/// Whether the service file names the entrance's certificate itself.
///
/// 网页入口的证书是否由服务文件直接指定。
pub(crate) fn web_env_locked() -> bool {
    crate::common::get_arg_opt("QRD_WEB_TLS_CERT").is_some()
        || crate::common::get_arg_opt("QRD_WEB_TLS_KEY").is_some()
}

/// `p` with every link in it followed, as far as it exists; the rest is kept as
/// it is written.
///
/// 把 `p` 中存在的部分逐级解开符号链接；不存在的部分保持原样。
fn settled(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    for c in p.components() {
        match c {
            Component::CurDir => continue,
            // `out` has no links left, so its parent is the real one.
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
        if let Ok(real) = out.canonicalize() {
            out = real;
        }
    }
    out
}

/// Whether what is written for the entrance's certificate would land among the
/// API's files: the same directory, or one inside the other, links followed.
/// `Some` says which. Publishing there would put the entrance's certificate in
/// the place of the API's, and no client could connect any more. Looked at when
/// the entrance starts and again before every renewal, since a link can change.
///
/// 网页证书的文件会不会落进账号接口的目录：同一个目录，或一个在另一个里面（先解开符号链接）。
/// 真写进去就会顶掉账号接口的证书，所有客户端都连不上。启动时和每次续签前都要查，因为链接可能
/// 会变。
pub(crate) fn web_dir_conflict() -> Option<String> {
    let web = settled(&Slot::Web.dir());
    let api = settled(&Slot::Api.dir());
    let (cert, key) = Slot::Api.paths();
    let inside = [settled(&cert), settled(&key)]
        .iter()
        .any(|p| p.starts_with(&web));
    (web.starts_with(&api) || api.starts_with(&web) || inside)
        .then(|| format!("{} / {}", web.display(), api.display()))
}

/// The part of a host name one owner registers: the last two labels, three
/// under endings such as `co.uk`. An approximation (no public suffix list). It
/// refuses too much under an ending it does not know (`a.example.gen.in` and
/// `b.other.gen.in` count as one owner's), and it cannot know that two different
/// domains belong to the same person: choosing an unrelated one is up to the admin.
///
/// 一个所有者注册的那段域名：最后两段，`co.uk` 这类后缀取三段。只是近似（没有公共后缀表）：遇到不认
/// 识的后缀会拒绝过多（`a.example.gen.in` 与 `b.other.gen.in` 算同一所有者），也看不出两个不同的域
/// 名属于同一个人；选一个不相关的域名要靠管理员。
fn base_domain(name: &str) -> String {
    let l: Vec<&str> = name.trim_start_matches("*.").split('.').collect();
    let second = l.len().checked_sub(2).and_then(|i| l.get(i)).copied();
    let short = l.last().is_some_and(|t| t.len() == 2)
        && matches!(
            second,
            Some("co" | "com" | "net" | "org" | "gov" | "edu" | "ac")
        );
    let n = if short { 3 } else { 2 };
    l[l.len().saturating_sub(n)..].join(".")
}

/// Whether a certificate for `name` (one `*.` allowed) is good for `host`. A
/// wildcard stands for exactly one label: `*.example.com` is good for `x.example.com`, not
/// for `example.com` or `y.x.example.com`.
///
/// 名称为 `name` 的证书能不能用于 `host`。通配符只顶一级：`*.example.com` 能用于 `x.example.com`，
/// 不能用于 `example.com` 和 `y.x.example.com`。
pub(crate) fn covers(name: &str, host: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(base) => host
            .split_once('.')
            .is_some_and(|(l, rest)| !l.is_empty() && rest.eq_ignore_ascii_case(base)),
        None => name.eq_ignore_ascii_case(host),
    }
}

/// Why `name` may not be in the certificate of the entrance at `host`, `hosts`
/// being the names this deployment is reached by otherwise: a code and what to
/// say. Public certificates are listed in public logs for ever. `host` itself may
/// be seen there (decided 2026-12-22, doc 63 §3.12), as may a wildcard that
/// covers it; no other host may. A wildcard gives one away if it is directly
/// below it, unless that is the bare domain, which `host` shows anyway.
///
/// 为什么 `name` 不能写进 `host` 这个网页入口的证书；`hosts` 是本部署其他在用的主机名。公共证书会
/// 永久留在公开日志里：`host` 本身和能盖住它的通配符可以公开（2026-12-22 定，设计 63 §3.12），
/// 别的主机名不行。通配符的上一级正好是在用的主机名时也会透露它；上一级就是域名本身时不算，
/// 因为 `host` 已经带出了它。
fn gives_away(name: &str, host: &str, hosts: &[String]) -> Option<(&'static str, String)> {
    if !covers(name, host) {
        return related(name, hosts).map(|h| ("web_host_related", format!("{name} ~ {h}")));
    }
    let base = name.strip_prefix("*.")?;
    if base == base_domain(base) {
        return None;
    }
    hosts
        .iter()
        .find(|h| h.trim_end_matches('.').eq_ignore_ascii_case(base))
        .map(|h| ("web_wildcard_shows_host", format!("{name} ~ {h}")))
}

/// [`gives_away`] for the names of a certificate that is about to be served at
/// `host`, against the API's certificate; one that cannot be read has no say here.
///
/// 对即将用在 `host` 上的证书的所有名字做 [`gives_away`] 检查，与账号接口的证书比较；那张证书读不出
/// 来时在这里不作数。
pub fn gives_api_away(names: &[String], host: &str) -> Option<String> {
    let api = api_cert_names().unwrap_or_default();
    let mut found = names.iter().filter_map(|n| gives_away(n, host, &api));
    found.next().map(|(code, what)| format!("{code} {what}"))
}

/// The first of `hosts` with the same owner as `name`, as far as [`base_domain`] tells.
///
/// `hosts` 中第一个与 `name` 同属一个所有者的，以 [`base_domain`] 能判断的为准。
fn related<'a>(name: &str, hosts: &'a [String]) -> Option<&'a String> {
    let of = |n: &str| base_domain(&n.trim_end_matches('.').to_ascii_lowercase());
    let base = of(name);
    hosts
        .iter()
        .filter(|h| h.parse::<std::net::IpAddr>().is_err() && h.contains('.'))
        .find(|h| of(h) == base)
}

/// The names in the API's certificate; none when no certificate is set up. `Err`
/// when there is one that cannot be read.
///
/// 账号接口证书里的名字；没有设置证书时为空。有证书却读不出来时返回 `Err`。
fn api_cert_names() -> Result<Vec<String>, String> {
    let (cert, _) = Slot::Api.paths();
    let set_up = api_source(&cert) == "env"
        || !matches!(std::fs::symlink_metadata(&cert),
                     Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    if !set_up {
        return Ok(Vec::new());
    }
    let chain = load_chain(&cert)?;
    let leaf = chain.first().and_then(|d| parse(d));
    let leaf = leaf.ok_or_else(|| format!("{}: unreadable", cert.display()))?;
    let mut names = leaf.names;
    names.push(leaf.subject);
    Ok(names)
}

/// The hosts of the relays (`-r` and the console's list) and backup ID servers.
///
/// 各中继（`-r` 和管理台名单）与备用 ID 服务器的主机名。
async fn listed_hosts(
    db: &crate::database::Database,
) -> Result<Vec<String>, (&'static str, String)> {
    let relays = crate::relays::load(db).await;
    let ids = crate::cluster::idsrv::list(db).await;
    let (Ok(relays), Ok(ids)) = (relays, ids) else {
        return Err(("db", String::new()));
    };
    let entries = crate::relays::entries();
    let addrs = entries
        .iter()
        .flat_map(|e| std::iter::once(&e.relay.addr).chain(&e.addr))
        .chain(relays.iter().map(|r| &r.addr))
        .chain(ids.iter().map(|s| &s.addr));
    let mut hosts: Vec<String> = addrs
        .filter_map(|a| crate::rendezvous_server::WebMatch::endpoint(a))
        .map(|(host, _)| host)
        .collect();
    hosts.extend(
        ids.iter()
            .filter_map(|s| s.api_base().parse::<axum::http::Uri>().ok())
            .filter_map(|u| u.host().map(str::to_owned)),
    );
    Ok(hosts)
}

/// Whether a public certificate for the entrance at `host` may be ordered with
/// `names`. Once issued it is listed publicly for ever, so nothing but `host` and
/// wildcards that cover it may be among them, and those must not show a host of
/// the API's certificate, a relay or a backup ID server ([`gives_away`]). What
/// cannot be looked at counts as a no.
///
/// 能不能用 `names` 为 `host` 这个网页入口申请公共证书。证书一签发就永久公开，所以名单里只能有
/// `host` 和能盖住它的通配符，而且不能透露账号接口的证书、中继名单（含 `-r`）、备用 ID 服务器里的
/// 主机名（见 [`gives_away`]）。查不到就当作不行。
pub(crate) async fn web_names_free(
    db: &crate::database::Database,
    names: &[String],
    host: &str,
) -> Result<(), (&'static str, String)> {
    let mut hosts = api_cert_names().map_err(|e| ("web_api_cert_unreadable", e))?;
    hosts.extend(listed_hosts(db).await?);
    if let Some(why) = names.iter().find_map(|n| gives_away(n, host, &hosts)) {
        return Err(why);
    }
    match names.iter().find(|n| !covers(n, host)) {
        Some(n) => Err(("web_host_related", n.clone())),
        None => Ok(()),
    }
}

/// Whether the entrance may use `host` (`QRD_WEB_HOST`). It needs one of its
/// own: cookies are kept per host, whatever the port, and a name shared with the
/// API, a relay or a backup server would lead from one to the other.
///
/// 网页入口能不能用 `host`。它必须有自己的主机名：Cookie 按主机名区分，不分端口；与账号接口、中继
/// 或备用服务器同名，还会让人从一个找到另一个。
pub(crate) async fn web_host_free(
    db: &crate::database::Database,
    host: &str,
) -> Result<(), (&'static str, String)> {
    // An API certificate that cannot be read keeps orders back, not the entrance.
    let mut hosts = api_cert_names().unwrap_or_default();
    hosts.extend(listed_hosts(db).await?);
    let same = |h: &String| h.trim_end_matches('.').eq_ignore_ascii_case(host);
    match hosts.iter().any(same) {
        true => Err(("web_host_taken", host.to_owned())),
        false => Ok(()),
    }
}

/// Which certificate a row is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Api,
    /// The browser entrance's own (only while it is on).
    Web,
    Pinned,
    Ca,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Api => "api",
            Kind::Web => "web",
            Kind::Pinned => "pinned",
            Kind::Ca => "ca",
        }
    }
    /// Days left at which the console turns yellow / red (doc 34 §4.2).
    pub fn bands(&self) -> (i64, i64) {
        match self {
            Kind::Api => (30, 7),
            // Renewed with a third of its life left, 15-30 days before the end.
            Kind::Web => (14, 3),
            Kind::Pinned => (20, 7),
            Kind::Ca => (365, 30),
        }
    }
    /// Days left at which alarm 2001 is raised, once each per certificate.
    pub fn alarm_days(&self) -> &'static [i64] {
        match self {
            Kind::Api => &[30, 14, 7, 3, 1, 0],
            Kind::Web => &[14, 7, 3, 1, 0],
            Kind::Pinned => &[20, 7, 1],
            Kind::Ca => &[365, 180, 90, 30],
        }
    }
}

/// "ok", "warn" or "bad" for `days` left.
pub fn level(kind: Kind, days: i64) -> &'static str {
    let (warn, bad) = kind.bands();
    if days <= bad {
        "bad"
    } else if days <= warn {
        "warn"
    } else {
        "ok"
    }
}

/// The alarm threshold `days` has crossed: the smallest listed value that
/// is still >= days. `None` above every threshold.
pub fn alarm_threshold(kind: Kind, days: i64) -> Option<i64> {
    kind.alarm_days()
        .iter()
        .copied()
        .filter(|t| days <= *t)
        .min()
}

/// Whether a third of a certificate's life or less is left at `now`.
pub(crate) fn third_left(not_before: i64, not_after: i64, now: i64) -> bool {
    not_after - now <= (not_after - not_before) / 3
}

fn days_left(not_after: i64) -> i64 {
    let s = not_after - chrono::Utc::now().timestamp();
    if s < 0 {
        // Expired: count whole days past, rounding toward more negative.
        -((-s + 86399) / 86400)
    } else {
        s / 86400
    }
}

fn row(
    kind: Kind,
    info: Option<&CertInfo>,
    path: &Path,
    source: &str,
    err: Option<String>,
) -> Value {
    match info {
        Some(c) => {
            let d = days_left(c.not_after);
            json!({
                "cert": kind.as_str(),
                "present": true,
                "subject": c.subject,
                "issuer": c.issuer,
                "names": c.names,
                "not_before": iso(c.not_before),
                "not_after": iso(c.not_after),
                "days_left": d,
                "level": level(kind, d),
                "fp": c.fp,
                "self_signed": c.self_signed,
                "path": path.display().to_string(),
                "source": source,
            })
        }
        None => json!({
            "cert": kind.as_str(),
            "present": false,
            "level": "none",
            "path": path.display().to_string(),
            "source": source,
            "error": err,
        }),
    }
}

fn iso(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// DER certificates of a PEM chain file.
pub fn load_chain(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    crate::listener::load_certs(path)
}

/// Where the API certificate pair comes from (doc 34 §5.3), and how the
/// console may treat it: "env" (QRD_TLS_CERT / QRD_TLS_KEY set: locked),
/// "managed" (data/tls/live, written by the console) or "install"
/// (/home/QRDServer/tls, written by install.sh).
pub fn api_source(cert: &Path) -> &'static str {
    if crate::common::get_arg_opt("QRD_TLS_CERT").is_some()
        || crate::common::get_arg_opt("QRD_TLS_KEY").is_some()
    {
        "env"
    } else if cert.starts_with(managed_dir()) {
        "managed"
    } else {
        "install"
    }
}

/// The console's own TLS directory: `QRD_TLS_DIR`, else `<data>/tls`
/// (`data` is the working directory of the service).
pub fn managed_dir() -> PathBuf {
    if let Some(d) = crate::common::get_arg_opt("QRD_TLS_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("tls")
}

/// The certificates with their state, as the console shows them.
pub fn inventory(cert: &Path, _key: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    let src = api_source(cert);
    let (api, ca) = match load_chain(cert) {
        Ok(chain) => {
            let leaf = chain.first().and_then(|d| parse(d));
            let ca = chain
                .iter()
                .skip(1)
                .filter_map(|d| parse(d))
                .find(|c| c.self_signed && c.is_ca)
                .or_else(|| ca_file_cert());
            (row(Kind::Api, leaf.as_ref(), cert, src, None), ca)
        }
        Err(e) => (row(Kind::Api, None, cert, src, Some(e)), ca_file_cert()),
    };
    out.push(api);
    let pdir = crate::tls_pinned::dir();
    let ppath = pdir.join(crate::tls_pinned::CERT_FILE);
    let pinned = std::fs::read(&ppath)
        .ok()
        .and_then(|pem| first_der(&pem))
        .and_then(|d| parse(&d));
    if crate::tls_pinned::enabled() {
        out.push(row(Kind::Pinned, pinned.as_ref(), &ppath, "auto", None));
    }
    if let Some(c) = ca {
        out.push(row(Kind::Ca, Some(&c), cert, "chain", None));
    }
    if crate::switches::web() {
        let (c, _) = Slot::Web.paths();
        let src = if Slot::Web.locked() { "env" } else { "managed" };
        let (leaf, err) = match load_chain(&c) {
            Ok(chain) => (chain.first().and_then(|d| parse(d)), None),
            Err(e) => (None, Some(e)),
        };
        out.push(row(Kind::Web, leaf.as_ref(), &c, src, err));
    }
    out
}

/// The CA named by `QRD_CLUSTER_CA`, when the API chain does not carry it.
fn ca_file_cert() -> Option<CertInfo> {
    let p = crate::common::get_arg_opt("QRD_CLUSTER_CA")?;
    let chain = load_chain(Path::new(&p)).ok()?;
    chain
        .iter()
        .filter_map(|d| parse(d))
        .find(|c| c.self_signed && c.is_ca)
}

/// The first certificate of a PEM text.
pub fn first_der(pem: &[u8]) -> Option<Vec<u8>> {
    let mut rd = std::io::BufReader::new(pem);
    rustls_pemfile::certs(&mut rd).ok()?.into_iter().next()
}

/// The worst level over the inventory ("ok" when nothing is present).
pub fn worst_level(rows: &[Value]) -> &'static str {
    let mut w = "ok";
    for r in rows {
        match r["level"].as_str() {
            Some("bad") => return "bad",
            Some("warn") => w = "warn",
            _ => {}
        }
    }
    w
}

/// Daily check (doc 34 §4.2): alarm 2001 once per certificate and
/// threshold, and the API certificate's days for the client caps.
pub async fn daily_check(state: &crate::qrd::QrdState, cert: &Path, key: &Path) {
    check_rows(state, inventory(cert, key)).await
}

/// [`daily_check`] of the browser entrance's certificate alone, for a server
/// without the HTTPS API (`QRD_TLS_PORT=0`).
///
/// 只对网页入口的证书做 [`daily_check`]，供没有 HTTPS 接口的服务端使用（`QRD_TLS_PORT=0`）。
pub(crate) async fn daily_check_web(state: &crate::qrd::QrdState) {
    let (cert, key) = Slot::Api.paths();
    let mut rows = inventory(&cert, &key);
    rows.retain(|r| r["cert"] == Kind::Web.as_str());
    check_rows(state, rows).await
}

async fn check_rows(state: &crate::qrd::QrdState, rows: Vec<Value>) {
    for r in rows {
        let kind = match r["cert"].as_str() {
            Some("api") => Kind::Api,
            Some("pinned") => Kind::Pinned,
            Some("ca") => Kind::Ca,
            Some("web") => Kind::Web,
            _ => continue,
        };
        let Some(days) = r["days_left"].as_i64() else {
            continue;
        };
        if kind == Kind::Api {
            crate::qrd::CERT_DAYS_LEFT.store(days, std::sync::atomic::Ordering::Relaxed);
        }
        match alarm_threshold(kind, days) {
            Some(t) => {
                log::error!(
                    "{} certificate expires in {days} days ({})",
                    kind.as_str(),
                    r["not_after"].as_str().unwrap_or("")
                );
                crate::qrd::record_cert_expiring(
                    state,
                    kind.as_str(),
                    days,
                    t,
                    r["fp"].as_str().unwrap_or(""),
                    r["not_after"].as_str().unwrap_or(""),
                )
                .await;
            }
            None => log::info!("{} certificate valid for {days} more days", kind.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_third_of_the_life_left() {
        let day = 86400;
        for life in [90 * day, 45 * day, 6 * day] {
            let left = |n: i64| third_left(0, life, life - n);
            assert!(!left(life) && !left(life / 3 + 1));
            assert!(left(life / 3), "exactly a third");
            assert!(left(1) && left(0));
            assert!(left(-day), "expired");
        }
    }

    #[test]
    fn a_wildcard_covers_one_level() {
        assert!(
            covers("*.example.com", "x.example.com") && covers("*.EXAMPLE.com", "X.example.COM")
        );
        for host in [
            "example.com",
            "y.x.example.com",
            ".example.com",
            "x.example.net",
            "notexample.com",
            "com",
        ] {
            assert!(!covers("*.example.com", host), "{host}");
        }
        assert!(
            covers("x.example.com", "x.example.com") && !covers("x.example.com", "y.x.example.com")
        );
    }

    #[test]
    fn what_a_public_log_may_show() {
        let hosts = ["rd.example.com", "relay.in.example.com", "203.0.113.4"].map(str::to_owned);
        let why = |n: &str, host: &str| gives_away(n, host, &hosts).map(|(code, _)| code);
        // The entrance's own host, and a wildcard over it.
        for n in ["control.example.com", "*.example.com"] {
            assert_eq!(why(n, "control.example.com"), None, "{n}");
        }
        assert_eq!(why("*.x.example.com", "y.x.example.com"), None);
        for n in [
            "example.com",
            "rd.example.com",
            "x.in.example.com",
            "*.rd.example.com",
        ] {
            assert_eq!(
                why(n, "control.example.com"),
                Some("web_host_related"),
                "{n}"
            );
        }
        let shown = why("*.rd.example.com", "control.rd.example.com");
        assert_eq!(shown, Some("web_wildcard_shows_host"));
        // The bare domain is in the host's name anyway, even when the API is there.
        let bare = ["example.com".to_owned()];
        assert_eq!(
            gives_away("*.example.com", "control.example.com", &bare),
            None
        );
    }

    #[test]
    fn owners_of_names() {
        let hosts = ["198.51.100.7", "localhost", "RD.example.com."].map(str::to_owned);
        let hit = |n: &str| related(n, &hosts).is_some();
        assert!(hit("control.example.com") && hit("Example.COM."));
        assert!(!hit("control.example.net"));
        assert!(!hit("control.example.co.uk"));
        assert!(!hit("7"), "an address is nobody's domain");
    }

    #[test]
    fn levels_and_thresholds() {
        assert_eq!(level(Kind::Api, 31), "ok");
        assert_eq!(level(Kind::Api, 30), "warn");
        assert_eq!(level(Kind::Api, 7), "bad");
        assert_eq!(level(Kind::Api, -3), "bad");
        assert_eq!(level(Kind::Ca, 400), "ok");
        assert_eq!(level(Kind::Ca, 200), "warn");
        assert_eq!(alarm_threshold(Kind::Api, 45), None);
        assert_eq!(alarm_threshold(Kind::Api, 30), Some(30));
        assert_eq!(alarm_threshold(Kind::Api, 20), Some(30));
        assert_eq!(alarm_threshold(Kind::Api, 10), Some(14));
        assert_eq!(alarm_threshold(Kind::Api, 2), Some(3));
        assert_eq!(alarm_threshold(Kind::Api, -5), Some(0));
        assert_eq!(alarm_threshold(Kind::Pinned, 15), Some(20));
        assert_eq!(alarm_threshold(Kind::Ca, 100), Some(180));
    }

    #[test]
    fn parses_a_generated_certificate() {
        let mut p = rcgen::CertificateParams::new(vec!["rd.example.com".to_owned()]).unwrap();
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "rd.example.com");
        let kp = rcgen::KeyPair::generate().unwrap();
        let c = p.self_signed(&kp).unwrap();
        let info = parse(c.der()).unwrap();
        assert_eq!(info.subject, "rd.example.com");
        assert_eq!(info.names, vec!["rd.example.com".to_owned()]);
        assert!(info.self_signed);
        assert!(info.not_after > info.not_before);
        assert_eq!(info.fp.len(), 32 * 3 - 1);
        assert_eq!(
            worst_level(&[json!({"level": "ok"}), json!({"level": "warn"})]),
            "warn"
        );
    }

    #[test]
    fn base_domains() {
        assert_eq!(base_domain("a.b.example.com"), "example.com");
        assert_eq!(base_domain("*.example.com"), "example.com");
        assert_eq!(base_domain("example.com"), "example.com");
        assert_eq!(base_domain("a.example.co.uk"), "example.co.uk");
        assert_eq!(base_domain("localhost"), "localhost");
    }
}
