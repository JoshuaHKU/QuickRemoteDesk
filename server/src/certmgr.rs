//! Certificates on the console (doc 34 §4, §5): what the server holds, how
//! long each has left, the expiry alarms, and (phase 3) renewal of the API
//! certificate through a CSR signed by the private CA on the release Mac.
//!
//! Three certificates are watched:
//! * `api` -- the CA-issued certificate of the HTTPS API (41120), the one
//!   clients that connect by name verify;
//! * `pinned` -- the key-bound certificate (`tls_pinned`), renewed by the
//!   server itself;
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

/// Which certificate a row is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Api,
    Pinned,
    Ca,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Api => "api",
            Kind::Pinned => "pinned",
            Kind::Ca => "ca",
        }
    }
    /// Days left at which the console turns yellow / red (doc 34 §4.2).
    pub fn bands(&self) -> (i64, i64) {
        match self {
            Kind::Api => (30, 7),
            Kind::Pinned => (20, 7),
            Kind::Ca => (365, 30),
        }
    }
    /// Days left at which alarm 2001 is raised, once each per certificate.
    pub fn alarm_days(&self) -> &'static [i64] {
        match self {
            Kind::Api => &[30, 14, 7, 3, 1, 0],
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

/// The three certificates with their state, as the console shows them.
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
    for r in inventory(cert, key) {
        let kind = match r["cert"].as_str() {
            Some("api") => Kind::Api,
            Some("pinned") => Kind::Pinned,
            Some("ca") => Kind::Ca,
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
}
