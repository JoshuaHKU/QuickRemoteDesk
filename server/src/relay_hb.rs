//! QRDesk b45 (doc 17 §2.1): a relay reports to its main server.
//!
//! QRDeskRelay calls [`spawn`] when its service file sets
//! `QRD_RELAY_REGISTER=https://<main server>:41120` and
//! `QRD_RELAY_TOKEN=<token from the console's relay page>`, optionally with
//! `QRD_RELAY_CA=<path of the private CA's certificate>`. Every
//! `interval` (30 s, or what the server answers) it posts version, port,
//! UDP state, live sessions, current Mbit/s and its own stable global IPv6
//! and public IPv4 addresses to `/api/qrd/relay/hb`. A relay whose console
//! address is `auto` is handed out at the address this reports.
//!
//! b50: `QRD_RELAY_REGISTER` may list several servers, comma-separated
//! (the main server and a backup ID server, doc 17 §3): relay presence is
//! not mirrored between them, so an `auto` relay must report to each server
//! that hands it out. Same token (the relay table is mirrored), CA and key
//! for all; one heartbeat loop per server ([`configs_from`]).
//!
//! 中继一侧的报到：定时把版本、端口、会话数、带宽和自己的公网地址报给主服务器，
//! 用管理台发的令牌证明身份。可以同时向主、备两台服务器报到，因为在线状态不在
//! 两台之间同步。

use hbb_common::{log, tokio};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Live sessions and current Mbit/s of the relay.
pub type StatsFn = Arc<dyn Fn() -> (u32, f64) + Send + Sync>;

/// Where and how to report.
#[derive(Clone, Debug)]
pub struct Config {
    /// `https://host:port`, no path.
    pub server: String,
    pub token: String,
    /// PEM of the CA to trust in addition to the system roots.
    pub ca_pem: Option<Vec<u8>>,
    /// b47 (doc 22): the main server's public key (`QRD_RELAY_SERVER_KEY`,
    /// the clients' Key). With it, the main server's key-bound certificate
    /// is accepted too, so `QRD_RELAY_REGISTER` may name an IP address.
    pub server_key: Option<Vec<u8>>,
    pub port: u16,
    pub udp: bool,
    pub version: String,
}

/// [`config_from`] for each server in a comma-separated
/// `QRD_RELAY_REGISTER` (b50); empty: not configured. Any bad entry fails
/// the whole list, as a single bad one did.
pub fn configs_from(
    get: impl Fn(&str) -> String,
    port: u16,
    udp: bool,
    version: &str,
) -> Result<Vec<Config>, String> {
    let all = get("QRD_RELAY_REGISTER");
    let mut out: Vec<Config> = Vec::new();
    for one in all.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let one = one.to_owned();
        let c = config_from(
            |k| {
                if k == "QRD_RELAY_REGISTER" {
                    one.clone()
                } else {
                    get(k)
                }
            },
            port,
            udp,
            version,
        )?;
        if let Some(c) = c {
            if !out.iter().any(|o| o.server == c.server) {
                out.push(c);
            }
        }
    }
    Ok(out)
}

/// Reads `QRD_RELAY_REGISTER` / `QRD_RELAY_TOKEN` / `QRD_RELAY_CA` through
/// `get`. `Ok(None)`: not configured.
pub fn config_from(
    get: impl Fn(&str) -> String,
    port: u16,
    udp: bool,
    version: &str,
) -> Result<Option<Config>, String> {
    let server = get("QRD_RELAY_REGISTER")
        .trim()
        .trim_end_matches('/')
        .to_owned();
    if server.is_empty() {
        return Ok(None);
    }
    let u = url::Url::parse(&server).map_err(|e| format!("QRD_RELAY_REGISTER: {e}"))?;
    if u.scheme() != "https" || u.host_str().is_none() || u.path() != "/" {
        return Err("QRD_RELAY_REGISTER must be https://host:port".to_owned());
    }
    let token = get("QRD_RELAY_TOKEN").trim().to_owned();
    if token.is_empty() {
        return Err("QRD_RELAY_REGISTER is set but QRD_RELAY_TOKEN is not".to_owned());
    }
    let ca = get("QRD_RELAY_CA").trim().to_owned();
    let ca_pem = if ca.is_empty() {
        None
    } else {
        Some(std::fs::read(&ca).map_err(|e| format!("QRD_RELAY_CA {ca}: {e}"))?)
    };
    let sk = get("QRD_RELAY_SERVER_KEY").trim().to_owned();
    let server_key = if sk.is_empty() {
        None
    } else {
        match base64::decode(&sk) {
            Ok(k) if k.len() == 32 => Some(k),
            _ => return Err("QRD_RELAY_SERVER_KEY must be the server's public key (base64, as in the clients' Key)".to_owned()),
        }
    };
    Ok(Some(Config {
        server,
        token,
        ca_pem,
        server_key,
        port,
        udp,
        version: version.to_owned(),
    }))
}

/// This host's addresses worth reporting: stable global IPv6 (ranked as for
/// DDNS) and public IPv4.
pub fn own_addrs() -> (Vec<IpAddr>, Vec<IpAddr>) {
    use crate::ddns::addr;
    let v6: Vec<IpAddr> = addr::candidates(&addr::list_v6(), "")
        .into_iter()
        .map(|a| IpAddr::V6(a.ip))
        .take(8)
        .collect();
    let v4: Vec<IpAddr> = addr::list_v4()
        .into_iter()
        .map(|(_, ip)| ip)
        .filter(|ip| addr::v4_public(*ip))
        .map(IpAddr::V4)
        .take(8)
        .collect();
    (v6, v4)
}

/// Every certificate of a PEM file, one PEM each: `QRD_RELAY_CA` may be a
/// chain such as the relay host's own `fullchain.pem`, which ends with the
/// private CA.
pub fn pem_certs(pem: &[u8]) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(i) = rest.find(BEGIN) {
        let Some(j) = rest[i..].find(END) else { break };
        out.push(rest.as_bytes()[i..i + j + END.len()].to_vec());
        rest = &rest[i + j + END.len()..];
    }
    out
}

/// The heartbeat body.
pub fn body(cfg: &Config, sessions: u32, mbps: f64, v6: &[IpAddr], v4: &[IpAddr]) -> Value {
    json!({
        "version": cfg.version,
        "port": cfg.port,
        "udp": cfg.udp,
        "sessions": sessions,
        "mbps": (mbps * 100.0).round() / 100.0,
        "v6": v6.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
        "v4": v4.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
    })
}

/// HTTPS client for heartbeats to the main server: pinned to the server key
/// when `QRD_RELAY_SERVER_KEY` is set, else trusting `QRD_RELAY_CA` (if
/// given) on top of the system roots.
///
/// 报到用的 HTTPS 客户端：设了 `QRD_RELAY_SERVER_KEY` 就绑定服务器密钥，否则信任 `QRD_RELAY_CA`
/// （若有）加系统根证书。
fn client(cfg: &Config) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .no_proxy();
    if let Some(pk) = &cfg.server_key {
        return pinned::client(b, cfg.ca_pem.as_deref(), pk, true);
    }
    if let Some(pem) = &cfg.ca_pem {
        let certs = pem_certs(pem);
        if certs.is_empty() {
            return Err("QRD_RELAY_CA: no certificate in the file".to_owned());
        }
        for one in certs {
            let c =
                reqwest::Certificate::from_pem(&one).map_err(|e| format!("QRD_RELAY_CA: {e}"))?;
            b = b.add_root_certificate(c);
        }
    }
    b.build().map_err(|e| e.to_string())
}

/// b47 (doc 22): a reqwest client that accepts the usual chain (system roots
/// plus `QRD_RELAY_CA`) or, failing that, the main server's key-bound
/// certificate. reqwest here is the rustls 0.21 build on Linux, which is the
/// only platform the relay is deployed on.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) mod pinned {
    use rustls021 as rustls;
    use std::sync::Arc;
    use std::time::Duration;

    /// Accepts the usual chain, else a certificate bound to the server key `pk`.
    ///
    /// 先按常规证书链校验，不过再看证书是否由服务器密钥 `pk` 绑定。
    struct Verifier {
        webpki: rustls::client::WebPkiVerifier,
        pk: Vec<u8>,
    }

    impl rustls::client::ServerCertVerifier for Verifier {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::Certificate,
            intermediates: &[rustls::Certificate],
            server_name: &rustls::ServerName,
            scts: &mut dyn Iterator<Item = &[u8]>,
            ocsp: &[u8],
            now: std::time::SystemTime,
        ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
            match self.webpki.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                scts,
                ocsp,
                now,
            ) {
                Ok(v) => Ok(v),
                Err(e) => {
                    let secs = now
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    match hbb_common::qrd_tlspin::verify(&end_entity.0, &self.pk, secs) {
                        Ok(_) => Ok(rustls::client::ServerCertVerified::assertion()),
                        Err(hbb_common::qrd_tlspin::PinError::NoBinding) => Err(e),
                        Err(p) => Err(rustls::Error::General(format!("{e}; {p}"))),
                    }
                }
            }
        }
    }

    /// `native_roots`: also trust the system's root CAs. The relay does
    /// (a relay may sit behind a public certificate); the cluster does not
    /// unless `QRD_CLUSTER_PUBLIC_CA=Y` (doc 29, cluster audit F1).
    pub fn client(
        b: reqwest::ClientBuilder,
        ca_pem: Option<&[u8]>,
        pk: &[u8],
        native_roots: bool,
    ) -> Result<reqwest::Client, String> {
        let mut roots = rustls::RootCertStore::empty();
        if native_roots {
            if let Ok(native) = rustls_native_certs::load_native_certs() {
                for c in native {
                    let _ = roots.add(&rustls::Certificate(c.0));
                }
            }
        }
        if let Some(pem) = ca_pem {
            let mut rd = std::io::BufReader::new(pem);
            for c in rustls_pemfile::certs(&mut rd).map_err(|e| format!("QRD_RELAY_CA: {e}"))? {
                roots
                    .add(&rustls::Certificate(c))
                    .map_err(|e| format!("QRD_RELAY_CA: {e}"))?;
            }
        }
        let cfg = rustls::ClientConfig::builder()
            .with_safe_defaults()
            .with_custom_certificate_verifier(Arc::new(Verifier {
                webpki: rustls::client::WebPkiVerifier::new(roots, None),
                pk: pk.to_vec(),
            }))
            .with_no_client_auth();
        b.use_preconfigured_tls(cfg)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())
    }
}

/// Stub for development builds on macOS / Windows: the key-pinned client is
/// Linux-only (see the Linux module above).
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod pinned {
    /// Always fails: key pinning is not available on this platform.
    pub fn client(
        _b: reqwest::ClientBuilder,
        _ca_pem: Option<&[u8]>,
        _pk: &[u8],
        _native_roots: bool,
    ) -> Result<reqwest::Client, String> {
        Err("QRD_RELAY_SERVER_KEY is supported on Linux only".to_owned())
    }
}

/// One heartbeat; `Ok((addr, interval))` from the server's answer.
pub async fn send_once(
    http: &reqwest::Client,
    cfg: &Config,
    body: &Value,
) -> Result<(Option<String>, Option<u64>), String> {
    let r = http
        .post(format!("{}/api/qrd/relay/hb", cfg.server))
        .bearer_auth(&cfg.token)
        .json(body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !status.is_success() {
        return Err(format!(
            "HTTP {} {}",
            status.as_u16(),
            v["error"].as_str().unwrap_or("")
        ));
    }
    Ok((
        v["addr"].as_str().map(str::to_owned),
        v["interval"].as_u64(),
    ))
}

/// Reports forever in the background.
pub fn spawn(cfg: Config, stats: StatsFn) {
    tokio::spawn(async move {
        let http = match client(&cfg) {
            Ok(c) => c,
            Err(e) => {
                log::error!("relay registration disabled: {e}");
                return;
            }
        };
        log::info!("relay registration: reporting to {}", cfg.server);
        let mut every = crate::relays::HB_EVERY;
        // Logged on change only, so a server outage is one line, not one a minute.
        let mut last: Option<Result<Option<String>, String>> = None;
        loop {
            let (v6, v4) = tokio::task::spawn_blocking(own_addrs)
                .await
                .unwrap_or_default();
            let (sessions, mbps) = stats();
            let b = body(&cfg, sessions, mbps, &v6, &v4);
            let now = match send_once(&http, &cfg, &b).await {
                Ok((addr, iv)) => {
                    if let Some(s) = iv.filter(|s| (10..=300).contains(s)) {
                        every = Duration::from_secs(s);
                    }
                    Ok(addr)
                }
                Err(e) => Err(e),
            };
            if last.as_ref() != Some(&now) {
                match &now {
                    Ok(a) => log::info!(
                        "relay registration: ok, handed out as {}",
                        a.as_deref().unwrap_or("its configured address")
                    ),
                    Err(e) => log::warn!("relay registration: {e}"),
                }
                last = Some(now);
            }
            tokio::time::sleep(every).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_default()
            }
        };
        assert!(config_from(env(&[]), 41117, true, "1").unwrap().is_none());
        assert!(config_from(env(&[("QRD_RELAY_REGISTER", "http://a:1")]), 1, true, "1").is_err());
        assert!(config_from(
            env(&[("QRD_RELAY_REGISTER", "https://a:1/x")]),
            1,
            true,
            "1"
        )
        .is_err());
        assert!(config_from(env(&[("QRD_RELAY_REGISTER", "https://a:1")]), 1, true, "1").is_err());
        let c = config_from(
            env(&[
                ("QRD_RELAY_REGISTER", "https://rd.example.com:41120/"),
                ("QRD_RELAY_TOKEN", " t "),
            ]),
            41117,
            true,
            "1.0.0",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (c.server.as_str(), c.token.as_str(), c.port),
            ("https://rd.example.com:41120", "t", 41117)
        );
        assert!(config_from(
            env(&[
                ("QRD_RELAY_REGISTER", "https://a:1"),
                ("QRD_RELAY_TOKEN", "t"),
                ("QRD_RELAY_CA", "/nonexistent")
            ]),
            1,
            true,
            "1"
        )
        .is_err());
        // b50: several servers, comma-separated; duplicates dropped.
        let cs = configs_from(
            env(&[
                (
                    "QRD_RELAY_REGISTER",
                    "https://a:41120, https://b:41120/,https://a:41120",
                ),
                ("QRD_RELAY_TOKEN", "t"),
            ]),
            41117,
            true,
            "1",
        )
        .unwrap();
        assert_eq!(
            cs.iter().map(|c| c.server.as_str()).collect::<Vec<_>>(),
            ["https://a:41120", "https://b:41120"]
        );
        assert!(configs_from(env(&[]), 1, true, "1").unwrap().is_empty());
        assert!(configs_from(
            env(&[
                ("QRD_RELAY_REGISTER", "https://a:1,http://b:1"),
                ("QRD_RELAY_TOKEN", "t")
            ]),
            1,
            true,
            "1"
        )
        .is_err());
        let two = b"x\n-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----\n";
        let p = pem_certs(two);
        assert_eq!(p.len(), 2);
        assert!(String::from_utf8_lossy(&p[1]).contains("BB"));
        let b = body(&c, 3, 12.345, &["2409::1".parse().unwrap()], &[]);
        assert_eq!(b["mbps"], 12.35);
        assert_eq!(b["v6"][0], "2409::1");
    }
}
