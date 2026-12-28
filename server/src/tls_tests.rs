//! TLS listener tests (HTTPS API): an ECDSA P-256 certificate whose key is written in
//! SEC1 form ("EC PRIVATE KEY", what acme.sh and `openssl ecparam` produce),
//! generated in the test with rcgen; served through the real `serve_tls` and
//! reached with a rustls client that trusts only the test CA.

use crate::listener::{self, CertWatcher, ClientIp};
use axum::{routing::get, Router};
use hbb_common::tokio::{
    self,
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x100 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, n as u8]
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// PKCS#8 -> SEC1 `ECPrivateKey`, with the curve parameters present as
/// `openssl ecparam -genkey` writes them.
fn pkcs8_to_sec1(pkcs8: &[u8]) -> Vec<u8> {
    let (_, seq, _) = listener::der_tlv(pkcs8).unwrap();
    let (_, _, r) = listener::der_tlv(seq).unwrap(); // version
    let (_, _, r) = listener::der_tlv(r).unwrap(); // algorithm
    let (tag, inner, _) = listener::der_tlv(r).unwrap(); // OCTET STRING
    assert_eq!(tag, 0x04);
    let (_, ec, _) = listener::der_tlv(inner).unwrap(); // ECPrivateKey SEQUENCE
    let (_, _, after_ver) = listener::der_tlv(ec).unwrap();
    let (_, privkey, rest) = listener::der_tlv(after_ver).unwrap();
    // prime256v1
    let oid = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let mut body = der(0x02, &[1]);
    body.extend(der(0x04, privkey));
    let rest = if rest.first() == Some(&0xa0) {
        listener::der_tlv(rest).unwrap().2
    } else {
        rest
    };
    body.extend(der(0xa0, &oid));
    body.extend_from_slice(rest); // [1] publicKey
    der(0x30, &body)
}

struct Pki {
    ca_der: Vec<u8>,
    chain_pem: String,
    key_pem: String,
}

fn make_pki(not_after: (i32, u8, u8)) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut lp = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    lp.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let leaf = lp.signed_by(&leaf_key, &ca, &ca_key).unwrap();
    let sec1 = pkcs8_to_sec1(&leaf_key.serialize_der());
    Pki {
        ca_der: ca.der().to_vec(),
        chain_pem: format!("{}{}", leaf.pem(), ca.pem()),
        key_pem: pem("EC PRIVATE KEY", &sec1),
    }
}

fn write_pki(dir: &Path, p: &Pki) -> (std::path::PathBuf, std::path::PathBuf) {
    let c = dir.join("fullchain.pem");
    let k = dir.join("key.pem");
    std::fs::write(&c, &p.chain_pem).unwrap();
    std::fs::write(&k, &p.key_pem).unwrap();
    (c, k)
}

fn client_config(ca_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(&rustls::Certificate(ca_der.to_vec())).unwrap();
    Arc::new(
        rustls::ClientConfig::builder()
            .with_safe_defaults()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

async fn https_get(
    addr: std::net::SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    server_name: &str,
    path: &str,
) -> std::io::Result<String> {
    let tcp = TcpStream::connect(addr).await?;
    let name = rustls::ServerName::try_from(server_name)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, tcp)
        .await?;
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn test_app() -> Router {
    Router::new()
        .route("/api/health", get(|| async { "ok" }))
        .route(
            "/ip",
            get(|ClientIp(ip): ClientIp| async move { ip.to_string() }),
        )
}

#[tokio::test]
async fn sec1_ecdsa_key_loads_and_serves() {
    let dir = tempfile::tempdir().unwrap();
    let pki = make_pki((2049, 1, 1));
    assert!(pki.key_pem.contains("BEGIN EC PRIVATE KEY"));
    let (c, k) = write_pki(dir.path(), &pki);
    let cfg = listener::server_config(&c, &k).expect("SEC1 key must load");
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(cfg));
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    tokio::spawn(async move {
        listener::serve_tls("127.0.0.1:0".parse().unwrap(), test_app(), tls, Some(h2))
            .await
            .unwrap();
    });
    let addr = handle.listening().await.unwrap();
    let client = client_config(&pki.ca_der);

    let r = https_get(addr, client.clone(), "localhost", "/api/health")
        .await
        .unwrap();
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.ends_with("ok"), "{r}");
    // Handlers see the real TCP peer through PeerAddr.
    let r = https_get(addr, client.clone(), "localhost", "/ip")
        .await
        .unwrap();
    assert!(r.ends_with("127.0.0.1"), "{r}");
    // Wrong host name: the handshake must fail, never fall back.
    assert!(
        https_get(addr, client.clone(), "other.example", "/api/health")
            .await
            .is_err()
    );
    // A client that does not trust this CA fails too.
    let other = make_pki((2049, 1, 1));
    assert!(https_get(
        addr,
        client_config(&other.ca_der),
        "localhost",
        "/api/health"
    )
    .await
    .is_err());
    handle.shutdown();
}

#[tokio::test]
async fn plain_listener_sees_peer_and_drops_slow_headers() {
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    tokio::spawn(async move {
        listener::serve_plain("127.0.0.1:0".parse().unwrap(), test_app(), Some(h2))
            .await
            .unwrap();
    });
    let addr = handle.listening().await.unwrap();
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /ip HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).ends_with("127.0.0.1"));

    // Slow-loris: headers never finish -> closed within the header timeout.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /ip HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    let t0 = Instant::now();
    let mut buf = [0u8; 512];
    let r = tokio::time::timeout(listener::HEADER_TIMEOUT + Duration::from_secs(5), async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
    })
    .await;
    assert!(r.is_ok(), "connection still open after {:?}", t0.elapsed());
    handle.shutdown();
}

#[test]
fn reload_retries_after_half_written_file() {
    let dir = tempfile::tempdir().unwrap();
    let pki = make_pki((2049, 1, 1));
    let (c, k) = write_pki(dir.path(), &pki);
    let mut w = CertWatcher::new(c.clone(), k.clone());
    assert!(matches!(w.poll(), Some(Ok(_))));
    assert!(w.poll().is_none(), "unchanged files: nothing to do");

    // A renewal caught half-way: the reload fails and nothing is recorded...
    let next = make_pki((2049, 6, 1));
    let half = &next.chain_pem[..next.chain_pem.len() / 4];
    std::fs::write(&c, half).unwrap();
    std::fs::write(&k, &next.key_pem).unwrap();
    assert!(matches!(w.poll(), Some(Err(_))));
    // ...so the retry tries again, and succeeds once the file is complete.
    assert!(matches!(w.poll(), Some(Err(_))));
    std::fs::write(&c, &next.chain_pem).unwrap();
    assert!(matches!(w.poll(), Some(Ok(_))));
    assert!(w.poll().is_none());

    // SIGHUP forces a reload even with unchanged files.
    w.force();
    assert!(matches!(w.poll(), Some(Ok(_))));
}

#[test]
fn key_formats_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let pki = make_pki((2049, 3, 4));
    let (c, _) = write_pki(dir.path(), &pki);
    // PKCS#8 form of a key loads as well.
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let k8 = dir.path().join("k8.pem");
    std::fs::write(&k8, leaf_key.serialize_pem()).unwrap();
    assert!(listener::load_key(&k8).is_ok());
    // No key at all is an error, not a panic.
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "nothing here").unwrap();
    assert!(listener::load_key(&empty).is_err());
    assert!(listener::load_certs(&empty).is_err());

    let leaf = &listener::load_certs(&c).unwrap()[0];
    let na = listener::cert_not_after(leaf).unwrap();
    assert_eq!(na.format("%Y-%m-%d").to_string(), "2049-03-04");
    assert!(listener::cert_days_left(&c).unwrap() > 365);

    let soon = make_pki({
        let d = chrono::Utc::now() + chrono::Duration::days(10);
        use chrono::Datelike;
        (d.year(), d.month() as u8, d.day() as u8)
    });
    let d2 = tempfile::tempdir().unwrap();
    let (c2, _) = write_pki(d2.path(), &soon);
    let left = listener::cert_days_left(&c2).unwrap();
    assert!((8..=10).contains(&left), "{left}");
    assert!(left < listener::CERT_WARN_DAYS);
}

/// doctor's rollout check: loadable, not expired, covers --domain, chains to --ca.
#[test]
fn doctor_cert_check() {
    let dir = tempfile::tempdir().unwrap();
    let pki = make_pki((2049, 1, 1));
    let (c, k) = write_pki(dir.path(), &pki);
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pem("CERTIFICATE", &pki.ca_der)).unwrap();
    let all_ok = |v: &[(bool, String)]| v.iter().all(|x| x.0);

    let r = listener::check_cert(&c, Some(&k), Some("localhost"), Some(&ca));
    assert!(all_ok(&r), "{r:?}");
    assert!(r.iter().any(|x| x.1.starts_with("chains to")));

    let r = listener::check_cert(&c, Some(&k), Some("other.example"), Some(&ca));
    assert!(
        r.iter().any(|x| !x.0 && x.1.contains("does NOT cover")),
        "{r:?}"
    );

    let other = make_pki((2049, 1, 1));
    let other_ca = dir.path().join("other-ca.pem");
    std::fs::write(&other_ca, pem("CERTIFICATE", &other.ca_der)).unwrap();
    let r = listener::check_cert(&c, None, Some("localhost"), Some(&other_ca));
    assert!(
        r.iter().any(|x| !x.0 && x.1.contains("does NOT chain")),
        "{r:?}"
    );

    // Key of another certificate: rustls 0.20 does not pair-check, but a
    // missing/garbage key is reported.
    let bad_key = dir.path().join("bad.pem");
    std::fs::write(&bad_key, "garbage").unwrap();
    let r = listener::check_cert(&c, Some(&bad_key), None, None);
    assert!(r.iter().any(|x| !x.0), "{r:?}");

    let d2 = tempfile::tempdir().unwrap();
    let old = make_pki((2020, 1, 1));
    let (c2, _) = write_pki(d2.path(), &old);
    let r = listener::check_cert(&c2, None, None, None);
    assert!(r.iter().any(|x| !x.0 && x.1.contains("EXPIRED")), "{r:?}");
    let ca2 = d2.path().join("ca.pem");
    std::fs::write(&ca2, pem("CERTIFICATE", &old.ca_der)).unwrap();
    let r = listener::check_cert(&c2, None, Some("localhost"), Some(&ca2));
    assert!(
        r.iter().any(|x| !x.0 && x.1.contains("does NOT chain")),
        "an expired chain fails: {r:?}"
    );
}

/// Request smuggling over a real socket: hyper accepts `Content-Length` + `Transfer-Encoding:
/// chunked`; the guard must answer 400 before any handler reads the body.
#[tokio::test]
async fn chunked_smuggling_refused_on_the_wire() {
    use axum::{body::Bytes, extract::ContentLengthLimit, routing::post};
    let app = Router::new()
        .route(
            "/api/login",
            post(
                |ContentLengthLimit(b): ContentLengthLimit<Bytes, 16>| async move {
                    b.len().to_string()
                },
            ),
        )
        .layer(listener::BodyGuardLayer);
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    tokio::spawn(async move {
        listener::serve_plain("127.0.0.1:0".parse().unwrap(), app, Some(h2))
            .await
            .unwrap();
    });
    let addr = handle.listening().await.unwrap();
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    req.extend(b"100000\r\n");
    req.extend(vec![b'a'; 4096]);
    let _ = s.write_all(&req).await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    let r = String::from_utf8_lossy(&buf);
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    assert!(r.contains("transfer_encoding_not_supported"), "{r}");
    // A normal small request still works.
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).ends_with("\r\n\r\n2"));
    handle.shutdown();
}

/// What the server answers to `sent`, over TCP or, with `tls`, over TLS: until it closes, or says
/// nothing for a while.
async fn answer_to(
    addr: std::net::SocketAddr,
    tls: Option<Arc<rustls::ClientConfig>>,
    sent: &[u8],
) -> Vec<u8> {
    trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {}
    impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Conn for T {}
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut s: Box<dyn Conn> = match tls {
        None => Box::new(tcp),
        Some(cfg) => {
            let name = rustls::ServerName::try_from("localhost").unwrap();
            let c = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp);
            Box::new(c.await.unwrap())
        }
    };
    let _ = s.write_all(sent).await;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut got)).await;
    got
}

/// What a connection may send before anybody knows who it is, on both listeners: HTTP/1.1 only,
/// and a head of a bounded length. Large requests of the usual kind are served.
#[tokio::test]
async fn only_http1_with_a_bounded_head() {
    use axum::{
        body::Bytes,
        extract::ContentLengthLimit,
        http::HeaderMap,
        routing::{get, post},
    };
    let app = || {
        Router::new()
            .route(
                "/head",
                get(|h: HeaderMap| async move { h["x-long"].len().to_string() }),
            )
            .route(
                "/body",
                post(|ContentLengthLimit(b): ContentLengthLimit<Bytes, 1048576>| async move { b }),
            )
            .layer(listener::BodyGuardLayer)
    };
    let dir = tempfile::tempdir().unwrap();
    let pki = make_pki((2049, 1, 1));
    let (c, k) = write_pki(dir.path(), &pki);
    let cfg = Arc::new(listener::server_config(&c, &k).unwrap());
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(cfg);
    let (h1, h2) = (axum_server::Handle::new(), axum_server::Handle::new());
    let any = || "127.0.0.1:0".parse().unwrap();
    tokio::spawn(listener::serve_plain(any(), app(), Some(h1.clone())));
    tokio::spawn(listener::serve_tls(any(), app(), tls, Some(h2.clone())));
    let client = client_config(&pki.ca_der);
    for (handle, tls) in [(h1, None), (h2, Some(client))] {
        let addr = handle.listening().await.unwrap();
        let shown = |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(60)]).into_owned();
        // HTTP/2: its preface and an empty SETTINGS frame. The server's own SETTINGS would be
        // the answer of one that speaks it.
        let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        hello.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]);
        let r = answer_to(addr, tls.clone(), &hello).await;
        assert!(r.is_empty() || r.starts_with(b"HTTP/1.1 4"), "{r:?}");
        // A head without an end: refused at the bound, not collected until the time is up.
        let mut endless = b"GET /head HTTP/1.1\r\nHost: x\r\nX-Long: ".to_vec();
        endless.extend(vec![b'a'; 128 * 1024]);
        let r = answer_to(addr, tls.clone(), &endless).await;
        assert!(r.starts_with(b"HTTP/1.1 431"), "{}", shown(&r));
        // A long one that is whole, and the longest body there is.
        let whole = format!(
            "GET /head HTTP/1.1\r\nHost: x\r\nX-Long: {}\r\nConnection: close\r\n\r\n",
            "a".repeat(48 * 1024)
        );
        let r = answer_to(addr, tls.clone(), whole.as_bytes()).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", shown(&r));
        assert!(r.ends_with(b"49152"), "{}", shown(&r));
        let mut big = b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 1048576\r\n\
            Connection: close\r\n\r\n"
            .to_vec();
        let body: Vec<u8> = (0..1048576u32).map(|i| (i % 251) as u8).collect();
        big.extend(&body);
        let r = answer_to(addr, tls, &big).await;
        assert!(r.starts_with(b"HTTP/1.1 200"), "{}", shown(&r));
        assert!(r.ends_with(&body), "{} bytes", r.len());
        handle.shutdown();
    }
}

/// b47 (doc 22): a verifier that accepts anything and keeps the leaf, to see
/// which certificate the server picked.
struct Capture(std::sync::Mutex<Vec<u8>>);

impl rustls::client::ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::Certificate,
        _: &[rustls::Certificate],
        _: &rustls::ServerName,
        _: &mut dyn Iterator<Item = &[u8]>,
        _: &[u8],
        _: std::time::SystemTime,
    ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = end_entity.0.clone();
        Ok(rustls::client::ServerCertVerified::assertion())
    }
}

#[tokio::test]
async fn sni_picks_ca_certificate_else_key_bound() {
    use hbb_common::{qrd_tlspin, sodiumoxide::crypto::sign};
    let dir = tempfile::tempdir().unwrap();
    let pki = make_pki((2049, 1, 1));
    let (c, k) = write_pki(dir.path(), &pki);
    let (pk, sk) = sign::gen_keypair();
    let pinned = crate::tls_pinned::generate(&sk, 1_800_000_000).unwrap();

    let set = Arc::new(listener::CertSet::default());
    // Key-bound only (no CA certificate yet): served to everyone.
    set.set_pinned(pinned.cert.clone(), pinned.key.clone())
        .unwrap();
    assert!(set.pick(Some("localhost")).is_some());
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(
        listener::resolver_config(set.clone()),
    ));
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    tokio::spawn(async move {
        listener::serve_tls("127.0.0.1:0".parse().unwrap(), test_app(), tls, Some(h2))
            .await
            .unwrap();
    });
    let addr = handle.listening().await.unwrap();
    let leaf = |name: &'static str| {
        // A fresh config each time: a resumed session sends no certificate.
        let cap = Arc::new(Capture(Default::default()));
        let cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_safe_defaults()
                .with_custom_certificate_verifier(cap.clone())
                .with_no_client_auth(),
        );
        async move {
            let r = https_get(addr, cfg, name, "/api/health").await.unwrap();
            assert!(r.ends_with("ok"), "{r}");
            cap.0.lock().unwrap().clone()
        }
    };
    assert_eq!(leaf("localhost").await, pinned.cert);

    // CA certificate added (covers "localhost"): it wins for its own name.
    let mut w = CertWatcher::new(c, k);
    assert!(matches!(w.poll_set(&set), Some(Ok(()))));
    let ca_leaf = leaf("localhost").await;
    assert_ne!(ca_leaf, pinned.cert);
    assert_eq!(
        qrd_tlspin::verify(&ca_leaf, &pk.0, 1_800_000_000),
        Err(qrd_tlspin::PinError::NoBinding)
    );
    // Any other name (or none, as with an IP address): the key-bound one.
    let other = leaf("rd-other.example").await;
    assert_eq!(other, pinned.cert);
    assert!(qrd_tlspin::verify(&other, &pk.0, 1_800_000_000).is_ok());
    // No SNI at all picks the key-bound certificate too.
    assert!(Arc::ptr_eq(
        &set.pick(None).unwrap(),
        &set.pick(Some("rd-other.example")).unwrap()
    ));
    handle.shutdown();
}
