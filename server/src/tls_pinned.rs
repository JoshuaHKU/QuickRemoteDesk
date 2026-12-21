//! QRDesk b47 (doc 22): the key-bound TLS certificate.
//!
//! A self-signed certificate whose public key is signed by the server key
//! (`id_ed25519`), see `hbb_common::qrd_tlspin`. Clients that know the server
//! key accept it whatever address they used -- an IP, a LAN name -- so a
//! server without a domain still serves the account API over verified HTTPS.
//!
//! The certificate and its key live in the working (data) directory as
//! `qrd-tls-pinned.crt` / `qrd-tls-pinned.key` (the TLS directory is
//! root-owned). They are reused across restarts, so the fingerprint people
//! compare in a browser stays the same, and replaced when the binding has less
//! than [`RENEW_DAYS`] left or no longer matches the server key.
//!
//! `QRD_TLS_PINNED=N` turns it off (then only the CA certificate is served,
//! as before b47).
//!
//! 与服务器密钥绑定的 TLS 证书：自签名，但公钥由服务器私钥 `id_ed25519` 签名。
//! 客户端只要有服务器公钥就能验证，不看域名，所以没有域名、只用 IP 的服务器
//! 也能提供可验证的 HTTPS。证书跨重启复用，指纹保持不变；快到期或与服务器
//! 密钥对不上时自动更换。`QRD_TLS_PINNED=N` 可关闭。

use hbb_common::{log, qrd_tlspin, sodiumoxide::crypto::sign};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The key-bound certificate, in the data directory.
pub const CERT_FILE: &str = "qrd-tls-pinned.crt";
/// Its private key (written 0600).
pub const KEY_FILE: &str = "qrd-tls-pinned.key";
/// Lifetime of a new certificate (and of its binding).
pub const VALID_DAYS: u64 = 365;
/// Replace the certificate when fewer days than this are left.
pub const RENEW_DAYS: u64 = 30;
/// How often the running server re-checks the certificate.
pub const CHECK_EVERY: Duration = Duration::from_secs(86400);

/// Whether the key-bound certificate is served (default yes).
pub fn enabled() -> bool {
    !matches!(
        crate::common::get_arg_or("QRD_TLS_PINNED", "Y".to_owned())
            .trim()
            .to_ascii_uppercase()
            .as_str(),
        "N" | "NO" | "0" | "OFF" | "FALSE"
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The server's ed25519 public key from its secret key (seed || pk).
pub fn public_key(sk: &sign::SecretKey) -> [u8; 32] {
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&sk.0[32..]);
    pk
}

/// A key-bound certificate: DER certificate and PKCS#8 DER key.
#[derive(Clone)]
pub struct Pinned {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
    /// Binding expiry, unix seconds.
    pub not_after: u64,
}

impl Pinned {
    /// SHA-256 fingerprint of the certificate (as shown in caps and doctor).
    pub fn fingerprint(&self) -> String {
        qrd_tlspin::fingerprint(&self.cert)
    }
}

/// Makes a new key-bound certificate for `sk`.
pub fn generate(sk: &sign::SecretKey, now: u64) -> Result<Pinned, String> {
    let kp = rcgen::KeyPair::generate().map_err(|e| format!("key generation: {e}"))?;
    let not_after = now + VALID_DAYS * 86400;
    let ext = qrd_tlspin::extension(&kp.public_key_der(), not_after, sk);
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .map_err(|e| format!("certificate parameters: {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "QRDeskServer (key-bound)");
    let ymd = |secs: u64| {
        let d = chrono::DateTime::<chrono::Utc>::from(UNIX_EPOCH + Duration::from_secs(secs));
        use chrono::Datelike;
        rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
    };
    params.not_before = ymd(now.saturating_sub(86400));
    params.not_after = ymd(not_after);
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &qrd_tlspin::OID_ARCS,
            ext,
        ));
    let cert = params
        .self_signed(&kp)
        .map_err(|e| format!("self-signing: {e}"))?;
    let p = Pinned {
        cert: cert.der().to_vec(),
        key: kp.serialize_der(),
        not_after,
    };
    // Never hand out a certificate our own clients would reject.
    qrd_tlspin::verify(&p.cert, &public_key(sk), now)
        .map_err(|e| format!("generated certificate does not verify: {e}"))?;
    Ok(p)
}

/// DER bytes as a PEM block with the given label (64-character lines).
fn pem(label: &str, der: &[u8]) -> String {
    let b = base64::encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// Reads a stored certificate; `None` if missing, unreadable or not usable
/// for `sk` until at least `now + RENEW_DAYS`.
fn load(dir: &Path, sk: &sign::SecretKey, now: u64) -> Option<Pinned> {
    let cert = crate::listener::load_certs(&dir.join(CERT_FILE))
        .ok()?
        .into_iter()
        .next()?;
    let key = crate::listener::load_key(&dir.join(KEY_FILE)).ok()?;
    let not_after = qrd_tlspin::verify(&cert, &public_key(sk), now + RENEW_DAYS * 86400).ok()?;
    // Doc 29 P0-3: a pair left mismatched (a crash between the two renames of
    // `store`, a hand edit) is made anew rather than served.
    if let Err(e) = crate::listener::key_matches(&cert, &key) {
        log::warn!(
            "key-bound TLS certificate in {} not used: {e}",
            dir.display()
        );
        return None;
    }
    Some(Pinned {
        cert,
        key,
        not_after,
    })
}

/// Saves key and certificate, each via a temporary file and rename, key
/// first so a reader never pairs a new certificate with the old key.
fn store(dir: &Path, p: &Pinned) -> std::io::Result<()> {
    use std::io::Write;
    let write = |name: &str, body: &str, mode: u32| -> std::io::Result<()> {
        let tmp = dir.join(format!(".{name}.tmp"));
        {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(mode);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, dir.join(name))
    };
    // Key first: a reader never sees a new certificate with the old key.
    write(KEY_FILE, &pem("PRIVATE KEY", &p.key), 0o600)?;
    write(CERT_FILE, &pem("CERTIFICATE", &p.cert), 0o644)
}

/// The stored certificate if still good, else a new one (stored when the
/// directory is writable; served from memory either way).
///
/// 已存的证书仍可用就沿用，否则新建。目录不可写时只放在内存里照常服务。
pub fn ensure(dir: &Path, sk: &sign::SecretKey) -> Result<Pinned, String> {
    let now = now_secs();
    if let Some(p) = load(dir, sk, now) {
        return Ok(p);
    }
    let p = generate(sk, now)?;
    match store(dir, &p) {
        Ok(()) => log::info!(
            "key-bound TLS certificate created ({}), SHA-256 {}",
            dir.join(CERT_FILE).display(),
            p.fingerprint()
        ),
        Err(e) => log::warn!(
            "key-bound TLS certificate created but not stored in {}: {e} (a new one is made at every start)",
            dir.display()
        ),
    }
    Ok(p)
}

/// A new certificate now, stored like `ensure` does (console "replace now").
/// Clients check the binding to the server key, not the fingerprint, so a
/// new certificate needs nothing on their side.
pub fn rotate(dir: &Path, sk: &sign::SecretKey) -> Result<Pinned, String> {
    let p = generate(sk, now_secs())?;
    store(dir, &p).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(p)
}

/// Where the certificate is kept: the working directory (= the data
/// directory under systemd, see install.sh).
pub fn dir() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// For caps and doctor: SHA-256 fingerprint of the certificate in service.
pub static FINGERPRINT: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

/// Records the fingerprint of the certificate now in service.
pub fn set_fingerprint(fp: String) {
    if let Ok(mut g) = FINGERPRINT.write() {
        *g = fp;
    }
}

/// The fingerprint of the certificate in service ("" before one is loaded).
pub fn fingerprint() -> String {
    FINGERPRINT.read().map(|g| g.clone()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_certificate_binds_to_the_server_key() {
        let (pk, sk) = sign::gen_keypair();
        assert_eq!(public_key(&sk), pk.0);
        let now = 1_800_000_000;
        let p = generate(&sk, now).unwrap();
        assert_eq!(
            qrd_tlspin::verify(&p.cert, &pk.0, now),
            Ok(now + VALID_DAYS * 86400)
        );
        let (other, _) = sign::gen_keypair();
        assert_eq!(
            qrd_tlspin::verify(&p.cert, &other.0, now),
            Err(qrd_tlspin::PinError::WrongKey)
        );
        assert_eq!(
            qrd_tlspin::verify(&p.cert, &pk.0, now + (VALID_DAYS + 1) * 86400),
            Err(qrd_tlspin::PinError::Expired)
        );
        // Tampering with the certificate's key breaks the binding.
        let parsed = qrd_tlspin::parse(&p.cert).unwrap();
        let spki_at = p
            .cert
            .windows(parsed.spki.len())
            .position(|w| w == parsed.spki)
            .unwrap();
        let mut bad = p.cert.clone();
        let i = spki_at + parsed.spki.len() - 1;
        bad[i] ^= 1;
        assert_eq!(
            qrd_tlspin::verify(&bad, &pk.0, now),
            Err(qrd_tlspin::PinError::WrongKey)
        );
        // An ordinary certificate has no binding.
        let kp = rcgen::KeyPair::generate().unwrap();
        let plain = rcgen::CertificateParams::new(vec!["x.example".to_owned()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        assert_eq!(
            qrd_tlspin::verify(plain.der(), &pk.0, now),
            Err(qrd_tlspin::PinError::NoBinding)
        );
    }

    #[test]
    fn ensure_reuses_then_renews() {
        let dir = tempfile::tempdir().unwrap();
        let (_, sk) = sign::gen_keypair();
        let a = ensure(dir.path(), &sk).unwrap();
        let b = ensure(dir.path(), &sk).unwrap();
        assert_eq!(a.cert, b.cert, "a stored, valid certificate is reused");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.path().join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
        // A new server key invalidates the stored certificate.
        let (_, sk2) = sign::gen_keypair();
        let c = ensure(dir.path(), &sk2).unwrap();
        assert_ne!(a.cert, c.cert);
        // Close to expiry: renewed.
        let old = generate(&sk2, now_secs() - (VALID_DAYS - RENEW_DAYS + 1) * 86400).unwrap();
        store(dir.path(), &old).unwrap();
        let d = ensure(dir.path(), &sk2).unwrap();
        assert_ne!(d.cert, old.cert);
    }

    /// Doc 29 P0-3: a stored certificate whose key file holds another key is
    /// replaced, not served; a matching pair is reused as before.
    #[test]
    fn mismatched_key_file_is_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        let (_, sk) = sign::gen_keypair();
        let a = ensure(dir.path(), &sk).unwrap();
        let other = generate(&sk, now_secs()).unwrap();
        let bad = Pinned {
            cert: a.cert.clone(),
            key: other.key.clone(),
            not_after: a.not_after,
        };
        assert!(crate::listener::key_matches(&bad.cert, &bad.key).is_err());
        assert!(crate::listener::key_matches(&a.cert, &a.key).is_ok());
        store(dir.path(), &bad).unwrap();
        let b = ensure(dir.path(), &sk).unwrap();
        assert_ne!(b.cert, a.cert, "a mismatched pair is made anew");
        assert!(crate::listener::key_matches(&b.cert, &b.key).is_ok());
        assert_eq!(ensure(dir.path(), &sk).unwrap().cert, b.cert);
        // The serving paths refuse the mismatched pair as well.
        assert!(crate::listener::certified_key(vec![bad.cert.clone()], bad.key.clone()).is_err());
        assert!(crate::listener::certified_key(vec![b.cert.clone()], b.key.clone()).is_ok());
        let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&c, pem("CERTIFICATE", &bad.cert)).unwrap();
        std::fs::write(&k, pem("PRIVATE KEY", &bad.key)).unwrap();
        assert!(crate::listener::server_config(&c, &k).is_err());
        std::fs::write(&k, pem("PRIVATE KEY", &a.key)).unwrap();
        assert!(crate::listener::server_config(&c, &k).is_ok());
    }
}
