//! Renewal of the API certificate from the console (doc 34 §5.4).
//!
//! The private CA's key never leaves the release Mac, so the server cannot
//! sign for itself. The console strings the steps together:
//!
//! 1. `csr_create`: a new ECDSA P-256 key and a CSR under `<data>/tls/pending/`;
//! 2. the admin downloads the CSR and signs it with `qrd-ca.sh sign`;
//! 3. `upload`: the chain is checked (key, CA, names, dates, usage, rustls)
//!    and kept next to the key;
//! 4. `publish`: `live/` becomes `prev/`, `pending/` becomes `live/`, the
//!    listener reloads (as on SIGHUP) and the server connects to itself to
//!    check what it now serves; any failure puts the old pair back;
//! 5. `rollback`: swaps `live/` and `prev/`.
//!
//! `<data>/tls/` belongs to the service account (0700, keys 0600). When the
//! service file sets `QRD_TLS_CERT` / `QRD_TLS_KEY` the console only prepares
//! the files and shows the root commands (the paths are locked).
//!
//! 在管理台续期 API 证书。私有 CA 的私钥只在发布用的 Mac 上，服务器不能给自己
//! 签发：这里生成新密钥和 CSR，由管理员拿去签好再上传。
//! 启用前核对证书链、密钥、域名、日期和用途；启用后服务器连自己一次，确认
//! 实际提供的证书，任何一步失败都换回旧证书。

use crate::certmgr::{self, CertInfo};
use crate::listener;
use hbb_common::{log, tokio};
use serde_json::{json, Value};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Alarm: the API or key-bound certificate was replaced (info, pushed).
pub const ALARM_CERT_CHANGED: i64 = 2017;
/// Alarm: a published certificate failed its check and was rolled back.
pub const ALARM_CERT_ROLLBACK: i64 = 2018;

/// A CSR whose chain has not come back within this long is discarded.
pub const PENDING_MAX_AGE_SECS: i64 = 24 * 3600;
/// An uploaded certificate must have at least this many days left.
pub const MIN_DAYS_LEFT: i64 = 30;
/// Largest accepted chain upload.
pub const UPLOAD_MAX: usize = 64 * 1024;
const MAX_NAMES: usize = 10;
/// How long publish waits for the listener to load the new pair.
const RELOAD_WAIT: Duration = Duration::from_secs(15);

const KEY: &str = "key.pem";
const CHAIN: &str = "fullchain.pem";
const CSR: &str = "server.csr";
const META: &str = "names.json";

fn sub(name: &str) -> PathBuf {
    certmgr::managed_dir().join(name)
}

fn mkdir_private(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
}

fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(p);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Overwrites a key file before removing it (best effort).
fn wipe(p: &Path) {
    if let Ok(m) = std::fs::metadata(p) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
            use std::io::Write;
            let _ = f.write_all(&vec![0u8; m.len() as usize]);
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(p);
}

fn remove_dir_wiped(d: &Path) {
    if d.is_dir() {
        wipe(&d.join(KEY));
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A host name the CA may sign: letters, digits and '-' in dot-separated
/// labels, at least two labels, an optional leading `*.`; never an IP
/// address (connections by IP use the key-bound certificate).
///
/// CA 允许签的主机名：至少两段，可带开头的 `*.`；绝不含 IP（按 IP 连接用密钥绑定证书）。
pub fn valid_name(n: &str) -> bool {
    if n.is_empty() || n.len() > 253 || n.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let body = n.strip_prefix("*.").unwrap_or(n);
    let labels: Vec<&str> = body.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

// ------------------------------------------------------------------ step 1: CSR

/// Makes a new key and CSR for `names` under `pending/` (replacing any
/// earlier one); returns the CSR's PEM text.
pub fn csr_create(names: &[String]) -> Result<String, String> {
    let mut list: Vec<String> = Vec::new();
    for n in names {
        let n = n.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_name(&n) {
            return Err(format!("bad_name:{n}"));
        }
        if !list.contains(&n) {
            list.push(n);
        }
    }
    if list.is_empty() || list.len() > MAX_NAMES {
        return Err("bad_name:".to_owned());
    }
    let kp = rcgen::KeyPair::generate().map_err(|e| format!("key generation: {e}"))?;
    let mut params =
        rcgen::CertificateParams::new(list.clone()).map_err(|e| format!("CSR: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, list[0].clone());
    let csr = params
        .serialize_request(&kp)
        .and_then(|c| c.pem())
        .map_err(|e| format!("CSR: {e}"))?;
    let io = |e: std::io::Error| format!("{}: {e}", certmgr::managed_dir().display());
    mkdir_private(&certmgr::managed_dir()).map_err(io)?;
    // Written whole into a side directory, then renamed: never half a pending.
    let tmp = sub("pending.new");
    remove_dir_wiped(&tmp);
    mkdir_private(&tmp).map_err(io)?;
    let meta = json!({"names": list, "created": chrono::Utc::now().timestamp()});
    let r = write_private(&tmp.join(KEY), kp.serialize_pem().as_bytes())
        .and_then(|_| std::fs::write(tmp.join(CSR), &csr))
        .and_then(|_| std::fs::write(tmp.join(META), meta.to_string()));
    if let Err(e) = r {
        remove_dir_wiped(&tmp);
        return Err(io(e));
    }
    discard_pending();
    std::fs::rename(&tmp, sub("pending")).map_err(io)?;
    Ok(csr)
}

/// The pending CSR's names and creation time.
fn pending_meta(dir: &Path) -> Option<(Vec<String>, i64)> {
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join(META)).ok()?).ok()?;
    let names = v["names"]
        .as_array()?
        .iter()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect();
    Some((names, v["created"].as_i64().unwrap_or(0)))
}

/// The first name of the pending request (what `cert_publish` confirms).
pub fn pending_name() -> Option<String> {
    pending_meta(&sub("pending")).and_then(|(n, _)| n.into_iter().next())
}

/// Deletes the pending key (overwritten first) and CSR. `true` if there was one.
pub fn discard_pending() -> bool {
    let p = sub("pending");
    let had = p.is_dir();
    remove_dir_wiped(&p);
    had
}

/// Discards a CSR left without a chain for [`PENDING_MAX_AGE_SECS`].
pub fn sweep_pending() -> bool {
    let p = sub("pending");
    match pending_meta(&p) {
        Some((_, created))
            if !p.join(CHAIN).is_file()
                && chrono::Utc::now().timestamp() - created > PENDING_MAX_AGE_SECS =>
        {
            log::info!("unused certificate request discarded after 24 hours");
            discard_pending()
        }
        _ => false,
    }
}

/// The pending request for the console: names, age, CSR text, the uploaded
/// chain (if any) and, in locked mode, the root commands.
pub fn pending_view() -> Value {
    sweep_pending();
    let p = sub("pending");
    let Some((names, created)) = pending_meta(&p) else {
        return json!({"pending": false});
    };
    let csr = std::fs::read_to_string(p.join(CSR)).unwrap_or_default();
    let chain = certmgr::load_chain(&p.join(CHAIN))
        .ok()
        .and_then(|c| c.first().and_then(|d| certmgr::parse(d)));
    let (cert, _) = listener::tls_paths();
    let locked = certmgr::api_source(&cert) == "env";
    let mut v = json!({
        "pending": true,
        "names": names,
        "created": created,
        "expires": created + PENDING_MAX_AGE_SECS,
        "csr": csr,
        "chain": chain.as_ref().map(info_json),
        "sign_cmd": format!("client/release/ca/qrd-ca.sh sign server.csr {}", names.first().cloned().unwrap_or_default()),
        "locked": locked,
    });
    if locked && chain.is_some() {
        v["commands"] = json!(locked_commands(&p));
    }
    v
}

/// Root commands that install a prepared pair at the paths the service
/// file names (locked mode).
fn locked_commands(p: &Path) -> Vec<String> {
    let c = listener::tls_cert_path();
    let k = listener::tls_key_path();
    vec![
        format!(
            "install -o root -g qrdesk -m 0644 {} {c}",
            p.join(CHAIN).display()
        ),
        format!(
            "install -o root -g qrdesk -m 0640 {} {k}",
            p.join(KEY).display()
        ),
        "systemctl reload QRDeskServer".to_owned(),
    ]
}

fn info_json(c: &CertInfo) -> Value {
    json!({
        "subject": c.subject, "issuer": c.issuer, "names": c.names,
        "not_before": c.not_before, "not_after": c.not_after, "fp": c.fp,
    })
}

// ------------------------------------------------------------------ step 3: upload

/// The CA certificates a new chain must lead to: the self-signed CA of the
/// chain in use, and the CA in `QRD_CLUSTER_CA`.
///
/// 新证书链必须能追溯到的 CA：现用链里的自签 CA，以及 `QRD_CLUSTER_CA`。
pub fn known_roots() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut add = |chain: Vec<Vec<u8>>| {
        for d in chain {
            if certmgr::parse(&d).is_some_and(|c| c.self_signed && c.is_ca) && !out.contains(&d) {
                out.push(d);
            }
        }
    };
    let (cert, _) = listener::tls_paths();
    if let Ok(c) = certmgr::load_chain(&cert) {
        add(c);
    }
    if let Some(p) = crate::common::get_arg_opt("QRD_CLUSTER_CA") {
        if let Ok(c) = certmgr::load_chain(Path::new(&p)) {
            add(c);
        }
    }
    out
}

static PUBLIC_TRUST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
lazy_static::lazy_static! {
    /// Tests: roots that stand in for the public ones (a local ACME CA).
    pub static ref TEST_PUBLIC_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = Default::default();
}

/// Whether public CAs (the Mozilla root list) count as known: set when the
/// admin has confirmed for ACME that the clients trust public roots (doc 34
/// §5.7). Uploads, publishing and rollback then accept public chains too.
pub fn set_public_trust(on: bool) {
    PUBLIC_TRUST.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn public_trust() -> bool {
    PUBLIC_TRUST.load(std::sync::atomic::Ordering::Relaxed)
}

/// Path validation as rustls clients do it (rustls-webpki 0.101, which
/// honours the private CA's nameConstraints): chain to one of `roots`,
/// valid now, serverAuth, and covering each of `names`.
///
/// 按 rustls 客户端的方式校验（含私有 CA 的域名约束），免得启用一张
/// 客户端不接受的证书。
pub fn verify_chain(chain: &[Vec<u8>], roots: &[Vec<u8>], names: &[String]) -> Result<(), String> {
    use rustls_webpki as rw;
    let mut anchors: Vec<rw::TrustAnchor> = roots
        .iter()
        .filter_map(|r| rw::TrustAnchor::try_from_cert_der(r).ok())
        .collect();
    #[cfg(test)]
    let test_roots = TEST_PUBLIC_ROOTS.lock().unwrap().clone();
    if public_trust() {
        anchors.extend(
            webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .map(|a| rw::TrustAnchor {
                    subject: a.subject,
                    spki: a.spki,
                    name_constraints: a.name_constraints,
                }),
        );
        #[cfg(test)]
        anchors.extend(
            test_roots
                .iter()
                .filter_map(|r| rw::TrustAnchor::try_from_cert_der(r).ok()),
        );
    }
    if anchors.is_empty() {
        return Err("no known CA (the chain in use carries no CA certificate)".to_owned());
    }
    let leaf = chain.first().ok_or("empty chain")?;
    let ee = rw::EndEntityCert::try_from(leaf.as_slice()).map_err(|e| format!("leaf: {e:?}"))?;
    let inter: Vec<&[u8]> = chain[1..].iter().map(|c| c.as_slice()).collect();
    let algs: &[&rw::SignatureAlgorithm] = &[
        &rw::ECDSA_P256_SHA256,
        &rw::ECDSA_P256_SHA384,
        &rw::ECDSA_P384_SHA256,
        &rw::ECDSA_P384_SHA384,
        &rw::ED25519,
        &rw::RSA_PKCS1_2048_8192_SHA256,
        &rw::RSA_PKCS1_2048_8192_SHA384,
        &rw::RSA_PKCS1_2048_8192_SHA512,
        &rw::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        &rw::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        &rw::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    ];
    let now = rw::Time::try_from(SystemTime::now()).map_err(|_| "clock before 1970")?;
    ee.verify_for_usage(
        algs,
        &anchors,
        &inter,
        now,
        rw::KeyUsage::server_auth(),
        &[],
    )
    .map_err(|e| format!("does not chain to a known CA ({e:?})"))?;
    for n in names {
        let sn =
            rw::SubjectNameRef::try_from_ascii_str(n).map_err(|_| format!("{n}: not a name"))?;
        ee.verify_is_valid_for_subject_name(sn)
            .map_err(|e| format!("does not cover {n} ({e:?})"))?;
    }
    Ok(())
}

/// Checks an uploaded chain against the pending key and request (doc 34
/// §5.4 ③ a–f). All pass: the chain is kept as `pending/fullchain.pem` and
/// `Ok(checks)`; otherwise nothing is kept and `Err(checks)`. Each check is
/// `{id, ok, detail}`.
///
/// 对照待用私钥和请求检查上传的证书链；全部通过才保留，否则什么都不留。
pub fn upload(pem: &[u8]) -> Result<Value, Value> {
    let p = sub("pending");
    let Some((names, _)) = pending_meta(&p) else {
        return Err(json!([{"id": "pending", "ok": false, "detail": "no_pending"}]));
    };
    let mut checks: Vec<Value> = Vec::new();
    let mut push = |id: &str, r: Result<String, String>| {
        let (ok, detail) = match r {
            Ok(d) => (true, d),
            Err(d) => (false, d),
        };
        checks.push(json!({"id": id, "ok": ok, "detail": detail}));
        ok
    };
    let chain = {
        let mut rd = std::io::BufReader::new(pem);
        rustls_pemfile::certs(&mut rd).unwrap_or_default()
    };
    if chain.is_empty() {
        push("parse", Err("no certificate in the upload".to_owned()));
        return Err(json!(checks));
    }
    let Some(info) = certmgr::parse(&chain[0]) else {
        push("parse", Err("leaf certificate unreadable".to_owned()));
        return Err(json!(checks));
    };
    let key = listener::load_key(&p.join(KEY));
    let mut all = true;
    // a. the pending key's certificate
    all &= push(
        "key",
        key.as_ref()
            .map_err(|e| e.clone())
            .and_then(|k| listener::key_matches(&chain[0], k))
            .map(|_| "matches the pending key".to_owned()),
    );
    // b. + e. (EKU) a known CA, valid now, for TLS servers
    let roots = known_roots();
    all &= push(
        "ca",
        verify_chain(&chain, &roots, &[])
            .map(|_| format!("chains to a known CA ({})", roots.len())),
    );
    // c. every requested name
    all &= push(
        "names",
        verify_chain(&chain, &roots, &names)
            .map(|_| names.join(", "))
            .or_else(|e| {
                if e.starts_with("does not cover") {
                    Err(e)
                } else {
                    // A CA failure is reported once, under "ca".
                    let missing: Vec<&String> =
                        names.iter().filter(|n| !info.names.contains(n)).collect();
                    if missing.is_empty() {
                        Ok(names.join(", "))
                    } else {
                        Err(format!("does not cover {missing:?}"))
                    }
                }
            }),
    );
    // d. dates
    let now = chrono::Utc::now().timestamp();
    let days = (info.not_after - now) / 86400;
    all &= push(
        "dates",
        if info.not_before > now + 300 {
            Err("not valid yet (notBefore in the future)".to_owned())
        } else if days < MIN_DAYS_LEFT {
            Err(format!("{days} days left; at least {MIN_DAYS_LEFT} needed"))
        } else {
            Ok(format!("{days} days left"))
        },
    );
    // e. key usage
    all &= push("usage", key_usage_ok(&chain[0]));
    // f. rustls accepts the pair
    let tmp = p.join("fullchain.pem.new");
    let f = std::fs::write(&tmp, pem)
        .map_err(|e| e.to_string())
        .and_then(|_| listener::server_config(&tmp, &p.join(KEY)).map(|_| "loads".to_owned()));
    all &= push("rustls", f);
    if !all {
        let _ = std::fs::remove_file(&tmp);
        return Err(json!(checks));
    }
    if let Err(e) = std::fs::rename(&tmp, p.join(CHAIN)) {
        let _ = std::fs::remove_file(&tmp);
        checks.push(json!({"id": "store", "ok": false, "detail": e.to_string()}));
        return Err(json!(checks));
    }
    Ok(json!(checks))
}

/// Whether the leaf may serve TLS: digitalSignature and serverAuth when the extensions are present.
///
/// 证书用途是否允许做 TLS 服务端：有扩展时须含 digitalSignature 与 serverAuth。
fn key_usage_ok(der: &[u8]) -> Result<String, String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).map_err(|e| e.to_string())?;
    if let Ok(Some(ku)) = c.key_usage() {
        if !ku.value.digital_signature() {
            return Err("keyUsage lacks digitalSignature".to_owned());
        }
    }
    if let Ok(Some(eku)) = c.extended_key_usage() {
        if !(eku.value.server_auth || eku.value.any) {
            return Err("extendedKeyUsage lacks serverAuth".to_owned());
        }
    }
    Ok("digitalSignature, serverAuth".to_owned())
}

// ------------------------------------------------------------------ steps 4/5: publish, rollback

/// What a publish or rollback changed.
#[derive(Clone, Debug, Default)]
pub struct Change {
    pub from_fp: String,
    pub to_fp: String,
    pub not_after: String,
    pub name: String,
    /// "" when the pair is served and checked; otherwise why the check was skipped.
    pub note: String,
}

fn leaf_of(path: &Path) -> Option<CertInfo> {
    certmgr::load_chain(path)
        .ok()
        .and_then(|c| c.first().and_then(|d| certmgr::parse(d)))
}

fn iso(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Publishes the pending pair: `Ok(change)`, or `Err((code, detail))` with
/// the old pair back in service. Codes: env_locked, no_pending, no_chain,
/// io, publish_failed (rolled back).
///
/// 启用待用证书。失败时旧证书已恢复服务，再返回错误码。
pub async fn publish() -> Result<Change, (String, String)> {
    let (cur_cert, cur_key) = listener::tls_paths();
    if certmgr::api_source(&cur_cert) == "env" {
        return Err(("env_locked".into(), String::new()));
    }
    let pend = sub("pending");
    let Some((names, _)) = pending_meta(&pend) else {
        return Err(("no_pending".into(), String::new()));
    };
    let Some(new) = leaf_of(&pend.join(CHAIN)) else {
        return Err(("no_chain".into(), String::new()));
    };
    let roots = known_roots();
    let from_fp = leaf_of(&cur_cert).map(|c| c.fp).unwrap_or_default();
    let (live, prev) = (sub("live"), sub("prev"));
    let io = |e: std::io::Error| ("io".to_owned(), e.to_string());
    // live -> prev (or a copy of the install pair), pending -> live.
    let old_prev = sub("prev.old");
    remove_dir_wiped(&old_prev);
    if prev.is_dir() {
        std::fs::rename(&prev, &old_prev).map_err(io)?;
    }
    let from_install = !live.is_dir();
    let moved = if from_install {
        mkdir_private(&prev)
            .and_then(|_| std::fs::copy(&cur_cert, prev.join(CHAIN)).map(|_| ()))
            .and_then(|_| std::fs::read(&cur_key))
            .and_then(|k| write_private(&prev.join(KEY), &k))
    } else {
        std::fs::rename(&live, &prev)
    };
    if let Err(e) = moved {
        remove_dir_wiped(&prev);
        if old_prev.is_dir() {
            let _ = std::fs::rename(&old_prev, &prev);
        }
        return Err(io(e));
    }
    if let Err(e) = std::fs::rename(&pend, &live) {
        // Undo: prev back to live (or drop the install copy).
        if from_install {
            remove_dir_wiped(&prev);
        } else {
            let _ = std::fs::rename(&prev, &live);
        }
        if old_prev.is_dir() {
            let _ = std::fs::rename(&old_prev, &prev);
        }
        return Err(io(e));
    }
    remove_dir_wiped(&old_prev);
    let name = names.first().cloned().unwrap_or_default();
    match reload_and_check(&new.fp, &name, &roots).await {
        Ok(note) => Ok(Change {
            from_fp,
            to_fp: new.fp,
            not_after: iso(new.not_after),
            name,
            note,
        }),
        Err(why) => {
            log::error!("published TLS certificate failed its check, rolling back: {why}");
            // The new pair goes back to pending (it can be looked at or retried).
            let _ = std::fs::rename(&live, &pend);
            if from_install {
                remove_dir_wiped(&prev);
            } else {
                let _ = std::fs::rename(&prev, &live);
            }
            let back = leaf_of(&listener::tls_paths().0)
                .map(|c| c.fp)
                .unwrap_or_default();
            if let Err(e) = reload_and_check(&back, &name, &roots).await {
                log::error!("TLS certificate after rollback: {e}");
            }
            Err(("publish_failed".into(), why))
        }
    }
}

/// Swaps `live/` and `prev/` and checks the result; on failure swaps back.
///
/// 交换当前与上一份证书并检查结果；检查不过就换回来。
pub async fn rollback() -> Result<Change, (String, String)> {
    let (cur_cert, _) = listener::tls_paths();
    if certmgr::api_source(&cur_cert) == "env" {
        return Err(("env_locked".into(), String::new()));
    }
    let (live, prev, swap) = (sub("live"), sub("prev"), sub("swap.tmp"));
    let Some(target) = leaf_of(&prev.join(CHAIN)).filter(|_| prev.join(KEY).is_file()) else {
        return Err(("no_prev".into(), String::new()));
    };
    let roots = known_roots();
    let from_fp = leaf_of(&cur_cert).map(|c| c.fp).unwrap_or_default();
    let name = target
        .names
        .iter()
        .find(|n| n.parse::<std::net::IpAddr>().is_err())
        .cloned()
        .unwrap_or_default();
    let io = |e: std::io::Error| ("io".to_owned(), e.to_string());
    remove_dir_wiped(&swap);
    let had_live = live.is_dir();
    if had_live {
        std::fs::rename(&live, &swap).map_err(io)?;
    }
    if let Err(e) = std::fs::rename(&prev, &live) {
        if had_live {
            let _ = std::fs::rename(&swap, &live);
        }
        return Err(io(e));
    }
    if had_live {
        let _ = std::fs::rename(&swap, &prev);
    }
    match reload_and_check(&target.fp, &name, &roots).await {
        Ok(note) => Ok(Change {
            from_fp,
            to_fp: target.fp,
            not_after: iso(target.not_after),
            name,
            note,
        }),
        Err(why) => {
            // Swap back.
            let _ = std::fs::rename(&live, &swap);
            if had_live {
                let _ = std::fs::rename(&prev, &live);
            }
            let _ = std::fs::rename(&swap, &prev);
            let back = leaf_of(&listener::tls_paths().0)
                .map(|c| c.fp)
                .unwrap_or_default();
            if let Err(e) = reload_and_check(&back, &name, &roots).await {
                log::error!("TLS certificate after failed rollback: {e}");
            }
            Err(("publish_failed".into(), why))
        }
    }
}

/// Whether there is a pair to roll back to.
pub fn has_prev() -> Option<CertInfo> {
    let prev = sub("prev");
    leaf_of(&prev.join(CHAIN)).filter(|_| prev.join(KEY).is_file())
}

/// Reloads the listener (the SIGHUP path), waits until it serves `fp`, then
/// connects to itself with SNI `name` and checks the certificate it gets.
/// `Ok(note)`: note is "" or why the self-check could not run (no TLS
/// listener in this process).
async fn reload_and_check(fp: &str, name: &str, roots: &[Vec<u8>]) -> Result<String, String> {
    let port = listener::TLS_PORT.load(std::sync::atomic::Ordering::Relaxed);
    if port == 0 {
        return Ok("no TLS listener in this process".to_owned());
    }
    let g0 = listener::ca_load().gen;
    listener::RELOAD.notify_one();
    let t0 = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let c = listener::ca_load();
        if c.gen > g0 {
            if c.fp.as_deref() == Some(fp) && c.err.is_none() {
                break;
            }
            if let Some(e) = c.err {
                return Err(format!("reload: {e}"));
            }
        }
        if t0.elapsed() > RELOAD_WAIT {
            return Err("reload: the listener did not load the new certificate".to_owned());
        }
    }
    let name = name.to_owned();
    let fp = fp.to_owned();
    let roots = roots.to_vec();
    tokio::task::spawn_blocking(move || self_check(port, &name, &fp, &roots))
        .await
        .map_err(|e| format!("self-check: {e}"))?
        .map(|_| String::new())
}

/// Accepts any chain during the self-check handshake only; `self_check` then validates it itself.
/// Never use it for a real connection.
///
/// 仅供自检握手使用：先接受任何证书链，再由 `self_check` 自行校验。绝不能用于真实连接。
struct Capture;

impl rustls::client::ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::Certificate,
        _intermediates: &[rustls::Certificate],
        _server_name: &rustls::ServerName,
        _scts: &mut dyn Iterator<Item = &[u8]>,
        _ocsp: &[u8],
        _now: SystemTime,
    ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
        // Accepted here; checked below with the console's own path validation.
        Ok(rustls::client::ServerCertVerified::assertion())
    }
}

/// Connects to the local TLS port as a client naming `name` would, and
/// checks the chain it is served: the expected leaf, chaining to `roots`,
/// covering `name`.
fn self_check(port: u16, name: &str, fp: &str, roots: &[Vec<u8>]) -> Result<(), String> {
    let cfg = rustls::ClientConfig::builder()
        .with_safe_defaults()
        .with_custom_certificate_verifier(std::sync::Arc::new(Capture))
        .with_no_client_auth();
    let sn = rustls::ServerName::try_from(name).map_err(|_| format!("{name}: not a name"))?;
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), sn)
        .map_err(|e| format!("self-check: {e}"))?;
    let ip = match listener::API_BIND_IP.read().map(|g| *g) {
        Ok(Some(ip)) if !ip.is_unspecified() => ip,
        _ => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    };
    let addr = std::net::SocketAddr::new(ip, port);
    let mut sock = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("self-check: connect {addr}: {e}"))?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)
            .map_err(|e| format!("self-check: handshake: {e}"))?;
    }
    let chain: Vec<Vec<u8>> = conn
        .peer_certificates()
        .map(|c| c.iter().map(|x| x.0.clone()).collect())
        .unwrap_or_default();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let got = chain
        .first()
        .map(|d| certmgr::fingerprint(d))
        .unwrap_or_default();
    if got != fp {
        return Err(format!("self-check: served {got}, expected {fp}"));
    }
    verify_chain(&chain, roots, &[name.to_owned()]).map_err(|e| format!("self-check: {e}"))
}

// ------------------------------------------------------------------ events

/// One row of `qrd_cert_event`.
#[allow(clippy::too_many_arguments)]
pub async fn record_event(
    db: &crate::database::Database,
    kind: &str,
    cert: &str,
    from_fp: &str,
    to_fp: &str,
    not_after: &str,
    by: &str,
    result: &str,
    detail: &str,
) {
    let v: Vec<String> = [kind, cert, from_fp, to_fp, not_after, by, result, detail]
        .iter()
        .map(|s| s.chars().take(500).collect())
        .collect();
    let r = db
        .with_conn(|mut c| async move {
            sqlx::query(
                "insert into qrd_cert_event(kind, cert, from_fp, to_fp, not_after, by_user, result, detail)
                 values(?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&v[0])
            .bind(&v[1])
            .bind(&v[2])
            .bind(&v[3])
            .bind(&v[4])
            .bind(&v[5])
            .bind(&v[6])
            .bind(&v[7])
            .execute(std::ops::DerefMut::deref_mut(&mut c))
            .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::error!("certificate event: {e}");
    }
}

/// The latest certificate events, newest first.
pub async fn events(db: &crate::database::Database, limit: i64) -> Vec<Value> {
    db.with_conn(|mut c| async move {
        use sqlx::Row;
        let rows = sqlx::query(
            "select at, kind, cert, from_fp, to_fp, not_after, by_user, result, detail
             from qrd_cert_event order by id desc limit ?",
        )
        .bind(limit)
        .fetch_all(std::ops::DerefMut::deref_mut(&mut c))
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let s = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
                json!({
                    "at": r.try_get::<chrono::NaiveDateTime, _>("at").ok()
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                    "kind": s("kind"), "cert": s("cert"), "from_fp": s("from_fp"),
                    "to_fp": s("to_fp"), "not_after": s("not_after"), "by": s("by_user"),
                    "result": s("result"), "detail": s("detail"),
                })
            })
            .collect())
    })
    .await
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_name("rd.example.com"));
        assert!(valid_name("*.example.com"));
        assert!(!valid_name("localhost"));
        assert!(!valid_name("192.168.1.1"));
        assert!(!valid_name("::1"));
        assert!(!valid_name("-a.example.com"));
        assert!(!valid_name("a..example.com"));
        assert!(!valid_name("a.example.123"));
        assert!(!valid_name("a b.example.com"));
    }
}
