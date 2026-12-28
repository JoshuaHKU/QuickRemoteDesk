//! legacy 1.6.0: client side of QRDeskServer's device API.
//!
//! legacy server 1.6.0 implements the endpoints the upstream client already calls
//! (`/api/heartbeat`, `/api/sysinfo`, `/api/audit/*`) on the account API port, and
//! adds `/api/qrd/*`. That port was plain HTTP; the client now derives an HTTPS address, but
//! integrity still comes from signatures, whatever the transport:
//!
//! * requests are signed with this device's own key -- the pair whose public half
//!   it registered with the rendezvous server through `RegisterPk`;
//! * heartbeat answers are signed with the server key, verified against the `key`
//!   option every client already has. An answer that fails is not acted on.
//!
//! Message formats are shared with the server (`src/qrd.rs` there) and must stay
//! byte-identical.
//!
//! QRDeskServer 设备 API 的客户端一侧。
//!
//! * 请求用本设备自己的密钥签名，公钥就是它在 ID 服务器登记的那一把。
//! * 应答由服务器密钥签名，用每个客户端已有的 `key` 选项核对；核对不过的应答一律不执行。没有配
//!   置 `key` 就谁都不信。
//!
//! 安全边界：即使签名正确，心跳也只能设置 [`ALLOWED_REMOTE_OPTIONS`] 里的选项，因此服务器密钥泄
//! 露也不能变成对每台设备的控制。心跳和界面接口里的账号令牌只经 HTTPS 发出。不是 QRDeskServer
//! 或连不上时，设备 API 整体停用，远程连接本身不受影响。
//!
//! 消息格式与服务端（那边的 `src/qrd.rs`）共用，必须逐字节一致。

use hbb_common::tokio;
use hbb_common::{
    config::{Config, LocalConfig},
    log,
    sodiumoxide::crypto::{hash::sha256, sign},
    ResultType,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Accept a server answer at most this far from our clock.
const MAX_SKEW_SECS: i64 = 300;
const CAPS_OK_TTL: Duration = Duration::from_secs(3600);
const CAPS_FAIL_TTL: Duration = Duration::from_secs(600);

/// The only `strategy.config_options` a QRDeskServer heartbeat may set. Even a
/// correctly signed answer cannot touch passwords, approval mode and the like, so
/// a leaked server key cannot be turned into control over every device.
///
/// QRDeskServer 的心跳唯一可以设置的 `strategy.config_options`。即使签名正确，也不能碰密码、接
/// 受方式等设置。往这里加选项等于扩大服务端对每台设备的权力。
pub const ALLOWED_REMOTE_OPTIONS: &[&str] = &[OPT_BLACKLIST_IDS, OPT_BLACKLIST_IPS];
/// Server-pushed list of peer IDs refused by this host.
pub const OPT_BLACKLIST_IDS: &str = "qrd-blacklist-ids";
/// Server-pushed list of peer IP addresses refused by this host.
pub const OPT_BLACKLIST_IPS: &str = "qrd-blacklist-ips";
/// Option: this device may send wake packets for others (`N` turns it off).
pub const OPT_WAKE_PROXY: &str = "qrd-wake-proxy";

/// Capabilities a QRDeskServer advertises in its signed `/api/qrd/caps` answer.
#[derive(Clone, Debug, Default)]
pub struct Caps {
    /// Server API level.
    pub api: i64,
    /// Feature names (`update`, `audit`, `p1`, `p2`, `udp`, ...).
    pub features: Vec<String>,
    /// The server's version (`QRDeskServer` x.y.z), for the About page.
    pub version: String,
    /// b45: the server's relays (doc 17 §2.2).
    pub relays: Vec<crate::qrd_relay_probe::RelayInfo>,
    /// S6b: the backup ID servers (doc 17 §3.3).
    pub id_servers: Vec<hbb_common::config::QrdIdServer>,
    /// The server keeps `relays` and `id_servers` from whoever it does not know: an empty list
    /// says nothing then.
    pub partial: bool,
}

impl Caps {
    /// Whether the server advertises capability `f` in `/api/qrd/caps`.
    pub fn has(&self, f: &str) -> bool {
        self.features.iter().any(|x| x == f)
    }
}

lazy_static::lazy_static! {
    /// (base url, probe result, when). `None` result = not a QRDeskServer >= 1.6.
    static ref CAPS: Mutex<Option<(String, Option<Caps>, Instant)>> = Default::default();
    /// (base url, relays) of the last answer that was not `partial`.
    static ref LISTED_RELAYS: Mutex<Option<(String, Vec<crate::qrd_relay_probe::RelayInfo>)>> =
        Default::default();
    /// Wake commands this device ran as a proxy, reported on the next heartbeat.
    static ref WAKE_RESULTS: Mutex<Vec<Value>> = Default::default();
    static ref WAKE_SEEN: Mutex<HashMap<String, Instant>> = Default::default();
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The bytes this device signs for a request (`QRD1Q`...). Byte-identical to the server.
/// Legacy Sig1 format: since b39 the client only sends Sig2
/// ([`request_message_v2`]); kept for the tests that pin the server format.
#[cfg(test)]
pub fn request_message(method: &str, path: &str, ts: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "QRD1Q\n{}\n{}\n{}\n{}",
        method,
        path,
        ts,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// The request message with the nonce inside (`X-Qrd-Sig2`), so the
/// server can refuse a replay. Byte-identical to the server.
///
/// 待签名的请求内容，含随机数（`X-Qrd-Sig2`），让服务端能拒绝重放。与服务端逐字节一致。
pub fn request_message_v2(method: &str, path: &str, ts: &str, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "QRD2Q\n{}\n{}\n{}\n{}\n{}",
        method,
        path,
        ts,
        nonce,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// The bytes the server signs for an answer (`QRD1R`...).
pub fn response_message(path: &str, ts: &str, body: &[u8]) -> Vec<u8> {
    format!("QRD1R\n{}\n{}\n{}", path, ts, hex(&sha256::hash(body).0)).into_bytes()
}

/// 1.8 (signed caps): a response bound to the request's device id and nonce.
///
/// 应答内容，绑定请求的设备 ID 和随机数，因此旧应答或给别的设备的应答都不能冒充。
pub fn response_message_v2(
    path: &str,
    ts: &str,
    device_id: &str,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    format!(
        "QRD2R\n{}\n{}\n{}\n{}\n{}",
        path,
        ts,
        device_id,
        nonce,
        hex(&sha256::hash(body).0)
    )
    .into_bytes()
}

/// 32 lowercase hex chars (16 random bytes) for `X-Qrd-Nonce`.
pub fn new_nonce() -> String {
    hex(&hbb_common::sodiumoxide::randombytes::randombytes(16))
}

/// The account API base this device talks to, derived the same way upstream
/// derives it (explicit `api-server`, else HTTPS on the rendezvous host with
/// port + 4, see `common::get_api_server`). Empty for the public RustDesk servers.
pub fn base_url() -> String {
    // S6b (doc 17 §3.3): a backup's API while the primary is unreachable.
    let url = crate::qrd_id_servers::active_api(crate::common::get_api_server(
        Config::get_option("api-server"),
        Config::get_option("custom-rendezvous-server"),
    ));
    if url.is_empty() || crate::is_public(&url) {
        return "".to_owned();
    }
    url
}

/// Path part of `url` (what gets signed); empty if it does not parse.
fn path_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| u.path().to_owned())
        .unwrap_or_default()
}

/// `url` up to (not including) `/api/`, the key of the capabilities cache.
fn base_of(url: &str) -> String {
    match url.find("/api/") {
        Some(i) => url[..i].to_owned(),
        None => url.trim_end_matches('/').to_owned(),
    }
}

/// Cached capabilities for `base`, probing if unknown or stale.
pub async fn caps_for(base: &str) -> Option<Caps> {
    if base.is_empty() {
        return None;
    }
    {
        let c = CAPS.lock().unwrap();
        if let Some((b, caps, at)) = c.as_ref() {
            let ttl = if caps.as_ref().is_some_and(|c| !c.partial) {
                CAPS_OK_TTL
            } else {
                CAPS_FAIL_TTL
            };
            if b == base && at.elapsed() < ttl {
                return caps.clone();
            }
        }
    }
    let mut caps = probe(base).await;
    if let Some(c) = &caps {
        note_rdv_proof(
            c.features.iter().any(|f| f == "p1"),
            c.features.iter().any(|f| f == "p2"),
        );
    }
    note_p2p(caps.as_ref());
    if let Some(c) = caps.as_mut() {
        keep_listed_relays(&mut LISTED_RELAYS.lock().unwrap(), base, c);
        if !c.partial {
            // S6b: signed by the server key, so the list is trusted as is.
            crate::qrd_id_servers::note_caps(&c.id_servers);
        }
    }
    match &caps {
        Some(c) => log::info!(
            "qrd_api: {base} is QRDeskServer api={} {:?}",
            c.api,
            c.features
        ),
        None => log::info!("qrd_api: {base} is not a QRDeskServer (device API off)"),
    }
    *CAPS.lock().unwrap() = Some((base.to_owned(), caps.clone(), Instant::now()));
    caps
}

/// A `partial` answer is not a list without relays: the ones known stay. A full one replaces
/// them, also with nothing.
fn keep_listed_relays(
    listed: &mut Option<(String, Vec<crate::qrd_relay_probe::RelayInfo>)>,
    base: &str,
    caps: &mut Caps,
) {
    if !caps.partial {
        *listed = Some((base.to_owned(), caps.relays.clone()));
    } else if let Some((_, relays)) = listed.as_ref().filter(|(b, _)| b == base) {
        caps.relays = relays.clone();
    }
}

/// The server may know this device now (signed in, bound): ask again if it held something back.
pub fn retry_partial_caps() {
    let mut c = CAPS.lock().unwrap();
    if matches!(c.as_ref(), Some((_, Some(caps), _)) if caps.partial) {
        *c = None;
    }
}

/// The proof format to send: p2 (names this device) when the server takes
/// it, else p1, else none.
fn rdv_proof_mode(p1: bool, p2: bool, has_rdv: bool) -> &'static str {
    match (has_rdv, p2, p1) {
        (false, _, _) => "",
        (true, true, _) => "p2",
        (true, false, true) => "p1",
        _ => "",
    }
}

/// Split signalling credential, step 2: follow the server's signed caps. Sessions signed in before the
/// server took proofs switch to them here; a server without `p1` (rolled back)
/// gets none, and no token instead (`rdv_credential`).
///
/// 按服务端签名的能力表选用证明格式；服务端不支持 `p1`（回退了版本）时什么都不发，也不改发令牌
/// （见 `rdv_credential`）。
fn note_rdv_proof(p1: bool, p2: bool) {
    use super::qrd_auth::{OPT_RDV_CAPS, OPT_RDV_PROOF, OPT_RDV_TOKEN};
    let caps = super::qrd_auth::proof_caps_value(p1, p2);
    if LocalConfig::get_option(OPT_RDV_CAPS) != caps {
        LocalConfig::set_option_fresh(OPT_RDV_CAPS.to_owned(), caps.to_owned());
    }
    let want = rdv_proof_mode(p1, p2, !LocalConfig::get_option(OPT_RDV_TOKEN).is_empty());
    if LocalConfig::get_option(OPT_RDV_PROOF) != want {
        LocalConfig::set_option_fresh(OPT_RDV_PROOF.to_owned(), want.to_owned());
        log::info!(
            "qrd_api: signalling proofs {}",
            if want.is_empty() { "off" } else { want }
        );
    }
}

/// LocalConfig: which P2P helpers the configured server provides, from its
/// signed caps (`udp` = UDP NAT test and punch forwarding, `ipv6` = IPv6
/// address forwarding), comma separated. Read by `crate::get_local_option` to
/// default "Enable UDP hole punching" / "Enable IPv6 P2P connection" to on
/// for a server that supports them; an explicit choice always wins.
pub const OPT_SERVER_P2P: &str = "qrd-server-p2p";

/// Stores which P2P helpers (`udp`, `ipv6`) the server advertises in
/// [`OPT_SERVER_P2P`], writing only on change.
fn note_p2p(caps: Option<&Caps>) {
    let v = caps
        .map(|c| {
            ["udp", "ipv6"]
                .iter()
                .filter(|f| c.has(f))
                .copied()
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    if LocalConfig::get_option(OPT_SERVER_P2P) != v {
        LocalConfig::set_option_fresh(OPT_SERVER_P2P.to_owned(), v);
    }
}

/// Whether the configured server advertised P2P helper `f` (`udp`, `ipv6`).
pub fn server_p2p(f: &str) -> bool {
    LocalConfig::get_option(OPT_SERVER_P2P)
        .split(',')
        .any(|x| x == f)
}

/// The server version from the cached caps, empty when not known yet (no
/// probe: the About page reads what the window-start refresh fetched).
pub fn cached_server_version() -> String {
    match CAPS.lock().unwrap().as_ref() {
        Some((_, Some(c), _)) => c.version.clone(),
        _ => String::new(),
    }
}

/// The relays the cached caps list (b50, settings page); empty when none
/// are cached.
pub fn cached_relays() -> Vec<crate::qrd_relay_probe::RelayInfo> {
    match CAPS.lock().unwrap().as_ref() {
        Some((_, Some(c), _)) => c.relays.clone(),
        _ => Vec::new(),
    }
}

/// Drops the cached caps, so the next use fetches them again (1.7.0: a server
/// upgraded in the last hour would otherwise go unnoticed that long).
pub fn forget_caps() {
    *CAPS.lock().unwrap() = None;
}

/// Fetches `/api/qrd/caps` from `base`; None unless the answer is a success
/// with a valid server signature. Signed by this device, because the server may tell its
/// relays and backup servers only to devices bound to an account; the ID and the signature go
/// in headers, never in the URL.
///
/// 取 `base` 的能力表；没有有效的服务端签名就返回 None。请求带本设备签名：服务端可能只把中继和备用
/// 服务器告诉已绑定账号的设备。ID 和签名只放在请求头里，不进 URL。
async fn probe(base: &str) -> Option<Caps> {
    let url = format!("{base}/api/qrd/caps");
    let client = match super::create_api_client_async(&url) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("qrd_api: no API client: {e}");
            return None;
        }
    };
    let signed = sign_caps_request();
    let resp = with_signature(client.get(&url), signed.as_ref())
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| {
            log::debug!("qrd_api: caps probe failed: {e}");
            crate::qrd_id_servers::note_api_failure(&url);
        })
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let (rts, rsig) = sig_headers(resp.headers());
    let v2 = is_sig_v2(resp.headers());
    let body = resp.bytes().await.ok()?;
    parse_caps(&rts, &rsig, &body, |path, ts, sig, body| {
        match signed.as_ref().filter(|_| v2) {
            Some(s) => verify_server_v2(path, ts, &s.id, &s.nonce, sig, body),
            None => verify_server(path, ts, sig, body),
        }
    })
}

/// This device's signature under a caps request, with a nonce of its own each time. None
/// without a key to check the answer with: such a server is not told who asks.
pub fn sign_caps_request() -> Option<RequestSig> {
    if Config::get_option("key").is_empty() {
        return None;
    }
    sign_request_v2("GET", "/api/qrd/caps", b"")
        .map_err(|e| log::warn!("qrd_api: caps request not signed: {e}"))
        .ok()
        .filter(|s| !s.id.is_empty())
}

/// Adds the signature headers to a request.
pub fn with_signature(
    rb: reqwest::RequestBuilder,
    s: Option<&RequestSig>,
) -> reqwest::RequestBuilder {
    match s {
        Some(s) => rb
            .header("X-Qrd-Id", &s.id)
            .header("X-Qrd-Ts", &s.ts)
            .header("X-Qrd-Sig2", &s.sig2)
            .header("X-Qrd-Nonce", &s.nonce),
        None => rb,
    }
}

/// Whether an answer says that its signature is of the kind bound to the request (QRD2R).
pub fn is_sig_v2(h: &reqwest::header::HeaderMap) -> bool {
    h.get("x-qrd-sig-v").is_some_and(|v| v.as_bytes() == b"2")
}

/// 1.8 (anti-downgrade): caps count only when signed by the configured server key (QRD2R when
/// the server knows this device, else QRD1R), so a forged answer cannot claim or deny QRDeskServer features.
///
/// 能力列表只有用配置的服务器密钥签名才算数（服务端认识本设备时是 QRD2R，否则 QRD1R），伪造的应答既不能谎称也不能否认某项功能，
/// 从而防止被诱导降级。
fn parse_caps(
    ts: &str,
    sig: &str,
    body: &[u8],
    verify: impl Fn(&str, &str, &str, &[u8]) -> bool,
) -> Option<Caps> {
    if !verify("/api/qrd/caps", ts, sig, body) {
        log::warn!("qrd_api: caps answer is not signed by the server key, ignored");
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    if v["server"].as_str() != Some("QRDeskServer") {
        return None;
    }
    let api = v["api"].as_i64().unwrap_or(0);
    if api < 2 {
        return None;
    }
    Some(Caps {
        api,
        version: v["version"].as_str().unwrap_or("").to_owned(),
        partial: v["partial"].as_bool().unwrap_or(false),
        relays: crate::qrd_relay_probe::parse_relays(&v["relays"]),
        id_servers: crate::qrd_id_servers::parse_caps(&v["id_servers"]),
        features: v["features"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_owned()))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// Does `url` (any endpoint under the account API) belong to a QRDeskServer that
/// offers `feature`?
pub async fn is_qrd_url(url: &str, feature: &str) -> bool {
    caps_for(&base_of(url))
        .await
        .map(|c| c.has(feature))
        .unwrap_or(false)
}

/// An HTTP answer from the server, with its signature check result.
pub struct SignedResponse {
    /// HTTP status.
    pub status: u16,
    /// Response body as text.
    pub body: String,
    /// Whether the answer carried a valid server signature.
    pub verified: bool,
}

/// `(X-Qrd-Id, X-Qrd-Ts, X-Qrd-Sig)` for a request signed with this device's key
/// (legacy Sig1; only the interop tests still use it, see [`sign_request_v2`]).
#[cfg(test)]
pub fn sign_request(method: &str, path: &str, body: &[u8]) -> ResultType<(String, String, String)> {
    let kp = Config::get_key_pair();
    let sk = sign::SecretKey::from_slice(&kp.0)
        .ok_or_else(|| hbb_common::anyhow::anyhow!("no device key"))?;
    let ts = now_secs().to_string();
    let sig = sign::sign_detached(&request_message(method, path, &ts, body), &sk);
    Ok((Config::get_id(), ts, crate::encode64(sig.to_bytes())))
}

/// Signed request headers: the QRD2Q signature, which binds `nonce`.
///
/// b39: the legacy QRD1Q `X-Qrd-Sig` header is no longer sent. b38 servers
/// accept a request that carries only `X-Qrd-Sig2`; older servers required the
/// legacy header and would answer 401 "unsigned".
pub struct RequestSig {
    /// `X-Qrd-Id`: this device's ID.
    pub id: String,
    /// `X-Qrd-Ts`: unix seconds.
    pub ts: String,
    /// `X-Qrd-Sig2`: base64 signature of the QRD2Q message (covers `nonce`).
    pub sig2: String,
    /// `X-Qrd-Nonce`.
    pub nonce: String,
}

/// Sign a request with this device's key, under a fresh nonce.
///
/// 用本设备的密钥签名一个请求，每次都用新的随机数。
pub fn sign_request_v2(method: &str, path: &str, body: &[u8]) -> ResultType<RequestSig> {
    let kp = Config::get_key_pair();
    let sk = sign::SecretKey::from_slice(&kp.0)
        .ok_or_else(|| hbb_common::anyhow::anyhow!("no device key"))?;
    Ok(sign_with(
        &sk,
        Config::get_id(),
        &now_secs().to_string(),
        &new_nonce(),
        method,
        path,
        body,
    ))
}

/// Signs the QRD2Q request message with `sk`.
fn sign_with(
    sk: &sign::SecretKey,
    id: String,
    ts: &str,
    nonce: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> RequestSig {
    let sig2 = sign::sign_detached(&request_message_v2(method, path, ts, nonce, body), sk);
    RequestSig {
        id,
        ts: ts.to_owned(),
        sig2: crate::encode64(sig2.to_bytes()),
        nonce: nonce.to_owned(),
    }
}

/// `(X-Qrd-Ts, X-Qrd-Sig)` of a server answer, empty when missing.
fn sig_headers(h: &reqwest::header::HeaderMap) -> (String, String) {
    let get = |k: &str| {
        h.get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    (get("x-qrd-ts"), get("x-qrd-sig"))
}

/// Signed GET (1.7.0 update download), optionally resuming at `from` bytes.
/// The payload is checked against the signed release manifest, not here.
///
/// 带签名的 GET（下载更新），可从 `from` 字节处续传。内容不在这里核对，由调用者按签名的发布清单
/// 核对。
pub async fn get_signed(url: &str, from: u64) -> ResultType<reqwest::Response> {
    let rs = sign_request_v2("GET", &path_of(url), b"")?;
    let client = super::create_api_client_async(url)?;
    let mut rb = client
        .get(url)
        .header("X-Qrd-Id", rs.id)
        .header("X-Qrd-Ts", rs.ts)
        .header("X-Qrd-Sig2", rs.sig2)
        .header("X-Qrd-Nonce", rs.nonce)
        .timeout(Duration::from_secs(3600));
    if from > 0 {
        rb = rb.header("Range", format!("bytes={from}-"));
    }
    Ok(rb.send().await?)
}

/// POST `body` to `url` with this device's signature.
///
/// 用本设备的签名 POST `body`。调用者在按应答行事之前必须检查 `verified`；它只对绑定本次请求的
/// 签名为真。
pub async fn post_signed(url: &str, body: String) -> ResultType<SignedResponse> {
    let path = path_of(url);
    let RequestSig {
        id,
        ts,
        sig2,
        nonce,
    } = sign_request_v2("POST", &path, body.as_bytes())?;
    let client = super::create_api_client_async(url)?;
    let resp = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Qrd-Id", &id)
        .header("X-Qrd-Ts", ts)
        .header("X-Qrd-Sig2", sig2)
        .header("X-Qrd-Nonce", &nonce)
        .body(body)
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| {
            crate::qrd_id_servers::note_api_failure(url);
            e
        })?;
    let status = resp.status().as_u16();
    if crate::qrd_id_servers::is_server_failure(Some(status)) {
        crate::qrd_id_servers::note_api_failure(url);
    }
    let (rts, rsig) = sig_headers(resp.headers());
    let sig_v2 = is_sig_v2(resp.headers());
    let body = resp.text().await?;
    // 1.8 (signed caps): only an answer bound to this request (QRD2R) is trusted.
    let verified = sig_v2 && verify_server_v2(&path, &rts, &id, &nonce, &rsig, body.as_bytes());
    Ok(SignedResponse {
        status,
        body,
        verified,
    })
}

/// Check a server answer against the configured `key`. No key means no trust:
/// the public RustDesk key would not match our server anyway.
///
/// 用配置的 `key` 核对服务端应答，时间偏差不得超过 5 分钟。没有 `key` 就不信任任何应答。
pub fn verify_server(path: &str, ts: &str, sig_b64: &str, body: &[u8]) -> bool {
    let key = Config::get_option("key");
    if key.is_empty() || ts.is_empty() || sig_b64.is_empty() {
        return false;
    }
    let Ok(t) = ts.parse::<i64>() else {
        return false;
    };
    if (now_secs() - t).abs() > MAX_SKEW_SECS {
        log::warn!(
            "qrd_api: server answer timestamp off by {} s",
            now_secs() - t
        );
        return false;
    }
    verify_with(&key, path, ts, sig_b64, body)
}

/// Verify a v1 answer signature with the server key `key_b64`.
pub fn verify_with(key_b64: &str, path: &str, ts: &str, sig_b64: &str, body: &[u8]) -> bool {
    verify_message(key_b64, sig_b64, &response_message(path, ts, body))
}

/// Whether `sig_b64` is a valid signature of `msg` by the server key `key_b64`.
///
/// `sig_b64` 是否为服务器密钥 `key_b64` 对 `msg` 的有效签名。
fn verify_message(key_b64: &str, sig_b64: &str, msg: &[u8]) -> bool {
    let Some(pk) = crate::common::get_rs_pk(key_b64) else {
        return false;
    };
    let Ok(sig) = crate::decode64(sig_b64) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, msg, &pk)
}

/// Whether a server answer's timestamp is within [`MAX_SKEW_SECS`] of our
/// clock (stale or replayed answers are refused).
///
/// 应答时间与本机相差是否在 [`MAX_SKEW_SECS`] 内，过期或重放的应答不收。
fn ts_fresh(ts: &str) -> bool {
    let Ok(t) = ts.parse::<i64>() else {
        return false;
    };
    if (now_secs() - t).abs() > MAX_SKEW_SECS {
        log::warn!(
            "qrd_api: server answer timestamp off by {} s",
            now_secs() - t
        );
        return false;
    }
    true
}

/// QRD2R check against the configured `key`.
///
/// 用配置的 `key` 核对 QRD2R 应答；没有随机数或时间过旧都不通过。
pub fn verify_server_v2(
    path: &str,
    ts: &str,
    device_id: &str,
    nonce: &str,
    sig_b64: &str,
    body: &[u8],
) -> bool {
    let key = Config::get_option("key");
    if key.is_empty() || sig_b64.is_empty() || nonce.is_empty() || !ts_fresh(ts) {
        return false;
    }
    verify_with_v2(&key, path, ts, device_id, nonce, sig_b64, body)
}

/// Verify a v2 answer signature (bound to this device id and the request nonce).
///
/// 校验 v2 应答签名（绑定本机 ID 和请求随机数）。
pub fn verify_with_v2(
    key_b64: &str,
    path: &str,
    ts: &str,
    device_id: &str,
    nonce: &str,
    sig_b64: &str,
    body: &[u8],
) -> bool {
    verify_message(
        key_b64,
        sig_b64,
        &response_message_v2(path, ts, device_id, nonce, body),
    )
}

/// Keep only the options a QRDeskServer may set remotely.
///
/// 只保留 QRDeskServer 可以远程设置的选项，其余丢弃并记日志。
pub fn filter_remote_options(opts: &mut HashMap<String, String>) {
    let before = opts.len();
    opts.retain(|k, _| ALLOWED_REMOTE_OPTIONS.contains(&k.as_str()));
    if opts.len() != before {
        log::warn!(
            "qrd_api: ignored {} option(s) a server answer tried to set",
            before - opts.len()
        );
    }
}

// ------------------------------------------------------------------ sysinfo extras

/// Hardware MACs only: locally administered addresses (second-lowest bit of the
/// first octet) are virtual adapters, VPN taps and randomised Wi-Fi addresses.
pub fn usable_mac(mac: &str) -> bool {
    let h: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if h.len() != 12 || h.chars().all(|c| c == '0') {
        return false;
    }
    u8::from_str_radix(&h[0..2], 16)
        .map(|b| b & 0x02 == 0)
        .unwrap_or(false)
}

const SKIP_IF_PREFIX: &[&str] = &[
    "lo", "utun", "awdl", "llw", "bridge", "vmnet", "vboxnet", "docker", "veth", "tap", "tun",
    "zt", "ap", "anpi", "gif", "stf",
];

/// macOS: device -> (hardware port name, MAC) from `networksetup`. default-net
/// 0.14 reads the link-layer address wrongly on macOS (en0 came back as
/// 07:00:06:03:06:00 on mac-1, 2026-11-29) and reports Wi-Fi as Ethernet, so
/// both come from here instead. Cached, since it shells out.
#[cfg(target_os = "macos")]
fn hardware_ports() -> HashMap<String, (String, String)> {
    lazy_static::lazy_static! {
        static ref CACHE: Mutex<Option<(HashMap<String, (String, String)>, Instant)>> = Default::default();
    }
    if let Some((m, at)) = CACHE.lock().unwrap().as_ref() {
        if at.elapsed() < Duration::from_secs(3600) {
            return m.clone();
        }
    }
    let mut map = HashMap::new();
    if let Ok(out) = std::process::Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let (mut port, mut dev) = (String::new(), String::new());
        for line in text.lines() {
            if let Some(p) = line.strip_prefix("Hardware Port: ") {
                port = p.trim().to_owned();
                dev.clear();
            } else if let Some(d) = line.strip_prefix("Device: ") {
                dev = d.trim().to_owned();
            } else if let Some(m) = line.strip_prefix("Ethernet Address: ") {
                if !dev.is_empty() {
                    map.insert(dev.clone(), (port.clone(), m.trim().to_lowercase()));
                }
            }
        }
    }
    *CACHE.lock().unwrap() = Some((map.clone(), Instant::now()));
    map
}

/// Whether `i` is a wired adapter (a hint for Wake-on-LAN, see `wol_hint`): the
/// hardware port on macOS, no `wireless` entry on Linux, else the adapter type.
fn is_wired(i: &default_net::Interface) -> bool {
    #[cfg(target_os = "macos")]
    {
        return hardware_ports()
            .get(&i.name)
            .map(|(port, _)| !(port.contains("Wi-Fi") || port.contains("AirPort")))
            .unwrap_or(false);
    }
    #[cfg(target_os = "linux")]
    {
        return !std::path::Path::new(&format!("/sys/class/net/{}/wireless", i.name)).exists();
    }
    #[allow(unreachable_code)]
    {
        use default_net::interface::InterfaceType;
        matches!(
            i.if_type,
            InterfaceType::Ethernet
                | InterfaceType::GigabitEthernet
                | InterfaceType::FastEthernetT
                | InterfaceType::FastEthernetFx
        )
    }
}

/// `[{mac, ipv4, prefix, wired}]` for physical-looking, configured interfaces.
pub fn collect_nics() -> Vec<Value> {
    let mut out = Vec::new();
    for i in crate::qrd_ifaces::get().iter() {
        let lname = i.name.to_lowercase();
        if SKIP_IF_PREFIX.iter().any(|p| lname.starts_with(p)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        let mac = hardware_ports().get(&i.name).map(|(_, m)| m.clone());
        #[cfg(not(target_os = "macos"))]
        let mac = i.mac_addr.as_ref().map(|m| m.to_string().to_lowercase());
        let Some(mac) = mac else {
            continue;
        };
        if !usable_mac(&mac) {
            continue;
        }
        let Some(v4) = i
            .ipv4
            .iter()
            .find(|n| !n.addr.is_loopback() && !n.addr.is_link_local())
        else {
            continue;
        };
        out.push(json!({
            "mac": mac,
            "ipv4": v4.addr.to_string(),
            "prefix": v4.prefix_len,
            "wired": is_wired(i),
            "name": i.name,
        }));
    }
    out
}

/// Best-effort "can this machine be woken" hints.
pub fn wol_hint(nics: &[Value]) -> Value {
    let wired = nics.iter().any(|n| n["wired"].as_bool().unwrap_or(false));
    let mut v = json!({ "wired": wired });
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("/usr/bin/pmset")
        .arg("-g")
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        if let Some(line) = text.lines().find(|l| l.trim_start().starts_with("womp")) {
            v["magic"] = json!(line.split_whitespace().nth(1) == Some("1"));
        }
    }
    #[cfg(windows)]
    {
        v["magic"] = windows_magic_packet();
    }
    v
}

/// Windows: whether any physical adapter that is up has Wake-on-Magic-Packet
/// enabled (`null` when PowerShell gave no answer). Cached for six hours.
#[cfg(windows)]
fn windows_magic_packet() -> Value {
    // Get-NetAdapterPowerManagement exposes WakeOnMagicPacket. PowerShell is
    // slow to start, so cache for six hours.
    lazy_static::lazy_static! {
        static ref CACHE: Mutex<Option<(Value, Instant)>> = Default::default();
    }
    if let Some((v, at)) = CACHE.lock().unwrap().as_ref() {
        if at.elapsed() < Duration::from_secs(6 * 3600) {
            return v.clone();
        }
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let v = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-NetAdapter -Physical | ? Status -eq Up | Get-NetAdapterPowerManagement -ErrorAction SilentlyContinue | ? WakeOnMagicPacket -eq 'Enabled' | Measure-Object).Count",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<i64>().ok())
        .map(|n| json!(n > 0))
        .unwrap_or(Value::Null);
    *CACHE.lock().unwrap() = Some((v.clone(), Instant::now()));
    v
}

/// Capabilities this client build supports, sent with sysinfo.
pub fn qrd_caps() -> Vec<&'static str> {
    let mut v = Vec::new();
    if Config::get_option(OPT_WAKE_PROXY) != "N" {
        v.push("wake_proxy");
    }
    v
}

// ------------------------------------------------------------------ wake proxy

/// Wake results delivered by heartbeats since the last call.
pub fn take_wake_results() -> Vec<Value> {
    std::mem::take(&mut *WAKE_RESULTS.lock().unwrap())
}

/// Put results back when the heartbeat carrying them failed.
pub fn requeue_wake_results(mut v: Vec<Value>) {
    if v.is_empty() {
        return;
    }
    let mut r = WAKE_RESULTS.lock().unwrap();
    v.append(&mut r);
    *r = v;
}

/// Directed broadcast for `ip/prefix`, e.g. 192.168.1.255 for 192.168.1.10/24.
pub fn directed_broadcast(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let p = prefix.min(32) as u32;
    let host = if p == 32 { 0 } else { u32::MAX >> p };
    Ipv4Addr::from(u32::from(ip) | host)
}

/// Whether `a` and `b` share the first `prefix` bits (0 = never).
pub(crate) fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let p = prefix.min(32) as u32;
    if p == 0 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - p).unwrap_or(0);
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

/// Run wake commands from a verified heartbeat answer, off the heartbeat task.
///
/// 在后台执行已验证的心跳应答里的唤醒命令。同一任务 10 分钟内只执行一次；本机关闭了代唤醒时只报
/// 告、不发送。
pub fn run_wake_commands(cmds: Vec<Value>) {
    if Config::get_option(OPT_WAKE_PROXY) == "N" {
        let mut r = WAKE_RESULTS.lock().unwrap();
        for c in cmds {
            r.push(json!({"task": c["task"], "sent": 0, "error": "proxy disabled"}));
        }
        return;
    }
    std::thread::spawn(move || {
        for c in cmds {
            let task = c["task"].as_str().unwrap_or("").to_owned();
            {
                let mut seen = WAKE_SEEN.lock().unwrap();
                seen.retain(|_, t| t.elapsed() < Duration::from_secs(600));
                if seen.insert(task.clone(), Instant::now()).is_some() {
                    continue;
                }
            }
            let (sent, err) = send_magic(&c);
            log::info!("qrd_api: wake task {task}: sent {sent} packet(s) {err}");
            WAKE_RESULTS
                .lock()
                .unwrap()
                .push(json!({"task": task, "sent": sent, "error": err}));
        }
    });
}

/// MACs of a wake command (`{"macs": [...], "subnets": [{"ip","prefix"}]}`).
fn wake_macs(c: &Value) -> Vec<wol::MacAddr> {
    c["macs"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m.as_str())
                .filter_map(|m| m.replace('-', ":").parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Local interfaces that sit in one of the command's subnets, as
/// (bind address, directed broadcast). Subnets may be objects
/// (`{"ip","prefix"}`, server wake commands) or "a.b.c.d/p" strings (roster).
fn wake_routes(c: &Value) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let targets: Vec<(Ipv4Addr, u8)> = c["subnets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| match s.as_str() {
                    Some(t) => {
                        let (ip, p) = t.split_once('/').unwrap_or((t, "24"));
                        Some((ip.parse().ok()?, p.parse().ok()?))
                    }
                    None => Some((
                        s["ip"].as_str()?.parse().ok()?,
                        s["prefix"].as_u64().unwrap_or(24) as u8,
                    )),
                })
                .collect()
        })
        .unwrap_or_default();
    let mut routes = Vec::new();
    for i in crate::qrd_ifaces::get().iter() {
        for n in &i.ipv4 {
            if n.addr.is_loopback() {
                continue;
            }
            if targets
                .iter()
                .any(|(t, p)| same_subnet(n.addr, *t, (*p).min(n.prefix_len)))
            {
                routes.push((n.addr, directed_broadcast(n.addr, n.prefix_len)));
            }
        }
    }
    routes
}

/// Unified wake, local half: how many local routes reach the device
/// (`dry`), or send the magic packet over them. Uses the server roster's MACs
/// and subnets first, then LAN discovery. Never sends out of interfaces that
/// are not on the device's subnet: across a router only the server's proxy can
/// wake it.
pub fn local_wake(id: &str, c: &Value, dry: bool) -> usize {
    let routes = if wake_macs(c).is_empty() {
        Vec::new()
    } else {
        wake_routes(c)
    };
    let lan = crate::lan::lan_wol(id, true);
    if dry {
        return routes.len() + lan;
    }
    let mut n = 0;
    if !routes.is_empty() {
        n += send_magic(c).0 as usize;
    }
    if lan > 0 {
        n += crate::lan::lan_wol(id, false);
    }
    log::info!("wake {id}: {n} packet(s) sent from this machine");
    n
}

/// Sends magic packets for wake command `c` to each of its MACs over every
/// usable route, three rounds. Returns packets sent, and the last error when
/// none went out.
fn send_magic(c: &Value) -> (i64, String) {
    let macs = wake_macs(c);
    if macs.is_empty() {
        return (0, "no usable MAC".to_owned());
    }
    let routes = wake_routes(c);
    let mut sent = 0;
    let mut last_err = String::new();
    for round in 0..3 {
        for mac in &macs {
            let attempts: Vec<(Option<IpAddr>, Option<IpAddr>)> = if routes.is_empty() {
                vec![(None, None)]
            } else {
                routes
                    .iter()
                    .flat_map(|(bind, bc)| {
                        [
                            (None, Some(IpAddr::V4(*bind))),
                            (Some(IpAddr::V4(*bc)), Some(IpAddr::V4(*bind))),
                        ]
                    })
                    .collect()
            };
            for (bc, bind) in attempts {
                match wol::send_wol(*mac, bc, bind) {
                    Ok(_) => sent += 1,
                    Err(e) => last_err = e.to_string(),
                }
            }
        }
        if round < 2 {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    (sent, if sent > 0 { String::new() } else { last_err })
}

// ------------------------------------------------------------------ user API (UI)

/// Whether [`user_api`] may request `path`, so that it cannot be turned into a
/// general HTTP client carrying the account's token.
///
/// QRDesk b33: the URL parser resolves `%2e%2e` and `.%2e` to `..`, so
/// a prefix check alone let `/api/qrd/%2e%2e/x` reach `/api/x` with the token.
/// No percent escapes, backslashes or dot segments; the path must stay under
/// `/api/qrd/` after the parser has normalised it.
///
/// [`user_api`] 能否请求 `path`，避免它变成带着账号令牌的通用 HTTP 客户端。URL 解析器会把
/// `%2e%2e` 还原成 `..`，只查前缀会被绕过，所以路径部分不许有百分号转义、反斜杠和点路径段，并且
/// 规范化之后仍须在 `/api/qrd/` 之下。
fn user_api_path_ok(path: &str) -> bool {
    // The query may carry percent-encoded values; the path part may not.
    let p = path.split(['?', '#']).next().unwrap_or("");
    if !p.starts_with("/api/qrd/")
        || path.contains("..")
        || path.contains('#')
        || p.contains('%')
        || path.contains('\\')
        || p.split('/').any(|s| s == ".")
    {
        return false;
    }
    match url::Url::parse("https://h.invalid").and_then(|b| b.join(path)) {
        Ok(u) => u.host_str() == Some("h.invalid") && u.path().starts_with("/api/qrd/"),
        Err(_) => false,
    }
}

/// For the Flutter UI (flutter_ffi.rs `main_get_common("qrd-user-api:<json>")`):
/// one call to QRDeskServer's `/api/qrd/*` with the signed-in account's token.
/// `req` = `{"method":"GET"|"POST","path":"/api/qrd/...","body":{...}}`. Answers
/// `{"status":n,"body":...}` or `{"error":{"code":..,"detail":..}}` (1.8 UI error mapping:
/// the UI shows a translated message for `code` and only logs `detail`, which
/// may contain the server URL). Only `/api/qrd/*` paths are allowed and the Bearer
/// token is sent only over HTTPS.
///
/// 供 Flutter 界面用已登录账号的令牌调用 `/api/qrd/*`。只允许该路径之下的请求，令牌只经 HTTPS
/// 发出。界面按 `code` 显示翻译后的提示，`detail` 可能含服务器地址，只写日志。
pub async fn user_api(req: &str) -> Value {
    let v: Value = match serde_json::from_str(req) {
        Ok(v) => v,
        Err(e) => return api_error("bad_request", &e.to_string()),
    };
    let method = v["method"].as_str().unwrap_or("GET").to_uppercase();
    let path = v["path"].as_str().unwrap_or("");
    if !user_api_path_ok(path) {
        return api_error("forbidden", "path not allowed");
    }
    let base = base_url();
    if caps_for(&base).await.is_none() {
        return api_error("qrd_api_unavailable", "");
    }
    let token = hbb_common::config::LocalConfig::get_option("access_token");
    if token.is_empty() {
        return api_error("not_logged_in", "");
    }
    let url = format!("{base}{path}");
    if !super::api_url_is_secure(&url) {
        // Never send the Bearer token over plain HTTP.
        return api_error("insecure_api_server", &base);
    }
    let client = match super::create_api_client_async(&url) {
        Ok(c) => c,
        Err(e) => return api_error("transport", &e.to_string()),
    };
    let rb = if method == "POST" {
        client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(v["body"].to_string())
    } else {
        client.get(&url)
    };
    match rb
        .header("Authorization", format!("Bearer {token}"))
        .timeout(Duration::from_secs(15))
        .send()
        .await
    {
        Ok(r) => {
            let status = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            let body = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
            json!({"status": status, "body": body})
        }
        Err(e) => api_error(
            if e.is_timeout() || e.is_connect() {
                "offline"
            } else {
                "transport"
            },
            &e.to_string(),
        ),
    }
}

/// UI error mapping: the one error shape `user_api` answers itself. A new code
/// must be added to client/flutter/test/qrd_error_codes_test.dart (and, if the
/// user can act on it, to `kQrdErrorCodes` and every language as `qrd_err_<code>`).
fn api_error(code: &str, detail: &str) -> Value {
    json!({"error": {"code": code, "detail": detail}})
}

/// UI error mapping / split signalling credential step 2: probe the server once from the UI process. On Windows the
/// `--server` runs as SYSTEM and records `qrd-rdv-proof` in SYSTEM's config,
/// so a window signed in before proofs existed would never switch to them.
pub fn refresh_caps_in_background() {
    std::thread::spawn(|| {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async {
            let base = base_url();
            if !base.is_empty() {
                caps_for(&base).await;
            }
        });
    });
}

/// UI error mapping: what the update card should say when the device API is not usable,
/// without probing (the `--server` probes on its own schedule). "" = fine or
/// not known yet.
pub fn unavailable_reason() -> &'static str {
    let base = base_url();
    if base.is_empty() {
        return "no_server";
    }
    match CAPS.lock().unwrap().as_ref() {
        Some((b, None, _)) if *b == base => "not_qrd",
        Some((b, Some(c), _)) if *b == base && !c.features.iter().any(|f| f == "update") => {
            "disabled"
        }
        _ => "",
    }
}

// ------------------------------------------------------------------ account binding

/// 1.8 (signed device binding): monotonic per device. Written by the process that owns this
/// LocalConfig (the UI on desktop, the app on Android); `--server` reads the file.
///
/// 绑定序号，每台设备单调递增。由拥有本用户 LocalConfig 的进程写入（桌面端是界面），`--server`
/// 只读文件。
pub const OPT_BIND_SEQ: &str = "qrd-bind-seq";
/// `"<bind|unbind>|<seq>"`, written before the bind call and replayed on the
/// heartbeat until the server's stored seq reaches it.
pub const OPT_BIND_PENDING: &str = "qrd-bind-pending";
/// Furthest a seq may run ahead of the clock (the server rejects > 1 day).
const MAX_SEQ_AHEAD: u64 = 3600;

/// A device bind/unbind request waiting to be sent, stored as `action|seq`.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingBind {
    /// `bind` or `unbind`.
    pub action: String,
    /// Sequence number; the server keeps the highest it has stored.
    pub seq: u64,
}

impl PendingBind {
    /// Parse `bind|<seq>` or `unbind|<seq>`; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        let (action, seq) = s.trim().split_once('|')?;
        if action != "bind" && action != "unbind" {
            return None;
        }
        Some(Self {
            action: action.to_owned(),
            seq: seq.parse().ok().filter(|s| *s > 0)?,
        })
    }

    /// Inverse of `parse`.
    pub fn encode(&self) -> String {
        format!("{}|{}", self.action, self.seq)
    }
}

lazy_static::lazy_static! {
    /// `--server`: the last bind handed over by the UI (Windows' SYSTEM service
    /// cannot read the UI's LocalConfig), with the token for a "bind".
    static ref BIND_MEM: Mutex<Option<(PendingBind, zeroize::Zeroizing<String>)>> = Default::default();
}
/// Highest seq the server confirmed storing (`bind_seq_stored`).
static BIND_ACKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The last sequence number allocated for a bind / unbind (0: none yet); the next one comes
/// from `next_seq`.
pub fn current_bind_seq() -> u64 {
    LocalConfig::get_option_from_file(OPT_BIND_SEQ)
        .parse()
        .unwrap_or(0)
}

/// Unix time as a floor keeps the sequence ahead of the server's stored maximum
/// even if this LocalConfig was reset; the ceiling keeps a bad value from
/// running into the server's sanity limit.
///
/// 以当前 Unix 时间为下限，即使本地设置被清空，序号也能超过服务端保存的最大值；上限防止异常值越
/// 跑越远，触到服务端的合理性限制。
fn next_seq(last: u64, now: u64) -> u64 {
    last.saturating_add(1).max(now).min(now + MAX_SEQ_AHEAD)
}

/// Owner process: allocate the next seq and record the pending intent, both
/// persisted before the request is sent.
///
/// 由拥有设置的进程调用：分配下一个序号并记下待办，两者都在发请求之前写盘，因此崩溃或断网后心跳
/// 会接着补报。
fn begin_bind(action: &str) -> PendingBind {
    let last = LocalConfig::get_option(OPT_BIND_SEQ).parse().unwrap_or(0);
    let p = PendingBind {
        action: action.to_owned(),
        seq: next_seq(last, now_secs().max(0) as u64),
    };
    LocalConfig::set_option_fresh(OPT_BIND_SEQ.to_owned(), p.seq.to_string());
    LocalConfig::set_option_fresh(OPT_BIND_PENDING.to_owned(), p.encode());
    p
}

/// Owner process: drop the pending record once the server has stored its seq.
fn clear_pending_if_acked(stored: u64) {
    if let Some(p) = PendingBind::parse(&LocalConfig::get_option(OPT_BIND_PENDING)) {
        if stored >= p.seq {
            LocalConfig::set_option_fresh(OPT_BIND_PENDING.to_owned(), String::new());
        }
    }
}

/// `bind_seq_stored` from a signed heartbeat answer or a bind response.
pub fn note_bind_stored(stored: u64) {
    if BIND_ACKED.fetch_max(stored, std::sync::atomic::Ordering::SeqCst) < stored {
        retry_partial_caps();
    }
    // Single process: the heartbeat runs where the LocalConfig is owned. On
    // desktop, `--server` must not write the UI's file (it would store its own
    // stale copy over it); the UI clears it from the QrdBind answer.
    #[cfg(target_os = "android")]
    clear_pending_if_acked(stored);
}

/// The binding part of a heartbeat: the newest intent the server has not acknowledged yet,
/// if any, and the sequence number to report.
fn choose_heartbeat_bind(
    file_pending: Option<PendingBind>,
    mem_pending: Option<PendingBind>,
    acked: u64,
    file_seq: u64,
) -> (Option<PendingBind>, u64) {
    let p = match (file_pending, mem_pending) {
        (Some(a), Some(b)) => Some(if b.seq > a.seq { b } else { a }),
        (a, b) => a.or(b),
    }
    .filter(|p| p.seq > acked);
    match p {
        Some(p) => {
            let seq = p.seq;
            (Some(p), seq)
        }
        None => (None, file_seq),
    }
}

/// Fields the heartbeat adds for r2: `bind_action` only while an intent is
/// unacknowledged, `bind_seq`, and `account_token` (empty for an unbind).
pub fn heartbeat_bind_fields() -> (Option<String>, u64, String) {
    let mem = BIND_MEM.lock().unwrap().clone();
    let file_pending = PendingBind::parse(&LocalConfig::get_option_from_file(OPT_BIND_PENDING));
    let (p, seq) = choose_heartbeat_bind(
        file_pending,
        mem.as_ref().map(|(p, _)| p.clone()),
        BIND_ACKED.load(std::sync::atomic::Ordering::SeqCst),
        current_bind_seq(),
    );
    match p {
        Some(p) if p.action == "unbind" => (Some(p.action), seq, String::new()),
        Some(p) => {
            let token = match &mem {
                Some((m, t)) if m.seq == p.seq => t.to_string(),
                _ => LocalConfig::get_option_from_file("access_token"),
            };
            (Some(p.action), seq, token)
        }
        None => (None, seq, LocalConfig::get_option_from_file("access_token")),
    }
}

/// Body of `/api/qrd/bind`; the account token travels only with `bind`.
///
/// `/api/qrd/bind` 的请求体；账号令牌只随 `bind` 发送，解除绑定时不带。
fn bind_body(action: &str, token: &str, seq: u64) -> String {
    let token = if action == "bind" { token } else { "" };
    json!({"account_token": token, "action": action, "seq": seq}).to_string()
}

/// `bind_seq_stored` of a 200 or 409 `/api/qrd/bind` answer.
fn stored_seq_of(body: &str) -> Option<u64> {
    serde_json::from_str::<Value>(body).ok()?["bind_seq_stored"].as_u64()
}

/// The account token travels in the body of a bind, so it needs HTTPS like everywhere else
/// (doc 56 §8). Unbinding carries no token.
///
/// 绑定请求的正文里有账号令牌，和别处一样只能走 HTTPS（文档 56 §8）；解绑不带令牌，不受限。
fn bind_may_send(base: &str, token: &str) -> bool {
    token.is_empty() || super::api_url_is_secure(base)
}

/// Device-signed `POST /api/qrd/bind`, in the process holding the device key.
/// Answers `(bound, bind_seq_stored)`.
///
/// 用设备签名的 `POST /api/qrd/bind`，由持有设备密钥的进程执行。返回
/// `(是否已绑定, 服务端保存的序号)`。
pub async fn bind(action: &str, token: &str, seq: u64) -> ResultType<(bool, u64)> {
    if action != "bind" && action != "unbind" {
        hbb_common::bail!("bad bind action");
    }
    {
        let mut m = BIND_MEM.lock().unwrap();
        if m.as_ref().map(|(p, _)| p.seq < seq).unwrap_or(true) {
            let p = PendingBind {
                action: action.to_owned(),
                seq,
            };
            *m = Some((p, zeroize::Zeroizing::new(token.to_owned())));
        }
    }
    let base = base_url();
    if !bind_may_send(&base, token) {
        hbb_common::bail!("the account token is only sent over https");
    }
    if !caps_for(&base)
        .await
        .map(|c| c.has("bind"))
        .unwrap_or(false)
    {
        hbb_common::bail!("server does not offer bind");
    }
    let r = post_signed(
        &format!("{base}/api/qrd/bind"),
        bind_body(action, token, seq),
    )
    .await?;
    if !r.verified {
        hbb_common::bail!("bind answer not verified: HTTP {}", r.status);
    }
    let stored = stored_seq_of(&r.body).unwrap_or(0);
    note_bind_stored(stored);
    match r.status {
        200 => {
            let v: Value = serde_json::from_str(&r.body)?;
            Ok((v["bound"].as_bool().unwrap_or(false), stored))
        }
        // Superseded or already applied: report the server's current binding
        // (servers before this field existed answer without it -> unknown, false).
        409 if stored >= seq => {
            let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
            Ok((v["bound"].as_bool().unwrap_or(false), stored))
        }
        s => hbb_common::bail!("bind refused: HTTP {s}"),
    }
}

/// The bytes the new key signs to release itself (doc 72 §6.4; `rekey::self_release_message` on the
/// server). Tied to the sign-in, of which only the hash goes in.
///
/// 新密钥为自行放行所签的内容（设计 72 §6.4；服务端是 `rekey::self_release_message`）。和这次登录绑在
/// 一起，只放令牌的散列。
fn rekey_message(id: &str, pk_b64: &str, uuid_b64: &str, ts: i64, token: &str) -> Vec<u8> {
    let hash = hex(&sha256::hash(token.as_bytes()).0);
    format!("QRDK1\n{id}\n{pk_b64}\n{uuid_b64}\n{ts}\n{hash}").into_bytes()
}

/// What the server said to a release: `Ok`, or a code of [`REKEY_CODES`].
fn rekey_answer(status: u16, body: &str) -> Result<(), &'static str> {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    match status {
        200 if v["ok"] == true => Ok(()),
        200 => {
            let code = v["error"].as_str().unwrap_or("");
            Err(REKEY_CODES
                .iter()
                .find(|c| **c == code)
                .copied()
                .unwrap_or("not_available"))
        }
        401 => Err("sign_in_again"),
        // An older server.
        404 | 405 => Err("not_available"),
        _ => Err("offline"),
    }
}

/// What the page has words for (`qrd_key_release_<code>`).
const REKEY_CODES: &[&str] = &[
    "not_available",
    "admin_only",
    "sign_in_again",
    "expired",
    "bad_signature",
    "offline",
];

/// Doc 72 §6.4: this device has a new key that waits for a release; the account the ID belonged to,
/// signed in with `token` a moment ago, releases it. In the process holding the device key. Only
/// when the server has said that it waits.
///
/// 设计 72 §6.4：本机换了新密钥，正在等放行；该编号原来所属的账号刚用 `token` 登录，由它自行放行。在持有
/// 设备密钥的进程里执行，并且只在服务器说过在等放行时才发。
pub async fn rekey(token: &str) -> Result<(), &'static str> {
    if crate::qrd_reg_client::pending_state().is_empty() {
        return Err("not_available");
    }
    if token.is_empty() {
        return Err("sign_in_again");
    }
    let url = format!("{}/api/qrd/rekey", base_url());
    if !super::api_url_is_secure(&url) {
        // The account token only goes over HTTPS.
        return Err("not_available");
    }
    let (sk, pk) = Config::get_key_pair();
    let Some(sk) = sign::SecretKey::from_slice(&sk) else {
        return Err("bad_signature");
    };
    let id = Config::get_id();
    // The uuid as it registers: the server keeps the request even if strangers left no room.
    let uuid = crate::encode64(hbb_common::get_uuid());
    let (pk, ts) = (crate::encode64(pk), now_secs());
    let sig = sign::sign_detached(&rekey_message(&id, &pk, &uuid, ts, token), &sk);
    let sig = crate::encode64(sig.to_bytes());
    let body = json!({"id": id, "pk": pk, "uuid": uuid, "ts": ts, "sig": sig});
    let sent = match super::create_api_client_async(&url) {
        Ok(c) => {
            c.post(&url)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {token}"))
                .timeout(Duration::from_secs(15))
                .body(body.to_string())
                .send()
                .await
        }
        Err(e) => {
            log::warn!("releasing this device's key: {e}");
            return Err("offline");
        }
    };
    match sent {
        Ok(r) => {
            let status = r.status().as_u16();
            rekey_answer(status, &r.text().await.unwrap_or_default())?;
            log::info!("this device's new key was released with the account");
            crate::qrd_reg_client::released();
            Ok(())
        }
        Err(e) => {
            log::warn!("releasing this device's key: {e}");
            Err("offline")
        }
    }
}

/// Desktop UI: [`rekey`] through `--server`, which holds the device key. Answers `ok` or a code.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[hbb_common::tokio::main(flavor = "current_thread")]
pub async fn gui_rekey() -> String {
    let token = LocalConfig::get_option("access_token");
    let r: ResultType<String> = async {
        let mut c = crate::ipc::connect(1000, "").await?;
        c.send_secret(&crate::ipc::Data::QrdBind {
            action: "rekey".to_owned(),
            token: crate::ipc::Secret(token),
            seq: 0,
        })
        .await?;
        match c.next_timeout(20_000).await? {
            Some(crate::ipc::Data::QrdBindResult { ok: true, .. }) => Ok("ok".to_owned()),
            Some(crate::ipc::Data::QrdBindResult { error, .. }) => Ok(error),
            _ => hbb_common::bail!("no answer"),
        }
    }
    .await;
    match r {
        Ok(code) if code == "ok" || REKEY_CODES.contains(&code.as_str()) => code,
        r => {
            log::warn!("releasing this device's key: {r:?}");
            "not_available".to_owned()
        }
    }
}

/// Android UI: [`rekey`] directly, since the host that holds the device key runs in this process
/// (doc 85 A9). Answers `ok` or a code, like the desktop version.
/// 安卓界面：持有设备密钥的被控端就在本进程里，直接调用 [`rekey`]（文档 85 A9）。
/// 与桌面版一样，返回 `ok` 或错误码。
#[cfg(target_os = "android")]
#[hbb_common::tokio::main(flavor = "current_thread")]
pub async fn gui_rekey() -> String {
    let token = zeroize::Zeroizing::new(LocalConfig::get_option("access_token"));
    match rekey(&token).await {
        Ok(()) => "ok".to_owned(),
        Err(code) if REKEY_CODES.contains(&code) => code.to_owned(),
        Err(e) => {
            log::warn!("releasing this device's key: {e}");
            "not_available".to_owned()
        }
    }
}

/// Result of a bind call for the UI; clears the pending record once the
/// server's stored seq covers it.
fn bind_result_json(r: ResultType<(bool, u64)>, seq: u64) -> String {
    match r {
        Ok((bound, stored)) => {
            clear_pending_if_acked(stored);
            json!({"ok": true, "bound": bound, "seq": seq, "stored": stored})
        }
        // The pending record stays; the heartbeat replays it.
        Err(e) => json!({"error": e.to_string(), "seq": seq}),
    }
    .to_string()
}

/// Desktop UI, after login (`"bind"`) or logout (`"unbind"`): record the intent,
/// then hand it to `--server`, which holds the device key.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[hbb_common::tokio::main(flavor = "current_thread")]
pub async fn gui_bind(action: &str) -> String {
    if action != "bind" && action != "unbind" {
        return json!({"error": "bad bind action"}).to_string();
    }
    let token = if action == "bind" {
        LocalConfig::get_option("access_token")
    } else {
        String::new()
    };
    let p = begin_bind(action);
    let r: ResultType<(bool, u64)> = async {
        let mut c = crate::ipc::connect(1000, "").await?;
        c.send_secret(&crate::ipc::Data::QrdBind {
            action: p.action.clone(),
            token: crate::ipc::Secret(token),
            seq: p.seq,
        })
        .await?;
        match c.next_timeout(20_000).await? {
            Some(crate::ipc::Data::QrdBindResult {
                ok: true,
                bound,
                stored,
                ..
            }) => Ok((bound, stored)),
            Some(crate::ipc::Data::QrdBindResult { error, .. }) => hbb_common::bail!(error),
            _ => hbb_common::bail!("no answer"),
        }
    }
    .await;
    bind_result_json(r, p.seq)
}

/// Android: the app process holds the device key and runs the heartbeat itself.
#[cfg(target_os = "android")]
#[hbb_common::tokio::main(flavor = "current_thread")]
pub async fn local_bind(action: &str) -> String {
    if action != "bind" && action != "unbind" {
        return json!({"error": "bad bind action"}).to_string();
    }
    let token = zeroize::Zeroizing::new(if action == "bind" {
        LocalConfig::get_option("access_token")
    } else {
        String::new()
    });
    let p = begin_bind(action);
    bind_result_json(bind(&p.action, &token, p.seq).await, p.seq)
}

// ------------------------------------------------------------------ blacklist

/// Option `key` split on commas and whitespace, empty items dropped.
fn list_option(key: &str) -> Vec<String> {
    Config::get_option(key)
        .split(|c: char| c == ',' || c == '\n' || c.is_whitespace())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// The IP list is the real defence (the address is not self-reported).
///
/// 真正起作用的是 IP 名单（地址不是对方自报的）。
pub fn ip_blacklisted(ip: IpAddr) -> bool {
    use cidr_utils::cidr::IpCidr;
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    list_option(OPT_BLACKLIST_IPS)
        .iter()
        .any(|x| IpCidr::from_str(x).map(|c| c.contains(ip)).unwrap_or(false))
}

/// `my_id` is self-reported by the controller; this only stops honest clients.
///
/// `my_id` 由控制端自报，这里只能挡住老实的客户端，不能当作安全边界。
pub fn id_blacklisted(id: &str) -> bool {
    !id.is_empty() && list_option(OPT_BLACKLIST_IDS).iter().any(|x| x == id)
}

// Manual runtime interop test against a live legacy server 1.8 (`#[ignore]`d).
// A child module so it drives the real private bind bookkeeping.
#[cfg(test)]
#[path = "interop_tests.rs"]
mod interop_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn rdv_proof_mode_prefers_p2() {
        assert_eq!(super::rdv_proof_mode(true, true, true), "p2");
        assert_eq!(super::rdv_proof_mode(true, false, true), "p1");
        assert_eq!(super::rdv_proof_mode(false, true, true), "p2");
        assert_eq!(super::rdv_proof_mode(false, false, true), "");
        assert_eq!(super::rdv_proof_mode(true, true, false), "");
    }

    use super::*;

    #[test]
    fn user_api_paths_cannot_escape_the_prefix() {
        for ok in [
            "/api/qrd/devices",
            "/api/qrd/wake?id=abc",
            "/api/qrd/a/b",
            "/api/qrd/update/device?id=a%20b",
        ] {
            assert!(user_api_path_ok(ok), "{ok}");
        }
        for bad in [
            "/api/qrd/%2e%2e/login",
            "/api/qrd/.%2e/login",
            "/api/qrd/%2E%2E/x",
            "/api/qrd/../login",
            "/api/qrd/./x",
            "/api/qrd/x\\..\\y",
            "/api/qrdx",
            "/api/login",
            "//evil.example/api/qrd/x",
            "/api/qrd%2f..%2flogin",
            "/api/qrd/x#frag",
        ] {
            assert!(!user_api_path_ok(bad), "{bad}");
        }
    }

    #[test]
    fn only_https_carries_the_token() {
        assert!(crate::hbbs_http::api_url_is_secure(
            "https://rs.example:41120/api/x"
        ));
        assert!(!crate::hbbs_http::api_url_is_secure(
            "http://rs.example:41114/api/x"
        ));
        assert!(!crate::hbbs_http::api_url_is_secure("not a url"));
        // The same for a bind, whose body holds the token; an unbind has none.
        assert!(bind_may_send("https://rs.example:41120", "t"));
        assert!(!bind_may_send("http://rs.example:41114", "t"));
        assert!(bind_may_send("http://rs.example:41114", ""));
    }

    /// Doc 72 §6.4. The server's test has the same bytes.
    #[test]
    fn key_release_message_and_answers() {
        assert_eq!(
            String::from_utf8(rekey_message(
                "310000001",
                "cGs=",
                "dXU=",
                1_700_000_000,
                "abc"
            ))
            .unwrap(),
            "QRDK1\n310000001\ncGs=\ndXU=\n1700000000\n\
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(rekey_answer(200, r#"{"ok":true}"#), Ok(()));
        for code in REKEY_CODES {
            let body = json!({ "error": code }).to_string();
            assert_eq!(rekey_answer(200, &body), Err(*code));
        }
        for (status, body, want) in [
            (200, "", "not_available"),
            (200, r#"{"ok":"true"}"#, "not_available"),
            (200, r#"{"error":"something new"}"#, "not_available"),
            (401, r#"{"ok":true}"#, "sign_in_again"),
            (404, "", "not_available"),
            (429, "", "offline"),
            (500, r#"{"ok":true}"#, "offline"),
        ] {
            assert_eq!(rekey_answer(status, body), Err(want), "{status} {body}");
        }
    }

    /// Without a server that waits for a release nothing is sent, not even the token.
    #[tokio::test]
    async fn key_release_only_when_pending() {
        assert_eq!(rekey("token").await, Err("not_available"));
    }

    #[test]
    fn signature_roundtrip_matches_server_format() {
        hbb_common::sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        let key = crate::encode64(pk.as_ref());
        let body = br#"{"disconnect":[3]}"#;
        let sig = crate::encode64(
            sign::sign_detached(&response_message("/api/heartbeat", "1700000000", body), &sk)
                .to_bytes(),
        );
        assert!(verify_with(
            &key,
            "/api/heartbeat",
            "1700000000",
            &sig,
            body
        ));
        // Any change to path, time or body breaks it.
        assert!(!verify_with(&key, "/api/sysinfo", "1700000000", &sig, body));
        assert!(!verify_with(
            &key,
            "/api/heartbeat",
            "1700000001",
            &sig,
            body
        ));
        assert!(!verify_with(
            &key,
            "/api/heartbeat",
            "1700000000",
            &sig,
            br#"{"disconnect":[4]}"#
        ));
        let (pk2, _) = sign::gen_keypair();
        assert!(!verify_with(
            &crate::encode64(pk2.as_ref()),
            "/api/heartbeat",
            "1700000000",
            &sig,
            body
        ));
        // Request format: fixed so the server's verifier agrees.
        let m = String::from_utf8(request_message("POST", "/api/audit/conn", "1", b"")).unwrap();
        assert_eq!(m, "QRD1Q\nPOST\n/api/audit/conn\n1\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    fn signed(sk: &sign::SecretKey, msg: &[u8]) -> String {
        crate::encode64(sign::sign_detached(msg, sk).to_bytes())
    }

    #[test]
    fn request_sig_v2_binds_the_nonce() {
        hbb_common::sodiumoxide::init().ok();
        // Fixed so the server's verifier (`qrd::request_message_v2`) agrees.
        let m = String::from_utf8(request_message_v2("GET", "/api/x", "1", "ab", b"")).unwrap();
        assert_eq!(m, "QRD2Q\nGET\n/api/x\n1\nab\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let (pk, sk) = sign::gen_keypair();
        let nonce = new_nonce();
        let rs = sign_with(
            &sk,
            "123456789".into(),
            "1700000000",
            &nonce,
            "POST",
            "/api/heartbeat",
            b"{}",
        );
        let ok = |sig: &str, msg: &[u8]| {
            let sig = sign::Signature::from_bytes(&crate::decode64(sig).unwrap()).unwrap();
            sign::verify_detached(&sig, msg, &pk)
        };
        assert_eq!(
            (rs.id.as_str(), rs.ts.as_str(), rs.nonce.as_str()),
            ("123456789", "1700000000", nonce.as_str())
        );
        // QRD2Q covers the nonce: another nonce, body or method does not verify.
        assert!(ok(
            &rs.sig2,
            &request_message_v2("POST", "/api/heartbeat", "1700000000", &nonce, b"{}")
        ));
        assert!(!ok(
            &rs.sig2,
            &request_message_v2("POST", "/api/heartbeat", "1700000000", &new_nonce(), b"{}")
        ));
        assert!(!ok(
            &rs.sig2,
            &request_message_v2("POST", "/api/heartbeat", "1700000000", &nonce, b"{\"x\":1}")
        ));
        assert!(!ok(
            &rs.sig2,
            &request_message_v2("GET", "/api/heartbeat", "1700000000", &nonce, b"{}")
        ));
        // The QRD2Q signature does not pass as a QRD1Q one.
        assert!(!ok(
            &rs.sig2,
            &request_message("POST", "/api/heartbeat", "1700000000", b"{}")
        ));
    }

    #[test]
    fn caps_must_be_signed() {
        hbb_common::sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        let key = crate::encode64(pk.as_ref());
        let body = br#"{"server":"QRDeskServer","api":4,"features":["heartbeat","sig2","bind"]}"#;
        let ts = "1700000000";
        let sig = signed(&sk, &response_message("/api/qrd/caps", ts, body));
        let verify = |p: &str, t: &str, s: &str, b: &[u8]| verify_with(&key, p, t, s, b);
        let caps = parse_caps(ts, &sig, body, verify).unwrap();
        assert_eq!(caps.api, 4);
        assert!(caps.has("bind") && caps.has("sig2"));
        // Unsigned, tampered, or signed by another key: not a QRDeskServer.
        assert!(parse_caps(ts, "", body, verify).is_none());
        let tampered = br#"{"server":"QRDeskServer","api":4,"features":["heartbeat"]}"#;
        assert!(parse_caps(ts, &sig, tampered, verify).is_none());
        let (_, sk2) = sign::gen_keypair();
        let sig2 = signed(&sk2, &response_message("/api/qrd/caps", ts, body));
        assert!(parse_caps(ts, &sig2, body, verify).is_none());
    }

    #[test]
    fn qrd_partial_caps_clear_nothing() {
        let relay = |id: i64| json!([{"id": id, "name": "", "addr": "relay.example:41117"}]);
        let caps = |v: Value| {
            let mut body = json!({"server": "QRDeskServer", "api": 4, "features": ["udp"]});
            body.as_object_mut()
                .unwrap()
                .extend(v.as_object().unwrap().clone());
            parse_caps("1", "s", body.to_string().as_bytes(), |_, _, _, _| true).unwrap()
        };
        let mut listed = None;
        let mut ids = |base: &str, mut c: Caps| {
            keep_listed_relays(&mut listed, base, &mut c);
            c.relays.into_iter().map(|r| r.id).collect::<Vec<_>>()
        };
        let partial = || caps(json!({"partial": true}));
        assert!(partial().partial && partial().has("udp"));
        assert!(ids("a", partial()).is_empty());
        assert_eq!(ids("a", caps(json!({"relays": relay(1)}))), [1]);
        assert_eq!(ids("a", partial()), [1]);
        // Another server's relays are not this one's.
        assert!(ids("b", partial()).is_empty());
        assert_eq!(ids("a", partial()), [1]);
        // A full answer counts also when it lists none.
        assert!(ids("a", caps(json!({}))).is_empty());
        assert!(ids("a", partial()).is_empty());
    }

    #[test]
    fn frd2r_binds_device_and_nonce() {
        hbb_common::sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        let key = crate::encode64(pk.as_ref());
        let body = br#"{"ok":true,"bound":true}"#;
        let nonce = new_nonce();
        assert_eq!(nonce.len(), 32);
        assert!(nonce
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(nonce, new_nonce());
        let m = response_message_v2("/api/qrd/bind", "1700000000", "123456789", &nonce, body);
        assert!(String::from_utf8(m.clone()).unwrap().starts_with(&format!(
            "QRD2R\n/api/qrd/bind\n1700000000\n123456789\n{nonce}\n"
        )));
        let sig = signed(&sk, &m);
        let ok = |id: &str, n: &str, b: &[u8]| {
            verify_with_v2(&key, "/api/qrd/bind", "1700000000", id, n, &sig, b)
        };
        assert!(ok("123456789", &nonce, body));
        assert!(!ok("987654321", &nonce, body));
        assert!(!ok("123456789", &new_nonce(), body));
        assert!(!ok("123456789", &nonce, br#"{"ok":true,"bound":false}"#));
        // An QRD1R signature over the same answer is not accepted as QRD2R.
        let v1 = signed(&sk, &response_message("/api/qrd/bind", "1700000000", body));
        assert!(!verify_with_v2(
            &key,
            "/api/qrd/bind",
            "1700000000",
            "123456789",
            &nonce,
            &v1,
            body
        ));
    }

    #[test]
    fn bind_seq_and_body() {
        assert_eq!(next_seq(0, 1_700_000_000), 1_700_000_000);
        assert_eq!(next_seq(1_700_000_005, 1_700_000_000), 1_700_000_006);
        // Clamped to an hour ahead of the clock.
        assert_eq!(next_seq(u64::MAX, 1_700_000_000), 1_700_003_600);
        assert_eq!(next_seq(1_800_000_000, 1_700_000_000), 1_700_003_600);
        let b: Value = serde_json::from_str(&bind_body("bind", "<tok>", 7)).unwrap();
        assert_eq!(
            b,
            json!({"account_token": "<tok>", "action": "bind", "seq": 7})
        );
        let u: Value = serde_json::from_str(&bind_body("unbind", "<tok>", 8)).unwrap();
        assert_eq!(u["account_token"], "");
        assert_eq!(u["action"], "unbind");
    }

    #[test]
    fn pending_bind_record() {
        let p = PendingBind::parse("unbind|1700000001").unwrap();
        assert_eq!((p.action.as_str(), p.seq), ("unbind", 1_700_000_001));
        assert_eq!(p.encode(), "unbind|1700000001");
        assert!(PendingBind::parse("").is_none());
        assert!(PendingBind::parse("bind|0").is_none());
        assert!(PendingBind::parse("drop|5").is_none());
        assert!(PendingBind::parse("bind|x").is_none());
        assert_eq!(
            stored_seq_of(r#"{"error":"stale_seq","bind_seq_stored":9}"#),
            Some(9)
        );
        assert_eq!(stored_seq_of(r#"{"ok":true,"bound":false}"#), None);
    }

    #[test]
    fn heartbeat_replays_unacknowledged_intent() {
        let pb = |a: &str, s| {
            Some(PendingBind {
                action: a.to_owned(),
                seq: s,
            })
        };
        // Logout race: the unbind rides on every heartbeat until stored.
        assert_eq!(
            choose_heartbeat_bind(pb("unbind", 10), None, 9, 10),
            (pb("unbind", 10), 10)
        );
        assert_eq!(
            choose_heartbeat_bind(pb("unbind", 10), None, 10, 10),
            (None, 10)
        );
        // The newer of the file record and the one handed over by IPC wins.
        assert_eq!(
            choose_heartbeat_bind(pb("bind", 10), pb("unbind", 11), 0, 10),
            (pb("unbind", 11), 11)
        );
        assert_eq!(
            choose_heartbeat_bind(pb("bind", 12), pb("unbind", 11), 0, 12),
            (pb("bind", 12), 12)
        );
        // Nothing pending: current seq, no action (token rules, empty = keep).
        assert_eq!(choose_heartbeat_bind(None, None, 0, 7), (None, 7));
    }

    #[test]
    fn remote_option_allowlist() {
        let mut o: HashMap<String, String> = [
            ("qrd-blacklist-ips", "1.2.3.4"),
            ("approve-mode", "click"),
            ("verification-method", "use-permanent-password"),
            ("qrd-blacklist-ids", ""),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        filter_remote_options(&mut o);
        let mut keys: Vec<_> = o.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, vec!["qrd-blacklist-ids", "qrd-blacklist-ips"]);
    }

    #[test]
    fn mac_and_broadcast() {
        assert!(usable_mac("d0:00:5e:00:53:01"));
        assert!(!usable_mac("5a:00:5e:00:53:03"));
        assert_eq!(
            directed_broadcast("192.168.1.10".parse().unwrap(), 24),
            "192.168.1.255".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            directed_broadcast("10.1.2.3".parse().unwrap(), 16),
            "10.1.255.255".parse::<Ipv4Addr>().unwrap()
        );
        assert!(same_subnet(
            "192.168.1.20".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            24
        ));
        assert!(!same_subnet(
            "192.168.1.20".parse().unwrap(),
            "192.168.2.20".parse().unwrap(),
            24
        ));
        assert_eq!(base_of("http://h:41114/api/audit/conn"), "http://h:41114");
        assert_eq!(path_of("http://h:41114/api/audit/conn"), "/api/audit/conn");
    }
}
