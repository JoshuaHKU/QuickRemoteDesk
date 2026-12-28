//! How the HTTP API is served.
//!
//! Since legacy server 1.8.0 (before 1.0); current as of 1.0 b77.
//!
//! * a plain listener on `API_BIND:<port-2>` (as before), limited by
//!   `QRD_PLAIN_API` through [`PlainScopeLayer`],
//! * a TLS listener on `API_BIND:QRD_TLS_PORT` (default `<port+4>`), terminated
//!   here with rustls -- no reverse proxy, so the peer address handlers see is
//!   the real client (login replay checks, the loopback-only admin
//!   password and rate limits depend on that), and
//! * with `QRD_WEB=Y`, the browser entrance (doc 63 §3.5) on `QRD_WEB_PORT`: a TLS
//!   listener of its own, with its own certificate, shown only to clients that ask for
//!   `QRD_WEB_HOST`, and its own connection limits.
//!
//! The rustls `ServerConfig` is assembled here rather than by axum-server, so
//! PKCS#8, RSA and SEC1 (EC) keys all load: acme.sh and `openssl ecparam` write
//! SEC1 keys, which axum-server's own PEM loader rejects. The certificate is
//! reloaded on SIGHUP and when its files change (polled every 10 minutes); a
//! failed reload -- typically a half-written file -- keeps the old certificate
//! and retries every 30 seconds, and only a *successful* reload records the new
//! file state.
//!
//! HTTP API 的监听方式：明文端口（范围由 `QRD_PLAIN_API` 限制）、TLS 端口，以及打开
//! `QRD_WEB` 后网页入口自己的 TLS 端口 `QRD_WEB_PORT`（单独的证书，只给按 `QRD_WEB_HOST`
//! 请求的客户端；单独的连接数上限）。
//! TLS 直接在这里终结，不经反向代理，所以看到的对端地址就是真实客户端——
//! 登录防重放、“仅限本机”的管理密码和限速都依赖这一点。
//! 证书在收到 SIGHUP 或文件变化时重新加载；加载失败继续用旧证书并重试。

use crate::certmgr::Slot;
use crate::switches::{self, PlainApi};
use axum::{
    extract::{connect_info::Connected, ConnectInfo, FromRequest, RequestParts},
    http::{Extensions, HeaderMap, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use axum_server::{tls_rustls::RustlsConfig, AddrIncomingConfig, HttpConfig};
use hbb_common::{futures::future::BoxFuture, log, tokio};
use hyper::server::conn::AddrStream;
use serde_json::json;
use std::{
    collections::HashMap,
    convert::Infallible,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};
use tower::{Layer, Service};

/// Slow-loris bound: a client must finish its request headers (and its TLS
/// handshake) within this time.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// TLS handshake bound on the HTTPS listener.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Certificate file poll interval, and retry interval after a failed load.
pub const CERT_POLL: Duration = Duration::from_secs(600);
/// Retry interval after a failed certificate load.
pub const CERT_RETRY: Duration = Duration::from_secs(30);
/// Days left under which doctor and the health page flag the API
/// certificate (b51: the console's yellow band, doc 34 §4.2).
pub const CERT_WARN_DAYS: i64 = 30;

/// Default certificate chain and key paths (override with the TLS settings).
pub const DEFAULT_TLS_CERT: &str = "/home/QRDServer/tls/fullchain.pem";
/// Default TLS private key path.
pub const DEFAULT_TLS_KEY: &str = "/home/QRDServer/tls/key.pem";

/// The certificate chain the HTTPS API serves: `QRD_TLS_CERT`, else
/// [`DEFAULT_TLS_CERT`]. One place for the server and `doctor`.
pub fn tls_cert_path() -> String {
    crate::common::get_arg_or("QRD_TLS_CERT", DEFAULT_TLS_CERT.to_owned())
}

/// Its private key: `QRD_TLS_KEY`, else [`DEFAULT_TLS_KEY`].
pub fn tls_key_path() -> String {
    crate::common::get_arg_or("QRD_TLS_KEY", DEFAULT_TLS_KEY.to_owned())
}

/// The API certificate pair in use (doc 34 §5.3): `QRD_TLS_CERT` /
/// `QRD_TLS_KEY` when set (the service file locks them), else the pair the
/// console published under `<data>/tls/live/` when both files are there,
/// else the install.sh pair under `/home/QRDServer/tls/`.
///
/// 正在使用的证书对：先看环境变量（服务文件锁定），再看管理台发布的 `<data>/tls/live/`，最后是
/// install.sh 装的。
pub fn tls_paths() -> (std::path::PathBuf, std::path::PathBuf) {
    use std::path::PathBuf;
    let env_cert = crate::common::get_arg_opt("QRD_TLS_CERT");
    let env_key = crate::common::get_arg_opt("QRD_TLS_KEY");
    if env_cert.is_some() || env_key.is_some() {
        return (
            PathBuf::from(tls_cert_path()),
            PathBuf::from(tls_key_path()),
        );
    }
    let live = crate::certmgr::managed_dir().join("live");
    let (c, k) = (live.join("fullchain.pem"), live.join("key.pem"));
    if c.is_file() && k.is_file() {
        return (c, k);
    }
    (
        PathBuf::from(DEFAULT_TLS_CERT),
        PathBuf::from(DEFAULT_TLS_KEY),
    )
}

lazy_static::lazy_static! {
    /// The API's bind address (`API_BIND`), for the certificate self-check.
    pub static ref API_BIND_IP: std::sync::RwLock<Option<std::net::IpAddr>> = Default::default();
}

/// The configured TLS port, for caps (diagnostic only). 0 = disabled.
pub static TLS_PORT: AtomicU16 = AtomicU16::new(0);
/// The browser entrance's port. 0 = not served by this process.
pub static WEB_TLS_PORT: AtomicU16 = AtomicU16::new(0);

/// Whether the entrance's port is open now.
static WEB_OPEN: AtomicBool = AtomicBool::new(false);

lazy_static::lazy_static! {
    /// Why the browser entrance is not served: a code and what there is to say.
    static ref WEB_PROBLEM: std::sync::RwLock<Option<(&'static str, String)>> = Default::default();
}

pub(crate) fn web_open() -> bool {
    WEB_OPEN.load(Ordering::Relaxed)
}

/// Why the entrance is not served, for the console.
pub(crate) fn web_problem() -> Option<(&'static str, String)> {
    WEB_PROBLEM
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Notes and logs why the entrance is not served; `None` once it is.
///
/// 记下并写日志：网页入口为什么没有提供服务；恢复后设为 `None`。
pub(crate) fn set_web_problem(p: Option<(&'static str, String)>) {
    let mut g = WEB_PROBLEM.write().unwrap_or_else(|e| e.into_inner());
    if let Some((code, detail)) = &p {
        if g.as_ref() != p.as_ref() {
            log::error!("browser entrance not served: {code} {detail}");
        }
    }
    *g = p;
}

/// The port `slot`'s certificate is served on.
pub(crate) fn port_of(slot: Slot) -> &'static AtomicU16 {
    match slot {
        Slot::Api => &TLS_PORT,
        Slot::Web => &WEB_TLS_PORT,
    }
}

/// The browser entrance's certificate pair (doc 63 §3.6): `QRD_WEB_TLS_CERT` /
/// `QRD_WEB_TLS_KEY` when set (both are needed), else what this server obtained
/// under `<data>/tls-web/live/`. Never the API's pair.
///
/// 网页入口的证书对：先看环境变量（两个都要设），否则用本服务器申请到的那一份。绝不使用账号接口的。
pub fn web_tls_paths() -> (PathBuf, PathBuf) {
    if crate::certmgr::web_env_locked() {
        let p = |k: &str| PathBuf::from(crate::common::get_arg_or(k, String::new()));
        return (p("QRD_WEB_TLS_CERT"), p("QRD_WEB_TLS_KEY"));
    }
    let live = Slot::Web.dir().join("live");
    (live.join("fullchain.pem"), live.join("key.pem"))
}

// ------------------------------------------------------------------ peer address

/// The TCP peer of a request, for both listeners. axum 0.5 implements
/// `Connected` only for `SocketAddr` on hyper's `AddrStream`; axum-server hands
/// the make-service the same `&AddrStream` for plain and TLS connections, so
/// one impl covers both and every handler reads the peer the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAddr(pub SocketAddr);

impl Connected<&AddrStream> for PeerAddr {
    fn connect_info(target: &AddrStream) -> Self {
        PeerAddr(target.remote_addr())
    }
}

/// The client's IP as far as this server can know it: the TCP peer, or the
/// rightmost `X-Forwarded-For` entry when the peer is in `TRUSTED_PROXIES`.
/// A client-supplied XFF from anyone else is ignored (it would let a caller pick its rate-limit key). With no connection
/// info (in-process tests without it) the address is 0.0.0.0, which is never
/// treated as loopback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Computes [`ClientIp`] from the TCP peer and the request headers.
///
/// 只有直接对端是受信代理时才看 `X-Forwarded-For`，并取最后一个（由该代理
/// 写入的）地址，读不出来就用代理自己的；其余情况忽略这个头，否则任何人都能伪造来源 IP 绕过限速。
pub fn real_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[ipnetwork::IpNetwork]) -> IpAddr {
    let peer = switches::canonical_ip(peer);
    if !trusted.iter().any(|n| n.contains(peer)) {
        return peer;
    }
    let last = headers.get_all("x-forwarded-for").iter().next_back();
    crate::common::last_forwarded(last.map(|v| v.as_bytes()))
        .map(switches::canonical_ip)
        .unwrap_or(peer)
}

#[async_trait::async_trait]
impl<B: Send> FromRequest<B> for ClientIp {
    type Rejection = Infallible;

    async fn from_request(req: &mut RequestParts<B>) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(client_ip(req.extensions(), req.headers())))
    }
}

/// The address of [`ClientIp`].
fn client_ip(ext: &Extensions, headers: &HeaderMap) -> IpAddr {
    let peer = ext
        .get::<ConnectInfo<PeerAddr>>()
        .map(|c| c.0 .0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    real_ip(peer, headers, &switches::trusted_proxies())
}

// ------------------------------------------------------------------ plain scope

/// What the plain listener still serves under `QRD_PLAIN_API=updates`: the
/// device-signed endpoints a not-yet-upgraded device needs to keep receiving
/// updates, plus health. Every Bearer endpoint is HTTPS-only.
///
/// 只放行设备签名的接口和健康检查，让尚未升级的设备还能收到更新；
/// 凡是带令牌的接口都只走 HTTPS。
pub fn plain_allowed(method: &Method, path: &str) -> bool {
    let get = method == Method::GET;
    let post = method == Method::POST;
    match path {
        "/api/qrd/caps" | "/api/health" => get,
        "/api/heartbeat"
        | "/api/sysinfo"
        | "/api/sysinfo_ver"
        | "/api/qrd/update/check"
        | "/api/qrd/update/report" => post,
        _ => {
            get && path
                .strip_prefix("/api/qrd/update/file/")
                .map(|rest| {
                    let parts: Vec<&str> = rest.split('/').collect();
                    parts.len() == 2 && parts.iter().all(|p| !p.is_empty())
                })
                .unwrap_or(false)
        }
    }
}

/// 426 `https_required`: the path is not served on the plain listener.
pub fn https_required() -> Response {
    (
        StatusCode::UPGRADE_REQUIRED,
        Json(json!({"error": "https_required"})),
    )
        .into_response()
}

/// Layer restricting which paths the plain-HTTP listener serves (`QRD_PLAIN_API`).
#[derive(Clone, Copy)]
pub struct PlainScopeLayer {
    mode: PlainApi,
}

impl PlainScopeLayer {
    /// A layer for the given mode.
    pub fn new(mode: PlainApi) -> Self {
        Self { mode }
    }
}

impl<S> Layer<S> for PlainScopeLayer {
    type Service = PlainScope<S>;
    fn layer(&self, inner: S) -> Self::Service {
        PlainScope {
            inner,
            mode: self.mode,
        }
    }
}

/// Service produced by [`PlainScopeLayer`].
#[derive(Clone)]
pub struct PlainScope<S> {
    inner: S,
    mode: PlainApi,
}

impl<S, B> Service<Request<B>> for PlainScope<S>
where
    S: Service<Request<B>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        if self.mode != PlainApi::Full && !plain_allowed(req.method(), req.uri().path()) {
            return Box::pin(async { Ok(https_required()) });
        }
        let fut = self.inner.call(req);
        Box::pin(fut)
    }
}

// ------------------------------------------------------------------ body guard

/// Hard cap on any request body, whatever its headers say (the largest
/// per-route limit, `/api/ab`).
pub const MAX_BODY: usize = 1024 * 1024;
/// The whole body must arrive within this time.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(15);

/// Both listeners, every request (against request smuggling):
///
/// * `Transfer-Encoding` of any kind is refused with 400. hyper 0.14 keeps a
///   `Content-Length` that precedes `Transfer-Encoding: chunked` yet decodes the
///   body as chunked, while axum 0.5's `ContentLengthLimit` only looks at the
///   header -- so a lying request could stream an unbounded body into a
///   handler before any signature check. QRDesk clients never send
///   chunked bodies.
/// * The body itself is counted while it is read: more than the declared
///   length (or `MAX_BODY`) is an error, and so is taking longer than
///   `BODY_TIMEOUT`.
/// * All of them together hold at most [`BODIES_MAX`], those of one source a quarter of it
///   (see [`Bodies`]).
#[derive(Clone, Copy, Default)]
pub struct BodyGuardLayer;

impl<S> Layer<S> for BodyGuardLayer {
    type Service = BodyGuard<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BodyGuard {
            inner,
            max: MAX_BODY,
            timeout: BODY_TIMEOUT,
            bodies: Some(BODIES.clone()),
        }
    }
}

/// [`BodyGuardLayer`] with a different cap and deadline, for the one route
/// that takes large bodies (the console's release upload). They go to a file as they come, so they
/// do not count among the [`Bodies`].
#[derive(Clone, Copy)]
pub struct BodyGuardWith {
    pub max: usize,
    pub timeout: Duration,
}

impl<S> Layer<S> for BodyGuardWith {
    type Service = BodyGuard<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BodyGuard {
            inner,
            max: self.max,
            timeout: self.timeout,
            bodies: None,
        }
    }
}

/// Service produced by [`BodyGuardLayer`] / [`BodyGuardWith`].
#[derive(Clone)]
pub struct BodyGuard<S> {
    inner: S,
    max: usize,
    timeout: Duration,
    bodies: Option<Arc<Bodies>>,
}

/// What the bodies of all requests may hold together.
pub const BODIES_MAX: usize = 128 * 1024 * 1024;

lazy_static::lazy_static! {
    static ref BODIES: Arc<Bodies> = Bodies::new(BODIES_MAX);
}

/// Of a limit on all clients together, what one source may take: a quarter. Many devices behind
/// one router are one source, as are those that reach the server through their own router's
/// public address, and with the defaults this is far more than they need: 512 connections of a
/// listener where a device keeps one or two and a browser about six, and 32 MB of request bodies
/// where most are below a few KB and the largest address book is 1 MB.
///
/// 对全体客户端的一项上限里，单个来源最多占四分之一。同一路由器后面的许多设备，以及经自家路由器的公网地
/// 址绕回来的设备，都算一个来源。按默认值这也远远够用：每个监听端口 512 个连接，而一台设备只保持一两个，
/// 一个浏览器约六个；请求正文 32 MB，而多数请求不过几 KB，最大的地址簿是 1 MB。
fn source_share(all: usize) -> usize {
    (all / 4).max(1)
}

/// The bytes that request bodies hold in memory now, over all listeners, and whose they are.
///
/// Most routes read the whole body before they ask who sent it (a device signs its body), so
/// anybody can have some held; with as many connections as are admitted, more than the process may
/// use. What has arrived counts, not what was announced, until the request is answered. A request
/// that would take its source over [`source_share`], or all of them over the limit, is answered
/// 503 and lets go of its part; the others go on. The programs on this host keep their share even
/// when the others have filled the rest.
///
/// 所有监听端口上，请求正文此刻占用的内存，合计多少、各来源多少。
///
/// 多数接口要先读完正文才能判断是谁发的（设备签名包含正文），所以任何人都能让服务器存下一些；连接数到上限
/// 时，合计会超过进程允许的内存。按实际收到的计数，不按声明的长度，到应答为止。会让本来源超出
/// [`source_share`]、或让合计超出上限的那个请求答 503 并释放它占的部分，其他请求照常进行。即使其余部分已
/// 被占满，本机程序自己的那一份仍然可用。
struct Bodies {
    held: Mutex<HeldBodies>,
    most: usize,
    refused: AtomicU64,
}

#[derive(Default)]
struct HeldBodies {
    all: usize,
    /// By `ratelimit::ip_key`; no entry for one that holds nothing.
    by: HashMap<String, usize>,
}

impl Bodies {
    fn new(most: usize) -> Arc<Self> {
        Arc::new(Self {
            held: Default::default(),
            most,
            refused: AtomicU64::new(0),
        })
    }

    fn held(&self) -> MutexGuard<'_, HeldBodies> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// For a request from `ip`, as [`ClientIp`] has it.
    fn part(self: &Arc<Self>, ip: IpAddr) -> Arc<Part> {
        Arc::new(Part {
            of: self.clone(),
            source: crate::ratelimit::ip_key(ip),
            local: switches::is_loopback(ip),
            n: AtomicUsize::new(0),
            refused: AtomicBool::new(false),
        })
    }
}

/// The part of one request, given back when dropped.
struct Part {
    of: Arc<Bodies>,
    source: String,
    local: bool,
    n: AtomicUsize,
    refused: AtomicBool,
}

impl Part {
    /// Counts `n` more bytes; false, and nothing counted, when that is too much.
    fn grow(&self, n: usize) -> bool {
        let mut held = self.of.held();
        let mine = held.by.get(&self.source).copied().unwrap_or(0) + n;
        let over = if mine > source_share(self.of.most) {
            "this source holds its share"
        } else if held.all + n > self.of.most && !self.local {
            "all of them hold what they may"
        } else {
            held.all += n;
            match held.by.get_mut(&self.source) {
                Some(m) => *m = mine,
                None => drop(held.by.insert(self.source.clone(), mine)),
            }
            self.n.fetch_add(n, Ordering::Relaxed);
            return true;
        };
        drop(held);
        self.refused.store(true, Ordering::Relaxed);
        let k = self.of.refused.fetch_add(1, Ordering::Relaxed);
        if k % 1000 == 0 {
            log::warn!(
                "request body from {} refused, {over} ({} MB in all); {} refused so far",
                self.source,
                self.of.most >> 20,
                k + 1
            );
        }
        false
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let n = self.n.load(Ordering::Relaxed);
        if n == 0 {
            return;
        }
        let mut held = self.of.held();
        held.all -= n;
        if let Some(m) = held.by.get_mut(&self.source) {
            *m -= n;
            if *m == 0 {
                held.by.remove(&self.source);
            }
        }
    }
}

fn body_error(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// `body`, cut off with an error past `cap` bytes, after `timeout`, or when `part` cannot grow.
fn capped_body(
    body: hyper::Body,
    cap: usize,
    timeout: Duration,
    part: Option<Arc<Part>>,
) -> hyper::Body {
    use hyper::body::HttpBody;
    let deadline = tokio::time::Instant::now() + timeout;
    let stream =
        hbb_common::futures::stream::unfold((body, 0usize, false), move |(mut body, n, done)| {
            let part = part.clone();
            async move {
                if done {
                    return None;
                }
                match tokio::time::timeout_at(deadline, body.data()).await {
                    Err(_) => Some((Err(body_error("request body timed out")), (body, n, true))),
                    Ok(None) => None,
                    Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), (body, n, true))),
                    Ok(Some(Ok(chunk))) => {
                        let n = n + chunk.len();
                        if n > cap {
                            Some((Err(body_error("request body too large")), (body, n, true)))
                        } else if part.is_some_and(|p| !p.grow(chunk.len())) {
                            Some((Err(body_error("too many request bodies")), (body, n, true)))
                        } else {
                            Some((Ok(chunk), (body, n, false)))
                        }
                    }
                }
            }
        });
    hyper::Body::wrap_stream(stream)
}

impl<S> Service<Request<hyper::Body>> for BodyGuard<S>
where
    S: Service<Request<hyper::Body>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<hyper::Body>) -> Self::Future {
        if req.headers().contains_key(hyper::header::TRANSFER_ENCODING) {
            return Box::pin(async {
                Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "transfer_encoding_not_supported"})),
                )
                    .into_response())
            });
        }
        let declared = req
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<usize>().ok());
        let cap = declared.unwrap_or(self.max).min(self.max);
        let part = self.bodies.as_ref().map(|of| {
            let ip = client_ip(req.extensions(), req.headers());
            of.part(ip)
        });
        let (parts, body) = req.into_parts();
        let body = capped_body(body, cap, self.timeout, part.clone());
        let answer = self.inner.call(Request::from_parts(parts, body));
        Box::pin(async move {
            let r = answer.await?;
            // The route only knows that the body broke off.
            // 接口只知道正文断了，不知道原因。
            if part.is_some_and(|p| p.refused.load(Ordering::Relaxed)) {
                return Ok(crate::api::json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "server_busy",
                ));
            }
            Ok(r)
        })
    }
}

// ------------------------------------------------------------------ TLS config

/// Every PEM item in `path` (certificates, keys), in file order; the error
/// names the file.
fn read_der_items(path: &Path) -> Result<Vec<rustls_pemfile::Item>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rd = BufReader::new(f);
    let mut out = Vec::new();
    loop {
        match rustls_pemfile::read_one(&mut rd) {
            Ok(Some(item)) => out.push(item),
            Ok(None) => break,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(out)
}

/// The certificate chain (DER, leaf first) from a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let certs: Vec<Vec<u8>> = read_der_items(path)?
        .into_iter()
        .filter_map(|i| match i {
            rustls_pemfile::Item::X509Certificate(c) => Some(c),
            _ => None,
        })
        .collect();
    if certs.is_empty() {
        return Err(format!("{}: no certificate found", path.display()));
    }
    Ok(certs)
}

/// The first private key in a PEM file: PKCS#8, RSA (PKCS#1) or SEC1 (EC).
pub fn load_key(path: &Path) -> Result<Vec<u8>, String> {
    read_der_items(path)?
        .into_iter()
        .find_map(|i| match i {
            rustls_pemfile::Item::PKCS8Key(k)
            | rustls_pemfile::Item::RSAKey(k)
            | rustls_pemfile::Item::ECKey(k) => Some(k),
            _ => None,
        })
        .ok_or_else(|| format!("{}: no private key found", path.display()))
}

/// Loads a PEM certificate chain and key into a rustls server config.
pub fn server_config(cert: &Path, key: &Path) -> Result<rustls::ServerConfig, String> {
    let certs = load_certs(cert)?;
    let key = load_key(key)?;
    key_matches(certs.first().ok_or("no certificate")?, &key)?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(
            certs.into_iter().map(rustls::Certificate).collect(),
            rustls::PrivateKey(key),
        )
        .map_err(|e| format!("certificate/key rejected: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Whether `key` (PKCS#8 / SEC1 / PKCS#1 DER) is the private key of the
/// certificate `cert_der` (doc 29 P0-3): signs a fixed text with the key and
/// checks the signature with the certificate's public key. rustls 0.20 does
/// not check this itself, so a mismatched pair would load and then fail every
/// handshake.
///
/// 私钥是否与证书配对：签一段固定文字再用证书公钥验证。rustls 0.20 自己不查，不配对也能加载，然
/// 后每次握手都失败。
pub fn key_matches(cert_der: &[u8], key: &[u8]) -> Result<(), String> {
    use rustls::SignatureScheme as S;
    let signer = rustls::sign::any_supported_type(&rustls::PrivateKey(key.to_vec()))
        .map_err(|e| format!("private key rejected: {e}"))?;
    let schemes = [
        S::ECDSA_NISTP256_SHA256,
        S::ECDSA_NISTP384_SHA384,
        S::ED25519,
        S::RSA_PSS_SHA256,
        S::RSA_PKCS1_SHA256,
    ];
    let s = signer
        .choose_scheme(&schemes)
        .ok_or("private key of an unsupported type")?;
    let alg: &webpki::SignatureAlgorithm = match s.scheme() {
        S::ECDSA_NISTP256_SHA256 => &webpki::ECDSA_P256_SHA256,
        S::ECDSA_NISTP384_SHA384 => &webpki::ECDSA_P384_SHA384,
        S::ED25519 => &webpki::ED25519,
        S::RSA_PSS_SHA256 => &webpki::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        _ => &webpki::RSA_PKCS1_2048_8192_SHA256,
    };
    const MSG: &[u8] = b"QRDeskServer certificate/key pairing check";
    let sig = s
        .sign(MSG)
        .map_err(|e| format!("private key cannot sign: {e}"))?;
    let ee = webpki::EndEntityCert::try_from(cert_der)
        .map_err(|e| format!("certificate unreadable: {e:?}"))?;
    ee.verify_signature(alg, MSG, &sig)
        .map_err(|_| "certificate/key mismatch: the key is not the certificate's".to_owned())
}

/// A certificate chain and key as rustls serves them; errs when the key is not
/// the first certificate's.
pub fn certified_key(
    certs: Vec<Vec<u8>>,
    key: Vec<u8>,
) -> Result<Arc<rustls::sign::CertifiedKey>, String> {
    key_matches(certs.first().ok_or("no certificate")?, &key)?;
    let signer = rustls::sign::any_supported_type(&rustls::PrivateKey(key))
        .map_err(|e| format!("private key rejected: {e}"))?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        certs.into_iter().map(rustls::Certificate).collect(),
        signer,
    )))
}

/// b47 (doc 22 §3.2): which certificate a TLS client gets.
///
/// * The CA certificate when the client names a host (SNI) it covers --
///   browsers, legacy clients, every domain-based setup, unchanged.
/// * Otherwise the key-bound certificate: a client connecting by IP address
///   sends no SNI, and a key-bound certificate is accepted by QRDesk clients
///   whatever name they used.
/// * With only one of the two loaded, that one.
#[derive(Default)]
pub struct CertSet {
    ca: std::sync::RwLock<Option<(Arc<rustls::sign::CertifiedKey>, Vec<u8>)>>,
    pinned: std::sync::RwLock<Option<Arc<rustls::sign::CertifiedKey>>>,
}

impl CertSet {
    /// Installs (or replaces) the private-CA chain served to clients that ask by
    /// name; the leaf is kept for the self-checks.
    pub fn set_ca(&self, certs: Vec<Vec<u8>>, key: Vec<u8>) -> Result<(), String> {
        let leaf = certs.first().cloned().ok_or("no certificate")?;
        let ck = certified_key(certs, key)?;
        if let Ok(mut g) = self.ca.write() {
            *g = Some((ck, leaf));
        }
        Ok(())
    }

    /// Installs (or replaces) the key-bound certificate served to clients that
    /// connect by IP address.
    pub fn set_pinned(&self, cert: Vec<u8>, key: Vec<u8>) -> Result<(), String> {
        let ck = certified_key(vec![cert], key)?;
        if let Ok(mut g) = self.pinned.write() {
            *g = Some(ck);
        }
        Ok(())
    }

    /// Whether a private-CA certificate is loaded.
    pub fn has_ca(&self) -> bool {
        self.ca.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Whether a key-bound certificate is loaded.
    pub fn has_pinned(&self) -> bool {
        self.pinned.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// The choice described on the type, for a client that sent `sni`.
    pub fn pick(&self, sni: Option<&str>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let ca = self.ca.read().ok().and_then(|g| g.clone());
        let pinned = self.pinned.read().ok().and_then(|g| g.clone());
        match (ca, pinned) {
            (Some((ca, _)), None) => Some(ca),
            (None, p) => p,
            (Some((ca, leaf)), Some(p)) => {
                let covers = sni.is_some_and(|n| {
                    match (
                        webpki::DnsNameRef::try_from_ascii_str(n),
                        webpki::EndEntityCert::try_from(leaf.as_slice()),
                    ) {
                        (Ok(name), Ok(ee)) => ee.verify_is_valid_for_dns_name(name).is_ok(),
                        // A certificate we cannot read here: serve it to
                        // every named host, as before b47.
                        (Ok(_), Err(_)) => true,
                        (Err(_), _) => false,
                    }
                });
                Some(if covers { ca } else { p })
            }
        }
    }
}

impl rustls::server::ResolvesServerCert for CertSet {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.pick(hello.server_name())
    }
}

/// A rustls server config that serves whatever `set` holds at handshake time.
pub fn resolver_config(set: Arc<CertSet>) -> rustls::ServerConfig {
    let mut cfg = rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_cert_resolver(set);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

/// Modification time and size of cert and key: what "the files changed" means.
pub type FileStamp = Option<((SystemTime, u64), (SystemTime, u64))>;

/// Modification time and size of `p`; `None` if it cannot be read.
fn stamp_of(p: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// Reload bookkeeping, separate from the timers so it can be tested.
pub struct CertWatcher {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// State of the files at the last *successful* load.
    loaded: FileStamp,
    /// A forced reload (SIGHUP) that has not succeeded yet.
    forced: bool,
}

impl CertWatcher {
    /// A watcher whose first poll loads unconditionally.
    pub fn new(cert: PathBuf, key: PathBuf) -> Self {
        Self {
            cert,
            key,
            loaded: None,
            forced: true,
        }
    }

    /// Current stamp of both files; `None` if either is missing.
    pub fn stamp(&self) -> FileStamp {
        Some((stamp_of(&self.cert)?, stamp_of(&self.key)?))
    }

    /// Makes the next poll reload even if the files look unchanged (SIGHUP).
    pub fn force(&mut self) {
        self.forced = true;
    }

    /// b51 (doc 34 §5.3): follows [`tls_paths`] when the pair in use moves
    /// (the console published to `<data>/tls/live`, or rolled back to the
    /// install pair); a move forces a reload.
    pub fn follow(&mut self, cert: PathBuf, key: PathBuf) {
        if cert != self.cert || key != self.key {
            log::info!("TLS certificate now from {}", cert.display());
            self.cert = cert;
            self.key = key;
            self.forced = true;
        }
    }

    /// `None`: nothing to do. `Some(Ok)`: new config, already recorded as
    /// loaded. `Some(Err)`: try again later; nothing recorded.
    pub fn poll(&mut self) -> Option<Result<rustls::ServerConfig, String>> {
        let now = self.stamp();
        if !self.forced && now == self.loaded {
            return None;
        }
        match server_config(&self.cert, &self.key) {
            Ok(c) => {
                // Record what was there *before* reading: if the file changed
                // again while we read it, the next poll reloads once more.
                self.loaded = now;
                self.forced = false;
                Some(Ok(c))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Like [`poll`](Self::poll) with a loader of the caller's.
    pub fn poll_with<T>(
        &mut self,
        load: impl FnOnce(&Path, &Path) -> Result<T, String>,
    ) -> Option<Result<T, String>> {
        let now = self.stamp();
        if !self.forced && now == self.loaded {
            return None;
        }
        let r = load(&self.cert, &self.key);
        if r.is_ok() {
            self.loaded = now;
            self.forced = false;
        }
        Some(r)
    }

    /// Like [`poll`](Self::poll), but installs the loaded certificate as the
    /// CA certificate of `set` (b47).
    pub fn poll_set(&mut self, set: &CertSet) -> Option<Result<(), String>> {
        let now = self.stamp();
        if !self.forced && now == self.loaded {
            return None;
        }
        // server_config also checks that key and certificate belong together.
        let r = server_config(&self.cert, &self.key).and_then(|_| {
            let certs = load_certs(&self.cert)?;
            let key = load_key(&self.key)?;
            set.set_ca(certs, key)
        });
        match r {
            Ok(()) => {
                self.loaded = now;
                self.forced = false;
                let fp = load_certs(&self.cert)
                    .ok()
                    .and_then(|c| c.first().map(|d| crate::certmgr::fingerprint(d)));
                note_ca_load(Ok(fp.unwrap_or_default()));
                Some(Ok(()))
            }
            Err(e) => {
                note_ca_load(Err(e.clone()));
                Some(Err(e))
            }
        }
    }
}

/// Outcome of the latest CA-certificate load: (count, fingerprint of the leaf
/// in use, error of the latest attempt). The console's publish waits for the
/// count to move after a `RELOAD` (doc 34 §5.4 step ④).
#[derive(Clone, Debug, Default)]
pub struct CaLoad {
    pub gen: u64,
    pub fp: Option<String>,
    pub err: Option<String>,
}

lazy_static::lazy_static! {
    static ref CA_LOAD: std::sync::Mutex<CaLoad> = Default::default();
    /// The same for the browser entrance's certificate.
    static ref WEB_LOAD: std::sync::Mutex<CaLoad> = Default::default();
}

fn load_cell(slot: Slot) -> &'static std::sync::Mutex<CaLoad> {
    match slot {
        Slot::Api => &CA_LOAD,
        Slot::Web => &WEB_LOAD,
    }
}

fn note_ca_load(r: Result<String, String>) {
    note_load(Slot::Api, r)
}

fn note_load(slot: Slot, r: Result<String, String>) {
    let mut g = load_cell(slot).lock().unwrap_or_else(|e| e.into_inner());
    g.gen += 1;
    match r {
        Ok(fp) => {
            g.fp = Some(fp);
            g.err = None;
        }
        Err(e) => g.err = Some(e),
    }
}

/// The latest CA-certificate load (see [`CaLoad`]).
pub fn ca_load() -> CaLoad {
    load_of(Slot::Api)
}

/// The latest load of `slot`'s certificate.
pub(crate) fn load_of(slot: Slot) -> CaLoad {
    load_cell(slot)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

// ------------------------------------------------------------------ certificate expiry

/// Splits one DER element off `b`: (tag, contents, rest).
pub(crate) fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    Some((tag, &b[hdr..end], &b[end..]))
}

/// An X.509 validity time: UTCTime (`tag` 0x17, two-digit year, 50-99 =
/// 19xx) or GeneralizedTime (0x18), both ending in `Z`; `None` otherwise.
fn der_time(tag: u8, v: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::TimeZone;
    let s = std::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    let (y, rest) = match tag {
        0x17 if s.len() >= 12 => {
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
        }
        0x18 if s.len() >= 14 => (s.get(0..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let n = |a: usize| -> Option<u32> { rest.get(a..a + 2)?.parse().ok() };
    chrono::Utc
        .with_ymd_and_hms(y, n(0)?, n(2)?, n(4)?, n(6)?, n(8)?)
        .single()
}

/// `notAfter` of a DER X.509 certificate.
pub fn cert_not_after(der: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    let (t, cert, _) = der_tlv(der)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, _) = der_tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = tbs;
    // [0] EXPLICIT version, optional.
    if rest.first() == Some(&0xa0) {
        rest = der_tlv(rest)?.2;
    }
    let (_serial, _, r) = der_tlv(rest)?;
    let (_sigalg, _, r) = der_tlv(r)?;
    let (_issuer, _, r) = der_tlv(r)?;
    let (t, validity, _) = der_tlv(r)?;
    if t != 0x30 {
        return None;
    }
    let (_, _, r) = der_tlv(validity)?; // notBefore
    let (tag, v, _) = der_tlv(r)?;
    der_time(tag, v)
}

/// Whole days until the leaf certificate in `path` expires (negative: expired).
pub fn cert_days_left(path: &Path) -> Result<i64, String> {
    let certs = load_certs(path)?;
    let leaf = certs.first().ok_or("no certificate")?;
    let na = cert_not_after(leaf).ok_or("cannot read the certificate's notAfter")?;
    Ok((na - chrono::Utc::now()).num_days())
}

/// `doctor` rollout check: the certificate (and key) load, are not expired,
/// cover `domain`, and chain to `ca` -- i.e. what a legacy 1.8 client will verify.
/// Each line: (ok, text).
pub fn check_cert(
    cert: &Path,
    key: Option<&Path>,
    domain: Option<&str>,
    ca: Option<&Path>,
) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let certs = match load_certs(cert) {
        Ok(c) => c,
        Err(e) => {
            out.push((false, e));
            return out;
        }
    };
    out.push((
        true,
        format!("{}: {} certificate(s)", cert.display(), certs.len()),
    ));
    if let Some(key) = key {
        match server_config(cert, key) {
            Ok(_) => out.push((
                true,
                format!("{}: key loads and is accepted", key.display()),
            )),
            Err(e) => out.push((false, e)),
        }
    }
    let leaf = &certs[0];
    match cert_not_after(leaf) {
        Some(na) => {
            let days = (na - chrono::Utc::now()).num_days();
            let ok = na > chrono::Utc::now() && days >= CERT_WARN_DAYS;
            let what = if na <= chrono::Utc::now() {
                format!("EXPIRED on {}", na.format("%Y-%m-%d"))
            } else {
                format!("valid until {} ({days} days)", na.format("%Y-%m-%d"))
            };
            out.push((ok, what));
        }
        None => out.push((false, "cannot read notAfter".to_owned())),
    }
    let ee = match webpki::EndEntityCert::try_from(leaf.as_slice()) {
        Ok(ee) => ee,
        Err(e) => {
            out.push((false, format!("leaf certificate not parseable: {e:?}")));
            return out;
        }
    };
    match domain {
        Some(d) => match webpki::DnsNameRef::try_from_ascii_str(d) {
            Ok(name) => match ee.verify_is_valid_for_dns_name(name) {
                Ok(()) => out.push((true, format!("covers {d}"))),
                Err(e) => out.push((false, format!("does NOT cover {d} ({e:?})"))),
            },
            Err(_) => out.push((false, format!("{d} is not a valid DNS name"))),
        },
        None => out.push((
            true,
            "host name not checked (no --host with a domain name)".to_owned(),
        )),
    }
    match ca {
        Some(ca) => {
            let roots = match load_certs(ca) {
                Ok(r) => r,
                Err(e) => {
                    out.push((false, e));
                    return out;
                }
            };
            // The chain is checked with rustls-webpki 0.101 (the path validation
            // rustls clients use), not webpki 0.22: 0.22 rejects any CA that
            // carries nameConstraints -- as the private API CA does -- with a
            // misleading UnknownIssuer, although real clients accept the chain.
            use rustls_webpki as rw;
            let mut anchors: Vec<rw::TrustAnchor> = Vec::new();
            for r in roots.iter() {
                match rw::TrustAnchor::try_from_cert_der(r) {
                    Ok(a) => anchors.push(a),
                    Err(e) => out.push((
                        false,
                        format!("{}: not usable as a trust anchor ({e:?})", ca.display()),
                    )),
                }
            }
            let inter: Vec<&[u8]> = certs[1..].iter().map(|c| c.as_slice()).collect();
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
            let now = match rw::Time::try_from(SystemTime::now()) {
                Ok(t) => t,
                Err(_) => {
                    out.push((false, "system clock before 1970".to_owned()));
                    return out;
                }
            };
            let ee2 = match rw::EndEntityCert::try_from(certs[0].as_slice()) {
                Ok(e) => e,
                Err(e) => {
                    out.push((false, format!("leaf not parseable ({e:?})")));
                    return out;
                }
            };
            match ee2.verify_for_usage(
                algs,
                &anchors,
                &inter,
                now,
                rw::KeyUsage::server_auth(),
                &[],
            ) {
                Ok(()) => out.push((true, format!("chains to {}", ca.display()))),
                Err(e) => out.push((false, format!("does NOT chain to {} ({e:?})", ca.display()))),
            }
        }
        None => out.push((true, "chain not checked (no --ca)".to_owned())),
    }
    out
}

// ------------------------------------------------------------------ connection limit

/// Concurrent connections per HTTP listener when `QRD_HTTP_MAX_CONN` is unset
/// (1.0 b31). Far above what a self-hosted fleet needs; it exists so a
/// flood of idle connections ends here rather than at the file-descriptor limit.
pub const DEFAULT_MAX_CONN: usize = 2048;
/// A connection with no traffic in either direction for this long is closed
/// (idle keep-alive connections included).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// `QRD_HTTP_MAX_CONN` (default [`DEFAULT_MAX_CONN`]; 0 or garbage = default).
pub fn max_conn() -> usize {
    crate::common::get_arg_or("QRD_HTTP_MAX_CONN", String::new())
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_MAX_CONN)
}

/// Acceptor (in front of TLS, when there is TLS) that admits at most `max`
/// connections at a time -- one over is closed at once -- and wraps each in
/// an idle timeout.
#[derive(Clone)]
pub struct ConnLimit {
    sem: Arc<tokio::sync::Semaphore>,
    idle: Duration,
    refused: Arc<std::sync::atomic::AtomicU64>,
    /// The switch that sets `max`, for the log.
    switch: &'static str,
    /// Limits per source as well.
    sources: Option<Arc<crate::conngate::ConnGate>>,
    /// Places for programs on this host when the others have taken all (the API's listeners).
    own: Option<Arc<tokio::sync::Semaphore>>,
}

/// The connections kept for programs on this host: health checks, `upgrade.sh`, QRDesk-utils.
const OWN_CONNS: usize = 32;

/// Streams that may know the address of the other end.
pub trait MaybePeer {
    fn peer_ip(&self) -> Option<IpAddr>;
}

impl MaybePeer for AddrStream {
    fn peer_ip(&self) -> Option<IpAddr> {
        Some(self.remote_addr().ip())
    }
}

#[cfg(test)]
impl MaybePeer for tokio::io::DuplexStream {
    fn peer_ip(&self) -> Option<IpAddr> {
        None
    }
}

impl ConnLimit {
    /// At most `max` connections, each closed after `idle` without traffic.
    pub fn new(max: usize, idle: Duration) -> Self {
        Self {
            sem: Arc::new(tokio::sync::Semaphore::new(max.max(1))),
            idle,
            refused: Default::default(),
            switch: "QRD_HTTP_MAX_CONN",
            sources: None,
            own: None,
        }
    }

    /// That of an API listener, plain or HTTPS, each with its own count: at most `max`, one source
    /// [`source_share`] of them. A source may open as many a minute as there are places in all:
    /// enough for many devices that come back together after an outage, and a bound on the TLS
    /// handshakes it can ask for.
    ///
    /// Loopback and the proxies in `TRUSTED_PROXIES` have no limit of their own. Only the address
    /// of the other end is known here, before any header, and a proxy's connections are those of
    /// all its clients: limiting each of them is up to the proxy.
    ///
    /// API 监听端口（明文与 HTTPS 各自计数）的连接数上限：合计 `max`，单个来源占 [`source_share`]。每分钟
    /// 新建的连接，单个来源最多与总数相同：断网恢复后许多设备一起连回来也够用，又限制了它能要求的 TLS 握手
    /// 次数。
    ///
    /// 回环地址和 `TRUSTED_PROXIES` 里的代理不受单来源上限。此时还没读到请求头，只知道对端地址，而代理的
    /// 连接属于它的所有客户端；每个客户端能开多少，由代理自己限制。
    pub fn api(max: usize) -> Self {
        let per_min = u32::try_from(max).unwrap_or(u32::MAX);
        let gate = crate::conngate::ConnGate::new("HTTP API", max, per_min, source_share(max));
        let mut limit = Self::new(max, IDLE_TIMEOUT).with_sources("QRD_HTTP_MAX_CONN", gate);
        limit.own = Some(Arc::new(tokio::sync::Semaphore::new(OWN_CONNS)));
        limit
    }

    /// The same for another switch, and with limits per source.
    ///
    /// 同上，但由另一个开关控制，并按来源限制。
    pub fn with_sources(mut self, switch: &'static str, gate: crate::conngate::ConnGate) -> Self {
        self.switch = switch;
        self.sources = Some(Arc::new(gate));
        self
    }

    /// Connections that can still be admitted.
    pub fn available(&self) -> usize {
        self.sem.available_permits()
    }
}

impl<I, S> axum_server::accept::Accept<I, S> for ConnLimit
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + MaybePeer,
{
    type Stream = Guarded<I>;
    type Service = S;
    type Future = std::future::Ready<std::io::Result<(Guarded<I>, S)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        // A trusted proxy speaks for many clients.
        let direct = stream.peer_ip().filter(|ip| {
            !switches::trusted_proxies()
                .iter()
                .any(|n| n.contains(switches::canonical_ip(*ip)))
        });
        let source = match (&self.sources, direct) {
            (Some(gate), Some(ip)) => match gate.try_admit(ip) {
                Ok(p) => p,
                Err(_) => return std::future::ready(Err(std::io::Error::other("source limit"))),
            },
            _ => None,
        };
        let mut place = self.sem.clone().try_acquire_owned();
        if let Some(own) = &self.own {
            if place.is_err() && direct.is_some_and(switches::is_loopback) {
                place = own.clone().try_acquire_owned();
            }
        }
        match place {
            Ok(permit) => {
                let mut g = Guarded::new(stream, permit, self.idle);
                g._source = source;
                std::future::ready(Ok((g, service)))
            }
            Err(_) => {
                let n = self
                    .refused
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n % 1000 == 0 {
                    log::warn!(
                        "HTTP connection limit reached ({}); {} refused so far",
                        self.switch,
                        n + 1
                    );
                }
                std::future::ready(Err(std::io::Error::other("connection limit")))
            }
        }
    }
}

/// A connection holding its [`ConnLimit`] permit, closed with `TimedOut` when
/// neither a read nor a write makes progress for the idle time.
pub struct Guarded<I> {
    inner: I,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _source: Option<crate::conngate::Permit>,
    idle: Duration,
    timer: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl<I> Guarded<I> {
    fn new(inner: I, permit: tokio::sync::OwnedSemaphorePermit, idle: Duration) -> Self {
        Self {
            inner,
            _permit: permit,
            _source: None,
            idle,
            timer: Box::pin(tokio::time::sleep(idle)),
        }
    }

    fn touch(&mut self) {
        let at = tokio::time::Instant::now() + self.idle;
        self.timer.as_mut().reset(at);
    }

    /// Called when the inner stream is pending: true once the idle time is up.
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        use std::future::Future;
        self.timer.as_mut().poll(cx).is_ready()
    }
}

fn idle_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "idle connection")
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Guarded<I> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(r) => {
                this.touch();
                Poll::Ready(r)
            }
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(idle_error())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Guarded<I> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(r) => {
                this.touch();
                Poll::Ready(r)
            }
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(idle_error())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(r) => {
                this.touch();
                Poll::Ready(r)
            }
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(idle_error())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ------------------------------------------------------------------ serving

/// What a connection may have hyper hold: a request's head, all of it, and the part of a body or
/// an answer that is on its way. A longer head is answered 431. Ours stay far below: tokens and
/// cookies are under 1 KB, and the longest, a release upload, carries its manifest with the notes
/// in a header.
const CONN_BUFFER: usize = 64 * 1024;

/// Hyper settings for every HTTP listener (plain, TLS and the browser entrance). While a head is
/// read nothing is known of who sends it, neither the allow list nor any rate limit applies, so
/// this is all that bounds it: `HEADER_TIMEOUT` (slow-loris bound) and [`CONN_BUFFER`].
///
/// HTTP/1.1 only. The TLS side offers nothing else, but hyper would still change to HTTP/2 for a
/// client that just starts with it, and there one connection holds as many request bodies as it
/// has streams: the limit on connections would bound nothing.
///
/// 所有 HTTP 监听（明文、TLS、网页入口）共用的设置。读请求头时还不知道对方是谁，来源名单和限速都没有
/// 起作用，能限制它的只有这里：`HEADER_TIMEOUT` 和 [`CONN_BUFFER`]。
///
/// 只接受 HTTP/1.1。TLS 一侧虽然只声明了它，但客户端直接按 HTTP/2 开头时 hyper 仍会切换过去；那样一条
/// 连接有多少个流就能占多少份正文，连接数上限形同虚设。
fn http_config() -> HttpConfig {
    HttpConfig::new()
        .http1_only(true)
        .http1_header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(CONN_BUFFER)
        .build()
}

/// TCP settings for both listeners: no Nagle delay, 60 s keepalive.
fn incoming_config() -> AddrIncomingConfig {
    AddrIncomingConfig::new()
        .tcp_nodelay(true)
        .tcp_keepalive(Some(Duration::from_secs(60)))
        .build()
}

/// Opens an API port, however long another program keeps it (see `common::open_port`).
async fn open_api(addr: SocketAddr, what: &str) -> axum_server::Server {
    let port = format!("{what} port {addr}");
    let l = crate::common::open_port(&port, || bind_std(addr)).await;
    let max = max_conn();
    // The installation guide has readers look for this line.
    log::info!("{what} listening on {addr}");
    log::info!(
        "{addr}: at most {max} concurrent connections, {} per source (QRD_HTTP_MAX_CONN)",
        source_share(max)
    );
    axum_server::from_tcp(l)
}

/// Serves `app` over plain HTTP on `addr`, once that port can be had.
pub async fn serve_plain(
    addr: SocketAddr,
    app: Router,
    handle: Option<axum_server::Handle>,
) -> std::io::Result<()> {
    let mut server = open_api(addr, "API server")
        .await
        .acceptor(ConnLimit::api(max_conn()))
        .http_config(http_config())
        .addr_incoming_config(incoming_config());
    if let Some(h) = handle {
        server = server.handle(h);
    }
    server
        .serve(app.into_make_service_with_connect_info::<PeerAddr>())
        .await
}

/// Serves `app` over HTTPS on `addr`, once that port can be had, with the given (reloadable)
/// TLS config.
pub async fn serve_tls(
    addr: SocketAddr,
    app: Router,
    tls: RustlsConfig,
    handle: Option<axum_server::Handle>,
) -> std::io::Result<()> {
    let limit = ConnLimit::api(max_conn());
    serve_tls_on(open_api(addr, "HTTPS API").await, app, tls, limit, handle).await
}

async fn serve_tls_on(
    server: axum_server::Server,
    app: Router,
    tls: RustlsConfig,
    limit: ConnLimit,
    handle: Option<axum_server::Handle>,
) -> std::io::Result<()> {
    let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(tls)
        .handshake_timeout(HANDSHAKE_TIMEOUT)
        .acceptor(limit);
    let mut server = server
        .acceptor(acceptor)
        .http_config(http_config())
        .addr_incoming_config(incoming_config());
    if let Some(h) = handle {
        server = server.handle(h);
    }
    server
        .serve(app.into_make_service_with_connect_info::<PeerAddr>())
        .await
}

lazy_static::lazy_static! {
    /// Woken by SIGHUP (see `api::install_signal_handlers`).
    pub static ref RELOAD: tokio::sync::Notify = tokio::sync::Notify::new();
    /// The same for the browser entrance. Its own signal: `Notify` wakes one
    /// waiter, so a shared one would reach either task.
    pub static ref WEB_RELOAD: tokio::sync::Notify = tokio::sync::Notify::new();
}

/// The signal that makes `slot`'s listener read its files again.
pub(crate) fn reload_of(slot: Slot) -> &'static tokio::sync::Notify {
    match slot {
        Slot::Api => &RELOAD,
        Slot::Web => &WEB_RELOAD,
    }
}

/// b51 (doc 34 phase 2): the console asked for a new key-bound certificate;
/// the TLS task makes one at the next `RELOAD`.
pub static ROTATE_PINNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Run the TLS listener. Never returns while the process lives (errors are
/// logged).
///
/// b47 (doc 22): with `sk` (the server key) and `QRD_TLS_PINNED` not off, a
/// key-bound certificate is made at once and the listener starts with it; the
/// CA certificate at `cert`/`key` is added whenever it loads and is served to
/// clients that name a host it covers (see [`CertSet`]). Without `sk`, or with
/// `QRD_TLS_PINNED=N`, the listener waits for the CA certificate as before.
pub async fn run_tls(
    addr: SocketAddr,
    app: Router,
    cert: PathBuf,
    key: PathBuf,
    sk: Option<hbb_common::sodiumoxide::crypto::sign::SecretKey>,
) {
    let set = Arc::new(CertSet::default());
    let pinned_sk = sk.filter(|_| crate::tls_pinned::enabled());
    let renew_pinned = |sk: &hbb_common::sodiumoxide::crypto::sign::SecretKey, set: &CertSet| {
        match crate::tls_pinned::ensure(&crate::tls_pinned::dir(), sk) {
            Ok(p) => match set.set_pinned(p.cert.clone(), p.key.clone()) {
                Ok(()) => crate::tls_pinned::set_fingerprint(p.fingerprint()),
                Err(e) => log::error!("key-bound TLS certificate rejected: {e}"),
            },
            Err(e) => log::error!("key-bound TLS certificate: {e}"),
        }
    };
    match &pinned_sk {
        Some(sk) => {
            renew_pinned(sk, &set);
            log::info!(
                "key-bound TLS certificate SHA-256 {}",
                crate::tls_pinned::fingerprint()
            );
        }
        None if sk_missing_note() => {}
        None => log::info!("key-bound TLS certificate off (QRD_TLS_PINNED=N)"),
    }
    let mut w = CertWatcher::new(cert, key);
    let mut complained = false;
    loop {
        match w.poll_set(&set) {
            Some(Ok(())) => break,
            Some(Err(e)) => {
                if !complained {
                    if set.has_pinned() {
                        log::warn!(
                            "CA certificate not loaded ({e}): serving the key-bound certificate only; \
                             browsers will warn, QRDesk clients connect normally (retrying)"
                        );
                    } else {
                        log::error!(
                            "TLS API not started yet: {e} (retrying; QRD_TLS_PORT=0 disables TLS)"
                        );
                    }
                    complained = true;
                }
                w.force();
                if set.has_pinned() {
                    break;
                }
            }
            None => {}
        }
        let wait = if w.stamp().is_some() {
            CERT_RETRY
        } else {
            CERT_POLL
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = RELOAD.notified() => {}
        }
        let (c, k) = tls_paths();
        w.follow(c, k);
    }
    let set2 = set.clone();
    tokio::spawn(async move {
        let mut next = if set2.has_ca() { CERT_POLL } else { CERT_RETRY };
        let mut last_pinned_check = std::time::Instant::now();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(next) => {}
                _ = RELOAD.notified() => w.force(),
            }
            let (c, k) = tls_paths();
            w.follow(c, k);
            if let Some(sk) = &pinned_sk {
                if ROTATE_PINNED.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    match crate::tls_pinned::rotate(&crate::tls_pinned::dir(), sk) {
                        Ok(p) => match set2.set_pinned(p.cert.clone(), p.key.clone()) {
                            Ok(()) => {
                                crate::tls_pinned::set_fingerprint(p.fingerprint());
                                log::warn!(
                                    "key-bound TLS certificate replaced on request, SHA-256 {}",
                                    p.fingerprint()
                                );
                            }
                            Err(e) => log::error!("new key-bound TLS certificate rejected: {e}"),
                        },
                        Err(e) => log::error!("key-bound TLS certificate replacement failed: {e}"),
                    }
                }
                if last_pinned_check.elapsed() >= crate::tls_pinned::CHECK_EVERY {
                    last_pinned_check = std::time::Instant::now();
                    renew_pinned(sk, &set2);
                }
            }
            next = match w.poll_set(&set2) {
                None => CERT_POLL,
                Some(Ok(())) => {
                    log::info!("TLS certificate (re)loaded");
                    CERT_POLL
                }
                Some(Err(e)) => {
                    if set2.has_ca() {
                        log::error!("TLS certificate reload failed, keeping the old one: {e}");
                    }
                    w.force();
                    if set2.has_ca() {
                        CERT_RETRY
                    } else {
                        CERT_POLL
                    }
                }
            };
        }
    });
    let tls = RustlsConfig::from_config(Arc::new(resolver_config(set)));
    if let Err(e) = serve_tls(addr, app, tls, None).await {
        log::error!("HTTPS API stopped: {e}");
    }
}

/// The entrance's certificate, handed out only to clients that ask for its
/// host by name. Someone scanning the address without a name, or with another
/// one, gets a failed handshake and learns no name from it.
///
/// 只有按名字请求本入口的客户端才拿得到证书；不带名字或带别的名字来扫描的，握手直接失败，
/// 看不到任何域名。
struct WebCert {
    host: String,
    pair: std::sync::RwLock<Option<Arc<rustls::sign::CertifiedKey>>>,
}

impl WebCert {
    /// No certificate for a missing or another name, so the handshake fails.
    ///
    /// 没带名字或名字不符就不给证书，握手随之失败。
    fn pick(&self, sni: Option<&str>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        sni.filter(|n| n.eq_ignore_ascii_case(&self.host))?;
        self.pair.read().ok().and_then(|g| g.clone())
    }

    /// Loads the pair if it may be served here; the fingerprint of the leaf. On an error the pair
    /// loaded before stays.
    ///
    /// 可以用在这里才加载，返回叶证书的指纹。出错时继续用之前加载的。
    fn load(&self, cert: &Path, key: &Path) -> Result<String, String> {
        let certs = load_certs(cert)?;
        let leaf = certs.first().ok_or("no certificate")?;
        web_cert_ok(leaf, &self.host)?;
        let fp = crate::certmgr::fingerprint(leaf);
        let ck = certified_key(certs, load_key(key)?)?;
        *self.pair.write().unwrap_or_else(|e| e.into_inner()) = Some(ck);
        Ok(fp)
    }
}

impl rustls::server::ResolvesServerCert for WebCert {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.pick(hello.server_name())
    }
}

/// Whether the leaf may stand at the entrance: it covers `host` and shows no
/// other host under the API's domain.
///
/// 叶证书能否用在网页入口：它覆盖 `host`，且不会露出账号接口域名下的其他主机名。
fn web_cert_ok(leaf: &[u8], host: &str) -> Result<(), String> {
    let name = webpki::DnsNameRef::try_from_ascii_str(host)
        .map_err(|_| "QRD_WEB_HOST is not a DNS name".to_owned())?;
    webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| format!("certificate unreadable: {e:?}"))?
        .verify_is_valid_for_dns_name(name)
        .map_err(|_| "the certificate does not cover QRD_WEB_HOST".to_owned())?;
    let info = crate::certmgr::parse(leaf).ok_or("certificate unreadable")?;
    let mut names = info.names;
    names.push(info.subject);
    match crate::certmgr::gives_api_away(&names, host) {
        Some(why) => Err(format!("the certificate shows a host name: {why}")),
        None => Ok(()),
    }
}

/// Runs the browser entrance on its own port (doc 63 §3.6). It opens only once
/// it has a certificate of its own, and never falls back to one of the API's.
///
/// 网页入口的监听。有了自己的证书才开端口，绝不退回去用账号接口的任何证书。
pub async fn run_web(addr: SocketAddr, app: Router, host: String, limits: switches::WebLimits) {
    let set = Arc::new(WebCert {
        host,
        pair: Default::default(),
    });
    let (c, k) = web_tls_paths();
    let mut w = CertWatcher::new(c, k);
    let mut said = false;
    let mut poll = move |set: &WebCert, force: bool| {
        let (c, k) = web_tls_paths();
        w.follow(c, k);
        if force {
            w.force();
        }
        let r = w.poll_with(|c, k| set.load(c, k));
        if let Some(r) = &r {
            note_load(Slot::Web, r.clone());
        }
        match r {
            None => true,
            Some(Ok(_)) => {
                log::info!("browser entrance: certificate loaded");
                said = false;
                true
            }
            Some(Err(e)) => {
                if !said {
                    log::error!("browser entrance: certificate not loaded: {e} (retrying)");
                    said = true;
                }
                if !web_open() {
                    set_web_problem(Some(("web_no_cert", e)));
                }
                false
            }
        }
    };
    while !poll(&set, false) {
        tokio::select! {
            _ = tokio::time::sleep(CERT_RETRY) => {}
            _ = WEB_RELOAD.notified() => {}
        }
    }
    let set2 = set.clone();
    let watch = async move {
        let mut ok = true;
        loop {
            let force = tokio::select! {
                _ = tokio::time::sleep(if ok { CERT_POLL } else { CERT_RETRY }) => !ok,
                _ = WEB_RELOAD.notified() => true,
            };
            ok = poll(&set2, force);
        }
    };
    let mut cfg = rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_cert_resolver(set);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // One address may not take the whole entrance from the others.
    let per_ip = source_share(limits.conns);
    let gate =
        crate::conngate::ConnGate::new("browser entrance", limits.conns, WEB_CONN_PER_MIN, per_ip);
    let limit = ConnLimit::new(limits.conns, IDLE_TIMEOUT).with_sources("QRD_WEB_MAX_CONN", gate);
    if let Ok(mut g) = WEB_LIMIT.write() {
        *g = Some((limit.clone(), limits.conns));
    }
    let tls = RustlsConfig::from_config(Arc::new(cfg));
    // A port in use may become free again; until then nothing is served, and the
    // console says so.
    let serve = async move {
        loop {
            let e = match bind_std(addr).await {
                Ok(l) => {
                    log::info!(
                    "browser entrance listening on {addr}: at most {} connections, {per_ip} per \
                     address",
                    limits.conns
                );
                    set_web_problem(None);
                    let _open = WebOpen::new();
                    let r = serve_tls_on(
                        axum_server::from_tcp(l),
                        app.clone(),
                        tls.clone(),
                        limit.clone(),
                        None,
                    )
                    .await;
                    r.err().map(|e| e.to_string()).unwrap_or_default()
                }
                Err(e) => e.to_string(),
            };
            set_web_problem(Some(("web_port_busy", format!("{addr}: {e}"))));
            tokio::time::sleep(BIND_RETRY).await;
        }
    };
    tokio::select! {
        () = watch => {}
        () = serve => {}
    }
}

/// How soon a port that could not be opened is tried again.
pub(crate) const BIND_RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

/// While it lives the entrance's port counts as open.
struct WebOpen;

impl WebOpen {
    fn new() -> Self {
        WEB_OPEN.store(true, Ordering::Relaxed);
        WebOpen
    }
}

impl Drop for WebOpen {
    fn drop(&mut self) {
        WEB_OPEN.store(false, Ordering::Relaxed);
    }
}

async fn bind_std(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    tokio::net::TcpListener::bind(addr).await?.into_std()
}

/// Whether the entrance is listening, or could be: asked before a certificate is
/// ordered, which would be wasted without the port. The orders a public CA grants are few.
///
/// 网页入口是否正在监听，或端口能否打开。下单申请证书之前要问：端口开不了，签出来的证书也用不上，
/// 而公共 CA 的签发额度有限。
pub(crate) async fn web_port_ready() -> Result<(), String> {
    if web_open() {
        return Ok(());
    }
    let port = WEB_TLS_PORT.load(Ordering::Relaxed);
    if port == 0 {
        let why = web_problem().map(|(c, d)| format!("{c} {d}"));
        return Err(why.unwrap_or_else(|| "web_not_started".to_owned()));
    }
    let ip = API_BIND_IP.read().ok().and_then(|g| *g);
    let addr = SocketAddr::new(ip.unwrap_or(IpAddr::from([0, 0, 0, 0])), port);
    match bind_std(addr).await {
        Ok(_) => Ok(()),
        // `run_web` may have opened it this very moment.
        Err(_) if web_open() => Ok(()),
        Err(e) => Err(format!("web_port_busy {addr}: {e}")),
    }
}

lazy_static::lazy_static! {
    static ref WEB_LIMIT: std::sync::RwLock<Option<(ConnLimit, usize)>> = Default::default();
}

/// Connections the browser entrance holds now, for the console.
pub(crate) fn web_conns() -> usize {
    match WEB_LIMIT.read().as_deref() {
        Ok(Some((l, max))) => max.saturating_sub(l.available()),
        _ => 0,
    }
}

/// New connections of one address per minute at the browser entrance.
const WEB_CONN_PER_MIN: u32 = 240;

/// Keyless servers (no `id_ed25519`) cannot bind a certificate; say so once.
fn sk_missing_note() -> bool {
    if crate::tls_pinned::enabled() {
        log::warn!("no server key: the key-bound TLS certificate is not available (clients must use a domain)");
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All bodies together hold no more than they may: the request that goes over is told to come
    /// again, and what the others hold is given back once they are answered.
    #[tokio::test]
    async fn request_bodies_share_one_budget() {
        use axum::{extract::ContentLengthLimit, routing::post};
        let of = Bodies::new(400);
        let guard = BodyGuard {
            inner: Router::new().route(
                "/",
                post(
                    |ContentLengthLimit(Json(v)): ContentLengthLimit<
                        Json<serde_json::Value>,
                        90,
                    >| async move { v.to_string() },
                ),
            ),
            max: 1000,
            timeout: Duration::from_secs(20),
            bodies: Some(of.clone()),
        };
        // One JSON string of 80 bytes, in two halves.
        let start = |g: &BodyGuard<Router>| {
            let (mut tx, body) = hyper::Body::channel();
            let req = Request::post("/")
                .header("content-type", "application/json")
                .header("content-length", "80")
                .body(body)
                .unwrap();
            let answer = tokio::spawn(g.clone().call(req));
            tx.try_send_data(format!("\"{}", "a".repeat(39)).into())
                .unwrap();
            (tx, answer)
        };
        let held = |n: usize| {
            let of = of.clone();
            async move {
                for _ in 0..500 {
                    let all = of.held().all;
                    if all == n {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("{} held, not {n}", of.held().all);
            }
        };
        let (mut tx1, first) = start(&guard);
        held(40).await;
        let (tx2, second) = start(&guard);
        held(80).await;
        let (_tx3, third) = start(&guard);
        let r = third.await.unwrap().unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        held(80).await;
        // One that hangs up gives its part back too.
        second.abort();
        drop(tx2);
        held(40).await;
        tx1.send_data(format!("{}\"", "a".repeat(39)).into())
            .await
            .unwrap();
        drop(tx1);
        assert_eq!(first.await.unwrap().unwrap().status(), StatusCode::OK);
        held(0).await;
        assert!(
            of.held().by.is_empty(),
            "sources that hold nothing are forgotten"
        );
    }

    /// Several sources can fill the whole; then only the programs on this host get more, up to
    /// their own share.
    #[test]
    fn bodies_of_this_host_have_their_share() {
        let of = Bodies::new(400);
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let mut held = vec![];
        for i in 1..=4 {
            let p = of.part(ip(&format!("198.51.100.{i}")));
            assert!(p.grow(100));
            assert!(!p.grow(1), "over its share");
            held.push(p);
        }
        assert!(!of.part(ip("198.51.100.9")).grow(1), "all taken");
        let own = of.part(ip("127.0.0.1"));
        assert!(own.grow(100));
        assert!(!of.part(ip("::ffff:127.0.0.1")).grow(1), "a bound here too");
        held.push(own);
        assert_eq!(of.held().by.len(), 5);
        drop(held);
        let left = of.held();
        assert_eq!((left.all, left.by.len()), (0, 0));
    }

    /// One end of a pipe that says it comes from an address.
    struct From(tokio::io::DuplexStream, IpAddr);

    impl MaybePeer for From {
        fn peer_ip(&self) -> Option<IpAddr> {
            Some(self.1)
        }
    }

    impl tokio::io::AsyncRead for From {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for From {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// One source cannot take a listener from the others, and the others together cannot take it
    /// from the programs on this host. A proxy that is trusted is not one source.
    #[tokio::test]
    async fn one_source_does_not_take_all_connections() {
        use axum_server::accept::Accept;
        /// Up to `n` connections of `ip`: those admitted.
        async fn open(l: &ConnLimit, ip: &str, n: usize) -> Vec<Guarded<From>> {
            let mut held = vec![];
            for _ in 0..n {
                let from = From(tokio::io::duplex(64).0, ip.parse().unwrap());
                if let Ok((g, ())) = l.accept(from, ()).await {
                    held.push(g);
                }
            }
            held
        }
        let l = ConnLimit::api(DEFAULT_MAX_CONN);
        let flood = open(&l, "198.51.100.1", 2100).await;
        assert_eq!(flood.len(), 512);
        let others = open(&l, "198.51.100.2", 100).await;
        assert_eq!(others.len(), 100, "the others are admitted");
        drop((flood, others));
        assert_eq!(l.available(), DEFAULT_MAX_CONN, "all given back");

        // The share follows the limit.
        let l = ConnLimit::api(16);
        let mut held = vec![];
        for i in 1..=4 {
            let mut v = open(&l, &format!("198.51.100.{i}"), 10).await;
            assert_eq!(v.len(), 4);
            held.append(&mut v);
        }
        assert!(open(&l, "198.51.100.9", 1).await.is_empty(), "all taken");
        let own = open(&l, "127.0.0.1", 100).await;
        assert_eq!(own.len(), OWN_CONNS);
        drop(held.pop());
        let again = open(&l, "198.51.100.4", 2).await;
        assert_eq!(again.len(), 1, "a closed connection makes room for one");
        drop((held, own, again));

        let _env = crate::api_tests::Env::lock();
        std::env::set_var("TRUSTED_PROXIES", "192.0.2.10");
        let proxy = open(&l, "::ffff:192.0.2.10", 20).await.len();
        std::env::remove_var("TRUSTED_PROXIES");
        assert_eq!(proxy, 16, "a proxy has room for all its clients");
    }

    #[tokio::test]
    async fn conn_limit_admits_max_and_releases() {
        use axum_server::accept::Accept;
        let l = ConnLimit::new(2, Duration::from_secs(60));
        let (a, _a2) = tokio::io::duplex(64);
        let (b, _b2) = tokio::io::duplex(64);
        let (c, _c2) = tokio::io::duplex(64);
        let first = l.accept(a, ()).await.unwrap();
        let _second = l.accept(b, ()).await.unwrap();
        assert_eq!(l.available(), 0);
        assert!(l.accept(c, ()).await.is_err(), "one over the limit");
        drop(first);
        let (d, _d2) = tokio::io::duplex(64);
        assert!(
            l.accept(d, ()).await.is_ok(),
            "a closed connection frees its slot"
        );
    }

    #[tokio::test]
    async fn idle_connection_times_out() {
        use axum_server::accept::Accept;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = ConnLimit::new(4, Duration::from_millis(200));
        let (a, mut peer) = tokio::io::duplex(64);
        let (mut g, ()) = l.accept(a, ()).await.unwrap();
        // Traffic keeps it open...
        let mut buf = [0u8; 4];
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            peer.write_all(b"ping").await.unwrap();
            g.read_exact(&mut buf).await.unwrap();
        }
        // ...silence closes it.
        let t0 = std::time::Instant::now();
        let e = g.read(&mut buf).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(t0.elapsed() >= Duration::from_millis(150));
    }

    #[test]
    fn max_conn_default() {
        if std::env::var("QRD_HTTP_MAX_CONN").is_err() {
            assert_eq!(max_conn(), DEFAULT_MAX_CONN);
        }
    }

    #[test]
    fn plain_whitelist() {
        let ok = [
            (Method::GET, "/api/qrd/caps"),
            (Method::POST, "/api/heartbeat"),
            (Method::POST, "/api/sysinfo"),
            (Method::POST, "/api/sysinfo_ver"),
            (Method::POST, "/api/qrd/update/check"),
            (Method::GET, "/api/qrd/update/file/macos-arm64/84"),
            (Method::POST, "/api/qrd/update/report"),
            (Method::GET, "/api/health"),
        ];
        for (m, p) in ok {
            assert!(plain_allowed(&m, p), "{m} {p}");
        }
        let no = [
            (Method::POST, "/api/login"),
            (Method::POST, "/api/password"),
            (Method::GET, "/api/ab"),
            (Method::POST, "/api/audit/conn"),
            (Method::GET, "/api/qrd/update/device"),
            (Method::POST, "/api/qrd/update/push"),
            (Method::POST, "/api/qrd/bind"),
            (Method::POST, "/api/qrd/path-stat"),
            (Method::POST, "/api/qrd/wake"),
            (Method::GET, "/api/qrd/update/file/x"),
            (Method::GET, "/api/qrd/update/file/x/1/2"),
            (Method::POST, "/api/qrd/caps"),
            (Method::GET, "/api/heartbeat"),
        ];
        for (m, p) in no {
            assert!(!plain_allowed(&m, p), "{m} {p}");
        }
    }

    #[test]
    fn forged_xff_is_ignored() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        let peer: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(real_ip(peer, &h, &[]), peer);
        // From a trusted proxy, the rightmost entry wins.
        h.insert(
            "x-forwarded-for",
            "198.51.100.1, 192.0.2.9".parse().unwrap(),
        );
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let trusted = switches::parse_nets("10.0.0.0/8");
        assert_eq!(
            real_ip(proxy, &h, &trusted),
            "192.0.2.9".parse::<IpAddr>().unwrap()
        );
        // With a port too. What cannot be read is the proxy: the entry before is the client's own.
        for (last, want) in [
            ("192.0.2.9:4711", "192.0.2.9"),
            ("[2001:db8::9]:4711", "2001:db8::9"),
            ("[2001:db8::9]", "2001:db8::9"),
            ("2001:db8::9", "2001:db8::9"),
            ("[::ffff:192.0.2.9]:80", "192.0.2.9"),
            ("unknown", "10.0.0.2"),
            ("", "10.0.0.2"),
            ("192.0.2.9:", "10.0.0.2"),
            ("192.0.2.9:99999", "10.0.0.2"),
        ] {
            let v = format!("198.51.100.1, {last}");
            h.insert("x-forwarded-for", v.parse().unwrap());
            let want: IpAddr = want.parse().unwrap();
            assert_eq!(real_ip(proxy, &h, &trusted), want, "{last}");
        }
        // In headers of their own: the last one counts, also when it is no text.
        h.insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
        h.append("x-forwarded-for", "192.0.2.9:1".parse().unwrap());
        let want: IpAddr = "192.0.2.9".parse().unwrap();
        assert_eq!(real_ip(proxy, &h, &trusted), want);
        let odd = axum::http::HeaderValue::from_bytes(b"\xff").unwrap();
        h.append("x-forwarded-for", odd);
        assert_eq!(real_ip(proxy, &h, &trusted), proxy);
        // What the client put before it need not be text.
        let odd = axum::http::HeaderValue::from_bytes(b"\xff, 192.0.2.9").unwrap();
        h.insert("x-forwarded-for", odd);
        assert_eq!(real_ip(proxy, &h, &trusted), want);
        // Mapped v4 peer is canonicalised.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            real_ip(mapped, &HeaderMap::new(), &[]),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    async fn drain(b: hyper::Body) -> Result<Vec<u8>, String> {
        hyper::body::to_bytes(b)
            .await
            .map(|x| x.to_vec())
            .map_err(|e| e.to_string())
    }

    #[hbb_common::tokio::test]
    async fn capped_body_enforces_cap() {
        let ok = capped_body(
            hyper::Body::from(vec![1u8; 10]),
            10,
            Duration::from_secs(5),
            None,
        );
        assert_eq!(drain(ok).await.unwrap().len(), 10);
        let big = capped_body(
            hyper::Body::from(vec![1u8; 11]),
            10,
            Duration::from_secs(5),
            None,
        );
        assert!(drain(big).await.is_err());
    }

    #[hbb_common::tokio::test]
    async fn capped_body_times_out() {
        let (mut tx, body) = hyper::Body::channel();
        let held = tokio::spawn(async move {
            let _ = tx.send_data(hyper::body::Bytes::from_static(b"x")).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(tx);
        });
        let t0 = std::time::Instant::now();
        let r = drain(capped_body(body, 100, Duration::from_millis(200), None)).await;
        assert!(r.is_err());
        assert!(t0.elapsed() < Duration::from_secs(2));
        held.abort();
    }

    #[test]
    fn utc_and_generalized_time() {
        let t = der_time(0x17, b"491231235959Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2049-12-31T23:59:59+00:00");
        let t = der_time(0x17, b"500101000000Z").unwrap();
        assert_eq!(t.to_rfc3339(), "1950-01-01T00:00:00+00:00");
        let t = der_time(0x18, b"20991231235959Z").unwrap();
        assert_eq!(t.to_rfc3339(), "2099-12-31T23:59:59+00:00");
        assert!(der_time(0x17, b"garbage").is_none());
    }
}
