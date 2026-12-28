//! The web console: read views, and a small set of confirmed writes.
//!
//! Served under `/admin` by the HTTPS listener only -- `api::serve` merges this
//! router into the TLS app and never into the plain one -- and only when
//! `QRD_ADMIN_WEB=Y`. Client addresses outside `QRD_ADMIN_WEB_ALLOW` (default
//! loopback only since 1.0 b31; set it for LAN access) get the same 404 as a
//! disabled console.
//!
//! * Pages and assets are static (`admin_web/`, compiled in with
//!   `include_str!`); they carry no data and need no session. Everything they
//!   show comes from `GET /admin/api/*` as JSON and is put into the page with
//!   `textContent`, never as HTML.
//! * Sign-in: `POST /admin/api/login` with the account password (TLS only; a
//!   browser cannot seal). Enabled admins only; the login rate limits of
//!   `/api/login` apply. Success and failure are recorded as server alarms
//!   (2002 / 2003, device "") and pushed to admins like other alarms.
//! * Session: a `web` row in `user_token` (sha256 only), as an
//!   `HttpOnly; Secure; SameSite=Strict; Path=/admin` cookie. 8 hours absolute,
//!   30 minutes idle; `token list` shows it and `token revoke` ends it.
//! * Data endpoints are GETs. Nothing here returns password hashes, token
//!   values (8-character ids only), keys, backup contents or notification URLs
//!   (host names only).
//! * Writes: one `POST /admin/api/action` endpoint. Every call needs
//!   the session's CSRF token in `X-QRD-CSRF` (derived from the session token,
//!   handed out by login and `/me`, compared in constant time) and passes the
//!   level check of `elevate.rs`: a password entered once opens a window of 10
//!   minutes for L1 writes and 5 minutes for L2; L3 writes always need the
//!   password and the target typed again. The password is checked like a login
//!   (same limiter and lockout).
//!   Each change is recorded as server alarm 2004 and pushed to admins, except
//!   marking alarms handled, which is only recorded.
//! * Since 1.0 b31 also: `device_macs` (register a device's NIC MACs
//!   for wake, like `QRDesk-utils peer nics`), `device_update_push` (the
//!   same queued command as `/api/qrd/update/push`, for any device), and
//!   `POST /admin/api/release/upload` -- the installer as the raw body, the
//!   signed manifest, signature and password in headers -- which does what
//!   `QRDesk-utils release add` does, checked against the release public key
//!   the server is configured with (`QRD_RELEASE_PUBKEY` or `./release.pub`).
//!   Same session, CSRF and audit rules as every other write.
//! * Since 1.0 b44 (doc 17): the DDNS page (`/admin/ddns`, actions `ddns_*`)
//!   and the settings page (`/admin/settings`) with the console whitelist
//!   (`allow_add` / `allow_remove`). Whitelisted LAN addresses / ranges reach
//!   the console like `QRD_ADMIN_WEB_ALLOW` ones; only LAN ranges can be added
//!   here, and loopback is always allowed, so a bad entry cannot lock the
//!   admin out. DDNS provider secrets are write-only (`crate::secret`).
//!
//! 网页管理台：只在 HTTPS 端口提供，来源地址不在允许名单里的，得到与“没有管理台”
//! 相同的 404。登录后的会话存在 HttpOnly Cookie 里，绝对 8 小时、空闲 30 分钟失效。
//! 每次写操作都要核对会话、CSRF 令牌和来源页面，并按操作级别要求再次输入密码
//! （见 `elevate.rs`）；所有写操作都留记录。接口从不返回密码散列、令牌和密钥。

use crate::api::{db_error, json_err, rate_limited, JSON_LIMIT};
use crate::database::{self, User};
use crate::listener::{self, ClientIp, PeerAddr};
use crate::qrd::{self, QrdState};
use crate::totp::{Operator, Write};
use crate::{account, ddns, relays, switches};
use axum::{
    extract::{ConnectInfo, ContentLengthLimit, Extension, Query},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{log, tokio};
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    ops::DerefMut,
    path::{Path, PathBuf},
    time::Duration,
};

/// The session cookie.
pub const COOKIE: &str = "qrd_admin";
/// The header carrying the CSRF token on writes.
pub const CSRF_HEADER: &str = "x-qrd-csrf";
/// Marks a request the page made by itself, with nobody there perhaps: it does not put off the
/// idle limit. A page that leaves it out only keeps its own session, as anyone with the cookie can.
///
/// 标明请求是页面自动发出的，电脑前可能没有人，因此不顺延空闲期限。不带它也只能延长自己的会话，持有
/// Cookie 的人本来就能做到。
pub const AUTO_HEADER: &str = "x-qrd-auto";
/// Release upload headers: the admin's password (base64 of its UTF-8), the
/// manifest (base64 of its exact bytes) and the signature file's text.
pub const UPLOAD_PASSWORD_HEADER: &str = "x-qrd-password";
/// Header carrying the release manifest (base64 of its exact bytes).
pub const UPLOAD_MANIFEST_HEADER: &str = "x-qrd-manifest";
/// Header carrying the manifest signature file's text.
pub const UPLOAD_SIG_HEADER: &str = "x-qrd-sig";
/// Largest installer the console accepts, and how long its upload may take.
pub const UPLOAD_MAX: usize = 200 * 1024 * 1024;
/// How long one release upload may take.
pub const UPLOAD_TIMEOUT: Duration = Duration::from_secs(3600);
/// MAC addresses one device may have registered.
pub const MACS_MAX: usize = 16;
/// Connections the overview lists.
const RECENT_CONNS: usize = 5;

lazy_static::lazy_static! {
    /// The whitelist from the database (`qrd_admin_allow`), reloaded on refresh.
    static ref DB_ALLOW: std::sync::RwLock<Vec<ipnetwork::IpNetwork>> = Default::default();
    /// When this process started serving (overview: uptime).
    static ref STARTED: (std::time::Instant, chrono::DateTime<chrono::Utc>) =
        (std::time::Instant::now(), chrono::Utc::now());
    /// One release upload at a time.
    static ref UPLOADING: tokio::sync::Mutex<()> = tokio::sync::Mutex::new(());
}

/// Records the process start for the overview's uptime (called at start-up).
pub fn mark_started() {
    lazy_static::initialize(&STARTED);
}
/// The one route with a large body.
const UPLOAD_PATH: &str = "/admin/api/release/upload";
/// Takes a certificate chain, which may be longer than other bodies.
const CERT_UPLOAD_PATH: &str = "/admin/api/cert/upload";
const CERT_UPLOAD_LIMIT: u64 = 2 * JSON_LIMIT;

/// The longest body the write route `path` takes; `None` for the release upload, which has limits
/// of its own. `writes::to_the_end` refuses by it before it reads anything, and the
/// `ContentLengthLimit` of the routes is made of the same constants.
///
/// 写接口 `path` 接受的最长正文；安装包上传另有自己的限制，返回 `None`。`writes::to_the_end` 读正文之前
/// 就按它拒绝，各接口的 `ContentLengthLimit` 用的也是同样的常量。
fn body_limit(path: &str) -> Option<u64> {
    match path {
        UPLOAD_PATH => None,
        CERT_UPLOAD_PATH => Some(CERT_UPLOAD_LIMIT),
        _ => Some(JSON_LIMIT),
    }
}
/// Records per page of the audit list, and per CSV export.
pub const AUDIT_PAGE_MAX: i64 = 500;
/// Records per CSV export of the audit list.
pub const AUDIT_CSV_MAX: i64 = 5000;
/// Devices listed at most (the same cap the roster uses elsewhere).
const DEVICE_CAP: i64 = 5000;

const CSP: &str = "default-src 'self'; frame-ancestors 'none'";

const SHELL: &str = include_str!("admin_web/shell.html");
const LOGIN_HTML: &str = include_str!("admin_web/login.html");
const APP_CSS: &str = include_str!("admin_web/app.css");
const APP_JS: &str = include_str!("admin_web/app.js");
const I18N: &str = include_str!("admin_web/i18n.json");

/// The pages the shell serves; the name selects the script's view.
pub const PAGES: [&str; 22] = [
    "overview", "devices", "device", "live", "audit", "alarms", "users", "user", "sessions",
    "releases", "updates", "relays", "idsrv", "limits", "ddns", "health", "certs", "backup",
    "config", "access", "oplog", "security",
];
/// Whitelist entries at most.
pub const ALLOW_MAX: usize = 64;

/// State of the web console: the device-API state plus what the health page reads.
#[derive(Clone)]
pub struct AdminState {
    pub(crate) qrd: QrdState,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) rendezvous_port: i32,
    /// The default-password self-check's last answer and when it was
    /// computed. Held while computing, so concurrent refreshes wait for one run.
    default_pw: std::sync::Arc<tokio::sync::Mutex<Option<(std::time::Instant, Vec<String>)>>>,
    /// Sign-ins that gave the right password and still owe the code.
    waiting: std::sync::Arc<login::Waiting>,
    /// How long such a sign-in may take before it is reported (tests shorten it).
    pub(crate) code_wait: Duration,
    /// The writes under way.
    writes: std::sync::Arc<writes::Writes>,
}

impl AdminState {
    /// Console state; `cert` / `key` and the rendezvous port feed the health page.
    pub fn new(qrd: QrdState, cert: PathBuf, key: PathBuf, rendezvous_port: i32) -> Self {
        Self {
            qrd,
            cert,
            key,
            rendezvous_port,
            default_pw: Default::default(),
            waiting: Default::default(),
            code_wait: login::CODE_WAIT,
            writes: writes::shared(),
        }
    }
}

/// Routes under `/admin` (pages, static assets, `/admin/api/*`); merged into the HTTPS app only.
pub fn router(st: AdminState) -> Router {
    // The release upload is the one route with a large body: its own cap and
    // deadline instead of the 1 MiB / 15 s every other route has.
    let upload = Router::new()
        .route(UPLOAD_PATH, post(release_upload))
        .layer(middleware::from_fn(writes::to_the_end))
        .layer(listener::BodyGuardWith {
            max: UPLOAD_MAX,
            timeout: UPLOAD_TIMEOUT,
        });
    Router::new()
        .route("/admin", get(|| async { Redirect::to("/admin/") }))
        .route("/admin/", get(|| async { page("overview") }))
        .route("/admin/devices", get(|| async { page("devices") }))
        .route("/admin/devices/:id", get(|| async { page("device") }))
        .route("/admin/live", get(|| async { page("live") }))
        .route("/admin/audit", get(|| async { page("audit") }))
        .route("/admin/alarms", get(|| async { page("alarms") }))
        .route("/admin/users", get(|| async { page("users") }))
        .route("/admin/users/:name", get(|| async { page("user") }))
        .route("/admin/sessions", get(|| async { page("sessions") }))
        .route("/admin/releases", get(|| async { page("releases") }))
        .route("/admin/updates", get(|| async { page("updates") }))
        .route("/admin/relays", get(|| async { page("relays") }))
        .route("/admin/idsrv", get(|| async { page("idsrv") }))
        .route("/admin/limits", get(|| async { page("limits") }))
        .route("/admin/ddns", get(|| async { page("ddns") }))
        .route("/admin/health", get(|| async { page("health") }))
        .route("/admin/certs", get(|| async { page("certs") }))
        .route("/admin/backup", get(|| async { page("backup") }))
        .route("/admin/config", get(|| async { page("config") }))
        .route("/admin/access", get(|| async { page("access") }))
        .route("/admin/oplog", get(|| async { page("oplog") }))
        .route("/admin/security", get(|| async { page("security") }))
        // b51 (doc 34 §3.1): the whitelist moved to "console access".
        .route(
            "/admin/settings",
            get(|| async { Redirect::to("/admin/access") }),
        )
        .route(
            "/admin/login",
            get(|| async { asset("text/html; charset=utf-8", LOGIN_HTML) }),
        )
        .route(
            "/admin/static/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/admin/static/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/admin/static/i18n.json",
            get(|| async { asset("application/json", I18N) }),
        )
        .route("/admin/api/login", post(login::login))
        .route("/admin/api/totp/bind", post(login::totp_bind))
        .route("/admin/api/totp/confirm", post(login::totp_confirm))
        .route("/admin/api/logout", post(logout))
        .route("/admin/api/me", get(me))
        .route("/admin/api/overview", get(overview))
        .route("/admin/api/load", get(limits::load_view))
        .route("/admin/api/limits", get(limits::limits_view))
        .route("/admin/api/live", get(live::live_view))
        .route("/admin/api/rekey", get(rekey::rekey_view))
        .route("/admin/api/devices", get(views::devices))
        .route("/admin/api/device/:id", get(views::device_detail))
        .route("/admin/api/alarms", get(views::alarms))
        .route("/admin/api/user/:name", get(views::user_detail))
        .route("/admin/api/sessions", get(views::sessions))
        .route("/admin/api/updates", get(views::updates))
        .route("/admin/api/badges", get(views::badges))
        .route("/admin/api/certs", get(certs_view))
        .route("/admin/api/oplog", get(ops::oplog_view))
        .route("/admin/api/backups", get(ops::backups_view))
        .route("/admin/api/elevate", post(elevate::elevate))
        .route("/admin/api/release/reissue", post(ops::release_reissue))
        .route("/admin/api/cert/csr", get(ops::cert_csr))
        .route("/admin/api/config", get(ops::config_view))
        .route("/admin/api/update-source", get(ops::update_source_view))
        .route("/admin/api/acme", get(ops::acme_view))
        .route(CERT_UPLOAD_PATH, post(ops::cert_upload))
        .route("/admin/api/audit", get(audit))
        .route("/admin/api/users", get(users))
        .route("/admin/api/releases", get(releases))
        .route("/admin/api/health", get(health))
        .route("/admin/api/relays", get(relays_view))
        .route("/admin/api/idsrv", get(idsrv_view))
        .route("/admin/api/ddns", get(ddns_view))
        .route("/admin/api/ddns/logs", get(ddns_logs))
        .route("/admin/api/ifaces", get(ifaces))
        .route("/admin/api/allow", get(allow_view))
        .route("/admin/api/action", post(action))
        .merge(setup::routes())
        .layer(middleware::from_fn(writes::to_the_end))
        .layer(listener::BodyGuardLayer)
        .merge(upload)
        .layer(Extension(st))
        .layer(middleware::from_fn(gate))
}

// ------------------------------------------------------------------ gate

/// Whether a client address may reach the console (`QRD_ADMIN_WEB_ALLOW`).
///
/// 来源地址是否在允许名单内。不在名单里的一律答 404，不暴露管理台的存在。
pub fn source_allowed(ip: IpAddr, nets: &[ipnetwork::IpNetwork]) -> bool {
    let ip = switches::canonical_ip(ip);
    nets.iter().any(|n| n.contains(ip))
}

/// LAN ranges the console's whitelist may hold (doc 17 §5.3).
const LAN_RANGES: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// A whitelist entry from the console: an address or range inside one of the
/// LAN ranges, normalised (`192.168.1.7/24` -> `192.168.1.0/24`). Public
/// addresses go into `QRD_ADMIN_WEB_ALLOW` (the service file) only.
pub fn lan_entry(s: &str) -> Option<ipnetwork::IpNetwork> {
    use std::str::FromStr;
    let n = ipnetwork::IpNetwork::from_str(s.trim()).ok()?;
    let n = ipnetwork::IpNetwork::new(n.network(), n.prefix()).ok()?;
    let inside = LAN_RANGES.iter().any(|r| {
        ipnetwork::IpNetwork::from_str(r)
            .map(|r| r.contains(n.network()) && n.prefix() >= r.prefix())
            .unwrap_or(false)
    });
    inside.then_some(n)
}

/// Reloads the database whitelist into memory (start-up and every refresh).
pub async fn reload_allow(db: &database::Database) {
    match allow_list(db).await {
        Ok(v) => {
            let nets = v.iter().filter_map(|(c, _, _)| lan_entry(c)).collect();
            *DB_ALLOW.write().unwrap() = nets;
        }
        Err(e) => log::error!("admin console: cannot load the whitelist: {e}"),
    }
}

/// The database whitelist: (cidr, note, created_at ms).
pub async fn allow_list(
    db: &database::Database,
) -> hbb_common::ResultType<Vec<(String, String, i64)>> {
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("select cidr, note, created_at from qrd_admin_allow order by cidr")
                .fetch_all(c.deref_mut())
                .await?
                .iter()
                .map(|r| {
                    (
                        r.try_get::<String, _>(0).unwrap_or_default(),
                        r.try_get::<Option<String>, _>(1)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                        r.try_get::<i64, _>(2).unwrap_or(0),
                    )
                })
                .collect(),
        )
    })
    .await
}

/// Adds a LAN entry; `Ok(false)` if it is already there.
pub async fn allow_add(
    db: &database::Database,
    cidr: &str,
    note: &str,
) -> hbb_common::ResultType<bool> {
    let (cidr, note) = (cidr.to_owned(), note.to_owned());
    db.with_conn(|mut c| async move {
        Ok(sqlx::query(
            "insert or ignore into qrd_admin_allow(cidr, note, created_at) values(?,?,?)",
        )
        .bind(&cidr)
        .bind(&note)
        .bind(qrd::now_ms())
        .execute(c.deref_mut())
        .await?
        .rows_affected()
            == 1)
    })
    .await
}

/// Removes an entry; `Ok(false)` if there was none.
pub async fn allow_remove(db: &database::Database, cidr: &str) -> hbb_common::ResultType<bool> {
    let cidr = cidr.to_owned();
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("delete from qrd_admin_allow where cidr=?")
            .bind(&cidr)
            .execute(c.deref_mut())
            .await?
            .rows_affected()
            == 1)
    })
    .await
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

/// The switch and the source-network rule in front of every `/admin` route,
/// and the security headers on everything they answer.
async fn gate<B>(req: Request<B>, next: Next<B>) -> Response {
    let mut r = if !switches::admin_web() {
        not_found()
    } else {
        let peer = req
            .extensions()
            .get::<ConnectInfo<PeerAddr>>()
            .map(|c| c.0 .0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let ip = listener::real_ip(peer, req.headers(), &switches::trusted_proxies());
        if req.method() == axum::http::Method::POST && !elevate::origin_ok(req.headers()) {
            // b51 (doc 34 §7.3): no cross-site POST, sign-in included.
            log::warn!("admin console: cross-site POST from {ip} refused");
            json_err(StatusCode::FORBIDDEN, "origin")
        } else if switches::is_loopback(ip)
            || source_allowed(ip, &switches::admin_web_allow())
            || source_allowed(ip, &DB_ALLOW.read().unwrap())
        {
            next.run(req).await
        } else {
            log::info!("admin console: {ip} is outside QRD_ADMIN_WEB_ALLOW and the whitelist");
            not_found()
        }
    };
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // The console is only served over HTTPS. No includeSubDomains: other
    // names under the same domain are not ours to decide.
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static(HSTS),
    );
    r
}

/// `Strict-Transport-Security` on every console answer. HSTS covers the whole
/// host on every port, and the host also serves other plain-http applications,
/// so it is `max-age=0`: it pins nothing and clears the one-year policy that
/// b33 left in browsers that opened the console. Keep it at 0 for at
/// least a year after b33 so every such browser gets cleared.
pub const HSTS: &str = "max-age=0";

fn asset(ctype: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ctype)], body).into_response()
}

/// The shell with its view name filled in (a constant from `PAGES`).
fn page(name: &'static str) -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        SHELL.replace("{{page}}", name),
    )
        .into_response()
}

// ------------------------------------------------------------------ session

/// The session token from `Cookie: qrd_admin=...`.
pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// The session cookie: `HttpOnly; Secure; SameSite=Strict; Path=/admin`.
pub fn session_cookie(token: &str) -> String {
    format!(
        "{COOKIE}={token}; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        database::WEB_SESSION_HOURS * 3600
    )
}

/// The CSRF token of a session: sha256 over a label and the session token, so
/// it is fixed for the session, needs no storage, and cannot be computed by a
/// page that cannot read the (HttpOnly) cookie.
///
/// 由会话令牌推导，不用另外存储。能读到会话 Cookie 的人自然也能算出它，
/// 所以它只防跨站请求，不能当作第二道身份验证。
pub fn csrf_for(session_token: &str) -> String {
    let mut m = b"QRD-CSRF\n".to_vec();
    m.extend_from_slice(session_token.as_bytes());
    sodiumoxide::crypto::hash::sha256::hash(&m)
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Constant-time check of the `X-QRD-CSRF` header against the session.
///
/// 用固定时间比较请求头与会话推导出的值。
pub fn csrf_ok(headers: &HeaderMap) -> bool {
    let (Some(tok), Some(given)) = (
        cookie_token(headers),
        headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()),
    ) else {
        return false;
    };
    let want = csrf_for(&tok);
    given.len() == want.len() && sodiumoxide::utils::memcmp(given.as_bytes(), want.as_bytes())
}

fn clear_cookie() -> String {
    format!("{COOKIE}=; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
}

/// The signed-in admin, with the same budgets as a Bearer: unknown sessions
/// counted per client IP (refused once over), at most `BEARER_PER_MIN` calls
/// per session. Puts off the idle limit unless the request says [`AUTO_HEADER`].
async fn admin(st: &AdminState, headers: &HeaderMap, ip: IpAddr) -> Result<User, Response> {
    let limits = &st.qrd.limits;
    let Some(token) = cookie_token(headers) else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "not_signed_in"));
    };
    let ip_key = crate::ratelimit::ip_key(ip);
    if !limits.bearer_fail.has_budget(&ip_key) {
        return Err(rate_limited());
    }
    let by_hand = !headers.contains_key(AUTO_HEADER);
    match st.qrd.db.web_session_user(&token, by_hand).await {
        Ok(Some(u)) => {
            if !limits.bearer.allow(&database::token_hash(&token)) {
                return Err(rate_limited());
            }
            Ok(u)
        }
        Ok(None) => {
            if !limits.bearer_fail.allow(&ip_key) {
                log::warn!("admin console: {ip}: too many requests with unknown sessions");
            }
            Err(json_err(StatusCode::UNAUTHORIZED, "not_signed_in"))
        }
        Err(e) => Err(db_error(&e)),
    }
}

macro_rules! signed_in {
    ($st:expr, $headers:expr, $ip:expr) => {
        match admin(&$st, &$headers, $ip).await {
            Ok(u) => u,
            Err(r) => return r,
        }
    };
}

mod elevate;
#[cfg(test)]
pub use elevate::clear_all as clear_windows;
#[cfg(test)]
pub(crate) use elevate::coded as coded_for_test;
pub use elevate::{confirm_expected, level as action_level};
pub use ops::oplog_from;
pub use writes::finish_writes;
mod limits;
mod live;
mod login;
mod ops;
mod rekey;
mod setup;
mod totp;
mod views;
mod writes;

/// Records a server alarm in the background, so the answer does not wait on
/// the database or on notification channels.
fn alarm_later(st: &AdminState, typ: i64, info: Value, text: String, ip: IpAddr) {
    let qrd = st.qrd.clone();
    st.writes.later(async move {
        qrd::record_server_alarm(&qrd, typ, info, text, ip.to_string()).await;
    });
}

/// `POST /admin/api/logout`: ends the session and clears the cookie. Needs
/// the session's CSRF header like every other write (403 `csrf` otherwise,
/// and the session stays).
async fn logout(Extension(st): Extension<AdminState>, headers: HeaderMap) -> Response {
    if let Some(t) = cookie_token(&headers) {
        if !csrf_ok(&headers) {
            return json_err(StatusCode::FORBIDDEN, "csrf");
        }
        elevate::close(&headers);
        let _ = st.qrd.db.delete_web_session(&t).await;
    }
    let mut r = Json(json!({"ok": true})).into_response();
    if let Ok(v) = HeaderValue::from_str(&clear_cookie()) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

/// `GET /admin/api/me`: the signed-in admin and the CSRF token for writes.
async fn me(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let u = signed_in!(st, headers, ip);
    let csrf = cookie_token(&headers).map(|t| csrf_for(&t));
    // S6b: the console marks a backup server and hides primary-only writes.
    let role = if crate::cluster::is_backup() {
        "backup"
    } else {
        "primary"
    };
    // Until when the admin has to have two-step verification, if they have none.
    let bind_by = match crate::totp::status(&st.qrd.db, &u.guid).await {
        Ok(s) => s.bind_by,
        Err(e) => return db_error(&e),
    };
    Json(json!({
        "name": u.name,
        "csrf": csrf,
        "role": role,
        "windows": elevate::view(&headers),
        "bind_by": bind_by,
    }))
    .into_response()
}

// ------------------------------------------------------------------ helpers

fn iso(t: chrono::NaiveDateTime) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn opt_iso(r: &sqlx::sqlite::SqliteRow, col: &str) -> Option<String> {
    r.try_get::<Option<chrono::NaiveDateTime>, _>(col)
        .ok()
        .flatten()
        .map(iso)
}

fn opt_str(r: &sqlx::sqlite::SqliteRow, col: &str) -> Option<String> {
    r.try_get::<Option<String>, _>(col).ok().flatten()
}

fn opt_i64(r: &sqlx::sqlite::SqliteRow, col: &str) -> Option<i64> {
    r.try_get::<Option<i64>, _>(col).ok().flatten()
}

/// The host part of a notification URL; never the path or query (WeCom and
/// Bark keys live there).
pub fn url_host(u: &str) -> String {
    url::Url::parse(u)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_owned()))
        .unwrap_or_default()
}

fn ago_iso(d: Duration) -> String {
    let t = chrono::Utc::now()
        - chrono::Duration::from_std(d).unwrap_or_else(|_| chrono::Duration::zero());
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Account guid -> name, for labelling rows.
async fn user_names(st: &AdminState) -> HashMap<Vec<u8>, String> {
    st.qrd
        .db
        .list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|u| (u.guid, u.name))
        .collect()
}

// ------------------------------------------------------------------ overview

/// `GET /admin/api/overview`: devices, connections, alarms, versions and failing checks for the start page.
async fn overview(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let peers = match st.qrd.db.list_peers(DEVICE_CAP).await {
        Ok(p) => p,
        Err(e) => return db_error(&e),
    };
    let mut online = 0;
    for p in &peers {
        if st.qrd.last_reg(&p.id).await.0 {
            online += 1;
        }
    }
    let counts = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            // created_at is UTC; "today" is the server's local day.
            let today: i64 = sqlx::query(
                "select count(*) from audit_conn where action = 'auth'
                 and created_at >= datetime(date('now', 'localtime'), 'utc')",
            )
            .fetch_one(c.deref_mut())
            .await?
            .get(0);
            let alarms: i64 = sqlx::query(&format!(
                "select count(*) from audit_alarm where created_at >= datetime('now', '-1 day') and typ not in ({})",
                qrd::RECORD_ONLY_SQL
            ))
            .fetch_one(c.deref_mut())
            .await?
            .get(0);
            // Alarms nobody has marked handled (console sign-ins and
            // console changes are records, not alarms to act on).
            let unhandled: i64 = sqlx::query(&format!(
                "select count(*) from audit_alarm where handled_at is null and typ not in ({})",
                qrd::RECORD_ONLY_SQL
            ))
            .fetch_one(c.deref_mut())
            .await?
            .get(0);
            let rows = sqlx::query(
                "select platform, version, build, count(*) as n from qrd_update_status
                 where build is not null group by platform, version, build order by platform, build desc",
            )
            .fetch_all(c.deref_mut())
            .await?;
            let versions: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "platform": opt_str(r, "platform").unwrap_or_default(),
                        "version": opt_str(r, "version").unwrap_or_default(),
                        "build": opt_i64(r, "build"),
                        "devices": r.try_get::<i64, _>("n").unwrap_or(0),
                    })
                })
                .collect();
            // About three events (new, auth, close) per connection; a few more
            // in case some were refused before authenticating.
            let rows = sqlx::query(
                "select id, device_id, conn_id, session_id, action, peer_id, peer_name, ip, conn_type,
                        primary_auth, same_account, source, created_at
                 from audit_conn order by id desc limit ?",
            )
            .bind((RECENT_CONNS * 4) as i64)
            .fetch_all(c.deref_mut())
            .await?;
            let full = rows.len() == RECENT_CONNS * 4;
            let cr: Vec<qrd::ConnRow> = rows.iter().map(qrd::conn_row).collect();
            let mut recent = qrd::fold_sessions(&cr);
            // The oldest folded connection may be cut off.
            if full && recent.len() > RECENT_CONNS {
                recent.pop();
            }
            recent.truncate(RECENT_CONNS);
            Ok((today, alarms, unhandled, versions, recent))
        })
        .await;
    let (today, alarms, unhandled, versions, mut recent) = match counts {
        Ok(x) => x,
        Err(e) => return db_error(&e),
    };
    let names: HashMap<String, String> = peers
        .iter()
        .map(|p| {
            let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
            (p.id.clone(), qrd::display_name(&info))
        })
        .collect();
    for x in recent.iter_mut() {
        let dev = x["device"].as_str().unwrap_or("").to_owned();
        x["device_name"] = json!(names.get(&dev).cloned().unwrap_or_default());
    }
    let checks = run_checks(&st, false).await;
    let warn: Vec<&Value> = checks.iter().filter(|c| c["ok"] == false).collect();
    let mut out = json!({
        "devices_online": online,
        "devices_total": peers.len(),
        "connections_today": today,
        "alarms_24h": alarms,
        "alarms_unhandled": unhandled,
        "cert_days_left": listener::cert_days_left(&st.cert).ok(),
        "versions": versions,
        "checks_ok": checks.len() - warn.len(),
        "checks_warn": warn,
        "server_version": crate::version::VERSION,
        "recent_connections": recent,
        "uptime_secs": STARTED.0.elapsed().as_secs(),
        "started_at": STARTED.1.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "role": if crate::cluster::is_backup() { "backup" } else { "primary" },
    });
    let extra = views::overview_extra(&st).await;
    if let (Some(a), Some(b)) = (out.as_object_mut(), extra.as_object()) {
        a.extend(b.clone());
    }
    Json(out).into_response()
}

// ------------------------------------------------------------------ devices

/// `since`: `YYYY-MM-DD`, `YYYY-MM-DD HH:MM` or `YYYY-MM-DD HH:MM:SS` (also
/// with `T`), server local time. Returned in SQLite's form.
pub fn parse_since(s: &str) -> Option<String> {
    let s = s.trim().replace('T', " ");
    if let Ok(d) = chrono::NaiveDate::parse_from_str(&s, "%Y-%m-%d") {
        return Some(format!("{} 00:00:00", d.format("%Y-%m-%d")));
    }
    for f in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"] {
        if let Ok(t) = chrono::NaiveDateTime::parse_from_str(&s, f) {
            return Some(t.format("%Y-%m-%d %H:%M:%S").to_string());
        }
    }
    None
}

/// One CSV cell. Text is always quoted, quotes doubled, and a leading
/// `= + - @` (or tab / CR) gets an apostrophe so a spreadsheet does not run it
/// as a formula -- device names, peer names and paths come from devices.
pub fn csv_cell(v: &Value) -> String {
    let text = match v {
        Value::Null => return String::new(),
        Value::Bool(b) => return b.to_string(),
        Value::Number(n) => return n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let guarded = match text.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{text}"),
        _ => text,
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

/// CSV export columns for an access-record kind (`conn`, `file`, `alarm`).
pub fn csv_columns(kind: &str) -> &'static [&'static str] {
    match kind {
        "file" => &[
            "at",
            "device",
            "device_name",
            "conn_id",
            "peer_id",
            "typ",
            "path",
            "info",
        ],
        "alarm" => &[
            "at",
            "device",
            "device_name",
            "conn_id",
            "typ",
            "name",
            "info",
            "handled_at",
            "handled_by",
        ],
        _ => &[
            "start",
            "auth_at",
            "end",
            "device",
            "device_name",
            "conn_id",
            "peer_id",
            "peer_name",
            "ip",
            "type",
            "auth",
            "session_id",
            "source",
        ],
    }
}

/// CSV export; every cell goes through `csv_cell` (quoting and formula-injection guard).
pub fn to_csv(kind: &str, items: &[Value]) -> String {
    let cols = csv_columns(kind);
    // BOM: spreadsheets otherwise read the Chinese text as Latin-1.
    let mut out = String::from("\u{feff}");
    out.push_str(&cols.join(","));
    out.push_str("\r\n");
    for it in items {
        let line: Vec<String> = cols.iter().map(|c| csv_cell(&it[*c])).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// `GET /admin/api/audit`: audit records (paged, or CSV).
async fn audit(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let kind = q
        .get("kind")
        .map(|s| s.as_str())
        .unwrap_or("conn")
        .to_owned();
    if !matches!(kind.as_str(), "conn" | "file" | "alarm") {
        return json_err(StatusCode::BAD_REQUEST, "bad_kind");
    }
    let csv = q.get("format").map(|s| s == "csv").unwrap_or(false);
    let (default_limit, max) = if csv {
        (1000, AUDIT_CSV_MAX)
    } else {
        (100, AUDIT_PAGE_MAX)
    };
    let limit: i64 = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(default_limit)
        .clamp(1, max);
    let before: i64 = q
        .get("before")
        .and_then(|s| s.parse().ok())
        .unwrap_or(i64::MAX);
    let device = q
        .get("device")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let since = match q.get("since").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(s) => match parse_since(s) {
            Some(x) => Some(x),
            None => return json_err(StatusCode::BAD_REQUEST, "bad_since"),
        },
        None => None,
    };
    let names: HashMap<String, String> = st
        .qrd
        .db
        .list_peers(DEVICE_CAP)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
            (p.id, qrd::display_name(&info))
        })
        .collect();
    let (cols, table) = if kind == "conn" {
        (
            "id, device_id, conn_id, session_id, action, peer_id, peer_name, ip, conn_type, primary_auth, same_account, source, created_at",
            "audit_conn",
        )
    } else {
        qrd::record_query(&kind)
    };
    // About three events (new, auth, close) per connection.
    let fetch = if kind == "conn" { limit * 3 } else { limit };
    let mut sql = format!("select {cols} from {table} where id < ?");
    if device.is_some() {
        sql.push_str(" and device_id = ?");
    }
    if since.is_some() {
        sql.push_str(" and created_at >= datetime(?, 'utc')");
    }
    sql.push_str(" order by id desc limit ?");
    let kind2 = kind.clone();
    let rows = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let mut qq = sqlx::query(&sql).bind(before);
            if let Some(d) = &device {
                qq = qq.bind(d);
            }
            if let Some(s) = &since {
                qq = qq.bind(s);
            }
            let rows = qq.bind(fetch).fetch_all(c.deref_mut()).await?;
            let full = rows.len() as i64 == fetch;
            let items: Vec<Value> = if kind2 == "conn" {
                let cr: Vec<qrd::ConnRow> = rows.iter().map(qrd::conn_row).collect();
                qrd::fold_sessions(&cr)
            } else {
                rows.iter()
                    .map(|r| qrd::record_row(&kind2, r, &names))
                    .collect()
            };
            Ok((items, full, names))
        })
        .await;
    let (mut items, full, names) = match rows {
        Ok(x) => x,
        Err(e) => return db_error(&e),
    };
    let mut next: Option<i64> = None;
    if kind == "conn" {
        for x in items.iter_mut() {
            let dev = x["device"].as_str().unwrap_or("").to_owned();
            x["device_name"] = json!(names.get(&dev).cloned().unwrap_or_default());
        }
        if full {
            // The oldest connection may be cut off; the next page starts there.
            next = items.last().and_then(|x| x["cursor"].as_i64());
            items.pop();
        }
    } else if full {
        next = items.last().and_then(|x| x["id"].as_i64());
    }
    if csv {
        let body = to_csv(&kind, &items);
        let disp = format!("attachment; filename=\"qrd-audit-{kind}.csv\"");
        let mut r = ([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], body).into_response();
        if let Ok(v) = HeaderValue::from_str(&disp) {
            r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
        }
        return r;
    }
    Json(json!({"kind": kind, "items": items, "next": next})).into_response()
}

// ------------------------------------------------------------------ users

/// `GET /admin/api/users`: accounts with their device counts, live sign-ins and notification channels.
async fn users(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let me = signed_in!(st, headers, ip);
    let db = &st.qrd.db;
    let list = match db.list_users().await {
        Ok(l) => l,
        Err(e) => return db_error(&e),
    };
    let counts = db
        .with_conn(|mut c| async move {
            Ok(
                sqlx::query("select user, count(*) from peer where user is not null group by user")
                    .fetch_all(c.deref_mut())
                    .await?
                    .iter()
                    .filter_map(|r| {
                        Some((
                            r.try_get::<Vec<u8>, _>(0).ok()?,
                            r.try_get::<i64, _>(1).ok()?,
                        ))
                    })
                    .collect::<HashMap<Vec<u8>, i64>>(),
            )
        })
        .await;
    let counts = match counts {
        Ok(c) => c,
        Err(e) => return db_error(&e),
    };
    let tokens = match db.list_tokens(None).await {
        Ok(t) => t,
        Err(e) => return db_error(&e),
    };
    let now = chrono::Utc::now().naive_utc();
    let live = |exp: &str| {
        chrono::NaiveDateTime::parse_from_str(exp, "%Y-%m-%d %H:%M:%S")
            .map(|t| t > now)
            .unwrap_or(false)
    };
    let secs = qrd::now_secs();
    let totp = match crate::totp::cards(db, None, secs).await {
        Ok(t) => t,
        Err(e) => return db_error(&e),
    };
    let mut out = Vec::new();
    for u in list {
        let card = totp.get(&u.guid).cloned().unwrap_or_default();
        // An api login always has an rdv sibling; list the login once.
        let logins: Vec<Value> = tokens
            .iter()
            .filter(|t| t.user == u.name && t.kind != "rdv" && live(&t.expires_at))
            .map(|t| {
                json!({
                    "id": t.prefix,
                    "kind": t.kind,
                    "device": t.device_id,
                    "created": t.created_at,
                    "expires": t.expires_at,
                })
            })
            .collect();
        let api = logins.iter().filter(|l| l["kind"] == "api").count();
        let web = logins.iter().filter(|l| l["kind"] == "web").count();
        let cfg = qrd::load_notify(db, &u.guid).await;
        let channels: Vec<Value> = cfg["channels"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|c| json!({"kind": c["kind"], "host": url_host(c["url"].as_str().unwrap_or("")), "signed": c["secret"].is_string()}))
                    .collect()
            })
            .unwrap_or_default();
        out.push(json!({
            "name": u.name,
            "is_admin": u.is_admin,
            "enabled": u.status == 1,
            "totp": totp::view(&st, &u.guid, &card, secs),
            "strict": crate::totp::is_strict(db, &u.guid, secs).await.unwrap_or(true),
            "devices": counts.get(&u.guid).copied().unwrap_or(0),
            "active_logins": api,
            "web_sessions": web,
            "logins": logins,
            "channels": channels,
        }));
    }
    let policy = match crate::totp_policy::get(db).await {
        Ok(p) => p,
        Err(e) => return db_error(&e),
    };
    let policy = match crate::totp::rules_rest(db).await {
        Ok(rests) => totp::policy_view(&policy, rests),
        Err(e) => return db_error(&e),
    };
    let ask_code = totp.get(&me.guid).is_some_and(|c| c.on);
    Json(json!({"items": out, "ask_code": ask_code, "policy": policy})).into_response()
}

// ------------------------------------------------------------------ releases

/// `GET /admin/api/releases`: published releases, installed counts and test-channel targets.
async fn releases(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let r = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let installed: HashMap<(String, i64), i64> = sqlx::query(
                "select platform, build, count(*) from qrd_update_status
                 where platform is not null and build is not null group by platform, build",
            )
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .filter_map(|r| {
                Some((
                    (r.try_get::<String, _>(0).ok()?, r.try_get::<i64, _>(1).ok()?),
                    r.try_get::<i64, _>(2).ok()?,
                ))
            })
            .collect();
            let targets: i64 = sqlx::query("select count(*) from qrd_release_target where channel = 'test'")
                .fetch_one(c.deref_mut())
                .await?
                .get(0);
            let rows = sqlx::query(
                "select platform, build, version, channel, state, size, substr(sha256, 1, 16) as sha, created_at, file,
                 manifest from qrd_release order by platform, build desc",
            )
            .fetch_all(c.deref_mut())
            .await?;
            // Renewal reminder: the release devices are offered, 150+ days after signing.
            let renewal = crate::qrd_update::renewal_due(
                &rows
                    .iter()
                    .map(|r| crate::qrd_update::RenewalRow {
                        platform: r.try_get("platform").unwrap_or_default(),
                        channel: r.try_get("channel").unwrap_or_default(),
                        build: r.try_get("build").unwrap_or(0),
                        state: r.try_get("state").unwrap_or_default(),
                        issued_at: crate::qrd_update::manifest_issued_at(
                            &r.try_get::<String, _>("manifest").unwrap_or_default(),
                        ),
                    })
                    .collect::<Vec<_>>(),
                crate::common::now() as i64,
            );
            let items: Vec<Value> = rows
                .iter()
                .map(|r| {
                    let platform: String = r.try_get("platform").unwrap_or_default();
                    let build: i64 = r.try_get("build").unwrap_or(0);
                    let issued_at = crate::qrd_update::manifest_issued_at(
                        &r.try_get::<String, _>("manifest").unwrap_or_default(),
                    );
                    let due = renewal.iter().find(|d| d.platform == platform && d.build == build);
                    json!({
                        "platform": platform,
                        "build": build,
                        "version": r.try_get::<String, _>("version").unwrap_or_default(),
                        "channel": r.try_get::<String, _>("channel").unwrap_or_default(),
                        "state": r.try_get::<String, _>("state").unwrap_or_default(),
                        "size": r.try_get::<i64, _>("size").unwrap_or(0),
                        "sha256": r.try_get::<String, _>("sha").unwrap_or_default(),
                        "created": opt_iso(r, "created_at"),
                        "file": r.try_get::<String, _>("file").unwrap_or_default(),
                        "issued_at": issued_at
                            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                            .map(|t| iso(t.naive_utc())),
                        "renew": due.map(|d| if d.expired { "expired" } else { "due" }),
                        "installed": installed.get(&(platform, build)).copied().unwrap_or(0),
                    })
                })
                .collect();
            let renewal: Vec<Value> = renewal
                .iter()
                .map(|d| {
                    json!({
                        "platform": d.platform,
                        "channel": d.channel,
                        "build": d.build,
                        "age_days": d.age_days,
                        "days_left": (crate::qrd_update::MANIFEST_MAX_AGE_SECS / 86400 - d.age_days).max(0),
                        "expired": d.expired,
                    })
                })
                .collect();
            Ok((items, targets, renewal))
        })
        .await;
    match r {
        Ok((items, targets, renewal)) => Json(json!({
            "items": items,
            "renewal": renewal,
            "renew_after_days": crate::qrd_update::RENEW_AFTER_SECS / 86400,
            "test_devices": targets,
            "distribution": crate::qrd_update::enabled(),
            "upload": upload_status(),
            "upload_max": UPLOAD_MAX,
        }))
        .into_response(),
        Err(e) => db_error(&e),
    }
}

// ------------------------------------------------------------------ writes

/// Account names the console may create: 1-64 characters, no whitespace or
/// control characters (they end up in logs, CSV and notification texts).
pub fn valid_user_name(n: &str) -> bool {
    let len = n.chars().count();
    (1..=64).contains(&len) && !n.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Hash a new password on the hash workers (Argon2 is slow by design).
async fn hash_new(st: &AdminState, pw: &str) -> Result<String, Response> {
    if let Err(e) = account::check_new_password(pw) {
        log::info!("admin console: new password refused: {e}");
        return Err(json_err(StatusCode::BAD_REQUEST, "weak_password"));
    }
    let pw = pw.to_owned();
    match st
        .qrd
        .limits
        .hash
        .run(move || account::hash_password(&pw))
        .await
    {
        Ok(Ok(h)) => Ok(h),
        Ok(Err(e)) => Err(db_error(&e)),
        Err(_) => Err(rate_limited()),
    }
}

/// The account an action names, or 404 `no_user`.
async fn target_user(st: &AdminState, name: &str) -> Result<User, Response> {
    match st.qrd.db.get_user_by_name(name).await {
        Ok(Some(u)) => Ok(u),
        Ok(None) => Err(json_err(StatusCode::NOT_FOUND, "no_user")),
        Err(e) => Err(db_error(&e)),
    }
}

/// Checks that the device an action names exists, or 404 `no_device`.
async fn target_device(st: &AdminState, id: &str) -> Result<(), Response> {
    match st.qrd.db.get_peer(id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(json_err(StatusCode::NOT_FOUND, "no_device")),
        Err(e) => Err(db_error(&e)),
    }
}

/// S6b (doc 17 §3.1, §9 item 1): console actions only the primary
/// performs -- accounts' passwords and status, update distribution and the
/// cluster configuration (relays, ID servers). Device binding, alarms, DDNS
/// and the console whitelist (both per server) work on the backup too.
///
/// 这些操作只能在主服务器上做：备用服务器的数据来自镜像，在那里改会被覆盖。
pub(crate) fn primary_only_action(act: &str) -> bool {
    matches!(
        act,
        "user_create"
            | "user_passwd"
            | "user_enable"
            | "user_disable"
            | "device_channel"
            | "device_update_push"
            | "device_note"
            | "device_delete"
            | "user_delete"
            | "user_admin"
            | "token_revoke"
            | "device_rekey_once"
            | "device_rekey_all"
    ) || act.starts_with("release_")
        || (act.starts_with("relay_") && act != "relay_test")
        || act.starts_with("idsrv_")
        || act.starts_with("limit_")
        || act.starts_with("user_totp_")
        || act.starts_with("rekey_")
}

/// Before a write that could get around somebody's second step: an admin who has two-step
/// verification must give a code of it. Used up and counted like at the browser entrance (same
/// counter). These are making an account an admin, and changing the password of another admin,
/// enabling or deleting one (or an account that was one until lately, `totp::is_strict`); each
/// would otherwise yield an admin without a second step. Changes of two-step
/// verification itself ask for more (`totp::proven`) and check the code here.
///
/// True when a code was checked. False when the admin has no two-step verification, for the
/// writing transaction to judge (`totp::refuse_write`): it may have gone since the request came,
/// with a lost phone or a reset, and then the session is over and nothing is written.
///
/// 有些写操作能绕过别人的第二步，执行前，自己开了两步验证的管理员必须给出验证码。与网页入口一样用过
/// 即废、错误计入同一个计数。这些操作是：把账号设为管理员；改别的管理员的密码，启用或删除别的管理员（包
/// 括不久前还是管理员的账号，`totp::is_strict`）。不加这一步，每一个都能得到一个没有第二步的管理员。修
/// 改两步验证本身要求更严（`totp::proven`），验证码也在这里核对。
///
/// 核对过验证码返回 true。操作者没有开两步验证时返回 false，由写入的事务判断（`totp::refuse_write`）：可能
/// 是请求到达之后才因报失或重置而没有的，那时会话已经结束，什么都不会写入。
async fn issuer_code(st: &AdminState, by: &User, ip: IpAddr, code: &str) -> Result<bool, Response> {
    use crate::totp::TotpError;
    let db = &st.qrd.db;
    match crate::totp::status(db, &by.guid).await {
        // Reported lost, or on at the primary only: not somebody who never had it.
        // 已报失，或只在主服务器上开启：不是“从未开启”。
        Ok(s) if s.must_rebind || s.elsewhere => return Err(totp::refusal(TotpError::SignedOut)),
        Ok(s) if !s.on => return Ok(false),
        Ok(_) => {}
        Err(e) => return Err(db_error(&e)),
    }
    // 403 throughout: a 401 would send the page to the sign-in.
    if code.is_empty() {
        return Err(json_err(StatusCode::FORBIDDEN, "totp_code_required"));
    }
    let check = crate::totp::use_code(db, &by.guid, code, qrd::now_secs());
    match crate::totp::limited(db, &st.qrd.limits.totp, &by.guid, check).await {
        Ok(()) => Ok(true),
        Err(TotpError::Db(e)) => Err(db_error(&e)),
        Err(e) => {
            log::warn!(
                "admin console: code refused for {} from {ip}: {}",
                qrd::log_safe(&by.name, 64),
                e.code()
            );
            // Somebody else may be using this admin's session.
            // 可能有别人在用这个管理员的会话。
            let words = match &e {
                TotpError::BadCode => "验证码错误",
                TotpError::RecoveryOnly => "验证码错误次数过多，24 小时内不能再用验证码",
                _ => return Err(json_err(StatusCode::FORBIDDEN, e.code())),
            };
            crate::web::second_step_failed(&st.qrd, by, ip, "console", (e.code(), words));
            Err(json_err(StatusCode::FORBIDDEN, e.code()))
        }
    }
}

/// The write `op` makes on account `u`, with the code it takes when `u` is or lately was an admin.
/// The transaction judges that again. For one's own password see `totp::own_write`.
///
/// 操作者对账号 `u` 的写操作；`u` 是管理员（或不久前还是）时要验证码。事务里会再判断一次。改自己的密码见
/// `totp::own_write`。
async fn coded_write(
    st: &AdminState,
    by: &User,
    op: &Operator,
    u: &User,
    ip: IpAddr,
    code: &str,
) -> Result<Write, Response> {
    let strict = crate::totp::is_strict(&st.qrd.db, &u.guid, qrd::now_secs())
        .await
        .map_err(totp::refusal)?;
    Ok(Write {
        op: op.clone(),
        coded: strict && issuer_code(st, by, ip, code).await?,
    })
}

/// Whether the rules of two-step verification rest on `u` alone, so that a code has to be asked
/// for before it is disabled.
///
/// 两步验证的规则是否只靠 `u` 维持；是的话，停用它之前要收验证码。
async fn rules_rest_on(st: &AdminState, u: &User) -> Result<bool, Response> {
    let guid = u.guid.clone();
    st.qrd
        .db
        .with_conn(|mut c| async move { Ok(crate::totp_policy::is_last(&mut c, &guid).await?) })
        .await
        .map_err(|e| db_error(&e))
}

/// One change, already authorised. Returns the target for the record.
///
/// 执行一项已授权的管理写操作并返回目标名供记操作日志。调用者（`action`）必须先过 `elevate::guard`
/// 对应 `level` 的口令/权限校验和 L3 的 `confirm` 复述确认才能调这里；本函数只补充备机只读拦截和分支内的业务校验。
/// 分支里构造的 `Write { coded: true }` 只能来自已验证的动态码（`issuer_code` / `coded_write`）；停用的最后
/// 规则维持账号仍靠事务内 `totp::refuse_removal` 复核，防事务外预检的并发竞态（TOCTOU）。
async fn apply_action(
    st: &AdminState,
    act: &str,
    b: &Value,
    by: &User,
    op: &Operator,
    ip: IpAddr,
) -> Result<String, Response> {
    let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_owned();
    let db = &st.qrd.db;
    let plain = Write {
        op: op.clone(),
        coded: false,
    };
    if crate::cluster::is_backup() && primary_only_action(act) {
        return Err(json_err(StatusCode::CONFLICT, "backup_readonly"));
    }
    if let Some(r) = ops::apply(st, act, b, by, op, ip).await {
        return r;
    }
    match act {
        "conn_disconnect" => live::disconnect(st, b).await,
        "user_create" => {
            let name = s("name");
            if !valid_user_name(&name) {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_name"));
            }
            if let Ok(Some(_)) = db.get_user_by_name(&name).await {
                return Err(json_err(StatusCode::CONFLICT, "user_exists"));
            }
            let h = hash_new(st, b["new_password"].as_str().unwrap_or("")).await?;
            db.insert_user_console(&name, &h, &plain)
                .await
                .map_err(|e| db_error(&e))?
                .map_err(totp::refusal)?;
            Ok(name)
        }
        "user_passwd" => {
            let name = s("name");
            let u = target_user(st, &name).await?;
            let h = hash_new(st, b["new_password"].as_str().unwrap_or("")).await?;
            let w = if u.guid == by.guid {
                totp::own_write(st, by, op, b, ip).await?
            } else {
                coded_write(st, by, op, &u, ip, &s("totp_code")).await?
            };
            // Drops every token of that user, the console session included
            // when it is the admin's own account.
            db.set_user_password_console(&u.guid, &h, &w)
                .await
                .map_err(|e| db_error(&e))?
                .map_err(totp::refusal)?;
            account::on_password_changed(&name);
            Ok(name)
        }
        "user_enable" | "user_disable" => {
            let name = s("name");
            let u = target_user(st, &name).await?;
            let want = if act == "user_enable" { 1 } else { 0 };
            let w = if want == 1 && u.status != 1 {
                coded_write(st, by, op, &u, ip, &s("totp_code")).await?
            } else if want == 0 && rules_rest_on(st, &u).await? {
                // With this account the rules would end: `totp::refuse_removal` judges it again.
                // 停用这个账号后规则就失效；`totp::refuse_removal` 在事务里会再判断一次。
                Write {
                    coded: issuer_code(st, by, ip, &s("totp_code")).await?,
                    ..plain
                }
            } else {
                plain
            };
            // The last enabled admin stays (same rule as `QRDesk-utils`),
            // checked inside the update's transaction.
            db.set_user_status_console(&name, want, &w)
                .await
                .map_err(|e| ops::last_admin_or_db(&e))?
                .map_err(totp::refusal)?;
            Ok(name)
        }
        "device_bind" => {
            let id = s("id");
            let u = target_user(st, &s("user")).await?;
            let name = u.name.clone();
            target_device(st, &id).await?;
            let changed = qrd::apply_binding(db, &id, Some(&u.guid))
                .await
                .map_err(|e| db_error(&e))?;
            // Doc 63 item 23: the account hears of it like of any new device.
            if changed != crate::database::Binding::Same {
                let (st, id, by) = (st.qrd.clone(), id.clone(), by.name.clone());
                tokio::spawn(async move {
                    let ip = ip.to_string();
                    let n = qrd::note_device_bound(&st.db, &id, &u.guid, changed, Some(&by), &ip);
                    qrd::push(&st, n.await).await;
                });
            }
            Ok(format!("{id} -> {name}"))
        }
        "device_unbind" => {
            let id = s("id");
            target_device(st, &id).await?;
            qrd::apply_binding(db, &id, None)
                .await
                .map_err(|e| db_error(&e))?;
            db.forget_device_owners(&id)
                .await
                .map_err(|e| db_error(&e))?;
            Ok(id)
        }
        "device_channel" => {
            let id = s("id");
            let ch = s("channel");
            if !crate::qrd_update::CHANNELS.contains(&ch.as_str()) {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_channel"));
            }
            target_device(st, &id).await?;
            crate::qrd_update::cli_target(db, &id, &ch)
                .await
                .map_err(|e| db_error(&e))?;
            Ok(format!("{id} -> {ch}"))
        }
        "release_promote" | "release_withdraw" => {
            let platform = s("platform");
            let Some(build) = b["build"].as_i64() else {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_build"));
            };
            let what = act.trim_start_matches("release_");
            match crate::qrd_update::cli_set(db, what, &platform, build).await {
                Ok(true) => Ok(format!("{platform} {build}")),
                Ok(false) => Err(json_err(StatusCode::NOT_FOUND, "no_release")),
                Err(crate::qrd_update::SetError::NeedsResign(_)) => {
                    Err(json_err(StatusCode::CONFLICT, "needs_resign"))
                }
                Err(crate::qrd_update::SetError::Db(e)) => Err(db_error(&e)),
            }
        }
        "device_macs" => {
            let id = s("id");
            let macs = macs_from(&b["macs"])?;
            match qrd::set_manual_nics(db, &id, &macs).await {
                Ok(true) => Ok(format!("{id}: {}", macs.join(" "))),
                Ok(false) => Err(json_err(StatusCode::NOT_FOUND, "no_device")),
                Err(e) => Err(db_error(&e)),
            }
        }
        "device_update_push" => {
            let id = s("id");
            target_device(st, &id).await?;
            match crate::qrd_update::push_to(&st.qrd, &id).await {
                Ok(p) => Ok(format!("{id} {} -> {}", p.from, p.latest.build)),
                Err(crate::qrd_update::PushError::Refused(code)) => {
                    Err(json_err(StatusCode::CONFLICT, code))
                }
                Err(crate::qrd_update::PushError::Db(e)) => Err(db_error(&e)),
            }
        }
        "device_pin" | "device_unpin" | "device_note" | "device_group" => {
            let id = s("id");
            target_device(st, &id).await?;
            views::device_mark(db, act, &id, b, &by.name).await
        }
        "alarm_handle" => {
            let ids: Vec<i64> = b["ids"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                .unwrap_or_default();
            if ids.is_empty() || ids.len() > 500 {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_ids"));
            }
            Ok(format!("{} alarm(s)", ids.len()))
        }
        "ddns_save" => {
            let mut c = ddns::Config::from_json(&b["config"]);
            let all = ddns::load_all(db).await.map_err(|e| db_error(&e))?;
            if c.id != 0 && !all.iter().any(|o| o.id == c.id) {
                return Err(json_err(StatusCode::NOT_FOUND, "no_ddns"));
            }
            if all.len() >= ddns::CONFIGS_MAX && c.id == 0 {
                return Err(json_err(StatusCode::BAD_REQUEST, "too_many"));
            }
            let others: Vec<ddns::Config> = all.into_iter().filter(|o| o.id != c.id).collect();
            if let Err((code, detail)) = ddns::validate(&c, &others) {
                log::info!("admin console: ddns_save refused: {code} {detail}");
                return Err(json_err_detail(StatusCode::BAD_REQUEST, code, &detail));
            }
            // Experimental providers must pass a test before they run; a new
            // one is saved switched off.
            let exp = ddns::provider::kind(&c.provider).map_or(true, |k| k.experimental);
            if exp && c.enabled && !ddns::tested::recent(c.id, &c.provider, &c.access_id) {
                if c.id == 0 {
                    c.enabled = false;
                } else {
                    return Err(json_err(StatusCode::BAD_REQUEST, "test_first"));
                }
            }
            let id = ddns::save(db, &c).await.map_err(|e| db_error(&e))?;
            let secret = b["secret"].as_str().unwrap_or("");
            if !secret.is_empty() {
                crate::secret::put(db, &ddns::secret_kind(id), secret)
                    .await
                    .map_err(|e| db_error(&e))?;
            }
            Ok(c.name)
        }
        "ddns_rename" => {
            let c = target_ddns(st, b).await?;
            let name = s("new_name");
            if !ddns::valid_name(&name) {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_ddns_name"));
            }
            if let Ok(Some(_)) = ddns::by_name(db, &name).await {
                return Err(json_err(StatusCode::CONFLICT, "name_exists"));
            }
            let mut n = c.clone();
            n.name = name.clone();
            ddns::save(db, &n).await.map_err(|e| db_error(&e))?;
            Ok(format!("{} -> {name}", c.name))
        }
        "ddns_remove" => {
            let c = target_ddns(st, b).await?;
            ddns::remove(db, c.id).await.map_err(|e| db_error(&e))?;
            Ok(c.name)
        }
        "ddns_secret" => {
            let c = target_ddns(st, b).await?;
            let secret = b["secret"].as_str().unwrap_or("");
            if secret.is_empty() || secret.len() > crate::secret::MAX_LEN {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_secret"));
            }
            crate::secret::put(db, &c.secret_kind(), secret)
                .await
                .map_err(|e| db_error(&e))?;
            Ok(c.name)
        }
        "ddns_test" | "ddns_update_now" | "ddns_enable" | "ddns_disable" => {
            let c = target_ddns(st, b).await?;
            match act {
                "ddns_update_now" => ddns::request_update(db, c.id)
                    .await
                    .map_err(|e| db_error(&e))?,
                "ddns_disable" => ddns::set_enabled(db, c.id, false)
                    .await
                    .map_err(|e| db_error(&e))?,
                "ddns_enable" => {
                    let exp = ddns::provider::kind(&c.provider).map_or(true, |k| k.experimental);
                    if exp && !ddns::tested::recent(c.id, &c.provider, &c.access_id) {
                        return Err(json_err(StatusCode::BAD_REQUEST, "test_first"));
                    }
                    ddns::set_enabled(db, c.id, true)
                        .await
                        .map_err(|e| db_error(&e))?
                }
                _ => {}
            }
            Ok(c.name)
        }
        "relay_add" | "relay_edit" => {
            let name = s("name").trim().to_owned();
            let addr = relays::check(&name, &s("addr"))
                .map_err(|e| json_err(StatusCode::BAD_REQUEST, e))?;
            let all = relays::load(db).await.map_err(|e| db_error(&e))?;
            let id = b["id"].as_i64().unwrap_or(0);
            if act == "relay_edit" && !all.iter().any(|r| r.id == id) {
                return Err(json_err(StatusCode::NOT_FOUND, "no_relay"));
            }
            if all.iter().any(|r| r.name == name && r.id != id) {
                return Err(json_err(StatusCode::CONFLICT, "relay_exists"));
            }
            if act == "relay_add" {
                if all.len() >= relays::MAX_RELAYS {
                    return Err(json_err(StatusCode::BAD_REQUEST, "too_many"));
                }
                relays::add(db, &name, &addr)
                    .await
                    .map_err(|e| db_error(&e))?;
            } else {
                relays::update(db, id, &name, &addr)
                    .await
                    .map_err(|e| db_error(&e))?;
            }
            Ok(format!("{name} {addr}"))
        }
        "relay_remove" | "relay_enable" | "relay_disable" | "relay_token_clear" => {
            let r = target_relay(st, b).await?;
            match act {
                "relay_remove" => relays::remove(db, r.id).await,
                "relay_enable" => relays::set_enabled(db, r.id, true).await,
                "relay_token_clear" => relays::clear_token(db, r.id).await,
                _ => relays::set_enabled(db, r.id, false).await,
            }
            .map_err(|e| db_error(&e))?;
            Ok(r.name)
        }
        // The token itself is handed back by `action` (shown once).
        "relay_token" => Ok(target_relay(st, b).await?.name),
        "relay_test" => {
            let addr = match b["id"].as_i64() {
                Some(_) => target_relay(st, b).await?.addr,
                None => relays::normalize_addr(&s("addr"))
                    .ok_or_else(|| json_err(StatusCode::BAD_REQUEST, "bad_relay_addr"))?,
            };
            Ok(addr)
        }
        // S6b (doc 17 §3.3): backup ID servers handed to clients in caps.
        "idsrv_add" | "idsrv_edit" => {
            use crate::cluster::idsrv;
            let (name, addr, api) = idsrv::check(&s("name"), &s("addr"), &s("api"))
                .map_err(|e| json_err(StatusCode::BAD_REQUEST, e))?;
            let all = idsrv::list(db).await.map_err(|e| db_error(&e))?;
            let id = b["id"].as_i64().unwrap_or(0);
            if act == "idsrv_edit" && !all.iter().any(|r| r.id == id) {
                return Err(json_err(StatusCode::NOT_FOUND, "no_idsrv"));
            }
            if all.iter().any(|r| r.name == name && r.id != id) {
                return Err(json_err(StatusCode::CONFLICT, "idsrv_exists"));
            }
            if act == "idsrv_add" {
                if all.len() >= idsrv::MAX_IDSRV {
                    return Err(json_err(StatusCode::BAD_REQUEST, "too_many"));
                }
                idsrv::add(db, &name, &addr, &api)
                    .await
                    .map_err(|e| db_error(&e))?;
            } else {
                idsrv::update(db, id, &name, &addr, &api)
                    .await
                    .map_err(|e| db_error(&e))?;
            }
            Ok(format!("{name} {addr}"))
        }
        "idsrv_remove" | "idsrv_enable" | "idsrv_disable" => {
            use crate::cluster::idsrv;
            let id = b["id"].as_i64().unwrap_or(0);
            let r = idsrv::by_id(db, id)
                .await
                .map_err(|e| db_error(&e))?
                .ok_or_else(|| json_err(StatusCode::NOT_FOUND, "no_idsrv"))?;
            match act {
                "idsrv_remove" => idsrv::remove(db, id).await,
                "idsrv_enable" => idsrv::set_enabled(db, id, true).await,
                _ => idsrv::set_enabled(db, id, false).await,
            }
            .map_err(|e| db_error(&e))?;
            Ok(r.name)
        }
        "allow_add" => {
            let Some(n) = lan_entry(&s("cidr")) else {
                return Err(json_err(StatusCode::BAD_REQUEST, "not_lan"));
            };
            let note: String = s("note")
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect();
            if allow_list(db).await.map_err(|e| db_error(&e))?.len() >= ALLOW_MAX {
                return Err(json_err(StatusCode::BAD_REQUEST, "too_many"));
            }
            if !allow_add(db, &n.to_string(), &note)
                .await
                .map_err(|e| db_error(&e))?
            {
                return Err(json_err(StatusCode::CONFLICT, "allow_exists"));
            }
            Ok(n.to_string())
        }
        "allow_remove" => {
            let cidr = s("cidr");
            if !allow_remove(db, &cidr).await.map_err(|e| db_error(&e))? {
                return Err(json_err(StatusCode::NOT_FOUND, "no_allow"));
            }
            Ok(cidr)
        }
        _ => Err(json_err(StatusCode::BAD_REQUEST, "bad_action")),
    }
}

/// The table relay an action names (`id`), or 404 `no_relay`
/// (command-line relays cannot be changed here).
async fn target_relay(st: &AdminState, b: &Value) -> Result<relays::Relay, Response> {
    let id = b["id"].as_i64().unwrap_or(0);
    match relays::load(&st.qrd.db).await {
        Ok(all) => all
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| json_err(StatusCode::NOT_FOUND, "no_relay")),
        Err(e) => Err(db_error(&e)),
    }
}

/// The DDNS configuration an action names (`id`), or 404 `no_ddns`.
async fn target_ddns(st: &AdminState, b: &Value) -> Result<ddns::Config, Response> {
    let id = b["id"].as_i64().unwrap_or(0);
    match ddns::load_all(&st.qrd.db).await {
        Ok(all) => all
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| json_err(StatusCode::NOT_FOUND, "no_ddns")),
        Err(e) => Err(db_error(&e)),
    }
}

/// An error answer with a detail line (validation messages, no secrets).
fn json_err_detail(code: StatusCode, err: &str, detail: &str) -> Response {
    (code, Json(json!({"error": err, "detail": detail}))).into_response()
}

/// The MAC list of a `device_macs` action: an array of strings or one string
/// separated by commas / whitespace; 1..=`MACS_MAX` usable hardware MACs,
/// normalised to lower case, duplicates dropped.
pub fn macs_from(v: &Value) -> Result<Vec<String>, Response> {
    let raw: Vec<String> = match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str())
            .map(|x| x.trim().to_owned())
            .collect(),
        Value::String(x) => x
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(|x| x.trim().to_owned())
            .collect(),
        _ => Vec::new(),
    };
    let mut out: Vec<String> = Vec::new();
    for m in raw.into_iter().filter(|m| !m.is_empty()) {
        if !qrd::usable_mac(&m) {
            return Err(json_err(StatusCode::BAD_REQUEST, "bad_mac"));
        }
        let hex: Vec<char> = m
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let m = hex
            .chunks(2)
            .map(|p| p.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(":");
        if !out.contains(&m) {
            out.push(m);
        }
    }
    if out.is_empty() || out.len() > MACS_MAX {
        return Err(json_err(StatusCode::BAD_REQUEST, "bad_mac"));
    }
    Ok(out)
}

/// Mark alarms handled; records (`RECORD_ONLY_SQL`) are not alarms.
async fn mark_handled(st: &AdminState, ids: Vec<i64>, by: &str) -> Result<u64, Response> {
    let by = by.to_owned();
    st.qrd
        .db
        .with_conn(|mut c| async move {
            let mut n = 0;
            for id in ids {
                n += sqlx::query(&format!(
                    "update audit_alarm set handled_at = current_timestamp, handled_by = ?
                     where id = ? and handled_at is null and typ not in ({})",
                    qrd::RECORD_ONLY_SQL
                ))
                .bind(&by)
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected();
            }
            Ok(n)
        })
        .await
        .map_err(|e| db_error(&e))
}

/// `POST /admin/api/action`: `{"action": ..., "password": <admin's>, ...}`.
/// Comes through `writes::to_the_end`: it is carried out and recorded even if the client hangs up.
///
/// 管理台写操作的唯一入口：先过会话、CSRF、来源和级别检查，L3 还要再输入一遍
/// 操作对象；无论成败都写操作记录。请求经 `writes::to_the_end` 进来，对方断线也会做完并留下记录。
async fn action(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let pw = body["password"].as_str().unwrap_or("").to_owned();
    let act = body["action"].as_str().unwrap_or("").to_owned();
    let level = elevate::level(&act);
    let u = match elevate::guard(&st, &headers, ip, &pw, level).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if level >= 3 {
        // L3: the target typed again (doc 34 §7.2).
        let want = elevate::confirm_expected(&act, &body);
        if body["confirm"].as_str().map(str::trim) != Some(want.as_str()) {
            return json_err(StatusCode::BAD_REQUEST, "confirm_mismatch");
        }
    }
    let mut notes = vec![];
    let (mut totp_extra, mut quiet) = (json!({}), false);
    // These record themselves, in the transaction of the change.
    // 这些操作在修改的同一事务里自己写记录。
    let recorded = totp::is_ours(&act) || act == "user_admin";
    let done = if act.starts_with("limit_") {
        limits::apply(&st, &act, &body, &u, ip).await.map(|d| {
            notes = d.notes;
            d.target
        })
    } else if totp::is_ours(&act) {
        totp::apply(&st, &act, &body, &u, &headers, ip)
            .await
            .map(|d| {
                (totp_extra, quiet) = (d.extra, d.quiet);
                d.target
            })
    } else if act == "user_admin" {
        let op = totp::operator(&u, &headers);
        totp::set_admin(&st, &body, &u, &op, ip).await.map(|d| {
            totp_extra = d.extra;
            d.target
        })
    } else {
        let op = totp::operator(&u, &headers);
        apply_action(&st, &act, &body, &u, &op, ip).await
    };
    let target = match done {
        Ok(t) => t,
        Err(r) if r.extensions().get::<limits::Asked>().is_some() => return r,
        Err(r) => {
            let code = r.status().as_u16().to_string();
            // The target is not known when the write failed: what L3 named, else nothing.
            let tgt = elevate::confirm_expected(&act, &body);
            let tgt = match act.as_str() {
                "user_totp_policy" => totp::policy_wanted(&body),
                // May be an attempt to end the rules for two-step verification: say for whom.
                // 可能是有人想让动态码的规则失效：写明是哪个账号。
                "user_disable" => qrd::log_safe(body["name"].as_str().unwrap_or(""), 64),
                _ if tgt == act => String::new(),
                _ => tgt,
            };
            ops::oplog(
                &st,
                &u.name,
                ip,
                &headers,
                &act,
                level,
                &tgt,
                &format!("failed {code}"),
            )
            .await;
            return r;
        }
    };
    if !recorded {
        ops::oplog(&st, &u.name, ip, &headers, &act, level, &target, "ok").await;
    }
    let mut extra = json!({});
    if !notes.is_empty() {
        extra = json!({"notes": notes});
    }
    if act == "ddns_test" {
        if let Ok(Some(c)) = ddns::by_name(&st.qrd.db, &target).await {
            let (ok, lines) = ddns::test(&st.qrd.db, &c).await;
            if ok {
                ddns::tested::mark(c.id, &c.provider, &c.access_id);
            }
            extra = json!({"test_ok": ok, "lines": lines});
        }
    } else if act == "relay_token" {
        let id = body["id"].as_i64().unwrap_or(0);
        match relays::new_token(&st.qrd.db, id).await {
            Ok(tok) => extra = json!({"token": tok, "server_key": st.qrd.public_key_b64()}),
            Err(e) => return db_error(&e),
        }
        qrd::refresh_now(&st.qrd).await;
    } else if act == "relay_test" {
        let ms = relays::probe_tcp(&target).await;
        let udp = if ms.is_some() {
            relays::probe_kcp(&target).await
        } else {
            false
        };
        extra = json!({"tcp_ms": ms, "udp_ok": udp});
    } else if act == "alarm_handle" {
        let ids: Vec<i64> = body["ids"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
            .unwrap_or_default();
        match mark_handled(&st, ids, &u.name).await {
            Ok(n) => extra = json!({"handled": n}),
            Err(r) => return r,
        }
    } else {
        if recorded {
            extra = totp_extra;
        }
        // Same effect as the CLI's SIGUSR1, in-process.
        qrd::refresh_now(&st.qrd).await;
    }
    log::info!("admin console: {} {act} {target} from {ip}", u.name);
    let info = json!({"user": u.name, "action": act, "target": target, "ip": ip.to_string()});
    if level <= 1 || quiet {
        // Everyday (L1), tests and bookkeeping, or nothing changed yet: recorded, not pushed.
        qrd::insert_server_alarm(&st.qrd, qrd::ALARM_ADMIN_ACTION, &info).await;
    } else {
        alarm_later(
            &st,
            qrd::ALARM_ADMIN_ACTION,
            info,
            format!(
                "【QRDesk】网页管理台操作：{} {act} {target}，来自 {ip}",
                u.name
            ),
            ip,
        );
    }
    let mut r =
        json!({"ok": true, "action": act, "target": target, "windows": elevate::view(&headers)});
    if let (Some(a), Some(b)) = (r.as_object_mut(), extra.as_object()) {
        a.extend(b.clone());
    }
    Json(r).into_response()
}

// ------------------------------------------------------------------ DDNS, whitelist

/// `GET /admin/api/ddns`: configurations, their state and the provider list.
async fn ddns_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    match ddns::overview(&st.qrd.db).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_error(&e),
    }
}

/// `GET /admin/api/idsrv`: the backup ID servers handed to clients (S6b).
async fn idsrv_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    match crate::cluster::idsrv::list(&st.qrd.db).await {
        Ok(v) => Json(json!({
            "items": v.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
            "max": crate::cluster::idsrv::MAX_IDSRV,
            "role": if crate::cluster::is_backup() { "backup" } else { "primary" },
        }))
        .into_response(),
        Err(e) => db_error(&e),
    }
}

/// `GET /admin/api/relays`: the relay list with health.
/// `GET /admin/api/certs`: the certificates with their state (doc 34 §5.2).
async fn certs_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let (cert, key) = listener::tls_paths();
    let cert = if cert.exists() { cert } else { st.cert.clone() };
    let items = crate::certmgr::inventory(&cert, &key);
    let prev = crate::certrenew::has_prev().map(
        |c| json!({"fp": c.fp, "names": c.names, "not_after": c.not_after, "issuer": c.issuer}),
    );
    let events = crate::certrenew::events(&st.qrd.db, 20).await;
    Json(json!({
        "items": items,
        "source": crate::certmgr::api_source(&cert),
        "pending": crate::certrenew::pending_view(),
        "prev": prev,
        "events": events,
        "managed_dir": crate::certmgr::managed_dir().display().to_string(),
    }))
    .into_response()
}

async fn relays_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    Json(json!({"items": relays::list_json(), "max": relays::MAX_RELAYS})).into_response()
}

/// `GET /admin/api/ddns/logs`: the last 50 DDNS log lines.
async fn ddns_logs(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    Json(json!({"items": ddns::logs()})).into_response()
}

/// `GET /admin/api/ifaces`: interfaces, addresses with labels, the auto pick.
async fn ifaces(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    match tokio::task::spawn_blocking(ddns::ifaces_report).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "ifaces"),
    }
}

/// `GET /admin/api/allow`: the whitelist (database and service file).
async fn allow_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let db = match allow_list(&st.qrd.db).await {
        Ok(v) => v,
        Err(e) => return db_error(&e),
    };
    let env: Vec<String> = switches::admin_web_allow()
        .iter()
        .map(|n| n.to_string())
        .collect();
    Json(json!({
        "items": db.iter().map(|(c, n, t)| json!({"cidr": c, "note": n,
            "created": chrono::DateTime::<chrono::Utc>::from_timestamp_millis(*t).map(|d| d.to_rfc3339())})).collect::<Vec<_>>(),
        "env": env,
        "you": ip.to_string(),
        "lan_ranges": LAN_RANGES,
    }))
    .into_response()
}

// ------------------------------------------------------------------ release upload

/// Whether the console can take release uploads, and if not, why
/// (`no_pubkey` / `bad_pubkey`): the releases page shows it.
pub fn upload_status() -> Value {
    match crate::qrd_update::server_release_pubkey() {
        Ok(_) => json!({"enabled": true}),
        Err(why) => json!({"enabled": false, "reason": why}),
    }
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
}

/// Deletes upload leftovers (`.upload-*.part`) older than a day, e.g. from a
/// crash during an upload.
fn sweep_uploads(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".upload-") || !name.ends_with(".part") {
            continue;
        }
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d > Duration::from_secs(86400))
            .unwrap_or(false);
        if old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Streams the request body into `path`, at most `want` bytes (exactly `want`
/// required).
async fn save_body(body: axum::body::Body, path: &Path, want: u64) -> Result<(), String> {
    use hyper::body::HttpBody;
    use tokio::io::AsyncWriteExt;
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut body = body;
    let mut n: u64 = 0;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("upload interrupted: {e}"))?;
        n += chunk.len() as u64;
        if n > want {
            return Err("upload larger than the manifest says".into());
        }
        f.write_all(&chunk)
            .await
            .map_err(|e| format!("write: {e}"))?;
    }
    f.flush().await.map_err(|e| format!("write: {e}"))?;
    f.sync_all().await.map_err(|e| format!("write: {e}"))?;
    if n != want {
        return Err(format!("upload has {n} bytes, the manifest says {want}"));
    }
    Ok(())
}

/// `POST /admin/api/release/upload`: body = the installer; headers
/// `X-QRD-CSRF`, `X-QRD-Password` (base64), `X-QRD-Manifest` (base64 of the
/// manifest's exact bytes), `X-QRD-Sig`. Everything that needs no body
/// (session, CSRF, password, signature, manifest, build order, size) is
/// checked before the body is read; the body goes to a temporary file in the
/// release directory, then through the same steps as `release add`.
///
/// 凡是不需要读正文就能查的（会话、CSRF、密码、签名、清单、版本号、大小）都先
/// 查完，再接收安装包，未获授权的人无法占用磁盘。
async fn release_upload(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    axum::extract::RawBody(body): axum::extract::RawBody,
) -> Response {
    let pw = base64::decode(header_str(&headers, UPLOAD_PASSWORD_HEADER))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let u = match elevate::guard(&st, &headers, ip, &pw, elevate::level("release_upload")).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if crate::cluster::is_backup() {
        return json_err(StatusCode::CONFLICT, "backup_readonly");
    }
    let pk = match crate::qrd_update::server_release_pubkey() {
        Ok(pk) => pk,
        Err(why) => return json_err(StatusCode::CONFLICT, why),
    };
    let Ok(raw) = base64::decode(header_str(&headers, UPLOAD_MANIFEST_HEADER)) else {
        return json_err(StatusCode::BAD_REQUEST, "bad_manifest");
    };
    let sig = header_str(&headers, UPLOAD_SIG_HEADER).to_owned();
    if !crate::qrd_update::verify_release(&pk, &raw, &sig) {
        log::warn!(
            "admin console: release upload by {} from {ip}: bad signature",
            u.name
        );
        return json_err(StatusCode::BAD_REQUEST, "bad_signature");
    }
    let m = match crate::qrd_update::parse_manifest(&raw).and_then(|m| {
        crate::qrd_update::check_issued(&m, hbb_common::sealed::now_secs()).map(|_| m)
    }) {
        Ok(m) => m,
        Err(e) => {
            log::warn!("admin console: release upload: {e}");
            return json_err(StatusCode::BAD_REQUEST, "bad_manifest");
        }
    };
    if m.size as u64 > UPLOAD_MAX as u64 {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    }
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared != Some(m.size as u64) {
        return json_err(StatusCode::BAD_REQUEST, "size_mismatch");
    }
    if let Err(e) = crate::qrd_update::check_build_increases(&st.qrd.db, &m.platform, m.build).await
    {
        log::warn!("admin console: release upload: {e}");
        return json_err(StatusCode::CONFLICT, "build_not_newer");
    }
    let Ok(_one) = UPLOADING.try_lock() else {
        return json_err(StatusCode::CONFLICT, "upload_busy");
    };
    let dir = crate::qrd_update::release_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        log::error!("admin console: {}: {e}", dir.display());
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "store");
    }
    sweep_uploads(&dir);
    let tmp = dir.join(format!(".upload-{}.part", account::generate_token()));
    if let Err(e) = save_body(body, &tmp, m.size as u64).await {
        let _ = std::fs::remove_file(&tmp);
        log::warn!("admin console: release upload by {} from {ip}: {e}", u.name);
        return json_err(StatusCode::BAD_REQUEST, "upload_failed");
    }
    let msg = match crate::qrd_update::publish(&st.qrd.db, &pk, &raw, &sig, &tmp, true).await {
        Ok(msg) => msg,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            log::warn!("admin console: release upload by {} from {ip}: {e}", u.name);
            return json_err(StatusCode::BAD_REQUEST, "publish_failed");
        }
    };
    qrd::refresh_now(&st.qrd).await;
    let act = "release_upload";
    let target = format!(
        "{} {} (build {}, {})",
        m.platform, m.version, m.build, m.channel
    );
    log::info!("admin console: {} {act} {target} from {ip}: {msg}", u.name);
    ops::oplog(&st, &u.name, ip, &headers, act, 2, &target, "ok").await;
    alarm_later(
        &st,
        qrd::ALARM_ADMIN_ACTION,
        json!({"user": u.name, "action": act, "target": target, "ip": ip.to_string()}),
        format!(
            "【QRDesk】网页管理台操作：{} {act} {target}，来自 {ip}",
            u.name
        ),
        ip,
    );
    Json(json!({"ok": true, "action": act, "target": target, "message": msg})).into_response()
}

// ------------------------------------------------------------------ health

/// One health-page check result.
fn check(ok: bool, item: &str, detail: impl Into<String>) -> Value {
    json!({"ok": ok, "item": item, "detail": detail.into()})
}

/// A backup file: name, modified, size.
pub type BackupFile = (String, std::time::SystemTime, u64);

/// Newest backup file in `dir`, if one can be seen.
pub fn latest_backup(dir: &Path) -> Option<BackupFile> {
    newest_backup(dir, std::time::SystemTime::now())
        .ok()
        .flatten()
}

/// Newest backup file in `dir`; an error when the directory cannot be read, as nothing is
/// known about it then. One dated after `now` does not count, as it would pass for the newest
/// long after backups have stopped; ten minutes are allowed for clocks of two machines.
///
/// `dir` 里最新的备份；目录读不到时返回错误，因为那时什么都不知道。日期晚于 `now` 的不算，否则备份停了
/// 以后它还会一直冒充最新的；留十分钟给两台机器的时钟误差。
pub fn newest_backup(
    dir: &Path,
    now: std::time::SystemTime,
) -> std::io::Result<Option<BackupFile>> {
    let latest = now + Duration::from_secs(600);
    Ok(std::fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with(crate::backup::FILE_PREFIX)
                || !name.ends_with(crate::backup::FILE_SUFFIX)
            {
                return None;
            }
            let m = e.metadata().ok()?;
            Some((name, m.modified().ok()?, m.len()))
        })
        .filter(|x| x.1 <= latest)
        .max_by_key(|x| x.1))
}

/// Where the health page looks for encrypted backups (`QRD_BACKUP_DIR`).
pub fn backup_dir() -> PathBuf {
    PathBuf::from(crate::common::get_arg_or(
        "QRD_BACKUP_DIR",
        "/home/QRDServer/backup".to_owned(),
    ))
}

/// Whether a backup of this age is too old (`QRD_BACKUP_MAX_AGE_HOURS`).
pub(crate) fn backup_too_old(age_secs: u64) -> bool {
    switches::backup_max_age().is_some_and(|max| age_secs >= max)
}

/// True if a TCP connection to `ip:port` succeeds within 2 s.
async fn tcp_open(ip: IpAddr, port: i32) -> bool {
    let Ok(port) = u16::try_from(port) else {
        return false;
    };
    matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect((ip, port))
        )
        .await,
        Ok(Ok(_))
    )
}

/// The file-system side of the self-checks, read on the blocking pool.
struct FileChecks {
    cert_days: Result<i64, String>,
    /// `deep` only: the certificate and key checks.
    cert_lines: Vec<(bool, String)>,
    backup: std::io::Result<Option<BackupFile>>,
    initial_password_file: bool,
    /// Of the disk with the database (the working directory).
    disk: Option<crate::diskspace::Space>,
}

impl FileChecks {
    /// The blocking task itself failed.
    fn failed() -> Self {
        Self {
            cert_days: Err("self-check task failed".to_owned()),
            cert_lines: Vec::new(),
            backup: Ok(None),
            initial_password_file: false,
            disk: None,
        }
    }

    /// Reads the certificate expiry, the newest backup and whether the initial
    /// admin password file is still there; `deep` also runs the certificate and
    /// key checks (slower, so only for the full self-check).
    fn read(cert: &Path, key: &Path, deep: bool) -> Self {
        let cert_lines = if deep {
            let key = std::fs::File::open(key).is_ok().then_some(key);
            listener::check_cert(cert, key, None, None)
        } else {
            Vec::new()
        };
        Self {
            cert_days: listener::cert_days_left(cert),
            cert_lines,
            backup: newest_backup(&backup_dir(), std::time::SystemTime::now()),
            initial_password_file: Path::new(account::INITIAL_ADMIN_FILE).exists(),
            disk: crate::diskspace::read(Path::new(".")),
        }
    }
}

/// How long the default-password check's answer is reused.
const DEFAULT_PW_TTL: Duration = Duration::from_secs(300);

/// Enabled admins still on the legacy pre-1.8 default password, computed at most
/// every `DEFAULT_PW_TTL` and through the login hash gate (each run is
/// one Argon2 per admin). Errors are not cached.
async fn default_password_cached(st: &AdminState) -> Result<Vec<String>, String> {
    let mut slot = st.default_pw.lock().await;
    if let Some((at, v)) = slot.as_ref() {
        if at.elapsed() < DEFAULT_PW_TTL {
            return Ok(v.clone());
        }
    }
    let v = account::default_password_admins_with(&st.qrd.db, Some(&st.qrd.limits.hash))
        .await
        .map_err(|e| e.to_string())?;
    *slot = Some((std::time::Instant::now(), v.clone()));
    Ok(v)
}

/// The self-checks. `deep` adds the default-password check (cached; see
/// `default_password_cached`).
async fn run_checks(st: &AdminState, deep: bool) -> Vec<Value> {
    let mut out = Vec::new();
    // Certificate parsing and directory listings are file IO; keep them
    // off the async workers.
    let files = {
        let (cert, key) = (st.cert.clone(), st.key.clone());
        tokio::task::spawn_blocking(move || FileChecks::read(&cert, &key, deep))
            .await
            .unwrap_or_else(|_| FileChecks::failed())
    };
    match files.cert_days {
        Ok(d) => out.push(check(
            d >= listener::CERT_WARN_DAYS,
            "cert_days",
            format!("{d}"),
        )),
        Err(e) => out.push(check(false, "cert_days", e)),
    }
    for (ok, line) in files.cert_lines {
        out.push(check(ok, "cert", line));
    }
    out.push(check(st.qrd.has_key(), "server_key", ""));
    for (item, ok, detail) in st.qrd.selfcheck.checks() {
        out.push(check(ok, item, detail));
    }
    // 1.0 b31: the plain-HTTP API should be off; every QRDesk client
    // uses HTTPS.
    let plain = switches::plain_api();
    out.push(check(
        plain == switches::PlainApi::Off,
        "plain_api",
        format!("{plain:?}").to_lowercase(),
    ));
    // Ports: what this process can see of the other listeners.
    let bind = match crate::common::parse_bind_address(&crate::common::get_arg("bind")) {
        Ok(Some(ip)) if !ip.is_unspecified() => ip,
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let rp = st.rendezvous_port;
    out.push(check(
        tcp_open(bind, rp).await,
        "port_rendezvous",
        format!("{rp}"),
    ));
    out.push(check(
        tcp_open(bind, rp + 1).await,
        "port_relay",
        format!("{}", rp + 1),
    ));
    let schema = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            Ok(
                sqlx::query("select coalesce(max(version), 0) from schema_version")
                    .fetch_one(c.deref_mut())
                    .await?
                    .get::<i64, _>(0),
            )
        })
        .await
        .unwrap_or(0);
    out.push(check(
        schema == database::SCHEMA_VERSION,
        "schema",
        format!("v{schema} / v{}", database::SCHEMA_VERSION),
    ));
    match files.backup {
        Ok(Some((name, at, _))) => {
            let age = at.elapsed().map(|d| d.as_secs()).unwrap_or(0);
            out.push(check(
                !backup_too_old(age),
                "backup",
                format!("{name} ({})", age / 86400),
            ));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => out.push(check(
            false,
            "backup_dir",
            format!("{}: {e}", backup_dir().display()),
        )),
        // None, or no directory. With the age check off nobody expects backups here.
        _ => out.push(check(
            switches::backup_max_age().is_none(),
            "backup",
            backup_dir().display().to_string(),
        )),
    }
    if let Some(s) = files.disk {
        out.push(check(!s.low(), "disk", s.text()));
    }
    if switches::web() {
        let port = listener::WEB_TLS_PORT.load(std::sync::atomic::Ordering::Relaxed);
        let (ok, detail) = match listener::web_problem() {
            Some((code, detail)) => (false, format!("{code} {detail}").trim().to_owned()),
            None => (listener::web_open(), format!("{port}")),
        };
        out.push(check(ok, "web_entrance", detail));
        // For information: hiding the names is optional, so neither answer is a fault.
        let private = if switches::caps_private() { "Y" } else { "N" };
        let detail = format!("QRD_CAPS_PRIVATE={private}");
        out.push(check(true, "web_caps", detail));
    }
    // The browser entrance, only while it is served (doc 63 item 26).
    if let Some(u) = crate::web::relay::usage() {
        let (n, max) = (u["sessions"].as_u64(), u["sessions_max"].as_u64());
        let (c, c_max) = (u["conns"].as_u64(), u["conns_max"].as_u64());
        out.push(check(
            n < max && c < c_max,
            "web_sessions",
            format!(
                "{} / {}; HTTPS {} / {}; ≤ {} MiB",
                n.unwrap_or(0),
                max.unwrap_or(0),
                c.unwrap_or(0),
                c_max.unwrap_or(0),
                u["mem_max_mb"]
            ),
        ));
    }
    if let Some(u) = crate::web::relay::usage() {
        // For information: it is off unless asked for, and a full house is no fault.
        let detail = match u["files_max"].as_u64() {
            Some(max) if max > 0 => format!("Y; {} / {max}", u["files"]),
            _ => "N".to_owned(),
        };
        out.push(check(true, "web_files", detail));
    }
    if files.initial_password_file {
        out.push(check(
            false,
            "initial_password_file",
            account::INITIAL_ADMIN_FILE,
        ));
    }
    if deep {
        match default_password_cached(st).await {
            Ok(v) if v.is_empty() => out.push(check(true, "default_password", "")),
            Ok(v) => out.push(check(false, "default_password", v.join(", "))),
            Err(e) => out.push(check(false, "default_password", e.to_string())),
        }
    }
    out
}

/// `GET /admin/api/health`: server self-checks.
async fn health(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let checks = run_checks(&st, true).await;
    let rp = st.rendezvous_port;
    let tls_port = listener::TLS_PORT.load(std::sync::atomic::Ordering::Relaxed);
    let latest = tokio::task::spawn_blocking(|| latest_backup(&backup_dir()))
        .await
        .ok()
        .flatten();
    let backup = latest.map(|(name, at, size)| {
        json!({
            "file": name,
            "at": chrono::DateTime::<chrono::Utc>::from(at).format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "size": size,
        })
    });
    Json(json!({
        "checks": checks,
        "ports": {
            "rendezvous": rp,
            "relay": rp + 1,
            "plain_api": rp - 2,
            "plain_api_mode": format!("{:?}", switches::plain_api()).to_lowercase(),
            "tls_api": tls_port,
            // Only while it is open.
            "web": if listener::web_open() {
                listener::WEB_TLS_PORT.load(std::sync::atomic::Ordering::Relaxed)
            } else {
                0
            },
        },
        "switches": {
            "QRD_LOGIN_PLAIN": format!("{:?}", switches::login_plain()).to_lowercase(),
            "QRD_RDV_ONLY": switches::rdv_only(),
            "QRD_RDV_RAW": switches::rdv_raw(),
            "QRD_LISTPEERS_TOKEN": switches::listpeers_token(),
            "QRD_UPDATE": crate::qrd_update::enabled(),
        },
        "schema": {"expected": database::SCHEMA_VERSION},
        "cluster": crate::cluster::status_json(
            &crate::cluster::status(),
            &crate::cluster::config(),
            crate::cluster::store::log_stats(&st.qrd.db).await.ok(),
        ),
        "web": crate::web::relay::usage(),
        "backup": backup,
        "backup_dir": backup_dir().display().to_string(),
        "server_version": crate::version::VERSION,
    }))
    .into_response()
}
