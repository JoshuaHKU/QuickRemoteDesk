//! The browser controller's entrance (doc 63 §3.5): the page, sign-in with two-step
//! verification, first binding of an authenticator, the device list.
//!
//! * Only `/web/*`, on its own listener; never merged with the console or the
//!   account API. Off by default (`QRD_WEB`); without a valid `QRD_WEB_HOST`
//!   every path is 404. The relayed session is in [`relay`], the page in [`page`].
//! * Any enabled account with two-step verification on may sign in. Binding an
//!   authenticator needs the password and a bind code from an admin. Signed in, an ordinary
//!   account replaces its own phone and recovery codes ([`proven_own`]).
//! * Session: a `webctl` row in `user_token` (hash only), as the cookie
//!   `__Host-qrd_web` (`Secure; HttpOnly; SameSite=Strict; Path=/`). 8 hours
//!   absolute, 30 minutes idle. It is no console session and no Bearer.
//! * Every POST must carry an `Origin` equal to the configured address -- one
//!   without `Origin` is refused, unlike the console's check. Signed-in writes
//!   also need the session's CSRF token in `X-QRD-CSRF`.
//!   `SameSite` is no part of this: the entrance may be a subdomain of the API's
//!   domain, and to a browser two hosts of one domain are the same site.
//! * On a backup server everything answers 503: neither sessions nor two-step
//!   data are mirrored.
//!
//! 浏览器控制端入口（设计 63 §3.5）：带两步验证的登录、首次绑定验证器、设备列表。
//!
//! * 只有 `/web/*`，用自己的端口，不与管理台或账号接口合并。默认关闭（`QRD_WEB`）；
//!   `QRD_WEB_HOST` 没设对时一律 404。转接在 [`relay`]，页面在 [`page`]。
//! * 任何已启用且开了两步验证的账号都能登录。绑定验证器要密码加管理员发的绑定码。登录后，普通账号可以自
//!   己换手机、换恢复码（[`proven_own`]）。
//! * 会话是 `user_token` 里的 `webctl` 行（只存散列），Cookie 为 `__Host-qrd_web`；
//!   绝对 8 小时、空闲 30 分钟。不能当管理台会话或 Bearer 用。
//! * 每个 POST 都必须带 `Origin` 且等于配置的地址；没带也拒绝，这点与管理台不同。登录后的
//!   写操作还要带 `X-QRD-CSRF`。
//!   这里不靠 `SameSite`：入口可以是账号接口所在域名的子域名，浏览器把同一域名下的主机都算作同一
//!   站点。
//! * 备用服务器上一律答 503：会话和两步验证数据都不同步过去。

mod page;
pub mod relay;

use crate::api::{db_error, json_err, rate_limited, JSON_LIMIT};
use crate::database::{self, User};
use crate::listener::{self, ClientIp};
use crate::qrd::{self, QrdState};
use crate::totp::{self, TotpError};
use crate::{account, switches};
use axum::{
    extract::{ContentLengthLimit, Extension, Query},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{log, tokio};
use serde_json::{json, Value};
use sodiumoxide::{crypto::hash::sha256, utils::memcmp};
use std::{net::IpAddr, sync::Arc};

/// The session cookie. The `__Host-` prefix makes browsers insist on `Secure`,
/// `Path=/` and no `Domain`, so no sibling host can set or receive it.
///
/// `__Host-` 前缀让浏览器强制要求 Secure、Path=/、不带 Domain，同域的其他主机既写不进也收不到。
pub const COOKIE: &str = "__Host-qrd_web";
/// The header carrying the CSRF token on writes.
pub const CSRF_HEADER: &str = "x-qrd-csrf";
/// For the answers that are not the page: load nothing, frame nowhere.
const CSP: &str = "default-src 'none'; frame-ancestors 'none'";
/// Devices listed at most.
const DEVICE_CAP: i64 = 5000;

/// State of the browser entrance.
#[derive(Clone)]
pub struct WebState {
    pub(crate) qrd: QrdState,
    /// `None`: sign-in and lists only, no sessions.
    pub(crate) hub: Option<Arc<relay::Hub>>,
}

impl WebState {
    pub fn new(qrd: QrdState) -> Self {
        Self { qrd, hub: None }
    }

    pub(crate) fn with_hub(mut self, hub: Arc<relay::Hub>) -> Self {
        self.hub = Some(hub);
        self
    }
}

/// The routes under `/web`; to be served on the entrance's own listener only.
///
/// `/web` 下的路由；只能挂在网页入口自己的监听上。
pub fn router(st: WebState) -> Router {
    Router::new()
        .route("/web", get(page::to_index))
        .route("/web/", get(page::index))
        .route("/web/:file", get(page::asset))
        .route("/web/api/login", post(login))
        .route("/web/api/logout", post(logout))
        .route("/web/api/totp/bind", post(totp_bind))
        .route("/web/api/totp/confirm", post(totp_confirm))
        .route("/web/api/own/begin", post(own_begin))
        .route("/web/api/own/recovery", post(own_recovery))
        .route("/web/api/me", get(me))
        .route("/web/api/devices", get(devices))
        .route("/web/api/connect", post(relay::connect))
        .route("/web/ws", get(relay::ws))
        .layer(listener::BodyGuardLayer)
        .layer(Extension(st))
        .layer(middleware::from_fn(gate))
}

// ------------------------------------------------------------------ gate

/// Whether the request names exactly the configured origin. A missing or
/// repeated `Origin` fails.
///
/// 来源必须恰好等于配置的地址；没带或带了多个都不通过。
pub fn origin_ok(headers: &HeaderMap, origin: &str) -> bool {
    let mut it = headers.get_all(header::ORIGIN).iter();
    matches!((it.next(), it.next()), (Some(o), None) if o.as_bytes() == origin.as_bytes())
}

/// The gate in front of every route: 404 while the entrance is off or badly set up, no service on a
/// backup server, and anything but GET must come from the page's own origin, which keeps other
/// sites from using the cookie. Every answer, refusals included, gets the security headers.
///
/// 每条路由前的检查：入口没开或设置有误就答 404，备用服务器不提供服务，GET 以外的请求必须来自本页自
/// 己的来源，别的网站才不能借用 Cookie。包括拒绝在内的所有应答都带安全头。
async fn gate<B>(req: Request<B>, next: Next<B>) -> Response {
    let origin = if switches::web() {
        switches::web_origin()
    } else {
        None
    };
    let mut r = match origin {
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
        Some(_) if crate::cluster::is_backup() => {
            json_err(StatusCode::SERVICE_UNAVAILABLE, "backup_server")
        }
        Some(o) if req.method() != Method::GET && !origin_ok(req.headers(), &o) => {
            json_err(StatusCode::FORBIDDEN, "origin")
        }
        Some(_) => next.run(req).await,
    };
    let h = r.headers_mut();
    // The page brings its own.
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(CSP));
    // Nothing is kept unless the answer says otherwise, as only the page's files do.
    // 应答没有自己写明时一律不许缓存；只有页面文件会写明。
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    for (k, v) in [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        // As on the console: pins nothing, other ports of the host are not ours.
        (header::STRICT_TRANSPORT_SECURITY, crate::admin::HSTS),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    r
}

// ------------------------------------------------------------------ session

/// The session token from the cookie.
///
/// 从 Cookie 取出会话令牌。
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

/// The cookie that carries the session token: only over HTTPS, not readable by scripts, not sent
/// along with requests that other sites start. No `Domain`, so it stays with this host.
///
/// 存放会话令牌的 Cookie：只走 HTTPS，脚本读不到，别的网站发起的请求不会带上。不写 `Domain`，只归本
/// 主机。
fn cookie(token: &str, max_age: i64) -> String {
    format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}")
}

fn with_cookie(mut r: Response, value: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(value) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

/// The CSRF token of a session: a hash over a label and the session token. The
/// label differs from the console's, so neither entrance's token fits the other.
///
/// 由会话令牌推导；前缀与管理台不同，两边的令牌不能互用。
pub fn csrf_for(session_token: &str) -> String {
    let mut m = b"QRD-WEB-CSRF\n".to_vec();
    m.extend_from_slice(session_token.as_bytes());
    sha256::hash(&m)
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Constant-time check of the `X-QRD-CSRF` header against the session.
///
/// 用固定时间比较请求头与会话推导出的值。
pub fn csrf_ok(headers: &HeaderMap, session_token: &str) -> bool {
    let Some(given) = headers.get(CSRF_HEADER) else {
        return false;
    };
    let want = csrf_for(session_token);
    given.len() == want.len() && memcmp(given.as_bytes(), want.as_bytes())
}

/// The signed-in account and its session token, under the same budgets as a
/// Bearer: unknown sessions per client address (its own budget, `web_fail`),
/// calls per session. `by_hand`: somebody did something, so the idle limit starts anew.
///
/// 当前登录的账号及其会话令牌。限额与 Bearer 相同，但无效会话用自己的额度：按来源地址计；
/// 调用次数按会话计。`by_hand` 表示有人操作，空闲期限重新计时。
async fn signed_in(
    st: &WebState,
    headers: &HeaderMap,
    ip: IpAddr,
    by_hand: bool,
) -> Result<(User, String), Response> {
    let limits = &st.qrd.limits;
    let not_signed_in = || json_err(StatusCode::UNAUTHORIZED, "not_signed_in");
    let token = cookie_token(headers).ok_or_else(not_signed_in)?;
    let ip_key = crate::ratelimit::ip_key(ip);
    if !limits.web_fail.has_budget(&ip_key) {
        return Err(rate_limited());
    }
    match st.qrd.db.webctl_session_user(&token, by_hand).await {
        Ok(Some(u)) => {
            if !limits.bearer.allow(&database::token_hash(&token)) {
                return Err(rate_limited());
            }
            Ok((u, token))
        }
        Ok(None) => {
            limits.web_fail.allow(&ip_key);
            Err(not_signed_in())
        }
        Err(e) => Err(db_error(&e)),
    }
}

/// `?auto=1`: the page asks by itself, with nobody there perhaps. Such a request does not keep
/// the sign-in alive (doc 63 §3.5: 30 minutes without anything done end it). A page that leaves
/// it out only keeps its own session, which anyone holding the cookie can do anyway.
///
/// `?auto=1` 表示网页自动发的请求，电脑前可能没有人，因此不顺延登录（文档 63 §3.5：30 分钟没有
/// 操作就失效）。不带它也只能延长自己的会话，持有 Cookie 的人本来就能做到。
#[derive(serde_derive::Deserialize)]
struct Asked {
    #[serde(default)]
    auto: u8,
}

impl Asked {
    /// Whether a person asked: only then does the request put off the idle limit.
    ///
    /// 是否由人操作发出；只有这样的请求才顺延登录的空闲期限。
    fn by_hand(&self) -> bool {
        self.auto == 0
    }
}

// ------------------------------------------------------------------ sign-in

/// Records an alarm under the account in the background and pushes it to the
/// admins and to the account itself. `merge`: pushes of the same type, account
/// and `merge` within the merge window are one.
///
/// 在后台把告警记到该账号名下，并通知管理员和账号本人。在合并时段内，类型、账号和 `merge` 都相同的
/// 只通知一次。
pub(crate) fn alarm_later(
    qrd: &QrdState,
    typ: i64,
    user: &User,
    info: Value,
    text: String,
    merge: String,
) {
    tokio::spawn(alarm(qrd, typ, user, info, text, merge));
}

/// The work of [`alarm_later`], for the caller to run.
pub(crate) fn alarm(
    qrd: &QrdState,
    typ: i64,
    user: &User,
    info: Value,
    text: String,
    merge: String,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let qrd = qrd.clone();
    let owner = user.guid.clone();
    async move {
        // The account is in the key: one address may try several.
        let merge = format!("{}|{merge}", base64::encode(&owner));
        qrd::record_account_alarm(&qrd, typ, Some(owner), info, text, merge).await;
    }
}

/// Why a request that had the right password was still refused: the code in
/// the log and the alarm, and the words of the push.
pub(crate) type Refusal = (&'static str, &'static str);
pub(crate) const WRONG_CODE: Refusal = ("wrong_code", "密码正确，验证码错误");
pub(crate) const WRONG_RECOVERY: Refusal = ("wrong_recovery", "密码正确，恢复码错误");
pub(crate) const WRONG_TEMP: Refusal = ("wrong_temp", "密码正确，临时登录码错误");
pub(crate) const WRONG_BIND_CODE: Refusal = ("wrong_bind_code", "密码正确，绑定码错误");
pub(crate) const MUST_REBIND: Refusal = (
    "totp_rebind",
    "密码正确，但该账号的旧手机已报失，要先重新绑定验证器",
);
pub(crate) const MUST_BIND: Refusal = (
    "totp_must_bind",
    "密码正确，但该账号要先由其他管理员开启两步验证",
);
pub(crate) const RECOVERY_ONLY: Refusal = (
    "recovery_only",
    "密码正确，验证码错误次数过多，24 小时内只能用恢复码",
);
pub(crate) const START_OVER: Refusal = (
    "totp_start_over",
    "密码正确，绑定验证器时验证码错误次数过多，要从头绑定",
);

/// The password was right and the second step was not: somebody may know the
/// password. `at` is where: `web`, the browser sign-in, `setup`, the page of a setup link, or
/// `console`, an admin whose change there takes a code. Recorded as alarm 2007 and pushed, merged only
/// with the same account's same reason and capped per account and altogether.
/// The caller logs each one.
///
/// 密码对而第二步不对：可能有人知道了密码。`at` 是发生的地方：`web` 为浏览器登录，`setup` 为绑定链接的
/// 页面，`console` 为在管理台做要验证码的操作。记告警 2007 并推送；只与同一账号、同一原因的合并，每个账号和全局都有
/// 上限。每次的日志由调用者写。
pub(crate) fn second_step_failed(
    qrd: &QrdState,
    user: &User,
    ip: IpAddr,
    at: &'static str,
    why: Refusal,
) {
    let shown = qrd::log_safe(&user.name, 64);
    let (reason, words) = why;
    let key = format!("{}|{at}|{reason}", base64::encode(&user.guid));
    if !qrd.limits.web_alarm.allow(&key) || !qrd.limits.web_alarm_all.allow("") {
        return;
    }
    let what = if at == "console" {
        "网页管理台操作被拒"
    } else if at == "setup" {
        "绑定两步验证失败"
    } else {
        "浏览器登录失败"
    };
    alarm_later(
        qrd,
        qrd::ALARM_WEB_LOGIN_FAIL,
        user,
        json!({"user": shown, "ip": ip.to_string(), "reason": reason, "at": at}),
        format!("【QRDesk】{what}：{shown}，来自 {ip}。{words}。如果不是你本人，请立即改密码"),
        format!("{ip}|{at}|{reason}"),
    );
}

/// The password part of login and binding. Rate limits come first, then the
/// queue for the entrance's single hash worker, so refused requests cost no
/// hashing (doc 63 item 25). Success does not clear the failure counters; only
/// a complete sign-in does.
///
/// Failures are counted in `web_login`, so nobody can lock the native sign-in
/// from here. A lock set there still holds here (unless the address signed in
/// here before). Each entrance alone allows as many guesses as before, but
/// someone alternating between them gets about twice as many per round on the
/// password (20 instead of 10 per account before both are locked); the second
/// step's limit is unaffected. A wrong password is only logged -- anyone can cause it, with any
/// text as the name.
///
/// 登录与绑定共用的密码核对。先限速，再排网页入口唯一的散列名额，被限速的请求不花散列时间
/// （设计 63 第 25 项）。密码对了也不清零失败次数，整个登录完成才清。失败单独计数，从这里锁不住
/// 原生登录；原生登录那边的锁定在这里仍然有效（曾在此登录成功的地址除外）。单看一个入口，可猜的
/// 次数与以前相同；轮流用两个入口的人，每轮能猜的密码约为两倍（每个账号 20 次而不是 10 次，之后
/// 两边都锁定）；第二步的次数限制不受影响。密码错误只写日志：任何人都能造成，账号名处还能填任意文字。
async fn check_password(st: &WebState, body: &Value, ip: IpAddr) -> Result<User, Response> {
    let limits = &st.qrd.limits;
    let guard = &limits.web_login;
    if !guard.ip_allowed(ip) {
        return Err(rate_limited());
    }
    if crate::templimit::refuse_source(ip, "browser sign-in") {
        return Err(json_err(StatusCode::FORBIDDEN, "not_allowed"));
    }
    let name = body["username"].as_str().unwrap_or("").trim();
    let password = body["password"].as_str().unwrap_or("");
    if name.is_empty() || password.is_empty() {
        return Err(json_err(StatusCode::BAD_REQUEST, "empty"));
    }
    let wrong = || json_err(StatusCode::UNAUTHORIZED, "wrong_credentials");
    if account::name_too_long(name) {
        return Err(wrong());
    }
    if guard.locked(name, ip) || (limits.login.locked(name, ip) && !guard.trusted(name, ip)) {
        return Err(json_err(StatusCode::TOO_MANY_REQUESTS, "locked"));
    }
    if let Some(d) = guard.name_delay(name).or(limits.login.name_delay(name)) {
        tokio::time::sleep(d).await;
    }
    match account::authenticate(&st.qrd.db, &limits.web_hash, name, password).await {
        Ok(Some(u)) if !account::default_password_refused(password, ip) => Ok(u),
        Ok(_) => {
            guard.note_failure(name, ip);
            if let Some(folded) = guard.should_log(ip) {
                let shown = qrd::log_safe(name, 64);
                log::warn!(
                    "browser sign-in failed: {shown} from {ip} (+{folded} more from this source)"
                );
            }
            Err(wrong())
        }
        Err(account::AuthError::Busy) => Err(rate_limited()),
        Err(account::AuthError::Db(e)) => Err(db_error(&e)),
    }
}

/// Counts, logs and records a refusal that came after the right password, and
/// returns the answer. `bad_code` is what a wrong code was here.
///
/// 处理密码正确之后的拒绝：计数、写日志、记告警，并给出应答。
fn refused(st: &WebState, user: &User, ip: IpAddr, e: &TotpError, bad_code: Refusal) -> Response {
    let why = match e {
        TotpError::BadCode => bad_code,
        TotpError::BadBindCode => WRONG_BIND_CODE,
        TotpError::RecoveryOnly => RECOVERY_ONLY,
        TotpError::StartOver => START_OVER,
        _ => {
            log::warn!(
                "browser sign-in: right password for {} from {ip}, refused ({})",
                qrd::log_safe(&user.name, 64),
                e.code()
            );
            return totp_refused(e);
        }
    };
    // Over the limit no code was judged: nothing guessed, nothing to count.
    if !matches!(e, TotpError::RecoveryOnly | TotpError::StartOver) {
        st.qrd.limits.web_login.note_failure(&user.name, ip);
    }
    log::warn!(
        "browser sign-in: right password for {} from {ip}, refused ({})",
        qrd::log_safe(&user.name, 64),
        why.0
    );
    second_step_failed(&st.qrd, user, ip, "web", why);
    totp_refused(e)
}

/// The HTTP answer to a refused two-step operation.
///
/// 两步验证操作被拒时的 HTTP 应答。
pub(crate) fn totp_refused(e: &TotpError) -> Response {
    let code = match e {
        TotpError::Db(e) => return db_error(e),
        TotpError::BadCode
        | TotpError::BadBindCode
        | TotpError::RecoveryOnly
        | TotpError::StartOver
        | TotpError::SignedOut => StatusCode::UNAUTHORIZED,
        TotpError::NotOn | TotpError::NoAccount | TotpError::NoOwn | TotpError::CodeNeeded => {
            StatusCode::FORBIDDEN
        }
        TotpError::AlreadyOn | TotpError::NotPending | TotpError::Changed => StatusCode::CONFLICT,
        TotpError::Unreadable => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_err(code, e.code())
}

/// What the message about a sign-in adds when it was not the 6 digits.
pub(crate) fn with_what(method: &str) -> &'static str {
    match method {
        "recovery" => "（使用恢复码）",
        "temp" => "（使用管理员签发的临时登录码）",
        _ => "",
    }
}

/// `POST /web/api/login` `{username, password, code | recovery | temp}`. `temp` is a sign-in code
/// from an admin.
///
/// The right password without a code answers `totp_required`: no session, and
/// the failure counters stay as they are.
///
/// 密码对而没带验证码时答 `totp_required`：不建会话，失败次数保持不变。
async fn login(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match check_password(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &st.qrd.db;
    match totp::status(db, &user.guid).await {
        Ok(s) if s.on => {}
        // Told apart only here, after the right password, and named as on the console.
        // 只在密码正确之后才区分，名称与管理台相同。
        Ok(s) if s.must_rebind || s.elsewhere || s.must_bind => {
            let why = if s.must_rebind {
                MUST_REBIND.0
            } else if s.elsewhere {
                "totp_bind_here"
            } else {
                MUST_BIND.0
            };
            log::warn!(
                "browser sign-in: right password for {} from {ip}, refused ({why})",
                qrd::log_safe(&user.name, 64)
            );
            // An alarm as on the console. No code was judged, so nothing counts towards a lock.
            // 与管理台一样告警；没有核对过验证码，所以不计入锁定。
            if s.must_rebind {
                second_step_failed(&st.qrd, &user, ip, "web", MUST_REBIND);
            } else if why == MUST_BIND.0 {
                second_step_failed(&st.qrd, &user, ip, "web", MUST_BIND);
            }
            return json_err(StatusCode::FORBIDDEN, why);
        }
        Ok(_) => return refused(&st, &user, ip, &TotpError::NotOn, WRONG_CODE),
        Err(e) => return db_error(&e),
    }
    let given = |k: &str| body[k].as_str().map(str::trim).filter(|s| !s.is_empty());
    let now = qrd::now_secs();
    let token = account::generate_token();
    let origin = format!("browser {ip}");
    // Known already where the code and the session are one transaction.
    // 验证码与会话在同一事务里处理时，这里已有结果。
    let mut stored = None;
    let (checked, method, bad) = if let Some(code) = given("code") {
        let check = totp::use_code(db, &user.guid, code, now);
        let guard = &st.qrd.limits.totp;
        (
            totp::limited(db, guard, &user.guid, check).await,
            "code",
            WRONG_CODE,
        )
    } else if let Some(code) = given("recovery") {
        (
            totp::use_recovery(db, &user.guid, code, now).await,
            "recovery",
            WRONG_RECOVERY,
        )
    } else if let Some(code) = given("temp") {
        let session = database::NewSession::browser(&token, &user, &origin);
        let check = totp::use_temp(db, &user.guid, code, now, session);
        let guard = &st.qrd.limits.totp;
        let r = totp::limited(db, guard, &user.guid, check).await;
        (r.map(|s| stored = Some(s)), "temp", WRONG_TEMP)
    } else {
        // The first half of every ordinary sign-in: logged, not pushed.
        log::info!(
            "browser sign-in: right password for {} from {ip}, waiting for the code",
            qrd::log_safe(&user.name, 64)
        );
        return json_err(StatusCode::UNAUTHORIZED, "totp_required");
    };
    if let Err(e) = checked {
        return refused(&st, &user, ip, &e, bad);
    }
    let stored = match stored {
        Some(s) => Ok(s),
        None => db.insert_webctl_session(&token, &user, &origin).await,
    };
    match stored {
        Ok(true) => {}
        // Password changed, account disabled or two-step reset meanwhile.
        Ok(false) => return json_err(StatusCode::UNAUTHORIZED, "wrong_credentials"),
        Err(e) => return db_error(&e),
    }
    st.qrd.limits.web_login.clear(&user.name, ip);
    let shown = qrd::log_safe(&user.name, 64);
    log::info!("browser sign-in ok: {shown} from {ip} ({method})");
    alarm_later(
        &st.qrd,
        qrd::ALARM_WEB_LOGIN_OK,
        &user,
        json!({"user": shown, "ip": ip.to_string(), "method": method}),
        format!(
            "【QRDesk】浏览器登录：{shown}，来自 {ip}{}",
            with_what(method)
        ),
        ip.to_string(),
    );
    with_cookie(
        Json(json!({"ok": true, "name": user.name, "csrf": csrf_for(&token)})).into_response(),
        &cookie(&token, database::WEB_SESSION_HOURS * 3600),
    )
}

/// `POST /web/api/totp/bind` `{username, password, bind_code}`: a new secret
/// for the authenticator app, waiting for [`totp_confirm`].
///
/// 要密码加管理员发的绑定码，返回待确认的新密钥。
async fn totp_bind(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match check_password(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let bind_code = body["bind_code"].as_str().unwrap_or("");
    let now = qrd::now_secs();
    match totp::begin_bind(&st.qrd.db, &user.guid, &user.name, bind_code, now).await {
        Ok(e) => Json(json!({"ok": true, "secret": e.secret, "uri": e.uri})).into_response(),
        Err(e) => refused(&st, &user, ip, &e, WRONG_CODE),
    }
}

/// `POST /web/api/totp/confirm` `{username, password, bind_code, code}`: turns
/// two-step verification on and returns the recovery codes, this once. No
/// session: the user then signs in like any other time.
///
/// 开启两步验证并返回恢复码（只此一次）。不建会话，之后照常登录。
async fn totp_confirm(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match check_password(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let bind_code = body["bind_code"].as_str().unwrap_or("");
    let code = body["code"].as_str().unwrap_or("");
    let (db, guard, now) = (&st.qrd.db, &st.qrd.limits.totp, qrd::now_secs());
    let by = &user.name;
    let record = crate::database::OpRecord::own(by, &ip.to_string(), "totp_setup");
    let done = match totp::confirm_limited(db, guard, &user, bind_code, code, record, now).await {
        Ok(d) => d,
        Err(e) => return refused(&st, &user, ip, &e, WRONG_CODE),
    };
    let shown = qrd::log_safe(&user.name, 64);
    log::info!("two-step verification turned on: {shown} from {ip}");
    alarm_later(
        &st.qrd,
        qrd::ALARM_TOTP_ON,
        &user,
        json!({"user": shown, "ip": ip.to_string()}),
        if done.replaced {
            format!("【QRDesk】账号 {shown} 已更换两步验证的手机，来自 {ip}")
        } else {
            format!("【QRDesk】账号 {shown} 已绑定两步验证，来自 {ip}")
        },
        ip.to_string(),
    );
    // Its remote sessions rest on sign-ins that are over now.
    relay::recheck();
    Json(json!({"ok": true, "recovery": done.codes})).into_response()
}

/// What an ordinary account shows to change its own two-step verification (doc 86a §4): that it is
/// signed in here, its password, and the 6 digits of the present phone or a recovery code. The
/// sign-in alone does not do: whoever finds the browser open would put their own phone there. Wrong
/// ones are counted, limited and reported like at the sign-in. A sign-in code from an admin does not
/// do either. Admins change theirs on the console.
///
/// 普通账号改自己的两步验证要证明的（设计 86a §4）：已在这里登录、密码，以及现有手机的 6 位数字或一个恢
/// 复码。只有登录不够：否则遇到没关的浏览器，任何人都能换上自己的手机。错误的计数、限制和告警与登录时相
/// 同。管理员签发的临时登录码也不行。管理员在管理台上改自己的。
async fn proven_own(
    st: &WebState,
    headers: &HeaderMap,
    body: &Value,
    ip: IpAddr,
) -> Result<User, Response> {
    let (me, token) = signed_in(st, headers, ip, true).await?;
    if !csrf_ok(headers, &token) {
        return Err(json_err(StatusCode::FORBIDDEN, "csrf"));
    }
    if me.is_admin {
        return Err(json_err(StatusCode::FORBIDDEN, "use_console"));
    }
    let who = json!({"username": me.name, "password": body["password"]});
    let user = check_password(st, &who, ip).await?;
    if user.guid != me.guid {
        return Err(json_err(StatusCode::UNAUTHORIZED, "not_signed_in"));
    }
    let given = |k: &str| body[k].as_str().map(str::trim).filter(|s| !s.is_empty());
    let (db, now) = (&st.qrd.db, qrd::now_secs());
    let (checked, bad) = if let Some(code) = given("code") {
        let check = totp::use_code(db, &user.guid, code, now);
        let guard = &st.qrd.limits.totp;
        let r = totp::limited(db, guard, &user.guid, check).await;
        (r, WRONG_CODE)
    } else if let Some(code) = given("recovery") {
        let r = totp::use_recovery(db, &user.guid, code, now).await;
        (r, WRONG_RECOVERY)
    } else {
        return Err(json_err(StatusCode::FORBIDDEN, "totp_code_required"));
    };
    match checked {
        Ok(()) => {
            st.qrd.limits.web_login.clear(&user.name, ip);
            Ok(user)
        }
        Err(e) => Err(refused(st, &user, ip, &e, bad)),
    }
}

/// `POST /web/api/own/begin` `{password, code | recovery}`: a new secret and a bind code of one's
/// own, for [`totp_confirm`]. The old phone works until that is done.
///
/// 返回新密钥和自己的绑定码，再由 [`totp_confirm`] 确认；在那之前旧手机继续有效。
async fn own_begin(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match proven_own(&st, &headers, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let record = crate::database::OpRecord::own(&user.name, &ip.to_string(), "totp_own_begin");
    match totp::begin_own(&st.qrd.db, &user, record, qrd::now_secs()).await {
        Ok((code, e)) => {
            let shown = qrd::log_safe(&user.name, 64);
            log::info!("two-step verification: {shown} from {ip} begins to replace the phone");
            Json(json!({"ok": true, "bind_code": code, "secret": e.secret, "uri": e.uri}))
                .into_response()
        }
        Err(e) => totp_refused(&e),
    }
}

/// `POST /web/api/own/recovery` `{password, code | recovery}`: new recovery codes, shown this once;
/// the old ones are void. The account and the admins are told.
///
/// 换一批恢复码（只显示这一次），旧的作废，并通知本人和管理员。
async fn own_recovery(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match proven_own(&st, &headers, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let from = ip.to_string();
    let record = crate::database::OpRecord::own(&user.name, &from, "totp_own_recovery");
    let codes = match totp::renew_own(&st.qrd.db, &user, record).await {
        Ok(c) => c,
        Err(e) => return totp_refused(&e),
    };
    let shown = qrd::log_safe(&user.name, 64);
    log::info!("two-step verification: new recovery codes for {shown} from {ip}");
    let qrd = st.qrd.clone();
    tokio::spawn(async move {
        let n = qrd::note_totp_change(&qrd.db, &user, &user.name, &from, "recovery", true).await;
        qrd::push(&qrd, n).await;
    });
    Json(json!({"ok": true, "recovery": codes})).into_response()
}

/// `POST /web/api/logout`: ends this session. Needs its CSRF token. Unknown
/// sessions count against the address as in [`signed_in`]: anyone can compute
/// the CSRF token of a made-up session, and each one costs a database write.
///
/// 退出当前会话，要带 CSRF 令牌。无效会话与 [`signed_in`] 一样按来源地址限速：编造的会话谁都能
/// 算出它的 CSRF 令牌，而每次都要写数据库。
async fn logout(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    if let Some(t) = cookie_token(&headers) {
        if !csrf_ok(&headers, &t) {
            return json_err(StatusCode::FORBIDDEN, "csrf");
        }
        let ip_key = crate::ratelimit::ip_key(ip);
        if !st.qrd.limits.web_fail.has_budget(&ip_key) {
            return rate_limited();
        }
        match st.qrd.db.delete_webctl_session(&t).await {
            // Its running remote sessions end now.
            Ok(true) => relay::recheck(),
            Ok(false) => {
                st.qrd.limits.web_fail.allow(&ip_key);
            }
            Err(e) => return db_error(&e),
        }
    }
    with_cookie(Json(json!({"ok": true})).into_response(), &cookie("", 0))
}

/// `GET /web/api/me`: the signed-in account, the CSRF token for writes, and the server's public
/// key, with which the page checks the device's (doc 63 §3.6). It comes from the same place as
/// the page's code, so it adds no trust the page did not need already. `files`: whether this
/// server offers file transfer; the device says on signing in there whether it does.
///
/// 当前账号、写操作用的 CSRF 令牌，以及网页核对设备公钥用的服务器公钥。它与网页代码出自同一处，不
/// 额外增加信任。`files` 表示本服务器是否提供传文件；设备是否允许，由设备在登录应答里说明。
async fn me(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    Query(asked): Query<Asked>,
    headers: HeaderMap,
) -> Response {
    match signed_in(&st, &headers, ip, asked.by_hand()).await {
        Ok((u, token)) => Json(json!({
            "name": u.name,
            "csrf": csrf_for(&token),
            "server_pk": st.qrd.public_key_b64(),
            // Whose two-step verification is changed here; an admin's is on the console.
            "own": !u.is_admin,
            "files": st.hub.as_ref().is_some_and(|h| h.files_on()),
        }))
        .into_response(),
        Err(r) => r,
    }
}

// ------------------------------------------------------------------ devices

/// `GET /web/api/devices`: the account's own devices -- ID, name, system,
/// online, and whether a browser may control it. No addresses, no MACs.
///
/// 只列本账号的设备：编号、名称、系统、是否在线、能否用浏览器控制。不给 IP 和 MAC。
async fn devices(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    Query(asked): Query<Asked>,
    headers: HeaderMap,
) -> Response {
    let (user, _) = match signed_in(&st, &headers, ip, asked.by_hand()).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let peers = match st.qrd.db.list_peers_of_user(&user.guid, DEVICE_CAP).await {
        Ok(p) => p,
        Err(e) => return db_error(&e),
    };
    let mut out = Vec::with_capacity(peers.len());
    for p in peers {
        let info: Value = serde_json::from_str(&p.info).unwrap_or(Value::Null);
        let online = qrd::online(&st.qrd, &p.id).await;
        out.push(json!({
            "id": p.id,
            "name": qrd::display_name(&info),
            "platform": info["platform"].as_str().or(info["os"].as_str()).unwrap_or(""),
            "online": online,
            // `on`, `off`, `old`, or `unknown` until its first heartbeat to this server.
            "browser": relay::capability(&p.id).as_str(),
        }));
    }
    Json(json!({"devices": out})).into_response()
}
