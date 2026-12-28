//! Signing in to the console, and binding an authenticator there (doc 70 §7).
//!
//! * An admin who has two-step verification gives a code, a recovery code or a sign-in code from
//!   another admin (`totp::use_temp`) besides the password; the others sign in as before. Wrong codes share one limit with the browser entrance.
//! * The right password alone does not clear the failure counters here, a complete sign-in does.
//!   The counters are shared with the native client's sign-in, though, which knows no second step
//!   and clears them with the password, as does a password that confirms an action. So they do not
//!   bound the guessing of codes for somebody who knows the password; the limit of wrong codes per
//!   enrolment (`totp::limited`) does. No sign-in clears that one: it ends with its time, a
//!   restart of the server starts it anew, as it is in memory only, and so does a new enrolment.
//! * On a backup server an account that has two-step verification on the primary must bind an
//!   authenticator here first: secrets are not mirrored, only the fact.
//! * Binding here takes the password and a bind code: from the server's command line, or from a
//!   link an admin with two-step verification issued (which leads to a page of its own, `setup`).
//! * An account whose phone was reported lost does not sign in before it is bound again.
//! * An admin made since b84, and an account the policy covers, do not sign in before another admin
//!   has turned it on for them (`crate::totp_policy`, which says when that does not hold).
//!
//! 管理台登录，以及在管理台绑定验证器（设计 70 §7）。
//!
//! * 开了两步验证的管理员，除密码外还要给出验证码、恢复码或另一位管理员签发的临时登录码
//!   （`totp::use_temp`）；其他人照旧。错误次数与网页入口共用一个
//!   上限。
//! * 在这里，只是密码对了不清零失败计数，完整登录才清。但这个计数与原生客户端的登录共用，那边没有第二
//!   步，密码对了就清零；用密码确认操作时也一样。所以对知道密码的人，限制猜验证码的不是它，而是每次绑定
//!   的错误次数上限（`totp::limited`），任何登录都不会清零它：到时间才解除；它只在内存里，
//!   重启服务会清零；重新绑定会另起计数。
//! * 在备用服务器上，若账号在主服务器上开了两步验证，必须先在本机绑定验证器：同步过来的只有这个事
//!   实，没有密钥。
//! * 在这里绑定要密码和绑定码：来自服务器上的命令行，或开了两步验证的管理员发出的链接（链接打开的是单
//!   独的页面，见 `setup`）。
//! * 手机报失的账号，重新绑定之前不能登录。
//! * b84 起新设的管理员，以及在强制范围内的账号，由另一位管理员开通之前不能登录（见
//!   `crate::totp_policy`，那里也说明了何时不适用）。

use super::*;
use crate::database::OpRecord;
use crate::totp::{self, TotpError};
use crate::web::{self, Refusal};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// A sign-in that gave the right password may take this long over the code.
pub(super) const CODE_WAIT: Duration = Duration::from_secs(15 * 60);
/// One left without a code is reported once in this time per account and source.
const WAITING_KEPT: Duration = Duration::from_secs(24 * 3600);
/// Most sign-ins remembered. Only somebody who knows an admin's password adds one.
const WAITING_MAX: usize = 1000;

/// Sign-ins that gave the right password but no code yet, by account and source, since when. In
/// memory only: a restart forgets them.
///
/// 密码正确但还没给验证码的登录，按账号和来源记录开始时间。只在内存里，重启后丢失。
#[derive(Default)]
pub(crate) struct Waiting(Mutex<HashMap<(Vec<u8>, String), Instant>>);

impl Waiting {
    fn lock(&self) -> MutexGuard<'_, HashMap<(Vec<u8>, String), Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True for the first one of this account and source; only that one is timed.
    fn begin(&self, key: &(Vec<u8>, String), now: Instant) -> bool {
        let mut m = self.lock();
        m.retain(|_, t| now.saturating_duration_since(*t) < WAITING_KEPT);
        if m.contains_key(key) || m.len() >= WAITING_MAX {
            return false;
        }
        m.insert(key.clone(), now);
        true
    }

    /// Whether the sign-in begun at `since` is still without its code.
    fn unfinished(&self, key: &(Vec<u8>, String), since: Instant) -> bool {
        self.lock().get(key) == Some(&since)
    }

    fn done(&self, key: &(Vec<u8>, String)) {
        self.lock().remove(key);
    }
}

/// The password of account `name`, judged like a sign-in: lock, delay, hash queue, and the failure
/// counted. `None` when it is wrong; the caller logs that. The caller has asked the rate limit of
/// the address.
///
/// 按登录的规则核对账号 `name` 的密码：锁定、延迟、散列排队，失败计数。错误时返回 `None`，日志由调用者
/// 写。来源地址的限速由调用者先查。
pub(super) async fn password_ok(
    st: &AdminState,
    name: &str,
    password: &str,
    ip: IpAddr,
) -> Result<Option<User>, Response> {
    let limits = &st.qrd.limits;
    if limits.login.locked(name, ip) {
        return Err(json_err(StatusCode::TOO_MANY_REQUESTS, "locked"));
    }
    if let Some(d) = limits.login.name_delay(name) {
        tokio::time::sleep(d).await;
    }
    let user = match account::authenticate(&st.qrd.db, &limits.hash, name, password).await {
        // Same rule as /api/login: a legacy pre-1.8 default password works from the
        // server itself only.
        Ok(Some(_)) if account::default_password_refused(password, ip) => {
            let shown = qrd::log_safe(name, 64);
            log::error!("admin console login for {shown} from {ip} refused: default password");
            None
        }
        Ok(u) => u,
        Err(account::AuthError::Busy) => return Err(rate_limited()),
        Err(account::AuthError::Db(e)) => return Err(db_error(&e)),
    };
    if user.is_none() {
        limits.login.note_failure(name, ip);
    }
    Ok(user)
}

/// The password part, shared with binding: rate limits, lock, password, admin. Refusals are
/// counted, logged and reported here.
///
/// 登录与绑定共用的密码核对：限速、锁定、密码、管理员身份。被拒时在这里计数、写日志、告警。
async fn checked_admin(st: &AdminState, body: &Value, ip: IpAddr) -> Result<User, Response> {
    let limits = &st.qrd.limits;
    if !limits.login.ip_allowed(ip) {
        log::warn!("admin console login: request rate exceeded from {ip}");
        return Err(rate_limited());
    }
    let name = body["username"].as_str().unwrap_or("").trim();
    let password = body["password"].as_str().unwrap_or("");
    if name.is_empty() || password.is_empty() {
        return Err(json_err(StatusCode::BAD_REQUEST, "empty"));
    }
    if account::name_too_long(name) {
        return Err(json_err(StatusCode::UNAUTHORIZED, "wrong_credentials"));
    }
    // The name as it goes into logs, alarms and pushes -- at most 64
    // characters, no control characters (no forged log lines).
    let shown = qrd::log_safe(name, 64);
    let Some(user) = password_ok(st, name, password, ip).await? else {
        log::warn!("admin console login failed: {shown} from {ip}");
        alarm_later(
            st,
            qrd::ALARM_ADMIN_LOGIN_FAIL,
            json!({"user": shown, "ip": ip.to_string(), "reason": "wrong_credentials"}),
            format!("【QRDesk】网页管理台登录失败：{shown}，来自 {ip}"),
            ip,
        );
        return Err(json_err(StatusCode::UNAUTHORIZED, "wrong_credentials"));
    };
    if !user.is_admin {
        log::warn!("admin console login refused: {shown} from {ip} is not an admin");
        alarm_later(
            st,
            qrd::ALARM_ADMIN_LOGIN_FAIL,
            json!({"user": shown, "ip": ip.to_string(), "reason": "not_admin"}),
            format!("【QRDesk】网页管理台登录被拒（非管理员）：{shown}，来自 {ip}"),
            ip,
        );
        return Err(json_err(StatusCode::FORBIDDEN, "not_admin"));
    }
    Ok(user)
}

/// The password was right and the sign-in still did not succeed: somebody may know the password.
/// Alarm 2003, limited like those of the browser entrance (per account and reason, and in all).
///
/// 密码正确但登录没有成功，可能有人知道了密码。记告警 2003，限流与网页入口的相同（按账号和原因，另
/// 有总数）。
fn alarm_second_step(st: &AdminState, user: &User, from: &str, ip: IpAddr, why: Refusal) {
    let limits = &st.qrd.limits;
    let shown = qrd::log_safe(&user.name, 64);
    let (reason, words) = why;
    let key = format!("{}|console login|{reason}", base64::encode(&user.guid));
    if !limits.web_alarm.allow(&key) || !limits.web_alarm_all.allow("") {
        return;
    }
    alarm_later(
        st,
        qrd::ALARM_ADMIN_LOGIN_FAIL,
        json!({"user": shown, "ip": from, "reason": reason}),
        format!("【QRDesk】网页管理台登录失败：{shown}，来自 {from}。{words}。如果不是你本人，请立即改密码"),
        ip,
    );
}

/// Counts, logs and reports a refusal that came after the right password, and returns the
/// answer. `bad_code` is what a wrong code was here. Refusals that judged no code are not
/// counted.
///
/// 处理密码正确之后的拒绝：计数、写日志、告警，并给出应答。没有核对过验证码的拒绝不计数。
fn refused(st: &AdminState, user: &User, ip: IpAddr, e: &TotpError, bad_code: Refusal) -> Response {
    let why = match e {
        TotpError::BadCode => Some((bad_code, true)),
        TotpError::BadBindCode => Some((web::WRONG_BIND_CODE, true)),
        TotpError::RecoveryOnly => Some((web::RECOVERY_ONLY, false)),
        TotpError::StartOver => Some((web::START_OVER, false)),
        TotpError::AlreadyOn => Some((
            (e.code(), "密码正确，但试图给已有验证器的账号再绑定一个"),
            false,
        )),
        TotpError::NotPending => Some((
            (e.code(), "密码正确，但试图确认一次并未开始的验证器绑定"),
            false,
        )),
        _ => None,
    };
    log::warn!(
        "admin console login: right password for {} from {ip}, refused ({})",
        qrd::log_safe(&user.name, 64),
        why.map_or(e.code(), |w| w.0 .0)
    );
    if let Some((why, guessed)) = why {
        if guessed {
            st.qrd.limits.login.note_failure(&user.name, ip);
        }
        alarm_second_step(st, user, &ip.to_string(), ip, why);
    }
    web::totp_refused(e)
}

/// The right password came without a code: reported if the code does not follow in time.
///
/// 密码正确但没带验证码；规定时间内没有补上就告警。
fn wait_for_code(st: &AdminState, user: &User, ip: IpAddr) {
    let now = Instant::now();
    let source = crate::ratelimit::ip_key(ip);
    let key = (user.guid.clone(), source);
    if !st.waiting.begin(&key, now) {
        return;
    }
    let (st, user) = (st.clone(), user.clone());
    tokio::spawn(async move {
        tokio::time::sleep(st.code_wait).await;
        if st.waiting.unfinished(&key, now) {
            log::warn!(
                "admin console login: right password for {} from {}, but no code followed",
                qrd::log_safe(&user.name, 64),
                key.1
            );
            let why = ("code_missing", "密码正确，但没有完成验证码这一步");
            alarm_second_step(&st, &user, &key.1, ip, why);
        }
    });
}

/// `POST /admin/api/login` `{username, password, code | recovery | temp}`: admin sign-in; sets the
/// session cookie. The right password without a code that is needed answers `totp_required`: no
/// session, and the failure counters stay as they are.
///
/// 与 `/api/login` 共用同一套限速和锁定；只有启用的管理员能登录。密码对而缺验证码时答
/// `totp_required`：不建会话，失败次数保持不变。
pub(super) async fn login(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match checked_admin(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &st.qrd.db;
    let shown = qrd::log_safe(&user.name, 64);
    let step = match totp::status(db, &user.guid).await {
        Ok(s) => s,
        Err(e) => return db_error(&e),
    };
    if step.must_rebind {
        log::warn!("admin console login: {shown} from {ip} must bind a new authenticator first");
        alarm_second_step(&st, &user, &ip.to_string(), ip, web::MUST_REBIND);
        return json_err(StatusCode::FORBIDDEN, web::MUST_REBIND.0);
    }
    if step.elsewhere {
        log::warn!("admin console login: {shown} from {ip} must bind an authenticator here first");
        let why = (
            "totp_bind_here",
            "密码正确，但该账号要先在这台备用服务器上绑定验证器",
        );
        alarm_second_step(&st, &user, &ip.to_string(), ip, why);
        return json_err(StatusCode::FORBIDDEN, "totp_bind_here");
    }
    if step.must_bind {
        log::warn!("admin console login: {shown} from {ip} must be given two-step verification by another admin first");
        alarm_second_step(&st, &user, &ip.to_string(), ip, web::MUST_BIND);
        return json_err(StatusCode::FORBIDDEN, web::MUST_BIND.0);
    }
    let (mut verified, mut method) = (None, "password");
    let token = account::generate_token();
    let origin = format!("web {ip}");
    // Known already where the code and the session are one transaction.
    // 验证码与会话在同一事务里处理时，这里已有结果。
    let mut stored = None;
    if step.on {
        let given = |k: &str| body[k].as_str().map(str::trim).filter(|s| !s.is_empty());
        let now = qrd::now_secs();
        let (checked, bad) = if let Some(code) = given("code") {
            method = "code";
            let check = totp::use_code(db, &user.guid, code, now);
            let guard = &st.qrd.limits.totp;
            let r = totp::limited(db, guard, &user.guid, check).await;
            (r, web::WRONG_CODE)
        } else if let Some(code) = given("recovery") {
            method = "recovery";
            let r = totp::use_recovery(db, &user.guid, code, now).await;
            (r, web::WRONG_RECOVERY)
        } else if let Some(code) = given("temp") {
            method = "temp";
            let session =
                database::NewSession::console(&token, &user, &origin, Some(step.created_at));
            let check = totp::use_temp(db, &user.guid, code, now, session);
            let guard = &st.qrd.limits.totp;
            let r = totp::limited(db, guard, &user.guid, check).await;
            (r.map(|s| stored = Some(s)), web::WRONG_TEMP)
        } else {
            log::info!(
                "admin console login: right password for {shown} from {ip}, waiting for the code"
            );
            wait_for_code(&st, &user, ip);
            return json_err(StatusCode::UNAUTHORIZED, "totp_required");
        };
        if let Err(e) = checked {
            return refused(&st, &user, ip, &e, bad);
        }
        verified = Some(step.created_at);
    }
    let stored = match stored {
        Some(s) => Ok(s),
        None => {
            db.insert_web_session(&token, &user, &origin, verified)
                .await
        }
    };
    match stored {
        Ok(true) => {}
        // Password, status, admin flag or two-step verification changed meanwhile.
        Ok(false) => return json_err(StatusCode::UNAUTHORIZED, "wrong_credentials"),
        Err(e) => return db_error(&e),
    }
    st.qrd.limits.login.clear(&user.name, ip);
    st.waiting
        .done(&(user.guid.clone(), crate::ratelimit::ip_key(ip)));
    log::info!("admin console login ok: {shown} from {ip} ({method})");
    alarm_later(
        &st,
        qrd::ALARM_ADMIN_LOGIN_OK,
        json!({"user": shown, "ip": ip.to_string(), "method": method}),
        format!(
            "【QRDesk】网页管理台登录：{shown}，来自 {ip}{}",
            web::with_what(method)
        ),
        ip,
    );
    let mut r = Json(
        json!({"ok": true, "name": user.name, "csrf": csrf_for(&token), "bind_by": step.bind_by}),
    )
    .into_response();
    if let Ok(v) = HeaderValue::from_str(&session_cookie(&token)) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

/// The QR code of `text`: the modules of a side, then all of them row by row, `1` = dark. The page
/// paints it, so it needs no image address and no script of others.
///
/// `text` 的二维码：每边的点数，再逐行列出各点，`1` 为深色。由网页自己画出，不需要图片地址，也不引
/// 入外部脚本。
pub(super) fn qr(text: &str) -> Option<Value> {
    let q = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).ok()?;
    let n = q.size();
    let dots: String = (0..n * n)
        .map(|i| if q.get_module(i % n, i / n) { '1' } else { '0' })
        .collect();
    Some(json!({"size": n, "dots": dots}))
}

/// `POST /admin/api/totp/bind` `{username, password, bind_code}`: a new secret for the
/// authenticator app, waiting for [`totp_confirm`]. Needs no session, for admins only.
///
/// 要密码加绑定码，返回待确认的新密钥。不需要先登录，只供管理员。
pub(super) async fn totp_bind(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match checked_admin(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let bind_code = body["bind_code"].as_str().unwrap_or("");
    let now = qrd::now_secs();
    match totp::begin_bind(&st.qrd.db, &user.guid, &user.name, bind_code, now).await {
        Ok(e) => Json(json!({"ok": true, "secret": e.secret, "qr": qr(&e.uri)})).into_response(),
        Err(e) => refused(&st, &user, ip, &e, web::WRONG_CODE),
    }
}

/// `POST /admin/api/totp/confirm` `{username, password, bind_code, code}`: turns two-step
/// verification on, ends the account's console and browser sessions, and returns the recovery
/// codes, this once. No session: the admin then signs in like any other time.
///
/// 开启两步验证，结束该账号的管理台和浏览器会话，并返回恢复码（只此一次）。不建会话，之后照常登录。
pub(super) async fn totp_confirm(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let user = match checked_admin(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let bind_code = body["bind_code"].as_str().unwrap_or("");
    let code = body["code"].as_str().unwrap_or("");
    let db = &st.qrd.db;
    let (guard, now) = (&st.qrd.limits.totp, qrd::now_secs());
    let record = OpRecord::own(&user.name, &ip.to_string(), "totp_setup");
    let done = match totp::confirm_limited(db, guard, &user, bind_code, code, record, now).await {
        Ok(d) => d,
        Err(e) => return refused(&st, &user, ip, &e, web::WRONG_CODE),
    };
    bound(&st, &user, ip, done.replaced, "console");
    Json(json!({"ok": true, "recovery": done.codes})).into_response()
}

/// An account bound an authenticator itself, with a bind code: logged, and told to the account and
/// the admins. The operation log has it already.
///
/// 账号本人用绑定码绑定了验证器：写日志，并通知本人和管理员。操作日志已经写过。
pub(super) fn bound(st: &AdminState, user: &User, ip: IpAddr, replaced: bool, at: &str) {
    let shown = qrd::log_safe(&user.name, 64);
    log::info!("two-step verification turned on: {shown} from {ip} ({at})");
    let from = ip.to_string();
    let told = web::alarm(
        &st.qrd,
        qrd::ALARM_TOTP_ON,
        user,
        json!({"user": shown, "ip": from}),
        if replaced {
            format!("【QRDesk】账号 {shown} 已更换两步验证的手机，来自 {ip}")
        } else {
            format!("【QRDesk】账号 {shown} 已绑定两步验证，来自 {ip}")
        },
        from.clone(),
    );
    st.writes.later(told);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_is_timed_once_per_account_and_source() {
        let w = Waiting::default();
        let t = Instant::now();
        let key = |g: u8, ip: &str| (vec![g], ip.to_owned());
        let a = key(1, "192.0.2.1");
        assert!(w.begin(&a, t));
        assert!(!w.begin(&a, t + Duration::from_secs(5)), "being timed");
        assert!(w.begin(&key(1, "192.0.2.2"), t) && w.begin(&key(2, "192.0.2.1"), t));
        assert!(w.unfinished(&a, t));
        // Reported once a day only.
        assert!(!w.begin(&a, t + Duration::from_secs(3600)));
        assert!(w.begin(&a, t + WAITING_KEPT));
        assert!(!w.unfinished(&a, t), "the first timer finds another one");
        w.done(&a);
        assert!(!w.unfinished(&a, t + WAITING_KEPT));
        for i in 0..WAITING_MAX {
            w.begin(&key(3, &i.to_string()), t + WAITING_KEPT);
        }
        assert_eq!(w.lock().len(), WAITING_MAX);
    }

    #[test]
    fn the_qr_code_is_square() {
        let v = qr("otpauth://totp/QRDesk:boss?secret=ABC").unwrap();
        let n = v["size"].as_u64().unwrap() as usize;
        let dots = v["dots"].as_str().unwrap();
        assert_eq!(dots.len(), n * n);
        // The corner marks: a dark 7 x 7 frame with a light ring inside.
        assert!(dots.starts_with("11111110") && dots[n..].starts_with("10000010"));
    }
}
