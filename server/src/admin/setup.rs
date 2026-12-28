//! The page a setup link leads to (doc 83 §7): `/account/setup#<bind code>`, where the account
//! holder binds an authenticator. At the console's address, behind the same switch and the same
//! allow list, and independent of the browser entrance.
//!
//! * The code stands behind the `#`, so the browser does not send it with the address; the page
//!   sends it in the body of its requests. It is in no log line.
//! * The code alone shows the account's name and the time left, nothing more. The secret takes the
//!   account's password too, checked and counted like a sign-in.
//! * No session is made: the user signs in afterwards like any other time.
//!
//! 绑定链接打开的页面（设计 83 §7）：`/account/setup#<绑定码>`，账号本人在这里绑定验证器。它与管理台同
//! 一地址，受同一开关和来源名单约束，不依赖浏览器控制的入口。
//!
//! * 绑定码在 `#` 后面，浏览器不会随地址发出；页面在请求正文里发送。日志里没有它。
//! * 只凭绑定码只能看到账号名和剩余时间。要拿到密钥还得有该账号的密码，核对和计数与登录相同。
//! * 不建会话，之后照常登录。

use super::*;
use crate::database::OpRecord;
use crate::totp::{self, TotpError};
use crate::web::{self, Refusal};

const HTML: &str = include_str!("../admin_web/setup.html");

pub(super) fn routes() -> Router {
    Router::new()
        .route(
            "/account/setup",
            get(|| async { asset("text/html; charset=utf-8", HTML) }),
        )
        .route("/account/api/setup/look", post(look))
        .route("/account/api/setup/begin", post(begin))
        .route("/account/api/setup/confirm", post(confirm))
}

fn dead_code() -> Response {
    json_err(StatusCode::UNAUTHORIZED, TotpError::BadBindCode.code())
}

/// The account the bind code of the request belongs to, and until when it is valid. Unknown codes
/// count against the address like unknown sessions.
///
/// 请求里的绑定码所属的账号和有效期。无效的码与无效会话一样按来源地址计数。
async fn owner(st: &AdminState, body: &Value, ip: IpAddr) -> Result<(User, i64), Response> {
    let limits = &st.qrd.limits;
    let ip_key = crate::ratelimit::ip_key(ip);
    if !limits.login.ip_allowed(ip) || !limits.bearer_fail.has_budget(&ip_key) {
        return Err(rate_limited());
    }
    if crate::templimit::refuse_source(ip, "authenticator setup") {
        return Err(json_err(StatusCode::FORBIDDEN, "not_allowed"));
    }
    let db = &st.qrd.db;
    let code = body["bind_code"].as_str().unwrap_or("");
    let found = totp::owner_of_code(db, code, qrd::now_secs())
        .await
        .map_err(|e| web::totp_refused(&e))?;
    if let Some((guid, end)) = found {
        let all = db.list_users().await.map_err(|e| db_error(&e))?;
        if let Some(u) = all.into_iter().find(|u| u.guid == guid && u.status == 1) {
            return Ok((u, end));
        }
    }
    limits.bearer_fail.allow(&ip_key);
    log::warn!("authenticator setup: no live bind code from {ip}");
    Err(dead_code())
}

/// [`owner`], once the account's password was right too.
async fn signed(st: &AdminState, body: &Value, ip: IpAddr) -> Result<User, Response> {
    let (u, _) = owner(st, body, ip).await?;
    let password = body["password"].as_str().unwrap_or("");
    match login::password_ok(st, &u.name, password, ip).await? {
        Some(u) => Ok(u),
        None => {
            log::warn!(
                "authenticator setup: wrong password for {} from {ip}",
                qrd::log_safe(&u.name, 64)
            );
            Err(json_err(StatusCode::FORBIDDEN, "wrong_password"))
        }
    }
}

/// Counts, logs and reports a refusal that came after the right password.
///
/// 处理密码正确之后的拒绝：计数、写日志、记告警。
fn refused(st: &AdminState, u: &User, ip: IpAddr, e: &TotpError) -> Response {
    let why: Option<(Refusal, bool)> = match e {
        TotpError::BadCode => Some((web::WRONG_CODE, true)),
        TotpError::BadBindCode => Some((web::WRONG_BIND_CODE, true)),
        TotpError::StartOver => Some((web::START_OVER, false)),
        _ => None,
    };
    log::warn!(
        "authenticator setup: refused for {} from {ip} ({})",
        qrd::log_safe(&u.name, 64),
        e.code()
    );
    if let Some((why, guessed)) = why {
        if guessed {
            st.qrd.limits.login.note_failure(&u.name, ip);
        }
        web::second_step_failed(&st.qrd, u, ip, "setup", why);
    }
    web::totp_refused(e)
}

/// `POST /account/api/setup/look` `{bind_code}`: whose link it is and how long it is valid.
async fn look(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    match owner(&st, &body, ip).await {
        Ok((u, end)) => {
            Json(json!({"ok": true, "name": u.name, "left_secs": end - qrd::now_secs()}))
                .into_response()
        }
        Err(r) => r,
    }
}

/// `POST /account/api/setup/begin` `{bind_code, password}`: a new secret, waiting for
/// [`confirm`]. The old phone, if there is one, still works.
///
/// 返回待确认的新密钥；若有旧手机，它仍然有效。
async fn begin(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let u = match signed(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let code = body["bind_code"].as_str().unwrap_or("");
    match totp::begin_bind(&st.qrd.db, &u.guid, &u.name, code, qrd::now_secs()).await {
        Ok(e) => {
            let mut v = super::totp::shown(&e);
            // For the button that opens the authenticator on this phone.
            // 供“在这台手机的验证器里打开”按钮使用。
            v["uri"] = json!(e.uri);
            Json(v).into_response()
        }
        Err(e) => refused(&st, &u, ip, &e),
    }
}

/// `POST /account/api/setup/confirm` `{bind_code, password, code}`: turns two-step verification
/// on, uses the link up, and returns the recovery codes, this once.
///
/// 开启两步验证，链接随即作废，返回恢复码（只此一次）。
async fn confirm(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let u = match signed(&st, &body, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let given = |k: &str| body[k].as_str().unwrap_or("");
    let (db, guard, now) = (&st.qrd.db, &st.qrd.limits.totp, qrd::now_secs());
    let (link, code) = (given("bind_code"), given("code"));
    let record = OpRecord::own(&u.name, &ip.to_string(), "totp_setup");
    match totp::confirm_limited(db, guard, &u, link, code, record, now).await {
        Ok(done) => {
            login::bound(&st, &u, ip, done.replaced, "setup page");
            Json(json!({"ok": true, "recovery": done.codes})).into_response()
        }
        Err(e) => refused(&st, &u, ip, &e),
    }
}
