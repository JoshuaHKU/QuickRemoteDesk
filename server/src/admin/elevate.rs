//! Write levels and confirmation windows (doc 34 §7, phase 2).
//!
//! Every console write has a level:
//! * L1 -- everyday, reversible (stars, notes, bindings, alarms);
//! * L2 -- accounts, releases, network settings, backups;
//! * L3 -- hard to undo or locks people out (deleting accounts, admin
//!   rights, the whitelist, withdrawing a release, certificates).
//!
//! The admin's password opens two windows for the session: L1 writes need no
//! password for 10 minutes, L2 writes for 5. L3 always takes the password
//! and the target typed again (`confirm`). Windows live in memory, belong to
//! one session (keyed by the token hash), never extend the session and are
//! gone after a restart, a sign-out or when the session ends (a password
//! change, a disabled or demoted account all end it).
//!
//! 写操作分级与密码确认窗口：L1 日常可撤销，L2 影响账号、发布、网络和备份，
//! L3 难以挽回或会把人锁在外面。
//! 输入一次密码后，10 分钟内 L1、5 分钟内 L2 不用再输；L3 每次都要密码，并重新
//! 输入操作对象。窗口只在内存里、只属于当前会话，退出登录、会话失效或服务重启
//! 即关闭。

use super::*;
use std::time::Instant;

pub const L1_WINDOW: Duration = Duration::from_secs(600);
pub const L2_WINDOW: Duration = Duration::from_secs(300);

/// The level of a console write (unknown names count as L3).
pub fn level(act: &str) -> u8 {
    match act {
        "alarm_handle"
        | "device_pin"
        | "device_unpin"
        | "device_note"
        | "device_group"
        | "device_bind"
        | "device_unbind"
        | "device_channel"
        | "device_macs"
        | "device_update_push"
        | "user_enable"
        | "relay_test"
        | "ddns_test"
        | "cert_csr_discard"
        | "update_offer_ignore"
        | "update_check_now" => 1,
        "user_create"
        | "user_passwd"
        | "user_disable"
        | "token_revoke"
        | "release_upload"
        | "release_promote"
        | "release_reissue"
        | "backup_now"
        | "audit_purge"
        | "config_set"
        | "cert_csr_create"
        | "cert_upload"
        | "update_offer_accept"
        | "update_source_set"
        | "acme_renew_now" => 2,
        a if a.starts_with("relay_") || a.starts_with("idsrv_") || a.starts_with("ddns_") => 2,
        _ => 3,
    }
}

/// What an L3 write must carry in `confirm`: the name of what it acts on,
/// typed again, or for writes without one a short word (mirrored by
/// `confirmExpected` in app.js).
pub fn confirm_expected(act: &str, b: &Value) -> String {
    let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_owned();
    match act {
        "user_delete" | "user_admin" => s("name"),
        "device_delete" => s("id"),
        "allow_add" | "allow_remove" => s("cidr"),
        "release_withdraw" => format!(
            "{} {}",
            s("platform"),
            b["build"]
                .as_i64()
                .map(|n| n.to_string())
                .unwrap_or_default()
        ),
        // The name the pending certificate is for.
        "cert_publish" => {
            crate::certrenew::pending_name().unwrap_or_else(|| "cert_publish".to_owned())
        }
        // Nothing to name: a short word saying what happens.
        "cert_rollback" => "rollback".to_owned(),
        "service_restart" => "restart".to_owned(),
        "cert_pinned_rotate" => "rotate".to_owned(),
        "acme_set" => "ACME".to_owned(),
        "cluster_resync" => "resync".to_owned(),
        other => other.to_owned(),
    }
}

lazy_static::lazy_static! {
    /// token hash -> (L1 until, L2 until).
    static ref WINDOWS: std::sync::Mutex<HashMap<String, (Instant, Instant)>> = Default::default();
}

fn windows() -> std::sync::MutexGuard<'static, HashMap<String, (Instant, Instant)>> {
    WINDOWS.lock().unwrap_or_else(|e| e.into_inner())
}

fn session_key(headers: &HeaderMap) -> Option<String> {
    cookie_token(headers).map(|t| database::token_hash(&t))
}

/// Opens both windows for the session.
pub fn open(headers: &HeaderMap) {
    let Some(k) = session_key(headers) else {
        return;
    };
    let now = Instant::now();
    let mut w = windows();
    w.retain(|_, (a, b)| *a > now || *b > now);
    w.insert(k, (now + L1_WINDOW, now + L2_WINDOW));
}

/// Tests: forget every window.
#[cfg(test)]
pub fn clear_all() {
    windows().clear();
}

/// Closes the session's windows (sign-out).
pub fn close(headers: &HeaderMap) {
    if let Some(k) = session_key(headers) {
        windows().remove(&k);
    }
}

/// Seconds left in the session's L1 and L2 windows.
pub fn remaining(headers: &HeaderMap) -> (u64, u64) {
    let Some(k) = session_key(headers) else {
        return (0, 0);
    };
    let now = Instant::now();
    match windows().get(&k) {
        Some((a, b)) => (
            a.saturating_duration_since(now).as_secs(),
            b.saturating_duration_since(now).as_secs(),
        ),
        None => (0, 0),
    }
}

fn active(headers: &HeaderMap, level: u8) -> bool {
    let (a, b) = remaining(headers);
    match level {
        1 => a > 0,
        2 => b > 0,
        _ => false,
    }
}

/// `401 {"error":"elevate","level":n}`: the page asks for the password.
pub fn needed(level: u8) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "elevate", "level": level})),
    )
        .into_response()
}

/// Cross-site writes (doc 34 §7.3): a browser names the page's origin; it
/// must be this host. `Sec-Fetch-Site`, when sent, must be same-origin (or
/// none: typed by the user). Requests with neither (not a browser) still need
/// the session cookie and the CSRF header.
pub fn origin_ok(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !matches!(site, "same-origin" | "none") {
            return false;
        }
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or("");
    !host.is_empty() && authority.eq_ignore_ascii_case(host)
}

/// The admin's password, checked like a sign-in (same limits and lock-out;
/// a default password only from loopback).
///
/// 与登录同样计入限速和锁定，不能借“确认密码”绕过登录限制去猜密码。
async fn check_password(
    st: &AdminState,
    u: &User,
    ip: IpAddr,
    password: &str,
) -> Result<(), Response> {
    let limits = &st.qrd.limits;
    if !limits.login.ip_allowed(ip) {
        return Err(rate_limited());
    }
    if limits.login.locked(&u.name, ip) {
        return Err(json_err(StatusCode::TOO_MANY_REQUESTS, "locked"));
    }
    match account::authenticate(&st.qrd.db, &limits.hash, &u.name, password).await {
        Ok(Some(_)) if account::default_password_refused(password, ip) => {
            log::error!(
                "admin console: write by {} from {ip} refused: default password",
                u.name
            );
            Err(json_err(StatusCode::FORBIDDEN, "default_password"))
        }
        Ok(Some(_)) => {
            limits.login.clear(&u.name, ip);
            Ok(())
        }
        Ok(None) => {
            limits.login.note_failure(&u.name, ip);
            log::warn!(
                "admin console: wrong password on a write by {} from {ip}",
                u.name
            );
            Err(json_err(StatusCode::FORBIDDEN, "wrong_password"))
        }
        Err(account::AuthError::Busy) => Err(rate_limited()),
        Err(account::AuthError::Db(e)) => Err(db_error(&e)),
    }
}

/// Session, CSRF, origin and level check in front of a write. An empty
/// password passes inside an open window of the write's level; a correct one
/// passes at any level and (re)opens both windows.
///
/// 所有写操作前的统一检查。密码为空时，必须有该级别的窗口仍在有效期内；
/// 密码正确则放行，并重新打开两个窗口。
pub(super) async fn guard(
    st: &AdminState,
    headers: &HeaderMap,
    ip: IpAddr,
    password: &str,
    level: u8,
) -> Result<User, Response> {
    let u = admin(st, headers, ip).await?;
    if !csrf_ok(headers) {
        log::warn!("admin console: write from {ip} without a valid CSRF token");
        return Err(json_err(StatusCode::FORBIDDEN, "csrf"));
    }
    if !origin_ok(headers) {
        log::warn!("admin console: cross-site write from {ip} refused");
        return Err(json_err(StatusCode::FORBIDDEN, "origin"));
    }
    if password.is_empty() {
        if active(headers, level) {
            return Ok(u);
        }
        return Err(needed(level));
    }
    check_password(st, &u, ip, password).await?;
    open(headers);
    Ok(u)
}

/// `POST /admin/api/elevate {password}`: opens the windows without a write.
pub(super) async fn elevate(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let pw = body["password"].as_str().unwrap_or("");
    if pw.is_empty() {
        return json_err(StatusCode::FORBIDDEN, "password_required");
    }
    match guard(&st, &headers, ip, pw, 3).await {
        Ok(_) => {
            let (l1, l2) = remaining(&headers);
            Json(json!({"ok": true, "l1": l1, "l2": l2})).into_response()
        }
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(level("device_pin"), 1);
        assert_eq!(level("alarm_handle"), 1);
        assert_eq!(level("user_create"), 2);
        assert_eq!(level("relay_add"), 2);
        assert_eq!(level("ddns_save"), 2);
        assert_eq!(level("relay_test"), 1);
        assert_eq!(level("user_delete"), 3);
        assert_eq!(level("allow_add"), 3);
        assert_eq!(level("release_withdraw"), 3);
        assert_eq!(level("anything_new"), 3);
    }

    #[test]
    fn confirm_names() {
        assert_eq!(
            confirm_expected("user_delete", &json!({"name": " bob "})),
            "bob"
        );
        assert_eq!(
            confirm_expected(
                "release_withdraw",
                &json!({"platform": "windows-x86_64", "build": 50})
            ),
            "windows-x86_64 50"
        );
        assert_eq!(confirm_expected("cluster_resync", &json!({})), "resync");
        assert_eq!(confirm_expected("service_restart", &json!({})), "restart");
        assert_eq!(confirm_expected("cert_rollback", &json!({})), "rollback");
        assert_eq!(confirm_expected("some_new_l3", &json!({})), "some_new_l3");
    }

    #[test]
    fn origins() {
        let mut h = HeaderMap::new();
        h.insert(
            header::HOST,
            HeaderValue::from_static("rd.example.com:41120"),
        );
        assert!(origin_ok(&h), "no Origin: not a browser");
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://rd.example.com:41120"),
        );
        assert!(origin_ok(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example:41120"),
        );
        assert!(!origin_ok(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://rd.example.com:41120"),
        );
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!origin_ok(&h));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(origin_ok(&h));
    }
}
