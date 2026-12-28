//! Two-step verification of accounts on the console (doc 83, first part): turning it on by
//! scanning or by a link, replacing the phone, turning it off, new recovery codes, unlocking; and
//! sign-in codes for somebody without the phone (doc 86a).
//!
//! What the operator has to prove, whatever the page shows ([`proven`]):
//! * they must have two-step verification themselves; an admin's password alone changes nothing;
//! * an ordinary account: a code of theirs. It then holds for [`elevate::CODE_WINDOW`], for this
//!   session only;
//! * an admin, or an account that was one within 24 hours: their password and a new code, always;
//! * their own account: the password, and a code or a recovery code, always;
//! * turning it off: password, code, and the account's name typed again, always;
//! * who has to have it ([`policy`]): password and a code, always.
//!
//! What cannot change in between is asked again inside the writing transaction (`crate::totp`).
//! Secrets and codes are in the answer only, once: not in the operation log, the alarms, the
//! notifications or the log.
//!
//! 在管理台上管理账号的两步验证（设计 83 第一批）：扫码或发链接开启、更换手机、关闭、换一批恢复码、解除
//! 锁定；以及给手机不在身边的人签发临时登录码（设计 86a）。
//!
//! 无论网页怎样显示，操作者都要证明（[`proven`]）：
//! * 自己必须开了两步验证；只有管理员密码什么都改不了；
//! * 改普通账号：给出自己的验证码，之后 [`elevate::CODE_WINDOW`] 内不用再给，只限本次登录的会话；
//! * 改管理员，或 24 小时内曾是管理员的账号：每次都要自己的密码和新的验证码；
//! * 改自己：每次都要密码，加验证码或恢复码；
//! * 关闭：每次都要密码、验证码，并再输入一次账号名；
//! * 设置哪些账号必须开启（[`policy`]）：每次都要密码和验证码。
//!
//! 其间不能变的条件，在写入的事务里再查一次（`crate::totp`）。密钥和各种码只在应答里出现一次，不进操作
//! 日志、告警、通知和日志。

use super::*;
use crate::database::OpRecord;
use crate::totp::{self, Card, Change, Target, TotpError, Yield};
use crate::totp_policy::{self, Policy, Scope};

/// The writes of this module.
pub(super) fn is_ours(act: &str) -> bool {
    act.starts_with("user_totp_")
}

/// A change that was made.
pub(super) struct Done {
    /// For the operation log and the alarm. Never a secret or a code.
    pub target: String,
    /// For the answer: here the secret or the codes are, this once.
    pub extra: Value,
    /// Nothing changed yet: recorded, not pushed to the admins.
    pub quiet: bool,
}

/// The HTTP answer to a refused change. 401 only where the session is over: the page goes to the
/// sign-in.
pub(super) fn refusal(e: TotpError) -> Response {
    let status = match &e {
        TotpError::Db(e) => return db_error(e),
        TotpError::SignedOut => StatusCode::UNAUTHORIZED,
        TotpError::BadCode
        | TotpError::BadBindCode
        | TotpError::RecoveryOnly
        | TotpError::StartOver
        | TotpError::NoOwn
        | TotpError::CodeNeeded => StatusCode::FORBIDDEN,
        TotpError::NoAccount => StatusCode::NOT_FOUND,
        TotpError::NotOn | TotpError::AlreadyOn | TotpError::NotPending | TotpError::Changed => {
            StatusCode::CONFLICT
        }
        TotpError::Unreadable => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_err(status, e.code())
}

/// The operator of this request.
pub(super) fn operator(by: &User, headers: &HeaderMap) -> Operator {
    Operator {
        guid: by.guid.clone(),
        name: by.name.clone(),
        session: cookie_token(headers)
            .map(|t| database::token_hash(&t))
            .unwrap_or_default(),
    }
}

/// What the operation log gets about a change of `target`.
fn record(op: &Operator, ip: IpAddr, act: &str, target: &str) -> OpRecord {
    OpRecord {
        by: op.name.clone(),
        from: ip.to_string(),
        session8: ops::session8(&op.session),
        action: act.to_owned(),
        level: elevate::level(act),
        target: target.to_owned(),
        result: "ok".to_owned(),
    }
}

/// Checks what the operator proves for a change of `t` (see the module text). `always` is for
/// changes no earlier code covers. The code is looked at last: a request that is refused for
/// another reason does not use it up.
///
/// 核对操作者为修改 `t` 给出的证明（见模块说明）。`always` 用于不能沿用之前验证码的修改。验证码最后才
/// 核对：因别的原因被拒的请求不会把它用掉。
async fn proven(
    st: &AdminState,
    by: &User,
    t: &Target,
    always: bool,
    b: &Value,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<(), Response> {
    let db = &st.qrd.db;
    let own = totp::status(db, &by.guid).await.map_err(|e| db_error(&e))?;
    if !own.on {
        return Err(refusal(TotpError::NoOwn));
    }
    let itself = by.guid == t.guid;
    let always = always || t.strict || itself;
    // `elevate::guard` has checked the password if there is one.
    // 有密码时，`elevate::guard` 已经核对过。
    if always && b["password"].as_str().unwrap_or("").is_empty() {
        return Err(elevate::needed(3));
    }
    let given = |k: &str| b[k].as_str().map(str::trim).filter(|s| !s.is_empty());
    let Some(code) = given("totp_code") else {
        if itself {
            if let Some(code) = given("recovery") {
                return own_recovery(st, by, code, ip).await;
            }
        }
        if !always && elevate::coded(headers, own.created_at) > 0 {
            return Ok(());
        }
        return Err(json_err(StatusCode::FORBIDDEN, "totp_code_required"));
    };
    // Turned off since it was looked up: what was given proves nothing.
    // 查过之后被关闭：给出的码不再证明什么。
    if !issuer_code(st, by, ip, code).await? {
        return Err(refusal(TotpError::NoOwn));
    }
    if !always {
        elevate::open_coded(headers, own.created_at);
    }
    Ok(())
}

/// The admin's change of their own password: the password they have, every time, and with
/// two-step verification a code or a recovery code as well. The password window does not do:
/// whoever finds the browser unlocked would choose a password, sign in to the client with it as
/// that admin, and shut the admin out of the console.
///
/// 管理员改自己的密码：每次都要现在的密码，开了两步验证的还要验证码或恢复码。不认密码窗口：否则遇到没锁
/// 屏的浏览器，任何人都能换上自己选的密码，用它登录客户端冒充该管理员，还把本人挡在管理台外。
pub(super) async fn own_write(
    st: &AdminState,
    by: &User,
    op: &Operator,
    b: &Value,
    ip: IpAddr,
) -> Result<Write, Response> {
    let given = |k: &str| b[k].as_str().map(str::trim).unwrap_or("");
    // `elevate::guard` has checked the password if there is one.
    // 有密码时，`elevate::guard` 已经核对过。
    if b["password"].as_str().unwrap_or("").is_empty() {
        return Err(elevate::needed(3));
    }
    let coded = match (given("totp_code"), given("recovery")) {
        ("", r) if !r.is_empty() => {
            own_recovery(st, by, r, ip).await?;
            true
        }
        (code, _) => issuer_code(st, by, ip, code).await?,
    };
    Ok(Write {
        op: op.clone(),
        coded,
    })
}

/// A recovery code of one's own, for changes of one's own account.
async fn own_recovery(st: &AdminState, by: &User, code: &str, ip: IpAddr) -> Result<(), Response> {
    match totp::use_recovery(&st.qrd.db, &by.guid, code, qrd::now_secs()).await {
        Ok(()) => Ok(()),
        Err(TotpError::BadCode) => {
            log::warn!(
                "admin console: recovery code refused for {} from {ip}",
                qrd::log_safe(&by.name, 64)
            );
            let why = ("wrong_recovery", "恢复码错误");
            crate::web::second_step_failed(&st.qrd, by, ip, "console", why);
            Err(json_err(StatusCode::FORBIDDEN, "wrong_recovery"))
        }
        Err(e) => Err(refusal(e)),
    }
}

/// The new secret as the page gets it.
pub(super) fn shown(e: &totp::Enrolment) -> Value {
    json!({"secret": e.secret, "qr": login::qr(&e.uri), "now": qrd::now_secs()})
}

/// One change, already past session, CSRF, origin and level.
///
/// 一次修改；会话、CSRF、来源和级别已经检查过。
pub(super) async fn apply(
    st: &AdminState,
    act: &str,
    b: &Value,
    by: &User,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<Done, Response> {
    // Secrets are not mirrored, and what is here is the primary's to change.
    // 密钥不同步到备用服务器；账号的事由主服务器管。
    if crate::cluster::is_backup() {
        return Err(json_err(StatusCode::CONFLICT, "backup_readonly"));
    }
    if act == "user_totp_policy" {
        return policy(st, b, by, headers, ip).await;
    }
    let (db, now) = (&st.qrd.db, qrd::now_secs());
    let u = target_user(st, b["name"].as_str().unwrap_or("").trim()).await?;
    let t = Target {
        guid: u.guid.clone(),
        name: u.name.clone(),
        strict: totp::is_strict(db, &u.guid, now).await.map_err(refusal)?,
    };
    let op = operator(by, headers);
    let lost = b["lost"].as_bool().unwrap_or(false);
    let what = match act {
        "user_totp_confirm" => return confirm(st, &op, &u, &t, b, ip).await,
        "user_totp_unlock" => return unlock(st, by, &u, &t, b, headers, ip).await,
        "user_totp_begin" => Change::Scan { lost },
        "user_totp_link" => Change::Link { lost },
        "user_totp_cancel" => Change::Cancel,
        "user_totp_off" => Change::Off,
        "user_totp_recovery" => Change::Recovery,
        "user_totp_temp" => Change::Temp,
        "user_totp_temp_cancel" => Change::TempCancel,
        _ => return Err(json_err(StatusCode::BAD_REQUEST, "unknown_action")),
    };
    // One's own old phone goes when the new one is confirmed. Dropping it before that would only
    // lock oneself out; and a link or a sign-in code is for somebody else.
    // 自己的旧手机在新手机确认时失效；提前作废只会把自己锁在外面。链接和临时登录码则是发给别人用的。
    if u.guid == by.guid && (lost || matches!(what, Change::Link { .. } | Change::Temp)) {
        return Err(json_err(StatusCode::CONFLICT, "self"));
    }
    proven(st, by, &t, what == Change::Off, b, headers, ip).await?;
    let (note, target) = match what {
        Change::Scan { lost: false } => (None, u.name.clone()),
        Change::Scan { .. } => (Some("lost"), format!("{} (old phone revoked)", u.name)),
        Change::Link { lost: true } => (Some("lost"), format!("{} (old phone revoked)", u.name)),
        Change::Link { .. } => (None, u.name.clone()),
        Change::Cancel => (Some("cancelled"), u.name.clone()),
        Change::Off => (Some("off"), u.name.clone()),
        Change::Recovery => (Some("recovery"), u.name.clone()),
        Change::Temp => (Some("temp"), u.name.clone()),
        Change::TempCancel => (Some("temp_cancelled"), u.name.clone()),
    };
    let record = record(&op, ip, act, &target);
    let out = totp::change(db, &op, &t, what, &record, now)
        .await
        .map_err(refusal)?;
    if let Some(what) = note {
        tell(st, &u, &by.name, ip, what);
    }
    let extra = match out {
        // The last one who had it: the page says what follows from that.
        // 最后一位已开启的管理员：由网页说明后果。
        Yield::Nothing if what == Change::Off => {
            json!({"rests": totp::rules_rest(db).await.unwrap_or(false)})
        }
        Yield::Nothing => json!({}),
        Yield::Secret(e) => json!({ "enrol": shown(&e) }),
        Yield::BindCode(code) => {
            let (qrd, u, by) = (st.qrd.clone(), u.clone(), by.name.clone());
            st.writes.later(async move {
                let n = qrd::note_bind_code(&qrd.db, &u, &by, &ip.to_string(), false).await;
                qrd::push(&qrd, n).await;
            });
            json!({"bind_code": code, "valid_hours": totp::BIND_TTL_SECS / 3600})
        }
        Yield::Recovery(codes) => json!({ "recovery": codes }),
        Yield::TempCode(code) => {
            // Ten wrong codes would keep this one out too, and what it took to issue it is what it
            // takes to unlock.
            // 输错十次后，这个码也会被拒绝；而签发它所需的证明与解除锁定相同。
            let s = totp::status(db, &u.guid).await.map_err(|e| db_error(&e))?;
            let key = totp::limit_key(&u.guid, s.created_at);
            st.qrd.limits.totp.forget(&key);
            json!({"temp_code": code, "valid_minutes": totp::TEMP_TTL_SECS / 60})
        }
    };
    Ok(Done {
        target,
        extra,
        quiet: what == Change::Scan { lost: false },
    })
}

/// `user_totp_policy` `{scope, days, names, password, totp_code}`: who has to have two-step
/// verification, and from when on (doc 86a). Always takes the password and a 6-digit code of one's
/// own: no recovery code and no earlier code does. All admins are told, like of every write. The
/// answer names the accounts that have none yet.
///
/// `user_totp_policy`：哪些账号必须开启两步验证，从何时起（设计 86a）。每次都要密码和自己的 6 位数字，恢
/// 复码和之前给过的验证码都不行。与其他写操作一样通知所有管理员。应答里列出还没有开启的账号。
async fn policy(
    st: &AdminState,
    b: &Value,
    by: &User,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<Done, Response> {
    let bad = || json_err(StatusCode::BAD_REQUEST, "bad_value");
    let scope = Scope::from_name(b["scope"].as_str().unwrap_or("")).ok_or_else(bad)?;
    let days = b["days"].as_i64().unwrap_or(-1);
    let names: Vec<String> = b["names"]
        .as_array()
        .map(|a| a.iter().filter_map(|n| n.as_str().map(str::to_owned)))
        .map(Iterator::collect)
        .unwrap_or_default();
    if scope != Scope::Off && !totp_policy::GRACE_DAYS.contains(&days)
        || scope == Scope::Some && (names.is_empty() || names.len() > 500)
    {
        return Err(bad());
    }
    if b["password"].as_str().unwrap_or("").is_empty() {
        return Err(elevate::needed(3));
    }
    let code = b["totp_code"].as_str().unwrap_or("").trim();
    if !issuer_code(st, by, ip, code).await? {
        return Err(refusal(TotpError::NoOwn));
    }
    let target = policy_wanted(b);
    let op = operator(by, headers);
    let record = record(&op, ip, "user_totp_policy", &target);
    let now = qrd::now_secs();
    let without = totp_policy::set(&st.qrd.db, &op, scope, days, &names, &record, now)
        .await
        .map_err(refusal)?;
    Ok(Done {
        target,
        extra: json!({ "without": without }),
        quiet: false,
    })
}

/// What a `user_totp_policy` asks for, for the operation log; also when it was refused, so nothing
/// in it has been checked. The password and the code are not part of it. Never longer than the 500
/// characters the log keeps, so that the number of names and the days at the end are not lost.
///
/// `user_totp_policy` 想改成什么，供操作日志使用。被拒绝时也要写，所以这里的内容都没有核对过。不含密码和
/// 验证码。总长不超过日志保留的 500 个字符，所以末尾的总人数和天数不会丢。
pub(super) fn policy_wanted(b: &Value) -> String {
    let scope = b["scope"].as_str().unwrap_or("");
    let mut s = if scope == Scope::Some.name() {
        let names = b["names"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let names: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
        format!("{scope}: {}", names_in_short(&names, 450 - scope.len() - 2))
    } else {
        qrd::log_safe(scope, 450)
    };
    if scope != Scope::Off.name() {
        s = format!("{s} ({} days)", b["days"].as_i64().unwrap_or(-1));
    }
    s
}

/// The names with commas between them. If that takes more than `max` characters, as many whole
/// names as fit, and how many there are in all.
fn names_in_short(names: &[&str], max: usize) -> String {
    let (mut s, mut len) = (String::new(), 0);
    for (i, name) in names.iter().enumerate() {
        let name = qrd::log_safe(name, 64);
        let sep = if i == 0 { "" } else { ", " };
        len += sep.len() + name.chars().count();
        if len > max {
            // Audit B3: not even the first name fit: no ", " before the ellipsis.
            // 审计 B3：连第一个名字都放不下时，省略号前不应再有 ", "。
            return if s.is_empty() {
                format!("…, {} in all", names.len())
            } else {
                format!("{s}, …, {} in all", names.len())
            };
        }
        s = s + sep + &name;
    }
    s
}

/// The policy as the page gets it.
///
/// `rests`: nobody could turn it on for others, so neither it nor the rule for new admins is in force.
pub(super) fn policy_view(p: &Policy, rests: bool) -> Value {
    json!({
        "rests": rests,
        "scope": p.scope.name(),
        "days": p.days,
        "due": p.due,
        "by": p.by,
        "at": p.at,
        "names": p.names,
    })
}

/// Tells the account what was changed; the admins hear of every console write anyway.
///
/// 把修改通知账号本人；管理员本来就会收到管台台每次写操作的通知。
fn tell(st: &AdminState, u: &User, by: &str, ip: IpAddr, what: &'static str) {
    let (qrd, u, by) = (st.qrd.clone(), u.clone(), by.to_owned());
    st.writes.later(async move {
        let n = qrd::note_totp_change(&qrd.db, &u, &by, &ip.to_string(), what, false).await;
        qrd::push(&qrd, n).await;
    });
}

/// The first code of the new phone. Only the session that began can confirm, and to begin it
/// had to prove itself; the transaction checks that it still may.
///
/// 新手机的第一个验证码。只有开始绑定的那个会话能确认，而开始时它已证明过；事务里再查它现在是否仍有
/// 资格。
async fn confirm(
    st: &AdminState,
    op: &Operator,
    u: &User,
    t: &Target,
    b: &Value,
    ip: IpAddr,
) -> Result<Done, Response> {
    let (db, guard) = (&st.qrd.db, &st.qrd.limits.totp);
    let code = b["code"].as_str().unwrap_or("");
    let record = record(op, ip, "user_totp_confirm", &u.name);
    let done = totp::confirm_console(db, guard, op, t, code, &record, qrd::now_secs())
        .await
        .map_err(refusal)?;
    tell(
        st,
        u,
        &op.name,
        ip,
        if done.replaced { "replaced" } else { "on" },
    );
    Ok(Done {
        target: u.name.clone(),
        extra: json!({ "recovery": done.codes }),
        quiet: false,
    })
}

/// Forgets the wrong codes of the account's authenticator, so that its codes are looked at again.
///
/// 清除该账号验证器的错误计数，它的验证码重新可用。
async fn unlock(
    st: &AdminState,
    by: &User,
    u: &User,
    t: &Target,
    b: &Value,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<Done, Response> {
    proven(st, by, t, false, b, headers, ip).await?;
    let s = totp::status(&st.qrd.db, &u.guid)
        .await
        .map_err(|e| db_error(&e))?;
    if !s.on {
        return Err(refusal(TotpError::NotOn));
    }
    let op = operator(by, headers);
    let record = record(&op, ip, "user_totp_unlock", &u.name);
    totp::may_record(&st.qrd.db, &op, t, &record, qrd::now_secs())
        .await
        .map_err(refusal)?;
    let guard = &st.qrd.limits.totp;
    guard.forget(&totp::limit_key(&u.guid, s.created_at));
    tell(st, u, &by.name, ip, "unlocked");
    Ok(Done {
        target: u.name.clone(),
        extra: json!({}),
        quiet: false,
    })
}

/// `user_admin`: makes the account an admin or an ordinary one. Making one takes the operator's
/// code, if they have two-step verification. When the transaction did turn the account into an
/// admin and that code was checked, the binding begins right away if the account has no
/// authenticator: the password, the code and the name typed again were for both. In every other
/// case, an account that was an admin already above all, there is no secret in the answer; that
/// takes `user_totp_begin` with a code of its own.
///
/// `user_admin`：设为管理员或取消。设为管理员时，操作者若开了两步验证，要给验证码。只有事务里确实把账
/// 号由普通变为管理员、并且核对过这个验证码，账号又没有验证器时，才接着开始绑定：刚才的密码、验证码和重
/// 输的账号名对两步都有效。其他情况（尤其是账号本来就是管理员）应答里没有密钥；那要用 `user_totp_begin`，
/// 另给验证码。
pub(super) async fn set_admin(
    st: &AdminState,
    b: &Value,
    by: &User,
    op: &Operator,
    ip: IpAddr,
) -> Result<Done, Response> {
    if crate::cluster::is_backup() {
        return Err(json_err(StatusCode::CONFLICT, "backup_readonly"));
    }
    let on = b["on"].as_bool().unwrap_or(false);
    let u = target_user(st, b["name"].as_str().unwrap_or("").trim()).await?;
    if u.guid == by.guid && !on {
        return Err(json_err(StatusCode::CONFLICT, "self"));
    }
    let code = b["totp_code"].as_str().unwrap_or("").trim();
    let w = Write {
        op: op.clone(),
        coded: on && !u.is_admin && issuer_code(st, by, ip, code).await?,
    };
    let db = &st.qrd.db;
    let mut target = format!("{} admin={}", u.name, if on { "on" } else { "off" });
    let record = record(op, ip, "user_admin", &target);
    let flag = db
        .set_user_admin_console(&u.guid, on, &w, &record)
        .await
        .map_err(|e| ops::last_admin_or_db(&e))?
        .map_err(refusal)?;
    let mut extra = json!({});
    if on && flag.changed && w.coded {
        match bind_new_admin(st, op, &u, ip).await {
            Ok(Some(enrol)) => extra["enrol"] = enrol,
            Ok(None) => {}
            // The account is an admin all the same; its page offers the binding again.
            // 账号已经是管理员；它的页面上可以再开始绑定。
            Err(e) => {
                log::error!("admin console: two-step setup of the new admin did not begin: {e}")
            }
        }
    }
    if on && flag.cleared {
        extra["totp_cleared"] = json!(true);
    }
    if flag.cleared {
        target.push_str(database::TOTP_CLEARED);
    }
    Ok(Done {
        target,
        extra,
        quiet: false,
    })
}

async fn bind_new_admin(
    st: &AdminState,
    op: &Operator,
    u: &User,
    ip: IpAddr,
) -> Result<Option<Value>, TotpError> {
    let db = &st.qrd.db;
    if totp::status(db, &u.guid).await?.on {
        return Ok(None);
    }
    let t = Target {
        guid: u.guid.clone(),
        name: u.name.clone(),
        strict: true,
    };
    let what = Change::Scan { lost: false };
    let record = record(op, ip, "user_totp_begin", &u.name);
    match totp::change(db, op, &t, what, &record, qrd::now_secs()).await? {
        Yield::Secret(e) => Ok(Some(shown(&e))),
        _ => Ok(None),
    }
}

/// What the page shows of an account's two-step verification.
pub(super) fn view(st: &AdminState, guid: &[u8], c: &Card, now: i64) -> Value {
    let locked = if c.on {
        let key = totp::limit_key(guid, c.created_at);
        st.qrd.limits.totp.locked(&key).map(|d| d.as_secs())
    } else {
        None
    };
    let state = if c.must_rebind {
        "rebind"
    } else if c.elsewhere {
        "elsewhere"
    } else if locked.is_some() {
        "locked"
    } else if c.on {
        "on"
    } else if c.link.is_some() {
        "waiting"
    } else if c.must_bind {
        "needs"
    } else {
        "off"
    };
    let waits = |x: &Option<(String, i64, i64)>| {
        x.as_ref()
            .map(|(by, at, end)| json!({"by": by, "at": at, "left_secs": end - now}))
    };
    json!({
        "state": state,
        "on": c.on,
        "by_admin": c.by_admin,
        // Without it the account cannot sign in: so for turning it off, too.
        "required": c.required,
        "last": c.last,
        "must_bind": c.must_bind,
        "bind_by": c.bind_by,
        "enabled_by": c.enabled_by,
        "enabled_at": c.enabled_at.filter(|_| c.on).map(|ms| ms / 1000),
        "recovery_left": c.recovery_left,
        "last_used": c.last_used,
        "locked_secs": locked,
        "link": waits(&c.link),
        "temp": waits(&c.temp),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The end of the longest record there can be is not cut off by the 500 characters of the log.
    #[test]
    fn the_longest_policy_fits_the_log() {
        for (names, all) in [
            (vec!["人".repeat(80); 5000], 5000),
            (vec!["x".into(); 9999], 9999),
        ] {
            let b = json!({"scope": "some", "days": i64::MIN, "names": names});
            let s = policy_wanted(&b);
            assert!(s.chars().count() <= 500, "{}", s.chars().count());
            let end = format!(", …, {all} in all ({} days)", i64::MIN);
            assert!(s.ends_with(&end), "{s}");
        }
    }

    /// Up to the last character that fits, nothing is left out.
    #[test]
    fn names_are_cut_between_two_names_only() {
        assert_eq!(names_in_short(&["ab", "cd", "ef"], 10), "ab, cd, ef");
        assert_eq!(
            names_in_short(&["ab", "cd", "ef"], 9),
            "ab, cd, …, 3 in all"
        );
        assert_eq!(names_in_short(&[], 9), "");
        // Audit B3: the first name alone over the limit: no ", " before the ellipsis, and the
        // count is still said.
        // 审计 B3：第一个名字就超限时：省略号前没有 ", "，总数仍然说清。
        assert_eq!(names_in_short(&["ab", "cd", "ef"], 1), "…, 3 in all");
        let none_fit = names_in_short(&["ab", "cd"], 0);
        assert!(!none_fit.starts_with(','), "no leading comma: {none_fit}");
        assert!(
            none_fit.contains("2 in all"),
            "the count is said: {none_fit}"
        );
    }
}
