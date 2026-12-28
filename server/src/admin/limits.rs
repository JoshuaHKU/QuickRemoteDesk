//! Console: temporary limits (doc 66 §4) and the load card (§2).
//!
//! 管理台：临时限制（设计 66 §4）和负载卡片（§2）。

use super::*;
use crate::templimit::{self, Target};
use ipnetwork::IpNetwork;

/// `GET /admin/api/limits`: those in force, and those that ended in the last 30 days.
pub(super) async fn limits_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    match templimit::list(&st.qrd.db, qrd::now_secs()).await {
        Ok((active, ended)) => Json(json!({
            "active": active,
            "ended": ended,
            "max": templimit::MAX_ACTIVE,
            "backup": crate::cluster::is_backup(),
        }))
        .into_response(),
        Err(e) => db_error(&e),
    }
}

/// `GET /admin/api/load`: the last sample, and what the server counts itself.
pub(super) async fn load_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let base = u16::try_from(st.rendezvous_port).unwrap_or(0);
    let mut out = crate::load::json(&crate::load::port_names(base));
    out["devices_online"] = json!(st.qrd.pm.count_online(qrd::REG_TIMEOUT_MS).await);
    // `None` with the browser entrance off.
    out["web_sessions"] = crate::web::relay::usage().map_or(Value::Null, |u| u["sessions"].clone());
    out["relays"] = relays::list_json()
        .iter()
        .map(|r| {
            // What a relay last said is only worth showing while it still reports.
            let live = r["registered"] == true;
            let of = |k: &str| if live { r[k].clone() } else { Value::Null };
            json!({"name": r["name"], "sessions": of("sessions"), "mbps": of("mbps")})
        })
        .collect();
    Json(out).into_response()
}

/// From this many devices on, limiting an address is asked about once more.
const MANY: usize = 3;

/// How many devices limiting `n` reaches, when the administrator should hear of it first: a
/// private address may be a router that stands for everybody behind it, and an address with
/// several devices is an office or a carrier. Not when only the end or reason changes.
///
/// 限制 `n` 会影响多少台设备；只在需要先提醒管理员时给出：内网地址可能是路由器，代表它后面的所有人；
/// 登记了好几台设备的地址多半是办公室或运营商出口。只改期限或原因时不再问。
async fn ask_first(st: &AdminState, n: &IpNetwork) -> Option<usize> {
    if templimit::ends_at(&Target::Source(*n)).is_some() {
        return None;
    }
    let devices = st.qrd.pm.count_registered_from(n).await;
    let private = match n.ip() {
        IpAddr::V4(_) => crate::rendezvous_server::is_private_candidate(n.ip()),
        // fc00::/7
        IpAddr::V6(v6) => v6.segments()[0] & 0xfe00 == 0xfc00,
    };
    (private || devices >= MANY).then_some(devices)
}

/// Marks an answer that is a question back to the administrator: nothing was done or refused,
/// so there is nothing for the operations log.
pub(super) struct Asked;

fn bad(code: &str) -> Response {
    json_err(StatusCode::BAD_REQUEST, code)
}

/// How long, from the form: the hours typed, or when there are none (0) the period chosen.
///
/// 从表单取小时数：填了自定义的就用它；没填或填 0 时用选定的时长。
fn hours(b: &Value) -> Option<i64> {
    let read = |v: &Value| match v {
        Value::String(s) => s.trim().parse().ok(),
        v => v.as_i64(),
    };
    let typed = &b["custom_hours"];
    let h = if typed.is_null() || typed == "" || read(typed) == Some(0) {
        read(&b["hours"])
    } else {
        read(typed)
    };
    h.filter(|h| (1..=templimit::HOURS_MAX).contains(h))
}

/// `limit_set {kind, value, reason, hours, custom_hours, disconnect, sure}`: a new limit, or a
/// new end and reason for the one the target has. A source that needs a second look is answered
/// `limit_many` with the number of devices and its `value`, and set once `sure` is that value.
///
/// 设置限制；对象已有限制时改它的期限和原因。需要再确认的来源先答 `limit_many`，带上设备数和 `value`；
/// 请求里的 `sure` 等于这个 `value` 时才设置。
async fn set(st: &AdminState, b: &Value, by: &User, ip: IpAddr) -> Result<Done, Response> {
    let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_owned();
    let hours = hours(b).ok_or_else(|| bad("limit_bad_hours"))?;
    let reason: String = s("reason")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if reason.is_empty() || reason.chars().count() > templimit::REASON_MAX {
        return Err(bad("limit_bad_reason"));
    }
    let target = match s("kind").as_str() {
        "source" => {
            let n = templimit::parse_source(&s("value")).map_err(bad)?;
            if let Some(code) = templimit::protected(&n, ip).await {
                return Err(json_err(StatusCode::CONFLICT, code));
            }
            if s("sure") != n.to_string() {
                if let Some(devices) = ask_first(st, &n).await {
                    let v =
                        json!({"error": "limit_many", "devices": devices, "value": n.to_string()});
                    let mut r = (StatusCode::CONFLICT, Json(v)).into_response();
                    r.extensions_mut().insert(Asked);
                    return Err(r);
                }
            }
            Target::Source(n)
        }
        "device" => {
            let id = s("value").replace(' ', "");
            target_device(st, &id).await?;
            Target::Device(id)
        }
        _ => return Err(bad("limit_bad_source")),
    };
    let now = qrd::now_secs();
    let db = &st.qrd.db;
    let until = now + hours * 3600;
    match templimit::set(db, &target, &reason, &by.name, now, until).await {
        Ok(true) => {}
        Ok(false) => return Err(json_err(StatusCode::CONFLICT, "limit_too_many")),
        Err(e) => return Err(db_error(&e)),
    }
    // The limit stands from here on: what follows cannot make a failure of it.
    let mut done = Done::new(format!("{} {hours} h", target.value()));
    if templimit::ends_at(&target) != Some(until) {
        done.note("limit_note_later");
    }
    if let Target::Device(id) = &target {
        if b["disconnect"] == true {
            match disconnect(st, id).await {
                Ok((n, left, missed)) => {
                    done.target += &format!(", {n} session(s) to end");
                    if left > 0 {
                        done.target += &format!(", {left} more NOT ended");
                    } else if missed {
                        done.target += ", others may be left";
                    }
                    if left > 0 || missed {
                        done.note("limit_note_more");
                    }
                }
                Err(e) => {
                    log::error!("temporary limits: sessions of {id} could not be ended: {e}");
                    done.target += ", sessions NOT ended";
                    done.note("limit_note_sessions");
                }
            }
        }
    }
    Ok(done)
}

/// `limit_set` and `limit_end`. The caller has checked the session, the CSRF token and the level.
/// Not on a backup server: its rows are the primary's.
///
/// 处理 `limit_set` 和 `limit_end`。会话、CSRF 和操作级别已由调用者检查。备用服务器上不能改，它的记
/// 录来自主服务器。
pub(super) async fn apply(
    st: &AdminState,
    act: &str,
    b: &Value,
    by: &User,
    ip: IpAddr,
) -> Result<Done, Response> {
    if crate::cluster::is_backup() {
        return Err(json_err(StatusCode::CONFLICT, "backup_readonly"));
    }
    match act {
        "limit_set" => set(st, b, by, ip).await,
        "limit_end" => end(st, b, by).await,
        _ => Err(bad("bad_action")),
    }
}

/// What a write did, for the log, and what did not go as wished (i18n keys, for the page).
///
/// 写操作的结果：`target` 记进日志；`notes` 是没有如愿的部分，由页面显示。
pub(super) struct Done {
    pub target: String,
    pub notes: Vec<&'static str>,
}

impl Done {
    fn new(target: String) -> Self {
        let notes = vec![];
        Done { target, notes }
    }

    fn note(&mut self, key: &'static str) {
        self.notes.push(key);
    }
}

/// `limit_end {id}`: over before its time.
///
/// `limit_end {id}`：提前结束一条限制。
async fn end(st: &AdminState, b: &Value, by: &User) -> Result<Done, Response> {
    let id = b["id"].as_i64().unwrap_or(0);
    match templimit::end(&st.qrd.db, id, &by.name, qrd::now_secs()).await {
        Ok(Some(what)) => {
            let mut done = Done::new(format!("#{id} {what}"));
            if templimit::knows(id) {
                done.note("limit_note_later");
            }
            Ok(done)
        }
        Ok(None) => Err(json_err(StatusCode::NOT_FOUND, "limit_gone")),
        Err(e) => Err(db_error(&e)),
    }
}

/// Sessions one limit asks a device to end.
const ENDS_MAX: usize = 100;

/// Asks device `id` to end the sessions it is being controlled in. Only those: the server does
/// not know which computers it is controlling itself. A session the device has not mentioned
/// lately is ended too: the command waits two minutes for the device to be back. So is one that
/// the device lists but whose sign-in is not on record (not done yet, or the device is in no
/// account), by its number. At most [`ENDS_MAX`], those that are known to run first. Returns how
/// many, how many were left, and whether there may be others that were not found.
///
/// 让设备断开正在控制它的会话。只管得到这些：它自己正在控制谁，服务器不知道。设备最近没有提到的会话也
/// 要断：命令保留两分钟，等设备回来。设备报告了、但没有登录记录的（还没登录成功，或设备不属于任何
/// 账号），按编号断开。最多 [`ENDS_MAX`] 条，确知进行中的在先。返回要断开的数量、剩下没管的数量，以及
/// 是否可能还有没找到的。
async fn disconnect(st: &AdminState, id: &str) -> hbb_common::ResultType<(usize, usize, bool)> {
    use crate::live::State;
    let live = &st.qrd.live;
    let found = live.of(&st.qrd.db, id).await?;
    let mut open: Vec<_> = found
        .rows
        .iter()
        .filter_map(|r| Some((live.state(r), i32::try_from(r.conn()).ok()?, r)))
        .filter(|(state, ..)| *state != State::Over)
        .collect();
    open.sort_by_key(|(state, ..)| *state != State::Running);
    let running = open.iter().filter(|o| o.0 == State::Running).count();
    let online = match st.qrd.pm.get_in_memory(id).await {
        Some(p) => p.read().await.last_reg_time.elapsed().as_millis() < qrd::REG_TIMEOUT_MS as u128,
        None => false,
    };
    let (mut bare, unsure) = live.unrecorded(&found, id, online);
    let there = open.len() + bare.len();
    bare.truncate(ENDS_MAX.saturating_sub(running));
    open.truncate(ENDS_MAX - bare.len());
    let ended = open.len() + bare.len();
    for conn in bare {
        live.order_unrecorded(id, conn);
    }
    let mut cmds = Vec::with_capacity(open.len());
    for (state, conn, r) in &open {
        if *state == State::Running {
            live.order(id, *conn, r.row.id, r.auth_at);
        }
        cmds.push(json!({"conn": conn, "auth_id": r.row.id, "auth_at": r.auth_at}));
    }
    qrd::queue_cmds(&st.qrd, id, qrd::CMD_DISCONNECT, &cmds, false).await?;
    live.forget_all();
    Ok((ended, there - ended, unsure || live.missed(&found)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_from_the_form() {
        let h =
            |hours: Value, own: Value| super::hours(&json!({"hours": hours, "custom_hours": own}));
        assert_eq!(h(json!("24"), json!(0)), Some(24));
        assert_eq!(h(json!(1), Value::Null), Some(1));
        assert_eq!(h(json!("24"), json!(36)), Some(36));
        assert_eq!(h(json!("24"), json!("2160")), Some(2160));
        // A mistake in the typed hours does not fall back to the period.
        for bad in [json!(1.5), json!(-1), json!(2161), json!("x")] {
            assert_eq!(h(json!("24"), bad.clone()), None, "{bad}");
        }
        assert_eq!(h(json!(0), json!(0)), None);
    }
}
