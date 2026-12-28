//! Console: the connections that are there now, and ending one (doc 70 §8).
//!
//! 管理台：正在进行的连接，以及断开其中一条（文档 70 §8）。

use super::*;
use crate::live::{self, State};
use std::collections::HashSet;

/// Connections listed at most.
const LIST_MAX: usize = 500;

/// `GET /admin/api/live`: who controls which device now, newest first.
pub(super) async fn live_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let all = match st.qrd.live.all(&st.qrd.db).await {
        Ok(r) => r,
        Err(e) => return db_error(&e),
    };
    let rows = &all.rows;
    let now = qrd::now_secs();
    let known = all.numbers();
    let mut shown: Vec<(&live::Current, State)> = rows
        .iter()
        .map(|r| {
            let s = st.qrd.live.state(r);
            (r, s)
        })
        .filter(|(r, s)| match s {
            State::Running => true,
            State::Unknown => !st.qrd.live.stale(r),
            State::Over => false,
        })
        .collect();
    let more = shown.len().saturating_sub(LIST_MAX);
    shown.truncate(LIST_MAX);
    let names = match names_of(&st, &shown).await {
        Ok(n) => n,
        Err(e) => return db_error(&e),
    };
    let items: Vec<Value> = shown
        .iter()
        .map(|(r, s)| {
            json!({
                "auth_id": r.row.id,
                "device": r.row.device_id,
                "device_name": names.get(&r.row.device_id),
                "conn_id": r.row.conn_id,
                "peer_id": r.row.peer_id,
                "peer_name": r.row.peer_name,
                "source": r.row.source,
                "ip": r.row.ip,
                "type": r.row.conn_type.unwrap_or(0),
                "auth": qrd::auth_name(r.row.primary_auth, r.row.same_account),
                "auth_at": r.row.at,
                "secs": (now - r.auth_at).max(0),
                "running": *s == State::Running,
            })
        })
        .collect();
    Json(json!({
        "items": items,
        "more": more,
        // Too many records of some device: a connection may be missing.
        "cut": st.qrd.live.missed(&all),
        "others": st.qrd.live.others(&known),
        "backup": crate::cluster::is_backup(),
    }))
    .into_response()
}

/// Names of the devices in the list: the console's note, else what the device calls itself.
async fn names_of(
    st: &AdminState,
    shown: &[(&live::Current, State)],
) -> hbb_common::ResultType<HashMap<String, String>> {
    let ids: Vec<String> = shown
        .iter()
        .map(|(r, _)| r.row.device_id.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sql = format!(
        "select id, note, info from peer where id in ({})",
        vec!["?"; ids.len()].join(",")
    );
    st.qrd
        .db
        .with_conn(|mut c| async move {
            let mut q = sqlx::query(&sql);
            for i in &ids {
                q = q.bind(i);
            }
            Ok(q.fetch_all(c.deref_mut())
                .await?
                .iter()
                .map(|r| {
                    let info: Value = opt_str(r, "info")
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or(Value::Null);
                    let name = opt_str(r, "note")
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| qrd::display_name(&info));
                    (r.try_get::<String, _>("id").unwrap_or_default(), name)
                })
                .collect())
        })
        .await
}

/// `conn_disconnect {device, conn_id, auth_id}`: ends one connection. The page may be old: the
/// record it shows has to be the number's latest still, and the device has to have listed the
/// number just now. Returns what goes into the log.
///
/// 断开一条连接。页面可能是旧的：它显示的记录必须仍是该编号的最新一条，设备也必须刚报告过这个编号。
/// 返回写进日志的内容。
pub(super) async fn disconnect(st: &AdminState, b: &Value) -> Result<String, Response> {
    let device = b["device"].as_str().unwrap_or("").trim().to_owned();
    let conn = b["conn_id"].as_i64().and_then(|n| i32::try_from(n).ok());
    let (Some(conn), Some(auth_id)) = (conn, b["auth_id"].as_i64()) else {
        return Err(json_err(StatusCode::BAD_REQUEST, "bad_action"));
    };
    let rows = match st.qrd.live.of(&st.qrd.db, &device).await {
        Ok(r) => r,
        Err(e) => return Err(db_error(&e)),
    };
    let row = rows
        .rows
        .iter()
        .find(|r| r.row.id == auth_id && r.conn() == i64::from(conn));
    let Some(row) = row else {
        return Err(json_err(StatusCode::CONFLICT, "conn_gone"));
    };
    match st.qrd.live.state(row) {
        State::Running => {}
        State::Over => return Err(json_err(StatusCode::CONFLICT, "conn_gone")),
        State::Unknown => return Err(json_err(StatusCode::CONFLICT, "conn_unknown")),
    }
    st.qrd.live.order(&device, conn, auth_id, row.auth_at);
    st.qrd.live.forget_all();
    let who = row.row.peer_name.as_deref().unwrap_or("");
    let id = row.row.peer_id.as_deref().unwrap_or("");
    Ok(qrd::log_safe(
        format!("{device} #{conn} {who} {id}").trim(),
        200,
    ))
}
