//! Writes moved from QRDesk-utils to the console (doc 34 phase 2): deleting
//! accounts, admin rights, revoking sign-ins, purging records, reissuing a
//! manifest, cluster resync, backups, deleting a device's old record and
//! replacing the key-bound certificate; plus the operation log.
//!
//! 从命令行工具搬到管理台的写操作：删账号、管理员权限、吊销登录、清理记录、重签清单、
//! 主备重新同步、备份、删除设备旧记录、更换与密钥绑定的证书；操作记录也在这里。

use super::*;
use crate::certmgr::Slot;
use crate::database::OpRecord;

/// Fewest days of records the console may purge down to (the CLI allows 1).
pub const PURGE_MIN_DAYS: i64 = 30;
/// A device record may be deleted once offline this long.
pub const DELETE_OFFLINE_DAYS: i64 = 7;
/// Deleting needs a backup at most this old.
pub const DELETE_BACKUP_HOURS: u64 = 24;

// ------------------------------------------------------------------ operation log

/// One console write in `qrd_admin_oplog` (doc 34 §2.3). `result` is "ok" or
/// the error code.
#[allow(clippy::too_many_arguments)]
pub(super) async fn oplog(
    st: &AdminState,
    admin: &str,
    ip: IpAddr,
    headers: &HeaderMap,
    action: &str,
    level: u8,
    target: &str,
    result: &str,
) {
    let record = OpRecord {
        by: admin.to_owned(),
        from: ip.to_string(),
        session8: cookie_token(headers)
            .map(|t| session8(&database::token_hash(&t)))
            .unwrap_or_default(),
        action: action.to_owned(),
        level,
        target: target.to_owned(),
        result: result.to_owned(),
    };
    write_oplog(&st.qrd.db, record).await;
}

/// What the log shows of a session: the beginning of its token's hash.
pub(super) fn session8(token_hash: &str) -> String {
    token_hash.chars().take(8).collect()
}

/// The same for a change made by the server's command line. `by` is who.
///
/// 记录服务器命令行做的修改。`by` 是操作者。
pub async fn oplog_from(db: &database::Database, by: &str, from: &str, action: &str, target: &str) {
    let mut record = OpRecord::own(by, from, action);
    record.target = target.to_owned();
    write_oplog(db, record).await;
}

async fn write_oplog(db: &database::Database, record: OpRecord) {
    let r = record.clone();
    let r = db
        .with_conn(|mut c| async move { Ok(r.write(&mut c).await?) })
        .await;
    if let Err(e) = r {
        // The change stands: the server's log keeps what the table could not take.
        // 修改已经生效：表里写不进的，留在服务日志里。
        log::error!("admin console: operation log: {e}; not recorded: {record:?}");
    }
}

/// `GET /admin/api/oplog?before=&admin=&action=&limit=`
pub(super) async fn oplog_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let before: i64 = q
        .get("before")
        .and_then(|s| s.parse().ok())
        .unwrap_or(i64::MAX);
    let limit: i64 = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100)
        .clamp(1, AUDIT_PAGE_MAX);
    let admin_f = q
        .get("admin")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let action_f = q
        .get("action")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let r = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let mut sql = "select id, at, admin, ip, session8, action, level, target, result
                           from qrd_admin_oplog where id < ?"
                .to_owned();
            if admin_f.is_some() {
                sql.push_str(" and admin = ?");
            }
            if action_f.is_some() {
                sql.push_str(" and action = ?");
            }
            sql.push_str(" order by id desc limit ?");
            let mut qq = sqlx::query(&sql).bind(before);
            if let Some(a) = &admin_f {
                qq = qq.bind(a);
            }
            if let Some(a) = &action_f {
                qq = qq.bind(a);
            }
            let rows = qq.bind(limit).fetch_all(c.deref_mut()).await?;
            Ok(rows
                .iter()
                .map(|r| {
                    json!({
                        "id": r.try_get::<i64, _>("id").unwrap_or(0),
                        "at": opt_iso(r, "at"),
                        "admin": opt_str(r, "admin"),
                        "ip": opt_str(r, "ip"),
                        "session": opt_str(r, "session8"),
                        "action": opt_str(r, "action"),
                        "level": opt_i64(r, "level"),
                        "target": opt_str(r, "target"),
                        "result": opt_str(r, "result"),
                    })
                })
                .collect::<Vec<Value>>())
        })
        .await;
    match r {
        Ok(items) => {
            let next = if items.len() as i64 == limit {
                items.last().and_then(|x| x["id"].as_i64())
            } else {
                None
            };
            Json(json!({"items": items, "next": next})).into_response()
        }
        Err(e) => db_error(&e),
    }
}

// ------------------------------------------------------------------ actions

/// The phase-2 actions; `None` when `act` is not one of them.
pub(super) async fn apply(
    st: &AdminState,
    act: &str,
    b: &Value,
    by: &User,
    op: &Operator,
    ip: IpAddr,
) -> Option<Result<String, Response>> {
    let s = |k: &str| b[k].as_str().unwrap_or("").trim().to_owned();
    let db = &st.qrd.db;
    let me = by.name.as_str();
    let r = match act {
        "user_delete" => {
            let name = s("name");
            let u = match target_user(st, &name).await {
                Ok(u) => u,
                Err(r) => return Some(Err(r)),
            };
            if u.name == me {
                return Some(Err(json_err(StatusCode::CONFLICT, "self")));
            }
            let code = s("totp_code");
            let w = match coded_write(st, by, op, &u, ip, &code).await {
                Ok(w) => w,
                Err(r) => return Some(Err(r)),
            };
            match db.delete_user_console(&u.guid, &w).await {
                Ok(Ok(n)) => Ok(format!("{name} ({n} device(s) unbound)")),
                Ok(Err(e)) => Err(super::totp::refusal(e)),
                Err(e) => Err(last_admin_or_db(&e)),
            }
        }
        "token_revoke" => {
            let sel = if !s("prefix").is_empty() {
                let p = s("prefix").to_lowercase();
                if !database::valid_token_prefix(&p) {
                    return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_prefix")));
                }
                database::TokenSelector::Prefix(p)
            } else if !s("user").is_empty() {
                match target_user(st, &s("user")).await {
                    Ok(u) => database::TokenSelector::User(u.guid),
                    Err(r) => return Some(Err(r)),
                }
            } else if !s("device").is_empty() {
                database::TokenSelector::Device(s("device"))
            } else {
                return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_selector")));
            };
            let what = s("prefix") + &s("user") + &s("device");
            match db.revoke_tokens(sel).await {
                Ok(0) => Err(json_err(StatusCode::NOT_FOUND, "no_token")),
                Ok(n) => Ok(format!("{what} ({n} token(s))")),
                Err(e) => {
                    log::info!("admin console: token_revoke: {e}");
                    Err(json_err(StatusCode::BAD_REQUEST, "bad_prefix"))
                }
            }
        }
        "audit_purge" => {
            let Some(days) = b["days"].as_i64().filter(|d| *d >= PURGE_MIN_DAYS) else {
                return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_days")));
            };
            qrd::purge(db, days)
                .await
                .map(|n| format!("older than {days} days ({n} rows)"))
                .map_err(|e| db_error(&e))
        }
        "cluster_resync" => {
            if !crate::cluster::enabled() {
                return Some(Err(json_err(StatusCode::CONFLICT, "cluster_off")));
            }
            crate::cluster::store::meta_del(db, &[crate::cluster::net::CURSOR_KEY])
                .await
                .map(|_| "cursor cleared".to_owned())
                .map_err(|e| db_error(&e))
        }
        "backup_now" => backup_now(st).await,
        "device_delete" => device_delete(st, &s("id")).await,
        "rekey_release" | "rekey_drop" | "device_rekey_once" | "device_rekey_all" => {
            super::rekey::apply(st, act, b, ip).await
        }
        "cert_pinned_rotate" => {
            if !crate::tls_pinned::enabled() {
                return Some(Err(json_err(StatusCode::CONFLICT, "pinned_off")));
            }
            let was = crate::tls_pinned::fingerprint();
            crate::listener::ROTATE_PINNED.store(true, std::sync::atomic::Ordering::Relaxed);
            crate::listener::RELOAD.notify_one();
            crate::certrenew::record_event(db, "rotate", "pinned", &was, "", "", me, "ok", "")
                .await;
            cert_alarm(st, crate::certrenew::ALARM_CERT_CHANGED, json!({"cert": "pinned", "from_fp": was, "by": me}),
                format!("【QRDesk】Key 绑定证书已由 {me} 在网页管理台更换；用 IP 打开管理台时请核对新指纹"));
            Ok(format!("was {was}"))
        }
        "update_check_now" => match crate::update_source::check_now(&st.qrd).await {
            Ok(m) => Ok(m),
            Err("too_soon") => Err(json_err(StatusCode::TOO_MANY_REQUESTS, "too_soon")),
            Err("backup_readonly") => Err(json_err(StatusCode::CONFLICT, "backup_readonly")),
            Err("no_source") => Err(json_err(StatusCode::CONFLICT, "no_source")),
            Err(e) => {
                let detail = crate::update_source::source(db)
                    .await
                    .last_error
                    .unwrap_or_default();
                Err(json_err_detail(StatusCode::BAD_GATEWAY, e, &detail))
            }
        },
        "update_offer_accept" | "update_offer_ignore" => {
            let Some(id) = b["offer_id"].as_i64() else {
                return Some(Err(json_err(StatusCode::BAD_REQUEST, "no_offer")));
            };
            let r = if act == "update_offer_accept" {
                crate::update_source::accept(&st.qrd, id, me).await
            } else {
                crate::update_source::ignore(db, id, me).await
            };
            r.map_err(|e| {
                let status = match e {
                    "no_offer" => StatusCode::NOT_FOUND,
                    _ => StatusCode::CONFLICT,
                };
                json_err(status, e)
            })
        }
        "update_source_set" => {
            let mut src = crate::update_source::source(db).await;
            if let Some(r) = b["repo"].as_str() {
                let r = r.trim();
                if !crate::update_source::valid_repo(r) {
                    return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_repo")));
                }
                src.repo = r.to_owned();
            }
            if let Some(m) = b["mirror"].as_str() {
                let m = m.trim();
                if !m.is_empty() && !crate::update_source::valid_mirror(m) {
                    return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_mirror")));
                }
                src.mirror = (!m.is_empty()).then(|| m.to_owned());
            }
            // The dialog's text fields say Y / N.
            let yn = |k: &str| {
                b[k].as_bool().or_else(|| {
                    b[format!("{k}_text")].as_str().and_then(|t| {
                        match t.trim().to_uppercase().as_str() {
                            "Y" | "YES" | "1" | "ON" | "TRUE" => Some(true),
                            "N" | "NO" | "0" | "OFF" | "FALSE" => Some(false),
                            _ => None,
                        }
                    })
                })
            };
            if let Some(v) = yn("include_pre") {
                src.include_pre = v;
            }
            if let Some(v) = yn("enabled") {
                src.enabled = v;
            }
            if let Some(h) = b["interval_h"].as_i64() {
                if !(1..=72).contains(&h) {
                    return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_check_interval")));
                }
                src.interval_h = h;
            }
            crate::update_source::save_source(db, &src)
                .await
                .map(|_| {
                    format!(
                        "{} enabled={} every {} h",
                        src.repo, src.enabled, src.interval_h
                    )
                })
                .map_err(|e| db_error(&e))
        }
        "acme_set" => {
            let slot = match acme_slot(b) {
                Ok(s) => s,
                Err(r) => return Some(Err(r)),
            };
            let mut c = crate::acme::config_for(slot, db).await;
            let flag = |k: &str| b[k].as_bool().unwrap_or(false);
            c.enabled = flag("enabled");
            if let Some(d) = b["directory"].as_str() {
                c.directory = d.trim().to_owned();
            }
            // Left empty for the entrance: QRD_WEB_HOST (as it is until changed).
            let typed = b["names_text"].as_str();
            if let Some(t) = typed.filter(|t| slot == Slot::Api || !t.trim().is_empty()) {
                c.names = t
                    .split([',', ' ', '\n'])
                    .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|n| !n.is_empty())
                    .collect();
                c.names.dedup();
            }
            if let Some(id) = b["ddns_id"]
                .as_i64()
                .or_else(|| b["ddns_id"].as_str().and_then(|s| s.parse().ok()))
            {
                c.ddns_id = id;
            }
            if let Some(e) = b["email"].as_str() {
                c.email = e.trim().to_owned();
            }
            if let Some(w) = b["dns_wait_secs"].as_u64() {
                c.dns_wait_secs = w.clamp(0, 600);
            }
            c.confirmed = slot == Slot::Web
                || (flag("confirm_clients") && flag("confirm_relay") && flag("confirm_cluster"));
            match crate::acme::save_for(slot, db, &c, me).await {
                Ok(()) => Ok(format!(
                    "{}enabled={} {} {}",
                    if slot == Slot::Web { "web " } else { "" },
                    c.enabled,
                    c.directory,
                    c.names.join(",")
                )),
                Err((code, detail)) => Err(json_err_detail(StatusCode::BAD_REQUEST, code, &detail)),
            }
        }
        "acme_renew_now" => {
            let slot = match acme_slot(b) {
                Ok(s) => s,
                Err(r) => return Some(Err(r)),
            };
            let c = crate::acme::config_for(slot, db).await;
            if !c.confirmed || c.names.is_empty() {
                return Some(Err(json_err(StatusCode::CONFLICT, "acme_unconfigured")));
            }
            let state = st.qrd.clone();
            let by = me.to_owned();
            tokio::spawn(async move {
                match crate::acme::renew_for(slot, &state, &by).await {
                    Ok(m) => log::info!("ACME renewal by {by}: {m}"),
                    Err(e) if e == crate::acme::TEST_OK => {
                        log::info!("ACME test run by {by} went through")
                    }
                    Err(e) => log::warn!("ACME renewal by {by} failed: {e}"),
                }
            });
            Ok(format!("started for {}", c.names.join(",")))
        }
        "config_set" => {
            let Some(changes) = b["changes"].as_object() else {
                return Some(Err(json_err(StatusCode::BAD_REQUEST, "bad_value")));
            };
            if changes.is_empty() {
                return Some(Err(json_err(StatusCode::BAD_REQUEST, "no_change")));
            }
            match crate::svcconfig::save(db, changes, me).await {
                Ok(names) => Ok(changes
                    .iter()
                    .filter(|(k, _)| names.iter().any(|n| n.eq_ignore_ascii_case(k)))
                    .map(|(k, v)| {
                        format!(
                            "{k}={}",
                            if v.is_null() {
                                "(default)".to_owned()
                            } else {
                                v.to_string().trim_matches('"').to_owned()
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ")),
                Err((_, "db")) => Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, "db")),
                Err((key, code)) => Err(json_err_detail(StatusCode::BAD_REQUEST, code, &key)),
            }
        }
        "service_restart" => match crate::svcconfig::restart(db, me).await {
            Ok(()) => Ok("QRDeskServer".to_owned()),
            Err("restart_too_soon") => Err(json_err(StatusCode::CONFLICT, "restart_too_soon")),
            Err(e) => Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, e)),
        },
        "cert_csr_create" => {
            let mut names: Vec<String> = b["names"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if names.is_empty() {
                // The dialog's text field: names separated by commas or spaces.
                names = s("names_text")
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|x| !x.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            match crate::certrenew::csr_create(&names) {
                Ok(_) => {
                    crate::certrenew::record_event(
                        db,
                        "csr",
                        "api",
                        "",
                        "",
                        "",
                        me,
                        "ok",
                        &names.join(","),
                    )
                    .await;
                    Ok(names.join(","))
                }
                Err(e) if e.starts_with("bad_name") => Err(json_err_detail(
                    StatusCode::BAD_REQUEST,
                    "bad_name",
                    &e.trim_start_matches("bad_name:"),
                )),
                Err(e) => {
                    log::error!("admin console: certificate request: {e}");
                    Err(json_err_detail(StatusCode::INTERNAL_SERVER_ERROR, "io", &e))
                }
            }
        }
        "cert_csr_discard" => {
            let slot = match acme_slot(b) {
                Ok(s) => s,
                Err(r) => return Some(Err(r)),
            };
            let had = match slot {
                Slot::Api => crate::certrenew::discard_pending(),
                Slot::Web => match crate::acme::discard_web() {
                    Ok(had) => had,
                    Err((code, detail)) => {
                        return Some(Err(json_err_detail(StatusCode::CONFLICT, code, &detail)))
                    }
                },
            };
            if had {
                let cert = slot.as_str();
                crate::certrenew::record_event(db, "discard", cert, "", "", "", me, "ok", "").await;
                Ok(match slot {
                    Slot::Api => "discarded".to_owned(),
                    Slot::Web => "web discarded".to_owned(),
                })
            } else {
                Err(json_err(StatusCode::NOT_FOUND, "no_pending"))
            }
        }
        "cert_publish" | "cert_rollback" => {
            let kind = if act == "cert_publish" {
                "publish"
            } else {
                "rollback"
            };
            let r = if act == "cert_publish" {
                crate::certrenew::publish().await
            } else {
                crate::certrenew::rollback().await
            };
            match r {
                Ok(c) => {
                    crate::certrenew::record_event(
                        db,
                        kind,
                        "api",
                        &c.from_fp,
                        &c.to_fp,
                        &c.not_after,
                        me,
                        "ok",
                        &c.note,
                    )
                    .await;
                    cert_alarm(
                        st,
                        crate::certrenew::ALARM_CERT_CHANGED,
                        json!({"cert": "api", "kind": kind, "from_fp": c.from_fp, "to_fp": c.to_fp, "not_after": c.not_after, "by": me}),
                        format!(
                            "【QRDesk】账号接口证书已更换（{kind}，{}，有效期至 {}），操作人 {me}",
                            c.name, c.not_after
                        ),
                    );
                    Ok(format!("{} {}", c.name, c.to_fp))
                }
                Err((code, detail)) => {
                    crate::certrenew::record_event(db, kind, "api", "", "", "", me, &code, &detail)
                        .await;
                    if code == "publish_failed" {
                        cert_alarm(
                            st,
                            crate::certrenew::ALARM_CERT_ROLLBACK,
                            json!({"cert": "api", "kind": kind, "error": detail, "by": me}),
                            format!("【QRDesk】账号接口证书发布失败，已自动换回原证书：{detail}"),
                        );
                    }
                    let status = match code.as_str() {
                        "no_pending" | "no_chain" | "no_prev" => StatusCode::NOT_FOUND,
                        "env_locked" => StatusCode::CONFLICT,
                        "publish_failed" => StatusCode::BAD_GATEWAY,
                        _ => StatusCode::INTERNAL_SERVER_ERROR,
                    };
                    Err(json_err_detail(status, &code, &detail))
                }
            }
        }
        _ => return None,
    };
    Some(r)
}

pub(super) fn last_admin_or_db(e: &hbb_common::anyhow::Error) -> Response {
    if e.downcast_ref::<crate::database::LastAdmin>().is_some() {
        json_err(StatusCode::CONFLICT, "last_admin")
    } else {
        db_error(e)
    }
}

// ------------------------------------------------------------------ devices

/// Deletes an old record of a machine (doc 34 §3.3): only a record that is
/// not the machine's current one, offline for `DELETE_OFFLINE_DAYS`, with a
/// backup from the last `DELETE_BACKUP_HOURS`. The row goes through the
/// cluster mirror like a CLI delete (a tombstone).
///
/// 删除设备的旧记录：必须不是该机器当前的记录、已离线足够久，且近期有备份。
/// 条件从严，是因为删错会让设备失去归属和名称。
async fn device_delete(st: &AdminState, id: &str) -> Result<String, Response> {
    let d = views::device_data(st).await?;
    let Some(idx) = d.rows.iter().position(|r| r["id"].as_str() == Some(id)) else {
        return Err(json_err(StatusCode::NOT_FOUND, "no_device"));
    };
    let current = d
        .strong
        .iter()
        .find(|g| g.members.contains(&idx))
        .map(|g| g.members[0] == idx || g.members.len() < 2)
        .unwrap_or(true);
    if current {
        return Err(json_err(StatusCode::CONFLICT, "not_old_record"));
    }
    let dev = &d.devs[idx];
    let now = chrono::Utc::now().timestamp();
    if dev.online || (dev.last_seen > 0 && now - dev.last_seen < DELETE_OFFLINE_DAYS * 86400) {
        return Err(json_err(StatusCode::CONFLICT, "recently_online"));
    }
    let fresh = latest_backup(&backup_dir())
        .and_then(|(_, at, _)| at.elapsed().ok())
        .is_some_and(|age| age.as_secs() < DELETE_BACKUP_HOURS * 3600);
    if !fresh {
        return Err(json_err(StatusCode::CONFLICT, "backup_first"));
    }
    let id2 = id.to_owned();
    let n = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            sqlx::query("begin immediate")
                .execute(c.deref_mut())
                .await?;
            let r: Result<u64, sqlx::Error> = async {
                let n = sqlx::query("delete from peer where id = ?")
                    .bind(&id2)
                    .execute(c.deref_mut())
                    .await?
                    .rows_affected();
                for t in [
                    "qrd_device_pin",
                    "qrd_device_group",
                    "qrd_update_status",
                    "qrd_release_target",
                    "qrd_device_owner",
                    "qrd_device_proof",
                    "qrd_rekey_pending",
                ] {
                    sqlx::query(&format!("delete from {t} where device_id = ?"))
                        .bind(&id2)
                        .execute(c.deref_mut())
                        .await?;
                }
                Ok(n)
            }
            .await;
            match r {
                Ok(n) => {
                    sqlx::query("commit").execute(c.deref_mut()).await?;
                    Ok(n)
                }
                Err(e) => {
                    let _ = sqlx::query("rollback").execute(c.deref_mut()).await;
                    Err(e.into())
                }
            }
        })
        .await
        .map_err(|e| db_error(&e))?;
    if n == 0 {
        return Err(json_err(StatusCode::NOT_FOUND, "no_device"));
    }
    st.qrd.pm.proofs.forget(&[id.to_owned()]);
    qrd::refresh_device_users(&st.qrd.db).await;
    Ok(id.to_owned())
}

// ------------------------------------------------------------------ backups

lazy_static::lazy_static! {
    /// The console's backup run: (running, last result line, finished at).
    static ref BACKUP: std::sync::Mutex<(bool, Option<String>, Option<String>)> = Default::default();
}

fn backup_state() -> std::sync::MutexGuard<'static, (bool, Option<String>, Option<String>)> {
    BACKUP.lock().unwrap_or_else(|e| e.into_inner())
}

/// `backup_now`: one backup in the server process, as the timer's
/// `QRDesk-utils backup` would make it (same user, same directories). Runs in
/// the background; the backup page shows the outcome.
async fn backup_now(st: &AdminState) -> Result<String, Response> {
    let o = crate::backup::service_opts(backup_dir());
    if let Err(e) = crate::backup::check_recipients(&o.recipients) {
        log::warn!("admin console: backup_now: {e}");
        return Err(json_err(StatusCode::CONFLICT, "no_recipients"));
    }
    if !o.age.is_file() {
        return Err(json_err(StatusCode::CONFLICT, "no_age"));
    }
    {
        let mut g = backup_state();
        if g.0 {
            return Err(json_err(StatusCode::CONFLICT, "backup_busy"));
        }
        g.0 = true;
    }
    let db = st.qrd.db.clone();
    tokio::spawn(async move {
        let r = crate::backup::run(&db, &o).await;
        let line = match &r {
            Ok(p) => format!(
                "ok {}",
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
            Err(e) => format!("failed: {e}"),
        };
        match &r {
            Ok(_) => log::info!("admin console: backup {line}"),
            Err(_) => log::error!("admin console: backup {line}"),
        }
        let mut g = backup_state();
        *g = (
            false,
            Some(line),
            Some(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        );
    });
    Ok("started".to_owned())
}

/// `GET /admin/api/backups`: files in the backup directory, newest first,
/// the recipients' count and the console's last run.
pub(super) async fn backups_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let dir = backup_dir();
    let mut files: Vec<(String, std::time::SystemTime, u64)> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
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
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| b.1.cmp(&a.1));
    let items: Vec<Value> = files
        .iter()
        .map(|(n, t, s)| {
            json!({"file": n, "size": s,
                "at": chrono::DateTime::<chrono::Utc>::from(*t).format("%Y-%m-%dT%H:%M:%SZ").to_string()})
        })
        .collect();
    let o = crate::backup::service_opts(dir.clone());
    let recipients = crate::backup::check_recipients(&o.recipients).ok();
    let (running, last, at) = backup_state().clone();
    Json(json!({
        "dir": dir.display().to_string(),
        "items": items,
        "recipients": recipients,
        "recipients_file": o.recipients.display().to_string(),
        "age": o.age.is_file(),
        "running": running,
        "last": last,
        "last_at": at,
    }))
    .into_response()
}

// ------------------------------------------------------------------ reissue

/// `POST /admin/api/release/reissue {manifest (base64), sig, password}`: the
/// same installer with a new signature (`release reissue`, needed to promote
/// to stable since b35 and to renew a manifest before 180 days).
pub(super) async fn release_reissue(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let pw = body["password"].as_str().unwrap_or("");
    let act = "release_reissue";
    let u = match elevate::guard(&st, &headers, ip, pw, elevate::level(act)).await {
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
    let Ok(raw) = base64::decode(body["manifest"].as_str().unwrap_or("")) else {
        return json_err(StatusCode::BAD_REQUEST, "bad_manifest");
    };
    let sig = body["sig"].as_str().unwrap_or("").trim().to_owned();
    let dir = crate::qrd_update::release_dir();
    match crate::qrd_update::reissue_in(&st.qrd.db, &dir, &pk, &raw, &sig).await {
        Ok(msg) => {
            qrd::refresh_now(&st.qrd).await;
            oplog(&st, &u.name, ip, &headers, act, 2, &msg, "ok").await;
            alarm_later(
                &st,
                qrd::ALARM_ADMIN_ACTION,
                json!({"user": u.name, "action": act, "target": msg, "ip": ip.to_string()}),
                format!(
                    "【QRDesk】网页管理台操作：{} {act} {msg}，来自 {ip}",
                    u.name
                ),
                ip,
            );
            Json(json!({"ok": true, "action": act, "message": msg})).into_response()
        }
        Err(e) => {
            log::warn!(
                "admin console: release reissue by {} from {ip}: {e}",
                u.name
            );
            oplog(&st, &u.name, ip, &headers, act, 2, "", "reissue_failed").await;
            json_err_detail(StatusCode::BAD_REQUEST, "reissue_failed", &e)
        }
    }
}

// ------------------------------------------------------------------ certificates

fn cert_alarm(st: &AdminState, typ: i64, info: Value, text: String) {
    let qrd = st.qrd.clone();
    tokio::spawn(async move {
        qrd::record_server_alarm(&qrd, typ, info, text, String::new()).await;
    });
}

/// `GET /admin/api/cert/csr`: the pending request (CSR text, names, the
/// uploaded chain, the signing command; never the key).
pub(super) async fn cert_csr(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    Json(crate::certrenew::pending_view()).into_response()
}

/// `POST /admin/api/cert/upload {pem, password}`: the signed chain for the
/// pending key (L2). Answers the check list either way.
pub(super) async fn cert_upload(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, CERT_UPLOAD_LIMIT>,
) -> Response {
    let act = "cert_upload";
    let pw = body["password"].as_str().unwrap_or("");
    let u = match elevate::guard(&st, &headers, ip, pw, elevate::level(act)).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let pem = body["pem"].as_str().unwrap_or("");
    if pem.len() > crate::certrenew::UPLOAD_MAX {
        return json_err(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    }
    let r = crate::certrenew::upload(pem.as_bytes());
    let ok = r.is_ok();
    let checks = match r {
        Ok(c) | Err(c) => c,
    };
    let result = if ok { "ok" } else { "checks_failed" };
    let target = crate::certrenew::pending_name().unwrap_or_default();
    oplog(&st, &u.name, ip, &headers, act, 2, &target, result).await;
    crate::certrenew::record_event(&st.qrd.db, "upload", "api", "", "", "", &u.name, result, "")
        .await;
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        Json(
            json!({"ok": ok, "error": if ok { Value::Null } else { json!("checks_failed") },
            "checks": checks, "windows": elevate::view(&headers)}),
        ),
    )
        .into_response()
}

/// `GET /admin/api/config`: the service settings, their sources and what
/// waits for a restart.
pub(super) async fn config_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    Json(crate::svcconfig::view(&st.qrd.db).await).into_response()
}

/// `GET /admin/api/update-source`: the GitHub source, the last check and the offers.
pub(super) async fn update_source_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    Json(crate::update_source::view(&st.qrd.db).await).into_response()
}

/// Which certificate an ACME action is about: `"cert": "web"` for the browser
/// entrance's (only while it is on), otherwise the API's.
fn acme_slot(b: &Value) -> Result<Slot, Response> {
    match b["cert"].as_str() {
        None | Some("" | "api") => Ok(Slot::Api),
        Some("web") if crate::switches::web() => Ok(Slot::Web),
        Some(_) => Err(json_err(StatusCode::BAD_REQUEST, "bad_value")),
    }
}

/// `GET /admin/api/acme`: ACME settings and state.
pub(super) async fn acme_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    Json(crate::acme::view(&st.qrd.db).await).into_response()
}
