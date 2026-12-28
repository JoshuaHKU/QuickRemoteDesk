//! Console: new device keys waiting for a release, and `QRD_REG_PROOF` (doc 72 §6.2, §6.4, §6.6).
//!
//! 管理台：等待放行的新设备密钥，以及 `QRD_REG_PROOF`（设计 72 §6.2、§6.4、§6.6）。

use super::*;
use crate::rekey::{self, Refused};

/// Clients from this build on prove their key.
const PROVES_FROM: i64 = 81;

/// `GET /admin/api/rekey`: the requests, the mode, and what stands in the way of `change`.
pub(super) async fn rekey_view(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let mut out = match rekey::view(&st.qrd).await {
        Ok(v) => v,
        Err(e) => return db_error(&e),
    };
    let d = match views::device_data(&st).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    // Hints only (§6.2): devices in use that cannot prove their key yet.
    let since = chrono::Utc::now().timestamp() - 30 * 86_400;
    let old: Vec<Value> = d
        .rows
        .iter()
        .filter(|r| {
            r["online"] == true || r["last_seen"].as_str().map_or(0, views::parse_ts) >= since
        })
        .filter(|r| r["build"].as_i64().unwrap_or(0) < PROVES_FROM)
        .map(|r| json!({"id": r["id"], "name": r["name"], "build": r["build"]}))
        .collect();
    let proofs = &st.qrd.pm.proofs;
    let peer = crate::cluster::enabled().then(crate::cluster::status);
    out["mode"] = json!(proofs.mode().as_str());
    out["backup"] = json!(crate::cluster::is_backup());
    // In a pair the two must agree: say so when they do not.
    out["peer_mode"] = json!(peer.and_then(|s| s.peer_reg_proof));
    out["blocked"] = json!(crate::svcconfig::change_blocked_here(&st.qrd.db).await);
    out["counts"] = proofs.counts();
    out["old_clients"] = json!(old);
    Json(out).into_response()
}

fn new_key(b: &Value) -> Result<Vec<u8>, Response> {
    base64::decode(b["pk"].as_str().unwrap_or(""))
        .ok()
        .filter(|k| k.len() == 32)
        .ok_or_else(|| json_err(StatusCode::BAD_REQUEST, "bad_value"))
}

/// The four writes about device keys; what they return goes into the operation log.
pub(super) async fn apply(
    st: &AdminState,
    act: &str,
    b: &Value,
    ip: IpAddr,
) -> Result<String, Response> {
    let id = b["id"].as_str().unwrap_or("").trim();
    let db = &st.qrd.db;
    let gone = || json_err(StatusCode::NOT_FOUND, "no_rekey");
    match act {
        "rekey_release" => {
            let pk = new_key(b)?;
            match rekey::release(&st.qrd.pm, id, &pk, None, &ip.to_string()).await {
                Ok(()) => Ok(format!("{id} {}", crate::regproof::fingerprint(&pk))),
                Err(Refused::Backup) => Err(json_err(StatusCode::CONFLICT, "backup_readonly")),
                Err(Refused::NotThere) => Err(gone()),
                Err(Refused::Db(e)) => Err(db_error(&e)),
            }
        }
        "rekey_drop" => {
            let pk = new_key(b)?;
            match rekey::discard(&st.qrd.pm, id, &pk).await {
                Ok(true) => Ok(format!("{id} {}", crate::regproof::fingerprint(&pk))),
                Ok(false) => Err(gone()),
                Err(e) => Err(db_error(&e)),
            }
        }
        "device_rekey_once" => match db.get_peer(id).await {
            Ok(Some(_)) => match rekey::waiting_keys(&st.qrd.pm, id).await {
                // Which of them is the device? Only the fingerprint tells, so that is a release.
                Ok(k) if k.len() > 1 => Err(json_err(StatusCode::CONFLICT, "several_rekeys")),
                // The administrator has seen this very fingerprint, or that nothing waits.
                Ok(k) if k.first().map(base64::encode).as_deref() != b["pk"].as_str() => {
                    Err(json_err(StatusCode::CONFLICT, "rekey_waits"))
                }
                Ok(k) => {
                    st.qrd.pm.proofs.allow_once(id, k.first().copied());
                    Ok(k.first().map_or_else(
                        || id.to_owned(),
                        |k| format!("{id} {}", crate::regproof::fingerprint(k)),
                    ))
                }
                Err(e) => Err(db_error(&e)),
            },
            Ok(None) => Err(json_err(StatusCode::NOT_FOUND, "no_device")),
            Err(e) => Err(db_error(&e)),
        },
        _ => match st.qrd.pm.proofs.reset(db).await {
            Ok(n) => Ok(format!("{n} proof(s)")),
            Err(e) => Err(db_error(&e)),
        },
    }
}
