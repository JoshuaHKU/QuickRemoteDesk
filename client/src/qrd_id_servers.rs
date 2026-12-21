//! QRDesk S6b (doc 17 §3.3): primary and backup ID servers on the client.
//!
//! `custom-rendezvous-server` stays the primary; the option
//! [`QRD_ID_SERVERS`] lists the backups, from the server's signed caps
//! (`id_servers`, `src: "s"`) and from the settings page (`src: "m"`).
//!
//! * Registration and connection: `Config::get_rendezvous_servers` returns
//!   the primary followed by the backups. The service registers with each
//!   (one going down does not stop the others); a connection tries the
//!   primary for 3 s, then the backups.
//! * Account API: [`active_api`] is the primary's API base unless the primary
//!   failed (connection error or 5xx) and a backup answers; then the backup's,
//!   until the primary answers again (checked every 60 s). Tokens are mirrored
//!   between the two servers, so nobody signs in again.
//!
//! 客户端的主、备 ID 服务器（文档 17 §3.3）。`custom-rendezvous-server` 始终是主；选项
//! `QRD_ID_SERVERS` 列出备用，来源有两种：服务端签名过的能力应答（`src: "s"`）和设置页手工添加
//! （`src: "m"`）。
//!
//! - 登记：后台服务向每台都登记，一台挂掉不影响其他；连接时先试主 3 秒，再试备用。
//! - 账号接口：主服务器连不上或答 5xx、且某个备用能应答时，才换到备用，主恢复后换回（每 60 秒
//!   检查一次）；都不应答时仍用主。登录令牌在两台服务器间同步，所以不用重新登录。

use hbb_common::{
    config::{qrd_addr_key, qrd_parse_id_servers, Config, QrdIdServer, QRD_ID_SERVERS},
    log,
};
use std::{
    sync::{Condvar, Mutex, Once, RwLock},
    time::{Duration, Instant},
};

/// How often the primary is retried while a backup is in use.
const RETRY_PRIMARY: Duration = Duration::from_secs(60);
/// At most one check this often, however many requests fail.
const MIN_CHECK_GAP: Duration = Duration::from_secs(10);
/// How long one `/api/health` check may take.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(4);

lazy_static::lazy_static! {
    /// `(primary API base, backup API base)` while the backup is in use.
    static ref ACTIVE: RwLock<Option<(String, String)>> = Default::default();
    static ref WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
}

/// The option as this process sees it (the service owns `Config`; the UI
/// keeps its own copy of the options).
fn option(k: &str) -> String {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !crate::is_server() {
        return crate::ui_interface::get_option(k);
    }
    Config::get_option(k)
}

/// The backups, primary excluded.
pub fn backups() -> Vec<QrdIdServer> {
    let primary = option("custom-rendezvous-server");
    if primary.is_empty() {
        return vec![];
    }
    let pk = qrd_addr_key(&primary);
    qrd_parse_id_servers(&option(QRD_ID_SERVERS))
        .into_iter()
        .filter(|s| qrd_addr_key(&s.addr) != pk)
        .collect()
}

/// The API base of a backup: its own, else HTTPS on its port + 4.
pub fn api_of(s: &QrdIdServer) -> String {
    let a = s.api.trim().trim_end_matches('/');
    if !a.is_empty() {
        return a.to_owned();
    }
    let addr = s.addr.trim();
    let s4 = crate::increase_port(addr, 4);
    if s4 == addr {
        format!(
            "https://{}:{}",
            addr,
            hbb_common::config::RENDEZVOUS_PORT + 4
        )
    } else {
        format!("https://{s4}")
    }
}

/// The API bases of the backups (for `is_api_url`: the same strict client).
pub fn backup_api_bases() -> Vec<String> {
    backups().iter().map(api_of).collect()
}

/// The account API base to use now for `primary` (the configured one). A backup
/// that has been removed from the options is no longer used, so tokens do not
/// go to it.
///
/// `primary` 对应的账号接口现在该用哪个地址。备用已从配置里删掉时立即改回主，不会把令牌发给
/// 已移除的服务器。
pub fn active_api(primary: String) -> String {
    if primary.is_empty() {
        return primary;
    }
    let active = ACTIVE.read().ok().and_then(|g| g.clone());
    match active {
        Some((p, b)) if p == primary && backup_api_bases().contains(&b) => b,
        _ => primary,
    }
}

/// Whether a backup is in use; its API base.
pub fn using_backup() -> Option<String> {
    ACTIVE
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|x| x.1.clone()))
}

/// An account API request to `url` failed to connect or got a 5xx: check
/// whether to switch servers (no-op without backups).
///
/// 账号接口请求连不上或得到 5xx 时调用：让监视线程检查要不要换服务器。没有备用时什么都不做。
/// 这里不直接切换，切换与否由健康检查决定。
pub fn note_api_failure(url: &str) {
    if backups().is_empty() {
        return;
    }
    log::debug!("qrd_id_servers: API request to {url} failed");
    ensure_monitor();
    let (m, cv) = &*WAKE;
    if let Ok(mut w) = m.lock() {
        *w = true;
        cv.notify_all();
    }
}

/// The configured (primary) account API base.
fn primary_api() -> String {
    crate::common::get_api_server(option("api-server"), option("custom-rendezvous-server"))
}

/// Starts the monitor thread once per process.
fn ensure_monitor() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let r = std::thread::Builder::new()
            .name("qrd-id-servers".into())
            .spawn(monitor);
        if let Err(e) = r {
            log::error!("qrd_id_servers: cannot start the monitor: {e}");
        }
    });
}

/// Monitor thread: waits for a reported failure (or, while on a backup, for
/// the next primary retry) and runs `check`, at most once per `MIN_CHECK_GAP`.
///
/// 监视线程：等失败上报（正在用备用时还会定时醒来检查主服务器），醒来就运行 `check`；两次检查
/// 至少间隔 `MIN_CHECK_GAP`，失败再多也不会打爆服务器。
fn monitor() {
    let rt = match hbb_common::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log::error!("qrd_id_servers: no runtime: {e}");
            return;
        }
    };
    let mut last: Option<Instant> = None;
    loop {
        // Wait for a failure, or (on a backup) for the next primary retry.
        {
            let (m, cv) = &*WAKE;
            let Ok(mut w) = m.lock() else { return };
            let on_backup = using_backup().is_some();
            while !*w {
                if on_backup {
                    match cv.wait_timeout(w, RETRY_PRIMARY) {
                        Ok((g, t)) => {
                            w = g;
                            if t.timed_out() {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                } else {
                    match cv.wait(w) {
                        Ok(g) => w = g,
                        Err(_) => return,
                    }
                }
            }
            *w = false;
        }
        if let Some(t) = last {
            // C-02 (doc 39): one reading of the clock; reading it twice could
            // make the subtraction underflow (a panic that ends this thread).
            let wait = MIN_CHECK_GAP.saturating_sub(t.elapsed());
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
        }
        last = Some(Instant::now());
        rt.block_on(check());
    }
}

/// Primary answers: use it. Otherwise the first backup that answers.
///
/// 主服务器有应答就用主；否则用第一个有应答的备用；都没有应答也回到主。
async fn check() {
    let primary = primary_api();
    if primary.is_empty() {
        set_active(None);
        return;
    }
    if healthy(&primary).await {
        set_active(None);
        return;
    }
    for b in backup_api_bases() {
        if healthy(&b).await {
            set_active(Some((primary, b)));
            return;
        }
    }
    // Nothing answers: stay on (or go back to) the primary.
    set_active(None);
}

/// Switches the active API (`None` = primary; else `(primary, backup)`),
/// logging only real changes.
fn set_active(v: Option<(String, String)>) {
    if let Ok(mut g) = ACTIVE.write() {
        if *g != v {
            match &v {
                Some((p, b)) => log::warn!("account API: {p} unreachable, using the backup {b}"),
                None => log::info!("account API: back on the primary server"),
            }
            *g = v;
        }
    }
}

/// Whether `base` answers `GET /api/health` with a 2xx in time.
async fn healthy(base: &str) -> bool {
    let url = format!("{base}/api/health");
    let Ok(c) = crate::hbbs_http::create_api_client_async(&url) else {
        return false;
    };
    matches!(
        c.get(&url).timeout(HEALTH_TIMEOUT).send().await,
        Ok(r) if r.status().is_success()
    )
}

/// Whether an answer means "try another server": no answer, or a 5xx.
pub fn is_server_failure(status: Option<u16>) -> bool {
    match status {
        None => true,
        Some(s) => s >= 500,
    }
}

/// Merges the server's `id_servers` (signed caps) into the stored list:
/// entries from the server are replaced, hand-added ones kept. `None` when
/// nothing changes.
///
/// 把服务端给的 `id_servers` 并入已存的列表：来自服务端的旧条目整体替换，手工添加的保留；主服务器
/// 和重复地址不收。没有变化时返回 `None`（调用者不必写配置）。
pub fn merge_caps(stored: &str, from_caps: &[QrdIdServer], primary: &str) -> Option<String> {
    let old = qrd_parse_id_servers(stored);
    let pk = qrd_addr_key(primary);
    let mut out: Vec<QrdIdServer> = old.iter().filter(|s| s.src != "s").cloned().collect();
    for c in from_caps {
        let k = qrd_addr_key(&c.addr);
        if k == pk || out.iter().any(|s| qrd_addr_key(&s.addr) == k) {
            continue;
        }
        out.push(QrdIdServer {
            src: "s".into(),
            ..c.clone()
        });
    }
    if out == old {
        return None;
    }
    Some(if out.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&out).unwrap_or_default()
    })
}

/// Parses the caps `id_servers` field.
pub fn parse_caps(v: &serde_json::Value) -> Vec<QrdIdServer> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let addr = x["addr"].as_str()?.trim().to_owned();
                    if addr.is_empty() || addr.len() > 255 {
                        return None;
                    }
                    Some(QrdIdServer {
                        addr,
                        api: x["api"].as_str().unwrap_or("").trim().to_owned(),
                        name: x["name"].as_str().unwrap_or("").chars().take(64).collect(),
                        src: "s".into(),
                    })
                })
                .take(8)
                .collect()
        })
        .unwrap_or_default()
}

/// The service process stores the server's list. Callers pass only caps whose
/// signature was checked; without a primary server nothing is stored.
///
/// 后台服务进程保存服务端给的名单。调用者必须只传已验过签名的能力应答；没设主服务器时不保存。
pub fn note_caps(list: &[QrdIdServer]) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !crate::is_server() {
        return;
    }
    let primary = Config::get_option("custom-rendezvous-server");
    if primary.is_empty() {
        return;
    }
    if let Some(v) = merge_caps(&Config::get_option(QRD_ID_SERVERS), list, &primary) {
        log::info!("ID servers from the server: {} backup(s)", list.len());
        Config::set_option(QRD_ID_SERVERS.to_owned(), v);
    }
}

/// Settings page: the backups with a TCP check of each (`ms`, or -1).
pub fn status_json() -> String {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let list = backups();
        let res = std::thread::spawn(move || {
            let rt = hbb_common::tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            Some(rt.block_on(async move {
                let futs = list.into_iter().map(|s| async move {
                    let t = Instant::now();
                    let ok = hbb_common::socket_client::connect_tcp(
                        crate::check_port(&s.addr, hbb_common::config::RENDEZVOUS_PORT),
                        3_000,
                    )
                    .await
                    .is_ok();
                    serde_json::json!({
                        "addr": s.addr, "api": api_of(&s), "name": s.name, "src": s.src,
                        "ms": if ok { t.elapsed().as_millis() as i64 } else { -1 },
                    })
                });
                hbb_common::futures::future::join_all(futs).await
            }))
        })
        .join()
        .ok()
        .flatten()
        .unwrap_or_default();
        return serde_json::json!({"items": res, "active_api": using_backup()}).to_string();
    }
    #[allow(unreachable_code)]
    "{}".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(addr: &str, src: &str) -> QrdIdServer {
        QrdIdServer {
            addr: addr.into(),
            src: src.into(),
            ..Default::default()
        }
    }

    #[test]
    fn caps_merge_keeps_manual_entries() {
        let stored = serde_json::to_string(&vec![
            s("m.example:41116", "m"),
            s("old.example:41116", "s"),
        ])
        .unwrap();
        let caps = vec![
            s("rd2.example:41116", "s"),
            s("rd.example:41116", "s"),
            s("m.example:41116", "s"),
        ];
        let v = merge_caps(&stored, &caps, "rd.example:41116").unwrap();
        let got = qrd_parse_id_servers(&v);
        assert_eq!(
            got,
            vec![s("m.example:41116", "m"), s("rd2.example:41116", "s")]
        );
        assert_eq!(merge_caps(&v, &caps, "rd.example:41116"), None);
        // The server dropped its list: only the manual entry stays.
        let v2 = merge_caps(&v, &[], "rd.example:41116").unwrap();
        assert_eq!(qrd_parse_id_servers(&v2), vec![s("m.example:41116", "m")]);
        assert_eq!(merge_caps("", &[], "rd.example:41116"), None);
    }

    #[test]
    fn caps_field_parses() {
        let v = serde_json::json!([{"id": 1, "name": "st", "addr": "[2409::1]:41116", "api": "https://[2409::1]:41120"},
            {"addr": ""}, {"name": "x"}]);
        let l = parse_caps(&v);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].src, "s");
        assert_eq!(api_of(&l[0]), "https://[2409::1]:41120");
        assert_eq!(
            api_of(&s("rd2.example.com:41116", "m")),
            "https://rd2.example.com:41120"
        );
        assert!(
            is_server_failure(None)
                && is_server_failure(Some(502))
                && !is_server_failure(Some(401))
        );
    }
}
