//! New versions from GitHub Releases (doc 34 §6).
//!
//! Every `interval_h` hours (1–72, default 12) the server reads the Releases
//! of the configured repository. A release that carries an update index
//! (`*-update.json`, written by `publish.py public`) names a signed manifest
//! per platform. For the platforms this server already distributes, the
//! manifest and signature (a few KB) are fetched and verified with the
//! server's own release public key, the same check as `release add`:
//!
//! * `ok` -- signature valid, not expired: an admin may accept it, after which
//!   the installer is downloaded, checked against the manifest (size,
//!   SHA-256, signature again) and published like `release add`;
//! * `notify` -- the index names another key (an internal server and a
//!   public release), the server has no key, or the release has no index;
//! * `expired` -- issued more than 180 days ago, waiting for the maintainer;
//! * `bad_sig` -- the signature does not verify (alarm 2020: the release was
//!   tampered with or published wrongly).
//!
//! Nothing is published without an admin (doc 34 §10 N3). Trust comes from
//! the signature only: the index, the release text and a mirror can withhold
//! versions but not forge an installer. Requests carry no information about
//! the server beyond `User-Agent: QRDeskServer/<version>`.
//!
//! 定期查看 GitHub 发布页的新版本。清单和签名用本服务器的发布公钥核对，与
//! `release add` 是同一套检查；没有管理员点“接受”，绝不会自动发布。
//! 信任只来自签名：索引、发布说明和镜像站最多能隐瞒新版本，不能伪造安装包。

use crate::database::Database;
use crate::qrd::{self, QrdState};
use crate::qrd_update;
use hbb_common::{log, tokio};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;
use std::ops::DerefMut;
use std::time::Duration;

/// Alarm: a release's manifest signature does not verify.
pub const ALARM_BAD_SIG: i64 = 2020;
/// Alarm: a new version can be published (info, pushed once per build).
pub const ALARM_NEW_VERSION: i64 = 2021;

pub const DEFAULT_REPO: &str = "JoshuaHKU/QuickRemoteDesk";
pub const DEFAULT_INTERVAL_H: i64 = 12;
/// Largest index, manifest or signature fetched.
pub const SMALL_MAX: usize = 64 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const SMALL_TIMEOUT: Duration = Duration::from_secs(20);
/// "Check now" at most this often.
const CHECK_NOW_MIN: Duration = Duration::from_secs(60);
/// Hosts a download may be redirected to (plus the mirror's).
const ALLOWED_HOSTS: [&str; 4] = [
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// The update source (one GitHub repository).
#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub id: i64,
    pub repo: String,
    pub mirror: Option<String>,
    pub include_pre: bool,
    pub interval_h: i64,
    pub enabled: bool,
    pub etag: Option<String>,
    pub checked_at: Option<i64>,
    pub last_error: Option<String>,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            id: 0,
            repo: DEFAULT_REPO.to_owned(),
            mirror: None,
            include_pre: false,
            interval_h: DEFAULT_INTERVAL_H,
            enabled: false,
            etag: None,
            checked_at: None,
            last_error: None,
        }
    }
}

/// `owner/repo` as GitHub allows it.
pub fn valid_repo(r: &str) -> bool {
    let mut parts = r.split('/');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && !p.starts_with('.')
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

/// A mirror prefix: an https URL without query or fragment.
pub fn valid_mirror(m: &str) -> bool {
    url_host(m).is_some() && m.starts_with("https://") && !m.contains(['?', '#', ' '])
}

fn url_host(u: &str) -> Option<String> {
    reqwest::Url::parse(u)
        .ok()?
        .host_str()
        .map(|h| h.to_ascii_lowercase())
}

/// Hex SHA-256 prefix of a release public key, as the index names it.
pub fn key_id(pk: &[u8]) -> String {
    qrd::hex(&sodiumoxide::crypto::hash::sha256::hash(pk).0)[..16].to_owned()
}

// ------------------------------------------------------------------ storage

pub async fn source(db: &Database) -> Source {
    let r = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select id, repo, mirror, include_pre, interval_h, enabled, etag, checked_at, last_error
                 from qrd_update_source where kind = 'github' order by id limit 1",
            )
            .fetch_optional(c.deref_mut())
            .await?)
        })
        .await;
    match r {
        Ok(Some(r)) => Source {
            id: r.get("id"),
            repo: r.get("repo"),
            mirror: r
                .try_get::<Option<String>, _>("mirror")
                .ok()
                .flatten()
                .filter(|m| !m.is_empty()),
            include_pre: r.get::<i64, _>("include_pre") != 0,
            interval_h: r.get("interval_h"),
            enabled: r.get::<i64, _>("enabled") != 0,
            etag: r.try_get("etag").ok().flatten(),
            checked_at: r.try_get("checked_at").ok().flatten(),
            last_error: r.try_get("last_error").ok().flatten(),
        },
        _ => Source::default(),
    }
}

/// Saves the settings (creates the row the first time); clears the ETag so
/// the next check reads everything again.
pub async fn save_source(db: &Database, s: &Source) -> hbb_common::ResultType<i64> {
    let s = s.clone();
    db.with_conn(|mut c| async move {
        let id: Option<(i64,)> = sqlx::query_as("select id from qrd_update_source where kind = 'github' order by id limit 1")
            .fetch_optional(c.deref_mut())
            .await?;
        let id = match id {
            Some((id,)) => {
                sqlx::query(
                    "update qrd_update_source set repo = ?, mirror = ?, include_pre = ?, interval_h = ?,
                       enabled = ?, etag = null where id = ?",
                )
                .bind(&s.repo)
                .bind(&s.mirror)
                .bind(s.include_pre as i64)
                .bind(s.interval_h)
                .bind(s.enabled as i64)
                .bind(id)
                .execute(c.deref_mut())
                .await?;
                id
            }
            None => sqlx::query(
                "insert into qrd_update_source(kind, repo, mirror, include_pre, interval_h, enabled)
                 values('github', ?, ?, ?, ?, ?)",
            )
            .bind(&s.repo)
            .bind(&s.mirror)
            .bind(s.include_pre as i64)
            .bind(s.interval_h)
            .bind(s.enabled as i64)
            .execute(c.deref_mut())
            .await?
            .last_insert_rowid(),
        };
        Ok(id)
    })
    .await
}

async fn note_checked(db: &Database, id: i64, etag: Option<&str>, err: Option<&str>) {
    let (etag, err) = (
        etag.map(str::to_owned),
        err.map(|e| e.chars().take(300).collect::<String>()),
    );
    let _ = db
        .with_conn(|mut c| async move {
            sqlx::query(
                "update qrd_update_source set checked_at = ?, last_error = ?, etag = coalesce(?, etag) where id = ?",
            )
            .bind(chrono::Utc::now().timestamp())
            .bind(&err)
            .bind(&etag)
            .bind(id)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await;
}

/// One candidate version for one platform and channel.
#[derive(Clone, Debug, Default)]
pub struct Offer {
    pub tag: String,
    pub published_at: String,
    pub platform: String,
    pub build: i64,
    pub version: String,
    pub channel: String,
    pub file: String,
    pub size: i64,
    pub sha256: String,
    pub manifest_url: String,
    pub sig_url: String,
    pub file_url: String,
    pub notes: String,
    pub usable: String,
    pub reason: String,
}

/// Records an offer; `true` when it is new (not seen before). A known offer
/// keeps its state (ignored, published, ...) but its check result is updated.
async fn upsert_offer(db: &Database, source_id: i64, o: &Offer) -> bool {
    let o = o.clone();
    db.with_conn(|mut c| async move {
        let n = sqlx::query(
            "insert or ignore into qrd_update_offer(source_id, tag, published_at, platform, build, version, channel,
               file, size, sha256, manifest_url, sig_url, file_url, notes, usable, reason)
             values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(source_id)
        .bind(&o.tag)
        .bind(&o.published_at)
        .bind(&o.platform)
        .bind(o.build)
        .bind(&o.version)
        .bind(&o.channel)
        .bind(&o.file)
        .bind(o.size)
        .bind(&o.sha256)
        .bind(&o.manifest_url)
        .bind(&o.sig_url)
        .bind(&o.file_url)
        .bind(&o.notes)
        .bind(&o.usable)
        .bind(&o.reason)
        .execute(c.deref_mut())
        .await?
        .rows_affected();
        if n == 0 {
            sqlx::query(
                "update qrd_update_offer set usable = ?, reason = ?, manifest_url = ?, sig_url = ?, file_url = ?,
                   size = ?, sha256 = ?, notes = ?
                 where source_id = ? and platform = ? and build = ? and channel = ?",
            )
            .bind(&o.usable)
            .bind(&o.reason)
            .bind(&o.manifest_url)
            .bind(&o.sig_url)
            .bind(&o.file_url)
            .bind(o.size)
            .bind(&o.sha256)
            .bind(&o.notes)
            .bind(source_id)
            .bind(&o.platform)
            .bind(o.build)
            .bind(&o.channel)
            .execute(c.deref_mut())
            .await?;
        }
        Ok(n == 1)
    })
    .await
    .unwrap_or(false)
}

/// Offers, newest first.
pub async fn offers(db: &Database) -> Vec<Value> {
    db.with_conn(|mut c| async move {
        let rows = sqlx::query(
            "select id, tag, published_at, platform, build, version, channel, file, size, sha256, notes,
                    usable, reason, state, decided_by, decided_at, seen_at
             from qrd_update_offer order by build desc, platform limit 100",
        )
        .fetch_all(c.deref_mut())
        .await?;
        let tasks = TASKS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(rows
            .iter()
            .map(|r| {
                let id: i64 = r.get("id");
                let s = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
                let t = tasks.get(&id);
                json!({
                    "id": id, "tag": s("tag"), "published_at": s("published_at"), "platform": s("platform"),
                    "build": r.get::<i64, _>("build"), "version": s("version"), "channel": s("channel"),
                    "file": s("file"), "size": r.try_get::<Option<i64>, _>("size").ok().flatten(),
                    "sha256": s("sha256"), "notes": s("notes"), "usable": s("usable"), "reason": s("reason"),
                    "state": s("state"), "decided_by": s("decided_by"),
                    "progress": t.map(|t| json!({"done": t.0, "total": t.1})),
                })
            })
            .collect())
    })
    .await
    .unwrap_or_default()
}

async fn set_state(db: &Database, id: i64, state: &str, reason: Option<&str>, by: Option<&str>) {
    let (state, reason, by) = (
        state.to_owned(),
        reason.map(str::to_owned),
        by.map(str::to_owned),
    );
    let _ = db
        .with_conn(|mut c| async move {
            sqlx::query(
                "update qrd_update_offer set state = ?, reason = coalesce(?, reason),
                   decided_by = coalesce(?, decided_by),
                   decided_at = case when ? is null then decided_at else current_timestamp end
                 where id = ?",
            )
            .bind(&state)
            .bind(&reason)
            .bind(&by)
            .bind(&by)
            .bind(id)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await;
}

// ------------------------------------------------------------------ HTTP

lazy_static::lazy_static! {
    /// offer id -> (bytes done, total) of the running download.
    static ref TASKS: std::sync::Mutex<HashMap<i64, (u64, u64)>> = Default::default();
    static ref LAST_CHECK_NOW: std::sync::Mutex<Option<std::time::Instant>> = Default::default();
    /// The last check's summary per release, for the page.
    static ref SUMMARY: std::sync::Mutex<Vec<Value>> = Default::default();
    /// Only one download at a time.
    static ref DOWNLOADING: tokio::sync::Mutex<()> = tokio::sync::Mutex::new(());
}

#[cfg(test)]
lazy_static::lazy_static! {
    /// Tests: the API base (a local server) instead of https://api.github.com.
    pub static ref TEST_API: std::sync::Mutex<Option<String>> = Default::default();
}

fn api_base() -> String {
    #[cfg(test)]
    if let Some(b) = TEST_API.lock().unwrap().clone() {
        return b;
    }
    "https://api.github.com".to_owned()
}

/// `url` through the mirror prefix (`<mirror>/<url>`), when one is set.
fn via_mirror(s: &Source, url: &str) -> String {
    match &s.mirror {
        Some(m) => format!("{}/{url}", m.trim_end_matches('/')),
        None => url.to_owned(),
    }
}

/// Hosts an update may be fetched from: the built-in list or the configured mirror (SSRF guard,
/// also applied to redirects).
///
/// 允许下载更新的主机：内置名单或配置的镜像（防 SSRF，重定向也检查）。
fn host_allowed(host: &str, mirror_host: Option<&str>) -> bool {
    #[cfg(test)]
    if host == "127.0.0.1" {
        return true;
    }
    ALLOWED_HOSTS.contains(&host) || Some(host) == mirror_host
}

fn client(s: &Source, timeout: Duration) -> Result<reqwest::Client, String> {
    let mirror_host = s.mirror.as_deref().and_then(url_host);
    let policy = reqwest::redirect::Policy::custom(move |a| {
        let ok = a
            .url()
            .host_str()
            .is_some_and(|h| host_allowed(&h.to_ascii_lowercase(), mirror_host.as_deref()))
            && (a.url().scheme() == "https" || cfg!(test));
        if !ok {
            a.error("redirect to a host that is not allowed")
        } else if a.previous().len() > 8 {
            a.error("too many redirects")
        } else {
            a.follow()
        }
    });
    reqwest::Client::builder()
        .user_agent(format!("QRDeskServer/{}", crate::version::VERSION))
        .redirect(policy)
        .timeout(timeout)
        .build()
        .map_err(|e| e.to_string())
}

/// Only HTTPS to an allowed host (GitHub's or the configured mirror's), so an index
/// cannot point the server somewhere else.
///
/// 只许用 HTTPS 访问允许的主机（GitHub 或所配置的镜像），索引不能把服务器引到别处。
fn check_url(s: &Source, u: &str) -> Result<(), String> {
    let mirror_host = s.mirror.as_deref().and_then(url_host);
    let host = url_host(u).ok_or_else(|| format!("bad URL {u}"))?;
    if !host_allowed(&host, mirror_host.as_deref()) || !(u.starts_with("https://") || cfg!(test)) {
        return Err(format!("URL host not allowed: {host}"));
    }
    Ok(())
}

/// GET a small document (≤ [`SMALL_MAX`]).
async fn get_small(s: &Source, url: &str) -> Result<Vec<u8>, String> {
    let url = via_mirror(s, url);
    check_url(s, &url)?;
    let mut r = client(s, SMALL_TIMEOUT)?
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status().as_u16()));
    }
    let mut out = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        out.extend_from_slice(&chunk);
        if out.len() > SMALL_MAX {
            return Err("document too large".to_owned());
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ check

/// What one check found.
#[derive(Debug, Default)]
pub struct CheckResult {
    pub not_modified: bool,
    pub releases: usize,
    pub offers: usize,
    pub new_usable: Vec<Offer>,
    pub bad_sig: Vec<Offer>,
}

/// Platforms this server distributes, with the newest build per channel.
async fn local_builds(db: &Database) -> HashMap<String, HashMap<String, i64>> {
    db.with_conn(|mut c| async move {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "select platform, channel, max(build) from qrd_release group by platform, channel",
        )
        .fetch_all(c.deref_mut())
        .await?;
        let mut m: HashMap<String, HashMap<String, i64>> = HashMap::new();
        for (p, ch, b) in rows {
            m.entry(p).or_default().insert(ch, b);
        }
        Ok(m)
    })
    .await
    .unwrap_or_default()
}

/// Reads the Releases and records the offers (doc 34 §6.3).
pub async fn check(db: &Database) -> Result<CheckResult, String> {
    let s = source(db).await;
    let r = check_inner(db, &s).await;
    match &r {
        Ok(_) => {}
        Err(e) => {
            log::warn!("update source {}: {e}", s.repo);
            note_checked(db, s.id, None, Some(e)).await;
        }
    }
    r
}

async fn check_inner(db: &Database, s: &Source) -> Result<CheckResult, String> {
    if s.id == 0 {
        return Err("no update source configured".to_owned());
    }
    let url = format!("{}/repos/{}/releases?per_page=10", api_base(), s.repo);
    let url = via_mirror(s, &url);
    check_url(s, &url)?;
    let mut req = client(s, SMALL_TIMEOUT)?
        .get(&url)
        .header("Accept", "application/vnd.github+json");
    if let Some(e) = &s.etag {
        req = req.header("If-None-Match", e);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let mut out = CheckResult::default();
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        note_checked(db, s.id, None, None).await;
        out.not_modified = true;
        return Ok(out);
    }
    if !resp.status().is_success() {
        return Err(format!("GitHub answered HTTP {}", resp.status().as_u16()));
    }
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    if body.len() > 4 * 1024 * 1024 {
        return Err("release list too large".to_owned());
    }
    let list: Vec<Value> =
        serde_json::from_slice(&body).map_err(|e| format!("release list: {e}"))?;
    let pk = qrd_update::server_release_pubkey().ok();
    let local_kid = pk.as_ref().map(|k| key_id(&k.0));
    let local = local_builds(db).await;
    let mut summary = Vec::new();
    for rel in list.iter().take(10) {
        if rel["draft"].as_bool().unwrap_or(false) {
            continue;
        }
        let pre = rel["prerelease"].as_bool().unwrap_or(false);
        if pre && !s.include_pre {
            continue;
        }
        out.releases += 1;
        let tag = rel["tag_name"].as_str().unwrap_or("").to_owned();
        let published = rel["published_at"].as_str().unwrap_or("").to_owned();
        let notes: String = rel["body"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(4000)
            .collect();
        let assets: HashMap<String, (String, i64)> = rel["assets"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        Some((
                            x["name"].as_str()?.to_owned(),
                            (
                                x["browser_download_url"].as_str()?.to_owned(),
                                x["size"].as_i64().unwrap_or(0),
                            ),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let has_server = assets
            .keys()
            .any(|n| n.contains("server") && n.ends_with(".tar.gz"));
        let mut rs = json!({"tag": tag, "published_at": published, "prerelease": pre, "server_asset": has_server});
        let Some((_, (index_url, _))) = assets.iter().find(|(n, _)| n.ends_with("-update.json"))
        else {
            rs["status"] = json!("no_index");
            summary.push(rs);
            continue;
        };
        let index: Value = match get_small(s, index_url)
            .await
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        {
            Ok(v) => v,
            Err(e) => {
                rs["status"] = json!("index_error");
                rs["error"] = json!(e);
                summary.push(rs);
                continue;
            }
        };
        let kid = index["key_id"].as_str().unwrap_or("").to_owned();
        let key_reason = match &local_kid {
            None => Some("no_pubkey"),
            Some(k) if *k != kid => Some("key_mismatch"),
            _ => None,
        };
        rs["status"] = json!(key_reason.unwrap_or("indexed"));
        rs["key_id"] = json!(kid);
        let mut platforms = Vec::new();
        for p in index["platforms"].as_array().cloned().unwrap_or_default() {
            let platform = p["platform"].as_str().unwrap_or("").to_owned();
            let build = p["build"].as_i64().unwrap_or(0);
            let channel = p["channel"].as_str().unwrap_or("").to_owned();
            platforms.push(json!({"platform": platform, "build": build, "channel": channel}));
            let Some(have) = local.get(&platform) else {
                continue;
            };
            // Newer than this channel's latest; or the stable manifest of a
            // build published on test (promotion, applied as a reissue).
            let newest_any = have.values().copied().max().unwrap_or(0);
            let promote = channel == "stable"
                && have.get("test").copied() == Some(build)
                && have.get("stable").copied().unwrap_or(0) < build;
            if build <= newest_any && !promote {
                continue;
            }
            let name = |k: &str| p[k].as_str().unwrap_or("").to_owned();
            let (Some((murl, _)), Some((surl, _)), Some((furl, fsize))) = (
                assets.get(&name("manifest")),
                assets.get(&name("sig")),
                assets.get(&name("file")),
            ) else {
                continue;
            };
            let mut o = Offer {
                tag: tag.clone(),
                published_at: published.clone(),
                platform: platform.clone(),
                build,
                version: name("version"),
                channel: channel.clone(),
                file: name("file"),
                size: *fsize,
                manifest_url: murl.clone(),
                sig_url: surl.clone(),
                file_url: furl.clone(),
                notes: notes.clone(),
                ..Default::default()
            };
            match (key_reason, &pk) {
                (Some(_), _) | (None, None) => {
                    o.usable = "notify".into();
                    o.reason = key_reason.unwrap_or("no_pubkey").into();
                }
                (None, Some(pk)) => {
                    let fetched = match (get_small(s, murl).await, get_small(s, surl).await) {
                        (Ok(m), Ok(sig)) => {
                            Ok((m, String::from_utf8_lossy(&sig).trim().to_owned()))
                        }
                        (Err(e), _) | (_, Err(e)) => Err(e),
                    };
                    match fetched {
                        Err(e) => {
                            o.usable = "notify".into();
                            o.reason = format!("fetch: {e}");
                        }
                        Ok((raw, sig)) => match classify(pk, &raw, &sig, &o) {
                            Ok(m) => {
                                o.usable = "ok".into();
                                o.reason = if promote {
                                    "promote".into()
                                } else {
                                    String::new()
                                };
                                o.sha256 = m.sha256;
                                o.size = m.size;
                                o.version = m.version;
                            }
                            Err((usable, why)) => {
                                o.usable = usable.into();
                                o.reason = why;
                            }
                        },
                    }
                }
            }
            if upsert_offer(db, s.id, &o).await && o.usable == "ok" {
                out.new_usable.push(o.clone());
            }
            if o.usable == "bad_sig" {
                out.bad_sig.push(o.clone());
            }
            out.offers += 1;
        }
        rs["platforms"] = json!(platforms);
        summary.push(rs);
    }
    *SUMMARY.lock().unwrap_or_else(|e| e.into_inner()) = summary;
    note_checked(db, s.id, etag.as_deref(), None).await;
    Ok(out)
}

/// A fetched manifest against the server's key and the index entry.
fn classify(
    pk: &sodiumoxide::crypto::sign::PublicKey,
    raw: &[u8],
    sig: &str,
    o: &Offer,
) -> Result<qrd_update::Manifest, (&'static str, String)> {
    if !qrd_update::verify_release(pk, raw, sig) {
        return Err(("bad_sig", "signature does not verify".into()));
    }
    let m = qrd_update::parse_manifest(raw).map_err(|e| ("bad_sig", e))?;
    if m.platform != o.platform || m.build != o.build || m.channel != o.channel || m.file != o.file
    {
        return Err(("bad_sig", "manifest does not match the index".into()));
    }
    if let Err(e) = qrd_update::check_issued(&m, chrono::Utc::now().timestamp()) {
        return Err(("expired", e));
    }
    if m.size as u64 > crate::admin::UPLOAD_MAX as u64 {
        return Err(("notify", "installer larger than the upload limit".into()));
    }
    Ok(m)
}

/// Alarms for what a check found (2021 once per new usable build, 2020 for
/// a bad signature).
pub async fn alarms(state: &QrdState, r: &CheckResult) {
    for o in &r.new_usable {
        qrd::record_server_alarm(
            state,
            ALARM_NEW_VERSION,
            json!({"tag": o.tag, "platform": o.platform, "build": o.build, "channel": o.channel}),
            format!(
                "【QRDesk】GitHub 有可发布的新版本：{} {} build {}（{}渠道），请在管理台“版本”页确认",
                o.tag, o.platform, o.build, o.channel
            ),
            String::new(),
        )
        .await;
    }
    for o in &r.bad_sig {
        qrd::record_server_alarm(
            state,
            ALARM_BAD_SIG,
            json!({"tag": o.tag, "platform": o.platform, "build": o.build, "reason": o.reason}),
            format!(
                "【QRDesk】GitHub 版本 {} {} build {} 的签名校验失败（{}），可能被篡改，未发布",
                o.tag, o.platform, o.build, o.reason
            ),
            String::new(),
        )
        .await;
    }
}

/// Every 10 minutes: check when due (not on a backup server, not with
/// `QRD_UPDATE=N`, not while the source is off).
pub fn spawn(state: QrdState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            let s = source(&state.db).await;
            let due = s.enabled
                && qrd_update::enabled()
                && !crate::cluster::is_backup()
                && s.checked_at.map_or(true, |t| {
                    chrono::Utc::now().timestamp() - t >= s.interval_h * 3600
                });
            if due {
                if let Ok(r) = check(&state.db).await {
                    alarms(&state, &r).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });
}

/// "Check now" (L1): at most once a minute.
pub async fn check_now(state: &QrdState) -> Result<String, &'static str> {
    if crate::cluster::is_backup() {
        return Err("backup_readonly");
    }
    // Nothing saved yet: say so instead of a bare "check failed".
    if source(&state.db).await.id == 0 {
        return Err("no_source");
    }
    {
        let mut g = LAST_CHECK_NOW.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_some_and(|t| t.elapsed() < CHECK_NOW_MIN) {
            return Err("too_soon");
        }
        *g = Some(std::time::Instant::now());
    }
    match check(&state.db).await {
        Ok(r) => {
            alarms(state, &r).await;
            Ok(if r.not_modified {
                "not modified".to_owned()
            } else {
                format!("{} release(s), {} offer(s)", r.releases, r.offers)
            })
        }
        Err(_) => Err("check_failed"),
    }
}

// ------------------------------------------------------------------ accept

async fn offer_row(db: &Database, id: i64) -> Option<(Offer, String)> {
    db.with_conn(|mut c| async move {
        let r = sqlx::query(
            "select tag, platform, build, version, channel, file, size, sha256, manifest_url, sig_url, file_url,
                    usable, reason, state from qrd_update_offer where id = ?",
        )
        .bind(id)
        .fetch_optional(c.deref_mut())
        .await?;
        Ok(r.map(|r| {
            let s = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten().unwrap_or_default();
            (
                Offer {
                    tag: s("tag"),
                    platform: s("platform"),
                    build: r.get("build"),
                    version: s("version"),
                    channel: s("channel"),
                    file: s("file"),
                    size: r.try_get::<Option<i64>, _>("size").ok().flatten().unwrap_or(0),
                    sha256: s("sha256"),
                    manifest_url: s("manifest_url"),
                    sig_url: s("sig_url"),
                    file_url: s("file_url"),
                    usable: s("usable"),
                    reason: s("reason"),
                    ..Default::default()
                },
                s("state"),
            )
        }))
    })
    .await
    .ok()
    .flatten()
}

/// "Ignore this version" (L1).
pub async fn ignore(db: &Database, id: i64, by: &str) -> Result<String, &'static str> {
    let (o, state) = offer_row(db, id).await.ok_or("no_offer")?;
    if matches!(state.as_str(), "published" | "downloading" | "verifying") {
        return Err("offer_busy");
    }
    set_state(db, id, "ignored", None, Some(by)).await;
    Ok(format!("{} {} build {}", o.tag, o.platform, o.build))
}

/// "Download and publish" (L2): starts the background task.
///
/// 只有签名核对通过（`ok`）的版本才能接受；同一时间只下载一个，备用服务器只读。
pub async fn accept(state: &QrdState, id: i64, by: &str) -> Result<String, &'static str> {
    if crate::cluster::is_backup() {
        return Err("backup_readonly");
    }
    let (o, st) = offer_row(&state.db, id).await.ok_or("no_offer")?;
    if o.usable != "ok" {
        return Err("not_usable");
    }
    if !matches!(st.as_str(), "new" | "failed" | "ignored") {
        return Err("offer_busy");
    }
    let lock: &'static tokio::sync::Mutex<()> = &DOWNLOADING;
    let Ok(guard) = lock.try_lock() else {
        return Err("download_busy");
    };
    set_state(&state.db, id, "queued", Some(""), Some(by)).await;
    let state = state.clone();
    let by = by.to_owned();
    let what = format!("{} {} build {} ({})", o.tag, o.platform, o.build, o.channel);
    tokio::spawn(async move {
        let _g = guard;
        let r = run_task(&state, id, &o).await;
        TASKS.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        match r {
            Ok(msg) => {
                log::info!("update from GitHub published by {by}: {msg}");
                set_state(&state.db, id, "published", Some(&msg), None).await;
                qrd::refresh_now(&state).await;
                qrd::record_server_alarm(
                    &state,
                    qrd::ALARM_ADMIN_ACTION,
                    json!({"user": by, "action": "update_offer_accept", "target": msg}),
                    format!("【QRDesk】网页管理台操作：{by} 从 GitHub 发布了 {msg}"),
                    String::new(),
                )
                .await;
            }
            Err(e) => {
                log::warn!(
                    "update from GitHub failed ({} build {}): {e}",
                    o.platform,
                    o.build
                );
                set_state(&state.db, id, "failed", Some(&e), None).await;
            }
        }
    });
    Ok(what)
}

async fn run_task(state: &QrdState, id: i64, o: &Offer) -> Result<String, String> {
    let s = source(&state.db).await;
    let pk = qrd_update::server_release_pubkey().map_err(|e| e.to_string())?;
    // The manifest again: it may have been replaced since the check.
    let raw = get_small(&s, &o.manifest_url).await?;
    let sig = String::from_utf8_lossy(&get_small(&s, &o.sig_url).await?)
        .trim()
        .to_owned();
    let m = classify(&pk, &raw, &sig, o).map_err(|(_, e)| e)?;
    if o.reason == "promote" {
        set_state(&state.db, id, "verifying", None, None).await;
        return qrd_update::reissue_in(&state.db, &qrd_update::release_dir(), &pk, &raw, &sig)
            .await
            .map_err(|e| e.to_string());
    }
    set_state(&state.db, id, "downloading", None, None).await;
    let dir = qrd_update::release_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".upload-{}.part", crate::account::generate_token()));
    let r = download(&s, id, &o.file_url, &tmp, m.size as u64).await;
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    set_state(&state.db, id, "verifying", None, None).await;
    // Size, SHA-256, signature and build order, exactly as `release add`.
    let r = qrd_update::publish(&state.db, &pk, &raw, &sig, &tmp, true).await;
    let _ = std::fs::remove_file(&tmp);
    r
}

/// Downloads to `to`, never more than the manifest's `size`; a short file is an error too. The hash
/// and signature are checked by the caller.
///
/// 下载到 `to`，不超过清单声明的 `size`，不足也算错；散列和签名由调用者校验。
async fn download(
    s: &Source,
    id: i64,
    url: &str,
    to: &std::path::Path,
    size: u64,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let url = via_mirror(s, url);
    check_url(s, &url)?;
    let mut r = client(s, DOWNLOAD_TIMEOUT)?
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("HTTP {}", r.status().as_u16()));
    }
    let mut f = tokio::fs::File::create(to)
        .await
        .map_err(|e| e.to_string())?;
    let mut done: u64 = 0;
    TASKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, (0, size));
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        done += chunk.len() as u64;
        if done > size {
            return Err("larger than the manifest says".to_owned());
        }
        f.write_all(&chunk).await.map_err(|e| e.to_string())?;
        TASKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, (done, size));
    }
    f.flush().await.map_err(|e| e.to_string())?;
    f.sync_all().await.map_err(|e| e.to_string())?;
    if done != size {
        return Err(format!("got {done} bytes, the manifest says {size}"));
    }
    Ok(())
}

/// The page: settings, the last check, offers, the local key's id.
pub async fn view(db: &Database) -> Value {
    let s = source(db).await;
    let pk = qrd_update::server_release_pubkey().ok();
    json!({
        "source": {
            "configured": s.id != 0, "repo": s.repo, "mirror": s.mirror, "include_pre": s.include_pre,
            "interval_h": s.interval_h, "enabled": s.enabled, "checked_at": s.checked_at,
            "last_error": s.last_error,
        },
        "key_id": pk.map(|k| key_id(&k.0)),
        "updates_enabled": qrd_update::enabled(),
        "releases": SUMMARY.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "offers": offers(db).await,
        "server_version": crate::version::VERSION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_and_mirror() {
        assert!(valid_repo("JoshuaHKU/QuickRemoteDesk"));
        assert!(!valid_repo("JoshuaHKU"));
        assert!(!valid_repo("a/b/c"));
        assert!(!valid_repo("../x"));
        assert!(valid_mirror("https://mirror.example.com/gh"));
        assert!(!valid_mirror("http://mirror.example.com"));
        assert!(!valid_mirror("https://m.example.com/?u="));
    }

    #[test]
    fn classify_manifests() {
        use sodiumoxide::crypto::sign;
        let (pk, sk) = sign::gen_keypair();
        let mk = |issued: i64, build: i64| {
            let m = json!({"product": "QRDesk", "platform": "windows-x64", "build": build, "version": "1.0.0",
                "channel": "test", "file": "a.exe", "size": 10, "sha256": "0".repeat(64), "min_from_build": 1,
                "issued_at": issued})
            .to_string()
            .into_bytes();
            let sig = base64::encode(
                sign::sign_detached(&qrd_update::release_message(&m), &sk).to_bytes(),
            );
            (m, sig)
        };
        let o = Offer {
            platform: "windows-x64".into(),
            build: 40,
            channel: "test".into(),
            file: "a.exe".into(),
            ..Default::default()
        };
        let now = chrono::Utc::now().timestamp();
        let (m, sig) = mk(now, 40);
        assert!(classify(&pk, &m, &sig, &o).is_ok());
        let (m, sig) = mk(now - 200 * 86400, 40);
        assert_eq!(classify(&pk, &m, &sig, &o).unwrap_err().0, "expired");
        // Signed, but not what the index says.
        let (m, sig) = mk(now, 41);
        assert_eq!(classify(&pk, &m, &sig, &o).unwrap_err().0, "bad_sig");
        let (other, _) = sign::gen_keypair();
        let (m, sig) = mk(now, 40);
        assert_eq!(classify(&other, &m, &sig, &o).unwrap_err().0, "bad_sig");
    }

    #[test]
    fn hosts() {
        assert!(host_allowed("objects.githubusercontent.com", None));
        assert!(!host_allowed("evil.example", None));
        assert!(host_allowed("m.example", Some("m.example")));
        let s = Source {
            mirror: Some("https://m.example/p".into()),
            ..Default::default()
        };
        assert_eq!(
            via_mirror(&s, "https://github.com/a"),
            "https://m.example/p/https://github.com/a"
        );
    }
}
