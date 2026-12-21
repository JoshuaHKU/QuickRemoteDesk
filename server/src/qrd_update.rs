//! Hand out new QRDesk builds.
//!
//! Since legacy server 1.7.0 (before 1.0); current as of 1.0 b71.
//!
//! As far as trust goes the server is only a **store** (it also tells devices
//! when to update: `push`, `check`, `report`): every release carries a manifest signed with an
//! offline *release key* that never touches this machine. Clients check that
//! signature against a public key compiled into them, so a compromised server can
//! withhold updates but cannot install anything.
//! `QRDesk-utils release add` checks the same signature before a
//! release is accepted, so a mistake shows up here rather than on every device.
//!
//! Layout: `<QRD_RELEASE_DIR or ./releases>/<platform>/<build>/{<file>,manifest.json,manifest.sig}`,
//! relative to the service's working directory (normally `/home/QRDServer/data`).
//!
//! Device endpoints are signed with the device key (same scheme as the legacy 1.6.0
//! heartbeat); the answers to them are signed with the server key on top.
//!
//! 分发客户端新版本。从信任的角度看，服务器只负责存放：每个版本的清单都由
//! 离线的发布私钥签名，私钥从不接触这台机器；客户端用内置公钥核对。
//! 所以服务器被攻破最多能扣住更新，不能给设备装上任何东西。

use crate::api::{DEVICE_LIMIT, JSON_LIMIT};
use crate::database::Database;
use crate::listener::ClientIp;
use crate::qrd::{self, QrdState};
use axum::{
    body::{Body, Bytes},
    extract::{ContentLengthLimit, Extension, Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{log, tokio};
use serde_json::{json, Value};
use sodiumoxide::crypto::{hash::sha256, sign};
use sqlx::Row;
use std::{collections::HashMap, ops::DerefMut, path::PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Releases kept per platform and channel; older files are deleted on `add`.
pub const KEEP: i64 = 3;
/// Release channels a manifest may name.
pub const CHANNELS: [&str; 2] = ["stable", "test"];
/// Manifests of this build on carry `issued_at`; b17–b34 were signed without it.
pub const ISSUED_AT_FROM_BUILD: i64 = 35;
/// Clients refuse a manifest issued longer ago than this (or > 1 day ahead).
pub const MANIFEST_MAX_AGE_SECS: i64 = 180 * 86400;
/// Largest clock skew allowed for `issued_at` in the future, in seconds.
pub const MANIFEST_MAX_AHEAD_SECS: i64 = 86400;
/// A release still offered to devices should be signed again (`release
/// reissue`) once its `issued_at` is this old: a month before clients refuse it.
pub const RENEW_AFTER_SECS: i64 = 150 * 86400;
/// The server repeats the renewal check (a warn line per due release) this often.
pub const RENEWAL_CHECK_SECS: u64 = 86400;
/// Longest version text a heartbeat may store (the manifest rule).
const VERSION_MAX: usize = 32;

/// `QRD_UPDATE=N` turns distribution off (caps stops advertising it).
/// S6b (doc 17 §9 item 2): a backup server never distributes updates.
pub fn enabled() -> bool {
    !crate::cluster::is_backup()
        && crate::common::get_arg_or("QRD_UPDATE", "Y".to_owned()).to_uppercase() != "N"
}

/// Release store: `QRD_RELEASE_DIR` or `./releases`.
pub fn release_dir() -> PathBuf {
    PathBuf::from(crate::common::get_arg_or(
        "QRD_RELEASE_DIR",
        "releases".to_owned(),
    ))
}

/// Create the release tables if missing (idempotent).
pub async fn migrate(db: &Database) -> hbb_common::ResultType<()> {
    let stmts = [
        "create table if not exists qrd_release (
            id integer primary key autoincrement,
            platform varchar(32) not null, build integer not null, version varchar(32) not null,
            channel varchar(16) not null, file text not null, size integer not null,
            sha256 varchar(64) not null, manifest text not null, sig text not null,
            state varchar(16) not null default 'active',
            created_at datetime not null default(current_timestamp))",
        "create unique index if not exists idx_qrd_release_pb on qrd_release(platform, build)",
        "create table if not exists qrd_release_target (
            device_id varchar(100) primary key not null, channel varchar(16) not null)",
        "create table if not exists qrd_update_status (
            device_id varchar(100) primary key not null, platform varchar(32), build integer,
            version varchar(32), seen_at datetime, state varchar(16), from_build integer,
            to_build integer, error text, state_at datetime,
            scheme varchar(8), host varchar(255), api_at datetime, bind_seq integer)",
    ];
    let mut conn = db.conn().await?;
    for s in stmts {
        sqlx::query(s).execute(conn.deref_mut()).await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ release format

/// The release key signs `"QRD1U\n" + hex(sha256(manifest bytes))`. The prefix
/// differs from the heartbeat's QRD1Q / QRD1R so no signature can be replayed as
/// another kind.
///
/// 发布密钥签 `"QRD1U\n" + hex(sha256(清单))`；前缀与心跳的 QRD1Q/QRD1R 不同，签名不能挪作他用。
pub fn release_message(manifest: &[u8]) -> Vec<u8> {
    format!("QRD1U\n{}", qrd::hex(&sha256::hash(manifest).0)).into_bytes()
}

/// Platforms the server distributes builds for.
pub fn valid_platform(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 32
        && p.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Plain file names only. Rejects anything with `=` or `,`, which is how an
/// installer named `...host=...,key=...` (an installer that must stay private) would look.
///
/// 只收普通文件名；含 `=` 或 `,` 的拒绝，那是带 host/key 的私有安装包的命名方式。
pub fn valid_file_name(f: &str) -> bool {
    !f.is_empty()
        && f.len() <= 128
        && !f.starts_with('.')
        && f.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// A parsed release manifest (one installer for one platform and channel).
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub platform: String,
    pub build: i64,
    pub version: String,
    pub channel: String,
    pub file: String,
    pub size: i64,
    pub sha256: String,
    pub min_from_build: i64,
    /// Unix seconds the release key signed it; `None` only before `ISSUED_AT_FROM_BUILD`.
    pub issued_at: Option<i64>,
}

/// Parse and sanity-check a release manifest (product, platform, version, build, sha256, size).
pub fn parse_manifest(raw: &[u8]) -> Result<Manifest, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| format!("manifest is not JSON: {e}"))?;
    if v["product"].as_str() != Some("QRDesk") {
        return Err("manifest product is not QRDesk".into());
    }
    let s = |k: &str| v[k].as_str().unwrap_or("").to_owned();
    let m = Manifest {
        platform: s("platform"),
        build: v["build"].as_i64().unwrap_or(0),
        version: s("version"),
        channel: s("channel"),
        file: s("file"),
        size: v["size"].as_i64().unwrap_or(-1),
        sha256: s("sha256").to_lowercase(),
        min_from_build: v["min_from_build"].as_i64().unwrap_or(0),
        issued_at: v["issued_at"].as_i64(),
    };
    if !valid_platform(&m.platform) {
        return Err(format!("bad platform {:?}", m.platform));
    }
    if m.build <= 0 {
        return Err("build must be a positive integer".into());
    }
    if m.version.is_empty() || m.version.len() > 32 {
        return Err("bad version".into());
    }
    if !CHANNELS.contains(&m.channel.as_str()) {
        return Err(format!(
            "channel must be stable or test, not {:?}",
            m.channel
        ));
    }
    if !valid_file_name(&m.file) {
        return Err(format!("bad file name {:?}", m.file));
    }
    if m.size <= 0 {
        return Err("bad size".into());
    }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad sha256".into());
    }
    if m.issued_at.is_none() && m.build >= ISSUED_AT_FROM_BUILD {
        return Err(format!(
            "build {} has no issued_at: sign it with a signer that writes issued_at",
            m.build
        ));
    }
    Ok(m)
}

/// Whether clients would accept `m`'s `issued_at` at `now`: publishing (or
/// reissuing) a manifest they refuse would only make every check fail.
///
/// 客户端会拒收签发超过 180 天或时间超前的清单，这里先行拒绝，免得发布一个没人能装的版本。
pub fn check_issued(m: &Manifest, now: i64) -> Result<(), String> {
    match m.issued_at {
        None => Ok(()),
        Some(t) if t > now + MANIFEST_MAX_AHEAD_SECS => {
            Err(format!("issued_at {t} is in the future (clock?)"))
        }
        Some(t) if t < now - MANIFEST_MAX_AGE_SECS => Err(format!(
            "issued_at {t} is older than 180 days: sign it again and use `release reissue`"
        )),
        Some(_) => Ok(()),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// Ed25519 release public key from base64.
pub fn parse_pubkey(b64: &str) -> Result<sign::PublicKey, String> {
    let raw =
        base64::decode(b64.trim()).map_err(|_| "release public key is not base64".to_owned())?;
    sign::PublicKey::from_slice(&raw)
        .ok_or_else(|| "release public key must be 32 bytes".to_owned())
}

/// Whether `sig_b64` (prefix `QRD1U`) is a valid release-key signature of `manifest`.
///
/// 核对的是带前缀 `QRD1U` 的清单原始字节，别处的签名不能拿来冒充发布签名。
pub fn verify_release(pk: &sign::PublicKey, manifest: &[u8], sig_b64: &str) -> bool {
    let Ok(sig) = base64::decode(sig_b64.trim()) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, &release_message(manifest), pk)
}

// ------------------------------------------------------------------ queries

/// The newest release a device may see: build, version, `min_from_build`
/// and when it was published (unix seconds, from `qrd_release.created_at`).
#[derive(Clone, Debug, PartialEq)]
pub struct LatestRelease {
    pub build: i64,
    pub version: String,
    pub min_from: i64,
    pub published_at: i64,
}

type Latest = Option<LatestRelease>;

lazy_static::lazy_static! {
    /// `latest_for` answers for 60 s: every heartbeat asks.
    static ref LATEST: std::sync::Mutex<HashMap<(String, String), (std::time::Instant, Latest)>> = Default::default();
}
const LATEST_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Most answers `LATEST` holds. When full, expired entries go first; if none
/// has expired the new answer is simply not cached (never a clear-all, which
/// would let a burst of requests empty it on demand).
const LATEST_MAX: usize = 4_000;

/// Remember `v` for `key` unless the cache is full of live entries.
fn latest_insert(
    m: &mut HashMap<(String, String), (std::time::Instant, Latest)>,
    key: (String, String),
    v: Latest,
) {
    if m.len() >= LATEST_MAX && !m.contains_key(&key) {
        m.retain(|_, (at, _)| at.elapsed() < LATEST_TTL);
        if m.len() >= LATEST_MAX {
            return;
        }
    }
    m.insert(key, (std::time::Instant::now(), v));
}

/// Forget cached answers (SIGUSR1 after `release add/withdraw/promote/target`).
pub fn clear_caches() {
    LATEST.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// Newest active release this device may see. `test` devices see test builds too.
pub async fn latest_for(db: &Database, platform: &str, device_id: &str) -> Latest {
    let key = (platform.to_owned(), device_id.to_owned());
    {
        let m = LATEST.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, v)) = m.get(&key) {
            if at.elapsed() < LATEST_TTL {
                return v.clone();
            }
        }
    }
    let v = latest_for_uncached(db, platform, device_id).await;
    let mut m = LATEST.lock().unwrap_or_else(|e| e.into_inner());
    latest_insert(&mut m, key, v.clone());
    v
}

/// Newest release for the device's channel and platform, straight from the database.
async fn latest_for_uncached(db: &Database, platform: &str, device_id: &str) -> Latest {
    let row = db
        .with_conn(|mut c| async move {
            let channel: String =
                sqlx::query("select channel from qrd_release_target where device_id=?")
                    .bind(device_id)
                    .fetch_optional(c.deref_mut())
                    .await?
                    .map(|r| r.get::<String, _>(0))
                    .unwrap_or_else(|| "stable".to_owned());
            Ok(sqlx::query(
                "select build, version, manifest, cast(strftime('%s', created_at) as integer)
                 from qrd_release where platform=? and state='active'
                 and (channel='stable' or ?='test') order by build desc limit 1",
            )
            .bind(platform)
            .bind(&channel)
            .fetch_optional(c.deref_mut())
            .await?)
        })
        .await
        .ok()
        .flatten()?;
    let manifest: String = row.get(2);
    let min_from = parse_manifest(manifest.as_bytes())
        .map(|m| m.min_from_build)
        .unwrap_or(0);
    Some(LatestRelease {
        build: row.get(0),
        version: row.get(1),
        min_from,
        published_at: row.try_get::<Option<i64>, _>(3).ok().flatten().unwrap_or(0),
    })
}

lazy_static::lazy_static! {
    /// Last build each device reported, so the heartbeat writes only on change.
    static ref SEEN: std::sync::Mutex<HashMap<String, (String, i64)>> = Default::default();
}

/// Called from the heartbeat with the `qrd_update` object the client sends.
/// Returns the hint to put in the answer, if a newer build is available.
pub async fn on_heartbeat(state: &QrdState, device_id: &str, v: &Value) -> Option<Value> {
    if !enabled() {
        return None;
    }
    let platform = v["platform"].as_str().unwrap_or("");
    let build = v["build"].as_i64().unwrap_or(0);
    if !valid_platform(platform) || build <= 0 {
        return None;
    }
    let changed = {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let new = (platform.to_owned(), build);
        if seen.get(device_id) != Some(&new) {
            seen.insert(device_id.to_owned(), new);
            true
        } else {
            false
        }
    };
    if changed {
        if let Ok(mut c) = state.db.conn().await {
            let _ = sqlx::query(
                "insert into qrd_update_status(device_id, platform, build, version, seen_at)
                 values(?,?,?,?,current_timestamp)
                 on conflict(device_id) do update set platform=excluded.platform,
                 build=excluded.build, version=excluded.version, seen_at=excluded.seen_at",
            )
            .bind(device_id)
            .bind(platform)
            .bind(build)
            .bind(qrd::clip(
                v["version"].as_str().unwrap_or("").to_owned(),
                VERSION_MAX,
            ))
            .execute(c.deref_mut())
            .await;
        }
    }
    let l = latest_for(&state.db, platform, device_id).await?;
    (l.build > build && build >= l.min_from)
        .then(|| json!({"build": l.build, "version": l.version, "published_at": l.published_at}))
}

// ------------------------------------------------------------------ device endpoints

/// `POST /api/qrd/update/check` `{platform, build}` -> `{manifest, sig, url,
/// published_at}` or `{}`. `manifest` is the exact signed text: the client
/// verifies those bytes, not a re-serialisation. `published_at` (unix
/// seconds, since 1.0 b31) is when the release was added to this server; it
/// is outside the signature and only for display.
pub async fn check(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    if !enabled() {
        return qrd::err(StatusCode::NOT_FOUND, "disabled");
    }
    let dev = match qrd::verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let platform = v["platform"].as_str().unwrap_or("");
    let build = v["build"].as_i64().unwrap_or(0);
    // Validated before it becomes a cache key or a URL.
    if !valid_platform(platform) {
        return qrd::err(StatusCode::BAD_REQUEST, "bad platform");
    }
    let mut out = json!({});
    if let Some(l) = latest_for(&state.db, platform, &dev.id).await {
        let latest = l.build;
        if latest > build && build >= l.min_from {
            if let Ok(mut c) = state.db.conn().await {
                if let Ok(Some(r)) = sqlx::query(
                    "select manifest, sig from qrd_release where platform=? and build=? and state='active'",
                )
                .bind(platform)
                .bind(latest)
                .fetch_optional(c.deref_mut())
                .await
                {
                    out = json!({
                        "manifest": r.get::<String, _>(0),
                        "sig": r.get::<String, _>(1),
                        "url": format!("/api/qrd/update/file/{platform}/{latest}"),
                        "published_at": l.published_at,
                    });
                }
            }
        }
    }
    // b35+ clients remember the first channel they are told (see the client).
    if let Some(ch) = device_channel(&state.db, &dev.id).await {
        out["channel"] = json!(ch);
    }
    qrd::signed(&state, uri.path(), out.to_string(), Some(&dev))
}

/// The channel device `id` follows (`stable` unless targeted), `None` on a database error.
pub async fn device_channel(db: &Database, id: &str) -> Option<String> {
    let mut c = db.conn().await.ok()?;
    let r = sqlx::query("select channel from qrd_release_target where device_id=?")
        .bind(id)
        .fetch_optional(c.deref_mut())
        .await
        .ok()?;
    Some(
        r.map(|r| r.get::<String, _>(0))
            .unwrap_or_else(|| "stable".to_owned()),
    )
}

/// `(start, end_inclusive)` for a single `bytes=` range; `None` means "send it all".
pub fn parse_range(h: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let h = h.trim();
    if h.is_empty() {
        return Ok(None);
    }
    let r = h.strip_prefix("bytes=").ok_or(())?;
    if r.contains(',') {
        return Err(());
    }
    let (a, b) = r.split_once('-').ok_or(())?;
    let (start, end) = if a.is_empty() {
        // suffix range: last N bytes
        let n: u64 = b.parse().map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        (size.saturating_sub(n), size - 1)
    } else {
        let s: u64 = a.parse().map_err(|_| ())?;
        let e: u64 = if b.is_empty() {
            size - 1
        } else {
            b.parse().map_err(|_| ())?
        };
        (s, e.min(size - 1))
    };
    if start > end || start >= size {
        return Err(());
    }
    Ok(Some((start, end)))
}

/// The installer file name of active release `platform`/`build`, if device
/// `device_id` may have it. The device's channel applies here too -- a
/// stable device cannot fetch a test build by guessing its number (same rule
/// as `latest_for`).
///
/// 该设备能否下载此版本：渠道同样在这里检查，正式渠道的设备猜到号也取不到测试版。
pub async fn release_file_for(
    db: &Database,
    platform: &str,
    build: i64,
    device_id: &str,
) -> Option<String> {
    let mut c = db.conn().await.ok()?;
    sqlx::query(
        "select file from qrd_release where platform=? and build=? and state='active'
         and (channel='stable' or coalesce(
             (select channel from qrd_release_target where device_id=?), 'stable') = 'test')",
    )
    .bind(platform)
    .bind(build)
    .bind(device_id)
    .fetch_optional(c.deref_mut())
    .await
    .ok()
    .flatten()
    .map(|r| r.get(0))
}

/// `GET /api/qrd/update/file/:platform/:build`, signed, with `Range` support so a
/// slow link (mac-2) can resume. The content is protected by the manifest hash.
pub async fn file(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    Path((platform, build)): Path<(String, i64)>,
) -> Response {
    if !enabled() {
        return qrd::err(StatusCode::NOT_FOUND, "disabled");
    }
    let dev = match qrd::verify_device(&state, &headers, "GET", uri.path(), b"").await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    if !valid_platform(&platform) {
        return qrd::err(StatusCode::BAD_REQUEST, "bad platform");
    }
    let name = release_file_for(&state.db, &platform, build, &dev.id).await;
    let Some(name) = name.filter(|n| valid_file_name(n)) else {
        return qrd::err(StatusCode::NOT_FOUND, "not found");
    };
    let path = release_dir()
        .join(&platform)
        .join(build.to_string())
        .join(&name);
    let Ok(mut f) = tokio::fs::File::open(&path).await else {
        log::error!("qrd: release file missing: {}", path.display());
        return qrd::err(StatusCode::NOT_FOUND, "not found");
    };
    let size = match f.metadata().await {
        Ok(m) if m.len() > 0 => m.len(),
        _ => return qrd::err(StatusCode::NOT_FOUND, "not found"),
    };
    let range = headers
        .get("range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (start, end, status) = match parse_range(range, size) {
        Ok(None) => (0, size - 1, StatusCode::OK),
        Ok(Some((s, e))) => (s, e, StatusCode::PARTIAL_CONTENT),
        Err(_) => {
            let mut r = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}")) {
                r.headers_mut().insert("content-range", v);
            }
            return r;
        }
    };
    if f.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return qrd::err(StatusCode::INTERNAL_SERVER_ERROR, "seek");
    }
    let (mut tx, body) = Body::channel();
    let len = end - start + 1;
    tokio::spawn(async move {
        let mut left = len;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let want = (left as usize).min(buf.len());
            match f.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx
                        .send_data(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    left -= n as u64;
                }
            }
        }
    });
    let mut r = Response::new(axum::body::boxed(body));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        "content-type",
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert("accept-ranges", HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        h.insert("content-length", v);
    }
    if status == StatusCode::PARTIAL_CONTENT {
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")) {
            h.insert("content-range", v);
        }
    }
    r
}

/// `POST /api/qrd/update/report` `{from_build, to_build, state, error}`.
pub async fn report(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, DEVICE_LIMIT>,
) -> Response {
    let dev = match qrd::verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let st = v["state"].as_str().unwrap_or("");
    if !matches!(
        st,
        "downloading" | "installing" | "ok" | "failed" | "rolled_back"
    ) {
        return qrd::err(StatusCode::BAD_REQUEST, "bad state");
    }
    let err: String = v["error"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(500)
        .collect();
    let from = v["from_build"].as_i64().unwrap_or(0);
    let to = v["to_build"].as_i64().unwrap_or(0);
    if let Ok(mut c) = state.db.conn().await {
        let _ = sqlx::query(
            "insert into qrd_update_status(device_id, state, from_build, to_build, error, state_at)
             values(?,?,?,?,?,current_timestamp)
             on conflict(device_id) do update set state=excluded.state, from_build=excluded.from_build,
             to_build=excluded.to_build, error=excluded.error, state_at=excluded.state_at",
        )
        .bind(&dev.id)
        .bind(st)
        .bind(from)
        .bind(to)
        .bind(&err)
        .execute(c.deref_mut())
        .await;
    }
    if st == "failed" || st == "rolled_back" {
        log::warn!(
            "qrd: update of {} {from}->{to}: {st} {}",
            dev.id,
            qrd::log_safe(&err, 500)
        );
    } else {
        log::info!("qrd: update of {} {from}->{to}: {st}", dev.id);
    }
    qrd::signed(&state, uri.path(), "{}".to_owned(), Some(&dev))
}

// ------------------------------------------------------------------ user endpoints

/// The device's last reported update state, as JSON (null if none).
async fn status_row(db: &Database, id: &str) -> Value {
    let row = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select platform, build, version, state, from_build, to_build, error,
                 strftime('%Y-%m-%dT%H:%M:%SZ', state_at) from qrd_update_status where device_id=?",
            )
            .bind(id)
            .fetch_optional(c.deref_mut())
            .await?)
        })
        .await;
    match row {
        Ok(Some(r)) => json!({
            "platform": r.get::<Option<String>, _>(0),
            "build": r.get::<Option<i64>, _>(1),
            "version": r.get::<Option<String>, _>(2),
            "state": r.get::<Option<String>, _>(3),
            "from_build": r.get::<Option<i64>, _>(4),
            "to_build": r.get::<Option<i64>, _>(5),
            "error": r.get::<Option<String>, _>(6),
            "state_at": r.get::<Option<String>, _>(7),
        }),
        _ => json!({}),
    }
}

/// `GET /api/qrd/update/device?id=` -- what the device runs, what it could run.
pub async fn device(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let user = match qrd::user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = q.get("id").map(|s| s.trim().to_owned()).unwrap_or_default();
    if qrd::owned_peer(&state, &user, &id).await.is_none() {
        return qrd::err(StatusCode::OK, "not_found");
    }
    let mut out = status_row(&state.db, &id).await;
    if let Some(p) = out["platform"].as_str().map(|s| s.to_owned()) {
        if let Some(l) = latest_for(&state.db, &p, &id).await {
            out["latest"] =
                json!({"build": l.build, "version": l.version, "published_at": l.published_at});
        }
    }
    out["online"] = json!(qrd::online(&state, &id).await);
    out["enabled"] = json!(enabled());
    Json(out).into_response()
}

/// `POST /api/qrd/update/push {id}` -- the controller's "update this device".
/// Queued as a heartbeat command; the device still verifies everything and waits
/// until it has no sessions.
pub async fn push(
    Extension(state): Extension<QrdState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    if !enabled() {
        return qrd::err(StatusCode::OK, "disabled");
    }
    let user = match qrd::user_from(&state, &headers, ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let id = body["id"].as_str().unwrap_or("").trim().to_owned();
    if qrd::owned_peer(&state, &user, &id).await.is_none() {
        return qrd::err(StatusCode::OK, "not_found");
    }
    match push_to(&state, &id).await {
        Ok(p) => {
            log::info!(
                "qrd: update push {id} {}->{} by {}",
                p.from,
                p.latest.build,
                user.name
            );
            Json(json!({
                "queued": true,
                "build": p.latest.build,
                "version": p.latest.version,
                "published_at": p.latest.published_at,
            }))
            .into_response()
        }
        Err(PushError::Refused(code)) => qrd::err(StatusCode::OK, code),
        Err(PushError::Db(e)) => crate::api::db_error(&e),
    }
}

/// A queued update push: the build the device reported and the release it gets.
pub struct Pushed {
    pub from: i64,
    pub latest: LatestRelease,
}

/// Why an update push did not happen.
pub enum PushError {
    /// `disabled`, `unknown_version`, `up_to_date`, `too_old` or `offline`.
    Refused(&'static str),
    Db(hbb_common::anyhow::Error),
}

/// Queue "update now" for device `id` (no ownership check: callers do it).
/// Shared by `/api/qrd/update/push` and the console.
///
/// 只负责排队更新命令，不核对归属——调用者必须先核对。设备收到后仍会自己验签。
pub async fn push_to(state: &QrdState, id: &str) -> Result<Pushed, PushError> {
    if !enabled() {
        return Err(PushError::Refused("disabled"));
    }
    let st = status_row(&state.db, id).await;
    let (Some(platform), Some(build)) = (st["platform"].as_str(), st["build"].as_i64()) else {
        return Err(PushError::Refused("unknown_version"));
    };
    let Some(l) = latest_for(&state.db, platform, id).await else {
        return Err(PushError::Refused("up_to_date"));
    };
    if l.build <= build {
        return Err(PushError::Refused("up_to_date"));
    }
    if build < l.min_from {
        return Err(PushError::Refused("too_old"));
    }
    if !qrd::online(state, id).await {
        return Err(PushError::Refused("offline"));
    }
    qrd::queue_update(
        state,
        id,
        json!({"build": l.build, "published_at": l.published_at}),
    )
    .await
    .map_err(PushError::Db)?;
    Ok(Pushed {
        from: build,
        latest: l,
    })
}

// ------------------------------------------------------------------ CLI (QRDesk-utils release ...)

/// sha256 (hex) and size of a file, read in 1 MiB chunks.
async fn file_sha256(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut st = sha256::State::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let r = f.read(&mut buf).await?;
        if r == 0 {
            break;
        }
        st.update(&buf[..r]);
        n += r as u64;
    }
    Ok((qrd::hex(&st.finalize().0), n))
}

/// `release add <manifest.json> <manifest.sig> <file>`: verify, copy in, record,
/// prune. `pubkey` is the release public key (base64).
pub async fn cli_add(
    db: &Database,
    pubkey: &str,
    manifest_path: &str,
    sig_path: &str,
    file_path: &str,
) -> Result<String, String> {
    let pk = parse_pubkey(pubkey)?;
    let raw = std::fs::read(manifest_path).map_err(|e| format!("{manifest_path}: {e}"))?;
    let sig = std::fs::read_to_string(sig_path).map_err(|e| format!("{sig_path}: {e}"))?;
    let m = verified_manifest(&pk, &raw, &sig)?;
    let src = std::path::Path::new(file_path);
    if src.file_name().and_then(|n| n.to_str()) != Some(m.file.as_str()) {
        return Err(format!("file name differs from the manifest ({})", m.file));
    }
    publish(db, &pk, &raw, &sig, src, false).await
}

/// The manifest, if `sig` is the release key's signature of it and it parses.
///
/// 签名确为发布密钥所签且能解析时才返回清单。
pub fn verified_manifest(pk: &sign::PublicKey, raw: &[u8], sig: &str) -> Result<Manifest, String> {
    if !verify_release(pk, raw, sig) {
        return Err("signature does not match the release public key".into());
    }
    let m = parse_manifest(raw)?;
    check_issued(&m, unix_now())?;
    Ok(m)
}

/// `Err` unless `build` is newer than every release of `platform` on record
/// (withdrawn and pruned ones included): builds must strictly increase.
///
/// 版本号必须严格递增，已撤回和已清理的号也算用过，防止用旧包冒充新版本。
pub async fn check_build_increases(
    db: &Database,
    platform: &str,
    build: i64,
) -> Result<(), String> {
    let mut c = db.conn().await.map_err(|e| e.to_string())?;
    let max: i64 = sqlx::query("select coalesce(max(build), 0) from qrd_release where platform=?")
        .bind(platform)
        .fetch_one(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if build <= max {
        return Err(format!(
            "build {build} is not newer than {max} already published for {platform} -- builds must increase"
        ));
    }
    Ok(())
}

/// The release public key the server itself knows, for console uploads:
/// `QRD_RELEASE_PUBKEY`, else `./release.pub` in the working (data)
/// directory. `Err("no_pubkey" | "bad_pubkey")` when there is none usable.
///
/// 服务端自己知道的发布公钥（管理台上传用）：`QRD_RELEASE_PUBKEY`，否则数据目录的
/// `./release.pub`。
pub fn server_release_pubkey() -> Result<sign::PublicKey, &'static str> {
    let v = crate::common::get_arg("QRD_RELEASE_PUBKEY");
    let v = if v.trim().is_empty() {
        std::fs::read_to_string("release.pub").unwrap_or_default()
    } else {
        v
    };
    // Public builds (client/release/public/build-server.sh) compile in the
    // public release key, so a fresh public install can publish GitHub
    // releases (doc 34 §6) with nothing configured. Internal builds have none.
    let v = match (
        v.trim().is_empty(),
        option_env!("QRD_PUBLIC_RELEASE_PUBKEY"),
    ) {
        (true, Some(k)) if !cfg!(test) => k.to_owned(),
        _ => v,
    };
    if v.trim().is_empty() {
        return Err("no_pubkey");
    }
    parse_pubkey(&v).map_err(|_| "bad_pubkey")
}

/// The common part of `release add` and the console upload: verify the
/// signature, the file against the manifest and the build order, put the file
/// in place (copied, or moved when `take`), record it, prune.
///
/// `release add` 与管理台上传共用：验签名、核对文件与清单、检查 build 递增，再落盘、登记、清理
/// 旧版。
pub async fn publish(
    db: &Database,
    pk: &sign::PublicKey,
    raw: &[u8],
    sig: &str,
    src: &std::path::Path,
    take: bool,
) -> Result<String, String> {
    publish_in(db, &release_dir(), pk, raw, sig, src, take).await
}

/// `publish` into the release store at `root`.
///
/// The release is staged in `<root>/<platform>/.<build>.staging-<rand>`
/// first. The build-order check and the insert run in one `BEGIN IMMEDIATE`
/// transaction; only after the insert succeeds is the staging directory renamed
/// to `<build>`, and the transaction commits after that. Any failure removes
/// the staging directory (and, should the commit itself fail, the renamed one),
/// so neither an orphan directory nor a row without files is left behind.
///
/// 先放进临时目录，在同一个事务里核对版本号、写库、改名；任何一步失败都清理
/// 干净，不会留下“有记录没文件”或“有文件没记录”。
pub async fn publish_in(
    db: &Database,
    root: &std::path::Path,
    pk: &sign::PublicKey,
    raw: &[u8],
    sig: &str,
    src: &std::path::Path,
    take: bool,
) -> Result<String, String> {
    let m = verified_manifest(pk, raw, sig)?;
    let (hash, size) = file_sha256(src)
        .await
        .map_err(|e| format!("{}: {e}", src.display()))?;
    if hash != m.sha256 || size as i64 != m.size {
        return Err("file size or sha256 differs from the manifest".into());
    }
    // Early, friendly refusal before any copying; repeated under the write lock below.
    check_build_increases(db, &m.platform, m.build).await?;
    let pdir = root.join(&m.platform);
    std::fs::create_dir_all(&pdir).map_err(|e| format!("{}: {e}", pdir.display()))?;
    let stage = pdir.join(format!(
        ".{}.staging-{}",
        m.build,
        crate::account::generate_token()
    ));
    let dir = pdir.join(m.build.to_string());
    if let Err(e) = stage_release(&stage, &m, raw, sig, src, take) {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }
    let r = record_release(db, &m, raw, sig, &stage, &dir).await;
    if let Err(e) = r {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }
    let pruned = prune_in(db, root, &m.platform).await.unwrap_or_default();
    Ok(format!(
        "Published {} {} (build {}) to channel {}{}",
        m.platform,
        m.version,
        m.build,
        m.channel,
        if pruned.is_empty() {
            String::new()
        } else {
            format!("; pruned builds {pruned:?}")
        }
    ))
}

/// Fill a fresh staging directory: the installer (copied, or moved when
/// `take`), `manifest.json` and `manifest.sig`.
fn stage_release(
    stage: &std::path::Path,
    m: &Manifest,
    raw: &[u8],
    sig: &str,
    src: &std::path::Path,
    take: bool,
) -> Result<(), String> {
    std::fs::create_dir(stage).map_err(|e| format!("{}: {e}", stage.display()))?;
    let dst = stage.join(&m.file);
    if take {
        std::fs::rename(src, &dst).map_err(|e| format!("rename: {e}"))?;
    } else {
        std::fs::copy(src, &dst).map_err(|e| format!("copy: {e}"))?;
    }
    std::fs::write(stage.join("manifest.json"), raw).map_err(|e| e.to_string())?;
    std::fs::write(stage.join("manifest.sig"), sig.trim()).map_err(|e| e.to_string())?;
    Ok(())
}

/// In one `BEGIN IMMEDIATE` transaction: check the build order, insert the
/// row, move `stage` to `dir`, commit. On error nothing is recorded and `dir`
/// does not exist (unless it did before as a leftover, which is replaced).
///
/// 一个立即事务内：检查 build 顺序、写记录、把暂存目录改名到位再提交；出错则什么都不留。
async fn record_release(
    db: &Database,
    m: &Manifest,
    raw: &[u8],
    sig: &str,
    stage: &std::path::Path,
    dir: &std::path::Path,
) -> Result<(), String> {
    let mut c = db.conn().await.map_err(|e| e.to_string())?;
    sqlx::query("begin immediate")
        .execute(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?;
    let r: Result<(), String> = async {
        let max: i64 =
            sqlx::query("select coalesce(max(build), 0) from qrd_release where platform=?")
                .bind(&m.platform)
                .fetch_one(c.deref_mut())
                .await
                .map_err(|e| e.to_string())?
                .get(0);
        if m.build <= max {
            return Err(format!(
                "build {} is not newer than {max} already published for {} -- builds must increase",
                m.build, m.platform
            ));
        }
        sqlx::query(
            "insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig)
             values(?,?,?,?,?,?,?,?,?)",
        )
        .bind(&m.platform)
        .bind(m.build)
        .bind(&m.version)
        .bind(&m.channel)
        .bind(&m.file)
        .bind(m.size)
        .bind(&m.sha256)
        .bind(String::from_utf8_lossy(raw).to_string())
        .bind(sig.trim())
        .execute(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?;
        // A directory for a build newer than any on record can only be a
        // leftover of an interrupted run: replace it.
        if dir.exists() {
            log::warn!("release: replacing leftover {}", dir.display());
            std::fs::remove_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::rename(stage, dir).map_err(|e| format!("rename: {e}"))?;
        Ok(())
    }
    .await;
    match r {
        Ok(()) => {
            if let Err(e) = sqlx::query("commit").execute(c.deref_mut()).await {
                let _ = sqlx::query("rollback").execute(c.deref_mut()).await;
                let _ = std::fs::remove_dir_all(dir);
                return Err(format!("commit: {e}"));
            }
            Ok(())
        }
        Err(e) => {
            if let Err(e2) = sqlx::query("rollback").execute(c.deref_mut()).await {
                log::error!("release: rollback failed: {e2}");
            }
            Err(e)
        }
    }
}

/// Keep the newest `KEEP` active releases per channel; delete the rest's files.
async fn prune_in(
    db: &Database,
    root: &std::path::Path,
    platform: &str,
) -> hbb_common::ResultType<Vec<i64>> {
    let mut c = db.conn().await?;
    let mut gone = Vec::new();
    for ch in CHANNELS {
        let rows = sqlx::query(
            "select build from qrd_release where platform=? and channel=? and state='active'
             order by build desc limit -1 offset ?",
        )
        .bind(platform)
        .bind(ch)
        .bind(KEEP)
        .fetch_all(c.deref_mut())
        .await?;
        for r in rows {
            let b: i64 = r.get(0);
            sqlx::query("update qrd_release set state='pruned' where platform=? and build=?")
                .bind(platform)
                .bind(b)
                .execute(c.deref_mut())
                .await?;
            let _ = std::fs::remove_dir_all(root.join(platform).join(b.to_string()));
            gone.push(b);
        }
    }
    Ok(gone)
}

// ------------------------------------------------------------------ renewal

/// One release as the renewal check sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct RenewalRow {
    pub platform: String,
    pub channel: String,
    pub build: i64,
    pub state: String,
    pub issued_at: Option<i64>,
}

/// A release devices are offered whose signature is due for renewal.
#[derive(Debug, Clone, PartialEq)]
pub struct RenewalDue {
    pub platform: String,
    pub channel: String,
    pub build: i64,
    pub issued_at: i64,
    /// Whole days since `issued_at`.
    pub age_days: i64,
    /// Older than `MANIFEST_MAX_AGE_SECS`: clients already refuse it.
    pub expired: bool,
}

/// `issued_at` of a stored manifest, if it has one.
pub fn manifest_issued_at(raw: &str) -> Option<i64> {
    serde_json::from_str::<Value>(raw).ok()?["issued_at"].as_i64()
}

/// Whether a manifest issued at `issued_at` is due for renewal at `now`.
pub fn renewal_is_due(issued_at: Option<i64>, now: i64) -> bool {
    issued_at.is_some_and(|t| now - t > RENEW_AFTER_SECS)
}

/// The newest active release of each platform and channel (the one devices
/// are offered) whose `issued_at` is older than `RENEW_AFTER_SECS`. Older
/// active releases are superseded and not reported; manifests without
/// `issued_at` (before b35) never expire on clients and are not reported either.
pub fn renewal_due(rows: &[RenewalRow], now: i64) -> Vec<RenewalDue> {
    let mut newest: std::collections::BTreeMap<(&str, &str), &RenewalRow> = Default::default();
    for r in rows.iter().filter(|r| r.state == "active") {
        let k = (r.platform.as_str(), r.channel.as_str());
        if newest.get(&k).map_or(true, |n| r.build > n.build) {
            newest.insert(k, r);
        }
    }
    newest
        .into_values()
        .filter(|r| renewal_is_due(r.issued_at, now))
        .map(|r| {
            let t = r.issued_at.unwrap_or_default();
            RenewalDue {
                platform: r.platform.clone(),
                channel: r.channel.clone(),
                build: r.build,
                issued_at: t,
                age_days: (now - t) / 86400,
                expired: now - t > MANIFEST_MAX_AGE_SECS,
            }
        })
        .collect()
}

/// The warning line for a due release (CLI stderr and server log).
pub fn renewal_message(d: &RenewalDue) -> String {
    let max_days = MANIFEST_MAX_AGE_SECS / 86400;
    let state = if d.expired {
        format!("clients already refuse it (limit {max_days} days)")
    } else {
        format!(
            "clients refuse it in {} days",
            (max_days - d.age_days).max(0)
        )
    };
    format!(
        "{} build {} ({}) was signed {} days ago; {state}: sign the same installer \
         again (release-tools/qrd-sign.py sign ... --channel {}) and run `release reissue`",
        d.platform, d.build, d.channel, d.age_days, d.channel
    )
}

/// Every release with its stored `issued_at`, for the renewal check.
async fn renewal_rows(db: &Database) -> hbb_common::ResultType<Vec<RenewalRow>> {
    let mut c = db.conn().await?;
    let rows = sqlx::query("select platform, channel, build, state, manifest from qrd_release")
        .fetch_all(c.deref_mut())
        .await?;
    Ok(rows
        .iter()
        .map(|r| RenewalRow {
            platform: r.get(0),
            channel: r.get(1),
            build: r.get(2),
            state: r.get(3),
            issued_at: manifest_issued_at(&r.get::<String, _>(4)),
        })
        .collect())
}

/// Releases due for renewal now (see `renewal_due`).
pub async fn renewal_check(db: &Database) -> hbb_common::ResultType<Vec<RenewalDue>> {
    Ok(renewal_due(&renewal_rows(db).await?, unix_now()))
}

/// At startup (after a minute) and then every `RENEWAL_CHECK_SECS`: a warn
/// line for each release due for renewal.
pub fn spawn_renewal_check(db: Database) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        loop {
            match renewal_check(&db).await {
                Ok(due) => {
                    for d in &due {
                        log::warn!("release renewal: {}", renewal_message(d));
                    }
                }
                Err(e) => log::warn!("release renewal check failed: {e}"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_CHECK_SECS)).await;
        }
    });
}

/// `QRDesk-utils release list`: one line per release (a release due for
/// renewal ends in `RENEW`), and the renewal warnings for stderr.
pub async fn cli_list(db: &Database) -> hbb_common::ResultType<(Vec<String>, Vec<String>)> {
    let due = renewal_check(db).await?;
    let mut c = db.conn().await?;
    let rows = sqlx::query(
        "select platform, build, version, channel, state, size, substr(sha256,1,16), created_at, file
         from qrd_release order by platform, build desc",
    )
    .fetch_all(c.deref_mut())
    .await?;
    let lines = rows
        .iter()
        .map(|r| {
            let platform = r.get::<String, _>(0);
            let build = r.get::<i64, _>(1);
            let flag = match due
                .iter()
                .find(|d| d.platform == platform && d.build == build)
            {
                Some(d) if d.expired => format!("  EXPIRED ({} d)", d.age_days),
                Some(d) => format!("  RENEW ({} d)", d.age_days),
                None => String::new(),
            };
            format!(
                "{:<14} build {:<4} {:<8} {:<6} {:<9} {:>10} {} {} {}{}",
                platform,
                build,
                r.get::<String, _>(2),
                r.get::<String, _>(3),
                r.get::<String, _>(4),
                r.get::<i64, _>(5),
                r.get::<String, _>(6),
                r.get::<chrono::NaiveDateTime, _>(7),
                r.get::<String, _>(8),
                flag,
            )
        })
        .collect();
    Ok((lines, due.iter().map(renewal_message).collect()))
}

/// Why `cli_set` refused.
#[derive(Debug)]
pub enum SetError {
    /// A b35+ build signed for `test`: promoting it needs a new signature
    /// and `release reissue`.
    NeedsResign(i64),
    /// The database failed; nothing was changed.
    Db(hbb_common::anyhow::Error),
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetError::NeedsResign(build) => write!(
                f,
                "build {build} is signed for the test channel and clients check that: \
                 sign it again with --channel stable (release-tools/qrd-sign.py) and run \
                 `release reissue`"
            ),
            SetError::Db(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SetError {}

impl From<hbb_common::anyhow::Error> for SetError {
    fn from(e: hbb_common::anyhow::Error) -> Self {
        SetError::Db(e)
    }
}

impl From<sqlx::Error> for SetError {
    fn from(e: sqlx::Error) -> Self {
        SetError::Db(e.into())
    }
}

/// `withdraw` stops handing a release out (devices never downgrade on their own);
/// `promote` moves a test build to stable. `Ok(false)`: no active release
/// `platform`/`build` (withdrawn and pruned ones included).
pub async fn cli_set(
    db: &Database,
    what: &str,
    platform: &str,
    build: i64,
) -> Result<bool, SetError> {
    // A database error while checking refuses: a database-only promote of a
    // b35+ test manifest would never reach stable devices.
    if what == "promote" && promote_needs_resign(db, platform, build).await? {
        return Err(SetError::NeedsResign(build));
    }
    let mut c = db.conn().await?;
    let q = match what {
        "withdraw" => "update qrd_release set state='withdrawn' where platform=? and build=? and state='active'",
        "promote" => "update qrd_release set channel='stable' where platform=? and build=? and state='active'",
        _ => return Ok(false),
    };
    Ok(sqlx::query(q)
        .bind(platform)
        .bind(build)
        .execute(c.deref_mut())
        .await?
        .rows_affected()
        > 0)
}

/// Whether the active release `platform`/`build` carries a manifest signed
/// for `test` that b35+ clients would refuse on a stable device, so a
/// database-only promote would not reach them. Legacy manifests (no
/// `issued_at`) promote as before; no active release is `Ok(false)` (the
/// promote then reports that there is none).
///
/// 该版本的清单是否为 `test` 签名、b35 起的正式设备会拒收；是则只改数据库的转正无效，须重签。
pub async fn promote_needs_resign(
    db: &Database,
    platform: &str,
    build: i64,
) -> hbb_common::ResultType<bool> {
    let mut c = db.conn().await?;
    let raw: Option<String> = sqlx::query(
        "select manifest from qrd_release where platform=? and build=? and state='active'",
    )
    .bind(platform)
    .bind(build)
    .fetch_optional(c.deref_mut())
    .await?
    .map(|r| r.get(0));
    Ok(raw
        .and_then(|r| parse_manifest(r.as_bytes()).ok())
        .map(|m| m.channel == "test" && m.issued_at.is_some())
        .unwrap_or(false))
}

/// `release reissue <manifest.json> <manifest.sig>`: replace the signed
/// manifest of an active release by a newly signed one for the same installer
/// -- to promote a b35+ build to stable, or to renew its `issued_at`. The
/// channel follows the new manifest.
///
/// 用同一安装包重新签名的清单替换原清单（转正式或续期），渠道以新清单为准。
pub async fn cli_reissue(
    db: &Database,
    pubkey: &str,
    manifest_path: &str,
    sig_path: &str,
) -> Result<String, String> {
    let pk = parse_pubkey(pubkey)?;
    let raw = std::fs::read(manifest_path).map_err(|e| format!("{manifest_path}: {e}"))?;
    let sig = std::fs::read_to_string(sig_path).map_err(|e| format!("{sig_path}: {e}"))?;
    reissue_in(db, &release_dir(), &pk, &raw, &sig).await
}

/// `cli_reissue` against the release store at `root`.
///
/// The new manifest must describe the same installer and must not be older
/// (`issued_at`) than the one it replaces, so an earlier signature (say the
/// original test-channel one) cannot be put back. The row is updated in a
/// `BEGIN IMMEDIATE` transaction; the two files are written beside the old
/// ones first and renamed into place inside it. Should a rename or the commit
/// fail, the transaction rolls back and the old files are written back, so
/// the database and the store keep the old, matching pair.
///
/// 只换清单和签名：必须是同一个安装包，且签发时间不能早于现有的，
/// 防止把旧的（例如测试渠道的）签名换回来。失败时数据库和文件一起恢复原状。
pub async fn reissue_in(
    db: &Database,
    root: &std::path::Path,
    pk: &sign::PublicKey,
    raw: &[u8],
    sig: &str,
) -> Result<String, String> {
    let m = verified_manifest(pk, raw, sig)?;
    let dir = root.join(&m.platform).join(m.build.to_string());
    let mut c = db.conn().await.map_err(|e| e.to_string())?;
    sqlx::query("begin immediate")
        .execute(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?;
    // (old manifest, old sig) once the files may have been touched.
    let mut touched: Option<(String, String)> = None;
    let r: Result<(), String> = async {
        let row = sqlx::query(
            "select manifest, sig from qrd_release where platform=? and build=? and state='active'",
        )
        .bind(&m.platform)
        .bind(m.build)
        .fetch_optional(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no active release {} build {}", m.platform, m.build))?;
        let (old_raw, old_sig): (String, String) = (row.get(0), row.get(1));
        let old = parse_manifest(old_raw.as_bytes())?;
        if (&old.file, old.size, &old.sha256, &old.version)
            != (&m.file, m.size, &m.sha256, &m.version)
        {
            return Err(
                "the new manifest describes another installer (file, size, sha256 or version)"
                    .into(),
            );
        }
        if let Some(was) = old.issued_at {
            if m.issued_at.map_or(true, |now| now < was) {
                return Err(format!(
                    "the new manifest is older (issued_at {}) than the one in use ({was}): \
                     sign it again",
                    m.issued_at.map(|t| t.to_string()).unwrap_or_else(|| "none".into())
                ));
            }
        }
        sqlx::query(
            "update qrd_release set manifest=?, sig=?, channel=? where platform=? and build=? and state='active'",
        )
        .bind(String::from_utf8_lossy(raw).to_string())
        .bind(sig.trim())
        .bind(&m.channel)
        .bind(&m.platform)
        .bind(m.build)
        .execute(c.deref_mut())
        .await
        .map_err(|e| e.to_string())?;
        let new = [
            ("manifest.json", raw),
            ("manifest.sig", sig.trim().as_bytes()),
        ];
        for (name, bytes) in new {
            let tmp = dir.join(format!(".{name}.new"));
            std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
        }
        touched = Some((old_raw, old_sig));
        for (name, _) in new {
            let tmp = dir.join(format!(".{name}.new"));
            std::fs::rename(&tmp, dir.join(name)).map_err(|e| format!("rename {name}: {e}"))?;
        }
        Ok(())
    }
    .await;
    let r = match r {
        Ok(()) => sqlx::query("commit")
            .execute(c.deref_mut())
            .await
            .map(|_| ())
            .map_err(|e| format!("commit: {e}")),
        Err(e) => Err(e),
    };
    if let Err(e) = r {
        if let Err(e2) = sqlx::query("rollback").execute(c.deref_mut()).await {
            log::error!("release: rollback failed: {e2}");
        }
        for name in ["manifest.json", "manifest.sig"] {
            let _ = std::fs::remove_file(dir.join(format!(".{name}.new")));
        }
        if let Some((old_raw, old_sig)) = touched {
            restore_manifest_files(&dir, &old_raw, &old_sig);
        }
        return Err(e);
    }
    Ok(format!(
        "Reissued {} {} (build {}) for channel {}",
        m.platform, m.version, m.build, m.channel
    ))
}

/// Put the recorded manifest pair back after a failed reissue.
fn restore_manifest_files(dir: &std::path::Path, raw: &str, sig: &str) {
    for (name, bytes) in [("manifest.json", raw), ("manifest.sig", sig)] {
        let tmp = dir.join(format!(".{name}.old"));
        let r = std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, dir.join(name)));
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            log::error!("release: cannot restore {}: {e}", dir.join(name).display());
        }
    }
}

/// `QRDesk-utils release target`: put a device on the stable or test channel.
pub async fn cli_target(db: &Database, device: &str, channel: &str) -> hbb_common::ResultType<()> {
    let mut c = db.conn().await?;
    if channel == "stable" {
        sqlx::query("delete from qrd_release_target where device_id=?")
            .bind(device)
            .execute(c.deref_mut())
            .await?;
    } else {
        sqlx::query("insert or replace into qrd_release_target(device_id, channel) values(?,?)")
            .bind(device)
            .bind(channel)
            .execute(c.deref_mut())
            .await?;
    }
    Ok(())
}

/// Device id -> the build it last reported to the update check, for the
/// device roster (`ListPeersResponse`). Empty on any error (the table appears
/// on first use): the roster then just carries build 0, "unknown".
pub async fn device_builds(db: &Database) -> std::collections::HashMap<String, i64> {
    let mut out = std::collections::HashMap::new();
    let Ok(mut c) = db.conn().await else {
        return out;
    };
    if let Ok(rows) =
        sqlx::query("select device_id, build from qrd_update_status where build is not null")
            .fetch_all(c.deref_mut())
            .await
    {
        // try_get: the roster must not abort the server on one odd row.
        for r in rows {
            if let (Ok(id), Ok(b)) = (r.try_get::<String, _>(0), r.try_get::<i64, _>(1)) {
                out.insert(id, b);
            }
        }
    }
    out
}

/// Per device, milliseconds since it last checked for updates or made a
/// signed API request (`seen_at` / `api_at`, the console's "last seen"
/// fallback). For the roster's devices that are not in memory: never seen
/// since start, or dropped by `evict_idle` after a day of silence.
pub async fn device_seen_ms(db: &Database) -> std::collections::HashMap<String, i64> {
    let mut out = std::collections::HashMap::new();
    let Ok(mut c) = db.conn().await else {
        return out;
    };
    if let Ok(rows) = sqlx::query(
        "select device_id, cast((julianday('now') - julianday(t)) * 86400000 as integer)
         from (select device_id, max(coalesce(seen_at, ''), coalesce(api_at, '')) as t
               from qrd_update_status)
         where t != ''",
    )
    .fetch_all(c.deref_mut())
    .await
    {
        for r in rows {
            if let (Ok(id), Ok(ms)) = (r.try_get::<String, _>(0), r.try_get::<i64, _>(1)) {
                out.insert(id, ms.max(0));
            }
        }
    }
    out
}

/// Doc 48 N-1: `seen_at` for devices that left memory (or a server about to
/// stop, doc 49 R-4), from when each last registered (`secs` ago). Only rows
/// that exist are touched (a made-up ID has none) and only moved forward.
/// Doc 49 R-5: `seen_at` therefore means "last update check or last
/// registration written back, whichever is later". Doc 49 R-4: one
/// transaction per `LAST_SEEN_BATCH` rows, so the single SQLite writer is not
/// held for long.
pub async fn note_last_seen(db: &Database, seen: Vec<(String, u64)>) -> hbb_common::ResultType<()> {
    for batch in seen.chunks(LAST_SEEN_BATCH) {
        note_last_seen_batch(db, batch.to_vec()).await?;
    }
    Ok(())
}

/// Rows per transaction in `note_last_seen`.
const LAST_SEEN_BATCH: usize = 2000;

async fn note_last_seen_batch(
    db: &Database,
    seen: Vec<(String, u64)>,
) -> hbb_common::ResultType<()> {
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            for (id, secs) in &seen {
                let at = format!("-{secs} seconds");
                sqlx::query(
                    "update qrd_update_status set seen_at = datetime('now', ?1)
                     where device_id = ?2 and (seen_at is null or seen_at < datetime('now', ?1))",
                )
                .bind(&at)
                .bind(id)
                .execute(c.deref_mut())
                .await?;
            }
            Ok::<_, hbb_common::anyhow::Error>(())
        }
        .await;
        let end = if r.is_ok() { "commit" } else { "rollback" };
        sqlx::query(end).execute(c.deref_mut()).await?;
        r
    })
    .await
}

/// `QRDesk-utils release status`: build and last update result per device.
pub async fn cli_status(db: &Database) -> hbb_common::ResultType<Vec<String>> {
    let mut c = db.conn().await?;
    let rows = sqlx::query(
        "select s.device_id, s.platform, s.build, s.version, s.seen_at, s.state, s.from_build, s.to_build,
         s.error, s.state_at, coalesce(t.channel, 'stable')
         from qrd_update_status s left join qrd_release_target t on t.device_id = s.device_id
         order by s.device_id",
    )
    .fetch_all(c.deref_mut())
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let last = match r.get::<Option<String>, _>(5) {
                Some(st) => format!(
                    "last: {st} {}->{} {} {}",
                    r.get::<Option<i64>, _>(6).unwrap_or(0),
                    r.get::<Option<i64>, _>(7).unwrap_or(0),
                    r.get::<Option<String>, _>(8).unwrap_or_default(),
                    r.get::<Option<chrono::NaiveDateTime>, _>(9)
                        .map(|t| t.to_string())
                        .unwrap_or_default()
                ),
                None => String::new(),
            };
            // Device-reported text: no terminal escapes on the admin's screen.
            qrd::cli_safe(&format!(
                "{:<11} {:<14} build {:<4} {:<8} [{}] seen {}  {}",
                r.get::<String, _>(0),
                r.get::<Option<String>, _>(1).unwrap_or_default(),
                r.get::<Option<i64>, _>(2).unwrap_or(0),
                r.get::<Option<String>, _>(3).unwrap_or_default(),
                r.get::<String, _>(10),
                r.get::<Option<chrono::NaiveDateTime>, _>(4)
                    .map(|t| t.to_string())
                    .unwrap_or_default(),
                last
            ))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn temp_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = Database::open(url.to_str().unwrap(), crate::database::OpenMode::Create)
            .await
            .unwrap();
        (dir, db)
    }

    fn release(sk: &sign::SecretKey, build: i64, channel: &str, file: &[u8]) -> (Vec<u8>, String) {
        let m = json!({"product": "QRDesk", "platform": "macos-arm64", "build": build, "version": "1.0.0",
            "channel": channel, "file": "QRDesk.zip", "size": file.len(),
            "sha256": qrd::hex(&sha256::hash(file).0), "min_from_build": 1, "issued_at": unix_now()})
        .to_string()
        .into_bytes();
        let sig = base64::encode(sign::sign_detached(&release_message(&m), sk).to_bytes());
        (m, sig)
    }

    async fn rows(db: &Database) -> i64 {
        sqlx::query("select count(*) from qrd_release")
            .fetch_one(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
            .get(0)
    }

    /// Names in `<root>/macos-arm64` other than build directories.
    fn staging_left(root: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(root.join("macos-arm64"))
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with('.'))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn publish_records_before_moving_into_place() {
        sodiumoxide::init().ok();
        let (_d, db) = temp_db().await;
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join("releases");
        let src_dir = tempfile::tempdir().unwrap();
        let src = src_dir.path().join("QRDesk.zip");
        let body = b"installer bytes".to_vec();
        std::fs::write(&src, &body).unwrap();
        let (pk, sk) = sign::gen_keypair();

        // Wrong content: nothing recorded, nothing created.
        let (m, sig) = release(&sk, 40, "stable", b"other bytes!!!!");
        assert!(publish_in(&db, &root, &pk, &m, &sig, &src, false)
            .await
            .is_err());
        assert_eq!(rows(&db).await, 0);
        assert!(!root.join("macos-arm64").join("40").exists());

        // Something that is not a directory sits where build 40 goes: the
        // move fails after the insert, so the insert is rolled back and the
        // staging directory removed.
        std::fs::create_dir_all(root.join("macos-arm64")).unwrap();
        std::fs::write(root.join("macos-arm64").join("40"), b"junk").unwrap();
        let (m, sig) = release(&sk, 40, "stable", &body);
        let e = publish_in(&db, &root, &pk, &m, &sig, &src, false)
            .await
            .unwrap_err();
        assert!(!e.is_empty());
        assert_eq!(rows(&db).await, 0);
        assert!(staging_left(&root).is_empty(), "{:?}", staging_left(&root));
        assert!(src.exists(), "a copy never consumes the source");
        std::fs::remove_file(root.join("macos-arm64").join("40")).unwrap();

        // A leftover directory of an interrupted run is replaced.
        std::fs::create_dir_all(root.join("macos-arm64").join("40")).unwrap();
        std::fs::write(root.join("macos-arm64").join("40").join("stale"), b"x").unwrap();
        let msg = publish_in(&db, &root, &pk, &m, &sig, &src, false)
            .await
            .unwrap();
        assert!(msg.contains("build 40"), "{msg}");
        let dir = root.join("macos-arm64").join("40");
        assert_eq!(std::fs::read(dir.join("QRDesk.zip")).unwrap(), body);
        assert_eq!(std::fs::read(dir.join("manifest.json")).unwrap(), m);
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.sig")).unwrap(),
            sig
        );
        assert!(!dir.join("stale").exists());
        assert_eq!(rows(&db).await, 1);
        assert!(staging_left(&root).is_empty());

        // The same build again: refused, the published one untouched.
        assert!(publish_in(&db, &root, &pk, &m, &sig, &src, false)
            .await
            .is_err());
        assert_eq!(rows(&db).await, 1);
        assert_eq!(std::fs::read(dir.join("QRDesk.zip")).unwrap(), body);
        assert!(staging_left(&root).is_empty());
    }

    fn signed(sk: &sign::SecretKey, m: &Value) -> (Vec<u8>, String) {
        let raw = m.to_string().into_bytes();
        let sig = base64::encode(sign::sign_detached(&release_message(&raw), sk).to_bytes());
        (raw, sig)
    }

    /// Everything under `<root>` (relative paths), to show a refused add left nothing.
    fn tree(root: &std::path::Path) -> Vec<String> {
        fn walk(base: &std::path::Path, d: &std::path::Path, out: &mut Vec<String>) {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    out.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned());
                    if p.is_dir() {
                        walk(base, &p, out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    #[tokio::test]
    async fn publish_rejections_leave_nothing_behind() {
        sodiumoxide::init().ok();
        let (_d, db) = temp_db().await;
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join("releases");
        let src_dir = tempfile::tempdir().unwrap();
        let src = src_dir.path().join("QRDesk.zip");
        let body = b"installer bytes".to_vec();
        std::fs::write(&src, &body).unwrap();
        let (pk, sk) = sign::gen_keypair();
        let (other_pk, other_sk) = sign::gen_keypair();
        let good = json!({"product": "QRDesk", "platform": "macos-arm64", "build": 50, "version": "1.0.0",
            "channel": "test", "file": "QRDesk.zip", "size": body.len(),
            "sha256": qrd::hex(&sha256::hash(&body).0), "min_from_build": 1, "issued_at": unix_now()});
        let with = |k: &str, v: Value| {
            let mut m = good.clone();
            m[k] = v;
            m
        };

        let (raw, sig) = signed(&sk, &good);
        let mut cases: Vec<(&str, Vec<u8>, String, sign::PublicKey)> = vec![
            (
                "signed by another key",
                raw.clone(),
                signed(&other_sk, &good).1,
                pk,
            ),
            (
                "checked against another key",
                raw.clone(),
                sig.clone(),
                other_pk,
            ),
            ("signature not base64", raw.clone(), "%%%".into(), pk),
            (
                "signature of other bytes",
                with("build", json!(51)).to_string().into_bytes(),
                sig.clone(),
                pk,
            ),
            ("empty signature", raw.clone(), String::new(), pk),
        ];
        for (what, m) in [
            ("wrong product", with("product", json!("RustDesk"))),
            ("no product", {
                let mut m = good.clone();
                m.as_object_mut().unwrap().remove("product");
                m
            }),
            ("bad channel", with("channel", json!("beta"))),
            ("zero build", with("build", json!(0))),
            ("negative build", with("build", json!(-3))),
            ("bad platform", with("platform", json!("../x"))),
            (
                "private installer name",
                with("file", json!("QRDesk-host=a,key=b.exe")),
            ),
            ("path in file name", with("file", json!("../QRDesk.zip"))),
            ("bad sha256", with("sha256", json!("00"))),
            ("zero size", with("size", json!(0))),
            ("no version", with("version", json!(""))),
            ("size differs", with("size", json!(body.len() + 1))),
            ("sha256 differs", with("sha256", json!("ab".repeat(32)))),
        ] {
            let (raw, sig) = signed(&sk, &m);
            cases.push((what, raw, sig, pk));
        }
        for (what, raw, sig, key) in &cases {
            let r = publish_in(&db, &root, key, raw, sig, &src, false).await;
            assert!(r.is_err(), "{what}: {r:?}");
            assert_eq!(rows(&db).await, 0, "{what}");
            assert!(
                tree(&root).iter().all(|p| p == "macos-arm64"),
                "{what}: {:?}",
                tree(&root)
            );
        }
        // A source that does not exist.
        let missing = src_dir.path().join("nope.zip");
        assert!(publish_in(&db, &root, &pk, &raw, &sig, &missing, false)
            .await
            .is_err());
        assert_eq!(rows(&db).await, 0);
        assert!(src.exists(), "a refused add never consumes the source");

        // Build order: the first add works, then the same and lower builds are
        // refused -- withdrawn and pruned builds count too.
        publish_in(&db, &root, &pk, &raw, &sig, &src, false)
            .await
            .unwrap();
        let before = tree(&root);
        for b in [50, 49, 1] {
            let (raw, sig) = signed(&sk, &with("build", json!(b)));
            let e = publish_in(&db, &root, &pk, &raw, &sig, &src, false)
                .await
                .unwrap_err();
            assert!(e.contains("must increase"), "{b}: {e}");
            assert_eq!(rows(&db).await, 1);
            assert_eq!(tree(&root), before, "{b}");
        }
        cli_set(&db, "withdraw", "macos-arm64", 50).await.unwrap();
        let (raw50, sig50) = signed(&sk, &good);
        assert!(
            publish_in(&db, &root, &pk, &raw50, &sig50, &src, false)
                .await
                .is_err(),
            "withdrawn build reused"
        );
        // Another platform has its own sequence.
        let (raw, sig) = signed(&sk, &with("platform", json!("windows-x64")));
        publish_in(&db, &root, &pk, &raw, &sig, &src, false)
            .await
            .unwrap();
        assert_eq!(rows(&db).await, 2);
        assert!(root
            .join("windows-x64")
            .join("50")
            .join("QRDesk.zip")
            .exists());
    }

    /// `release add` checks that fail before anything is published (these
    /// never reach `release_dir()`, so the process-wide store is not touched).
    #[tokio::test]
    async fn cli_add_rejections() {
        sodiumoxide::init().ok();
        let (_d, db) = temp_db().await;
        let dir = tempfile::tempdir().unwrap();
        let body = b"installer bytes".to_vec();
        let (pk, sk) = sign::gen_keypair();
        let (other_pk, _) = sign::gen_keypair();
        let m = json!({"product": "QRDesk", "platform": "macos-arm64", "build": 60, "version": "1.0.0",
            "channel": "test", "file": "QRDesk.zip", "size": body.len(),
            "sha256": qrd::hex(&sha256::hash(&body).0), "min_from_build": 1, "issued_at": unix_now()});
        let (raw, sig) = signed(&sk, &m);
        let mp = dir.path().join("manifest.json");
        let sp = dir.path().join("manifest.sig");
        let renamed = dir.path().join("Other.zip");
        std::fs::write(&mp, &raw).unwrap();
        std::fs::write(&sp, format!("{sig}\n")).unwrap();
        std::fs::write(&renamed, &body).unwrap();
        let s = |p: &std::path::Path| p.to_str().unwrap().to_owned();
        let pkb = base64::encode(pk);

        for (what, key) in [
            ("not base64", "%%%".to_owned()),
            ("short key", base64::encode([1u8; 16])),
            ("wrong key", base64::encode(other_pk)),
        ] {
            let r = cli_add(&db, &key, &s(&mp), &s(&sp), &s(&renamed)).await;
            assert!(r.is_err(), "{what}");
        }
        let e = cli_add(&db, &pkb, &s(&mp), &s(&sp), &s(&renamed))
            .await
            .unwrap_err();
        assert!(e.contains("file name differs"), "{e}");
        let e = cli_add(
            &db,
            &pkb,
            &s(&dir.path().join("none.json")),
            &s(&sp),
            &s(&renamed),
        )
        .await
        .unwrap_err();
        assert!(e.contains("none.json"), "{e}");
        let e = cli_add(
            &db,
            &pkb,
            &s(&mp),
            &s(&dir.path().join("none.sig")),
            &s(&renamed),
        )
        .await
        .unwrap_err();
        assert!(e.contains("none.sig"), "{e}");
        assert_eq!(rows(&db).await, 0);
    }

    #[tokio::test]
    async fn release_file_follows_the_device_channel() {
        let (_d, db) = temp_db().await;
        {
            let mut c = db.conn().await.unwrap();
            for (b, ch) in [(30, "stable"), (31, "test")] {
                sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig)
                             values('macos-arm64', ?, '1.0.0', ?, ?, 1, '', '', '')")
                    .bind(b)
                    .bind(ch)
                    .bind(format!("Q{b}.zip"))
                    .execute(c.deref_mut())
                    .await
                    .unwrap();
            }
        }
        let f = |b: i64, id: &'static str| {
            let db = db.clone();
            async move { release_file_for(&db, "macos-arm64", b, id).await }
        };
        assert_eq!(f(30, "100").await.as_deref(), Some("Q30.zip"));
        assert_eq!(f(31, "100").await, None, "stable device, test build");
        cli_target(&db, "100", "test").await.unwrap();
        assert_eq!(f(31, "100").await.as_deref(), Some("Q31.zip"));
        assert_eq!(f(30, "100").await.as_deref(), Some("Q30.zip"));
        assert_eq!(f(31, "200").await, None);
        cli_set(&db, "withdraw", "macos-arm64", 31).await.unwrap();
        assert_eq!(f(31, "100").await, None);
    }

    #[test]
    fn range_parsing() {
        assert_eq!(parse_range("", 100), Ok(None));
        assert_eq!(parse_range("bytes=0-", 100), Ok(Some((0, 99))));
        assert_eq!(parse_range("bytes=10-19", 100), Ok(Some((10, 19))));
        assert_eq!(parse_range("bytes=90-200", 100), Ok(Some((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Ok(Some((90, 99))));
        assert!(parse_range("bytes=100-", 100).is_err());
        assert!(parse_range("bytes=5-1", 100).is_err());
        assert!(parse_range("bytes=0-1,3-4", 100).is_err());
        assert!(parse_range("items=0-1", 100).is_err());
    }

    #[test]
    fn file_names() {
        assert!(valid_file_name("QRDesk-1.7.0-macos-arm64.zip"));
        assert!(valid_file_name("QRDesk-1.7.0+75-install.exe"));
        assert!(!valid_file_name("QRDesk-1.6.0-host=a.b+41116,key=xyz,.exe"));
        assert!(!valid_file_name("../etc/passwd"));
        assert!(!valid_file_name(".hidden"));
        assert!(
            valid_platform("macos-arm64") && !valid_platform("macOS") && !valid_platform("a/b")
        );
    }

    #[test]
    fn release_signature() {
        let (pk, sk) = sign::gen_keypair();
        let m = br#"{"product":"QRDesk","platform":"macos-arm64","build":75,"version":"1.7.0","channel":"stable","file":"a.zip","size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","min_from_build":74,"issued_at":1800000000}"#;
        let sig = base64::encode(sign::sign_detached(&release_message(m), &sk).to_bytes());
        assert!(verify_release(&pk, m, &sig));
        let parsed = parse_manifest(m).unwrap();
        assert_eq!(parsed.build, 75);
        assert_eq!(parsed.min_from_build, 74);
        // One byte changed -> rejected; a heartbeat-style signature -> rejected.
        let mut bad = m.to_vec();
        bad[60] ^= 1;
        assert!(!verify_release(&pk, &bad, &sig));
        let hb = base64::encode(
            sign::sign_detached(&qrd::response_message("/x", "1", m), &sk).to_bytes(),
        );
        assert!(!verify_release(&pk, m, &hb));
        let (other, _) = sign::gen_keypair();
        assert!(!verify_release(&other, m, &sig));
    }

    #[test]
    fn issued_at_required_from_build_35() {
        let m = |build: i64, issued: Option<i64>| {
            let mut v = json!({"product":"QRDesk","platform":"macos-arm64","build":build,"version":"1.0.0",
                "channel":"test","file":"a.zip","size":1,"sha256":"00".repeat(32)});
            if let Some(t) = issued {
                v["issued_at"] = json!(t);
            }
            parse_manifest(v.to_string().as_bytes())
        };
        // b17-b34 were signed without it and stay readable.
        assert_eq!(m(34, None).unwrap().issued_at, None);
        assert!(m(35, None).is_err());
        assert_eq!(
            m(35, Some(1_800_000_000)).unwrap().issued_at,
            Some(1_800_000_000)
        );
        // A string is not a timestamp.
        let v = json!({"product":"QRDesk","platform":"macos-arm64","build":40,"version":"1.0.0",
            "channel":"test","file":"a.zip","size":1,"sha256":"00".repeat(32),"issued_at":"1800000000"});
        assert!(parse_manifest(v.to_string().as_bytes()).is_err());
    }

    #[test]
    fn renewal_due_reports_the_offered_release_once_150_days_old() {
        let now = 1_900_000_000;
        let day = 86400;
        let row = |p: &str, ch: &str, b: i64, st: &str, at: Option<i64>| RenewalRow {
            platform: p.into(),
            channel: ch.into(),
            build: b,
            state: st.into(),
            issued_at: at,
        };
        assert!(!renewal_is_due(None, now));
        assert!(!renewal_is_due(Some(now - RENEW_AFTER_SECS), now));
        assert!(renewal_is_due(Some(now - RENEW_AFTER_SECS - 1), now));
        let rows = vec![
            // macos stable: newest (41) is old -> due; 40 superseded.
            row("macos-arm64", "stable", 41, "active", Some(now - 151 * day)),
            row("macos-arm64", "stable", 40, "active", Some(now - 175 * day)),
            // macos test: newest is fresh, the older one is not reported.
            row("macos-arm64", "test", 43, "active", Some(now - 2 * day)),
            row("macos-arm64", "test", 42, "active", Some(now - 160 * day)),
            // windows stable: newest active is past 180 days (withdrawn 45 ignored).
            row("windows-x64", "stable", 45, "withdrawn", Some(now - day)),
            row("windows-x64", "stable", 44, "active", Some(now - 181 * day)),
            // windows test: no issued_at (b34 and earlier) never expires.
            row("windows-x64", "test", 34, "active", None),
        ];
        let due = renewal_due(&rows, now);
        assert_eq!(due.len(), 2, "{due:?}");
        assert_eq!(
            (due[0].platform.as_str(), due[0].build),
            ("macos-arm64", 41)
        );
        assert_eq!(due[0].age_days, 151);
        assert!(!due[0].expired);
        assert!(renewal_message(&due[0]).contains("in 29 days"));
        assert!(renewal_message(&due[0]).contains("--channel stable"));
        assert_eq!(
            (due[1].platform.as_str(), due[1].build),
            ("windows-x64", 44)
        );
        assert!(due[1].expired);
        assert!(renewal_message(&due[1]).contains("already refuse"));
        assert_eq!(manifest_issued_at(r#"{"issued_at":5}"#), Some(5));
        assert_eq!(manifest_issued_at("{}"), None);
        assert_eq!(manifest_issued_at("not json"), None);
    }

    #[test]
    fn issued_at_window() {
        let now = 1_800_000_000;
        let with = |t: Option<i64>| Manifest {
            platform: "macos-arm64".into(),
            build: 40,
            version: "1.0.0".into(),
            channel: "test".into(),
            file: "a.zip".into(),
            size: 1,
            sha256: "00".repeat(32),
            min_from_build: 0,
            issued_at: t,
        };
        assert!(check_issued(&with(None), now).is_ok());
        assert!(check_issued(&with(Some(now)), now).is_ok());
        assert!(check_issued(&with(Some(now - MANIFEST_MAX_AGE_SECS)), now).is_ok());
        assert!(check_issued(&with(Some(now - MANIFEST_MAX_AGE_SECS - 1)), now).is_err());
        assert!(check_issued(&with(Some(now + MANIFEST_MAX_AHEAD_SECS)), now).is_ok());
        assert!(check_issued(&with(Some(now + MANIFEST_MAX_AHEAD_SECS + 1)), now).is_err());
    }

    #[tokio::test]
    async fn stale_manifest_is_not_published() {
        sodiumoxide::init().ok();
        let (_d, db) = temp_db().await;
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join("releases");
        let src = store.path().join("QRDesk.zip");
        let body = b"installer bytes".to_vec();
        std::fs::write(&src, &body).unwrap();
        let (pk, sk) = sign::gen_keypair();
        let m = json!({"product": "QRDesk", "platform": "macos-arm64", "build": 40, "version": "1.0.0",
            "channel": "test", "file": "QRDesk.zip", "size": body.len(),
            "sha256": qrd::hex(&sha256::hash(&body).0), "min_from_build": 1,
            "issued_at": unix_now() - MANIFEST_MAX_AGE_SECS - 10});
        let (raw, sig) = signed(&sk, &m);
        let r = publish_in(&db, &root, &pk, &raw, &sig, &src, false).await;
        assert!(r.unwrap_err().contains("older than 180 days"));
        assert_eq!(rows(&db).await, 0);
    }

    #[tokio::test]
    async fn promote_of_a_test_signed_b35_build_needs_reissue() {
        sodiumoxide::init().ok();
        let (_d, db) = temp_db().await;
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join("releases");
        let src = store.path().join("QRDesk.zip");
        let body = b"installer bytes".to_vec();
        std::fs::write(&src, &body).unwrap();
        let (pk, sk) = sign::gen_keypair();
        let (other_pk, other_sk) = sign::gen_keypair();
        let _ = other_pk;
        let base = json!({"product": "QRDesk", "platform": "macos-arm64", "build": 40, "version": "1.0.0",
            "channel": "test", "file": "QRDesk.zip", "size": body.len(),
            "sha256": qrd::hex(&sha256::hash(&body).0), "min_from_build": 1, "issued_at": unix_now()});
        let (raw, sig) = signed(&sk, &base);
        publish_in(&db, &root, &pk, &raw, &sig, &src, false)
            .await
            .unwrap();
        assert!(promote_needs_resign(&db, "macos-arm64", 40).await.unwrap());
        assert!(cli_set(&db, "promote", "macos-arm64", 40).await.is_err());

        let with = |k: &str, v: Value| {
            let mut m = base.clone();
            m[k] = v;
            m
        };
        // Another installer, another key, or an unknown build: refused, nothing changes.
        for (what, raw, sig) in [
            (
                "other sha256",
                signed(&sk, &with("sha256", json!("ab".repeat(32)))),
            ),
            (
                "other version",
                signed(&sk, &with("version", json!("1.0.1"))),
            ),
            (
                "other key",
                (
                    signed(&sk, &with("channel", json!("stable"))).0,
                    signed(&other_sk, &with("channel", json!("stable"))).1,
                ),
            ),
            ("unknown build", signed(&sk, &with("build", json!(41)))),
        ]
        .map(|(w, (r, s))| (w, r, s))
        {
            assert!(
                reissue_in(&db, &root, &pk, &raw, &sig).await.is_err(),
                "{what}"
            );
        }
        assert!(promote_needs_resign(&db, "macos-arm64", 40).await.unwrap());

        // Re-signed for stable: replaces the manifest, moves the channel.
        let stable = with("channel", json!("stable"));
        let (sraw, ssig) = signed(&sk, &stable);
        reissue_in(&db, &root, &pk, &sraw, &ssig).await.unwrap();
        assert!(!promote_needs_resign(&db, "macos-arm64", 40).await.unwrap());
        let r = sqlx::query("select channel, manifest, sig from qrd_release where build=40")
            .fetch_one(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        assert_eq!(r.get::<String, _>(0), "stable");
        assert_eq!(r.get::<String, _>(1).as_bytes(), sraw.as_slice());
        assert_eq!(r.get::<String, _>(2), ssig);
        let dir = root.join("macos-arm64").join("40");
        assert_eq!(std::fs::read(dir.join("manifest.json")).unwrap(), sraw);
        assert_eq!(
            std::fs::read_to_string(dir.join("manifest.sig")).unwrap(),
            ssig
        );
        assert!(dir.join("QRDesk.zip").exists());
        // Promote is now a no-op that succeeds.
        assert!(cli_set(&db, "promote", "macos-arm64", 40).await.unwrap());

        // A legacy (b34, no issued_at) test build still promotes in the database only.
        sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig)
                     values('macos-arm64', 34, '1.0.0', 'test', 'Q.zip', 1, ?, ?, 's')")
            .bind("00".repeat(32))
            .bind(json!({"product":"QRDesk","platform":"macos-arm64","build":34,"version":"1.0.0",
                "channel":"test","file":"Q.zip","size":1,"sha256":"00".repeat(32)}).to_string())
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        assert!(!promote_needs_resign(&db, "macos-arm64", 34).await.unwrap());
        assert!(cli_set(&db, "promote", "macos-arm64", 34).await.unwrap());
    }

    /// A b40 test build published into a fresh store: (db, store dir, root,
    /// pk, sk, its manifest).
    async fn b40() -> (
        tempfile::TempDir,
        Database,
        tempfile::TempDir,
        std::path::PathBuf,
        sign::PublicKey,
        sign::SecretKey,
        Value,
    ) {
        sodiumoxide::init().ok();
        let (d, db) = temp_db().await;
        let store = tempfile::tempdir().unwrap();
        let root = store.path().join("releases");
        let src = store.path().join("QRDesk.zip");
        let body = b"installer bytes".to_vec();
        std::fs::write(&src, &body).unwrap();
        let (pk, sk) = sign::gen_keypair();
        let m = json!({"product": "QRDesk", "platform": "macos-arm64", "build": 40, "version": "1.0.0",
            "channel": "test", "file": "QRDesk.zip", "size": body.len(),
            "sha256": qrd::hex(&sha256::hash(&body).0), "min_from_build": 1, "issued_at": unix_now() - 100});
        let (raw, sig) = signed(&sk, &m);
        publish_in(&db, &root, &pk, &raw, &sig, &src, false)
            .await
            .unwrap();
        (d, db, store, root, pk, sk, m)
    }

    async fn b40_row(db: &Database) -> (String, String, String) {
        let r = sqlx::query("select channel, manifest, sig from qrd_release where build=40")
            .fetch_one(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    }

    #[tokio::test]
    async fn reissue_refuses_an_older_manifest() {
        let (_d, db, _s, root, pk, sk, m) = b40().await;
        let before = b40_row(&db).await;
        let mut old = m.clone();
        old["channel"] = json!("stable");
        old["issued_at"] = json!(unix_now() - 200);
        let (raw, sig) = signed(&sk, &old);
        let e = reissue_in(&db, &root, &pk, &raw, &sig).await.unwrap_err();
        assert!(e.contains("older"), "{e}");
        assert_eq!(b40_row(&db).await, before);
        // Same or newer: accepted.
        old["issued_at"] = m["issued_at"].clone();
        let (raw, sig) = signed(&sk, &old);
        reissue_in(&db, &root, &pk, &raw, &sig).await.unwrap();
        assert_eq!(b40_row(&db).await.0, "stable");
    }

    #[tokio::test]
    async fn failed_reissue_leaves_database_and_files_as_they_were() {
        let (_d, db, _s, root, pk, sk, m) = b40().await;
        let dir = root.join("macos-arm64").join("40");
        let before = b40_row(&db).await;
        let files = |dir: &std::path::Path| std::fs::read(dir.join("manifest.json")).unwrap();
        let json_before = files(&dir);
        // manifest.sig replaced by a non-empty directory: its rename fails
        // after manifest.json was already swapped.
        std::fs::remove_file(dir.join("manifest.sig")).unwrap();
        std::fs::create_dir(dir.join("manifest.sig")).unwrap();
        std::fs::write(dir.join("manifest.sig").join("x"), b"x").unwrap();
        let mut new = m.clone();
        new["channel"] = json!("stable");
        new["issued_at"] = json!(unix_now());
        let (raw, sig) = signed(&sk, &new);
        assert!(reissue_in(&db, &root, &pk, &raw, &sig).await.is_err());
        assert_eq!(b40_row(&db).await, before, "database unchanged");
        assert_eq!(files(&dir), json_before, "manifest.json restored");
        assert!(!dir.join(".manifest.json.new").exists());
        assert!(!dir.join(".manifest.sig.new").exists());
        assert!(promote_needs_resign(&db, "macos-arm64", 40).await.unwrap());
    }

    #[tokio::test]
    async fn promote_refuses_on_error_and_names_withdrawn_builds_correctly() {
        let (_d, db, _s, _root, _pk, _sk, _m) = b40().await;
        assert!(matches!(
            cli_set(&db, "promote", "macos-arm64", 40).await,
            Err(SetError::NeedsResign(40))
        ));
        // Withdrawn: "no active release", not "sign it again".
        assert!(cli_set(&db, "withdraw", "macos-arm64", 40).await.unwrap());
        assert!(!promote_needs_resign(&db, "macos-arm64", 40).await.unwrap());
        assert!(!cli_set(&db, "promote", "macos-arm64", 40).await.unwrap());
        // The check cannot run: refused, not waved through.
        sqlx::query("drop table qrd_release")
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        assert!(promote_needs_resign(&db, "macos-arm64", 40).await.is_err());
        assert!(matches!(
            cli_set(&db, "promote", "macos-arm64", 40).await,
            Err(SetError::Db(_))
        ));
    }

    #[test]
    fn latest_cache_is_capped_without_a_clear_all() {
        let mut m = HashMap::new();
        let key = |i: usize| ("macos-arm64".to_owned(), format!("{i}"));
        for i in 0..LATEST_MAX {
            latest_insert(&mut m, key(i), None);
        }
        assert_eq!(m.len(), LATEST_MAX);
        // Full of live answers: the new one is not cached, nothing is dropped.
        latest_insert(&mut m, key(LATEST_MAX), None);
        assert_eq!(m.len(), LATEST_MAX);
        assert!(!m.contains_key(&key(LATEST_MAX)));
        // An existing key is refreshed in place.
        latest_insert(&mut m, key(0), None);
        assert_eq!(m.len(), LATEST_MAX);
        // Expired answers make room.
        let old = std::time::Instant::now()
            .checked_sub(LATEST_TTL * 2)
            .unwrap();
        for i in 0..10 {
            m.get_mut(&key(i)).unwrap().0 = old;
        }
        latest_insert(&mut m, key(LATEST_MAX), None);
        assert_eq!(m.len(), LATEST_MAX - 10 + 1);
        assert!(m.contains_key(&key(LATEST_MAX)));
    }

    #[test]
    fn manifest_rejects() {
        let base = json!({"product":"QRDesk","platform":"windows-x64","build":75,"version":"1.7.0",
            "channel":"stable","file":"x.exe","size":1,"sha256":"00".repeat(32),"issued_at":1800000000});
        assert!(parse_manifest(base.to_string().as_bytes()).is_ok());
        for (k, v) in [
            ("product", json!("RustDesk")),
            ("channel", json!("beta")),
            ("build", json!(0)),
            ("file", json!("a,b.exe")),
            ("sha256", json!("xyz")),
            ("platform", json!("Win")),
        ] {
            let mut m = base.clone();
            m[k] = v;
            assert!(parse_manifest(m.to_string().as_bytes()).is_err(), "{k}");
        }
    }
}
