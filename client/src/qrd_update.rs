//! legacy 1.7.0: updates distributed by the self-hosted QRDeskServer.
//!
//! Trust: every release carries a manifest signed with an offline *release
//! key*. Its public half is compiled in (env `QRD_RELEASE_PUBKEY` at build
//! time); without it this whole module is inert, which is how the public
//! source ships. As far as trust goes the server only stores and distributes
//! files: it also answers `check`, relays a controller's `push` and records
//! `report`, but a compromised server or a man in the middle can at worst
//! withhold an update or choose when a properly signed one is offered -- never
//! install anything else. Before anything is installed:
//!
//! 1. the manifest signature checks out against the compiled-in key;
//! 2. platform matches, build is strictly newer (no downgrade/replay), and our
//!    build is at least `min_from_build`; since b35 also `issued_at` (180 days)
//!    and the channel this device pinned (`OPT_CHANNEL`);
//! 3. size and sha256 of the downloaded file match the manifest;
//! 4. macOS: the bundle's version/build match, `codesign --verify --deep --strict`
//!    passes, and its designated requirement equals the installed app's (a
//!    different one would cost every device its TCC grants).
//!
//! The privileged half re-checks everything itself on a root-only copy of the
//! file: on macOS the user `--server` downloads and asks the root service over the
//! protected `_service` IPC (like 1.6.0's secure restart), and so it does on
//! Linux; on Windows the `--server` already runs as SYSTEM.
//!
//! Installation reuses upstream's transactional updaters (macOS
//! `update_from_zip_as_root`, Windows `--update`), with one addition: a health
//! check. The new build must complete a heartbeat with the server within
//! `HEALTH_SECS`; it then writes a marker the installer (macOS) or a watchdog
//! task (Windows) waits for, and without it the old build is put back. Linux
//! installs the package with apt-get and has no rollback.
//!
//! Triggers: the heartbeat answer's `update_hint` (shown as a banner in the main
//! window), the GUI ("check" / "install"), a controller's push (`update` in the
//! heartbeat answer, no prompt), and the opt-in unattended mode.
//!
//! 由自建服务端分发的更新。
//!
//! 信任边界：每个发布都带一份用离线*发布密钥*签名的清单，公钥在编译时写入程序；没有公钥时整个模
//! 块不工作（公开源码就是这样）。从信任角度看，服务端只负责存放和分发文件；`check`、`push`、
//! `report` 是控制接口。服务端被攻破或有中间人时，最多是不给更新，或决定何时推送一个签名正确的
//! 更新，绝不能让设备装上别的东西。
//!
//! 安装前依次核对：清单签名；平台相符、build 严格更新（防降级和重放）、不低于
//! `min_from_build`、签发时间和渠道；文件大小与 sha256；macOS 还核对应用包的版本和代码签名身份
//! （身份不同会让设备丢失系统授权）。
//!
//! 有特权的一侧不采信交来的任何东西，会在只有 root / SYSTEM 能写的副本上把检查重做一遍。
//!
//! 新 build 必须在 `HEALTH_SECS` 内完成一次与服务端的心跳，否则 macOS 和 Windows 自动恢复旧
//! build；Linux 用 apt-get 安装，不能回滚。任何一步失败都保持现有版本，自动安装一天内不再重试该
//! build。

use crate::hbbs_http::qrd_api;
use hbb_common::{
    bail,
    config::{Config, LocalConfig},
    log,
    sodiumoxide::crypto::{hash::sha256, sign},
    tokio, ResultType,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const PUBKEY: Option<&str> = option_env!("QRD_RELEASE_PUBKEY");
/// Seconds the new build has to reach the server before it is rolled back.
pub const HEALTH_SECS: u32 = 300;

/// Main-window banner and manual checks (default on).
pub const OPT_CHECK: &str = "qrd-update-check";
/// Install unattended between 02:00 and 05:00 when idle (default off).
pub const OPT_AUTO: &str = "qrd-update-auto";
/// `to|from|unix_ts`, written just before installing, read by the next start.
const OPT_PENDING: &str = "qrd-update-pending";
/// A build the user chose to skip; no banner for it.
const OPT_SKIP: &str = "qrd-update-skip";
/// `build|unix_ts` of the last failed attempt: no automatic retry for a day.
const OPT_FAILED: &str = "qrd-update-failed";
/// `build|unix_ts` of the last unattended install put off because the night
/// window ended first (doc 29c C-7). Not a failure: the next night retries.
const OPT_DEFERRED: &str = "qrd-update-deferred";
/// How long the root service may take to answer an install request (macOS, Linux).
/// It only copies, hashes, unpacks and checks the signature before answering.
#[cfg(any(test, target_os = "macos", target_os = "linux"))]
const ROOT_INSTALL_WAIT: Duration = Duration::from_secs(180);
/// The channel this device accepts, `stable` or `test`. Pinned from
/// the first verified check answer; afterwards only `--option` changes it, so a
/// compromised server cannot move a stable device to test builds.
///
/// 本设备接受的渠道，`stable` 或 `test`。首次收到经验证的检查应答时固定下来，之后只能由
/// `--option` 修改，因此被攻破的服务端不能把正式渠道的设备转到测试版。
pub const OPT_CHANNEL: &str = "qrd-update-channel";
/// The last build whose manifests were signed without `issued_at`.
const LAST_BUILD_WITHOUT_ISSUED_AT: i64 = 34;
/// A manifest older than this, or issued more than a day ahead, is refused.
const MANIFEST_MAX_AGE_SECS: i64 = 180 * 86400;
const MANIFEST_MAX_AHEAD_SECS: i64 = 86400;

/// The build number (the `+74` in pubspec `1.6.0+74`), set by build.rs.
pub fn build() -> i64 {
    env!("QRD_BUILD").parse().unwrap_or(0)
}

/// Release platform name of this build (`macos-arm64`, `windows-x64`, ...), or None.
pub fn platform() -> Option<&'static str> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("macos-arm64")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("windows-x64")
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "drm"
    )) {
        // Doc 36 §10.1: the DRM variant is a package of its own and only ever
        // updates to the DRM variant.
        Some("linux-x64-drm")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("linux-x64")
    } else {
        None
    }
}

/// The compiled-in release public key, or None when absent or malformed.
///
/// 编译时写入的发布公钥；没有或格式不对时为 `None`，更新功能随之停用。
fn release_pk() -> Option<sign::PublicKey> {
    let raw = crate::decode64(PUBKEY?.trim()).ok()?;
    sign::PublicKey::from_slice(&raw)
}

/// Built with a release key and for a platform we can update.
pub fn compiled_in() -> bool {
    platform().is_some() && release_pk().is_some()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

// ------------------------------------------------------------------ manifest

/// Signed release manifest describing one update package.
#[derive(Debug, Clone, Default)]
pub struct Manifest {
    pub platform: String,
    pub version: String,
    pub build: i64,
    pub min_from_build: i64,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    pub notes_zh: String,
    pub notes_en: String,
    pub macos_requirement: String,
    /// `stable` or `test` (set by the signing tool's `--channel`).
    pub channel: String,
    /// Unix seconds of signing; absent in manifests up to build 34.
    pub issued_at: Option<i64>,
}

/// Same message as the server and the release signing tool.
///
/// 待签名的内容，与服务端和发布签名工具一致。前缀 `QRD1U` 把它与其他用途的签名区分开。
pub fn release_message(manifest: &[u8]) -> Vec<u8> {
    let h: String = sha256::hash(manifest)
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("QRD1U\n{h}").into_bytes()
}

/// Whether `sig_b64` is a valid release signature (`QRD1U`) of `manifest` under `pk`.
///
/// `sig_b64` 是否是 `pk` 对 `manifest` 的有效发布签名。必须对收到的原始字节验证，不能先解析再重
/// 新生成。
pub fn verify_with(pk: &sign::PublicKey, manifest: &[u8], sig_b64: &str) -> bool {
    let Ok(sig) = crate::decode64(sig_b64.trim()) else {
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(&sig) else {
        return false;
    };
    sign::verify_detached(&sig, &release_message(manifest), pk)
}

/// A manifest's `file`: a plain name (no path, no leading dot, ASCII
/// `[A-Za-z0-9._+-]`, at most 128 bytes), safe to join to a directory.
///
/// 清单里的 `file` 必须是单纯的文件名（没有路径，不以点开头，只含少数 ASCII 字符，不超过 128 字
/// 节），这样才能放心拼到目录后面。
fn valid_file_name(f: &str) -> bool {
    !f.is_empty()
        && f.len() <= 128
        && !f.starts_with('.')
        && f.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// Parse and check a release manifest (product must be QRDesk).
///
/// 解析并检查发布清单（产品必须是 QRDesk）。
pub fn parse_manifest(raw: &[u8]) -> ResultType<Manifest> {
    let v: Value = serde_json::from_slice(raw)?;
    if v["product"].as_str() != Some("QRDesk") {
        bail!("not a QRDesk manifest");
    }
    let s = |k: &str| v[k].as_str().unwrap_or("").to_owned();
    let m = Manifest {
        platform: s("platform"),
        version: s("version"),
        build: v["build"].as_i64().unwrap_or(0),
        min_from_build: v["min_from_build"].as_i64().unwrap_or(0),
        file: s("file"),
        size: v["size"].as_u64().unwrap_or(0),
        sha256: s("sha256").to_lowercase(),
        notes_zh: s("notes_zh"),
        notes_en: s("notes_en"),
        macos_requirement: s("macos_requirement"),
        channel: s("channel"),
        issued_at: v["issued_at"].as_i64(),
    };
    if !v["issued_at"].is_null() && m.issued_at.is_none() {
        bail!("malformed manifest");
    }
    if !valid_file_name(&m.file) || m.size == 0 || m.sha256.len() != 64 || m.version.is_empty() {
        bail!("malformed manifest");
    }
    Ok(m)
}

/// Signature, platform and build rules (steps 1 and 2 above).
///
/// 核对签名、平台、build、签发时间和渠道（上文第 1、2 步）。下载方和有特权的安装方都要调用；安
/// 装方不能依赖下载方已经核对过。
pub fn verify_release(raw: &[u8], sig: &str, current_build: i64) -> ResultType<Manifest> {
    let Some(pk) = release_pk() else {
        bail!("no release key compiled in");
    };
    if !verify_with(&pk, raw, sig) {
        bail!("release signature invalid");
    }
    let m = parse_manifest(raw)?;
    check_rules(&m, platform().unwrap_or(""), current_build)?;
    check_issued(&m, now())?;
    check_channel(&m, effective_channel(&Config::get_option(OPT_CHANNEL)))?;
    Ok(m)
}

/// The channel to check against. `check()` pins before it verifies, so the
/// option is empty only on a side that has not seen the pin yet: the macOS
/// root service, whose config the console user's `--server` pushes over
/// `SyncConfig` every 0.3 s (on Windows the SYSTEM process both checks and
/// installs, from one config). C2-15: an unseen pin counts as `stable`, the
/// stricter channel, instead of skipping the check; a test device then has
/// its first test build refused once, until the sync lands.
///
/// 核对时采用的渠道。`check()` 先固定渠道再验证，所以只有还没同步到该选项的一侧（macOS 的 root
/// 服务）才会为空；此时按更严格的 `stable` 处理，而不是跳过检查。代价是测试设备的第一个测试版可
/// 能被拒绝一次，等同步完成即可。
fn effective_channel(pin: &str) -> &str {
    if pin.is_empty() {
        "stable"
    } else {
        pin
    }
}

/// `issued_at` within 180 days back and a day ahead; only manifests of
/// builds up to 34 may lack it (they are older than any b35+ device anyway).
///
/// `issued_at` 须在过去 180 天之内、最多超前一天，免得旧清单被一直拿来重放；只有 build 34 及以
/// 前的清单可以没有它。
fn check_issued(m: &Manifest, now: i64) -> ResultType<()> {
    match m.issued_at {
        None if m.build <= LAST_BUILD_WITHOUT_ISSUED_AT => Ok(()),
        None => bail!("release manifest has no issued_at"),
        Some(t) if t > now + MANIFEST_MAX_AHEAD_SECS => {
            bail!("release manifest is issued in the future (check this device's clock)")
        }
        Some(t) if t < now - MANIFEST_MAX_AGE_SECS => {
            bail!("release manifest is older than 180 days")
        }
        Some(_) => Ok(()),
    }
}

/// A stable device takes only stable releases; a test device takes both.
///
/// 正式渠道的设备只接受正式版；测试渠道的设备两种都接受。
fn check_channel(m: &Manifest, device: &str) -> ResultType<()> {
    match (device, m.channel.as_str()) {
        (_, "stable") | ("test", "test") => Ok(()),
        _ => bail!(
            "release is for the {:?} channel; this device follows {:?} (option {OPT_CHANNEL})",
            m.channel,
            device
        ),
    }
}

/// The channel to pin when none is: the server's word for this device, or
/// `stable` when it gives none that is valid.
fn first_channel(server: Option<&str>) -> &'static str {
    match server {
        Some("test") => "test",
        _ => "stable",
    }
}

/// Pin the channel on the first verified check answer (see `OPT_CHANNEL`).
///
/// Threat model (doc 29c C-4, decision 4 = keep): this runs before the
/// manifest is verified, on an answer signed with the server's key, so the
/// server decides the channel of a device that has none pinned yet -- that is
/// how a new device is put on the test channel. A compromised server can
/// therefore move a *new* device to `test`, but installing still needs a
/// package signed with the release key; pinned devices are not affected.
///
/// 首次收到经验证的检查应答时固定渠道（见 `OPT_CHANNEL`）。
///
/// 威胁模型：这一步在验证清单之前执行，应答由服务端密钥签名，因此尚未固定渠道的设备由服务端决定
/// 渠道，新设备就是这样进入测试渠道的。被攻破的服务端因此能把*新*设备转到 `test`，但安装仍需要
/// 发布密钥签名的包；已固定的设备不受影响。
fn pin_channel(answer: &Value) {
    if !Config::get_option(OPT_CHANNEL).is_empty() {
        return;
    }
    let ch = first_channel(answer["channel"].as_str());
    log::info!("qrd_update: pinning update channel {ch}");
    Config::set_option(OPT_CHANNEL.to_owned(), ch.to_owned());
}

/// Platform matches, the build is strictly newer (no downgrade or replay), and
/// `current_build` is at least `min_from_build`.
///
/// 平台相符，build 严格更新（防降级和重放），且 `current_build` 不低于 `min_from_build`。
fn check_rules(m: &Manifest, platform: &str, current_build: i64) -> ResultType<()> {
    if m.platform != platform {
        bail!("release is for {}, not {}", m.platform, platform);
    }
    if m.build <= current_build {
        bail!(
            "release build {} is not newer than {}",
            m.build,
            current_build
        );
    }
    if current_build < m.min_from_build {
        bail!("this build is too old to update automatically");
    }
    Ok(())
}

/// Hex sha256 and size of the file at `p`, read in 1 MiB chunks.
fn sha256_file(p: &Path) -> std::io::Result<(String, u64)> {
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut st = sha256::State::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let r = f.read(&mut buf)?;
        if r == 0 {
            break;
        }
        st.update(&buf[..r]);
        n += r as u64;
    }
    Ok((
        st.finalize().0.iter().map(|b| format!("{b:02x}")).collect(),
        n,
    ))
}

/// `p` is a regular file (not a link) whose size and sha256 match `m`.
///
/// `p` 是普通文件（不是链接），大小和 sha256 与 `m` 相符。结果只对别人无法改写的文件有意义。
fn check_file(m: &Manifest, p: &Path) -> ResultType<()> {
    let md = std::fs::symlink_metadata(p)?;
    if !md.file_type().is_file() {
        bail!("download is not a regular file");
    }
    let (h, n) = sha256_file(p)?;
    if n != m.size || h != m.sha256 {
        bail!("download does not match the manifest (size or sha256)");
    }
    Ok(())
}

// ------------------------------------------------------------------ state for the UI

#[derive(Default, Clone)]
struct Available {
    version: String,
    build: i64,
    notes_zh: String,
    notes_en: String,
    /// From the verified manifest.
    channel: String,
    /// Unix seconds the server published this release, when it says so
    /// (unsigned, display only).
    published_at: Option<i64>,
}

#[derive(Clone)]
struct State {
    /// idle | checking | downloading | waiting | installing | failed | uptodate
    phase: &'static str,
    error: String,
    done: u64,
    total: u64,
    available: Option<Available>,
}

lazy_static::lazy_static! {
    // 1.8: parking_lot -- a panic elsewhere must not poison the update state.
    static ref STATE: parking_lot::Mutex<State> = parking_lot::Mutex::new(State {
        phase: "idle", error: String::new(), done: 0, total: 0, available: None,
    });
}
static BUSY: AtomicBool = AtomicBool::new(false);
/// QRD (doc 29 P3-A): "update now" clicked while a pushed or unattended run
/// was already under way (it used to be dropped silently); that run installs
/// as a manual one as soon as its download is ready.
static MANUAL_ASKED: AtomicBool = AtomicBool::new(false);

/// Sets the phase and error shown by the UI.
fn set_phase(phase: &'static str, error: &str) {
    let mut s = STATE.lock();
    s.phase = phase;
    s.error = error.to_owned();
}

/// UI state as JSON: phase, progress, the available release and why updates
/// cannot work here, if they cannot.
fn state_json() -> String {
    let s = STATE.lock().clone();
    let skip = LocalConfig::get_option(OPT_SKIP)
        .parse::<i64>()
        .unwrap_or(0);
    let avail = s.available.as_ref().map(|a| {
        let mut v = json!({"version": a.version, "build": a.build, "notes_zh": a.notes_zh,
               "notes_en": a.notes_en, "skipped": a.build == skip, "channel": a.channel});
        if let Some(t) = a.published_at {
            v["published_at"] = json!(t);
        }
        v
    });
    // Feature-unavailable reason: why updates cannot work here, so the settings card can say so
    // instead of disappearing.
    let reason = if !compiled_in() {
        "no_pubkey"
    } else {
        qrd_api::unavailable_reason()
    };
    json!({
        "enabled": compiled_in(),
        "reason": reason,
        "check": Config::get_option(OPT_CHECK) != "N",
        "auto": Config::get_option(OPT_AUTO) == "Y",
        "version": crate::VERSION,
        "build": build(),
        "installed": is_installed(),
        "service": update_owner_ok(),
        "phase": s.phase,
        "error": s.error,
        "done": s.done,
        "total": s.total,
        "available": avail,
    })
    .to_string()
}

/// 1.9 b106: Windows updates run only in the SYSTEM service's `--server`. With
/// the service stopped ("stop service" deletes it), the main window runs the
/// server in its own process, as the user, and the update cannot run there.
fn update_owner_ok() -> bool {
    #[cfg(windows)]
    {
        crate::platform::is_root()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

const NO_SERVICE: &str =
    "service not running: start the service on this device, or install the update by hand";

/// Windows: only an installed copy can update itself (not a portable one).
fn is_installed() -> bool {
    #[cfg(windows)]
    {
        crate::platform::is_installed()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

// ------------------------------------------------------------------ heartbeat glue

/// Added to the heartbeat body as `qrd_update` when the server offers `update`.
pub fn heartbeat_field() -> Option<Value> {
    if !compiled_in() {
        return None;
    }
    Some(json!({"platform": platform(), "build": build(), "version": crate::VERSION}))
}

/// Account API base URL of the configured server (empty without one).
fn base() -> String {
    qrd_api::base_url()
}

/// Called with every verified heartbeat answer from a QRDeskServer.
///
/// 每次收到经验证的心跳应答时调用。`hint` 和 `push` 只决定是否开始一次运行；装什么由签名的清单
/// 决定。
pub fn on_heartbeat(hint: Option<Value>, push: Option<Value>) {
    if !compiled_in() {
        return;
    }
    #[cfg(windows)]
    secure_once();
    let healthy = mark_healthy();
    after_start(healthy);
    if let Some(h) = hint {
        let b = h["build"].as_i64().unwrap_or(0);
        if b > build() && is_installed() && !update_owner_ok() {
            // 1.9 b106: say so once per offered build, so the server's status
            // shows why this device stays behind before anyone clicks.
            static TOLD: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
            if TOLD.swap(b, Ordering::SeqCst) != b {
                log::warn!("qrd_update: build {b} offered, but {NO_SERVICE}");
                let from = build();
                std::thread::spawn(move || report_blocking(from, b, "failed", NO_SERVICE));
            }
        }
        if b > build() {
            let known = {
                let mut s = STATE.lock();
                match s.available.as_mut() {
                    Some(a) if a.build == b => {
                        // The hint may carry the date the check answer lacked.
                        if a.published_at.is_none() {
                            a.published_at = published_at(&h);
                        }
                        true
                    }
                    _ => false,
                }
            };
            if !known {
                // Fetch the signed manifest so the banner shows verified notes.
                std::thread::spawn(|| {
                    let _ = check_only();
                });
            } else if Config::get_option(OPT_AUTO) == "Y"
                && auto_window()
                && settled_after_boot(system_uptime())
                && !recently_failed(b)
                && !deferred_recently(&LocalConfig::get_option(OPT_DEFERRED), b, now())
            {
                spawn_run(Trigger::Auto);
            }
        }
    }
    if let Some(p) = push {
        log::info!("qrd_update: update pushed by a controller: {p}");
        spawn_run(Trigger::Push);
    }
}

/// Inside the unattended install window (02:00-05:00 local time).
fn auto_window() -> bool {
    use chrono::Timelike;
    let h = chrono::Local::now().hour();
    (2..5).contains(&h)
}

/// 1.0 b61: no unattended install in the first minutes after the computer
/// starts (a power cut in the night window would otherwise reinstall the
/// service right as remote access comes back). Only the unattended path waits:
/// an install the user or a controller asks for runs at once.
const AUTO_AFTER_BOOT_SECS: u64 = 15 * 60;

fn settled_after_boot(uptime_secs: u64) -> bool {
    uptime_secs >= AUTO_AFTER_BOOT_SECS
}

fn system_uptime() -> u64 {
    // An empty `System` (no process scan); `uptime` reads the boot time.
    hbb_common::sysinfo::System::new().uptime()
}

/// Whether the unattended install of build `b` was put off within the last
/// 12 hours, i.e. in this night's window (doc 29c C-7). `v` is `OPT_DEFERRED`.
fn deferred_recently(v: &str, b: i64, now: i64) -> bool {
    let mut it = v.split('|');
    let fb = it.next().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let ts = it.next().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    fb == b && (0..12 * 3600).contains(&(now - ts))
}

/// Whether build `b` failed to install within the last day.
fn recently_failed(b: i64) -> bool {
    let v = LocalConfig::get_option(OPT_FAILED);
    let mut it = v.split('|');
    let fb = it.next().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let ts = it.next().and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    fb == b && now() - ts < 86400
}

/// Where the new build proves it reached the server (read by the installer).
/// Windows only in practice: macOS installers trust `root_health_path()` only
/// (safe update health marker); the per-user path below is just removed before an install.
pub fn health_marker() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        // Same directory the root update script checks: /tmp/<app>-<uid>/.
        let ipc = Config::ipc_path("");
        Path::new(&ipc)
            .parent()
            .map(|p| p.join("qrd-health"))
            .unwrap_or_else(|| PathBuf::from("/tmp/qrd-health"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        update_dir().join("health")
    }
}

/// 1.8 (update health marker, macOS): `/var/run/<app>`, root 0755. Only the root service writes
/// here, and only its own build number, so no user process can fake health.
///
/// `/var/run/<app>`，root 0755：只有 root 服务写入自己的 build 号，用户进程不能伪造健康标记。
#[cfg(target_os = "macos")]
pub fn root_health_dir() -> PathBuf {
    PathBuf::from(format!("/var/run/{}", crate::get_app_name()))
}

/// File where the root service records that the new build came up healthy.
#[cfg(target_os = "macos")]
pub fn root_health_path() -> PathBuf {
    root_health_dir().join("health")
}

/// Root service side of `Data::QrdHealth`: the console user's `--server` (or a
/// root `--server` at the login window, directly) reports that `build` reached
/// the server. Accepted only for the root process's own build: a process of the
/// old build still running during the install cannot vouch for the new one.
///
/// root 服务处理 `Data::QrdHealth`：某个 `--server` 报告 `build` 已连上服务端。只接受 root 进程
/// 自己的 build：安装期间仍在运行的旧 build 不能替新 build 作证。
#[cfg(target_os = "macos")]
pub fn write_root_health(b: i64) -> Result<(), String> {
    if !crate::platform::is_root() {
        return Err("the health marker is written by the root service".into());
    }
    if b != build() {
        return Err(format!("build {b} is not this service's build {}", build()));
    }
    write_health_in(&root_health_dir(), b, true)
}

/// Writes `<dir>/health` = `b`: the directory must be a real directory (not a
/// symlink) of mode 0755, owned by root when `root_owner`; anything else at that
/// path is removed and recreated. The file is written to a fresh temporary name
/// and renamed into place, so a reader never sees a partial or foreign file.
///
/// 写入 `<dir>/health`。目录必须是权限 0755 的真实目录（不是符号链接），`root_owner` 时还须属于
/// root；否则删除重建。先写新的临时文件再改名，读取方不会看到写了一半或别人放的文件。
#[cfg(target_os = "macos")]
fn write_health_in(dir: &Path, b: i64, root_owner: bool) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let trusted = |md: &std::fs::Metadata| {
        md.file_type().is_dir() && (!root_owner || md.uid() == 0) && md.mode() & 0o022 == 0
    };
    match std::fs::symlink_metadata(dir) {
        Ok(md) if trusted(&md) => {}
        Ok(md) => {
            log::warn!("qrd_update: replacing untrusted {}", dir.display());
            if md.file_type().is_dir() {
                std::fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
            } else {
                std::fs::remove_file(dir).map_err(|e| e.to_string())?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::create_dir(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }
    let md = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !trusted(&md) {
        return Err(format!("{} is not a private directory", dir.display()));
    }
    let tmp = dir.join(format!(".health.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    f.write_all(b.to_string().as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())?;
    drop(f);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join("health")).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Console user's `--server` -> root service over the protected `_service`
/// channel (same peer checks as `QrdUpdateInstall`).
#[cfg(target_os = "macos")]
#[tokio::main(flavor = "current_thread")]
async fn send_root_health(b: i64) -> ResultType<()> {
    let mut conn = crate::ipc::connect_service(3000).await?;
    conn.send(&crate::ipc::Data::QrdHealth { build: b }).await?;
    match conn.next_timeout(10_000).await? {
        Some(crate::ipc::Data::QrdHealthResult { ok: true, .. }) => Ok(()),
        Some(crate::ipc::Data::QrdHealthResult { error, .. }) => bail!(error),
        _ => bail!("no answer from the root service"),
    }
}

/// Writes the health marker once; true when it has been written.
#[cfg(not(target_os = "macos"))]
fn mark_healthy() -> bool {
    static DONE: AtomicBool = AtomicBool::new(false);
    // Windows: only the SYSTEM service updates (and can write the marker).
    #[cfg(windows)]
    if !crate::platform::is_root() {
        return false;
    }
    if DONE.swap(true, Ordering::SeqCst) {
        return true;
    }
    // Windows: SYSTEM writes only into the directory it has just
    // secured (a planted junction is moved aside first), and never through a
    // link planted as the marker itself.
    #[cfg(windows)]
    let written = secure_update_dir().and_then(|d| {
        crate::platform::windows::qrd_secure_dir::write_no_follow(
            &d.join("health"),
            build().to_string().as_bytes(),
        )
    });
    // Nothing reads the marker there: a package is not rolled back.
    #[cfg(target_os = "linux")]
    let written: std::io::Result<()> = Ok(());
    #[cfg(not(any(windows, target_os = "linux")))]
    let written = std::fs::write(health_marker(), build().to_string());
    if let Err(e) = written {
        log::warn!("qrd_update: cannot write health marker: {e}");
        DONE.store(false, Ordering::SeqCst);
        return false;
    }
    true
}

/// macOS: the root service writes the marker. A user `--server` asks it
/// over IPC from a helper thread (this runs on the heartbeat task), so the first
/// heartbeat returns false and a later one, once root has answered, true.
#[cfg(target_os = "macos")]
fn mark_healthy() -> bool {
    use std::sync::atomic::AtomicU8;
    const NO: u8 = 0;
    const ASKING: u8 = 1;
    const YES: u8 = 2;
    static STATE: AtomicU8 = AtomicU8::new(NO);
    if STATE
        .compare_exchange(NO, ASKING, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return STATE.load(Ordering::SeqCst) == YES;
    }
    if crate::platform::is_root() {
        return match write_root_health(build()) {
            Ok(()) => {
                STATE.store(YES, Ordering::SeqCst);
                true
            }
            Err(e) => {
                log::warn!("qrd_update: cannot write health marker: {e}");
                STATE.store(NO, Ordering::SeqCst);
                false
            }
        };
    }
    std::thread::spawn(|| match send_root_health(build()) {
        Ok(()) => STATE.store(YES, Ordering::SeqCst),
        Err(e) => {
            log::warn!("qrd_update: root service did not record health: {e}");
            STATE.store(NO, Ordering::SeqCst);
        }
    });
    false
}

/// Windows (doc 38 B.8): the installer is about to replace the program file. An AI client
/// starts `--mcp` again as soon as it was ended, which would keep the file in use.
pub const UPGRADING_FILE: &str = "qrd-upgrading";

/// The installer has put its marker next to the program; an older one is a leftover.
pub fn upgrade_in_progress() -> bool {
    #[cfg(windows)]
    {
        let marker = std::env::current_exe()
            .ok()
            .and_then(|e| Some(e.parent()?.join(UPGRADING_FILE)));
        return marker
            .and_then(|m| std::fs::metadata(m).ok()?.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(600));
    }
    #[cfg(not(windows))]
    false
}

/// Called with every verified heartbeat: report how the last update went.
///
/// `qrd-update-pending` = `to|from|ts[|ok]`. The new build reports `ok` only
/// once its health marker is written (that is what the installer waits for),
/// and keeps the record for 30 minutes: if the installer still rolls back, the
/// old build finds `to != build()` and reports `rolled_back`, overriding the
/// `ok` (found in the 80->81 rollback test, where 81 had reported `ok` on its
/// first heartbeat and the restored 80 had nothing left to report).
///
/// 每次收到经验证的心跳时调用，报告上次更新的结果。
///
/// 新 build 只有写好健康标记（安装程序等的就是它）之后才报告 `ok`，并把记录再保留 30 分钟：如果
/// 安装程序仍然回滚，旧 build 会发现 `to != build()`，改报 `rolled_back`。
fn after_start(healthy: bool) {
    let p = LocalConfig::get_option(OPT_PENDING);
    if p.is_empty() {
        return;
    }
    let parts: Vec<&str> = p.split('|').collect();
    let num = |i: usize| {
        parts
            .get(i)
            .and_then(|x| x.parse::<i64>().ok())
            .unwrap_or(0)
    };
    let (to, from, ts) = (num(0), num(1), num(2));
    let reported = parts.get(3) == Some(&"ok");
    // The process that launched the install keeps running (and heartbeating)
    // until the new bundle replaces it, so its own build always differs from
    // `to`: only a process started after the install began may conclude that
    // the update was rolled back. A pre-install process still alive long after
    // the health window means the install never took effect at all.
    if build() != to && !rollback_decidable(process_start(), ts, now()) {
        return;
    }
    if build() != to {
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
        LocalConfig::set_option_fresh(OPT_FAILED.to_owned(), format!("{to}|{}", now()));
        let err = format!("still running build {}", build());
        log::info!("qrd_update: update {from}->{to}: rolled_back");
        std::thread::spawn(move || report_blocking(from, to, "rolled_back", &err));
        return;
    }
    if !reported && healthy {
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), format!("{to}|{from}|{ts}|ok"));
        // The installed package is no longer needed (23 MB left behind on win-1).
        // Windows: done by secure_once, once the watchdog can no longer run.
        // Doc 29c C-6: not while a run is downloading (a pushed update can
        // start before this first healthy heartbeat), and never a partial file.
        #[cfg(not(windows))]
        if !BUSY.load(Ordering::SeqCst) {
            if let Ok(d) = download_dir() {
                clean_download_dir(&d);
            }
        }
        log::info!("qrd_update: update {from}->{to}: ok");
        std::thread::spawn(move || report_blocking(from, to, "ok", ""));
    } else if reported && now() - ts > 1800 {
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
    }
}

/// Removes finished packages from the download directory, keeping a download
/// in progress (`<file>.part` and its `<file>.part.sha256` tag).
#[cfg(any(test, not(windows)))]
fn clean_download_dir(d: &Path) {
    let Ok(rd) = std::fs::read_dir(d) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".part") || name.ends_with(".part.sha256") {
            continue;
        }
        let _ = std::fs::remove_file(e.path());
    }
}

/// Seconds since the epoch when this process first looked at the update state.
fn process_start() -> i64 {
    static START: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *START.get_or_init(now)
}

/// Whether a build mismatch may be judged now (see `after_start`).
fn rollback_decidable(started: i64, install_ts: i64, now: i64) -> bool {
    started > install_ts || now - install_ts > HEALTH_SECS as i64 + 600
}

/// [`report`] for callers outside a runtime.
#[tokio::main(flavor = "current_thread")]
async fn report_blocking(from: i64, to: i64, st: &str, err: &str) {
    report(from, to, st, err).await;
}

/// Tells the server how an update from `from` to `to` is going (`st`:
/// downloading, installing, failed, ...). Best effort; errors are logged.
async fn report(from: i64, to: i64, st: &str, err: &str) {
    let url = format!("{}/api/qrd/update/report", base());
    let body = json!({"from_build": from, "to_build": to, "state": st, "error": err}).to_string();
    if let Err(e) = qrd_api::post_signed(&url, body).await {
        log::debug!("qrd_update: report failed: {e}");
    }
}

// ------------------------------------------------------------------ check / download

/// A verified update offer: raw manifest, its signature, download URL and the
/// parsed manifest.
pub struct Release {
    pub raw: String,
    pub sig: String,
    pub url: String,
    pub m: Manifest,
    /// `published_at` next to the manifest in the server's answer (unix
    /// seconds; not covered by the signature, display only).
    pub published_at: Option<i64>,
}

/// `published_at` (unix seconds) from a server answer, when present and sane.
fn published_at(v: &Value) -> Option<i64> {
    v.get("published_at")
        .and_then(|t| t.as_i64())
        .filter(|t| *t > 0)
}

/// Asks the server for an update and verifies the answer. Some only for a
/// release that passes every manifest check for this device; errors when the
/// server does not distribute updates.
///
/// 向服务端查询更新并验证应答。只有对本设备通过清单各项检查的发布才返回 `Some`；服务端不分发更
/// 新时报错。
async fn check() -> ResultType<Option<Release>> {
    let base = base();
    let has = |c: Option<qrd_api::Caps>| c.map(|c| c.has("update")).unwrap_or(false);
    if base.is_empty() {
        bail!("server does not distribute updates");
    }
    if !has(qrd_api::caps_for(&base).await) {
        // The cache may predate a server upgrade: ask once more before giving up.
        qrd_api::forget_caps();
        if !has(qrd_api::caps_for(&base).await) {
            bail!("server does not distribute updates");
        }
    }
    let url = format!("{base}/api/qrd/update/check");
    let body = json!({"platform": platform(), "build": build()}).to_string();
    let r = qrd_api::post_signed(&url, body).await?;
    if r.status != 200 || !r.verified {
        bail!("update check answer not verified (status {})", r.status);
    }
    let v: Value = serde_json::from_str(&r.body)?;
    pin_channel(&v);
    let (Some(raw), Some(sig), Some(path)) =
        (v["manifest"].as_str(), v["sig"].as_str(), v["url"].as_str())
    else {
        return Ok(None);
    };
    if !path.starts_with("/api/qrd/update/file/") {
        bail!("unexpected download path");
    }
    let m = verify_release(raw.as_bytes(), sig, build())?;
    Ok(Some(Release {
        raw: raw.to_owned(),
        sig: sig.to_owned(),
        url: format!("{base}{path}"),
        m,
        published_at: published_at(&v),
    }))
}

/// Check without installing: records the offer for the banner (skipped while a
/// run is busy).
#[tokio::main(flavor = "current_thread")]
async fn check_only() -> ResultType<()> {
    if BUSY.load(Ordering::SeqCst) {
        return Ok(());
    }
    set_phase("checking", "");
    match check().await {
        Ok(Some(rel)) => {
            let mut s = STATE.lock();
            // Once per new build, so "why was there no prompt" can be read
            // from the log.
            if s.available.as_ref().map(|a| a.build) != Some(rel.m.build) {
                log::info!(
                    "qrd_update: build {} available ({} {}), running {}",
                    rel.m.build,
                    rel.m.platform,
                    rel.m.version,
                    build()
                );
            }
            s.available = Some(Available {
                version: rel.m.version.clone(),
                build: rel.m.build,
                notes_zh: rel.m.notes_zh.clone(),
                notes_en: rel.m.notes_en.clone(),
                channel: rel.m.channel.clone(),
                published_at: rel.published_at,
            });
            s.phase = "idle";
            s.error.clear();
        }
        Ok(None) => {
            let mut s = STATE.lock();
            s.available = None;
            s.phase = "uptodate";
        }
        Err(e) => {
            log::warn!("qrd_update: check failed: {e}");
            set_phase("failed", &e.to_string());
        }
    }
    Ok(())
}

/// A directory only we (and root/SYSTEM) can write, for the download.
///
/// 返回只有本用户（以及 root / SYSTEM）能写的下载目录；找不到时报错，绝不退回到共享目录。
fn download_dir() -> ResultType<PathBuf> {
    #[cfg(windows)]
    {
        use crate::platform::windows::qrd_secure_dir::secure_child_dir;
        secure_child_dir(&secure_update_dir()?, "dl")
    }
    #[cfg(not(windows))]
    {
        // CP-11 (doc 46): never a fixed name in a shared directory. Another
        // local user could create `/tmp/qrdesk-update` first and keep it,
        // blocking every update. Each candidate must end up owned by us with
        // no group/other bits; one that is not is removed and recreated.
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        let uid = unsafe { hbb_common::libc::geteuid() };
        let mut last = String::new();
        for d in download_dir_candidates(uid) {
            match private_dir_of(&d, uid) {
                Ok(()) => return Ok(d),
                Err(e) => {
                    log::warn!("qrd_update: download dir {} not usable: {e}", d.display());
                    last = e;
                }
            }
        }
        bail!("no usable download directory: {last}")
    }
}

/// Where downloads may go, best first. Linux: root (the service, or a
/// `--server` at the login screen) uses `/var/lib/qrdesk/dl`; a user the XDG
/// cache, then `~/.cache` of the passwd entry ($HOME may be root's when the
/// process was started from the root service), then the runtime directory. macOS: `$TMPDIR` is per-user
/// and private already (`/var/folders/...`), kept, but checked like the rest.
#[cfg(not(windows))]
fn download_dir_candidates(uid: u32) -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        if uid == 0 {
            return vec![PathBuf::from(LINUX_DOWNLOAD_DIR)];
        }
        let xdg = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
        let home = hbb_common::platform::linux::get_home_dir_trusted();
        let mut v = user_cache_candidates(xdg, home);
        // Last resort when the cache cannot be used (e.g. ~/.cache made by
        // an earlier sudo run): the per-user runtime directory, private and
        // in memory; enough for one package (doc 47 #5).
        let run = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
        if run.is_dir() {
            v.push(run.join("qrdesk-update"));
        }
        v
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Doc 47 #6 (left for a later round): a root process with no
        // per-user $TMPDIR lands in the shared /tmp. `private_dir_of` and
        // O_NOFOLLOW stop symlink tricks; another user can still create the
        // directory first and make that one update fail.
        let _ = uid;
        vec![std::env::temp_dir().join("qrdesk-update")]
    }
}

/// `<cache>/qrdesk/update` for `$XDG_CACHE_HOME` (only if absolute, as the
/// spec says) and `<home>/.cache`, without duplicates.
#[cfg(any(test, target_os = "linux"))]
fn user_cache_candidates(xdg: Option<PathBuf>, home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let caches = xdg
        .filter(|p| p.is_absolute())
        .into_iter()
        .chain(home.map(|h| h.join(".cache")));
    for c in caches {
        let d = c.join("qrdesk").join("update");
        if !v.contains(&d) {
            v.push(d);
        }
    }
    v
}

/// Makes `dir` a real directory (not a symlink) owned by `uid` with no group or
/// other permission bits; anything else at that path (a symlink, a file, a
/// directory of someone else or with a wider mode) is removed first and the
/// directory recreated with mode 0700. Missing parents are created. CP-11
/// (doc 46): a directory someone else made first is not trusted, whatever its mode.
///
/// 让 `dir` 成为属于 `uid`、组和其他用户没有任何权限的真实目录。该路径上若是别的东西（符号链
/// 接、文件、他人的或权限过宽的目录），先删除再以 0700 重建。别人先建好的目录无论权限如何都不信
/// 任。
#[cfg(unix)]
fn private_dir_of(dir: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let trusted = |md: &std::fs::Metadata| {
        md.file_type().is_dir() && md.uid() == uid && md.mode() & 0o077 == 0
    };
    match std::fs::symlink_metadata(dir) {
        Ok(md) if trusted(&md) => return Ok(()),
        Ok(md) => {
            log::warn!("qrd_update: replacing untrusted {}", dir.display());
            // `remove_dir_all` does not follow symlinks inside the tree.
            if md.file_type().is_dir() {
                std::fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
            } else {
                std::fs::remove_file(dir).map_err(|e| e.to_string())?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Created 0700 (less the umask) right away: no window with a wider mode.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))?;
    // An unusual umask could have taken the owner's bits too.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let md = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !trusted(&md) {
        return Err(format!("{} is not a private directory", dir.display()));
    }
    Ok(())
}

/// Opens a file in the download directory without following a symlink as its
/// last component (CP-11, doc 46), and without blocking on a FIFO. On Windows the
/// directory is secured and the files' owner checked instead.
///
/// 打开下载目录里的文件：末级是符号链接时不跟随，遇到 FIFO 不阻塞，不是普通文件就拒绝。Windows
/// 上改为加固目录并核对文件所有者。
fn open_dl_file(p: &Path, o: &mut std::fs::OpenOptions) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(hbb_common::libc::O_NOFOLLOW | hbb_common::libc::O_NONBLOCK)
            .mode(0o600);
    }
    let f = o.open(p)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", p.display()),
        ));
    }
    Ok(f)
}

/// The `.part.sha256` tag, or "" when it is missing or not a regular file.
fn read_dl_tag(tag: &Path) -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Ok(f) = open_dl_file(tag, std::fs::OpenOptions::new().read(true)) {
        // A tag is 64 hex digits; never read more than a little over that.
        let _ = f.take(256).read_to_string(&mut s);
    }
    s.trim().to_owned()
}

/// Starts `p` afresh: whatever is at that path (a symlink included) is removed,
/// and the file is created exclusively, which never follows a link.
///
/// 重新创建 `p`：先删掉该路径上的任何东西（包括符号链接），再以独占方式新建，绝不会跟随链接写到
/// 别处。
fn create_dl_file(p: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::remove_file(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    open_dl_file(p, std::fs::OpenOptions::new().write(true).create_new(true))
}

/// Size of the partial file, 0 when it is missing or not a regular file.
fn dl_len(p: &Path) -> u64 {
    std::fs::symlink_metadata(p)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| m.len())
        .unwrap_or(0)
}

/// `%ProgramData%`, falling back to `C:\ProgramData`.
#[cfg(windows)]
fn program_data() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_owned()))
}

/// 1.8: `%ProgramData%\<app>-update`, a top-level directory of its own, so
/// `%ProgramData%\<app>` (service recordings, user-accessible) stays untouched.
/// Only the path: anything written there goes through `secure_update_dir` first.
#[cfg(windows)]
pub fn update_dir() -> PathBuf {
    program_data().join(format!("{}-update", crate::get_app_name()))
}

/// 1.8 (hardened update directory): `update_dir()` checked on a handle opened without following
/// reparse points (refused), owned by SYSTEM with a protected DACL for SYSTEM +
/// Administrators only. If untrusted it is renamed aside and recreated.
///
/// 返回加固后的更新目录：以不跟随重解析点的方式打开并核对，所有者为 SYSTEM，只允许 SYSTEM 和管
/// 理员访问。不可信时改名移开并重建。只能由 SYSTEM 服务调用。
#[cfg(windows)]
pub fn secure_update_dir() -> ResultType<PathBuf> {
    use crate::platform::windows::qrd_secure_dir::secure_child_dir;
    if !crate::platform::is_root() {
        bail!("the update directory is managed by the SYSTEM service only");
    }
    let name = update_dir()
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    secure_child_dir(&program_data(), &name)
}

/// QRDesk b33: `s` for a single-quoted PowerShell string (`'` -> `''`);
/// an install path with an apostrophe broke the watchdog script, and with it
/// the rollback.
#[cfg_attr(not(windows), allow(dead_code))]
fn ps_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Could a watchdog of the last install still be running? Its script and the
/// health marker must stay put until it is done.
#[cfg(windows)]
fn watchdog_may_run() -> bool {
    let p = LocalConfig::get_option(OPT_PENDING);
    let ts = p
        .split('|')
        .nth(2)
        .and_then(|x| x.parse::<i64>().ok())
        .unwrap_or(0);
    !p.is_empty() && now() - ts < HEALTH_SECS as i64 + 600
}

/// Once per run: secure the directory (so the health marker can be written),
/// and once no watchdog can still be running, clear old downloads and run dirs.
#[cfg(windows)]
fn secure_once() {
    static SECURED: AtomicBool = AtomicBool::new(false);
    static CLEANED: AtomicBool = AtomicBool::new(false);
    if !crate::platform::is_root() {
        return;
    }
    if !SECURED.swap(true, Ordering::SeqCst) {
        if let Err(e) = secure_update_dir() {
            log::error!("qrd_update: update directory not usable: {e}");
        }
    }
    if CLEANED.load(Ordering::SeqCst) || watchdog_may_run() {
        return;
    }
    CLEANED.store(true, Ordering::SeqCst);
    let dir = match secure_update_dir() {
        Ok(d) => d,
        Err(e) => {
            log::error!("qrd_update: update directory not usable: {e}");
            return;
        }
    };
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("run-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    if let Ok(d) = download_dir() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    // Directories moved aside as untrusted are kept a week for a look,
    // then removed.
    {
        use crate::platform::windows::qrd_secure_dir::remove_stale_quarantine;
        const WEEK: u64 = 7 * 86400;
        let name = update_dir()
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        remove_stale_quarantine(&program_data(), &name, WEEK);
        remove_stale_quarantine(&dir, "dl", WEEK);
    }
}
/// Directory downloaded update packages are kept in.
#[cfg(not(windows))]
#[allow(dead_code)]
pub fn update_dir() -> PathBuf {
    std::env::temp_dir().join("qrdesk-update")
}

/// Failed rounds in a row (no new bytes) before a download is given up.
const DOWNLOAD_TRIES: u64 = 5;
/// Upper bound for a whole download, resumes included.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(2 * 3600);

/// The retry count after one download round: a round that grew the partial
/// file resets it, anything else (an error, an empty 206, a truncated 200 that
/// restarted the file) counts as one more failed try.
fn next_tries(tries: u64, before: u64, after: u64) -> u64 {
    if after > before {
        0
    } else {
        tries + 1
    }
}

/// Downloads `rel` into the update directory and checks it against the
/// manifest; returns the file's path.
///
/// 把 `rel` 下载到更新目录并按清单核对，返回文件路径。这里的核对不能代替安装方自己的核对。
async fn download(rel: &Release) -> ResultType<PathBuf> {
    let url = rel.url.as_str();
    download_to(&download_dir()?, &rel.m, |from| {
        qrd_api::get_signed(url, from)
    })
    .await
}

/// Pause before the next try after `tries` failed rounds in a row.
fn retry_delay(tries: u64) -> Duration {
    if cfg!(test) {
        Duration::from_millis(10 * tries)
    } else {
        Duration::from_secs(5 * tries)
    }
}

/// `download` with the directory and the ranged GET passed in (tests use a local server).
async fn download_to<F, Fut>(dir: &Path, m: &Manifest, fetch: F) -> ResultType<PathBuf>
where
    F: Fn(u64) -> Fut,
    Fut: std::future::Future<Output = ResultType<reqwest::Response>>,
{
    let dst = dir.join(&m.file);
    if dst.exists() && check_file(m, &dst).is_ok() {
        return Ok(dst);
    }
    let part = dir.join(format!("{}.part", m.file));
    let tag = dir.join(format!("{}.part.sha256", m.file));
    // 1.8 (hardened update directory): only resume what this service wrote.
    #[cfg(windows)]
    for f in [&part, &tag] {
        use crate::platform::windows::qrd_secure_dir::file_owner_trusted;
        if std::fs::symlink_metadata(f).is_ok() && !file_owner_trusted(f) {
            log::warn!("qrd_update: discarding untrusted {}", f.display());
            std::fs::remove_file(f)?;
        }
    }
    // A partial file from another release is useless (CP-11: tag and part
    // are never opened through a symlink).
    if read_dl_tag(&tag) != m.sha256 {
        let _ = std::fs::remove_file(&part);
        use std::io::Write;
        let mut f = create_dl_file(&tag)?;
        f.write_all(m.sha256.as_bytes())?;
    }
    let mut tries = 0;
    let started = Instant::now();
    loop {
        let have = dl_len(&part);
        if have >= m.size {
            break;
        }
        if started.elapsed() > DOWNLOAD_LIMIT {
            bail!(
                "download failed: no complete file after {} s",
                DOWNLOAD_LIMIT.as_secs()
            );
        }
        let r = match fetch(have).await {
            Ok(resp) => download_range(m, &part, resp, have).await,
            Err(e) => Err(e),
        };
        let after = dl_len(&part);
        tries = next_tries(tries, have, after);
        if tries == 0 {
            if let Err(e) = r {
                log::info!("qrd_update: download interrupted at {after} bytes, resuming: {e}");
            }
            continue;
        }
        // An empty 206 or a truncated 200 "succeeds" without adding anything:
        // that is a failed try too, or the loop would never end.
        let e = r
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no new data".to_owned());
        log::warn!("qrd_update: download made no progress at {have} bytes: {e}");
        if tries >= DOWNLOAD_TRIES {
            bail!("download failed: {e}");
        }
        tokio::time::sleep(retry_delay(tries)).await;
    }
    if let Err(e) = check_file(m, &part) {
        // Full length but wrong bytes: resuming it again could never succeed,
        // so the next run starts from 0.
        let _ = std::fs::remove_file(&part);
        let _ = std::fs::remove_file(&tag);
        return Err(e);
    }
    std::fs::rename(&part, &dst)?;
    let _ = std::fs::remove_file(&tag);
    Ok(dst)
}

/// `bytes <from>-<end>/<total>` with exactly this start.
fn range_starts_at(content_range: &str, from: u64) -> bool {
    content_range
        .trim()
        .strip_prefix("bytes ")
        .and_then(|r| r.split_once('-'))
        .and_then(|(start, _)| start.trim().parse::<u64>().ok())
        == Some(from)
}

/// Writes one response to `part`: appends on a 206 whose Content-Range starts
/// at `from`, starts over on a 200, and refuses anything larger than the
/// manifest's size.
///
/// 把一次应答写入 `part`：206 且起点相符才续写，200 则从头来，超过清单大小的拒收。
async fn download_range(
    m: &Manifest,
    part: &Path,
    mut resp: reqwest::Response,
    from: u64,
) -> ResultType<()> {
    use std::io::Write;
    let status = resp.status().as_u16();
    let mut f = if from > 0 && status == 206 {
        // Appending bytes that start anywhere else would corrupt the file.
        let range = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !range_starts_at(range, from) {
            bail!("HTTP 206 with Content-Range '{range}', asked for {from}-");
        }
        open_dl_file(part, std::fs::OpenOptions::new().append(true))?
    } else if status == 200 {
        create_dl_file(part)?
    } else {
        bail!("HTTP {status}");
    };
    let mut done = if status == 206 { from } else { 0 };
    {
        let mut s = STATE.lock();
        s.total = m.size;
        s.done = done;
    }
    while let Some(chunk) = resp.chunk().await? {
        f.write_all(&chunk)?;
        done += chunk.len() as u64;
        if done > m.size {
            bail!("download larger than the manifest says");
        }
        STATE.lock().done = done;
    }
    f.sync_all()?;
    Ok(())
}

// ------------------------------------------------------------------ run

/// What started an update run.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Trigger {
    /// From the main window: the user is there and agreed.
    Manual,
    /// A controller pushed it; nobody needs to be asked.
    Push,
    /// Unattended mode in its night window.
    Auto,
}

/// Start a check / download / install in the background (no-op while one runs).
///
/// 在后台开始一次检查 / 下载 / 安装。同一时间只有一次在运行；期间用户点了“立即更新”，会由正在进
/// 行的那次接手安装。
pub fn spawn_run(t: Trigger) {
    process_start(); // before any install can write the pending record
    if BUSY.swap(true, Ordering::SeqCst) {
        if t == Trigger::Manual {
            log::info!("qrd_update: install asked for during a run; that run installs when ready");
            MANUAL_ASKED.store(true, Ordering::SeqCst);
        }
        return;
    }
    MANUAL_ASKED.store(false, Ordering::SeqCst);
    std::thread::spawn(move || {
        let r = run_blocking(t);
        if let Err(e) = &r {
            log::error!("qrd_update: {t:?} update failed: {e}");
            set_phase("failed", &e.to_string());
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}

/// No session is connected.
fn idle() -> bool {
    crate::updater::has_no_active_conns()
}

/// One check / download / install run. Push and auto runs wait (up to a day)
/// for sessions to end before installing; a failure is recorded so automatic
/// runs skip that build for a day.
///
/// 一次完整的检查 / 下载 / 安装。推送和自动运行会等会话结束后再装（推送最多等一天）；失败会记录
/// 下来，自动运行一天内跳过该 build。
#[tokio::main(flavor = "current_thread")]
async fn run_blocking(mut t: Trigger) -> ResultType<()> {
    set_phase("checking", "");
    let Some(rel) = check().await? else {
        set_phase("uptodate", "");
        return Ok(());
    };
    if t == Trigger::Auto && recently_failed(rel.m.build) {
        bail!(
            "build {} failed within the last day; not retrying automatically",
            rel.m.build
        );
    }
    // Doc 29c C-8: an install whose outcome is still open (the root service
    // did not answer) is not started again; `after_start` settles it.
    if t != Trigger::Manual
        && pending_undecided(&LocalConfig::get_option(OPT_PENDING), rel.m.build, now())
    {
        log::info!(
            "qrd_update: install of build {} still undecided; not starting another",
            rel.m.build
        );
        set_phase("idle", "");
        return Ok(());
    }
    if !is_installed() {
        bail!("portable copy: download the installer instead");
    }
    // 1.9 b106: fail here, before downloading, instead of in `download_dir`
    // with "the update directory is managed by the SYSTEM service only".
    if !update_owner_ok() {
        LocalConfig::set_option_fresh(OPT_FAILED.to_owned(), format!("{}|{}", rel.m.build, now()));
        report(build(), rel.m.build, "failed", NO_SERVICE).await;
        bail!(NO_SERVICE);
    }
    // Manual = someone clicked "update now" after the warning that sessions will
    // close; that may be the remote operator themselves, so don't wait for idle.
    let from = build();
    set_phase("downloading", "");
    report(from, rel.m.build, "downloading", "").await;
    let file = match download(&rel).await {
        Ok(f) => f,
        Err(e) => {
            report(from, rel.m.build, "failed", &e.to_string()).await;
            return Err(e);
        }
    };
    // Push: wait for the sessions to end (at most a day). Auto: only inside
    // the night window (doc 29c C-7).
    let started = Instant::now();
    loop {
        t = take_manual(t, &MANUAL_ASKED);
        match wait_verdict(t, idle(), started.elapsed(), auto_window()) {
            WaitVerdict::Install => break,
            WaitVerdict::Wait => {
                set_phase("waiting", "");
                // A minute, cut short by an "update now" (doc 29 P3-A).
                for _ in 0..60 {
                    if MANUAL_ASKED.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            WaitVerdict::Defer => {
                // Not a failure, and not reported: the server's report
                // endpoint knows no such state; its record stays at
                // "downloading" until the next night's run.
                LocalConfig::set_option_fresh(
                    OPT_DEFERRED.to_owned(),
                    format!("{}|{}", rel.m.build, now()),
                );
                log::info!(
                    "qrd_update: build {} ready, but the 02:00-05:00 window ended before \
                     the sessions did; installing next night",
                    rel.m.build
                );
                set_phase("idle", "");
                return Ok(());
            }
            WaitVerdict::GiveUp => {
                let e = "still busy after a day; giving up";
                LocalConfig::set_option_fresh(
                    OPT_FAILED.to_owned(),
                    format!("{}|{}", rel.m.build, now()),
                );
                report(from, rel.m.build, "failed", e).await;
                bail!(e);
            }
        }
    }
    set_phase("installing", "");
    report(from, rel.m.build, "installing", "").await;
    LocalConfig::set_option_fresh(
        OPT_PENDING.to_owned(),
        format!("{}|{}|{}", rel.m.build, from, now()),
    );
    // Linux writes no marker (nothing rolls a package back), and its path under
    // the shared /tmp could lead through a directory symlink someone planted.
    #[cfg(not(target_os = "linux"))]
    let _ = std::fs::remove_file(health_marker());
    let r = install(&rel, &file, t == Trigger::Manual).await;
    if let Err(e) = &r {
        if e.decided() {
            LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
            LocalConfig::set_option_fresh(
                OPT_FAILED.to_owned(),
                format!("{}|{}", rel.m.build, now()),
            );
            report(from, rel.m.build, "failed", &e.to_string()).await;
        } else {
            // Doc 29c C-8: the install may still go ahead. Keep the pending
            // record: the next start reports `ok`, or this build reports
            // `rolled_back` once the health window has passed.
            log::warn!(
                "qrd_update: {e}; leaving the outcome of {from}->{} to the health check",
                rel.m.build
            );
        }
    }
    // On success this process is about to be replaced.
    r.map_err(|e| hbb_common::anyhow::anyhow!(e.to_string()))
}

/// What the wait before installing does next (doc 29c C-7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WaitVerdict {
    Install,
    /// Check again in a minute.
    Wait,
    /// Unattended run outside its window: try again next night.
    Defer,
    /// Pushed run still busy after a day: a failure.
    GiveUp,
}

/// The trigger a run goes on with: a manual one once "update now" was asked
/// for during it (doc 29 P3-A); `asked` is consumed.
fn take_manual(t: Trigger, asked: &AtomicBool) -> Trigger {
    if t != Trigger::Manual && asked.swap(false, Ordering::SeqCst) {
        log::info!("qrd_update: {t:?} run goes on as a manual install");
        Trigger::Manual
    } else {
        t
    }
}

/// Whether a downloaded update installs now: a manual run always does; an
/// automatic one only inside its window and when no session is connected; a
/// pushed one when none is, giving up after a day of waiting.
///
/// 下载好的更新现在是否安装：手动的立即安装；自动的只在夜间时段内且没有会话时安装；推送的
/// 等没有会话时安装，等满一天就放弃。
fn wait_verdict(t: Trigger, idle: bool, waited: Duration, in_window: bool) -> WaitVerdict {
    match t {
        Trigger::Manual => WaitVerdict::Install,
        Trigger::Auto if !in_window => WaitVerdict::Defer,
        Trigger::Auto if idle => WaitVerdict::Install,
        Trigger::Auto => WaitVerdict::Wait,
        Trigger::Push if idle => WaitVerdict::Install,
        Trigger::Push if waited > Duration::from_secs(86400) => WaitVerdict::GiveUp,
        Trigger::Push => WaitVerdict::Wait,
    }
}

/// Whether `OPT_PENDING` (`to|from|ts[|ok]`) records an install of build `b`
/// whose outcome `after_start` has not settled yet (doc 29c C-8).
fn pending_undecided(v: &str, b: i64, now: i64) -> bool {
    let parts: Vec<&str> = v.split('|').collect();
    let num = |i: usize| {
        parts
            .get(i)
            .and_then(|x| x.parse::<i64>().ok())
            .unwrap_or(0)
    };
    num(0) == b && parts.get(3) != Some(&"ok") && now - num(2) <= HEALTH_SECS as i64 + 600
}

/// Why `install` did not succeed (doc 29c C-8).
///
/// `install` 未成功的原因。区分“确定没装”和“不知道结果”：后者不能当作失败，否则会重复安装。
#[derive(Debug)]
enum InstallError {
    /// The installer said no, or could not be asked: nothing was installed.
    Refused(String),
    /// The request reached the root service but no answer came back (timeout,
    /// connection closed): the install may still go ahead.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    NoAnswer(String),
}

impl InstallError {
    /// Whether the outcome is known to be "not installed".
    fn decided(&self) -> bool {
        matches!(self, Self::Refused(_))
    }
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(e) => write!(f, "{e}"),
            Self::NoAnswer(e) => write!(f, "no answer from the root service: {e}"),
        }
    }
}

/// Hands the verified download to the privileged installer: the root service
/// on macOS and Linux (over the `_service` IPC, or directly when already
/// root), the SYSTEM process on Windows. `interrupt` lets macOS install while
/// sessions are active.
///
/// 把核对过的下载文件交给有特权的安装方：macOS 和 Linux 是 root 服务（经 `_service` 通道，本身
/// 是 root 时直接调用），Windows 是 SYSTEM 进程。`interrupt` 只对 macOS 有效，表示有会话时也安
/// 装。
async fn install(rel: &Release, file: &Path, interrupt: bool) -> Result<(), InstallError> {
    use InstallError::*;
    // Linux (doc 36 §10.2) goes the macOS way: the user's `--server` hands the
    // verified package to the root `--service` over the protected `_service` channel.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let path = file.to_string_lossy().to_string();
        if crate::platform::is_root() {
            let (raw, sig) = (rel.raw.clone(), rel.sig.clone());
            return tokio::task::spawn_blocking(move || {
                install_as_root(&raw, &sig, &path, interrupt)
            })
            .await
            .map_err(|e| Refused(e.to_string()))?
            .map_err(Refused);
        }
        let mut conn = crate::ipc::connect_service(3000)
            .await
            .map_err(|e| Refused(format!("cannot reach the root service: {e}")))?;
        conn.send(&crate::ipc::Data::QrdUpdateInstall {
            manifest: rel.raw.clone(),
            sig: rel.sig.clone(),
            path,
            interrupt,
        })
        .await
        .map_err(|e| Refused(format!("cannot send to the root service: {e}")))?;
        match conn
            .next_timeout(ROOT_INSTALL_WAIT.as_millis() as u64)
            .await
        {
            Ok(Some(crate::ipc::Data::QrdUpdateInstallResult { ok: true, .. })) => Ok(()),
            Ok(Some(crate::ipc::Data::QrdUpdateInstallResult { error, .. })) => Err(Refused(error)),
            Ok(Some(_)) => Err(NoAnswer("unexpected reply".to_owned())),
            Ok(None) => Err(NoAnswer("connection closed".to_owned())),
            Err(e) => Err(NoAnswer(e.to_string())),
        }
    }
    #[cfg(windows)]
    {
        let _ = interrupt; // Windows `--update` has no session guard.
        let (raw, sig, path) = (rel.raw.clone(), rel.sig.clone(), file.to_path_buf());
        tokio::task::spawn_blocking(move || install_windows(&raw, &sig, &path))
            .await
            .map_err(|e| Refused(e.to_string()))?
            .map_err(Refused)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (rel, file, interrupt);
        Err(Refused("unsupported platform".to_owned()))
    }
}

// ------------------------------------------------------------------ macOS, root side

/// Runs `cmd`, returning stdout followed by stderr; the error carries stderr.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_out(cmd: &str, args: &[&str]) -> Result<String, String> {
    let o = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "{cmd} failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))
}

/// macOS: the code-signing designated requirement of `app` (`codesign -dr -`);
/// the new bundle's must equal the installed one's.
///
/// 新包的签名要求必须与已安装的相同。
#[cfg(target_os = "macos")]
fn designated_requirement(app: &str) -> Result<String, String> {
    let out = run_out("/usr/bin/codesign", &["-dr", "-", app])?;
    out.lines()
        .find_map(|l| l.strip_prefix("designated => "))
        .map(|s| s.trim().to_owned())
        .ok_or_else(|| "no designated requirement".to_owned())
}

/// Root side (the `_service` handler, or the login-window agent itself). Trusts
/// nothing it was handed: re-verifies the manifest, copies the file somewhere only
/// root can write, re-hashes the copy, checks the bundle, then hands the copy to
/// upstream's transactional installer with our health check enabled.
///
/// root 一侧（macOS）。不采信交来的任何东西：重新验证清单，把文件复制到只有 root 能写的目录，对
/// 副本重新计算散列，核对应用包的版本和代码签名身份，再交给带健康检查的事务式安装程序。
#[cfg(target_os = "macos")]
pub fn install_as_root(raw: &str, sig: &str, path: &str, interrupt: bool) -> Result<(), String> {
    let m = verify_release(raw.as_bytes(), sig, build()).map_err(|e| e.to_string())?;
    // Update health marker: the new build must vouch for itself again after this install.
    let _ = std::fs::remove_file(root_health_path());
    let src = Path::new(path);
    let md = std::fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if !md.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let tmp = run_out("/usr/bin/mktemp", &["-d", "/tmp/.qrdupdate-XXXXXX"])?
        .trim()
        .to_owned();
    if tmp.is_empty() {
        return Err("mktemp failed".into());
    }
    let r = (|| -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let zip = Path::new(&tmp).join(&m.file);
        std::fs::copy(src, &zip).map_err(|e| format!("copy: {e}"))?;
        check_file(&m, &zip).map_err(|e| e.to_string())?;
        let x = format!("{tmp}/x");
        run_out("/usr/bin/ditto", &["-x", "-k", &zip.to_string_lossy(), &x])?;
        let app_name = crate::get_app_name();
        let app = format!("{x}/{app_name}.app");
        let plist = format!("{app}/Contents/Info.plist");
        let pl = |k: &str| {
            run_out(
                "/usr/libexec/PlistBuddy",
                &["-c", &format!("Print :{k}"), &plist],
            )
            .map(|s| s.trim().to_owned())
        };
        if pl("CFBundleVersion")? != m.build.to_string() {
            return Err("bundle build differs from the manifest".into());
        }
        if pl("CFBundleShortVersionString")? != m.version {
            return Err("bundle version differs from the manifest".into());
        }
        run_out(
            "/usr/bin/codesign",
            &["--verify", "--deep", "--strict", &app],
        )?;
        let new_req = designated_requirement(&app)?;
        let cur_req = designated_requirement(&format!("/Applications/{app_name}.app"))?;
        if new_req != cur_req || (!m.macos_requirement.is_empty() && new_req != m.macos_requirement)
        {
            return Err(format!("code signature identity differs ({new_req})"));
        }
        log::info!(
            "qrd_update: verified {} build {}, installing",
            m.version,
            m.build
        );
        crate::platform::update_from_zip_as_root(
            &zip.to_string_lossy(),
            &m.version,
            m.build,
            interrupt,
        )
        .map_err(|e| e.to_string())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

// ------------------------------------------------------------------ Linux, root side

/// Root-only directory the package is copied to before apt-get sees it (doc 36 §10.2).
#[cfg(target_os = "linux")]
const LINUX_UPDATE_DIR: &str = "/var/lib/qrdesk/update";
/// Root's download directory on Linux (CP-11); the install copies from here
/// into `LINUX_UPDATE_DIR`, which it empties, so the two must differ.
#[cfg(target_os = "linux")]
const LINUX_DOWNLOAD_DIR: &str = "/var/lib/qrdesk/dl";

/// The Debian package a build ships in (doc 36 §10.1). An update never moves a
/// device between the plain package and the DRM variant.
#[cfg(any(test, target_os = "linux"))]
fn linux_package(drm: bool) -> &'static str {
    if drm {
        "qrdesk-drm"
    } else {
        "qrdesk"
    }
}

/// Checks `dpkg-deb -f <deb> Package Version Architecture` output (`Key: value`
/// lines) against the manifest: the package of this variant, `<version>+<build>`, amd64.
///
/// 按清单核对软件包的控制字段：包名必须是本变体，版本为 `<version>+<build>`，架构为 amd64。
#[cfg(any(test, target_os = "linux"))]
fn check_deb_fields(out: &str, m: &Manifest, package: &str) -> Result<(), String> {
    let fields: std::collections::HashMap<&str, &str> = out
        .lines()
        .filter(|l| !l.starts_with(' '))
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let version = format!("{}+{}", m.version, m.build);
    for (key, want) in [
        ("Package", package),
        ("Version", version.as_str()),
        ("Architecture", "amd64"),
    ] {
        let got = fields.get(key).copied().unwrap_or("");
        if got != want {
            return Err(format!("package {key} is {got:?}, expected {want:?}"));
        }
    }
    Ok(())
}

/// `systemd-run` arguments that install `deb` (an absolute path) in a transient
/// unit of its own: the package's postinst restarts qrdesk.service, which would
/// kill an apt-get started as a child of that service mid-install. apt-get rather
/// than dpkg -i, so that dependencies a new build adds are installed too.
///
/// `systemd-run` 的参数：在独立的临时单元里安装 `deb`。软件包的 postinst 会重启
/// qrdesk.service，若 apt-get 是该服务的子进程，装到一半就会被结束。
#[cfg(any(test, target_os = "linux"))]
fn linux_install_command(deb: &str) -> Vec<String> {
    [
        "--unit=qrdesk-update",
        "--collect",
        "--quiet",
        "--setenv=DEBIAN_FRONTEND=noninteractive",
        "/usr/bin/apt-get",
        // Wait for unattended-upgrades instead of failing at once.
        "-o",
        "DPkg::Lock::Timeout=600",
        "install",
        "-y",
        "--no-install-recommends",
        deb,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Makes `dir` a real directory owned by root with mode 0700; anything else at
/// that path (a symlink, a file, a directory others can write) is removed first.
///
/// 把 `dir` 建成 root 所有、0700 的真实目录；该路径上的其他东西（链接、文件、别人可写的目录）先
/// 删除。
#[cfg(target_os = "linux")]
fn linux_private_dir(dir: &Path) -> Result<(), String> {
    private_dir_of(dir, 0)
}

/// Root side on Linux (doc 36 §10.2). Trusts nothing it was handed: re-verifies the
/// manifest, copies the package into a root-only directory, re-hashes the copy,
/// checks its control fields, then starts apt-get in a unit of its own and returns.
/// The install itself (and the service restart its postinst does) happens after the
/// answer; the new build reports `ok` from its first healthy heartbeat, and the old
/// one, still running after the health window, reports `rolled_back`.
///
/// `interrupt` is not used: the `--server` side waited for idle sessions unless the
/// user chose "update now", and there is no backup to restore on Linux.
///
/// One request at a time, none while apt-get runs, and each in a fresh directory with an
/// unguessable name: a second request must never write to the path the first one verified.
///
/// root 一侧（Linux）。不采信交来的任何东西：重新验证清单，把软件包复制到只有 root 能访问的目
/// 录，对副本重新计算散列，核对控制字段，然后在独立的 systemd 单元里启动 apt-get 并返回；真正的
/// 安装发生在应答之后。
///
/// 一次只处理一个请求，apt-get 运行期间一律拒绝；每次都用名字不可预测的新目录：后来的请求绝不能
/// 写到前一个请求已核对过的路径上。`interrupt` 在这里不起作用，Linux 也没有备份可恢复。
#[cfg(target_os = "linux")]
pub fn install_as_root(raw: &str, sig: &str, path: &str, interrupt: bool) -> Result<(), String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE
        .try_lock()
        .map_err(|_| "an update is already being installed".to_owned())?;
    let _ = interrupt;
    if !crate::platform::is_root() {
        return Err("the update is installed by the root service".into());
    }
    let m = verify_release(raw.as_bytes(), sig, build()).map_err(|e| e.to_string())?;
    let unit_active = std::process::Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", "qrdesk-update.service"])
        .status()
        .map_err(|e| format!("systemctl: {e}"))?
        .success();
    if unit_active {
        return Err("an update is already being installed".into());
    }
    // O_NONBLOCK: opening a FIFO must not hang the service.
    let src = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(hbb_common::libc::O_NOFOLLOW | hbb_common::libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("open: {e}"))?;
    if !src.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".into());
    }
    let base = Path::new(LINUX_UPDATE_DIR);
    linux_private_dir(base)?;
    // Only this package in there: earlier ones were installed or refused.
    if let Ok(rd) = std::fs::read_dir(base) {
        for e in rd.flatten() {
            let _ = if e.file_type().map_or(false, |t| t.is_dir()) {
                std::fs::remove_dir_all(e.path())
            } else {
                std::fs::remove_file(e.path())
            };
        }
    }
    let dir = base.join(hbb_common::uuid::Uuid::new_v4().to_string());
    linux_private_dir(&dir)?;
    let deb = dir.join(&m.file);
    let r = (|| -> Result<(), String> {
        let mut out = std::fs::File::create(&deb).map_err(|e| format!("create: {e}"))?;
        std::io::copy(&mut src.take(m.size as u64 + 1), &mut out)
            .map_err(|e| format!("copy: {e}"))?;
        drop(out);
        check_file(&m, &deb).map_err(|e| e.to_string())?;
        let deb_s = deb.to_string_lossy().to_string();
        let fields = run_out(
            "/usr/bin/dpkg-deb",
            &["-f", &deb_s, "Package", "Version", "Architecture"],
        )?;
        check_deb_fields(&fields, &m, linux_package(cfg!(feature = "drm")))?;
        log::info!(
            "qrd_update: verified {} build {}, installing with apt-get",
            m.version,
            m.build
        );
        let args = linux_install_command(&deb_s);
        let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        run_out("/usr/bin/systemd-run", &args).map(|_| ())
    })();
    if r.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    r
}

// ------------------------------------------------------------------ Windows (SYSTEM)

/// SYSTEM side on Windows: re-verifies manifest and file, then installs from a
/// fresh secured run directory with a watchdog that restores the previous
/// build unless the new one reports healthy in time.
///
/// SYSTEM 一侧（Windows）：重新验证清单和文件，在新建的加固目录里运行安装程序；另有看门狗任务，
/// 新 build 没有按时报告健康就恢复旧文件。
#[cfg(windows)]
fn install_windows(raw: &str, sig: &str, file: &Path) -> Result<(), String> {
    use std::process::Command;
    let m = verify_release(raw.as_bytes(), sig, build()).map_err(|e| e.to_string())?;
    check_file(&m, file).map_err(|e| e.to_string())?;
    if !crate::platform::is_root() {
        return Err("the Windows update must run in the service's SYSTEM process".into());
    }
    use crate::platform::windows::qrd_secure_dir::{
        lock_for_execution, new_run_dir, secure_child_dir,
    };
    let (_, install_dir, _, _) = crate::platform::get_install_info();
    let dir = secure_update_dir().map_err(|e| e.to_string())?;
    let prev = secure_child_dir(&dir, "prev").map_err(|e| e.to_string())?;
    // 1.8 (hardened update directory): run from a fresh directory holding only the installer and the
    // watchdog (no DLL planting next to it), re-hashed while a read-only-share
    // handle keeps it from being swapped until it has been launched.
    let run = new_run_dir(&dir).map_err(|e| e.to_string())?;
    let file_name = file
        .file_name()
        .ok_or_else(|| "bad installer path".to_owned())?;
    let installer = run.join(file_name);
    std::fs::copy(file, &installer).map_err(|e| format!("copy installer: {e}"))?;
    let _lock = lock_for_execution(&installer).map_err(|e| e.to_string())?;
    check_file(&m, &installer).map_err(|e| e.to_string())?;
    // 1. Backup of the installed files, for the watchdog.
    let st = Command::new("robocopy")
        .arg(&install_dir)
        .arg(&prev)
        .args(["/MIR", "/R:1", "/W:1", "/NFL", "/NDL", "/NJH", "/NJS"])
        .status()
        .map_err(|e| format!("robocopy: {e}"))?;
    if st.code().unwrap_or(16) >= 8 {
        return Err(format!("backup failed (robocopy {st})"));
    }
    // 2. Watchdog: a one-shot SYSTEM task that restores `prev` unless the new
    //    build writes the health marker within HEALTH_SECS.
    let health = health_marker();
    let _ = std::fs::remove_file(&health);
    let app = crate::get_app_name();
    let ps = format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$health = '{health}'
$log = '{log}'
$ok = $false
for ($i = 0; $i -lt {loops}; $i++) {{
  if ((Test-Path $health) -and ((Get-Content $health -Raw).Trim() -eq '{build}')) {{ $ok = $true; break }}
  Start-Sleep -Seconds 5
}}
if ($ok) {{
  Add-Content $log "$(Get-Date -Format s) build {build} healthy"
}} else {{
  Add-Content $log "$(Get-Date -Format s) build {build} not healthy, restoring previous files"
  sc.exe stop {app} | Out-Null
  Start-Sleep -Seconds 3
  taskkill /F /IM {app}.exe | Out-Null
  robocopy '{prev}' '{install}' /MIR /R:2 /W:2 | Out-Null
  sc.exe start {app} | Out-Null
  Add-Content $log "$(Get-Date -Format s) restored"
}}
Unregister-ScheduledTask -TaskName '{app}UpdateWatchdog' -Confirm:$false
"#,
        health = ps_quote(&health.display().to_string()),
        log = ps_quote(&dir.join("watchdog.log").display().to_string()),
        loops = HEALTH_SECS / 5 + 24, // + 2 minutes for the installer itself
        build = m.build,
        app = app,
        prev = ps_quote(&prev.display().to_string()),
        install = ps_quote(&install_dir.to_string()),
    );
    let script = run.join("watchdog.ps1");
    std::fs::write(&script, ps).map_err(|e| e.to_string())?;
    let reg = format!(
        "$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File \"{s}\"'; \
         $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(30); \
         $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
         Register-ScheduledTask -TaskName '{app}UpdateWatchdog' -Action $a -Trigger $t -Principal $p -Force | Out-Null",
        s = ps_quote(&script.display().to_string()),
        app = app
    );
    let st = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &reg])
        .status()
        .map_err(|e| format!("powershell: {e}"))?;
    if !st.success() {
        return Err("could not register the watchdog task".into());
    }
    // 3. Upstream's `--update` (update_me): stops the service, copies itself over
    //    the installation, restarts the service.
    let session = crate::platform::get_current_process_session_id().unwrap_or(0);
    let cmd = format!("\"{}\" --update", installer.display());
    match crate::platform::launch_privileged_process(session, &cmd) {
        Ok(h) if !h.is_null() => {
            log::info!("qrd_update: launched {cmd}");
            Ok(())
        }
        Ok(_) | Err(_) => {
            let _ = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!(
                        "Unregister-ScheduledTask -TaskName '{app}UpdateWatchdog' -Confirm:$false"
                    ),
                ])
                .status();
            Err("could not launch the installer".into())
        }
    }
}

// ------------------------------------------------------------------ GUI <-> server

/// The `--server` side of `Data::QrdUpdate(cmd)` from the main window.
pub fn ipc_command(cmd: &str) -> String {
    match cmd {
        "check" => {
            if compiled_in() && !BUSY.load(Ordering::SeqCst) {
                std::thread::spawn(|| {
                    let _ = check_only();
                });
            }
        }
        "install" => {
            if compiled_in() {
                spawn_run(Trigger::Manual);
            }
        }
        "skip" => {
            if let Some(a) = STATE.lock().available.as_ref() {
                LocalConfig::set_option_fresh(OPT_SKIP.to_owned(), a.build.to_string());
            }
        }
        _ => {}
    }
    state_json()
}

/// GUI side: ask the `--server` process (which owns the device key and runs the
/// heartbeat). Answers the state JSON, or `{"error":...}`.
#[tokio::main(flavor = "current_thread")]
pub async fn gui_command(cmd: &str) -> String {
    let r: ResultType<String> = async {
        let mut c = crate::ipc::connect(1000, "").await?;
        c.send(&crate::ipc::Data::QrdUpdate(cmd.to_owned())).await?;
        match c.next_timeout(2000).await? {
            Some(crate::ipc::Data::QrdUpdateState(s)) => Ok(s),
            _ => bail!("no answer"),
        }
    }
    .await;
    r.unwrap_or_else(|e| {
        let reason = if compiled_in() {
            "ipc_failed"
        } else {
            "no_pubkey"
        };
        json!({"error": e.to_string(), "enabled": compiled_in(), "reason": reason}).to_string()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_unattended_install_right_after_boot() {
        assert!(!super::settled_after_boot(0));
        assert!(!super::settled_after_boot(super::AUTO_AFTER_BOOT_SECS - 1));
        assert!(super::settled_after_boot(super::AUTO_AFTER_BOOT_SECS));
        assert!(super::system_uptime() > 0);
    }
    use super::*;

    // Doc 29 P3-A: "update now" during a pushed or unattended run.
    #[test]
    fn manual_request_takes_over_a_waiting_run() {
        let asked = AtomicBool::new(false);
        assert_eq!(take_manual(Trigger::Push, &asked), Trigger::Push);
        asked.store(true, Ordering::SeqCst);
        assert_eq!(take_manual(Trigger::Auto, &asked), Trigger::Manual);
        assert!(!asked.load(Ordering::SeqCst), "the request is consumed");
        asked.store(true, Ordering::SeqCst);
        assert_eq!(take_manual(Trigger::Push, &asked), Trigger::Manual);
        // A manual run leaves it alone.
        asked.store(true, Ordering::SeqCst);
        assert_eq!(take_manual(Trigger::Manual, &asked), Trigger::Manual);
        // A busy, out-of-window Auto run now installs instead of deferring.
        assert_eq!(
            wait_verdict(Trigger::Manual, false, Duration::ZERO, false),
            WaitVerdict::Install
        );
    }

    // Doc 29c C-7.
    #[test]
    fn wait_verdict_table() {
        use Trigger::*;
        use WaitVerdict::*;
        let h = |n: u64| Duration::from_secs(n * 3600);
        // (trigger, idle, waited, in_window) -> verdict
        let table = [
            (Manual, false, h(0), false, Install),
            (Manual, false, h(30), true, Install),
            (Auto, true, h(0), true, Install),
            (Auto, false, h(0), true, Wait),
            (Auto, false, h(2), true, Wait),
            // Window over: put off, idle or not, and never a failure.
            (Auto, true, h(0), false, Defer),
            (Auto, false, h(3), false, Defer),
            (Auto, false, h(30), false, Defer),
            (Push, true, h(0), false, Install),
            (Push, true, h(30), true, Install),
            (Push, false, h(0), false, Wait),
            (Push, false, h(24), false, Wait),
            (Push, false, h(25), true, GiveUp),
        ];
        for (t, idle, waited, win, want) in table {
            assert_eq!(
                wait_verdict(t, idle, waited, win),
                want,
                "{t:?} idle={idle} waited={waited:?} window={win}"
            );
        }
    }

    #[test]
    fn deferred_recently_table() {
        let now = 1_800_000_000;
        let table = [
            ("", 48, false),
            ("48|1799999000", 48, true),
            ("48|1799999000", 49, false),
            (&*format!("48|{}", now - 12 * 3600 + 1), 48, true),
            (&*format!("48|{}", now - 12 * 3600), 48, false),
            // A clock that went back: not "recent".
            (&*format!("48|{}", now + 60), 48, false),
            ("garbage", 48, false),
        ];
        for (v, b, want) in table {
            assert_eq!(deferred_recently(v, b, now), want, "{v:?} {b}");
        }
    }

    // Doc 29c C-8.
    #[test]
    fn pending_undecided_table() {
        let now = 1_800_000_000;
        let limit = HEALTH_SECS as i64 + 600;
        let table = [
            (String::new(), 48, false),
            (format!("48|47|{}", now - 10), 48, true),
            (format!("48|47|{}", now - limit), 48, true),
            (format!("48|47|{}", now - limit - 1), 48, false),
            (format!("48|47|{}|ok", now - 10), 48, false),
            (format!("48|47|{}", now - 10), 49, false),
        ];
        for (v, b, want) in table {
            assert_eq!(pending_undecided(&v, b, now), want, "{v:?} {b}");
        }
    }

    #[test]
    fn install_errors_only_refusals_are_decided() {
        assert!(InstallError::Refused("bad signature".into()).decided());
        assert!(!InstallError::NoAnswer("deadline has elapsed".into()).decided());
        assert!(InstallError::NoAnswer("x".into())
            .to_string()
            .contains("no answer from the root service"));
        assert_eq!(ROOT_INSTALL_WAIT, Duration::from_secs(180));
    }

    // Doc 29c C-6: only a scratch directory, never `download_dir()`.
    #[test]
    fn clean_download_dir_keeps_a_download_in_progress() {
        let d = std::env::temp_dir().join(format!("qrd-update-clean-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for f in ["a.zip", "b.zip.part", "b.zip.part.sha256", "c.zip.sha256"] {
            std::fs::write(d.join(f), b"x").unwrap();
        }
        clean_download_dir(&d);
        let mut left: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["b.zip.part", "b.zip.part.sha256"]);
        // A missing directory is not an error.
        std::fs::remove_dir_all(&d).unwrap();
        clean_download_dir(&d);
    }

    #[test]
    fn powershell_paths_with_apostrophes_are_quoted() {
        assert_eq!(
            ps_quote(r"C:\Program Files\QRDesk"),
            r"C:\Program Files\QRDesk"
        );
        assert_eq!(ps_quote(r"D:\Joe's Apps\QRDesk"), r"D:\Joe''s Apps\QRDesk");
    }

    // Doc 36 §10.2: what the Linux root side checks before handing a package to apt-get.
    #[test]
    fn linux_deb_fields_must_match_the_manifest_and_variant() {
        let m = Manifest {
            version: "1.0.0".into(),
            build: 52,
            ..Default::default()
        };
        let ok = "Package: qrdesk\nVersion: 1.0.0+52\nArchitecture: amd64\n";
        assert_eq!(check_deb_fields(ok, &m, linux_package(false)), Ok(()));
        let drm = "Package: qrdesk-drm\nVersion: 1.0.0+52\nArchitecture: amd64\n";
        assert_eq!(check_deb_fields(drm, &m, linux_package(true)), Ok(()));
        // Never across variants, never another build, never another architecture.
        assert!(check_deb_fields(drm, &m, linux_package(false)).is_err());
        assert!(check_deb_fields(ok, &m, linux_package(true)).is_err());
        let old = "Package: qrdesk\nVersion: 1.0.0+51\nArchitecture: amd64\n";
        assert!(check_deb_fields(old, &m, "qrdesk").is_err());
        let arm = "Package: qrdesk\nVersion: 1.0.0+52\nArchitecture: arm64\n";
        assert!(check_deb_fields(arm, &m, "qrdesk").is_err());
        assert!(check_deb_fields("Package: qrdesk\n", &m, "qrdesk").is_err());
    }

    #[test]
    fn linux_install_runs_apt_get_outside_the_service() {
        let a = linux_install_command("/var/lib/qrdesk/update/qrdesk_1.0.0+52_amd64.deb");
        assert_eq!(a[0], "--unit=qrdesk-update");
        assert!(a.contains(&"--collect".to_string()));
        let apt = a.iter().position(|x| x == "/usr/bin/apt-get").unwrap();
        // systemd-run options come before the command, the package path is last.
        assert!(a[..apt].iter().all(|x| x.starts_with("--")));
        assert_eq!(
            a.last().unwrap(),
            "/var/lib/qrdesk/update/qrdesk_1.0.0+52_amd64.deb"
        );
    }

    fn manifest(build: i64, min_from: i64, platform: &str) -> Vec<u8> {
        json!({"product":"QRDesk","platform":platform,"version":"1.7.0","build":build,
               "min_from_build":min_from,"channel":"stable","file":"QRDesk-1.7.0-macos-arm64.zip",
               "size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn signature_and_rules() {
        let (pk, sk) = sign::gen_keypair();
        let raw = manifest(75, 74, "macos-arm64");
        let sig = crate::encode64(sign::sign_detached(&release_message(&raw), &sk).to_bytes());
        assert!(verify_with(&pk, &raw, &sig));
        let mut bad = raw.clone();
        bad[30] ^= 1;
        assert!(!verify_with(&pk, &bad, &sig));
        let (other, _) = sign::gen_keypair();
        assert!(!verify_with(&other, &raw, &sig));
        let m = parse_manifest(&raw).unwrap();
        assert!(check_rules(&m, "macos-arm64", 74).is_ok());
        assert!(check_rules(&m, "macos-arm64", 75).is_err(), "same build");
        assert!(check_rules(&m, "macos-arm64", 80).is_err(), "downgrade");
        assert!(check_rules(&m, "windows-x64", 74).is_err(), "platform");
        assert!(
            check_rules(&m, "macos-arm64", 73).is_err(),
            "min_from_build"
        );
    }

    fn with_issued(build: i64, channel: &str, issued_at: Option<i64>) -> Manifest {
        let mut v: Value = serde_json::from_slice(&manifest(build, 0, "macos-arm64")).unwrap();
        v["channel"] = json!(channel);
        if let Some(t) = issued_at {
            v["issued_at"] = json!(t);
        }
        parse_manifest(v.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn issued_at_window_and_legacy_builds() {
        let now = 1_800_000_000;
        let ok = |build, t| check_issued(&with_issued(build, "stable", t), now).is_ok();
        // b17-b34 manifests were signed without it; anything newer needs it.
        assert!(ok(34, None));
        assert!(!ok(35, None));
        assert!(ok(35, Some(now)));
        assert!(ok(35, Some(now - MANIFEST_MAX_AGE_SECS)));
        assert!(
            !ok(35, Some(now - MANIFEST_MAX_AGE_SECS - 1)),
            "older than 180 days"
        );
        assert!(ok(35, Some(now + MANIFEST_MAX_AHEAD_SECS)));
        assert!(
            !ok(35, Some(now + MANIFEST_MAX_AHEAD_SECS + 1)),
            "too far ahead"
        );
        // An old manifest that has one is held to it too.
        assert!(!ok(34, Some(now - MANIFEST_MAX_AGE_SECS - 1)));
        assert_eq!(with_issued(40, "test", Some(now)).issued_at, Some(now));
        // Present but not an integer: malformed.
        let mut v: Value = serde_json::from_slice(&manifest(40, 0, "macos-arm64")).unwrap();
        v["issued_at"] = json!("1800000000");
        assert!(parse_manifest(v.to_string().as_bytes()).is_err());
    }

    #[test]
    fn channel_rules() {
        let m = |ch| with_issued(40, ch, Some(1));
        assert!(check_channel(&m("stable"), "stable").is_ok());
        assert!(
            check_channel(&m("test"), "stable").is_err(),
            "stable device, test build"
        );
        assert!(check_channel(&m("stable"), "test").is_ok());
        assert!(check_channel(&m("test"), "test").is_ok());
        assert!(check_channel(&m("beta"), "test").is_err());
        assert!(check_channel(&m(""), "test").is_err());
        // An unknown pin behaves as stable.
        assert!(check_channel(&m("test"), "bogus").is_err());
        // First pin: the server's word, else stable.
        assert_eq!(first_channel(Some("test")), "test");
        assert_eq!(first_channel(Some("stable")), "stable");
        assert_eq!(first_channel(Some("beta")), "stable");
        assert_eq!(first_channel(None), "stable");
        // C2-15: an unseen pin is the stricter channel, never "no check".
        assert_eq!(effective_channel(""), "stable");
        assert_eq!(effective_channel("test"), "test");
        assert!(check_channel(&m("test"), effective_channel("")).is_err());
        assert!(check_channel(&m("stable"), effective_channel("")).is_ok());
    }

    #[test]
    fn file_check() {
        let raw = manifest(75, 0, "macos-arm64");
        let m = parse_manifest(&raw).unwrap();
        let p = std::env::temp_dir().join(format!("fu-test-{}", std::process::id()));
        std::fs::write(&p, b"abc").unwrap();
        assert!(check_file(&m, &p).is_ok());
        std::fs::write(&p, b"abd").unwrap();
        assert!(check_file(&m, &p).is_err());
        let _ = std::fs::remove_file(&p);
        assert!(!valid_file_name("x-host=a,key=b,.exe"));
    }

    #[test]
    fn channel_and_published_at_for_the_ui() {
        let m = parse_manifest(&manifest(80, 0, "macos-arm64")).unwrap();
        assert_eq!(m.channel, "stable");
        assert_eq!(
            published_at(&json!({"published_at": 1_800_000_000})),
            Some(1_800_000_000)
        );
        assert_eq!(published_at(&json!({})), None);
        assert_eq!(published_at(&json!({"published_at": "x"})), None);
        assert_eq!(published_at(&json!({"published_at": 0})), None);
    }

    #[test]
    fn download_without_progress_counts_as_failure() {
        // Progress resets the count.
        assert_eq!(next_tries(3, 100, 200), 0);
        // An empty 206: Ok, but nothing added.
        assert_eq!(next_tries(0, 100, 100), 1);
        // A truncated 200 restarts the file and ends shorter than before.
        assert_eq!(next_tries(1, 500, 300), 2);
        // Repeating either ends the loop after DOWNLOAD_TRIES rounds.
        let mut t = 0;
        let mut rounds = 0;
        while t < DOWNLOAD_TRIES {
            t = next_tries(t, 100, 100);
            rounds += 1;
        }
        assert_eq!(rounds, DOWNLOAD_TRIES);
    }
}

#[cfg(test)]
mod download_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{Arc, Mutex},
    };

    /// What the mock server answers to request number `n` (0-based) asking for `range`.
    type Script = dyn Fn(usize, Option<u64>) -> Vec<u8> + Send + Sync;

    struct Mock {
        url: String,
        /// The `Range` start of every request, in order.
        ranges: Arc<Mutex<Vec<Option<u64>>>>,
    }

    fn read_head(s: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match s.read(&mut b) {
                Ok(1) => head.push(b[0]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    fn range_of(head: &str) -> Option<u64> {
        head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if !k.eq_ignore_ascii_case("range") {
                return None;
            }
            v.trim()
                .strip_prefix("bytes=")?
                .strip_suffix('-')?
                .parse()
                .ok()
        })
    }

    fn mock(script: Box<Script>) -> Mock {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/api/qrd/update/file/x", l.local_addr().unwrap());
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let rec = ranges.clone();
        std::thread::spawn(move || {
            for (n, s) in l.incoming().enumerate() {
                let Ok(mut s) = s else { break };
                let range = range_of(&read_head(&mut s));
                rec.lock().unwrap().push(range);
                let _ = s.write_all(&script(n, range));
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        });
        Mock { url, ranges }
    }

    fn resp(status: &str, extra: &str, content_length: usize, body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {content_length}\r\n{extra}Connection: close\r\n\r\n"
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn ok(body: &[u8], claimed: usize) -> Vec<u8> {
        resp("200 OK", "", claimed, body)
    }

    fn partial(data: &[u8], from: usize, to: usize) -> Vec<u8> {
        let extra = format!(
            "Content-Range: bytes {from}-{}/{}\r\n",
            to.max(from + 1) - 1,
            data.len()
        );
        resp("206 Partial Content", &extra, to - from, &data[from..to])
    }

    fn data() -> Vec<u8> {
        (0..10_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect()
    }

    fn manifest_for(d: &[u8]) -> Manifest {
        Manifest {
            file: "QRDesk-test.zip".to_owned(),
            size: d.len() as u64,
            sha256: sha256::hash(d)
                .0
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            ..Default::default()
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qrd-dl-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn run(dir: &Path, m: &Manifest, url: &str) -> ResultType<PathBuf> {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(download_to(dir, m, |from| {
                let mut rb = client.get(url);
                if from > 0 {
                    rb = rb.header("Range", format!("bytes={from}-"));
                }
                async move { Ok(rb.send().await?) }
            }))
    }

    #[test]
    fn truncated_200_is_resumed_to_an_identical_file() {
        let d = data();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, range| match range {
            None => ok(&srv[..4000], srv.len()),
            Some(from) => partial(&srv, from as usize, srv.len()),
        }));
        let dir = scratch("resume");
        let m = manifest_for(&d);
        let out = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), d);
        assert_eq!(*mock.ranges.lock().unwrap(), vec![None, Some(4000)]);
        assert!(!dir.join("QRDesk-test.zip.part").exists());
        assert!(!dir.join("QRDesk-test.zip.part.sha256").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_continues_a_partial_file_left_by_an_earlier_run() {
        let d = data();
        let dir = scratch("earlier");
        let m = manifest_for(&d);
        std::fs::write(dir.join("QRDesk-test.zip.part"), &d[..6000]).unwrap();
        std::fs::write(dir.join("QRDesk-test.zip.part.sha256"), &m.sha256).unwrap();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, range| {
            partial(&srv, range.unwrap_or(0) as usize, srv.len())
        }));
        let out = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), d);
        assert_eq!(*mock.ranges.lock().unwrap(), vec![Some(6000)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_file_of_another_release_is_discarded() {
        let d = data();
        let dir = scratch("other");
        let m = manifest_for(&d);
        std::fs::write(dir.join("QRDesk-test.zip.part"), &d[..6000]).unwrap();
        std::fs::write(dir.join("QRDesk-test.zip.part.sha256"), "00").unwrap();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, _| ok(&srv, srv.len())));
        let out = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), d);
        assert_eq!(*mock.ranges.lock().unwrap(), vec![None]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_206_ends_after_the_try_limit() {
        let d = data();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, range| match range {
            None => ok(&srv[..4000], srv.len()),
            Some(from) => partial(&srv, from as usize, from as usize),
        }));
        let dir = scratch("empty206");
        let m = manifest_for(&d);
        assert!(run(&dir, &m, &mock.url).is_err());
        let r = mock.ranges.lock().unwrap().clone();
        assert_eq!(r.len(), 1 + DOWNLOAD_TRIES as usize, "{r:?}");
        assert!(r[1..].iter().all(|x| *x == Some(4000)));
        assert!(!dir.join("QRDesk-test.zip").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_truncated_200_ends_after_the_try_limit() {
        // The server ignores Range and always cuts the body at the same point.
        let d = data();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, _| ok(&srv[..4000], srv.len())));
        let dir = scratch("trunc");
        let m = manifest_for(&d);
        assert!(run(&dir, &m, &mock.url).is_err());
        let r = mock.ranges.lock().unwrap().clone();
        assert_eq!(r.len(), 1 + DOWNLOAD_TRIES as usize, "{r:?}");
        assert_eq!(
            std::fs::metadata(dir.join("QRDesk-test.zip.part"))
                .unwrap()
                .len(),
            4000
        );
        assert!(!dir.join("QRDesk-test.zip").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_ignoring_range_restarts_from_zero() {
        let d = data();
        let dir = scratch("norange");
        let m = manifest_for(&d);
        // Stale bytes in the partial file must be replaced, not appended to.
        std::fs::write(dir.join("QRDesk-test.zip.part"), vec![0xAAu8; 6000]).unwrap();
        std::fs::write(dir.join("QRDesk-test.zip.part.sha256"), &m.sha256).unwrap();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, _| ok(&srv, srv.len())));
        let out = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), d);
        assert_eq!(*mock.ranges.lock().unwrap(), vec![Some(6000)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_416_is_a_failed_try() {
        let d = data();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, range| match range {
            None => ok(&srv[..4000], srv.len()),
            Some(_) => resp(
                "416 Range Not Satisfiable",
                &format!("Content-Range: bytes */{}\r\n", srv.len()),
                0,
                b"",
            ),
        }));
        let dir = scratch("416");
        let m = manifest_for(&d);
        let e = run(&dir, &m, &mock.url).unwrap_err().to_string();
        assert!(e.contains("416"), "{e}");
        assert_eq!(
            mock.ranges.lock().unwrap().len(),
            1 + DOWNLOAD_TRIES as usize
        );
        assert!(!dir.join("QRDesk-test.zip").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_206_for_a_request_without_range_is_refused() {
        let d = data();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, _| partial(&srv, 0, srv.len())));
        let dir = scratch("206at0");
        let m = manifest_for(&d);
        assert!(run(&dir, &m, &mock.url).is_err());
        assert!(!dir.join("QRDesk-test.zip").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn body_longer_than_the_manifest_is_refused() {
        let d = data();
        let mut srv = d.clone();
        srv.extend_from_slice(b"extra");
        let mock = mock(Box::new(move |_, _| ok(&srv, srv.len())));
        let dir = scratch("long");
        let m = manifest_for(&d);
        assert!(run(&dir, &m, &mock.url).is_err());
        assert!(!dir.join("QRDesk-test.zip").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn complete_file_with_wrong_hash_is_not_accepted() {
        let d = data();
        let mut srv = d.clone();
        srv[1234] ^= 0xff;
        let mock = mock(Box::new(move |_, _| ok(&srv, srv.len())));
        let dir = scratch("hash");
        let m = manifest_for(&d);
        let e = run(&dir, &m, &mock.url).unwrap_err().to_string();
        assert!(e.contains("sha256"), "{e}");
        assert!(!dir.join("QRDesk-test.zip").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verified_file_already_present_is_reused_without_a_request() {
        let d = data();
        let dir = scratch("present");
        let m = manifest_for(&d);
        std::fs::write(dir.join("QRDesk-test.zip"), &d).unwrap();
        let mock = mock(Box::new(|_, _| ok(b"", 0)));
        let out = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(out, dir.join("QRDesk-test.zip"));
        assert!(mock.ranges.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A full-size partial file with wrong bytes fails the hash check once, is
    /// discarded, and the next run downloads from 0.
    #[test]
    fn corrupt_full_size_part_is_recovered_on_the_next_run() {
        let d = data();
        let dir = scratch("stuck");
        let m = manifest_for(&d);
        std::fs::write(dir.join("QRDesk-test.zip.part"), vec![0u8; d.len()]).unwrap();
        std::fs::write(dir.join("QRDesk-test.zip.part.sha256"), &m.sha256).unwrap();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, _| ok(&srv, srv.len())));
        let first = run(&dir, &m, &mock.url);
        assert!(first.is_err());
        assert!(!dir.join("QRDesk-test.zip.part").exists());
        let second = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(std::fs::read(&second).unwrap(), d);
        assert_eq!(*mock.ranges.lock().unwrap(), vec![None]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A 206 that starts somewhere other than the requested offset is a failed
    /// try, never appended.
    #[test]
    fn partial_from_the_wrong_offset_is_refused() {
        let d = data();
        let dir = scratch("wrongoff");
        let m = manifest_for(&d);
        std::fs::write(dir.join("QRDesk-test.zip.part"), &d[..6000]).unwrap();
        std::fs::write(dir.join("QRDesk-test.zip.part.sha256"), &m.sha256).unwrap();
        let srv = d.clone();
        // Always answers from 5000, whatever was asked.
        let mock = mock(Box::new(move |_, _| partial(&srv, 5000, srv.len())));
        let r = run(&dir, &m, &mock.url);
        assert!(r.is_err());
        assert!(r.unwrap_err().to_string().contains("Content-Range"));
        assert_eq!(
            std::fs::metadata(dir.join("QRDesk-test.zip.part"))
                .unwrap()
                .len(),
            6000
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn content_range_start_must_match() {
        assert!(range_starts_at("bytes 6000-9999/10000", 6000));
        assert!(range_starts_at(" bytes 1-1/2", 1));
        assert!(!range_starts_at("bytes 5000-9999/10000", 6000));
        assert!(!range_starts_at("bytes */10000", 6000));
        assert!(!range_starts_at("", 6000));
        assert!(!range_starts_at("items 6000-9999/10000", 6000));
    }

    // CP-11: a planted symlink as the partial file or its tag is replaced, and
    // the file it points to is neither read as a tag nor written to.
    #[cfg(unix)]
    #[test]
    fn symlinked_part_and_tag_are_not_followed() {
        let d = data();
        let dir = scratch("symlink");
        let elsewhere = scratch("symlink-target");
        let m = manifest_for(&d);
        let victim_part = elsewhere.join("victim");
        let victim_tag = elsewhere.join("tag");
        std::fs::write(&victim_part, &d[..6000]).unwrap();
        // A tag that matches: if it were followed, the download would resume
        // (append) into the victim.
        std::fs::write(&victim_tag, &m.sha256).unwrap();
        std::os::unix::fs::symlink(&victim_part, dir.join("QRDesk-test.zip.part")).unwrap();
        std::os::unix::fs::symlink(&victim_tag, dir.join("QRDesk-test.zip.part.sha256")).unwrap();
        let srv = d.clone();
        let mock = mock(Box::new(move |_, range| match range {
            None => ok(&srv, srv.len()),
            Some(from) => partial(&srv, from as usize, srv.len()),
        }));
        let out = run(&dir, &m, &mock.url).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), d);
        assert_eq!(*mock.ranges.lock().unwrap(), vec![None]);
        assert_eq!(std::fs::read(&victim_part).unwrap(), &d[..6000]);
        assert_eq!(std::fs::read_to_string(&victim_tag).unwrap(), m.sha256);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    #[cfg(unix)]
    #[test]
    fn open_dl_file_refuses_symlinks_and_fifos() {
        let dir = scratch("nofollow");
        let target = dir.join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_dl_file(&link, std::fs::OpenOptions::new().read(true)).is_err());
        assert!(open_dl_file(&link, std::fs::OpenOptions::new().append(true)).is_err());
        assert_eq!(read_dl_tag(&link), "");
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a NUL-terminated string that outlives the call.
        assert_eq!(unsafe { hbb_common::libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // Returns at once (O_NONBLOCK) and is refused as not a regular file.
        assert_eq!(read_dl_tag(&fifo), "");
        // create_dl_file replaces the link instead of writing through it.
        drop(create_dl_file(&link).unwrap());
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(std::fs::read(&target).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_replaces_wrong_mode_symlink_and_foreign_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        let uid = unsafe { hbb_common::libc::geteuid() };
        let base = scratch("private");
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().mode() & 0o777;
        // Missing parents are created; the directory itself is 0700.
        let d = base.join("a").join("qrdesk").join("update");
        private_dir_of(&d, uid).unwrap();
        assert_eq!(mode(&d), 0o700);
        // A pre-existing directory with a wider mode (as another user could
        // leave it) is emptied and recreated.
        std::fs::write(d.join("planted"), b"x").unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        private_dir_of(&d, uid).unwrap();
        assert_eq!(mode(&d), 0o700);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        // A trusted directory is kept as it is.
        std::fs::write(d.join("keep"), b"x").unwrap();
        private_dir_of(&d, uid).unwrap();
        assert!(d.join("keep").exists());
        // A symlink is replaced by a directory; its target is left alone.
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("t"), b"x").unwrap();
        let l = base.join("link");
        std::os::unix::fs::symlink(&target, &l).unwrap();
        private_dir_of(&l, uid).unwrap();
        assert!(std::fs::symlink_metadata(&l).unwrap().file_type().is_dir());
        assert!(target.join("t").exists());
        // A plain file at that path is replaced too.
        let f = base.join("file");
        std::fs::write(&f, b"x").unwrap();
        private_dir_of(&f, uid).unwrap();
        assert!(std::fs::symlink_metadata(&f).unwrap().file_type().is_dir());
        // Owned by someone else: we cannot make it theirs, so it is refused.
        if uid != 0 {
            assert!(private_dir_of(&base.join("other"), uid + 1).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    // Unix paths: on Windows "/x/cache" is not absolute and joins use `\`.
    #[cfg(unix)]
    #[test]
    fn user_cache_candidates_order() {
        let c = user_cache_candidates(
            Some(PathBuf::from("/x/cache")),
            Some(PathBuf::from("/home/u")),
        );
        assert_eq!(
            c,
            vec![
                PathBuf::from("/x/cache/qrdesk/update"),
                PathBuf::from("/home/u/.cache/qrdesk/update")
            ]
        );
        // A relative XDG_CACHE_HOME is ignored (XDG spec), duplicates dropped.
        let c = user_cache_candidates(Some(PathBuf::from("rel")), Some(PathBuf::from("/h")));
        assert_eq!(c, vec![PathBuf::from("/h/.cache/qrdesk/update")]);
        let c = user_cache_candidates(Some(PathBuf::from("/h/.cache")), Some(PathBuf::from("/h")));
        assert_eq!(c, vec![PathBuf::from("/h/.cache/qrdesk/update")]);
        assert!(user_cache_candidates(None, None).is_empty());
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::rollback_decidable;

    #[test]
    fn old_process_does_not_judge_during_install() {
        // Install began at 1000 in this (old) process started at 900.
        assert!(!rollback_decidable(900, 1000, 1002));
        assert!(!rollback_decidable(
            900,
            1000,
            1000 + super::HEALTH_SECS as i64 + 600
        ));
        // Still alive far past the health window: the install never happened.
        assert!(rollback_decidable(
            900,
            1000,
            1000 + super::HEALTH_SECS as i64 + 601
        ));
        // A process started after the install began may judge immediately.
        assert!(rollback_decidable(1005, 1000, 1006));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod health_tests {
    use super::write_health_in;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fu-health-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn writes_marker_0644_in_private_dir() {
        let base = scratch("ok");
        let dir = base.join("app");
        write_health_in(&dir, 87, false).unwrap();
        let f = dir.join("health");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "87");
        assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o777, 0o644);
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
        // Rewriting replaces the content; no temporary file is left behind.
        write_health_in(&dir, 88, false).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "88");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn replaces_symlinked_dir_without_touching_target() {
        let base = scratch("link");
        let target = base.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let dir = base.join("app");
        std::os::unix::fs::symlink(&target, &dir).unwrap();
        write_health_in(&dir, 87, false).unwrap();
        assert!(std::fs::symlink_metadata(&dir)
            .unwrap()
            .file_type()
            .is_dir());
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn replaces_group_writable_dir_and_planted_file() {
        let base = scratch("perm");
        let dir = base.join("app");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("health"), "87").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        write_health_in(&dir, 87, false).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn root_owner_required_when_asked() {
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        if unsafe { hbb_common::libc::geteuid() } == 0 {
            return;
        }
        let base = scratch("root");
        // A directory we own is not root's: it is replaced, then still not root's.
        assert!(write_health_in(&base.join("app"), 87, true).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
