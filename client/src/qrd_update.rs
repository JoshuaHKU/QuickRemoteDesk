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
    collections::BTreeSet,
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
/// `build|unix_ts` of an update that was undone, until another one is installed: the main window
/// says so, instead of only offering that build again.
const OPT_ROLLED_BACK: &str = "qrd-update-rolled-back";
/// Whether an update that fails is undone here. On Linux nothing is restored, and nothing may say
/// that it was.
const HAS_ROLLBACK: bool = !cfg!(any(target_os = "linux", target_os = "android"));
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
    } else if cfg!(all(target_os = "android", target_arch = "aarch64")) {
        // Doc 87: built from the same commit as the desktop packages.
        // 文档 87：与桌面安装包编自同一提交。
        Some("android-arm64")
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
/// "Update now" was clicked while the installer of an earlier update was still at work; shown for
/// as long as that is so.
static REFUSED: AtomicBool = AtomicBool::new(false);

/// Whether the installer of an earlier update is still at work.
///
/// 上一次升级的安装程序是否还在运行。这时不能再启动一个。
fn installer_running() -> bool {
    #[cfg(windows)]
    {
        let watch = crate::qrd_update_job::Watch::new(update_dir());
        crate::qrd_update_job::previous_running(&crate::get_app_name(), Some(&watch))
    }
    #[cfg(not(windows))]
    false
}

/// Answers a click on "update now" that comes while an update is being installed. `running` is
/// asked only when it is needed: it looks at all processes.
fn refuse_click(phase: &str, refused: &AtomicBool, running: impl Fn() -> bool) -> bool {
    let r = phase == "installing" || running();
    refused.store(r, Ordering::SeqCst);
    r
}

/// Whether to go on telling that; forgets it once that update is over.
fn still_refused(phase: &str, refused: &AtomicBool, running: impl Fn() -> bool) -> bool {
    let r = refused.load(Ordering::SeqCst) && (phase == "installing" || running());
    if !r {
        refused.store(false, Ordering::SeqCst);
    }
    r
}

/// The build of `OPT_ROLLED_BACK` (`v`), unless this one, `running`, has got there since.
fn rolled_back_build(v: &str, running: i64) -> Option<i64> {
    v.split('|')
        .next()
        .and_then(|b| b.parse::<i64>().ok())
        .filter(|b| *b > running)
}

/// Whether the last update failed and left files of two builds.
fn files_mixed() -> bool {
    #[cfg(windows)]
    {
        use crate::qrd_update_job::{Backups, Watch};
        let dir = update_dir();
        return Backups::new(dir.clone()).is_mixed(Watch::new(dir).is_on());
    }
    #[cfg(not(windows))]
    false
}

/// Sets the phase and error shown by the UI.
fn set_phase(phase: &'static str, error: &str) {
    let mut s = STATE.lock();
    s.phase = phase;
    s.error = error.to_owned();
}

/// Whether an update is being installed now: no restart then (doc 72 §7.5).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn is_installing() -> bool {
    STATE.lock().phase == "installing"
}

/// UI state as JSON: phase, progress, the available release and why updates
/// cannot work here, if they cannot.
fn state_json() -> String {
    #[cfg(target_os = "android")]
    android::pick_up_late();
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
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let no_room = crate::qrd_update_job::NoRoom::parse(&s.error)
        .map(|n| json!({"volume": n.volume, "need_mb": n.need_mb, "free_mb": n.free_mb}));
    // No desktop updater on a phone (doc 85 A7).
    // 手机上没有桌面的更新程序（文档 85 A7）。
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let no_room: Option<serde_json::Value> = None;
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
        // 89f U2: what kind of failure, for the UI; the raw error may carry the download URL.
        // 89f U2：失败的类别，供界面显示；原始错误可能带下载地址。
        "failure": (s.phase == "failed").then(|| failure_kind(&s.error)),
        "done": s.done,
        "total": s.total,
        "available": avail,
        "still_running": still_refused(s.phase, &REFUSED, installer_running),
        "controlling": controlling(),
        "not_restored": files_mixed(),
        "no_room": no_room,
        "rolled_back": rolled_back_build(&LocalConfig::get_option(OPT_ROLLED_BACK), build())
            .filter(|_| HAS_ROLLBACK),
    })
    .to_string()
}

/// For `--status` (doc 72 §5): the channel, if one is pinned, and the newer build this device was
/// told about.
pub fn status_part() -> (Option<String>, Option<i64>) {
    let channel = Some(Config::get_option(OPT_CHANNEL)).filter(|c| !c.is_empty());
    let pending = STATE.lock().available.as_ref().map(|a| a.build);
    (channel, pending.filter(|b| *b > build()))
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
    // Review R4: a channel changed by `--option` is left even before the next check.
    // 审查 R4：用 `--option` 改的渠道，不等下次检查就离开。
    if compiled_in() {
        leave_left_channel();
    }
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
                // Fetch the signed manifest so the banner shows verified notes. Not again for a
                // build this channel refused (review S2): the server offers it on every heartbeat.
                // 取签名清单，横幅才能显示经过验证的说明。本渠道已拒的版本不再查（审查 S2）：服务端
                // 每次心跳都会提示它。
                let pin = Config::get_option(OPT_CHANNEL);
                if hint_needs_check(&channel_refused(), b, &pin, now()) {
                    // Audit A6: the check and its refusal noting are one serialised step, so a
                    // busy-skipped or concurrent check cannot decide the record.
                    // 审计 A6：检查与拒绝记录的登记串行为一步，被跳过或并发的检查不能决定记录。
                    std::thread::spawn(move || heartbeat_check(b, pin));
                }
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let written: std::io::Result<()> = Ok(());
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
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
    #[cfg(target_os = "android")]
    android::pick_up_late();
    // 89f H4: the reads and writes of the record below, as one step (`pick_up_late` above takes
    // the lock itself).
    // 89f H4：下面对记录的读写作为一步完成（上面的 `pick_up_late` 自己取锁）。
    let _g = pending_lock();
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
    // The new program may run, too, among old files.
    let mixed = files_mixed();
    let there = build() == to && !mixed;
    if !there && !rollback_decidable(process_start(), ts, now()) {
        return;
    }
    if !there {
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
        LocalConfig::set_option_fresh(OPT_FAILED.to_owned(), format!("{to}|{}", now()));
        let err = if mixed {
            "the previous files were not all restored; reinstall with the full package".to_owned()
        } else {
            format!("still running build {}", build())
        };
        let state = not_there_state(HAS_ROLLBACK && !mixed);
        if HAS_ROLLBACK {
            LocalConfig::set_option_fresh(OPT_ROLLED_BACK.to_owned(), format!("{to}|{}", now()));
        } else {
            LocalConfig::set_option_fresh(OPT_ROLLED_BACK.to_owned(), "".to_owned());
            if !BUSY.load(Ordering::SeqCst) {
                set_phase("failed", &format!("build {to} was not installed; {err}"));
            }
        }
        log::info!("qrd_update: update {from}->{to}: {state}");
        std::thread::spawn(move || report_blocking(from, to, state, &err));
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
        LocalConfig::set_option_fresh(OPT_ROLLED_BACK.to_owned(), "".to_owned());
        log::info!("qrd_update: update {from}->{to}: ok");
        std::thread::spawn(move || report_blocking(from, to, "ok", ""));
    } else if reported && now() - ts > 1800 {
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
    }
}

/// What to report of an update whose build is not the one running.
fn not_there_state(has_rollback: bool) -> &'static str {
    if has_rollback {
        "rolled_back"
    } else {
        "failed"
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
    // Android (doc 87 L1): nothing rolls back, and the old build still running after a restart
    // only means nobody has confirmed yet; only the (longer) window decides.
    // 安卓（文档 87 L1）：没有回滚，重启后仍是旧 build 只说明还没人确认；只按（更长的）期限判定。
    (!cfg!(target_os = "android") && started > install_ts) || now - install_ts > PENDING_WINDOW
}

/// How long an install's outcome stays open. On Android someone at the device may confirm the
/// system's prompt hours later (doc 87 L1).
/// 安装结果保持未定的时长。安卓上设备前的人可能几小时后才点系统的确认框（文档 87 L1）。
const PENDING_WINDOW: i64 = if cfg!(target_os = "android") {
    24 * 3600
} else {
    HEALTH_SECS as i64 + 600
};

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
        // The cache may predate a server upgrade: ask once more before giving up. No answer at
        // all is a network failure, not a server without updates (review S4).
        // 缓存可能早于服务端升级：放弃前再问一次。完全问不到算网络失败，不是服务端没有更新功能（审查 S4）。
        qrd_api::forget_caps();
        match qrd_api::caps_for(&base).await {
            None => bail!("cannot reach the server to ask what it offers"),
            Some(c) if !c.has("update") => bail!("server does not distribute updates"),
            Some(_) => {}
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

/// Audit A6: what a without-install check did. `Ran` carries the failure's text when the
/// check failed, so the refusal is decided from what this check itself saw, not from the
/// shared state another check may have overwritten meanwhile (93 N4). `SkippedBusy` changed
/// nothing and must not touch the refusal record.
/// 审计 A6：一次不安装检查的结果。`Ran` 在检查失败时带上失败的文字，使渠道拒绝按这次检查自己
/// 看到的结果判定，而不是读可能已被并发检查改写的共享状态（93 N4）。`SkippedBusy` 什么都没改，
/// 不得动拒绝记录。
#[derive(Debug)]
enum Checked {
    /// The check ran: `Some(error)` when it failed, `None` when it did not.
    /// 检查跑了：失败为 `Some(错误文字)`，否则为 `None`。
    Ran(Option<String>),
    /// A run, or for a heartbeat another check, was busy; nothing was asked, nothing recorded.
    /// 有运行占着（心跳的检查则还包括别的检查占着）；没问也没记。
    SkippedBusy,
}

/// Audit A6: serialises the without-install checks. Held across the network wait and the
/// refusal noting that follows, so two heartbeat checks cannot overwrite each other's state
/// and read the other's failure as their own (93 N4). A full run is not held by this — it
/// sets `BUSY` and a check that sees it skips.
/// 审计 A6：串行化不安装检查。跨网络等待与其后的拒绝登记持有，两次心跳检查不会互相覆盖状态、
/// 也不会把对方的失败当成自己的（93 N4）。完整运行不受此锁约束——它置 `BUSY`，检查见到即跳过。
static CHECK_ONLY: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Check without installing: records the offer for the banner (skipped while a
/// run is busy).
///
/// 只检查不安装：记下可用的更新供横幅提示（有完整运行占着时跳过）。
#[tokio::main(flavor = "current_thread")]
async fn check_only() -> Checked {
    // Audit A6: one at a time; the refusal noted after this call reads this check's own
    // outcome. 不装只查（audit A6）：一次一个；调用之后的拒绝登记读的是这次检查自己的结果。
    let _one = CHECK_ONLY.lock().unwrap_or_else(|e| e.into_inner());
    check_only_locked().await
}

/// Audit A6: the heartbeat's check: the without-install check and its refusal noting under
/// one hold of [`CHECK_ONLY`], so no concurrent check can write its state between the two.
/// 审计 A6：心跳的检查：不安装检查与拒绝登记同持一次 [`CHECK_ONLY`]，
/// 并发的检查插不进两者之间改写状态。
///
/// It never waits for another check: heartbeats come every few seconds, so while the server is
/// slow each would leave one more thread waiting. The next heartbeat asks again.
/// 从不等别的检查：心跳几秒一次，服务端慢时每次都会多留下一个等待的线程。下一次心跳会再查。
fn heartbeat_check(b: i64, pin: String) {
    use std::sync::TryLockError;
    let _one = match CHECK_ONLY.try_lock() {
        Ok(g) => g,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return note_channel_refusal(Checked::SkippedBusy, b, pin);
        }
    };
    heartbeat_check_locked(b, pin);
}

/// The rest of [`heartbeat_check`], with [`CHECK_ONLY`] held by the caller.
/// [`heartbeat_check`] 的其余部分，调用方持有 [`CHECK_ONLY`]。
#[tokio::main(flavor = "current_thread")]
async fn heartbeat_check_locked(b: i64, pin: String) {
    let ran = check_only_locked().await;
    note_channel_refusal(ran, b, pin);
}

/// The body of [`check_only`]: reads nothing of the shared state but what it writes itself.
/// [`check_only`] 的主体：除自己写入的以外不读共享状态。
async fn check_only_locked() -> Checked {
    if BUSY.load(Ordering::SeqCst) {
        return Checked::SkippedBusy;
    }
    set_phase("checking", "");
    let failure = match check().await {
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
            None
        }
        Ok(None) => {
            let mut s = STATE.lock();
            s.available = None;
            s.phase = "uptodate";
            None
        }
        Err(e) => {
            log::warn!("qrd_update: check failed: {e}");
            let e = e.to_string();
            let dropped = {
                let mut s = STATE.lock();
                // 89f S4: after the switch is turned off, the test build offered before must go.
                // 89f S4：关掉开关后，之前提示的测试版要清掉。
                let dropped = if check_error_drops_offer(&e) {
                    s.available.take()
                } else {
                    None
                };
                s.phase = "failed";
                s.error = e.clone();
                dropped
            };
            // Review S1: a test build whose system prompt is already up is withdrawn too.
            // 审查 S1：系统确认框已经弹出的测试版也一并撤掉。
            #[cfg(target_os = "android")]
            if let Some(a) = dropped.filter(|a| a.channel != "stable") {
                android::withdraw(a.build);
            }
            #[cfg(not(target_os = "android"))]
            let _ = dropped;
            Some(e)
        }
    };
    Checked::Ran(failure)
}

/// Review S2: the build the heartbeat's check last found refused for the channel, with the channel
/// option it was refused under.
/// 审查 S2：心跳触发的检查最近一次因渠道被拒的版本，以及当时的渠道选项。
static CHANNEL_REFUSED: std::sync::Mutex<Option<(i64, String, i64)>> = std::sync::Mutex::new(None);

/// Review R3: how long a refusal holds. A build is promoted to stable under the same number, so
/// the refused build is asked for again after this, at most once an hour.
/// 审查 R3：拒绝记录的有效期。转正式时版本号不变，所以过了这段时间再查一次，至多每小时一次。
const CHANNEL_REFUSAL_HOLD: i64 = 3600;

fn channel_refused() -> Option<(i64, String, i64)> {
    CHANNEL_REFUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// After the heartbeat's check of build `b` under channel option `pin` (audit A6): a check
/// that ran decides the record from its own outcome — a channel refusal is remembered,
/// anything else forgets it. A check skipped because a run was busy leaves the record alone:
/// it asked nothing, and the state it used to read belongs to another check (93 N4).
/// 心跳对版本 `b` 的检查结束后（审计 A6）：真跑了的检查按它自己的结果决定记录——因渠道被拒就记下，
/// 否则清掉。因运行占着而跳过的检查不动记录：它什么都没问，以前读的状态属于别的检查（93 N4）。
fn note_channel_refusal(ran: Checked, b: i64, pin: String) {
    let refused = match ran {
        Checked::Ran(Some(e)) => failure_kind(&e) == "channel",
        Checked::Ran(None) => false,
        Checked::SkippedBusy => return,
    };
    *CHANNEL_REFUSED.lock().unwrap_or_else(|e| e.into_inner()) = refused.then_some((b, pin, now()));
}

/// Review S2: whether a heartbeat offering `build` starts a check. Not for the build last refused
/// under the same channel option; a changed switch (or `--option`) asks again. A manual check
/// never comes here.
/// 审查 S2：心跳提示 `build` 时是否检查。同一渠道选项下刚被拒的版本不再查；改了开关（或 `--option`）
/// 就再查。手动检查不经过这里。
fn hint_needs_check(refused: &Option<(i64, String, i64)>, build: i64, pin: &str, now: i64) -> bool {
    refused.as_ref().map_or(true, |(b, p, at)| {
        *b != build || p != pin || now - at >= CHANNEL_REFUSAL_HOLD
    })
}

/// Review R4: the install in progress and its channel, while `install` runs.
/// 审查 R4：`install` 运行期间，正在安装的版本及其渠道。
static INSTALLING: std::sync::Mutex<Option<(i64, String)>> = std::sync::Mutex::new(None);

/// Sets or clears the install now being run (`(build, channel)`). When a new build starts, registers
/// it in `SLOT` via `mark_install` before releasing `INSTALLING`, so a concurrent withdrawal cannot
/// observe `INSTALLING` set without the slot knowing the build (audit F1).
///
/// 设置或清除正在运行的安装（版本号与渠道）。新版本开始时在放开 `INSTALLING` 锁之前先在 `SLOT` 里调用
/// `mark_install` 登记，使并发撤回不会看到 `INSTALLING` 已置而槽位尚未登记的中间态（审计 F1）。每次安装运行的
/// 所有退出路径（成功、失败、撤回）都必须调用 `set_installing(None)` 收尾。
fn set_installing(v: Option<(i64, String)>) {
    let mut g = INSTALLING.lock().unwrap_or_else(|e| e.into_inner());
    let new_build = match (&*g, &v) {
        (Some((old, _)), Some((new, _))) => old != new,
        (None, Some(_)) => true,
        _ => false,
    };
    let build = v.as_ref().map(|(b, _)| *b);
    *g = v;
    // Audit F1: register the new install before releasing the lock, so a concurrent `withdraw`
    // can never see `installing() == b` with an unregistered slot (doc 90 F1).
    // 审计 F1：放锁前先登记新安装，避免并发撤回看到 `installing() == b` 而槽位尚未登记（文档 90 F1）。
    if new_build {
        if let Some(b) = build {
            mark_install(b);
        }
    }
}

/// The install of `b` in progress now counts as one of the stable channel (S7). One step under the
/// lock: that install may have ended, or a newer one begun, since the caller looked; neither may be
/// overwritten. An ended one put back would never be cleared again.
/// 正在进行的 `b` 的安装改按正式渠道算（S7）。在锁内一步完成：调用方看过之后，这次安装可能已结束，或新的
/// 一次已开始，都不能覆盖；已结束的被写回去就再也清不掉。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn install_is_stable(b: i64) {
    let mut g = INSTALLING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((x, channel)) = g.as_mut() {
        if *x == b {
            *channel = "stable".to_owned();
        }
    }
}

/// Audit F1: the slot of the Android install now being set up. A no-op on other platforms.
/// 审计 F1：正在登记的安卓安装的槽位；其它平台为空操作。
#[cfg(not(target_os = "android"))]
fn mark_install(_b: i64) {}

#[cfg(target_os = "android")]
fn mark_install(b: i64) {
    android::mark_install(b);
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn installing() -> Option<(i64, String)> {
    INSTALLING.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Audit F1: how a withdrawal of `b` applies to the shared install state. Kept independent of
/// the Android app calls so the state machine is testable on every platform.
/// 审计 F1：对 `b` 的撤回如何作用于共享安装状态；与安卓应用调用分开，使状态机可在各平台测试。
///
/// Audit A1: holds `INSTALLING` while taking `SLOT` — the same order as `set_installing`
/// (which registers the build in `SLOT` under `INSTALLING`). Reading `INSTALLING` first and
/// taking `SLOT` after left a gap in which build `b` could end and a newer build begin, so a
/// late `withdraw(b)` could act on the newer run's wait (91 F8).
/// 审计 A1：先持 `INSTALLING` 再取 `SLOT`，与 `set_installing`（它在 `INSTALLING` 锁内登记
/// `SLOT`）同向。若先读 `INSTALLING` 再取 `SLOT`，中间存在 `b` 已结束、新版本已开始的窗口，
/// 迟到的 `withdraw(b)` 可能作用于新版本的等待（91 F8）。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn withdraw_install(b: i64, slot: &std::sync::Mutex<Slot>) -> Option<WithdrawVerdict> {
    let g = INSTALLING.lock().unwrap_or_else(|e| e.into_inner());
    let installing_b = matches!(&*g, Some((x, _)) if *x == b);
    if !installing_b {
        return None;
    }
    Some(slot.lock().unwrap_or_else(|e| e.into_inner()).withdraw(b))
}

/// What a withdrawal says in the log and to the server. 撤回在日志里和对服务端的说法。
const WITHDRAWN: &str = "withdrawn: the device left its channel";

/// Review R4: whether a release of `channel` may no longer be installed under channel option `pin`.
/// 审查 R4：按渠道选项 `pin`，`channel` 渠道的版本是否已不能装。
fn left_channel(pin: &str, channel: &str) -> bool {
    !matches!(
        (effective_channel(pin), channel),
        (_, "stable") | ("test", "test")
    )
}

/// Review R4: the builds to withdraw when the channel option is `pin`: the offer shown and the
/// install in progress, when their channel was left. Decided here, without asking the server, so
/// it works offline and while a run is busy.
/// 审查 R4：渠道选项为 `pin` 时要撤掉的版本：显示中的提示和正在进行的安装，如果已离开它们的渠道。
/// 在本机判断，不问服务端，所以断网时、运行占着时都有效。
///
/// Review S7: for the build being installed, the channel of the manifest it is installed from
/// decides, not the offer's (the same number may have been promoted to stable since the offer).
/// 审查 S7：正在安装的版本，以安装所用清单的渠道为准，不看提示的（提示之后同一个号可能已转正式）。
fn builds_left(pin: &str, offer: Option<(i64, &str)>, installing: Option<(i64, &str)>) -> Vec<i64> {
    let offer = offer.filter(|(b, _)| installing.map_or(true, |(i, _)| i != *b));
    let mut v: Vec<i64> = [offer, installing]
        .into_iter()
        .flatten()
        .filter(|(_, ch)| left_channel(pin, ch))
        .map(|(b, _)| b)
        .collect();
    v.dedup();
    v
}

/// Review S10: whether build `b`, found left for `channel`, is still left when the withdrawal is
/// due: under the channel option `pin_now`, and the manifest of an install of it begun meanwhile.
/// 审查 S10：因 `channel` 判定离开的版本 `b`，到要撤回时是否仍已离开：按此刻的渠道选项 `pin_now`，以及
/// 期间开始的对它的安装所用的清单。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn still_withdraws(
    pin_now: &str,
    channel: &str,
    installing_now: Option<(i64, &str)>,
    b: i64,
) -> bool {
    let ch = match installing_now {
        Some((x, c)) if x == b => c,
        _ => channel,
    };
    left_channel(pin_now, ch)
}

/// Review S7: whether the install of `build` stays although its offer was of a channel left: the
/// server's answer for this device's channel now is that same build, signed for stable. Without an
/// answer (offline) it is withdrawn; the heartbeat asks again once the network is back.
/// 审查 S7：虽然提示属于已离开的渠道，`build` 的安装是否保留：服务端按本机现在的渠道给出的正是这个版本，
/// 且签为正式。没有应答（断网）就撤；联网后由心跳再查。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn keeps_install(build: i64, answer: &Result<Option<(i64, String)>, String>) -> bool {
    matches!(answer, Ok(Some((b, ch))) if *b == build && ch == "stable")
}

/// Review R4: after the channel option may have changed (the switch, a heartbeat): drops an offer
/// of a channel left and, on Android, withdraws its install.
/// 审查 R4：渠道选项可能变了之后（开关、心跳）：清掉已离开渠道的提示，安卓上并撤掉它的安装。
fn leave_left_channel() {
    let pin = Config::get_option(OPT_CHANNEL);
    let inst = installing();
    let (left, offer) = {
        let mut s = STATE.lock();
        let offer = s.available.as_ref().map(|a| (a.build, a.channel.clone()));
        let left = builds_left(
            &pin,
            offer.as_ref().map(|(b, c)| (*b, c.as_str())),
            inst.as_ref().map(|(b, c)| (*b, c.as_str())),
        );
        if offer.as_ref().is_some_and(|(b, _)| left.contains(b)) {
            s.available = None;
        }
        (left, offer)
    };
    // The channel each build was found left for: the install's manifest first (S7).
    // 每个版本据以判定离开的渠道：安装所用清单优先（S7）。
    #[cfg_attr(not(target_os = "android"), allow(unused_variables))]
    let channel_of = move |b: i64| -> String {
        match (&inst, &offer) {
            (Some((x, c)), _) if *x == b => c.clone(),
            (_, Some((x, c))) if *x == b => c.clone(),
            _ => String::new(),
        }
    };
    #[cfg(not(target_os = "android"))]
    for b in left {
        log::info!("qrd_update: build {b} is of a channel this device left");
    }
    // Review S7: ask first whether the same build is also on the stable channel, off this
    // thread (the switch and the heartbeat must not wait for the network). One worker at a
    // time; rounds that arrive while it is busy are kept for its next batch (audit A5).
    // 审查 S7：先问同一个版本是否也在正式渠道，不在本线程问（开关和心跳不能等网络）。同时只跑
    // 一个 worker；它忙着期间新到的轮次留给它的下一批（审计 A5）。
    #[cfg(target_os = "android")]
    if !left.is_empty() {
        // Audit A5: merge this round's withdrawals into the pending set — a busy worker keeps
        // them for its next batch instead of dropping them (93 N3). The channel is decided
        // here, from this round's install and offer, not later from a stale closure.
        // 审计 A5：本轮的撤回并入待处理集合——忙着的 worker 把它们留给下一批而不是丢弃
        // （93 N3）。渠道在此刻按本轮的安装与提示判定，而不是之后用过期的闭包查。
        let items = left.iter().map(|b| (*b, channel_of(*b)));
        if start_leaving(items) {
            std::thread::spawn(|| {
                run_leaving(stable_answer, android::withdraw, || {
                    Config::get_option(OPT_CHANNEL)
                })
            });
        }
    }
}

/// Audit A5: the withdrawals waiting for the leaving worker: whether one runs, and the builds
/// (each with the channel it was found left for) it has not handled yet.
/// 审计 A5：等待离开处理 worker 的撤回：是否有一个在跑，以及它还没处理的版本（各带据以判定
/// 离开的渠道）。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct LeavingState {
    running: bool,
    pending: BTreeSet<(i64, String)>,
}

/// Audit A5: one leaving worker at a time; rounds that arrive meanwhile merge into `pending`.
/// 审计 A5：同时只跑一个离开处理 worker；期间新到的轮次并入 `pending`。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
static LEAVING: std::sync::Mutex<LeavingState> = std::sync::Mutex::new(LeavingState {
    running: false,
    pending: BTreeSet::new(),
});

/// Audit A5: merges `items` into the pending withdrawals; true when the caller must start the
/// worker (none runs), false when the running worker takes them in its next batch.
/// 审计 A5：把 `items` 并入待处理撤回；返回 true 表示调用方要启动 worker（当前没有在跑），
/// false 表示在跑的 worker 会在下一批带走它们。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn start_leaving(items: impl IntoIterator<Item = (i64, String)>) -> bool {
    let mut g = LEAVING.lock().unwrap_or_else(|e| e.into_inner());
    g.pending.extend(items);
    !std::mem::replace(&mut g.running, true)
}

/// Audit A5: the worker's next batch; `None` — with `running` cleared under the same lock —
/// when nothing is pending, so a withdrawal merged after the last batch is never lost to a
/// worker that has already decided to stop.
/// 审计 A5：worker 的下一批；没有待处理时返回 `None`，并在同一把锁里清 `running`，
/// 使最后一批之后并入的撤回不会丢给一个已决定停止的 worker。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn take_leaving_batch() -> Option<Vec<(i64, String)>> {
    let mut g = LEAVING.lock().unwrap_or_else(|e| e.into_inner());
    if g.pending.is_empty() {
        g.running = false;
        None
    } else {
        Some(std::mem::take(&mut g.pending).into_iter().collect())
    }
}

/// Audit A5: the leaving worker: drains the pending withdrawals batch by batch — asking the
/// server once per batch, not once per heartbeat — and re-checking the channel option and the
/// install of each build before acting (S10). `pin_now`, `answer` and `withdraw` are
/// parameters so the loop is testable off Android without touching the config store.
/// 审计 A5：离开处理 worker：一批一批清空待处理撤回——每批问一次服务端，而不是每次心跳问——
/// 动手前按当时的渠道选项与该版本的安装情况复核（S10）。`pin_now`、`answer` 与 `withdraw`
/// 作参数传入，使这个循环在非安卓平台也能测试、不必动配置存储。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn run_leaving(
    answer: impl Fn() -> Result<Option<(i64, String)>, String>,
    withdraw: impl Fn(i64),
    pin_now: impl Fn() -> String,
) {
    while let Some(batch) = take_leaving_batch() {
        // Review S7: one answer serves the whole batch; the next batch asks again.
        // 审查 S7：一个应答服务整批；下一批再问。
        let answer = answer();
        for (b, channel) in batch {
            // Review S10: the answer may take seconds; the switch may be on again by now, or a
            // new install of a stable manifest begun.
            // 审查 S10：应答可能要十几秒；这期间开关可能又打开了，或已开始按正式版清单的新安装。
            let pin_now = pin_now();
            let now_inst = installing();
            let now_inst = now_inst.as_ref().map(|(x, c)| (*x, c.as_str()));
            if !still_withdraws(&pin_now, &channel, now_inst, b) {
                log::info!("qrd_update: build {b} is no longer of a channel left; kept");
            } else if keeps_install(b, &answer) {
                log::info!("qrd_update: build {b} is on the stable channel too; kept");
                install_is_stable(b);
            } else {
                log::info!("qrd_update: build {b} is of a channel this device left ({answer:?})");
                withdraw(b);
            }
        }
    }
}

/// Review S7: the build and channel the server offers this device under its channel now.
/// 审查 S7：服务端按本机现在的渠道提供的版本及其渠道。
#[cfg(target_os = "android")]
#[tokio::main(flavor = "current_thread")]
async fn stable_answer() -> Result<Option<(i64, String)>, String> {
    check()
        .await
        .map(|r| r.map(|r| (r.m.build, r.m.channel)))
        .map_err(|e| e.to_string())
}

/// Review S1: the release may still be installed under the channel option now set (it may have
/// changed while the download waited for the sessions to end).
/// 审查 S1：按现在的渠道选项，这个版本还能不能装（等会话结束期间选项可能改了）。
fn still_on_channel(m: &Manifest, pin: &str) -> ResultType<()> {
    check_channel(m, effective_channel(pin))
}

/// Whether an install just registered by [`register_install`] goes ahead.
/// [`register_install`] 刚登记的安装是否继续。
#[derive(Debug, PartialEq, Eq)]
enum Registered {
    Go,
    /// The device left the channel meanwhile; the record is closed, the caller reports it.
    /// 期间设备离开了渠道；记录已结束，由调用方上报。
    Left,
    /// A withdrawal has closed the record already, and reported it.
    /// 撤回已结束记录并上报。
    Settled,
}

/// Registers the install of `m` (pending record, then `INSTALLING`) and only then looks at the
/// channel option once more. The check before it (S1) is followed by a network request of up to
/// 15 seconds; a switch turned off during it finds no install to withdraw. In this order nothing
/// is missed: whoever changes the option either sees the install here, or is seen by this check.
/// After anything but `Go` no install is registered any more. The record and the option are
/// parameters so that the order can be tested without the real config.
///
/// 登记 `m` 的安装（先待定记录，再 `INSTALLING`），之后才再查一次渠道选项。前面那次检查（S1）之后有一次最长
/// 约 15 秒的联网，期间关掉开关时还没有安装可撤。按这个次序不会漏：改选项的一方要么看得到这里的安装，要么被
/// 这次检查看到。结果不是 `Go` 时，登记已清除。记录和选项作参数传入，不碰真实配置也能测试这个次序。
fn register_install(
    m: &Manifest,
    from: i64,
    get_record: impl Fn() -> String,
    set_record: impl Fn(String),
    pin_now: impl Fn() -> String,
) -> Registered {
    {
        let _g = pending_lock();
        set_record(format!("{}|{}|{}", m.build, from, now()));
    }
    set_installing(Some((m.build, m.channel.clone())));
    let r = {
        let _g = pending_lock();
        // Audit F1: a withdrawal between the record and `set_installing` has already closed the
        // record and reported; do not start an install it withdrew. Only Android withdraws.
        // 审计 F1：写记录与 `set_installing` 之间的撤回已结束记录并上报；不再启动已被撤回的安装。
        // 只有安卓有撤回。
        if cfg!(target_os = "android") && !pending_still_ours(&get_record(), m.build) {
            Registered::Settled
        } else if let Err(e) = still_on_channel(m, &pin_now()) {
            log::info!("qrd_update: build {} not installed: {e}", m.build);
            set_record("".to_owned());
            Registered::Left
        } else {
            Registered::Go
        }
    };
    if r != Registered::Go {
        set_installing(None);
    }
    r
}

/// Review S1: whether the install of `build`, in record `p`, is still open and so is withdrawn when
/// its channel is left.
/// 审查 S1：记录 `p` 里版本 `build` 的安装是否仍未定，离开它的渠道时因此要撤掉。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn withdraws_install(p: &str, build: i64, now: i64) -> bool {
    pending_undecided(p, build, now)
}

/// Doc 89f U2: the kind of an update failure, by the errors this module gives. The UI says what to
/// do for each; the raw text stays in the log.
/// 文档 89f U2：按本模块给出的错误归类更新失败。界面按类别说明该怎么办；原文只进日志。
fn failure_kind(err: &str) -> &'static str {
    failure_kind_on(err, cfg!(windows))
}

/// [`failure_kind`] for the system named: Windows says a full disk as system error 112 (or 39),
/// in the system's language (review R5); elsewhere those numbers mean other things (112 is
/// "host is down" on Linux).
/// 按指定系统的 [`failure_kind`]：Windows 用系统错误 112（或 39）表示磁盘已满，文字随系统语言（审查 R5）；
/// 别的系统上这两个号是别的意思（Linux 上 112 是“主机已关闭”）。
fn failure_kind_on(err: &str, windows: bool) -> &'static str {
    let has = |s: &str| err.contains(s);
    // The installer's own status first: its message may say anything ("timed out" included).
    // 先看安装器的状态码：它的消息里什么都可能有（包括 "timed out"）。
    if has("not installed (3)") {
        // PackageInstaller.STATUS_FAILURE_ABORTED: cancelled at the system prompt.
        return "cancelled";
    } else if has("not installed (6)")
        || has("No space left on device")
        || has("ENOSPC")
        || (windows && (has("os error 112") || has("os error 39")))
    {
        // PackageInstaller.STATUS_FAILURE_STORAGE, or the disk filled up while downloading or
        // writing the install session.
        // 安装器报空间不足，或下载、写入安装会话时磁盘写满。
        return "storage";
    } else if has("not installed (") {
        return "other";
    }
    if has("channel; this device follows") {
        "channel"
    } else if has("too old to update automatically") {
        "too_old"
    } else if has("older than 180 days") {
        "expired"
    } else if has("issued in the future") {
        "clock"
    } else if has("install_permission") {
        "permission"
    } else if has("error sending request")
        || has("timed out")
        || has("cannot reach the server")
        || unverified_status(err).is_some_and(|st| st == 0 || st >= 500)
    {
        // An answer that came but was refused (4xx: the clock, the signature) is not the network.
        // 有应答但被拒（4xx：时钟、签名）不是网络问题。
        "network"
    } else {
        "other"
    }
}

/// The status of an "answer not verified (status N)" error.
/// "answer not verified (status N)" 里的状态码。
fn unverified_status(err: &str) -> Option<u16> {
    let rest = err.split("not verified (status ").nth(1)?;
    rest.split(')').next()?.parse().ok()
}

/// Whether a check that failed with `err` drops the offer shown: one for another channel cannot be
/// installed here (89f S4).
/// 以 `err` 失败的检查是否清掉显示中的提示：别的渠道的版本在这里装不了（89f S4）。
fn check_error_drops_offer(err: &str) -> bool {
    failure_kind(err) == "channel"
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
    // Doc 87: the app's own data directory; the shared temporary directory is not ours to write.
    // 文档 87：应用自己的数据目录；共享的临时目录应用写不了。
    #[cfg(target_os = "android")]
    {
        let _ = uid;
        let dir = hbb_common::config::APP_DIR.read().unwrap().clone();
        vec![PathBuf::from(dir).join("qrdesk-update")]
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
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
        remove_stale_quarantine(&dir, "good", WEEK);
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
        // b84 review M2: while the system waits for someone to confirm, "update now" shows its
        // prompt again instead of doing nothing visible.
        // b84 审查 M2：系统在等确认时，点“立即更新”再弹一次确认，而不是看起来没反应。
        #[cfg(target_os = "android")]
        if t == Trigger::Manual
            && STATE.lock().phase == "confirming"
            && android::reshow_confirmation()
        {
            log::info!("qrd_update: install asked for while confirming; prompt shown again");
            return;
        }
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
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn idle() -> bool {
    crate::updater::has_no_active_conns()
}

/// No session is connected, either way: nobody controls this device and it controls nobody, as
/// on the desktop (mobile has no `updater` module; doc 87, b84 review).
/// 没有任何会话：既没人控制本机，本机也没在控制别人，与桌面相同（手机上没有 `updater` 模块；
/// 文档 87，b84 审查）。
#[cfg(any(target_os = "android", target_os = "ios"))]
fn idle() -> bool {
    no_sessions(crate::Connection::alive_conns().len(), controlling())
}

/// How many sessions this device has open to others (remote, files, port forwarding...) that are
/// in use (89f B6-3).
/// 本机向别人开着的、在用的会话数（远程、文件、端口转发等；89f B6-3）。
#[cfg(any(target_os = "android", target_os = "ios"))]
fn controlling() -> usize {
    crate::flutter::sessions::qrd_sessions_in_use()
}

/// The desktop counts its controlling sessions in `updater`; the update dialog asks only on a
/// phone. 桌面的控制会话由 `updater` 计数；只有手机上的更新对话框会为此再问一次。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn controlling() -> usize {
    0
}

/// Idle only when no one controls this device (`incoming`) and it controls no one (`outgoing`).
/// 只有没人控制本机（`incoming`）且本机没在控制别人（`outgoing`）时才算空闲。
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
fn no_sessions(incoming: usize, outgoing: usize) -> bool {
    incoming == 0 && outgoing == 0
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
    // Two installers would replace the same files, and the watchdog of the first would undo the
    // second.
    if tokio::task::spawn_blocking(installer_running)
        .await
        .unwrap_or(false)
    {
        log::warn!("qrd_update: the installer of the last update is still at work");
        REFUSED.store(t == Trigger::Manual, Ordering::SeqCst);
        set_phase("idle", "");
        return Ok(());
    }
    // 1.9 b106: fail here, before downloading, instead of in `download_dir`
    // with "the update directory is managed by the SYSTEM service only".
    if !update_owner_ok() {
        LocalConfig::set_option_fresh(OPT_FAILED.to_owned(), format!("{}|{}", rel.m.build, now()));
        report(build(), rel.m.build, "failed", NO_SERVICE).await;
        bail!(NO_SERVICE);
    }
    // Before the download, which needs room, too.
    #[cfg(windows)]
    {
        // The package itself, and the copy it is started from.
        let packages = rel.m.size as u64 * 2;
        let room = tokio::task::spawn_blocking(move || windows_room(packages)).await?;
        if let Err(e) = room {
            LocalConfig::set_option_fresh(
                OPT_FAILED.to_owned(),
                format!("{}|{}", rel.m.build, now()),
            );
            report(build(), rel.m.build, "failed", &e.to_string()).await;
            bail!("{e}");
        }
    }
    // Android (doc 87 L2): the one-time "install unknown apps" switch, before the download. Only
    // when someone at the device asked is the system page opened.
    // 安卓（文档 87 L2）：下载前先看“安装未知应用”开关。只有设备前的人点了更新才打开系统设置页。
    #[cfg(target_os = "android")]
    if !scrap::android::qrd_can_install_updates(t == Trigger::Manual).unwrap_or(false) {
        let e = "install_permission: QRDesk may not install apps on this device yet";
        LocalConfig::set_option_fresh(OPT_FAILED.to_owned(), format!("{}|{}", rel.m.build, now()));
        report(build(), rel.m.build, "failed", e).await;
        bail!(e);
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
    // Review S1: the switch may have been turned off while the package waited (up to a day): a
    // build of a channel left meanwhile is not installed, and its offer goes. On the desktop the
    // same holds for `--option qrd-update-channel stable` given meanwhile.
    // 审查 S1：包等待期间（最长一天）开关可能被关掉：期间离开的渠道的版本不装，提示也清掉。桌面上
    // 期间执行的 `--option qrd-update-channel stable` 同样生效。
    if let Err(e) = still_on_channel(&rel.m, &Config::get_option(OPT_CHANNEL)) {
        STATE.lock().available = None;
        report(from, rel.m.build, "failed", &e.to_string()).await;
        return Err(e);
    }
    set_phase("installing", "");
    report(from, rel.m.build, "installing", "").await;
    match register_install(
        &rel.m,
        from,
        || LocalConfig::get_option(OPT_PENDING),
        |v| LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), v),
        || Config::get_option(OPT_CHANNEL),
    ) {
        Registered::Go => {}
        Registered::Settled => {
            set_phase("idle", "");
            return Ok(());
        }
        Registered::Left => {
            STATE.lock().available = None;
            report(from, rel.m.build, "failed", WITHDRAWN).await;
            set_phase("idle", "");
            return Ok(());
        }
    }
    // Linux writes no marker (nothing rolls a package back), and its path under
    // the shared /tmp could lead through a directory symlink someone planted.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = std::fs::remove_file(health_marker());
    let r = install(&rel, &file, t == Trigger::Manual).await;
    set_installing(None);
    if let Err(InstallError::Withdrawn) = &r {
        // Review R4: not a failure and no "skip for a day": the offer is gone, the switch can be
        // turned on again and the build installed at once.
        // 审查 R4：不算失败，也不写“一天内跳过”：提示已清，开关可以再打开，马上再装。
        {
            let _g = pending_lock();
            LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
        }
        report(from, rel.m.build, "failed", WITHDRAWN).await;
        set_phase("idle", "");
        return Ok(());
    }
    if let Err(e) = &r {
        if e.decided() {
            {
                let _g = pending_lock();
                LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
                LocalConfig::set_option_fresh(
                    OPT_FAILED.to_owned(),
                    format!("{}|{}", rel.m.build, now()),
                );
            }
            report(from, rel.m.build, "failed", &e.to_string()).await;
        } else {
            // Doc 29c C-8: the install may still go ahead. Keep the pending
            // record: the next start reports `ok`, or this build reports
            // `rolled_back` once the health window has passed.
            log::warn!(
                "qrd_update: {e}; leaving the outcome of {from}->{} to the health check",
                rel.m.build
            );
            // Android: the system is waiting for someone at the device; not a failure (L1).
            // 安卓：系统在等设备前的人确认，不是失败（L1）。
            // 89f H2: under the lock, and only while the record is still this install's: a late
            // failure that closed it meanwhile has set "failed" and must stay shown.
            // 89f H2：在锁内、且记录仍是本次时才设：期间晚到的失败已结束记录并设了“失败”，不能盖掉。
            #[cfg(target_os = "android")]
            {
                let _g = pending_lock();
                if pending_still_ours(&LocalConfig::get_option(OPT_PENDING), rel.m.build) {
                    set_phase("confirming", "");
                }
                return Ok(());
            }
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
    num(0) == b && parts.get(3) != Some(&"ok") && now - num(2) <= PENDING_WINDOW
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
    /// It was started, but this process was not replaced.
    #[cfg_attr(not(any(windows, target_os = "android")), allow(dead_code))]
    Unknown(String),
    /// Review R4: withdrawn while it waited, the device having left its channel. Not a failure.
    /// 审查 R4：等待期间被撤掉（设备离开了它的渠道）。不算失败。
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    Withdrawn,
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
            Self::Refused(e) | Self::Unknown(e) => write!(f, "{e}"),
            Self::NoAnswer(e) => write!(f, "no answer from the root service: {e}"),
            Self::Withdrawn => write!(f, "{WITHDRAWN}"),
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
    }
    #[cfg(target_os = "android")]
    {
        let _ = interrupt; // A session ends when the app is replaced.
        let (b, path, sha) = (
            rel.m.build,
            file.to_string_lossy().to_string(),
            rel.m.sha256.clone(),
        );
        tokio::task::spawn_blocking(move || android::install(b, &path, &sha))
            .await
            .map_err(|e| Refused(e.to_string()))?
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        windows,
        target_os = "android"
    )))]
    {
        let _ = (rel, file, interrupt);
        Err(Refused("unsupported platform".to_owned()))
    }
}

/// Android (doc 87): the app installs the checked package through the system's PackageInstaller.
///
/// 安卓（文档 87）：由应用经系统的 PackageInstaller 安装核对过的安装包。
/// One install's wait for the installer's answer (89f B6-2): whether someone waits, the session
/// of the install now waiting and the answer kept for it. The answer and the end of the wait are
/// decided under one lock, so an answer that comes at the deadline is not lost.
///
/// 一次安装等待安装器答复的状态（89f B6-2）：是否有人在等、正在等的那次安装的会话编号、为它存下的
/// 答复。答复与停止等待在同一把锁里决定，到点那一刻到达的答复不会丢。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct Slot {
    waiting: bool,
    /// 0 while none waits, or before its id is known. 没人在等或编号还不知道时为 0。
    current: i32,
    answer: Option<(i32, i32, String)>,
    /// Review R4: the wait in progress was withdrawn. 审查 R4：正在进行的等待被撤掉了。
    withdrawn: bool,
    /// Audit F1: the build registered by `set_installing` whose blocking thread has not reached
    /// `begin()` yet, so a withdrawal of that build is recorded and honoured there.
    /// 审计 F1：`set_installing` 登记、阻塞线程还没到 `begin()` 的版本；该版本的撤回要记下来并在那里生效。
    registered_build: Option<i64>,
    /// Audit A1: a withdrawal that reached `withdraw` while `registered`.
    /// 审计 A1：在 `registered` 期间到达的撤回。
    early_withdraw: bool,
    /// Audit A1: the build whose install run this slot last served; written by `mark_install`
    /// under the `INSTALLING` lock and kept across `begin()`/`finish()` until the next
    /// `mark_install`, so a late withdrawal of an older build cannot act on the wait or record
    /// of a newer one (91 F8).
    /// 审计 A1：本槽位最近一次服务的安装运行的版本号；由 `mark_install` 在 `INSTALLING` 锁内写入，
    /// 跨 `begin()`/`finish()` 保留到下一次 `mark_install`，使旧版本迟到的撤回不能作用于
    /// 新版本的等待或记录（91 F8）。
    current_build: Option<i64>,
    /// Audit F1: the last wait finished with a successful answer. A withdrawal arriving before
    /// `set_installing(None)` must not turn that success into a failure.
    /// 审计 F1：上一次等待以成功答复结束。`set_installing(None)` 之前到达的撤回不能把成功改成失败。
    installed: bool,
}

/// Audit F1: what a `withdraw` call did to the install state, so the Android caller knows whether
/// the install thread will settle it or the pending record must be closed here.
/// 审计 F1：这次撤回对安装状态做了什么，安卓调用方据此判断由安装线程收尾还是在此结束待定记录。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WithdrawVerdict {
    /// A wait is in progress and has been marked withdrawn; the waiter will report it.
    /// 等待正在进行并已标记撤回，由等待线程上报。
    Waiting,
    /// The install has not begun waiting; `wait_install` will abort before starting it.
    /// 安装尚未进入等待，`wait_install` 会在启动前中止。
    Early,
    /// The install already succeeded; leave its record and outcome alone.
    /// 安装已成功，不改记录与上报。
    Done,
    /// No install of this build is in flight.
    /// 没有该版本的安装在飞行中。
    None,
}

/// What became of an answer handed to [`Slot::offer`].
/// 交给 [`Slot::offer`] 的答复怎样处理。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum Offer {
    /// For an earlier install. 属于之前的那次安装。
    Dropped,
    /// The system shows its prompt; keep waiting. 系统在弹确认框，继续等。
    Confirming,
    /// Kept for the install now waiting. 存下，交给正在等的那次。
    Kept,
    /// Nobody waits: for `record_late_failure`. 没人在等，交给 `record_late_failure`。
    Late,
}

/// PackageInstaller.STATUS_PENDING_USER_ACTION: the system shows its prompt.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const PENDING_USER_ACTION: i32 = -1;

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl Slot {
    const fn new() -> Self {
        Self {
            waiting: false,
            current: 0,
            answer: None,
            withdrawn: false,
            registered_build: None,
            early_withdraw: false,
            current_build: None,
            installed: false,
        }
    }

    /// Audit F1: `set_installing` registered a new build; until `begin()` runs, withdrawals of it
    /// must be kept for that install rather than closing the pending record here.
    /// 审计 F1：`set_installing` 登记了新版本；在 `begin()` 之前，对它的撤回要留给这次安装，
    /// 不能在这里直接结束待定记录。
    ///
    /// Audit A1: also records which build the slot now serves. Kept until the next
    /// `mark_install` — not cleared by `begin()` or `finish()` — so a withdrawal of an older
    /// build that arrives after a newer one took the slot is told apart.
    /// 审计 A1：同时记下槽位现在服务的版本。保留到下一次 `mark_install`——`begin()`/`finish()`
    /// 都不清——以便新版本接管后到达的旧版本撤回能被区分出来。
    fn mark_install(&mut self, b: i64) {
        self.registered_build = Some(b);
        self.early_withdraw = false;
        self.installed = false;
        self.current_build = Some(b);
    }

    /// Before the start: an answer may come before the call returns.
    /// 在开始之前：答复可能比调用先返回。
    fn begin(&mut self) {
        self.waiting = true;
        self.current = 0;
        self.answer = None;
        // Audit F1: keep a withdrawal that arrived before the blocking thread got here.
        // 审计 F1：保留阻塞线程到达之前就已到达的撤回。
        self.withdrawn = self.early_withdraw;
        self.early_withdraw = false;
        self.registered_build = None;
        self.installed = false;
    }

    /// Review R4, audit F1: ends the wait in progress, or records the intent before `begin()` so
    /// the install is never started. `Done` when it already succeeded, `None` when nothing was
    /// in flight.
    /// 审查 R4、审计 F1：结束正在进行的等待，或在 `begin()` 之前记下撤回意图使安装不再启动；
    /// 已成功为 `Done`，没有在飞行中的安装为 `None`。
    fn withdraw(&mut self, b: i64) -> WithdrawVerdict {
        // Audit A1: the slot now serves another build — `b`'s run ended and a newer one took
        // the slot. The withdrawal must not act on the newer run's wait or record (`Done` here
        // would skip settling `b`'s pending record; `Waiting` would withdraw the wrong build).
        // Without this check the branches below never compared `b`.
        // 审计 A1：槽位已服务别的版本——`b` 的运行已结束、新版本接管了槽位。撤回不能作用于新版本的
        // 等待或记录（此处返回 `Done` 会漏掉 `b` 待定记录的收尾；返回 `Waiting` 会撤错版本）。
        // 没有这个判断时下面各分支都不比对 `b`。
        if self.current_build != Some(b) {
            return WithdrawVerdict::None;
        }
        if self.waiting {
            self.withdrawn = true;
            WithdrawVerdict::Waiting
        } else if self.installed {
            WithdrawVerdict::Done
        } else if self.registered_build == Some(b) {
            self.early_withdraw = true;
            WithdrawVerdict::Early
        } else {
            WithdrawVerdict::None
        }
    }

    fn started(&mut self, id: i32) {
        self.current = id;
    }

    /// An answer from the installer. Of two answers that come before the id is known, the later
    /// one replaces the earlier; [`Slot::finish`] hands over only the one for this install.
    /// 安装器的答复。编号还不知道时先后到两个答复，后到的覆盖先到的；[`Slot::finish`] 只交出本次的。
    fn offer(&mut self, session: i32, status: i32, message: String) -> Offer {
        if !answer_is_ours(self.current, session) {
            return Offer::Dropped;
        }
        if status == PENDING_USER_ACTION {
            return Offer::Confirming;
        }
        if !self.waiting {
            return Offer::Late;
        }
        self.answer = Some((session, status, message));
        Offer::Kept
    }

    fn has_answer_for(&self, id: i32) -> bool {
        matches!(&self.answer, Some((s, _, _)) if *s == id)
    }

    /// Ends the wait; the status and message of this install's answer, if it came.
    /// 结束等待；本次安装的答复（状态、消息），如果到了。
    fn finish(&mut self) -> Option<(i32, String)> {
        let mine = self.current;
        self.waiting = false;
        self.registered_build = None;
        let answer = self.answer.take();
        // Audit F1: remember a successful install so a withdrawal in the narrow window before
        // `set_installing(None)` cannot turn it into a failure.
        // 审计 F1：记住已成功的安装，`set_installing(None)` 前的窄窗口撤回不能把它改成失败。
        self.installed =
            !self.withdrawn && matches!(&answer, Some((s, 0, _)) if mine != 0 && *s == mine);
        self.withdrawn = false;
        self.current = 0;
        match answer {
            Some((s, status, message)) if mine != 0 && s == mine => Some((status, message)),
            _ => None,
        }
    }
}

/// Starts one install and waits for its answer (89f B6-2). `start` starts it and returns the
/// app's word ("ok:<id>" or a reason); `on_started` gets the id before the wait begins, to put it
/// in the pending record (G1: a timeout leaves it there); `wait` is the longest wait. Every path
/// goes through [`Slot::finish`]. No lock is held while `start` or `on_started` runs: an answer
/// may come before `start` returns (H1).
///
/// 开始一次安装并等待答复（89f B6-2）。`start` 开始安装，返回应用的应答（"ok:<编号>" 或原因）；
/// `on_started` 在开始等待之前拿到编号，用来写进待定记录（G1：超时后记录里也有）；`wait` 是最长
/// 等待。所有返回路径都经过 [`Slot::finish`]。调用 `start`、`on_started` 时不持锁：答复可能在
/// `start` 返回之前就到（H1）。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn wait_install(
    slot: &std::sync::Mutex<Slot>,
    arrived: &std::sync::Condvar,
    start: impl FnOnce() -> Result<String, String>,
    on_started: impl FnOnce(i32),
    wait: Duration,
) -> Result<(), InstallError> {
    use InstallError::*;
    {
        let mut s = slot.lock().unwrap();
        s.begin();
        // Audit F1: withdrawn between `set_installing` and here; do not start the installer.
        // 审计 F1：`set_installing` 到这里之间已被撤回，不再启动安装器。
        if s.withdrawn {
            s.finish();
            return Err(Withdrawn);
        }
    }
    // Review S6: withdrawn while the app wrote the package, the write fails and `start` gives a
    // reason: still a withdrawal, not a failure (the app abandons the unfinished session itself).
    // 审查 S6：应用写安装包时被撤回，写入会失败、`start` 返回原因：仍算撤回，不算失败（没写完的会话
    // 由应用自己放弃）。
    let refused = |e: String| {
        let mut s = slot.lock().unwrap();
        let withdrawn = s.withdrawn;
        s.finish();
        if withdrawn {
            Err(Withdrawn)
        } else {
            Err(Refused(e))
        }
    };
    let started = match start() {
        Ok(s) => s,
        Err(e) => return refused(format!("cannot reach the app: {e}")),
    };
    let mine = match started_session(&started) {
        Ok(id) => id,
        Err(e) => return refused(e),
    };
    slot.lock().unwrap().started(mine);
    on_started(mine);
    let guard = slot.lock().unwrap();
    // An answer may already be here: it came before the id did. A withdrawal may have come even
    // before `start` returned.
    // 答复可能已经到了：它比会话编号先到。撤回甚至可能在 `start` 返回之前就到了。
    let (mut guard, _) = arrived
        .wait_timeout_while(guard, wait, |s| !s.has_answer_for(mine) && !s.withdrawn)
        .unwrap();
    let withdrawn = guard.withdrawn;
    let answer = guard.finish();
    drop(guard);
    if withdrawn {
        return Err(Withdrawn);
    }
    match answer {
        Some((0, _)) => Ok(()),
        Some((code, msg)) => Err(Refused(format!("not installed ({code}): {msg}"))),
        // Nobody confirmed yet, or the answer was lost: `after_start` settles it.
        // 还没人确认，或答复丢了：由 `after_start` 判定。
        None => Err(Unknown("no answer from the installer".to_owned())),
    }
}

/// Android (doc 87): the app installs the checked package through the system's PackageInstaller.
///
/// 安卓（文档 87）：由应用经系统的 PackageInstaller 安装核对过的安装包。
#[cfg(target_os = "android")]
pub mod android {
    use super::InstallError;
    use super::{parse_late_answer, wait_install, Offer, Slot, WithdrawVerdict};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    static SLOT: Mutex<Slot> = Mutex::new(Slot::new());
    static ARRIVED: Condvar = Condvar::new();

    /// Audit F1: called by `set_installing` under the `INSTALLING` lock, before that lock is
    /// released (so a concurrent `withdraw` cannot miss the registration).
    /// 审计 F1：由 `set_installing` 在 `INSTALLING` 锁内调用，放锁前完成登记，并发撤回不会漏掉。
    pub(super) fn mark_install(b: i64) {
        SLOT.lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_install(b);
    }
    /// Long enough for someone at the device to confirm.
    const WAIT: Duration = Duration::from_secs(15 * 60);

    /// Called by the app with the installer's answer for `session`. One for an earlier install is
    /// dropped (doc 87, b84 review); the app drops most of those already.
    /// 应用把安装器对 `session` 的答复送回这里。之前那次安装的答复丢掉（文档 87，b84 审查）；
    /// 应用那边已先丢掉大部分。
    ///
    /// False when it cannot be taken yet: the system started this process only to deliver it, and
    /// the settings are not loaded. The app keeps a failure for [`pick_up_late`] (b84 review M1).
    /// 返回 false 表示现在还接不了：系统只为送这个答复才启动了本进程，设置还没加载。失败由应用留着，
    /// 交给 [`pick_up_late`]（b84 审查 M1）。
    pub fn result(session: i32, status: i32, message: String) -> bool {
        hbb_common::log::info!(
            "qrd_update: installer answered {status} {message} (session {session})"
        );
        if hbb_common::config::APP_DIR.read().unwrap().is_empty() {
            return false;
        }
        let offer = SLOT.lock().unwrap().offer(session, status, message.clone());
        // Outside the lock: nothing below may run while `install` cannot take its answer.
        // 在锁外处理：下面的事不能在 `install` 收不到答复时做。
        match offer {
            Offer::Dropped => {
                hbb_common::log::info!("qrd_update: answer for another install dropped")
            }
            // Keep waiting; show that the device is asking (doc 87 L1).
            // 继续等；界面显示设备在等确认（文档 87 L1）。
            Offer::Confirming => super::set_phase("confirming", ""),
            Offer::Kept => ARRIVED.notify_all(),
            // b84 review M1: nobody waits any more (15 minutes passed, or the app was ended). A
            // failure (cancelled at the prompt, say) is recorded and reported now, not after a
            // day; a success replaces this process anyway.
            // b84 审查 M1：已经没人在等（过了 15 分钟，或应用被结束过）。失败（例如在确认框点了
            // 取消）现在就记下并上报，不等一天；成功时本进程反正会被替换。
            Offer::Late if status != 0 => {
                super::record_late_failure(session, format!("not installed ({status}): {message}"))
            }
            Offer::Late => {}
        }
        true
    }

    /// Once per process, after the settings are loaded: a failure the app kept for us (M1).
    /// Not while `PENDING_LOCK` is held (it takes it).
    /// 每个进程一次、设置加载之后：应用替我们留着的失败（M1）。持有 `PENDING_LOCK` 时不能调（它会取）。
    pub fn pick_up_late() {
        static DONE: AtomicBool = AtomicBool::new(false);
        if DONE.swap(true, Ordering::SeqCst) {
            return;
        }
        let late = scrap::android::qrd_take_late_update_answer().unwrap_or_default();
        if let Some((session, status, message)) = parse_late_answer(&late) {
            hbb_common::log::info!("qrd_update: installer answer kept by the app: {late}");
            super::record_late_failure(session, format!("not installed ({status}): {message}"));
        }
    }

    /// Review S1: the device left the channel of build `b`. An install of it still waiting for
    /// someone at the device is withdrawn: its record is closed first (so its answer, should one
    /// still come, finds nothing to close) and the app abandons the installer session.
    /// 审查 S1：设备离开了版本 `b` 的渠道。该版本还在等设备前的人确认的安装被撤掉：先结束记录（之后
    /// 即使有答复回来也无可结束），再由应用放弃安装会话。
    ///
    /// Review R4: an install of `b` still being waited for (the first 15 minutes) is ended at
    /// once too; that run then closes the record and reports, as a withdrawal, not a failure.
    /// 审查 R4：还在等答复的 `b` 的安装（头 15 分钟）也立即结束；由那次运行结束记录并上报，算撤回，不算失败。
    pub fn withdraw(b: i64) {
        let verdict = super::withdraw_install(b, &SLOT);
        let from = match verdict {
            // Audit F1: the wait or its registration belongs to this install. Leave the pending
            // record to the install thread, which reports the withdrawal once on `Withdrawn`.
            // 审计 F1：等待或登记属于本次安装。待定记录交由安装线程在 `Withdrawn` 时收尾并只上报一次。
            Some(WithdrawVerdict::Waiting | WithdrawVerdict::Early) => None,
            // Audit F1: already succeeded before `set_installing(None)`; keep its record.
            // 审计 F1：`set_installing(None)` 之前已成功；保留它的记录。
            Some(WithdrawVerdict::Done) => {
                hbb_common::log::info!("qrd_update: install of build {b} already succeeded; kept");
                return;
            }
            Some(WithdrawVerdict::None) | None => {
                let _g = super::pending_lock();
                let p = super::LocalConfig::get_option(super::OPT_PENDING);
                if !super::withdraws_install(&p, b, super::now()) {
                    return;
                }
                super::LocalConfig::set_option_fresh(super::OPT_PENDING.to_owned(), "".to_owned());
                Some(super::undecided_install(&p).map_or(0, |(_, f)| f))
            }
        };
        let ok = scrap::android::qrd_withdraw_update_install().unwrap_or(false);
        if matches!(verdict, Some(WithdrawVerdict::Waiting)) {
            ARRIVED.notify_all();
        }
        hbb_common::log::info!(
            "qrd_update: install of build {b} withdrawn, it left the channel (app: {ok})"
        );
        if let Some(from) = from {
            std::thread::spawn(move || super::report_blocking(from, b, "failed", super::WITHDRAWN));
        }
    }

    /// Shows the system's confirmation again (M2); false when there is none to show.
    /// 再弹一次系统的确认（M2）；没有可弹的返回 false。
    pub fn reshow_confirmation() -> bool {
        scrap::android::qrd_reshow_update_confirm().unwrap_or(false)
    }

    /// Starts the install of build `b` from `path` and waits for the answer. On success this
    /// process is ended by the system, usually before the answer comes.
    /// 开始安装并等待答复。成功时本进程会被系统结束，通常等不到答复。
    pub fn install(b: i64, path: &str, sha256: &str) -> Result<(), InstallError> {
        let r = wait_install(
            &SLOT,
            &ARRIVED,
            || {
                scrap::android::qrd_start_update_install(b, path, sha256)
                    .map_err(|e| format!("{e:?}"))
            },
            |id| super::pending_add_session(b, id),
            WAIT,
        );
        if matches!(r, Err(InstallError::Withdrawn)) {
            // Withdrawn while the app was still starting it: its session came after the first
            // abandon. 应用还在启动安装时就被撤回：它的会话是在第一次放弃之后才有的。
            let _ = scrap::android::qrd_withdraw_update_install();
        }
        r
    }
}

/// The installer session the app reports for a committed install ("ok:<id>"), else the reason
/// it gave. 应用报告的已提交安装的会话编号（"ok:<编号>"）；否则是它给的原因。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn started_session(answer: &str) -> Result<i32, String> {
    match answer.strip_prefix("ok:").map(str::parse::<i32>) {
        Some(Ok(id)) if id > 0 => Ok(id),
        Some(_) => Err(format!("the app gave no session: {answer}")),
        None if answer.is_empty() => Err("the app gave no answer".to_owned()),
        None => Err(answer.to_owned()),
    }
}

/// Whether an installer answer for `got` belongs to the install waiting on `current` (0 = its id
/// is not known yet, so it may be).
/// 对 `got` 的安装器答复是否属于正在等的那次（`current`；0 表示编号还不知道，所以可能是）。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn answer_is_ours(current: i32, got: i32) -> bool {
    got > 0 && (current == 0 || current == got)
}

/// The session, status and message of a failure the app kept ("session|status|message"); None
/// for anything else. 应用留着的失败（"会话|状态|消息"）中的会话、状态和消息；其他情况为 None。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn parse_late_answer(s: &str) -> Option<(i32, i32, String)> {
    let mut it = s.splitn(3, '|');
    let session = it.next()?.parse::<i32>().ok()?;
    let status = it.next()?.parse::<i32>().ok()?;
    let message = it.next().unwrap_or("").to_owned();
    (session > 0 && status != 0 && status != -1).then_some((session, status, message))
}

/// The install `OPT_PENDING` records as still open, as (to, from); None when there is none or
/// its outcome was reported. `OPT_PENDING` 记录的、结果未定的安装 (to, from)；没有或已报告时为 None。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn undecided_install(p: &str) -> Option<(i64, i64)> {
    let parts: Vec<&str> = p.split('|').collect();
    if parts.get(3) == Some(&"ok") {
        return None;
    }
    let to = parts.first()?.parse::<i64>().ok()?;
    let from = parts.get(1)?.parse::<i64>().ok()?;
    (to > 0).then_some((to, from))
}

/// Guards every read-then-write of `OPT_PENDING` (89f B6-1, H1, H4): the install writing its
/// record, the session id added to it, a late failure closing it, `after_start`, and the
/// "confirming" phase that must not hide a failure closed meanwhile. Not reentrant: nothing that
/// takes it (`record_late_failure`, `pick_up_late`) may run while it is held. Held only around
/// config reads and writes and `set_phase`: never across an `await` or a JNI call.
///
/// 守住对 `OPT_PENDING` 的每一次“先读后写”（89f B6-1、H1、H4）：安装写记录、把会话编号写进记录、
/// 晚到的失败结束记录、`after_start`，以及不能盖掉期间已结束的失败的“点按确认”阶段。不可重入：
/// 持有时不能调会取它的函数（`record_late_failure`、`pick_up_late`）。只包住读写配置和 `set_phase`，
/// 不跨 `await`，不调 JNI。
static PENDING_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn pending_lock() -> std::sync::MutexGuard<'static, ()> {
    PENDING_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The installer session a pending record (`to|from|ts|s<id>`) carries; None without one.
/// 待定记录（`to|from|ts|s<编号>`）里的安装会话编号；没有时为 None。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn pending_session(p: &str) -> Option<i32> {
    p.split('|')
        .nth(3)?
        .strip_prefix('s')?
        .parse::<i32>()
        .ok()
        .filter(|id| *id > 0)
}

/// The record with session `id` added, when `p` is still the open record of the install of `to`
/// and carries no session yet; None otherwise (another build, reported, or already has one).
/// 加上会话编号 `id` 后的记录；`p` 已不是 `to` 这次安装的未结束记录（build 不同、已报告、已有编号）
/// 时为 None。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn pending_with_session(p: &str, to: i64, id: i32) -> Option<String> {
    let parts: Vec<&str> = p.split('|').collect();
    (parts.len() == 3 && id > 0 && undecided_install(p).map(|(t, _)| t) == Some(to))
        .then(|| format!("{p}|s{id}"))
}

/// Whether a late failure of `session` ends record `p`: open, and for that very session. A record
/// without a session (written by b84, or the process ended before the id came) is left to the
/// 24-hour rule.
/// 会话 `session` 的晚到失败能否结束记录 `p`：未结束，并且是同一个编号。没有编号的记录（b84 写的，
/// 或编号到达前进程就被结束）仍按 24 小时规则判定。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn late_failure_closes(p: &str, session: i32) -> bool {
    undecided_install(p).is_some() && pending_session(p) == Some(session)
}

/// Whether record `p` is still the open record of the install of `to`, so the UI may say the
/// device waits for confirmation (89f B6-2).
/// 记录 `p` 是否仍是 `to` 这次安装的未结束记录，界面才能显示“点按确认”（89f B6-2）。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn pending_still_ours(p: &str, to: i64) -> bool {
    undecided_install(p).map(|(t, _)| t) == Some(to)
}

/// Whether a late failure may show itself in phase `phase` (89f H3): not while a newer run is
/// checking, downloading or waiting for the sessions to end.
/// 晚到的失败能否改写当前阶段 `phase`（89f H3）：新的一次正在检查、下载或等会话结束时不改。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn late_failure_sets_phase(phase: &str) -> bool {
    !matches!(phase, "checking" | "downloading" | "waiting")
}

/// Puts installer session `id` into the pending record of the install of `to`, before the wait
/// begins (89f G1), so a failure that comes after the wait can still be matched.
/// 在开始等待之前把安装会话编号 `id` 写进 `to` 这次安装的待定记录（89f G1），等待结束后才到的
/// 失败也能对上。
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn pending_add_session(to: i64, id: i32) {
    let _g = pending_lock();
    if let Some(n) = pending_with_session(&LocalConfig::get_option(OPT_PENDING), to, id) {
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), n);
    }
}

/// b84 review M1: an install nobody waits for any more has failed. Its pending record is closed,
/// the build is skipped by automatic runs for a day, and the server hears it now. Only when the
/// record carries this very `session` (89f B6-1): an earlier install's failure must not close a
/// newer one.
/// b84 审查 M1：一次已经没人在等的安装失败了。关掉待定记录，自动更新一天内跳过这个 build，并立即
/// 告诉服务端。只在记录带着同一个 `session` 时才这样做（89f B6-1）：之前那次的失败不能结束新的一次。
#[cfg(target_os = "android")]
fn record_late_failure(session: i32, err: String) {
    let (to, from) = {
        let _g = pending_lock();
        let p = LocalConfig::get_option(OPT_PENDING);
        if !late_failure_closes(&p, session) {
            log::info!(
                "qrd_update: late installer failure, no open install of session {session}: {err}"
            );
            return;
        }
        let Some((to, from)) = undecided_install(&p) else {
            return;
        };
        LocalConfig::set_option_fresh(OPT_PENDING.to_owned(), "".to_owned());
        LocalConfig::set_option_fresh(OPT_FAILED.to_owned(), format!("{to}|{}", now()));
        let phase = STATE.lock().phase;
        if late_failure_sets_phase(phase) {
            set_phase("failed", &err);
        }
        (to, from)
    };
    log::info!("qrd_update: update {from}->{to}: failed late: {err}");
    std::thread::spawn(move || report_blocking(from, to, "failed", &err));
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
pub(crate) fn designated_requirement(app: &str) -> Result<String, String> {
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

/// Whether there is room for an update: `packages` bytes in the update directory, the backup, the
/// unpacked package, which is taken for a quarter larger than what is installed, and its files in
/// place. Asked before anybody is disconnected.
///
/// 升级所需空间是否足够：下载的包、备份、解包目录（按比现在大四分之一估计）和新文件。在断开任何
/// 连接之前检查。
#[cfg(windows)]
fn windows_room(packages: u64) -> Result<(), crate::qrd_update_job::NoRoom> {
    use crate::qrd_update_job::{check_room, size_of, Backups};
    let (_, install, _, _) = crate::platform::get_install_info();
    let install = PathBuf::from(install);
    let dir = update_dir();
    let exe = format!("{}.exe", crate::get_app_name());
    let old = size_of(&install);
    let new = old / 4 * 5;
    let backup = if Backups::new(dir.clone()).may_copy(&exe) {
        old
    } else {
        0
    };
    let unpack = std::env::var_os("LOCALAPPDATA").map_or_else(program_data, PathBuf::from);
    let needs = [(dir, packages + backup), (unpack, new), (install, new)];
    check_room(&needs, crate::platform::windows::free_space)
}

/// The backup an update of `install` can go back to, made if need be (see `Backups`).
#[cfg(windows)]
pub fn choose_backup(install: &Path) -> ResultType<PathBuf> {
    use crate::platform::windows::qrd_secure_dir::secure_child_dir;
    use crate::qrd_update_job::{run_within, Backups};
    let dir = secure_update_dir()?;
    let exe = format!("{}.exe", crate::get_app_name());
    Backups::new(dir.clone()).choose(install, &exe, |to| {
        let name = to.file_name().map(|n| n.to_string_lossy().to_string());
        let to = secure_child_dir(&dir, &name.unwrap_or_default())?;
        let r = run_within(
            hidden("robocopy.exe")
                .arg(install)
                .arg(&to)
                .args(["/MIR", "/XJ", "/R:1", "/W:1"])
                .args(["/NFL", "/NDL", "/NJH", "/NJS"]),
            Duration::from_secs(300),
        );
        // From 8 on some files could not be copied; whether they matter is seen afterwards.
        if !matches!(r, Ok(0..=15)) {
            bail!("backup failed (robocopy {r:?})");
        }
        Ok(())
    })
}

/// The name of the watchdog's scheduled task. Not the one of builds up to 82: an updater they
/// start puts this one in its place, and for a moment both are there.
///
/// 看门狗计划任务的名字。与 b82 及以前的不同：由它们发起的升级会用新的替换旧的，中间有一刻两个
/// 都在。
#[cfg(any(windows, test))]
pub fn watchdog_task_name(app: &str) -> String {
    format!("{app}UpdateGuard")
}

#[cfg(any(windows, test))]
pub fn old_watchdog_task_name(app: &str) -> String {
    format!("{app}UpdateWatchdog")
}

/// The build that is being replaced, as the server which started this update has noted it; 0 when
/// there is no such note.
#[cfg(any(windows, test))]
fn from_build(pending: &str, to: i64) -> i64 {
    let mut n = pending.split('|').map(|x| x.parse::<i64>().unwrap_or(0));
    match (n.next(), n.next()) {
        (Some(t), Some(from)) if t == to => from,
        _ => 0,
    }
}

#[cfg(windows)]
pub fn updating_from() -> i64 {
    from_build(&LocalConfig::get_option(OPT_PENDING), build())
}

/// The watchdog of one install: waits for the health marker of `build`, or for word from the
/// updater (`qrd_update_job::Watch`), and copies `prev` back over `install` when the update did not
/// succeed. It leaves alone the one process the updater names: itself.
///
/// Only the program's own files are put back or removed (`Backups::put_back` is the same on the
/// updater's side); whatever else the user has there stays as it is.
///
/// It starts again with Windows, in case the computer was switched off meanwhile. Files that were
/// being copied then are restored at once, whatever the health marker says: the new program may
/// have started among old files; an update that had succeeded, or had not begun, is left
/// as it is; one that is long over (`watching` is gone) never touches anything again.
///
/// 一次安装的看门狗：等 `build` 的健康标记，或等升级程序的通知；升级没有成功就用 `prev` 恢复
/// `install`。恢复时不结束升级程序自己，它还要重新打开窗口。
///
/// 只恢复、只删除属于本程序的文件（升级程序一侧的 `Backups::put_back` 做法相同），用户放在那里的其他
/// 文件一律不动。
///
/// 为防途中关机，它还会随 Windows 再次启动：当时正在复制的，马上恢复，不看健康标记（新的主程序可能已经和旧文件
/// 混在一起启动过）；升级已经成功或还没开始的，
/// 保持原样；早已结束的（`watching` 已不在）什么都不再动。
#[cfg(any(windows, test))]
fn watchdog_script(
    app: &str,
    build: i64,
    dir: &Path,
    health: &Path,
    prev: &Path,
    install: &Path,
) -> String {
    let watch = crate::qrd_update_job::Watch::new(dir.to_owned());
    let kept = crate::qrd_update_job::Backups::new(dir.to_owned());
    let q = |p: &Path| ps_quote(&p.display().to_string());
    let exe = format!("{app}.exe");
    format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$health = '{health}'
$log = '{log}'
$outcome = '{outcome}'
$watching = '{watching}'
$restoring = '{restoring}'
$copying = '{copying}'
$ready = '{ready}'
$restored = '{restored}'
$half = '{half}'
$prev = '{prev}'.TrimEnd('\')
$install = '{install}'.TrimEnd('\')
function Say($text) {{ Add-Content $log "$(Get-Date -Format s) build {build} $text" }}
function Finish {{
  Remove-Item $watching -Force
  Remove-Item $restoring -Force
  Remove-Item $ready -Force
  Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false
  exit
}}
function Look($dir, $links) {{
  foreach ($e in @(Get-ChildItem -LiteralPath $dir -Force)) {{
    if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) {{ if ($links) {{ $e }} }}
    elseif ($e.PSIsContainer) {{ Look $e.FullName $links }}
    elseif (-not $links) {{ $e }}
  }}
}}
function Ours($dir) {{
  $list = @(Get-Content -LiteralPath '{files}' -Encoding UTF8)
  foreach ($e in @(Look $dir $false)) {{
    $rel = $e.FullName.Substring($dir.Length + 1).Replace('\', '/')
    if ($rel -match '^[^/]+\.(exe|dll)$' -or $rel -like 'data/*' -or $list -contains $rel) {{ $rel }}
  }}
}}
function Same($a, $b) {{
  $h = (Get-FileHash -LiteralPath $a).Hash
  $h -and $h -eq (Get-FileHash -LiteralPath $b).Hash
}}
function Whole {{
  $old = @(Ours $prev)
  foreach ($rel in $old) {{
    if (-not (Same "$prev/$rel" "$install/$rel")) {{ Say "not the same: $rel"; return $false }}
  }}
  foreach ($rel in @(Ours $install)) {{
    if ($old -notcontains $rel) {{ Say "not removed: $rel"; return $false }}
  }}
  return $old.Count -gt 0
}}
function Back {{
  $links = @(Look $install $true | ForEach-Object {{ $_.FullName.Substring($install.Length + 1).Replace('\', '/') + '/' }})
  foreach ($rel in @(Ours $prev)) {{
    $from = "$prev/$rel"
    $to = "$install/$rel"
    if (@($links | Where-Object {{ "$rel/".StartsWith($_, 'OrdinalIgnoreCase') }}).Count) {{ continue }}
    if (Same $from $to) {{ continue }}
    try {{
      [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to))
      if ([IO.File]::Exists($to)) {{ [IO.File]::SetAttributes($to, 'Normal') }}
      [IO.File]::Copy($from, $to, $true)
    }} catch {{ Say "not put back: $rel $_"; continue }}
    try {{
      $was = [IO.File]::GetAttributes($to)
      [IO.File]::SetAttributes($to, 'Normal')
      $f = [IO.File]::Open($to, 'Open', 'Write', 'ReadWrite')
      try {{ $f.Flush($true) }} finally {{ $f.Close() }}
      [IO.File]::SetAttributes($to, $was)
    }} catch {{ Say "not flushed: $rel $_" }}
  }}
  if (-not (Test-Path -LiteralPath '{prev_exe}' -PathType Leaf)) {{ return }}
  foreach ($rel in @(Ours $install)) {{
    if (-not (Test-Path -LiteralPath "$prev/$rel" -PathType Leaf)) {{ Remove-Item -LiteralPath "$install/$rel" -Force }}
  }}
}}
if (-not (Test-Path $watching)) {{ Finish }}
$again = Test-Path $ready
if (-not $again) {{
  $boot = (Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 20).LastBootUpTime
  $again = $boot -and ($boot -gt (Get-Item $PSCommandPath).LastWriteTime)
}}
$restore = $again -and ((Test-Path $restoring) -or (Test-Path $copying))
if ($again) {{
  Say 'watched again, after a restart of Windows or of this task'
  if (-not $restore -and -not (Test-Path $outcome)) {{
    $old = (Get-FileHash '{prev_exe}').Hash
    if ($old -and ($old -eq (Get-FileHash '{install_exe}').Hash)) {{ Set-Content $outcome 'unchanged 0' }}
  }}
}}
Set-Content $ready '1'
$ok = $false
$keep = 0
for ($i = 0; -not $restore -and $i -lt {loops}; $i++) {{
  (Get-Item $watching).LastWriteTime = Get-Date
  $seen = 0
  if (Test-Path $health) {{ $seen = "$(Get-Content $health -Raw)".Trim() -as [int64] }}
  if ($seen -ge {build} -and -not (Test-Path $copying)) {{ $ok = $true; break }}
  $told = ''
  if (Test-Path $outcome) {{ $told = "$(Get-Content $outcome -Raw)".Trim() }}
  if ($told -match '^unchanged') {{ Say 'not installed, nothing to restore'; Finish }}
  if ($told -match '^failed (\d+)') {{ $keep = $Matches[1]; break }}
  Start-Sleep -Seconds 5
}}
if ($ok) {{ Remove-Item $half -Force; Say 'healthy'; Finish }}
Set-Content $restoring '1'
Say 'not healthy, restoring previous files'
for ($i = 0; $i -lt 5; $i++) {{
  (Get-Item $watching).LastWriteTime = Get-Date
  sc.exe stop {app} | Out-Null
  Start-Sleep -Seconds 3
  taskkill /F /IM {exe} /FI "PID ne $keep" | Out-Null
  Back
  $whole = Whole
  if ($whole) {{ break }}
}}
Remove-Item $copying -Force
if ($whole) {{ Remove-Item $half -Force }} else {{ Set-Content $half '{mixed}' }}
sc.exe start {app} | Out-Null
if ($whole) {{ Say 'restored'; Set-Content $restored '1' }} else {{ Say 'NOT restored completely' }}
Finish
"#,
        health = q(health),
        log = q(&dir.join("watchdog.log")),
        outcome = q(&watch.outcome()),
        watching = q(&watch.watching()),
        restoring = q(&watch.restoring()),
        ready = q(&watch.ready()),
        restored = q(&watch.restored()),
        half = q(&kept.half()),
        files = q(&kept.files()),
        mixed = crate::qrd_update_job::MIXED,
        copying = q(&install.join(UPGRADING_FILE)),
        task = watchdog_task_name(app),
        loops = HEALTH_SECS / 5 + 24, // + 2 minutes for the installer itself
        prev = q(prev),
        install = q(install),
        prev_exe = q(&prev.join(&exe)),
        install_exe = q(&install.join(&exe)),
    )
}

/// A program without a console window: this runs as SYSTEM, and one on the user's desktop could be
/// closed, or used, by the user.
///
/// 不带控制台窗口的子进程。这里以 SYSTEM 运行，窗口若出现在用户桌面上，用户能关掉它，也可能借它
/// 提权。
#[cfg(windows)]
fn hidden(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(program);
    cmd.creation_flags(winapi::um::winbase::CREATE_NO_WINDOW);
    cmd
}

/// The command that registers the watchdog's task: once, soon, and whenever Windows starts, until
/// the task removes itself. The defaults would not start it on battery power, end it when the plug
/// is pulled, and forget it when the computer was off at that moment.
///
/// 注册看门狗任务的命令：马上运行一次，并在每次 Windows 启动时运行，直到任务自己删除。默认设置
/// 在用电池时不启动，拔掉电源会被停止，错过时间也不补。
#[cfg(any(windows, test))]
fn watchdog_registration(app: &str, script: &Path) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File \"{s}\"'; \
         $t = @((New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(30)), (New-ScheduledTaskTrigger -AtStartup)); \
         $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
         $o = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable \
         -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30); \
         Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Principal $p -Settings $o -Force | Out-Null",
        s = ps_quote(&script.display().to_string()),
        task = watchdog_task_name(app),
    )
}

/// Writes and registers the watchdog for an update to `build`. Its script is not kept in the
/// `run-` directory: those are cleared when a server starts, which may be before the watchdog does.
///
/// 写好并注册看门狗。脚本不放在 `run-` 目录里：服务端启动时会清理那些目录，而开机后看门狗可能还
/// 没有启动。
#[cfg(windows)]
fn start_watchdog(
    dir: &Path,
    build: i64,
    prev: &Path,
    install: &Path,
) -> Result<crate::qrd_update_job::Watch, String> {
    use crate::{platform::windows::qrd_secure_dir::secure_child_dir, qrd_update_job::run_within};
    let app = crate::get_app_name();
    let guard = secure_child_dir(dir, "guard").map_err(|e| e.to_string())?;
    let script = guard.join("watchdog.ps1");
    let text = watchdog_script(&app, build, dir, &health_marker(), prev, install);
    std::fs::write(&script, text).map_err(|e| e.to_string())?;
    let watch = crate::qrd_update_job::Watch::new(dir.to_owned());
    // One left by an updater that died would go on by its own time and keep this one from starting.
    end_watchdog_task();
    watch.arm().map_err(|e| format!("watchdog: {e}"))?;
    let reg = watchdog_registration(&app, &script);
    let r = run_within(
        hidden("powershell.exe").args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &reg,
        ]),
        Duration::from_secs(60),
    );
    if !matches!(r, Ok(0)) {
        log::error!("qrd_update: powershell: {r:?}");
        remove_watchdog(&watch);
        return Err("could not register the watchdog task".into());
    }
    Ok(watch)
}

/// Its script does nothing any more once the mark is gone, even if the task stays.
#[cfg(windows)]
fn remove_watchdog(watch: &crate::qrd_update_job::Watch) {
    use crate::qrd_update_job::run_within;
    watch.disarm();
    end_watchdog_task();
    let name = watchdog_task_name(&crate::get_app_name());
    let r = run_within(
        hidden("schtasks.exe").args(["/Delete", "/TN", &name, "/F"]),
        Duration::from_secs(10),
    );
    log::info!("qrd_update: watchdog task removed: {r:?}");
}

#[cfg(windows)]
fn end_watchdog_task() {
    let name = watchdog_task_name(&crate::get_app_name());
    let r = crate::qrd_update_job::run_within(
        hidden("schtasks.exe").args(["/End", "/TN", &name]),
        Duration::from_secs(10),
    );
    log::info!("qrd_update: earlier watchdog ended: {r:?}");
}

/// Takes away a watchdog of this build that an updater which died has left. False when it is still
/// needed, for the files in `install` are not all of one build.
#[cfg(windows)]
pub fn drop_own_watchdog(watch: &crate::qrd_update_job::Watch, install: &Path) -> bool {
    if watch.is_half_way(install) {
        return false;
    }
    if watch.watching().exists() {
        remove_watchdog(watch);
    }
    true
}

/// For an updater that a build up to 82 has started: a watchdog of this build, which runs already
/// when this returns `Ok`. `prev` must be the backup of `install` as it is now.
///
/// 供 b82 及以前发起的升级使用：换上本版本的看门狗，返回 `Ok` 时它已经在运行。`prev` 必须是
/// `install` 现状的备份。
#[cfg(windows)]
pub fn start_own_watchdog(
    prev: &Path,
    install: &Path,
) -> Result<crate::qrd_update_job::Watch, String> {
    use crate::qrd_update_job::run_within;
    let dir = secure_update_dir().map_err(|e| e.to_string())?;
    let watch = start_watchdog(&dir, build(), prev, install)?;
    let name = watchdog_task_name(&crate::get_app_name());
    // Not in half a minute, but now.
    let r = run_within(
        hidden("schtasks.exe").args(["/Run", "/TN", &name]),
        Duration::from_secs(10),
    );
    if !watch.wait_ready(Duration::from_secs(60)) {
        remove_watchdog(&watch);
        return Err(format!("it does not start: {r:?}"));
    }
    Ok(watch)
}

/// SYSTEM side on Windows: re-verifies manifest and file, then installs from a
/// fresh secured run directory with a watchdog that restores the previous
/// build unless the new one reports healthy in time.
///
/// SYSTEM 一侧（Windows）：重新验证清单和文件，在新建的加固目录里运行安装程序；另有看门狗任务，
/// 新 build 没有按时报告健康就恢复旧文件。
#[cfg(windows)]
fn install_windows(raw: &str, sig: &str, file: &Path) -> Result<(), InstallError> {
    use crate::qrd_update_job::{follow, installer_alive, NotInstalled};
    let (watch, app) = launch_windows(raw, sig, file).map_err(InstallError::Refused)?;
    // The installer ends this process when it gets to the files. What comes back from here is an
    // update that did not take place, and the window says so at once.
    let limit = Duration::from_secs(HEALTH_SECS as u64 + 180);
    match follow(&watch, limit, Duration::from_secs(5), || {
        installer_alive(&app)
    }) {
        NotInstalled::Unchanged(e) => Err(InstallError::Refused(
            watch.no_room().map_or_else(|| e.into(), |n| n.to_string()),
        )),
        NotInstalled::Unknown(e) => Err(InstallError::Unknown(e.into())),
    }
}

/// Backs up, registers the watchdog and starts the installer.
#[cfg(windows)]
fn launch_windows(
    raw: &str,
    sig: &str,
    file: &Path,
) -> Result<(crate::qrd_update_job::Watch, String), String> {
    let m = verify_release(raw.as_bytes(), sig, build()).map_err(|e| e.to_string())?;
    check_file(&m, file).map_err(|e| e.to_string())?;
    if !crate::platform::is_root() {
        return Err("the Windows update must run in the service's SYSTEM process".into());
    }
    use crate::platform::windows::qrd_secure_dir::{lock_for_execution, new_run_dir};
    windows_room(m.size as u64).map_err(|e| e.to_string())?;
    let (_, install_dir, _, _) = crate::platform::get_install_info();
    let dir = secure_update_dir().map_err(|e| e.to_string())?;
    // 1.8 (hardened update directory): run from a fresh directory holding only the installer (no DLL planting next to it), re-hashed while a read-only-share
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
    let backup = choose_backup(Path::new(&install_dir)).map_err(|e| e.to_string())?;
    // 2. Watchdog: a one-shot SYSTEM task that restores it unless the new
    //    build writes the health marker within HEALTH_SECS. The updater can tell it (`Watch`) that
    //    it need not wait: nothing was changed, or the old files are to come back now.
    let _ = std::fs::remove_file(health_marker());
    let app = crate::get_app_name();
    let watch = start_watchdog(&dir, m.build, &backup, Path::new(&install_dir))?;
    // 3. Upstream's `--update` (update_me): stops the service, copies itself over
    //    the installation, restarts the service.
    let session = crate::platform::get_current_process_session_id().unwrap_or(0);
    let cmd = format!("\"{}\" --update", installer.display());
    match crate::platform::launch_privileged_process(session, &cmd) {
        Ok(h) if !h.is_null() => {
            log::info!("qrd_update: launched {cmd}");
            // SAFETY: a process handle this function was given and uses nowhere else.
            unsafe { winapi::um::handleapi::CloseHandle(h) };
            Ok((watch, app))
        }
        Ok(_) | Err(_) => {
            remove_watchdog(&watch);
            Err("could not launch the installer".into())
        }
    }
}

// ------------------------------------------------------------------ GUI <-> server

/// The `--server` side of `Data::QrdUpdate(cmd)` from the main window.
pub fn ipc_command(cmd: &str) -> String {
    match cmd {
        "check" => {
            // Review R4: before anything else, and even while a run is busy.
            // 审查 R4：先于一切，运行占着时也做。
            if compiled_in() {
                leave_left_channel();
            }
            if compiled_in() && !BUSY.load(Ordering::SeqCst) {
                // Review S3: the answer already says "checking", so the UI can wait for its end.
                // 审查 S3：这次的应答就已是“检查中”，界面才能等它结束。
                set_phase("checking", "");
                std::thread::spawn(|| {
                    let _ = check_only();
                });
            }
        }
        "install" => {
            if compiled_in() {
                let phase = STATE.lock().phase;
                // The run itself looks for an installer left from an earlier one; this answer must
                // not wait for that.
                if !refuse_click(phase, &REFUSED, || false) {
                    spawn_run(Trigger::Manual);
                }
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

    /// Doc 87 (b84 review): a phone that controls another device is busy too, not only one that
    /// is controlled. 文档 87（b84 审查）：手机在控制别人时也算忙，不只是被控时。
    #[test]
    fn qrd_update_busy_either_way() {
        assert!(no_sessions(0, 0));
        assert!(!no_sessions(1, 0));
        assert!(!no_sessions(0, 1));
        assert!(!no_sessions(2, 3));
        for t in [Trigger::Push, Trigger::Auto] {
            assert_ne!(
                wait_verdict(t, no_sessions(0, 1), Duration::ZERO, true),
                WaitVerdict::Install
            );
        }
    }

    /// Doc 87 (b84 review): installer answers carry their session; another install's are not
    /// counted. 文档 87（b84 审查）：安装器答复带会话编号；别的那次的不算。
    #[test]
    fn qrd_update_android_answers_carry_their_session() {
        assert_eq!(started_session("ok:42"), Ok(42));
        assert!(started_session("ok:").is_err());
        assert!(started_session("ok:0").is_err());
        assert!(started_session("").is_err());
        assert_eq!(
            started_session("install_permission"),
            Err("install_permission".to_owned())
        );
        assert!(answer_is_ours(42, 42));
        assert!(!answer_is_ours(42, 41), "the earlier install's answer");
        assert!(answer_is_ours(0, 42), "came before the id did");
        assert!(!answer_is_ours(0, -1));
        assert!(!answer_is_ours(42, -1));
    }

    /// b84 review M1: a failure that came when nobody waited closes the open install.
    /// b84 审查 M1：没人在等时到来的失败，关掉未定的那次安装。
    #[test]
    fn qrd_update_android_late_failures() {
        assert_eq!(
            parse_late_answer("42|3|user cancelled"),
            Some((42, 3, "user cancelled".to_owned()))
        );
        assert_eq!(
            parse_late_answer("42|1|a|b"),
            Some((42, 1, "a|b".to_owned()))
        );
        assert_eq!(
            parse_late_answer("42|0|ok"),
            None,
            "a success is no failure"
        );
        assert_eq!(parse_late_answer("42|-1|"), None, "still asking");
        assert_eq!(parse_late_answer(""), None);
        assert_eq!(parse_late_answer("x|3|m"), None);
        assert_eq!(parse_late_answer("0|3|m"), None);
        assert_eq!(undecided_install("85|84|1700000000"), Some((85, 84)));
        assert_eq!(
            undecided_install("85|84|1700000000|ok"),
            None,
            "already reported"
        );
        assert_eq!(undecided_install(""), None);
        assert_eq!(undecided_install("0|84|1"), None);
    }

    /// 89f B6-1 (T1): a late failure ends only the open record of its own session; the session in
    /// the record changes nothing else that reads it.
    /// 89f B6-1（T1）：晚到的失败只结束带同一编号、未报告的记录；记录里的编号不影响其他读它的地方。
    #[test]
    fn qrd_update_android_late_failure_needs_its_session() {
        let open = "85|84|1700000000";
        let with = "85|84|1700000000|s42";
        assert_eq!(pending_session(with), Some(42));
        assert_eq!(pending_session(open), None);
        assert_eq!(pending_session("85|84|1700000000|ok"), None);
        assert_eq!(pending_session("85|84|1|s0"), None);
        assert_eq!(pending_with_session(open, 85, 42).as_deref(), Some(with));
        assert_eq!(pending_with_session(open, 86, 42), None, "another build");
        assert_eq!(pending_with_session(with, 85, 43), None, "has one already");
        assert_eq!(pending_with_session("85|84|1|ok", 85, 42), None, "reported");
        assert_eq!(pending_with_session("", 85, 42), None);
        assert!(late_failure_closes(with, 42));
        assert!(
            !late_failure_closes(open, 42),
            "a newer record without its id yet: an earlier install's failure"
        );
        assert!(!late_failure_closes(with, 41), "another session");
        assert!(!late_failure_closes("85|84|1|ok", 42));
        assert!(!late_failure_closes("", 42));
        // The session is no "ok": still open everywhere the record is read.
        // 编号不是 "ok"：各处读记录时仍算未报告。
        assert_eq!(undecided_install(with), Some((85, 84)));
        let now = 1_700_000_100;
        assert!(pending_undecided(with, 85, now));
        assert!(pending_still_ours(with, 85));
        assert!(pending_still_ours(open, 85));
        assert!(!pending_still_ours("", 85), "closed by a late failure");
        assert!(!pending_still_ours("85|84|1|ok", 85));
        assert!(!pending_still_ours(with, 86));
    }

    /// 89f T2: an install that cannot start ends the wait on every path.
    /// 89f T2：开始不了的安装，在每条路径上都结束等待。
    #[test]
    fn qrd_update_android_wait_ends_when_the_start_fails() {
        use std::sync::{Condvar, Mutex};
        for start in [
            Err("no app".to_owned()),
            Ok("install_permission".to_owned()),
        ] {
            let (slot, arrived) = (Mutex::new(Slot::new()), Condvar::new());
            let mut called = false;
            let r = wait_install(&slot, &arrived, || start, |_| called = true, Duration::ZERO);
            assert!(matches!(r, Err(InstallError::Refused(_))), "{r:?}");
            assert!(!called);
            let mut s = slot.lock().unwrap();
            assert!(!s.waiting, "the wait is over");
            assert_eq!(s.offer(42, 3, "late".to_owned()), Offer::Late);
        }
    }

    /// 89f T3: the answer came before the id did.
    /// 89f T3：答复比编号先到。
    #[test]
    fn qrd_update_android_wait_takes_an_early_answer() {
        use std::sync::{Condvar, Mutex};
        let (slot, arrived) = (Mutex::new(Slot::new()), Condvar::new());
        let r = wait_install(
            &slot,
            &arrived,
            || {
                assert_eq!(
                    slot.lock().unwrap().offer(42, 3, "no".to_owned()),
                    Offer::Kept
                );
                Ok("ok:42".to_owned())
            },
            |_| {},
            Duration::from_secs(5),
        );
        match r {
            Err(InstallError::Refused(e)) => assert_eq!(e, "not installed (3): no"),
            r => panic!("{r:?}"),
        }
        let r = wait_install(
            &slot,
            &arrived,
            || {
                slot.lock().unwrap().offer(42, 0, "".to_owned());
                Ok("ok:42".to_owned())
            },
            |_| {},
            Duration::from_secs(5),
        );
        assert!(r.is_ok(), "{r:?}");
    }

    /// 89f T4 (G1): after a timeout the id is in the record, so a failure that comes later closes
    /// it.
    /// 89f T4（G1）：超时后记录里已有编号，之后到的失败能结束它。
    #[test]
    fn qrd_update_android_wait_records_the_id_before_waiting() {
        use std::sync::{Condvar, Mutex};
        let (slot, arrived) = (Mutex::new(Slot::new()), Condvar::new());
        let mut record = "85|84|1700000000".to_owned();
        let r = wait_install(
            &slot,
            &arrived,
            || Ok("ok:42".to_owned()),
            |id| {
                if let Some(n) = pending_with_session(&record, 85, id) {
                    record = n;
                }
            },
            Duration::ZERO,
        );
        assert!(matches!(r, Err(InstallError::Unknown(_))), "{r:?}");
        assert_eq!(
            pending_session(&record),
            Some(42),
            "the id is in the record: {record:?}"
        );
        assert_eq!(
            slot.lock().unwrap().offer(42, 3, "cancelled".to_owned()),
            Offer::Late
        );
        assert!(late_failure_closes(&record, 42), "record {record:?}");
    }

    /// 89f T5, T6: an answer kept just before the deadline is handed over; other answers keep
    /// b84's rules.
    /// 89f T5、T6：到点前一刻存下的答复会交出；其他答复照 b84 的规则。
    #[test]
    fn qrd_update_android_slot_keeps_the_answer_at_the_deadline() {
        let mut s = Slot::new();
        s.begin();
        s.started(42);
        assert_eq!(s.offer(42, 3, "x".to_owned()), Offer::Kept);
        assert_eq!(s.finish(), Some((3, "x".to_owned())));
        // T6
        s.begin();
        assert_eq!(
            s.offer(41, 3, "a".to_owned()),
            Offer::Kept,
            "id not known yet"
        );
        assert_eq!(
            s.offer(42, 3, "b".to_owned()),
            Offer::Kept,
            "the later one replaces it"
        );
        s.started(42);
        assert_eq!(
            s.offer(41, 3, "c".to_owned()),
            Offer::Dropped,
            "an earlier install's"
        );
        assert_eq!(
            s.offer(42, PENDING_USER_ACTION, "".to_owned()),
            Offer::Confirming
        );
        assert_eq!(s.finish(), Some((3, "b".to_owned())));
        s.begin();
        s.offer(41, 3, "a".to_owned());
        s.started(42);
        assert_eq!(
            s.finish(),
            None,
            "only this install's answer is handed over"
        );
        assert_eq!(s.offer(7, 3, "".to_owned()), Offer::Late);
        assert_eq!(
            s.offer(7, PENDING_USER_ACTION, "".to_owned()),
            Offer::Confirming
        );
    }

    /// 89f T7'' (H3): a late failure leaves a newer run's phase alone.
    /// 89f T7″（H3）：晚到的失败不改正在进行的新一次的阶段。
    #[test]
    fn qrd_update_android_late_failure_spares_a_newer_run() {
        for p in ["checking", "downloading", "waiting"] {
            assert!(!late_failure_sets_phase(p), "{p}");
        }
        for p in ["installing", "confirming", "idle", "failed", "uptodate"] {
            assert!(late_failure_sets_phase(p), "{p}");
        }
    }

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

    #[test]
    fn qrd_update_click_during_an_install_is_answered() {
        let refused = AtomicBool::new(false);
        // Nothing there: the click starts an update.
        assert!(!refuse_click("idle", &refused, || false));
        assert!(!still_refused("idle", &refused, || panic!("not asked")));
        // Being installed, or an installer left from the last one.
        assert!(refuse_click("installing", &refused, || panic!("not asked")));
        assert!(still_refused("installing", &refused, || false));
        assert!(refuse_click("failed", &refused, || true));
        assert!(still_refused("failed", &refused, || true));
        // Over: it is not said again.
        assert!(!still_refused("idle", &refused, || false));
        assert!(!still_refused("installing", &refused, || true));
    }

    #[test]
    fn qrd_update_rolled_back_build_is_told_until_it_is_there() {
        assert_eq!(rolled_back_build("", 81), None);
        assert_eq!(rolled_back_build("82|1800000000", 81), Some(82));
        assert_eq!(rolled_back_build("82|1800000000", 82), None);
        assert_eq!(rolled_back_build("82|1800000000", 83), None);
        assert_eq!(rolled_back_build("x", 81), None);
    }

    #[test]
    fn qrd_update_watchdog_listens_to_the_updater() {
        let d = Path::new("/tmp/Joe's/u");
        let s = watchdog_script("QRDesk", 83, d, &d.join("health"), &d.join("prev"), d);
        // Said before the wait is over: nothing to restore, or restore now.
        let unchanged = s.find("-match '^unchanged'").unwrap();
        let failed = s.find(r"-match '^failed (\d+)'").unwrap();
        let wait = s.find("Start-Sleep -Seconds 5").unwrap();
        let restore = s.find("  Back\n").unwrap();
        assert!(unchanged < failed && failed < wait && wait < restore);
        // The updater waits as long as it sees that the files are being copied.
        assert!(s.find("Set-Content $restoring").unwrap() < restore);
        assert!(s.contains(r#"/FI "PID ne $keep""#));
        // The updater and the next update see that it is over in both cases.
        assert!(s.ends_with("\nFinish\n"));
        assert_eq!(s.matches("; Finish }").count(), 2);
        assert!(s.contains("Joe''s") && !s.contains("Joe's"));
        assert!(!s.contains("{{") && s.contains("$i -lt 84"));
        // Long over: not even a look at the files.
        let over = s
            .find("if (-not (Test-Path $watching)) { Finish }")
            .unwrap();
        assert!(over < s.find("$old = (Get-FileHash").unwrap());
        assert!(over < s.find("$whole = Whole").unwrap());
        // Half copied when Windows went down: the health marker is not even asked.
        let half = s.find("(Test-Path $copying)").unwrap();
        assert!(half < s.find("Test-Path $health").unwrap());
        assert!(s.contains("-not $restore -and $i -lt"));
        // It says "ready" when nothing is left that can hang, and "restored" before its mark goes.
        let ready = s.find("Set-Content $ready").unwrap();
        assert!(s.contains("-OperationTimeoutSec 20"));
        assert!(s.find("Get-CimInstance").unwrap() < ready);
        assert!(s.rfind("Get-FileHash").unwrap() < ready);
        assert!(ready < s.find("for ($i").unwrap());
        assert!(s.find("Set-Content $restored").unwrap() < s.rfind("\nFinish").unwrap());
        assert!(restore < s.find("Set-Content $restored").unwrap());
        // Whether the files are of one build is noted before the service looks.
        let noted = s.find("Set-Content $half 'mixed'").unwrap();
        assert!(restore < noted && noted < s.find("sc.exe start").unwrap());
        assert_eq!(s.matches("Remove-Item $half").count(), 2);
        // Every link is passed by, and what decides is what is in the files.
        assert!(s.contains("$whole = Whole"));
        // File by file: robocopy passes over what has the same size and time.
        // To the disk before the marks go.
        let copied = s.find("[IO.File]::Copy(").unwrap();
        assert!(copied < s.find("$f.Flush($true)").unwrap());
        assert!(!s.contains("robocopy") && s.contains("[IO.File]::Copy("));
        assert!(restore < s.find("Remove-Item $copying").unwrap());
        assert!(!s.contains("$code -lt"));
        // The old one may be there at the same time.
        assert_ne!(
            watchdog_task_name("QRDesk"),
            old_watchdog_task_name("QRDesk")
        );
        assert!(!s.contains(&old_watchdog_task_name("QRDesk")));
        let reg = watchdog_registration("QRDesk", &d.join("watchdog.ps1"));
        for part in [
            "-AllowStartIfOnBatteries",
            "-DontStopIfGoingOnBatteries",
            "-StartWhenAvailable",
            "-AtStartup",
            "-Settings $o",
            "Joe''s",
        ] {
            assert!(reg.contains(part), "{part}");
        }
        // PowerShell can read it.
        #[cfg(windows)]
        {
            let p = std::env::temp_dir().join(format!("qrd-watchdog-{}.ps1", std::process::id()));
            let ask = format!(
                "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile(\
                 '{}', [ref]$null, [ref]$e); exit $e.Count",
                ps_quote(&p.display().to_string())
            );
            for text in [&s, &reg] {
                std::fs::write(&p, text).unwrap();
                let r = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-Command", &ask])
                    .status()
                    .unwrap();
                assert!(r.success(), "{text}");
            }
            std::fs::remove_file(&p).unwrap();
        }
    }

    #[test]
    fn qrd_update_knows_the_build_it_replaces() {
        assert_eq!(from_build("83|81|1800000000", 83), 81);
        assert_eq!(from_build("82|81|1800000000", 83), 0);
        assert_eq!(from_build("", 83), 0);
    }

    /// Runs the script itself, for a program that does not exist, on files in the temporary
    /// directory. No task is registered.
    /// What the user has put there neither stops the way back nor is
    /// harmed, and a file that only looks right is replaced.
    #[cfg(windows)]
    #[test]
    fn qrd_update_watchdog_leaves_alone_what_is_not_ours() {
        use crate::qrd_update_job::{Backups, Outcome, Watch};
        use std::os::windows::fs::OpenOptionsExt;
        const APP: &str = "QrdNoSuchApp";
        // By the watchdog, and with the arguments the updater uses.
        for script in [true, false] {
            let d =
                std::env::temp_dir().join(format!("qrd-dog-links-{}-{script}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            let (prev, install, away) = (d.join("good"), d.join("app"), d.join("away"));
            for p in [&prev, &install, &away] {
                std::fs::create_dir_all(p.join("data")).unwrap();
            }
            let exe = format!("{APP}.exe");
            let same = [("data/app.so", "old!", "bad!"), ("a.dll", "old", "newer")];
            for (f, old, new) in same {
                std::fs::write(prev.join(f), old).unwrap();
                std::fs::write(install.join(f), new).unwrap();
            }
            // The same size and time, another content.
            let time = std::fs::metadata(prev.join("data/app.so"))
                .unwrap()
                .modified()
                .unwrap();
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(install.join("data/app.so"));
            f.unwrap().set_modified(time).unwrap();
            for p in [&prev, &install] {
                std::fs::write(p.join(&exe), "exe").unwrap();
            }
            std::fs::write(install.join("new.dll"), "new").unwrap();
            // A directory that a package has brought, and one of the user.
            for p in [
                prev.join("models"),
                install.join("models"),
                install.join("mine"),
            ] {
                std::fs::create_dir_all(p).unwrap();
            }
            std::fs::write(d.join("files"), "models/m.bin\nmodels/n.bin").unwrap();
            std::fs::write(prev.join("models/m.bin"), "m").unwrap();
            std::fs::write(install.join("models/n.bin"), "n").unwrap();
            std::fs::write(install.join("mine/only.txt"), "only").unwrap();
            std::fs::write(prev.join("notes.txt"), "notes").unwrap();
            std::fs::write(prev.join("removed.txt"), "removed").unwrap();
            std::fs::write(install.join("notes.txt"), "notes of today").unwrap();
            // Read-only files are replaced and removed, too.
            for f in ["a.dll", "new.dll"] {
                let mut p = std::fs::metadata(install.join(f)).unwrap().permissions();
                p.set_readonly(true);
                std::fs::set_permissions(install.join(f), p).unwrap();
            }
            // The user's: a junction, and a file that nobody else can open.
            std::fs::write(away.join("mine.txt"), "mine").unwrap();
            let st = hidden("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(install.join("link"))
                .arg(&away)
                .status();
            assert!(st.unwrap().success());
            std::fs::write(prev.join("busy.log"), "before").unwrap();
            let busy = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .share_mode(0)
                .open(install.join("busy.log"))
                .unwrap();
            let kept = Backups::new(d.clone());
            kept.begin().unwrap();
            if script {
                let w = Watch::new(d.clone());
                w.arm().unwrap();
                w.tell(Outcome::Failed);
                let text = watchdog_script(APP, 83, &d, &d.join("health"), &prev, &install);
                let p = d.join("watchdog.ps1");
                std::fs::write(&p, text).unwrap();
                let st = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                    .arg(&p)
                    .status();
                assert!(st.unwrap().success());
                let log = std::fs::read_to_string(d.join("watchdog.log")).unwrap_or_default();
                assert!(w.restored().exists() && !kept.half().exists(), "{log}");
            } else {
                let limits = (Duration::from_secs(60), Duration::from_millis(100));
                let copy = crate::qrd_update_job::replace_file;
                assert!(kept.put_back(&prev, &install, &exe, limits, copy));
            }
            kept.compare(&prev, &install, &exe).unwrap();
            assert!(!install.join("new.dll").exists() && !install.join("models/n.bin").exists());
            assert_eq!(std::fs::read(install.join("models/m.bin")).unwrap(), b"m");
            // Not in the backup, changed since, and gone since.
            let mine = |f: &str| std::fs::read_to_string(install.join(f)).ok();
            assert_eq!(mine("mine/only.txt").as_deref(), Some("only"));
            assert_eq!(mine("notes.txt").as_deref(), Some("notes of today"));
            assert_eq!(mine("removed.txt"), None);
            assert_eq!(std::fs::read(away.join("mine.txt")).unwrap(), b"mine");
            assert!(install.join("link").join("mine.txt").exists());
            drop(busy);
            std::fs::remove_dir(install.join("link")).unwrap();
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn qrd_update_watchdog_restores_only_what_was_begun() {
        use crate::qrd_update_job::{Outcome, Watch};
        const APP: &str = "QrdNoSuchApp";
        const FAILED: Option<Outcome> = Some(Outcome::Failed);
        const UNCHANGED: Option<Outcome> = Some(Outcome::Unchanged);
        // After a restart, half copied, being restored, told, health, new exe; restored?
        let table = [
            // Without a restart: what the updater says, or the health marker.
            (false, true, false, FAILED, "", true, true),
            (false, false, false, UNCHANGED, "", false, false),
            (false, false, false, None, "83", true, false),
            // Switched off while it was copied, or restored.
            (true, true, false, None, "", true, true),
            (true, true, false, None, "82", false, true),
            (true, true, false, None, "83", true, true),
            (true, false, true, None, "83", true, true),
            // The update had succeeded, a later one even, or had not begun.
            (true, false, false, None, "83", true, false),
            (true, false, false, None, "84", true, false),
            (true, false, false, None, "", false, false),
        ];
        for (n, (again, copying, restoring, told, health, new, want)) in
            table.into_iter().enumerate()
        {
            for over in [false, true] {
                let d = std::env::temp_dir().join(format!("qrd-dog-{}-{n}", std::process::id()));
                let _ = std::fs::remove_dir_all(&d);
                let (prev, install) = (d.join("prev"), d.join("it's"));
                for p in [&prev, &install] {
                    std::fs::create_dir_all(p).unwrap();
                    std::fs::write(p.join(format!("{APP}.exe")), b"old").unwrap();
                }
                std::fs::write(install.join("extra.dll"), b"new").unwrap();
                if new {
                    std::fs::write(install.join(format!("{APP}.exe")), b"new").unwrap();
                }
                if copying {
                    std::fs::write(install.join(UPGRADING_FILE), b"").unwrap();
                }
                let w = Watch::new(d.clone());
                w.arm().unwrap();
                let kept = crate::qrd_update_job::Backups::new(d.clone());
                kept.begin().unwrap();
                if restoring {
                    std::fs::write(w.restoring(), b"1").unwrap();
                }
                if let Some(o) = told {
                    w.tell(o);
                }
                if !health.is_empty() {
                    std::fs::write(d.join("health"), health).unwrap();
                }
                if over {
                    w.disarm();
                }
                let script = d.join("watchdog.ps1");
                let text = watchdog_script(APP, 83, &d, &d.join("health"), &prev, &install);
                std::fs::write(&script, text).unwrap();
                if again && n % 2 == 0 {
                    // The mark of the first run.
                    std::fs::write(w.ready(), b"1").unwrap();
                } else if again {
                    let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
                    let f = std::fs::OpenOptions::new().write(true).open(&script);
                    f.unwrap().set_modified(long_ago).unwrap();
                }
                let st = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                    .arg(&script)
                    .status()
                    .unwrap();
                assert!(st.success());
                let log = std::fs::read_to_string(d.join("watchdog.log")).unwrap_or_default();
                let restored = !install.join("extra.dll").exists();
                assert_eq!(restored, want && !over, "case {n}, over {over}: {log}");
                assert!(!w.watching().exists() && !w.restoring().exists());
                assert!(!w.ready().exists());
                assert_eq!(w.restored().exists(), want && !over);
                // Only a restored or a healthy one is over.
                let done = !over && (want || (told.is_none() && !health.is_empty()));
                assert_eq!(kept.half().exists(), !done, "case {n}, over {over}: {log}");
                std::fs::remove_dir_all(&d).unwrap();
            }
        }
    }

    /// An update that did not take effect was undone, except on Linux, where nothing is.
    #[test]
    fn qrd_update_linux_does_not_claim_a_rollback() {
        assert_eq!(not_there_state(true), "rolled_back");
        assert_eq!(not_there_state(false), "failed");
        assert_eq!(HAS_ROLLBACK, !cfg!(target_os = "linux"));
    }

    // Doc 29c C-8.
    #[test]
    fn pending_undecided_table() {
        let now = 1_800_000_000;
        let limit = PENDING_WINDOW;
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
        assert!(!InstallError::Unknown("x".into()).decided());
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

    /// 89f T8 (U2): the real errors of the checks fall in their kinds, and the kind never carries
    /// the raw text.
    /// 89f T8（U2）：各项检查的真实错误归到各自的类别，类别里不带原文。
    #[test]
    fn qrd_update_failure_kinds_use_the_real_errors() {
        let now = 1_800_000_000;
        let err = |r: ResultType<()>| r.unwrap_err().to_string();
        let channel = err(check_channel(&with_issued(90, "test", Some(now)), "stable"));
        assert_eq!(failure_kind(&channel), "channel", "{channel}");
        assert!(check_error_drops_offer(&channel));
        let m = parse_manifest(&manifest(90, 80, "macos-arm64")).unwrap();
        let old = err(check_rules(&m, "macos-arm64", 79));
        assert_eq!(failure_kind(&old), "too_old", "{old}");
        let expired = err(check_issued(
            &with_issued(90, "stable", Some(now - MANIFEST_MAX_AGE_SECS - 1)),
            now,
        ));
        assert_eq!(failure_kind(&expired), "expired", "{expired}");
        let clock = err(check_issued(
            &with_issued(90, "stable", Some(now + MANIFEST_MAX_AHEAD_SECS + 1)),
            now,
        ));
        assert_eq!(failure_kind(&clock), "clock", "{clock}");
        let late = |status: i32| format!("not installed ({status}): x");
        assert_eq!(failure_kind(&late(3)), "cancelled");
        assert_eq!(failure_kind(&late(6)), "storage");
        assert_eq!(failure_kind(&late(1)), "other");
        assert_eq!(
            failure_kind("install_permission: QRDesk may not install apps on this device yet"),
            "permission"
        );
        assert_eq!(
            failure_kind("update check answer not verified (status 502)"),
            "network"
        );
        let url = "download https://example.com/api/qrd/update/file/1 failed";
        assert_eq!(failure_kind(url), "other");
        assert!(!check_error_drops_offer(url));
        assert!(!check_error_drops_offer(&old));
    }

    // Review S4: what an ordinary failure is filed under.
    // 审查 S4：常见失败归到哪一类。
    #[test]
    fn qrd_update_failure_kinds_of_the_common_failures() {
        // No answer to "what do you offer" is the network; an answer without updates is not.
        assert_eq!(
            failure_kind("cannot reach the server to ask what it offers"),
            "network"
        );
        assert_eq!(failure_kind("server does not distribute updates"), "other");
        // An answer that came but was refused points elsewhere than the network.
        let unverified = |st: u16| format!("update check answer not verified (status {st})");
        assert_eq!(failure_kind(&unverified(403)), "other");
        assert_eq!(failure_kind(&unverified(401)), "other");
        assert_eq!(failure_kind(&unverified(503)), "network");
        // The disk filled up while downloading (the real error), or while the app wrote the
        // install session.
        let codes: &[i32] = if cfg!(windows) {
            &[112, 39]
        } else {
            &[hbb_common::libc::ENOSPC]
        };
        for code in codes {
            let full = std::io::Error::from_raw_os_error(*code).to_string();
            assert_eq!(
                failure_kind(&format!("download failed: {full}")),
                "storage",
                "{full}"
            );
        }
        assert_eq!(
            failure_kind(
                "cannot reach the app: install failed to start: IOException: write failed: ENOSPC"
            ),
            "storage"
        );
        // The installer's status decides, whatever its message says.
        assert_eq!(failure_kind("not installed (1): timed out"), "other");
        assert_eq!(failure_kind("not installed (3): timed out"), "cancelled");
    }

    // Review S2: a build refused for the channel is not checked again on every heartbeat, until the
    // channel option changes.
    // 审查 S2：因渠道被拒的版本不再每次心跳都查，直到渠道选项改变。
    #[test]
    fn qrd_update_heartbeat_does_not_check_a_refused_build_again() {
        let t = 1_800_000_000;
        assert!(hint_needs_check(&None, 85, "stable", t));
        let refused = Some((85, "stable".to_owned(), t));
        assert!(
            !hint_needs_check(&refused, 85, "stable", t + 15),
            "the same build, the same channel"
        );
        assert!(
            hint_needs_check(&refused, 86, "stable", t + 15),
            "a newer build"
        );
        assert!(
            hint_needs_check(&refused, 85, "test", t + 15),
            "the switch was turned on"
        );
    }

    // Review R3: the same build promoted to stable under its number is found within the hour.
    // 审查 R3：同一个号转为正式后，一小时内能发现。
    #[test]
    fn qrd_update_a_refused_build_is_asked_for_again_later() {
        let t = 1_800_000_000;
        let refused = Some((85, "stable".to_owned(), t));
        assert!(!hint_needs_check(
            &refused,
            85,
            "stable",
            t + CHANNEL_REFUSAL_HOLD - 1
        ));
        assert!(hint_needs_check(
            &refused,
            85,
            "stable",
            t + CHANNEL_REFUSAL_HOLD
        ));
        assert!(CHANNEL_REFUSAL_HOLD >= 600, "never every heartbeat");
    }

    // Audit A6 (doc 92): a busy-skipped check leaves the channel refusal record alone — it
    // asked nothing, and on the old code it read a state another check had written, recording
    // or clearing at random (93 N4). A check that ran decides from its own outcome: a channel
    // refusal is remembered, anything else forgets the record.
    // 审计 A6（文档 92）：因运行占着而跳过的检查不动渠道拒绝记录——它什么都没问；旧代码会去读
    // 别的检查写的状态，随机误记或误清（93 N4）。真跑了的检查按自己的结果决定：因渠道被拒就记下，
    // 否则清掉。
    #[test]
    fn qrd_update_a_busy_skipped_check_leaves_the_refusal_record_alone() {
        let t = now();
        let set = |v: Option<(i64, String, i64)>| {
            *CHANNEL_REFUSED.lock().unwrap_or_else(|e| e.into_inner()) = v
        };
        set(Some((85, "stable".to_owned(), t)));
        // A check skipped because a run was busy: the record stays as it was.
        // 因运行占着而跳过的检查：记录保持原样。
        note_channel_refusal(Checked::SkippedBusy, 86, "stable".to_owned());
        assert_eq!(
            channel_refused(),
            Some((85, "stable".to_owned(), t)),
            "a skipped check decides nothing"
        );
        // A check that ran and failed for the channel: recorded for its own build and pin.
        // 真跑了且因渠道被拒：按它自己的版本与渠道记下。
        note_channel_refusal(
            Checked::Ran(Some(
                "release is for the \"test\" channel; this device follows \"stable\"".to_owned(),
            )),
            86,
            "stable".to_owned(),
        );
        let (b, p, at) = channel_refused().unwrap();
        assert_eq!((b, p.as_str()), (86, "stable"), "its own build and pin");
        assert!(at >= t, "a fresh timestamp");
        // A check that ran and found an offer (or is up to date): the record is forgotten.
        // 真跑了且有提示（或已最新）：记录清掉。
        note_channel_refusal(Checked::Ran(None), 86, "stable".to_owned());
        assert_eq!(channel_refused(), None);
        // A check that ran and failed some other way: forgotten too.
        // 真跑了但因别的原因失败：同样清掉。
        set(Some((85, "stable".to_owned(), t)));
        note_channel_refusal(
            Checked::Ran(Some("error sending request".to_owned())),
            86,
            "stable".to_owned(),
        );
        assert_eq!(channel_refused(), None, "a network failure is no refusal");
        // Leave the shared record clean for the reader of the log.
        // 给读日志的人留一条干净的共享记录。
        set(None);
    }

    // A heartbeat's check does not wait for another one: with a slow server the threads piled up.
    // 心跳的检查不等别的检查：服务端慢时线程会越积越多。
    #[test]
    fn qrd_update_a_heartbeat_does_not_wait_for_another_check() {
        // While another check is under way. 另一次检查正在进行时。
        let other = CHECK_ONLY.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            heartbeat_check(90, "stable".to_owned());
            tx.send(()).ok();
        });
        let ended = rx.recv_timeout(Duration::from_secs(5));
        if ended.is_err() {
            // Do not let the thread go on to ask a server. 不让那个线程接着去问服务端。
            std::mem::forget(other);
        }
        assert!(ended.is_ok(), "the heartbeat's thread waits");
    }

    // `INSTALLING` is one for the process: the tests that set it take turns.
    // `INSTALLING` 全进程只有一个：会改它的测试轮流跑。
    static ONE_INSTALL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // The switch turned off while "installing" was being reported: there was no install yet to
    // withdraw, and the build of the channel left was installed all the same.
    // 上报“正在安装”期间关掉开关：那时还没有安装可撤，已离开的渠道的版本照样装上。
    #[test]
    fn qrd_update_the_channel_is_looked_at_again_once_the_install_is_registered() {
        let _one = ONE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        let m = with_issued(90, "test", Some(now()));
        let record = std::cell::RefCell::new(String::new());
        let register = |m: &Manifest, pin: &str| {
            register_install(
                m,
                84,
                || record.borrow().clone(),
                |v| *record.borrow_mut() = v,
                || {
                    // Only a check that comes after both cannot miss a change.
                    // 只有在两者之后再查，才不会漏掉改动。
                    assert_eq!(installing(), Some((m.build, m.channel.clone())));
                    assert!(record.borrow().starts_with("90|84|"));
                    pin.to_owned()
                },
            )
        };
        assert_eq!(register(&m, "stable"), Registered::Left);
        assert_eq!(installing(), None, "nothing stays registered");
        assert_eq!(*record.borrow(), "", "the record is closed");

        assert_eq!(register(&m, "test"), Registered::Go);
        assert_eq!(installing(), Some((90, "test".to_owned())));
        assert!(pending_still_ours(&record.borrow(), 90));
        set_installing(None);
        let stable = with_issued(90, "stable", Some(now()));
        assert_eq!(register(&stable, "stable"), Registered::Go);
        set_installing(None);
    }

    // "Also on the stable channel" may come when that install has ended, or a newer one runs.
    // “正式渠道也有”的答复到达时，那次安装可能已结束，或已在装更新的版本。
    #[test]
    fn qrd_update_only_the_same_install_becomes_stable() {
        let _one = ONE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        set_installing(Some((85, "test".to_owned())));
        install_is_stable(85);
        assert_eq!(installing(), Some((85, "stable".to_owned())));
        set_installing(Some((86, "test".to_owned())));
        install_is_stable(85);
        assert_eq!(installing(), Some((86, "test".to_owned())), "a newer one");
        set_installing(None);
        install_is_stable(85);
        assert_eq!(installing(), None, "an ended one stays ended");

        // Nor in between, when the install changes at that very moment.
        // 恰好在那一刻换了安装也不行。
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let h = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                install_is_stable(85);
            }
        });
        let mut wrong = 0;
        for _ in 0..20_000 {
            set_installing(Some((85, "test".to_owned())));
            set_installing(None);
            for _ in 0..20 {
                wrong += installing().is_some() as i32;
            }
        }
        stop.store(true, Ordering::SeqCst);
        h.join().unwrap();
        set_installing(None);
        assert_eq!(wrong, 0, "an ended install came back");
    }

    // Review R4: leaving the channel is decided on the device, with no check: while the install
    // waits for the confirmation, and offline.
    // 审查 R4：离开渠道在本机判断，不靠检查：等待确认时、断网时都一样。
    #[test]
    fn qrd_update_leaving_the_channel_needs_no_check() {
        assert!(left_channel("stable", "test"));
        assert!(left_channel("", "test"), "an unseen pin counts as stable");
        assert!(!left_channel("test", "test"));
        assert!(!left_channel("stable", "stable"));
        // Waiting for the confirmation: the run holds the install, the offer may be gone.
        assert_eq!(builds_left("stable", None, Some((90, "test"))), vec![90]);
        // Offline: only the offer shown.
        assert_eq!(builds_left("stable", Some((90, "test")), None), vec![90]);
        assert_eq!(
            builds_left("stable", Some((90, "test")), Some((90, "test"))),
            vec![90]
        );
        assert!(builds_left("test", Some((90, "test")), Some((90, "test"))).is_empty());
        assert!(builds_left("stable", Some((90, "stable")), None).is_empty());
    }

    // Review R4: a withdrawal ends the wait at once, also when it came while the app was still
    // starting the install, and is no failure.
    // 审查 R4：撤回立即结束等待，在应用还在启动安装时撤回也一样；不算失败。
    #[test]
    fn qrd_update_android_wait_ends_when_withdrawn() {
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Slot::new()));
        let arrived = std::sync::Arc::new(std::sync::Condvar::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let (s2, a2) = (slot.clone(), arrived.clone());
        // Audit A1: on Android every install is registered (`set_installing` → `mark_install`)
        // before its wait begins; mirror that here so `withdraw` can check the build.
        // 审计 A1：安卓上每次安装在等待开始前都先登记（`set_installing` → `mark_install`）；
        // 这里复现该顺序，使 `withdraw` 能核对版本号。
        slot.lock().unwrap().mark_install(85);
        let started = Instant::now();
        let h = std::thread::spawn(move || {
            wait_install(
                &s2,
                &a2,
                || Ok("ok:42".to_owned()),
                |_| tx.send(()).unwrap(),
                Duration::from_secs(5),
            )
        });
        rx.recv().unwrap();
        assert_eq!(
            slot.lock().unwrap().withdraw(85),
            WithdrawVerdict::Waiting,
            "an install waits"
        );
        arrived.notify_all();
        let r = h.join().unwrap();
        assert!(matches!(r, Err(InstallError::Withdrawn)), "{r:?}");
        assert!(!r.as_ref().unwrap_err().decided(), "no skip for a day");
        assert!(started.elapsed() < Duration::from_secs(3), "ended at once");
        assert_eq!(
            slot.lock().unwrap().withdraw(85),
            WithdrawVerdict::None,
            "nothing waits any more"
        );

        let slot = std::sync::Mutex::new(Slot::new());
        let arrived = std::sync::Condvar::new();
        // Audit A1: register the run before it begins, as Android does.
        // 审计 A1：与安卓一致，运行开始前先登记。
        slot.lock().unwrap().mark_install(85);
        let r = wait_install(
            &slot,
            &arrived,
            || {
                assert_eq!(slot.lock().unwrap().withdraw(85), WithdrawVerdict::Waiting);
                Ok("ok:43".to_owned())
            },
            |_| {},
            Duration::from_secs(5),
        );
        assert!(
            matches!(r, Err(InstallError::Withdrawn)),
            "withdrawn during the start: {r:?}"
        );
    }

    // Audit F1 (doc 90): withdrawal between `set_installing` and `Slot::begin()` must be kept
    // for that install, so the installer never starts and the running install reports once.
    // 审计 F1（文档 90）：`set_installing` 到 `Slot::begin()` 之间的撤回要留给这次安装，
    // 安装器不会启动，由这次运行只上报一次撤回。
    #[test]
    fn qrd_update_android_withdraw_between_set_installing_and_begin() {
        use std::sync::{Arc, Barrier, Condvar, Mutex};
        let _one = ONE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        let slot = Arc::new(Mutex::new(Slot::new()));
        let arrived = Arc::new(Condvar::new());
        let ready = Arc::new(Barrier::new(2));
        let go = Arc::new(Barrier::new(2));
        set_installing(Some((85, "test".to_owned())));
        // On non-Android builds `set_installing`'s slot registration is a no-op; mirror the
        // Android registration on the slot under test (doc 90 F1).
        // 非安卓构建里 `set_installing` 的槽位登记是空操作；这里在被测槽位上复现安卓的登记动作。
        slot.lock().unwrap().mark_install(85);
        let (s2, a2, r2, g2) = (slot.clone(), arrived.clone(), ready.clone(), go.clone());
        let h = std::thread::spawn(move || {
            r2.wait();
            g2.wait();
            wait_install(
                &s2,
                &a2,
                || panic!("install must not start after withdrawal"),
                |_| panic!("no session after withdrawal"),
                Duration::from_secs(5),
            )
        });
        ready.wait();
        assert_eq!(
            withdraw_install(86, &slot),
            None,
            "another build is unaffected"
        );
        let verdict = withdraw_install(85, &slot);
        go.wait();
        assert_eq!(verdict, Some(WithdrawVerdict::Early));
        let r = h.join().unwrap();
        assert!(matches!(r, Err(InstallError::Withdrawn)), "{r:?}");
        assert_eq!(
            withdraw_install(85, &slot),
            Some(WithdrawVerdict::None),
            "nothing left to settle a second time"
        );
        set_installing(None);
        assert_eq!(withdraw_install(85, &slot), None, "no install in flight");
        // A later install of the same build is not treated as withdrawn.
        let r = wait_install(
            &slot,
            &arrived,
            || Ok("ok:44".to_owned()),
            |_| {},
            Duration::ZERO,
        );
        assert!(
            matches!(r, Err(InstallError::Unknown(_))),
            "next install is clean: {r:?}"
        );
    }

    // Audit F1 (doc 90): a withdrawal in the window between `Slot::finish()` (success) and
    // `set_installing(None)` must not report a successful install as failed.
    // 审计 F1（文档 90）：`Slot::finish()`（成功）到 `set_installing(None)` 之间的撤回，
    // 不能把已成功的安装报成失败。
    #[test]
    fn qrd_update_android_withdraw_after_success_is_ignored() {
        use std::sync::{Condvar, Mutex};
        let slot = Mutex::new(Slot::new());
        let arrived = Condvar::new();
        // Audit A1: register the run before it begins, as Android does; the registration
        // outlives `finish()`, so the withdrawal below still finds the same build.
        // 审计 A1：与安卓一致，运行开始前先登记；登记跨 `finish()` 保留，
        // 所以下面的撤回仍能核对到同一个版本。
        slot.lock().unwrap().mark_install(85);
        let r = wait_install(
            &slot,
            &arrived,
            || {
                slot.lock().unwrap().offer(42, 0, "".to_owned());
                Ok("ok:42".to_owned())
            },
            |_| {},
            Duration::from_secs(5),
        );
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(slot.lock().unwrap().withdraw(85), WithdrawVerdict::Done);
        assert_eq!(
            slot.lock().unwrap().offer(42, 3, "late".to_owned()),
            Offer::Late
        );
    }

    // Audit A1 (doc 92): a withdrawal of build b that arrives after b's run ended and a newer
    // build c took the slot must be told apart from a withdrawal of c: it returns None and
    // leaves c's wait and record alone, so the caller settles b's pending record instead of
    // withdrawing c. On the old code the first part withdrew the waiting run of 86, and the
    // second part answered Done for 85 while 86 was the install that had succeeded.
    // 审计 A1（文档 92）：b 的运行结束、新版本 c 接管槽位后到达的 withdraw(b) 必须与对 c 的撤回区分开：
    // 返回 None 且不动 c 的等待与记录，由调用方去收尾 b 的待定记录，而不是撤掉 c。旧代码里第一段会
    // 撤掉正在等待的 86，第二段会在 86 成功时对 85 答复 Done。
    #[test]
    fn qrd_update_android_a_late_withdrawal_spares_the_newer_build() {
        use std::sync::mpsc;
        use std::sync::{Arc, Condvar, Mutex};
        let slot = Arc::new(Mutex::new(Slot::new()));
        let arrived = Arc::new(Condvar::new());
        // Build 85 ran and ended without an answer (its run reports and calls
        // set_installing(None) next); its withdrawal is still in flight when 86 begins.
        // 85 号版本的运行已无答复地结束（它随后上报并调 set_installing(None)）；它的撤回还在
        // 飞行中时 86 号版本开始了。
        slot.lock().unwrap().mark_install(85);
        {
            let mut s = slot.lock().unwrap();
            s.begin();
            s.finish();
        }
        // Build 86 registers and waits, as after set_installing(Some((86, ..))).
        // 86 号版本登记并开始等待，如同 set_installing(Some((86, ..))) 之后那样。
        slot.lock().unwrap().mark_install(86);
        let (tx, rx) = mpsc::channel();
        let (s2, a2) = (slot.clone(), arrived.clone());
        let h = std::thread::spawn(move || {
            wait_install(
                &s2,
                &a2,
                || Ok("ok:52".to_owned()),
                |id| tx.send(id).unwrap(),
                Duration::from_secs(10),
            )
        });
        rx.recv().unwrap();
        // The late withdrawal of the older build arrives while 86 waits: it must be None and
        // must not mark the waiting run withdrawn.
        // 旧版本的迟到撤回在 86 等待期间到达：必须是 None，且不得给等待中的运行置撤回标记。
        assert_eq!(
            slot.lock().unwrap().withdraw(85),
            WithdrawVerdict::None,
            "the slot serves another build now"
        );
        // 86's own wait is unharmed: its answer still completes it with success.
        // 86 自己的等待未被波及：它的答复仍使它以成功收尾。
        slot.lock().unwrap().offer(52, 0, String::new());
        arrived.notify_all();
        let r = h.join().unwrap();
        assert!(r.is_ok(), "the newer install was spared: {r:?}");
        // 86 succeeded; the same-build withdrawal in the window before set_installing(None)
        // still answers Done (F1), but the late withdrawal of 85 does not: 86's record is
        // not 85's to keep.
        // 86 成功了；set_installing(None) 之前的同版本撤回仍答复 Done（F1），但 85 的迟到撤回
        // 不能答复 Done：86 的记录不是它该保留的。
        assert_eq!(
            slot.lock().unwrap().withdraw(85),
            WithdrawVerdict::None,
            "the succeeded install is another build's"
        );
        assert_eq!(slot.lock().unwrap().withdraw(86), WithdrawVerdict::Done);
    }

    // Review S6: withdrawn while the app writes the package: the write fails, still a withdrawal.
    // 审查 S6：应用写安装包时被撤回：写入失败，仍算撤回。
    #[test]
    fn qrd_update_android_withdrawn_while_writing_is_no_failure() {
        let slot = std::sync::Mutex::new(Slot::new());
        let arrived = std::sync::Condvar::new();
        // Audit A1: register the run before it begins, as Android does.
        // 审计 A1：与安卓一致，运行开始前先登记。
        slot.lock().unwrap().mark_install(85);
        let r = wait_install(
            &slot,
            &arrived,
            || {
                assert_eq!(slot.lock().unwrap().withdraw(85), WithdrawVerdict::Waiting);
                Err("install failed to start: IOException: write failed".to_owned())
            },
            |_| {},
            Duration::from_secs(5),
        );
        assert!(matches!(r, Err(InstallError::Withdrawn)), "{r:?}");
        let r = wait_install(
            &slot,
            &arrived,
            || Err("x".to_owned()),
            |_| {},
            Duration::ZERO,
        );
        assert!(
            matches!(r, Err(InstallError::Refused(_))),
            "not withdrawn: {r:?}"
        );
    }

    // Review S7: an install of a build promoted to stable under its number is kept.
    // 审查 S7：同号转为正式的版本，其安装保留。
    #[test]
    fn qrd_update_a_promoted_build_is_not_withdrawn() {
        // The offer says test, the install runs from the stable manifest.
        assert!(builds_left("stable", Some((90, "test")), Some((90, "stable"))).is_empty());
        assert_eq!(
            builds_left("stable", Some((90, "test")), Some((90, "test"))),
            vec![90]
        );
        // No install running (the confirmation outlived the run): the server decides.
        let stable = |b| Ok(Some((b, "stable".to_owned())));
        assert!(keeps_install(90, &stable(90)));
        assert!(!keeps_install(90, &stable(91)), "another build on stable");
        assert!(!keeps_install(90, &Ok(Some((90, "test".to_owned())))));
        assert!(!keeps_install(90, &Ok(None)));
        assert!(
            !keeps_install(90, &Err("error sending request".to_owned())),
            "offline: withdrawn"
        );
    }

    // Review S10: the switch turned on again (or a stable install begun) while the server was
    // asked: nothing is withdrawn.
    // 审查 S10：问服务端期间开关又打开了（或开始了正式版的安装）：不撤。
    #[test]
    fn qrd_update_a_switch_turned_on_again_stops_the_withdrawal() {
        assert!(still_withdraws("stable", "test", None, 90), "still off");
        assert!(!still_withdraws("test", "test", None, 90), "on again");
        assert!(
            !still_withdraws("stable", "test", Some((90, "stable")), 90),
            "a new install of the stable manifest"
        );
        assert!(
            still_withdraws("stable", "test", Some((91, "stable")), 90),
            "another build"
        );
    }

    // Audit A5 (doc 92): a withdrawal arriving while the leaving worker is busy with the server
    // is kept for its next batch, not dropped; both builds are re-checked against the channel
    // option of the moment and withdrawn as due; `running` is not left stuck. The second
    // worker shows the re-check (S10): the switch turned on again while it waited keeps the
    // build. On the old code the second round was dropped when the worker was busy.
    // 审计 A5（文档 92）：离开处理 worker 忙着问服务端期间到达的撤回留给它的下一批，不丢弃；
    // 两个版本都按当时的渠道选项复核并照常撤掉；`running` 不卡死。第二个 worker 验证复核
    // （S10）：等待期间开关又打开则该版本保留。旧代码里 worker 忙时第二轮会被直接丢弃。
    #[test]
    fn qrd_update_a_withdrawal_arriving_while_the_worker_is_busy_is_kept() {
        use std::sync::mpsc;
        use std::sync::{Arc, Mutex};
        let _one = ONE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        type Answer = Result<Option<(i64, String)>, String>;
        const ASKED: Duration = Duration::from_secs(5);
        // A clean slate: no worker, nothing pending.
        // 干净起点：没有 worker，没有待处理。
        {
            let mut g = LEAVING.lock().unwrap();
            g.running = false;
            g.pending.clear();
        }
        let pin = Arc::new(Mutex::new("stable".to_owned()));
        let withdrawn = Arc::new(Mutex::new(Vec::<i64>::new()));
        // The first round is merged before the worker starts, so it cannot race past it.
        // 第一轮先并入再启动 worker，worker 不会赶在它前面。
        assert!(
            start_leaving([(905, "test".to_owned())]),
            "no worker ran: this one must start"
        );
        let (ask1, asked1) = mpsc::channel::<()>();
        let (rel1, release1) = mpsc::channel::<Answer>();
        let (w1, pin1) = (withdrawn.clone(), pin.clone());
        let worker1 = std::thread::spawn(move || {
            run_leaving(
                move || {
                    ask1.send(()).unwrap();
                    release1.recv().unwrap()
                },
                move |b| w1.lock().unwrap().push(b),
                move || pin1.lock().unwrap().clone(),
            )
        });
        asked1.recv_timeout(ASKED).unwrap();
        // The second round arrives while the worker is busy with the server: kept for the
        // next batch (audit A5), not dropped.
        // 第二轮在 worker 忙着问服务端时到达：留给下一批（审计 A5），不丢弃。
        assert!(
            !start_leaving([(906, "test".to_owned())]),
            "the busy worker keeps it"
        );
        rel1.send(Err("offline".to_owned())).unwrap();
        // The next batch asks the server again.
        // 下一批再问一次。
        asked1.recv_timeout(ASKED).unwrap();
        rel1.send(Err("offline".to_owned())).unwrap();
        worker1.join().unwrap();
        assert_eq!(*withdrawn.lock().unwrap(), vec![905, 906], "both handled");
        {
            let g = LEAVING.lock().unwrap();
            assert!(!g.running, "running is not stuck");
            assert!(g.pending.is_empty(), "nothing left pending");
        }

        // S10: the switch turned on again while the worker waited: the build is kept.
        // S10：worker 等待期间开关又打开了：该版本保留。
        assert!(start_leaving([(907, "test".to_owned())]));
        let (ask2, asked2) = mpsc::channel::<()>();
        let (rel2, release2) = mpsc::channel::<Answer>();
        let (w2, pin2) = (withdrawn.clone(), pin.clone());
        let worker2 = std::thread::spawn(move || {
            run_leaving(
                move || {
                    ask2.send(()).unwrap();
                    release2.recv().unwrap()
                },
                move |b| w2.lock().unwrap().push(b),
                move || pin2.lock().unwrap().clone(),
            )
        });
        asked2.recv_timeout(ASKED).unwrap();
        *pin.lock().unwrap() = "test".to_owned();
        rel2.send(Err("offline".to_owned())).unwrap();
        worker2.join().unwrap();
        assert_eq!(
            *withdrawn.lock().unwrap(),
            vec![905, 906],
            "the switch is on again: kept"
        );
        let g = LEAVING.lock().unwrap();
        assert!(!g.running && g.pending.is_empty());
    }

    // Review R5: a full disk on Windows, and the same numbers elsewhere.
    // 审查 R5：Windows 上磁盘已满；别的系统上同样的号。
    #[test]
    fn qrd_update_a_full_disk_on_windows() {
        let full = "There is not enough space on the disk. (os error 112)";
        assert_eq!(failure_kind_on(full, true), "storage");
        assert_eq!(failure_kind_on("disk full (os error 39)", true), "storage");
        assert_eq!(
            failure_kind_on("Host is down (os error 112)", false),
            "other"
        );
    }

    // Review S1: a build of a channel left while the package waited is not installed, and an
    // install of it still open is withdrawn.
    // 审查 S1：等待期间离开了渠道的版本不装；它还没定的安装要撤掉。
    #[test]
    fn qrd_update_left_channel_is_not_installed() {
        let now = 1_800_000_000;
        let test = with_issued(90, "test", Some(now));
        let e = still_on_channel(&test, "stable").unwrap_err().to_string();
        assert_eq!(failure_kind(&e), "channel", "{e}");
        assert!(
            still_on_channel(&test, "").is_err(),
            "an unseen pin counts as stable"
        );
        assert!(still_on_channel(&test, "test").is_ok());
        assert!(still_on_channel(&with_issued(90, "stable", Some(now)), "stable").is_ok());
        let open = format!("90|84|{}|s42", now - 600);
        assert!(withdraws_install(&open, 90, now));
        assert!(
            !withdraws_install(&open, 91, now),
            "another build's install"
        );
        assert!(
            !withdraws_install(&format!("90|84|{}|ok", now - 600), 90, now),
            "decided"
        );
        assert!(!withdraws_install("", 90, now));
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
