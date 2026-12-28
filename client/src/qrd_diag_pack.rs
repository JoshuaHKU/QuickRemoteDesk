//! The diagnostic package (doc 72 §4): a zip with the logs, the status and a few settings, without
//! what identifies people, devices or networks (`qrd_scrub`). The user chooses where it is saved;
//! nothing is sent.
//!
//! The log of the service belongs to root or SYSTEM. That process reads and scrubs it itself and
//! hands over the result ([`send_logs`]). It is asked for a number of days and told which names
//! to replace, never for a path: it reads only regular files that are its own, with the names our
//! logger gives them, out of its own log folder, and follows no link. So the channel cannot be
//! used to read anything else.
//!
//! Everything is checked once more after it was scrubbed. A log entry that still trips a rule is
//! taken out, and so is a file of our own that does; the list says so. One of them never keeps the
//! rest from being saved.
//!
//! 诊断包（文档 72 §4）：日志、状态和少量设置打成 zip，去掉能认出人、设备和网络的内容
//! （`qrd_scrub`）。只保存到用户选的位置，不发送任何内容。
//!
//! 服务的日志属于 root 或 SYSTEM，由那个进程自己读、自己脱敏，再交出结果（[`send_logs`]）。请求里
//! 只有天数和要替换的名称，没有路径：它只读自己日志目录里、按日志库命名的、属于自己的普通文件，不跟
//! 随任何链接，所以这个通道不能用来读别的东西。
//!
//! 所有内容脱敏后再检查一遍。仍命中规则的日志条目会去掉，我们自己生成的文件若命中则整个不放，都写进清
//! 单；不会因为一处而整个包都存不了。

use crate::{
    ipc::{ConnectionTmpl, Data, QrdDiagLogsRequest, Secret},
    qrd_scrub::{entry_time, Class, Known, Scrubber},
};
use hbb_common::{
    bail, chrono,
    config::{self, Config, LocalConfig, PeerConfig},
    log,
    rand::{self, Rng},
    regex::Regex,
    serde_json::{self, json, Value},
    tokio, ResultType,
};
use serde_derive::Serialize;
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};

const DAYS: std::ops::RangeInclusive<u8> = 1..=7;
/// Of one log file, the end of it.
const FILE_MAX: u64 = 8 << 20;
/// All logs together before compression.
const RAW_MAX: usize = 100 << 20;
const ZIP_MAX: usize = 20 << 20;
/// What the service hands over, and how long it works on it.
const SERVICE_MAX: usize = 50 << 20;
const SERVICE_TIME: Duration = Duration::from_secs(60);
/// The logs of this process.
const OWN_TIME: Duration = Duration::from_secs(60);
/// While it works on a file, the service says every now and then that it is still there.
const ALIVE: Duration = Duration::from_secs(1);
/// So long without a word, and it is gone.
const ANSWER_MS: u64 = 15_000;
/// How long another request of this device is waited for.
const BUSY_TIME: Duration = Duration::from_secs(40);
const PART: usize = 256 * 1024;
const MESSAGE_MAX: usize = 4 << 20;
/// The names to replace, as sent to the service: any user of the computer can ask, and each name
/// takes about a hundred times its length in memory. This process checks the answer once more
/// with all of its names.
///
/// 交给服务的名单上限：本机任何用户都能请求，而每个名称占用的内存约为其长度的一百倍。服务交回的内容，
/// 本进程会用完整名单再处理一遍。
const KNOWN_MAX: usize = 256 << 10;
const ITEMS_MAX: usize = 2_000;
/// In this process.
const OWN_KNOWN_MAX: usize = 512 << 10;
const OWN_ITEMS_MAX: usize = 5_000;
const FILES_MAX: usize = 400;

/// Folders of our logs: the first argument of the process without `--` (`init_log`). Others are
/// not read, so that a folder's name cannot carry anything into the package.
///
/// 我们的日志目录：进程的第一个参数去掉 `--`（见 `init_log`）。别的目录不读，免得目录名把内容带进包
/// 里。
const FOLDERS: &[&str] = &[
    "after-install",
    "check-hwcodec-config",
    "cm",
    "cm-no-ui",
    "flutter_ffi",
    "install-service",
    "mcp",
    "portable-service",
    "server",
    "service",
    "silent-install",
    "terminal-helper",
    "tray",
    "uninstall-service",
    "update",
    "vdisplay",
    "whiteboard",
];
/// Logs that lie directly in the log folder.
const TOP: &str = "app";

/// Settings that are shown as they are; `is_plain` still decides on the value.
const SETTINGS: &[&str] = &[
    "access-mode",
    "allow-always-software-render",
    "allow-auto-disconnect",
    "allow-linux-headless",
    "allow-only-conn-window-open",
    "allow-remote-config-modification",
    "allow-remove-wallpaper",
    "allow-websocket",
    "approve-mode",
    "auto-disconnect-timeout",
    "av1-test",
    "direct-access-port",
    "direct-server",
    "disable-udp",
    "enable-abr",
    "enable-audio",
    "enable-block-input",
    "enable-camera",
    "enable-clipboard",
    "enable-directx-capture",
    "enable-file-transfer",
    "enable-hwcodec",
    "enable-ipv6-punch",
    "enable-keyboard",
    "enable-lan-discovery",
    "enable-privacy-mode",
    "enable-remote-restart",
    "enable-terminal",
    "enable-tunnel",
    "enable-udp-punch",
    "keep-awake-during-incoming-sessions",
    "qrd-broker",
    "qrd-path-prefer",
    "qrd-stay-awake",
    "qrd-still",
    "qrd-update-auto",
    "qrd-update-channel",
    "qrd-update-check",
    "stop-service",
    "verification-method",
];
const LOCAL_SETTINGS: &[&str] = &[
    "allow-d3d-render",
    "disable-udp",
    "enable-ipv6-punch",
    "enable-udp-punch",
    "lang",
    "qrd-pause-hidden",
    "theme",
    "use-texture-render",
];
/// Settings whose value is nobody's business: only whether there is one.
const SET_OR_NOT: &[&str] = &[
    "api-server",
    "custom-rendezvous-server",
    "ice-servers",
    "id-whitelist",
    "key",
    "proxy-url",
    "relay-server",
    "whitelist",
];

/// A log as it goes into the package.
#[derive(Debug, Clone, PartialEq)]
struct Log {
    /// `<folder>/<start>.log`
    name: String,
    text: String,
}

/// Why something is not in the package; `name` is one of our own names or empty.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct Missing {
    name: String,
    why: String,
}

#[derive(Clone, Copy)]
struct Limits {
    bytes: usize,
    time: Duration,
    threads: usize,
}

/// Bytes of the logs, for the window.
#[derive(Default)]
struct Progress {
    done: AtomicUsize,
    total: AtomicUsize,
}

const LEFT_OUT: &str = "entries that may still contain something private were left out";

/// Threads for this process: the window stays usable, and there is no gain beyond a few.
fn own_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).clamp(1, 4))
}

// ---------------------------------------------------------------------------------- reading

/// The folder and file of a log by our own names, from the name on the disk.
fn log_name(folder: &str, file: &str) -> Option<String> {
    static NAME: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    // flexi_logger: `<program>_rCURRENT.log`, `<program>_r2026-12-23_10-11-12.log`, and
    // `.restart-0001` when two start in the same second.
    let re = NAME.get_or_init(|| {
        Regex::new(
            r"^[A-Za-z0-9._ -]{1,64}_r(CURRENT|\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d)(?:\.restart-(\d{1,6}))?\.log$",
        )
        .expect("valid")
    });
    let c = re.captures(file)?;
    let mut name = format!("{folder}/{}", c[1].to_lowercase());
    if let Some(n) = c.get(2) {
        name.push('-');
        name.push_str(n.as_str());
    }
    Some(name + ".log")
}

/// Whether a name from the other process is one of ours; it becomes a path in the zip.
fn is_log_name(name: &str) -> bool {
    static NAME: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = NAME.get_or_init(|| {
        Regex::new(
            r"^([a-z_-]{1,32})/(current|\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d)(-\d{1,8}){0,2}\.log$",
        )
        .expect("valid")
    });
    re.captures(name)
        .is_some_and(|c| &c[1] == TOP || FOLDERS.contains(&&c[1]))
}

/// Opens a file only if it is a regular one of our own, reached without a link. The check is
/// made on the open file, so it cannot be exchanged in between.
///
/// 只打开属于自己的普通文件，不经过链接。核对的是已打开的文件，所以中途不能被掉包。
#[cfg(unix)]
fn open_own(path: &Path) -> std::io::Result<File> {
    use hbb_common::libc;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        // NONBLOCK: opening a pipe would wait for its other end.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let m = f.metadata()?;
    // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
    let me = unsafe { libc::geteuid() };
    if !m.is_file() || m.uid() != me || m.nlink() != 1 {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(f)
}

#[cfg(windows)]
fn open_own(path: &Path) -> std::io::Result<File> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use winapi::um::{
        fileapi::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
        winbase::FILE_FLAG_OPEN_REPARSE_POINT,
        winnt::FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let m = f.metadata()?;
    // SAFETY: plain integers only, for which all zeros is a valid value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is that of `f`, which is open, and `info` outlives the call.
    let known = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } != 0;
    if !m.is_file()
        || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !known
        || info.nNumberOfLinks != 1
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(f)
}

/// Whether a folder is read, from its owner and permissions. Root is the stricter: nobody else may
/// be able to put a file there.
///
/// 按属主和权限决定是否读一个目录。root 更严格：别人不能往里放文件。
#[cfg(unix)]
fn may_read(owner: u32, mode: u32, me: u32) -> bool {
    owner == me && (me != 0 || mode & 0o022 == 0)
}

/// A real folder, and not one where others could put something. None: there is nothing.
fn is_own_dir(path: &Path) -> Option<bool> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(false),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        let me = unsafe { hbb_common::libc::geteuid() };
        Some(m.is_dir() && may_read(m.uid(), m.mode(), me))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let link = m.file_attributes() & winapi::um::winnt::FILE_ATTRIBUTE_REPARSE_POINT != 0;
        Some(m.is_dir() && !link)
    }
}

const NO_FOLDER: &str = "there is no log folder";
const NOT_READ: &str = "not read: the owner or the permissions of the folder are not right";
const NO_LOGS: &str = "no logs of these days";

/// The logs of the last `days` below `root`, the newest first: name, path, size. And the folders
/// without any, by our own names for them (`server/`); the whole of it has no name.
///
/// `root` 下最近 `days` 天的日志，最新的在前：名称、路径、大小；以及没有得到日志的目录，只用我们自己的
/// 固定名称（`server/`），整个日志目录没有名称。
fn list(root: &Path, days: u8) -> (Vec<(String, PathBuf, u64)>, Vec<Missing>) {
    let days = days.clamp(*DAYS.start(), *DAYS.end()) as u64;
    let oldest = SystemTime::now()
        .checked_sub(Duration::from_secs(days * 86400))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut miss = |name: String, why: &str| {
        missing.push(Missing {
            name,
            why: why.to_owned(),
        })
    };
    if let Some(why) = match is_own_dir(root) {
        None => Some(NO_FOLDER),
        Some(false) => Some(NOT_READ),
        Some(true) => None,
    } {
        miss(String::new(), why);
        return (Vec::new(), missing);
    }
    let folders = FOLDERS.iter().map(|f| (*f, root.join(f)));
    for (folder, dir) in std::iter::once((TOP, root.to_owned())).chain(folders) {
        // Not every program has run here, so a folder that is not there says nothing.
        let Some(own) = is_own_dir(&dir) else {
            continue;
        };
        let entries = std::fs::read_dir(&dir).ok().filter(|_| own);
        let Some(entries) = entries else {
            miss(format!("{folder}/"), NOT_READ);
            continue;
        };
        let before = found.len();
        for e in entries.flatten() {
            let name = e.file_name();
            let Some(name) = name.to_str().and_then(|n| log_name(folder, n)) else {
                continue;
            };
            let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            let changed = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if m.is_file() && m.len() > 0 && changed >= oldest {
                found.push((changed, name, e.path(), m.len()));
            }
        }
        // Usually there are none directly in the log folder.
        if found.len() == before && folder != TOP {
            miss(format!("{folder}/"), NO_LOGS);
        }
    }
    if found.is_empty() {
        miss(String::new(), NO_LOGS);
    }
    found.sort_by(|a, b| b.cmp(a));
    // Two programs may have the same start time.
    let mut seen = HashSet::new();
    let files = found
        .into_iter()
        .take(FILES_MAX)
        .map(|(_, name, path, len)| {
            let mut unique = name.clone();
            let mut n = 2;
            while !seen.insert(unique.clone()) {
                unique = name.replace(".log", &format!("-{n}.log"));
                n += 1;
            }
            (unique, path, len)
        })
        .collect();
    (files, missing)
}

/// The end of a log, from the start of an entry on.
fn read_tail(f: &mut File, max: u64) -> std::io::Result<String> {
    let len = f.metadata()?.len();
    let cut = len > max;
    if cut {
        f.seek(SeekFrom::Start(len - max))?;
    }
    let mut bytes = Vec::with_capacity(len.min(max) as usize);
    f.take(max).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !cut {
        return Ok(text);
    }
    // What the first entry began with is missing, and with it perhaps the word that tells what
    // follows is secret. An entry begins with `[2026-`.
    let start = text.find("\n[20").map_or(text.len(), |i| i + 1);
    Ok(format!("[the beginning was left out]\n{}", &text[start..]))
}

/// Reads and scrubs the logs below `root`, the newest first, and hands them to `out` until that
/// says no. The rest is told as missing. `cancelled` and the time limit also count in the middle
/// of a file.
///
/// 读取 `root` 下的日志并脱敏，从最新的开始交给 `out`，直到它拒收。其余的列为缺少。单个文件处理到一半
/// 时也会查询 `cancelled` 和时限。
fn collect(
    root: &Path,
    days: u8,
    scrubber: &Scrubber,
    limits: Limits,
    progress: &Progress,
    cancelled: &(dyn Fn() -> bool + Sync),
    mut out: impl FnMut(Log) -> bool,
) -> Vec<Missing> {
    let begun = Instant::now();
    let mut total = 0;
    let (files, mut missing) = list(root, days);
    let all = files.iter().map(|f| f.2.min(FILE_MAX) as usize).sum();
    progress.total.fetch_add(all, Ordering::Relaxed);
    let late = || begun.elapsed() >= limits.time;
    let go = |bytes| {
        progress.done.fetch_add(bytes, Ordering::Relaxed);
        !late() && !cancelled()
    };
    for (name, path, size) in files {
        let mut miss = |why: &str| {
            missing.push(Missing {
                name: name.clone(),
                why: why.to_owned(),
            })
        };
        if total + size.min(FILE_MAX) as usize > limits.bytes {
            miss("size limit");
            continue;
        }
        if late() {
            miss("time limit");
            continue;
        }
        let text = match open_own(&path).and_then(|mut f| read_tail(&mut f, FILE_MAX)) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                miss("no permission, or not a plain file");
                continue;
            }
            Err(_) => {
                miss("cannot be read");
                continue;
            }
        };
        let Some(done) = scrubber.scrub_checked(&text, limits.threads, &go) else {
            if cancelled() {
                break;
            }
            miss("time limit");
            continue;
        };
        if done.left_out > 0 {
            miss(LEFT_OUT);
        }
        total += done.text.len();
        if !out(Log {
            name,
            text: done.text,
        }) {
            break;
        }
    }
    missing
}

// ------------------------------------------------------------------------------ known values

/// The most important first: this device and its user, the servers, then the lists.
fn known_items() -> Vec<(Class, String)> {
    let mut items: Vec<(Class, String)> = Vec::new();
    let mut add = |c: Class, v: &str| {
        let v = v.trim();
        if !v.is_empty() {
            items.push((c, v.to_owned()));
        }
    };
    add(Class::Name, &hbb_common::whoami::username());
    add(Class::Name, &hbb_common::whoami::realname());
    add(Class::Name, &hbb_common::whoami::devicename());
    let host = hbb_common::whoami::fallible::hostname().unwrap_or_default();
    add(Class::Name, &host);
    add(Class::Name, host.split('.').next().unwrap_or_default());
    // Everybody with a home folder here, not only who is signed in.
    let homes = if cfg!(target_os = "macos") {
        "/Users"
    } else if cfg!(windows) {
        "C:\\Users"
    } else {
        "/home"
    };
    for e in std::fs::read_dir(homes).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !["Shared", "Public", "Default", "Default User", "All Users"].contains(&name.as_str())
            && !name.starts_with('.')
            && e.path().is_dir()
        {
            add(Class::Name, &name);
        }
    }
    let servers = Config::get_rendezvous_servers().into_iter().chain(
        [
            "custom-rendezvous-server",
            "relay-server",
            "api-server",
            "rendezvous-servers",
        ]
        .map(Config::get_option),
    );
    for s in servers.flat_map(|s| s.split(',').map(str::to_owned).collect::<Vec<_>>()) {
        add(Class::Host, host_of(&s));
    }
    for k in [
        "preset-device-name",
        "preset-device-username",
        "preset-user-name",
        "preset-address-book-name",
        "preset-address-book-alias",
        "preset-note",
        "display-name",
        "proxy-username",
    ] {
        add(Class::Name, &Config::get_option(k));
        add(Class::Name, &LocalConfig::get_option(k));
    }
    if let Ok(v) = serde_json::from_str::<Value>(&LocalConfig::get_option("user_info")) {
        for k in ["name", "display_name", "email", "note"] {
            add(Class::Name, v[k].as_str().unwrap_or_default());
        }
    }
    for (id, _, p) in PeerConfig::peers(None) {
        add(Class::Dev, &id);
        add(Class::Name, &p.info.username);
        add(Class::Name, &p.info.hostname);
        if let Some(alias) = p.options.get("alias") {
            add(Class::Name, alias);
        }
    }
    for p in config::LanPeers::load().peers {
        add(Class::Dev, &p.id);
        add(Class::Name, &p.username);
        add(Class::Name, &p.hostname);
    }
    // Whatever else these lists come to hold: every value under a name that means a device or a
    // person.
    for v in [
        serde_json::to_value(config::Ab::load()),
        serde_json::to_value(config::Group::load()),
    ]
    .into_iter()
    .flatten()
    {
        named_values(&v, &mut add);
    }
    items
}

/// Without doubles, and not more than so many names and bytes. Also how many were left out.
fn limited(
    items: Vec<(Class, String)>,
    count: usize,
    bytes: usize,
) -> (Vec<(Class, String)>, usize) {
    let mut seen = HashSet::new();
    let (mut size, mut left_out) = (0, 0);
    let mut out = Vec::new();
    for item in items {
        if !seen.insert(item.clone()) {
            continue;
        }
        // As it is sent, with the comma.
        let more = serde_json::to_string(&item).map_or(usize::MAX, |t| t.len() + 1);
        if out.len() >= count || more > bytes - size {
            left_out += 1;
            continue;
        }
        size += more;
        out.push(item);
    }
    (out, left_out)
}

fn named_values(v: &Value, add: &mut impl FnMut(Class, &str)) {
    match v {
        Value::Array(a) => a.iter().for_each(|v| named_values(v, add)),
        Value::Object(o) => {
            for (k, v) in o {
                match (k.as_str(), v.as_str()) {
                    ("id", Some(s)) => add(Class::Dev, s),
                    (
                        "name" | "username" | "hostname" | "alias" | "display_name" | "login_name"
                        | "device_name" | "device_group_name" | "note" | "email" | "user"
                        | "user_name",
                        Some(s),
                    ) => add(Class::Name, s),
                    ("tags", _) => {
                        for t in v.as_array().into_iter().flatten() {
                            add(Class::Name, t.as_str().unwrap_or_default());
                        }
                    }
                    _ => named_values(v, add),
                }
            }
        }
        _ => {}
    }
}

/// The host of `https://host:port/x`, `host:port`, `[v6]:port`.
fn host_of(s: &str) -> &str {
    let s = s.trim();
    let s = s.split_once("://").map_or(s, |(_, s)| s);
    let s = s.split('/').next().unwrap_or(s);
    if let Some(v6) = s.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6);
    }
    match s.split_once(':') {
        Some((host, port)) if !port.contains(':') => host,
        _ => s,
    }
}

/// Also how many names were too many.
fn known() -> (Known, usize) {
    let mut items = Vec::new();
    // The ID and the servers in use are only certain in the process that registered.
    let id = crate::ipc::get_id();
    if !id.is_empty() {
        items.push((Class::Dev, id));
    }
    let options = crate::ipc::get_options();
    for k in ["custom-rendezvous-server", "relay-server", "api-server"] {
        for s in options.get(k).into_iter().flat_map(|v| v.split(',')) {
            if !s.trim().is_empty() {
                items.push((Class::Host, host_of(s).to_owned()));
            }
        }
    }
    items.extend(known_items());
    let (items, left_out) = limited(items, OWN_ITEMS_MAX, OWN_KNOWN_MAX);
    let salt = rand::thread_rng().gen();
    (Known { salt, items }, left_out)
}

// ------------------------------------------------------------------- the service's side

/// One at a time, and after each a pause as long as it took: whoever keeps asking gets the service
/// to use half of one processor at most.
///
/// 一次只处理一个请求，之后停歇同样长的时间：有人不停请求时，服务最多占用半个处理器。
static REST: Mutex<Work> = Mutex::new(Work::Free(None));

enum Work {
    /// Until then it rests.
    Free(Option<Instant>),
    Busy,
}

struct Busy(Instant);

impl Busy {
    fn take() -> Option<Self> {
        let mut work = REST.lock().unwrap();
        let now = Instant::now();
        match *work {
            Work::Free(until) if until.map_or(true, |u| u <= now) => {
                *work = Work::Busy;
                Some(Busy(now))
            }
            _ => None,
        }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let now = Instant::now();
        *REST.lock().unwrap() = Work::Free(now.checked_add(now - self.0));
    }
}

/// Reads the request. Fails on anything out of the ordinary.
fn parse_known(known: &Secret) -> ResultType<Known> {
    if known.0.len() > KNOWN_MAX {
        bail!("too long");
    }
    // The text of the error would quote the input.
    let Ok(known) = serde_json::from_str::<Known>(&known.0) else {
        bail!("not understood");
    };
    if known.items.len() > ITEMS_MAX {
        bail!("too many names");
    }
    Ok(known)
}

/// Answers `Data::QrdDiagLogs` in the process that owns the service's logs. The caller has been
/// checked when it connected.
///
/// 在拥有服务日志的进程里应答 `Data::QrdDiagLogs`。对方在连接时已经核对过。
pub async fn send_logs<T>(days: u8, known: Secret, stream: &mut ConnectionTmpl<T>)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let part = |name: &str, text: String, done: bool, error: &str| Data::QrdDiagLogsPart {
        name: name.to_owned(),
        text,
        done,
        error: error.to_owned(),
    };
    let request = match (Busy::take(), parse_known(&known)) {
        (Some(busy), Ok(known)) => Ok((busy, known)),
        (None, _) => Err("busy"),
        (_, Err(e)) => {
            log::warn!("diagnostic logs: the request was refused: {e}");
            Err("refused")
        }
    };
    drop(known);
    let (busy, mut known) = match request {
        Ok(r) => r,
        Err(e) => {
            stream.send(&part("", String::new(), true, e)).await.ok();
            return;
        }
    };
    log::info!("diagnostic logs: asked for {days} day(s)");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Log, Missing>>(1);
    // Set when this function ends, so also when the caller has hung up.
    let gone = Arc::new(AtomicBool::new(false));
    struct Gone(Arc<AtomicBool>);
    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let _gone = Gone(gone.clone());
    tokio::task::spawn_blocking(move || {
        let _busy = busy;
        // What this process knows may be more than what the caller does.
        known.items.extend(known_items());
        let Ok(scrubber) = Scrubber::new(&known) else {
            let failed = Missing {
                name: String::new(),
                why: "the rules cannot be built".to_owned(),
            };
            tx.blocking_send(Err(failed)).ok();
            return;
        };
        let limits = Limits {
            bytes: SERVICE_MAX,
            time: SERVICE_TIME,
            threads: 1,
        };
        let send = |log| tx.blocking_send(Ok(log)).is_ok();
        let cancelled = || gone.load(Ordering::SeqCst);
        let root = Config::log_path();
        let none = Progress::default();
        for m in collect(&root, days, &scrubber, limits, &none, &cancelled, send) {
            if tx.blocking_send(Err(m)).is_err() {
                return;
            }
        }
    });
    let mut parts: Vec<Data> = Vec::new();
    loop {
        let next = match tokio::time::timeout(ALIVE, rx.recv()).await {
            Ok(Some(next)) => Some(next),
            Ok(None) => break,
            Err(_) => None,
        };
        match next {
            // Nothing in it: "still at work". It also shows whether the caller is there.
            None => parts.push(part("", String::new(), false, "")),
            Some(Ok(log)) => {
                let mut rest = log.text.as_str();
                while !rest.is_empty() {
                    let (now, later) = rest.split_at(floor_char(rest, PART));
                    parts.push(part(&log.name, now.to_owned(), false, ""));
                    rest = later;
                }
            }
            Some(Err(m)) => parts.push(part(&m.name, String::new(), false, &m.why)),
        }
        for p in parts.drain(..) {
            // A caller that does not read must not hold this for ever.
            let sent = tokio::time::timeout(Duration::from_secs(10), stream.send(&p)).await;
            if !matches!(sent, Ok(Ok(()))) {
                return;
            }
        }
    }
    stream.send(&part("", String::new(), true, "")).await.ok();
}

fn floor_char(s: &str, max: usize) -> usize {
    if s.len() <= max {
        return s.len();
    }
    (0..=max)
        .rev()
        .find(|i| s.is_char_boundary(*i))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------- the asking side

/// Puts the parts of the answer together; refuses names that are not ours and too much text.
#[derive(Default)]
struct Answer {
    logs: Vec<Log>,
    missing: Vec<Missing>,
    bytes: usize,
}

impl Answer {
    /// True when the answer is complete.
    fn add(&mut self, name: String, text: String, done: bool, error: String) -> bool {
        // Only our own short words get into the list.
        let plain = |s: &str| {
            s.len() <= 80
                && s.bytes()
                    .all(|b| b.is_ascii_alphabetic() || b == b' ' || b == b',' || b == b':')
        };
        // A file, or a whole folder: `server/`.
        let folder = name.strip_suffix('/');
        let folder = folder.is_some_and(|f| f == TOP || FOLDERS.contains(&f));
        let ours = is_log_name(&name);
        if !error.is_empty() {
            self.missing.push(Missing {
                name: if ours || folder {
                    format!("system-{name}")
                } else {
                    "logs of the service".to_owned()
                },
                why: if plain(&error) {
                    error
                } else {
                    "unknown".to_owned()
                },
            });
        } else if ours && !text.is_empty() {
            self.bytes += text.len();
            if self.bytes > SERVICE_MAX + FILE_MAX as usize {
                return true;
            }
            match self.logs.last_mut().filter(|l| l.name == name) {
                Some(l) => l.text.push_str(&text),
                None => self.logs.push(Log { name, text }),
            }
        }
        done
    }
}

/// The logs of the service. Waits a while if it is still busy with another request.
fn fetch_logs(days: u8, known: &Known, cancelled: &dyn Fn() -> bool) -> Answer {
    let begun = Instant::now();
    loop {
        let answer = ask_for_logs(days, known, cancelled);
        let busy = answer.missing.iter().any(|m| m.why == "busy");
        if !busy || cancelled() || begun.elapsed() > BUSY_TIME {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[tokio::main(flavor = "current_thread")]
async fn ask_for_logs(days: u8, known: &Known, cancelled: &dyn Fn() -> bool) -> Answer {
    let mut answer = Answer::default();
    let miss = |answer: &mut Answer, why: &str| {
        answer.missing.push(Missing {
            name: "logs of the service".to_owned(),
            why: why.to_owned(),
        });
    };
    // Without a service `--server` writes the same logs as this process.
    #[cfg(windows)]
    if !crate::platform::is_installed() {
        return answer;
    }
    #[cfg(windows)]
    let conn = crate::ipc::connect(1000, "").await;
    #[cfg(not(windows))]
    let conn = crate::ipc::connect_service(1000).await;
    let Ok(mut conn) = conn else {
        miss(&mut answer, "the service is not running, or refused");
        return answer;
    };
    conn.qrd_limit_frames(MESSAGE_MAX);
    let known = Known {
        salt: known.salt,
        items: limited(known.items.clone(), ITEMS_MAX, KNOWN_MAX - 1024).0,
    };
    let request = Data::QrdDiagLogs(QrdDiagLogsRequest {
        days,
        known: Secret(serde_json::to_string(&known).unwrap_or_default()),
    });
    if conn.send_secret(&request).await.is_err() {
        miss(&mut answer, "the service did not take the request");
        return answer;
    }
    let until = Instant::now() + SERVICE_TIME + Duration::from_millis(ANSWER_MS);
    let mut heard = Instant::now();
    let mut any = false;
    while Instant::now() < until && heard.elapsed().as_millis() < ANSWER_MS as u128 {
        if cancelled() {
            return answer;
        }
        // In short steps, so that a cancelled one ends soon.
        let Some(next) = conn.next_timeout2(300).await else {
            continue;
        };
        heard = Instant::now();
        match next {
            Ok(Some(Data::QrdDiagLogsPart {
                name,
                text,
                done,
                error,
            })) => {
                any = true;
                if answer.add(name, text, done, error) {
                    return answer;
                }
            }
            Ok(Some(_)) => {}
            // An older service does not know the question and hangs up.
            Ok(None) if !any => {
                miss(&mut answer, "the service is an older version, or refused");
                return answer;
            }
            _ => break,
        }
    }
    miss(&mut answer, "the answer is not complete");
    answer
}

// ------------------------------------------------------------------------- the package

struct Pack {
    zip: Vec<u8>,
    manifest: String,
    files: usize,
    missing: usize,
}

/// A file of our own, before it is scrubbed.
enum Text {
    Plain(String),
    /// Scrubbed value by value, so that it can still be read by a program.
    Json(Value),
}

fn status_text() -> Value {
    let (status, code) = crate::qrd_status::local();
    let mut v = serde_json::to_value(&status).unwrap_or_default();
    v["exit_code"] = json!(code);
    v
}

/// Y, N, a small number, or one short word: what a switch or a list can be set to.
fn is_plain(v: &str) -> bool {
    v.len() <= 24
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-' || b == b'_' || b == b'Y' || b == b'N')
        || v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit())
}

fn settings_text(get: impl Fn(&str) -> String, local: impl Fn(&str) -> String) -> String {
    let show = |v: String| match v.as_str() {
        "" => "(default)".to_owned(),
        v if is_plain(v) => v.to_owned(),
        _ => "(set)".to_owned(),
    };
    let mut out = Vec::new();
    for k in SETTINGS {
        out.push(format!("{k} = {}", show(get(k))));
    }
    for k in LOCAL_SETTINGS {
        out.push(format!("window: {k} = {}", show(local(k))));
    }
    for k in SET_OR_NOT {
        let set = !get(k).is_empty();
        out.push(format!("{k} is {}", if set { "set" } else { "not set" }));
    }
    out.join("\n") + "\n"
}

/// Null: no connection from this device since the program was started.
fn last_connection_text() -> Value {
    let update: Value =
        serde_json::from_str(&crate::qrd_update::gui_command("state")).unwrap_or_default();
    let keep: serde_json::Map<_, _> = [
        "enabled",
        "reason",
        "check",
        "auto",
        "build",
        "installed",
        "service",
        "phase",
        "error",
    ]
    .iter()
    .map(|k| (k.to_string(), update[*k].clone()))
    .collect();
    json!({
        "latest_connection_from_this_device": crate::qrd_diag::last_connection(),
        "update": keep,
    })
}

/// Makes the package in memory. The error is a text for the window.
///
/// 在内存里做好整个包。错误是给界面看的文字。
fn prepare(
    days: u8,
    progress: &Progress,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<Pack, String> {
    let days = days.clamp(*DAYS.start(), *DAYS.end());
    let (known, too_many) = known();
    let scrubber = Scrubber::new(&known).map_err(|e| e.to_string())?;
    let options = crate::ipc::get_options();
    let option = |k: &str| options.get(k).cloned().unwrap_or_default();
    let texts = vec![
        ("status.json", Text::Json(status_text())),
        (
            "settings.txt",
            Text::Plain(settings_text(option, LocalConfig::get_option)),
        ),
        ("last-connection.json", Text::Json(last_connection_text())),
    ];
    let mut logs = Vec::new();
    let mut missing = Vec::new();
    if too_many > 0 {
        missing.push(Missing {
            name: "names to replace".to_owned(),
            why: format!("the lists of this device are too long, {too_many} were not used"),
        });
    }
    let limits = Limits {
        bytes: RAW_MAX - SERVICE_MAX,
        time: OWN_TIME,
        threads: own_threads(),
    };
    let root = Config::log_path();
    let own = collect(&root, days, &scrubber, limits, progress, cancelled, |log| {
        logs.push(log);
        !cancelled()
    });
    missing.extend(own.into_iter().map(|mut m| {
        if m.name.is_empty() {
            m.name = "logs of this program".to_owned();
        }
        m
    }));
    if !cancelled() {
        // How long the service takes cannot be told.
        progress.total.store(0, Ordering::Relaxed);
        let answer = fetch_logs(days, &known, cancelled);
        missing.extend(answer.missing);
        let begun = Instant::now();
        let go = |_| begun.elapsed() < OWN_TIME && !cancelled();
        // Scrubbed over there already, but this is what the package answers for, and here all
        // names are known.
        for l in answer.logs {
            let name = format!("system-{}", l.name);
            let done = scrubber.scrub_checked(&l.text, limits.threads, &go);
            let why = match &done {
                None => Some("time limit"),
                Some(d) => (d.left_out > 0).then_some(LEFT_OUT),
            };
            if let Some(why) = why {
                missing.push(Missing {
                    name: name.clone(),
                    why: why.to_owned(),
                });
            }
            logs.extend(done.map(|d| Log { name, text: d.text }));
        }
    }
    if cancelled() {
        return Err("cancelled".to_owned());
    }
    build(days, &scrubber, texts, logs, missing, ZIP_MAX)
}

/// Scrubs our own texts, checks them, and packs everything; drops the oldest logs until it fits.
///
/// 给我们自己的文字脱敏并检查，然后打包；放不下时从最旧的日志开始去掉。
fn build(
    days: u8,
    scrubber: &Scrubber,
    texts: Vec<(&str, Text)>,
    mut logs: Vec<Log>,
    mut missing: Vec<Missing>,
    max: usize,
) -> Result<Pack, String> {
    let mut files = Vec::new();
    for (name, text) in texts {
        let text = match text {
            Text::Json(v) => {
                serde_json::to_string_pretty(&scrubber.scrub_json(&v)).unwrap_or_default() + "\n"
            }
            Text::Plain(t) => {
                let t = scrubber.scrub(&t);
                if let Some(rule) = scrubber.leak(&t) {
                    missing.push(Missing {
                        name: name.to_owned(),
                        why: format!("may still contain: {rule}"),
                    });
                    continue;
                }
                t
            }
        };
        files.push((name.to_owned(), text));
    }
    // By start time, the ones still being written first.
    let start = |l: &Log| {
        let file = l.name.rsplit('/').next().unwrap_or_default().to_owned();
        (file.starts_with("current"), file)
    };
    logs.sort_by_key(|l| std::cmp::Reverse(start(l)));
    loop {
        // Made of our own words and checked names; still, a line that trips a rule goes.
        let manifest: String = manifest(days, scrubber, &files, &logs, &missing)
            .split_inclusive('\n')
            .map(|line| match scrubber.leak(line) {
                None => line,
                Some(_) => "  [a line was left out]\n",
            })
            .collect();
        let zip = zip(&manifest, &files, &logs).map_err(|e| e.to_string())?;
        if zip.len() <= max || logs.is_empty() {
            return Ok(Pack {
                zip,
                manifest,
                files: files.len() + logs.len() + 1,
                missing: missing.len(),
            });
        }
        // A quarter of the text at a time, at least one file.
        let mut cut = logs.iter().map(|l| l.text.len()).sum::<usize>() / 4;
        while let Some(l) = logs.pop() {
            cut = cut.saturating_sub(l.text.len());
            missing.push(Missing {
                name: l.name,
                why: "size limit".to_owned(),
            });
            if cut == 0 {
                break;
            }
        }
    }
}

/// From when to when a log goes, as far as it is in the package.
fn span(log: &str) -> String {
    let first = log.lines().find_map(entry_time);
    let last = log.lines().rev().find_map(entry_time);
    match (first, last) {
        (Some(first), Some(last)) => format!(", {first} to {last}"),
        _ => String::new(),
    }
}

fn manifest(
    days: u8,
    scrubber: &Scrubber,
    files: &[(String, String)],
    logs: &[Log],
    missing: &[Missing],
) -> String {
    let mut out = format!(
        "QRDesk diagnostic package\n\
         Made {} by QRDesk {} build {} on {}, logs of the last {days} day(s).\n\n\
         IDs, addresses, domains, names, files and links that were recognised are replaced by\n\
         codes such as DEV-..., HOST-..., NAME-..., IP-lan-..., FILE-.... The same code means the\n\
         same thing within this package only. Secrets are {}.\n\
         Not everything can be recognised, for example a name that is in no list of this device.\n\
         Look through the files before you give them to anybody.\n",
        chrono::Utc::now().format("%Y-%m-%d %H:%M UTC"),
        crate::VERSION,
        crate::qrd_update::build(),
        std::env::consts::OS,
        crate::qrd_scrub::REMOVED,
    );
    let common = scrubber.context_only();
    if common > 0 {
        out.push_str(&format!(
            "{common} name(s) are ordinary or very short words. They were replaced only where a \
             name is expected.\n"
        ));
    }
    out.push_str("\nFiles:\n");
    for (name, text) in files {
        out.push_str(&format!("  {name} ({} bytes)\n", text.len()));
    }
    for l in logs {
        let (name, size) = (&l.name, l.text.len());
        out.push_str(&format!("  logs/{name} ({size} bytes{})\n", span(&l.text)));
    }
    out.push_str("\nMissing:\n");
    if missing.is_empty() {
        out.push_str("  nothing\n");
    }
    for m in missing {
        out.push_str(&format!("  {}: {}\n", m.name, m.why));
    }
    out
}

fn zip(manifest: &str, files: &[(String, String)], logs: &[Log]) -> ResultType<Vec<u8>> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opt =
        zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut add = |name: &str, text: &str| -> ResultType<()> {
        z.start_file(name, opt)?;
        z.write_all(text.as_bytes())?;
        Ok(())
    };
    add("manifest.txt", manifest)?;
    for (name, text) in files {
        add(name, text)?;
    }
    for l in logs {
        add(&format!("logs/{}", l.name), &l.text)?;
    }
    Ok(z.finish()?.into_inner())
}

/// Writes beside the chosen place first, so that there is a whole file or none.
///
/// 先写在目标旁边再改名：要么是完整的文件，要么没有。
fn save(zip: &[u8], path: &Path) -> std::io::Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    if !path.is_absolute() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let part = dir.join(format!(
        ".{}.{:08x}.part",
        name.to_string_lossy(),
        rand::thread_rng().gen::<u32>()
    ));
    let write = || {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&part)?;
        f.write_all(zip)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&part, path)
    };
    let done = write();
    if done.is_err() {
        std::fs::remove_file(&part).ok();
    }
    done
}

/// Like [`save`], but never over a file that is there: ` (1)`, ` (2)`, ... is added to the name then.
/// For a place that nobody was asked about. Returns where it is.
///
/// 与 [`save`] 相同，但绝不覆盖已有文件：同名时在名字后加 ` (1)`、` (2)`……。用于没有让用户选过的位置，
/// 返回实际保存的位置。
pub fn save_new(zip: &[u8], path: &Path) -> std::io::Result<PathBuf> {
    let (Some(dir), Some(stem)) = (path.parent(), path.file_stem()) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    if !path.is_absolute() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    for n in 0..100 {
        let mut name = stem.to_os_string();
        if n > 0 {
            name.push(format!(" ({n})"));
        }
        if let Some(ext) = path.extension() {
            name.push(".");
            name.push(ext);
        }
        let to = dir.join(name);
        let mut o = std::fs::OpenOptions::new();
        // Creates the file or fails, in one step; follows no link that is there.
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = match o.open(&to) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            f => f?,
        };
        let done = f.write_all(zip).and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = done {
            std::fs::remove_file(&to).ok();
            return Err(e);
        }
        return Ok(to);
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}

// ------------------------------------------------------------------------- the window

#[derive(Default)]
enum Job {
    #[default]
    None,
    Working(Arc<Progress>),
    Ready(Arc<Pack>),
    Failed(String),
}

/// The job and its number: one that was dropped finds another number and is thrown away.
static JOB: Mutex<(u32, Job)> = Mutex::new((0, Job::None));

/// `qrd-diagpack-<command>[:<value>]` from the window; None if it is something else. Nothing here
/// waits, except for the short text of `scrub-text`.
///
/// 窗口发来的 `qrd-diagpack-<命令>[:<值>]`；不是这类命令时返回 None。除 `scrub-text` 处理一小段文字
/// 外都不等待。
pub fn gui_command(key: &str) -> Option<String> {
    let command = key.strip_prefix("qrd-diagpack-")?;
    let (command, value) = command.split_once(':').unwrap_or((command, ""));
    Some(match command {
        "start" => {
            start(value.parse().unwrap_or(3));
            state(&JOB.lock().unwrap().1).to_string()
        }
        "state" => state(&JOB.lock().unwrap().1).to_string(),
        "drop" => {
            let mut job = JOB.lock().unwrap();
            *job = (job.0.wrapping_add(1), Job::None);
            String::new()
        }
        // `save-new` answers `OK:<where it is>`.
        "save" | "save-new" => {
            // Not under the lock: the place may be slow.
            let pack = match &JOB.lock().unwrap().1 {
                Job::Ready(p) => Some(p.clone()),
                _ => None,
            };
            let to = Path::new(value);
            match pack.map(|p| match command {
                "save" => save(&p.zip, to).map(|()| "OK".to_owned()),
                _ => save_new(&p.zip, to).map(|p| format!("OK:{}", p.display())),
            }) {
                Some(Ok(answer)) => answer,
                Some(Err(e)) => format!("ERR:{e}"),
                None => "ERR:nothing to save".to_owned(),
            }
        }
        "scrub-text" => scrub_text(value),
        _ => String::new(),
    })
}

fn state(job: &Job) -> Value {
    match job {
        Job::None => json!({"state": "none"}),
        // `total` 0: not known.
        Job::Working(p) => json!({
            "state": "working",
            "done": p.done.load(Ordering::Relaxed),
            "total": p.total.load(Ordering::Relaxed),
        }),
        Job::Ready(p) => json!({
            "state": "ready",
            "manifest": p.manifest,
            "files": p.files,
            "missing": p.missing,
            "bytes": p.zip.len(),
        }),
        Job::Failed(e) => json!({"state": "failed", "error": e}),
    }
}

fn start(days: u8) {
    let mut job = JOB.lock().unwrap();
    if matches!(job.1, Job::Working(_)) {
        return;
    }
    let progress = Arc::new(Progress::default());
    *job = (job.0.wrapping_add(1), Job::Working(progress.clone()));
    let n = job.0;
    drop(job);
    // Own threads: parts of it start a runtime of their own.
    let worker = std::thread::spawn(move || {
        let gone = || JOB.lock().unwrap().0 != n;
        let done = match prepare(days, &progress, &gone) {
            Ok(p) => Job::Ready(Arc::new(p)),
            Err(e) => Job::Failed(e),
        };
        let mut job = JOB.lock().unwrap();
        if job.0 == n {
            job.1 = done;
        }
    });
    drop(worker);
}

/// For "copy diagnostics": the same rules for a short text. Nothing rather than something that
/// still trips a rule.
///
/// 供“复制诊断信息”使用：短文字按同样的规则处理。仍命中规则时宁可什么都不返回。
fn scrub_text(text: &str) -> String {
    let text = text.to_owned();
    std::thread::spawn(move || {
        let s = Scrubber::new(&known().0).ok()?;
        let text = s.scrub(&text);
        s.leak(&text).is_none().then_some(text)
    })
    .join()
    .ok()
    .flatten()
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "qrd-diagpack-{name}-{}-{:x}",
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn scrubber(items: &[(Class, &str)]) -> Scrubber {
        Scrubber::new(&Known {
            salt: [3; 16],
            items: items.iter().map(|(c, v)| (*c, v.to_string())).collect(),
        })
        .unwrap()
    }

    const ALL: Limits = Limits {
        bytes: 1 << 30,
        time: Duration::from_secs(600),
        threads: 2,
    };

    fn collect(
        root: &Path,
        days: u8,
        s: &Scrubber,
        limits: Limits,
        out: impl FnMut(Log) -> bool,
    ) -> Vec<Missing> {
        super::collect(root, days, s, limits, &Progress::default(), &|| false, out)
    }

    fn put(root: &Path, name: &str, text: &str) {
        let p = root.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn unzip(zip: &[u8]) -> Vec<(String, String)> {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
        (0..z.len())
            .map(|i| {
                let mut f = z.by_index(i).unwrap();
                let mut text = String::new();
                f.read_to_string(&mut text).unwrap();
                (f.name().to_owned(), text)
            })
            .collect()
    }

    #[test]
    fn qrd_diagpack_names() {
        let n = |f| log_name("server", f);
        assert_eq!(n("QRDesk_rCURRENT.log").unwrap(), "server/current.log");
        assert_eq!(
            n("qrdesk_r2026-12-23_10-11-12.restart-0001.log").unwrap(),
            "server/2026-12-23_10-11-12-0001.log"
        );
        for bad in [
            "QRDesk.toml",
            "QRDesk_rCURRENT.log.bak",
            "x/QRDesk_rCURRENT.log",
            "..\\QRDesk_rCURRENT.log",
            "id_ed25519",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
        assert!(is_log_name("server/current.log"));
        assert!(is_log_name("app/2026-12-23_10-11-12-0001-2.log"));
        for bad in [
            "../../etc/passwd",
            "server/../x.log",
            "/server/current.log",
            "alice/current.log",
            "server/current.log\n",
            "server/x.log",
            "",
        ] {
            assert!(!is_log_name(bad), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn qrd_diagpack_reads_only_its_own_plain_files() {
        use std::os::unix::fs::symlink;
        let root = dir("links");
        let outside = dir("outside");
        put(&outside, "secret_rCURRENT.log", "outside");
        put(&root, "server/QRDesk_rCURRENT.log", "inside");
        put(&root, "server/notes.txt", "notes");
        put(&root, "alice/QRDesk_rCURRENT.log", "alice");
        let target = outside.join("secret_rCURRENT.log");
        symlink(&target, root.join("server/a_rCURRENT.log")).unwrap();
        std::fs::hard_link(&target, root.join("server/b_rCURRENT.log")).unwrap();
        symlink(&outside, root.join("cm")).unwrap();
        let fifo = root.join("server/c_rCURRENT.log");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a string with its NUL and outlives the call.
        assert_eq!(unsafe { hbb_common::libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let mut got = Vec::new();
        let missing = collect(&root, 3, &scrubber(&[]), ALL, |l| {
            got.push(l);
            true
        });
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].text, "inside");
        // The hard link looks like a plain file until it is opened; the other is a linked folder.
        let why: Vec<_> = missing.iter().map(|m| (&*m.name, &*m.why)).collect();
        assert_eq!(why.len(), 2, "{why:?}");
        assert!(why.contains(&("cm/", NOT_READ)));
        // Opened directly, as if exchanged after the folder was read. The pipe must not block.
        for p in [
            &fifo,
            &root.join("server/a_rCURRENT.log"),
            &root.join("server"),
        ] {
            assert!(open_own(p).is_err(), "{p:?}");
        }
        // The log folder itself is a link.
        let link = outside.join("link");
        symlink(&root, &link).unwrap();
        assert!(list(&link, 3).0.is_empty());
        assert!(list(&root.join("nothing"), 3).0.is_empty());
        std::fs::remove_dir_all(root).ok();
        std::fs::remove_dir_all(outside).ok();
    }

    /// Whatever keeps a folder from being read is said, and the rules stay as strict.
    #[test]
    fn qrd_diagpack_says_which_folder_has_no_logs() {
        let root = dir("no-logs");
        let said = |root: &Path| {
            let (files, missing) = list(root, 3);
            let missing: Vec<_> = missing.into_iter().map(|m| (m.name, m.why)).collect();
            (files.len(), missing)
        };
        let line = |name: &str, why: &str| (name.to_owned(), why.to_owned());
        assert_eq!(said(&root.join("x")), (0, vec![line("", NO_FOLDER)]));
        assert_eq!(said(&root), (0, vec![line("", NO_LOGS)]));
        std::fs::create_dir(root.join("cm")).unwrap();
        // Not one of ours: its name is not told.
        std::fs::create_dir(root.join("alice")).unwrap();
        let both = vec![line("cm/", NO_LOGS), line("", NO_LOGS)];
        assert_eq!(said(&root), (0, both));
        put(&root, "server/QRDesk_rCURRENT.log", "a");
        assert_eq!(said(&root), (1, vec![line("cm/", NO_LOGS)]));
        #[cfg(unix)]
        {
            // Of somebody else, unless root runs the test.
            // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
            if unsafe { hbb_common::libc::geteuid() } != 0 {
                assert_eq!(said(Path::new("/usr")), (0, vec![line("", NOT_READ)]));
            }
            assert!(may_read(501, 0o777, 501) && may_read(0, 0o755, 0));
            for (owner, mode, me) in [(502, 0o755, 501), (0, 0o755, 501), (501, 0o755, 0)] {
                assert!(!may_read(owner, mode, me), "{owner} {me}");
            }
            // Root, and others may write there.
            assert!(!may_read(0, 0o777, 0) && !may_read(0, 0o775, 0) && !may_read(0, 0o757, 0));
        }
        std::fs::remove_dir_all(root).ok();
        // The same over the wire, apart from those of this program.
        let mut a = Answer::default();
        for (name, why) in [("", NO_LOGS), ("server/", NOT_READ), ("alice/", NO_FOLDER)] {
            a.add(name.into(), String::new(), false, why.into());
        }
        let got: Vec<_> = a.missing.iter().map(|m| (&*m.name, &*m.why)).collect();
        assert_eq!(
            got,
            [
                ("logs of the service", NO_LOGS),
                ("system-server/", NOT_READ),
                ("logs of the service", NO_FOLDER)
            ]
        );
    }

    #[test]
    fn qrd_diagpack_limits() {
        let root = dir("limits");
        put(&root, "server/QRDesk_rCURRENT.log", &"a\n".repeat(500));
        put(&root, "cm/QRDesk_rCURRENT.log", &"b\n".repeat(500));
        let mut n = 0;
        let limits = Limits { bytes: 1500, ..ALL };
        let missing = collect(&root, 3, &scrubber(&[]), limits, |_| {
            n += 1;
            true
        });
        assert_eq!((n, missing.len()), (1, 1));
        assert_eq!(missing[0].why, "size limit");
        let none = Limits {
            time: Duration::ZERO,
            ..ALL
        };
        let missing = collect(&root, 3, &scrubber(&[]), none, |_| panic!());
        assert_eq!(missing.len(), 2);
        // Whoever asked has gone.
        let mut n = 0;
        collect(&root, 3, &scrubber(&[]), ALL, |_| {
            n += 1;
            false
        });
        assert_eq!(n, 1);
        // Too old.
        let f = File::options()
            .write(true)
            .open(root.join("cm/QRDesk_rCURRENT.log"))
            .unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(2 * 86400))
            .unwrap();
        assert_eq!((list(&root, 1).0.len(), list(&root, 3).0.len()), (1, 2));
        assert_eq!(list(&root, 1).1[0].name, "cm/");
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn qrd_diagpack_the_end_of_a_long_log() {
        let root = dir("tail");
        let text = "[2026-12-23 1] password: \"abc\n secret tail\n[2026-12-23 2] fine\n";
        put(&root, "x", text);
        let mut f = File::open(root.join("x")).unwrap();
        // Cut inside the first entry: what is left of it goes too.
        let got = read_tail(&mut f, 40).unwrap();
        assert!(!got.contains("secret tail"), "{got}");
        assert!(got.ends_with("\n[2026-12-23 2] fine\n"), "{got}");
        let mut f = File::open(root.join("x")).unwrap();
        assert_eq!(read_tail(&mut f, 4000).unwrap(), text);
        // In the middle of a character.
        put(&root, "y", "ééééé\n[2026-12-23 2] é\n");
        let mut f = File::open(root.join("y")).unwrap();
        assert!(read_tail(&mut f, 26)
            .unwrap()
            .ends_with("[2026-12-23 2] é\n"));
        std::fs::remove_dir_all(root).ok();
    }

    /// A log with everything in it, through the whole way into the zip.
    #[test]
    fn qrd_diagpack_nothing_gets_out() {
        let name = "Anna's Mac Büro";
        let nfd = "Anna's Mac Bu\u{308}ro";
        let items = [
            (Class::Dev, "987654321"),
            (Class::Dev, "7654321"),
            (Class::Name, name),
            (Class::Name, "server"),
            (Class::Name, "admin"),
            (Class::Host, "rs.example.com"),
        ];
        let s = scrubber(&items);
        let hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
        let entries = [
            "id 987654321 and 987 654 321, old peer 7654321",
            "to rs.example.com:41116 [2001:db8::7]:41116 192.0.2.7 fe80::1:2%en0",
            "https://bob:pw@rs.example.com/api/devices/987654321?token=hunter2",
            "https%3A%2F%2Frs.example.com%2Fapi%2F987654321",
            "password: Some(\n    \"hunter2\",\n)",
            "access_token=hunter2 --password hunter2",
            "ticket: [104, 117, 110, 116, 101, 114, 50, 1, 2]",
            "key b\"\\x01\\x02hunter2\\xff\"",
            "mail bob@example.com mac aa:bb:cc:dd:ee:ff",
            "open /Users/bob/Tax 2025.pdf, ssid: \"HomeNet\", file_name: \"Tax 2025.pdf\"",
            &format!("device {name} / {nfd} / {hex}"),
            "M%C3%BCller Anna%27s%20Mac%20B%C3%BCro",
            "server started, admin rights ok",
        ];
        let text: String = entries
            .iter()
            .map(|e| format!("[2026-12-23 10:11:12.123456 +08:00] INFO [src/server.rs:9] {e}\n"))
            .collect();
        let root = dir("all");
        put(&root, "server/QRDesk_rCURRENT.log", &text);
        // Not UTF-8 in between.
        let mut bytes = text.clone().into_bytes();
        bytes.splice(60..60, [0xff, 0xfe, 0x00]);
        std::fs::write(root.join("server/QRDesk_r2026-12-22_00-00-01.log"), bytes).unwrap();
        let mut logs = Vec::new();
        let missing = collect(&root, 3, &s, ALL, |l| {
            logs.push(l);
            true
        });
        assert_eq!((logs.len(), missing.len()), (2, 0), "{missing:?}");
        let status = json!({"id": "987654321", "exits": [{"at": 1_766_480_000}]});
        let texts = vec![("status.json", Text::Json(status))];
        let p = build(3, &s, texts, logs, missing, ZIP_MAX).unwrap();
        let files = unzip(&p.zip);
        assert_eq!(files[0].0, "manifest.txt");
        assert_eq!(files.len(), p.files);
        let nfd_hex: String = nfd.bytes().map(|b| format!("{b:02x}")).collect();
        for (file, text) in &files {
            let text = text.to_lowercase();
            for bad in [
                "987654321",
                "654 321",
                "7654321",
                "example.",
                "2001:",
                "192.0",
                "fe80",
                "bob",
                "hunter2",
                "104, 117",
                "aa:bb",
                "tax",
                "homenet",
                "anna",
                "büro",
                "bu\u{308}ro",
                "%c3",
                &hex,
                &nfd_hex,
            ] {
                assert!(!text.contains(bad), "{bad:?} in {file}: {text}");
            }
        }
        let status = &files.iter().find(|f| f.0 == "status.json").unwrap().1;
        let status: Value = serde_json::from_str(status).unwrap();
        assert_eq!(status["exits"][0]["at"], 1_766_480_000);
        // Still readable, although the computer is called "server" and the user "admin".
        let log = &files
            .iter()
            .find(|f| f.0 == "logs/server/current.log")
            .unwrap()
            .1;
        assert!(log.contains("INFO [src/server.rs:9] server started, admin rights ok"));
        assert!(
            files[0].1.contains("2 name(s) are ordinary"),
            "{}",
            files[0].1
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn qrd_diagpack_drops_the_oldest_to_fit() {
        let mut rng = rand::thread_rng();
        let mut log = |name: &str| Log {
            name: name.to_owned(),
            // Words that do not compress well and trip no rule.
            text: (0..4000)
                .map(|_| char::from(rng.gen_range(b'a'..=b'z')))
                .collect::<Vec<_>>()
                .chunks(7)
                .map(|c| c.iter().collect::<String>() + " ")
                .collect(),
        };
        let logs = vec![
            log("server/2026-12-20_00-00-00.log"),
            log("system-service/current.log"),
            log("cm/2026-12-22_00-00-00.log"),
        ];
        let p = build(3, &scrubber(&[]), vec![], logs, vec![], 8000).unwrap();
        assert!(p.zip.len() <= 8000);
        let names: Vec<_> = unzip(&p.zip).into_iter().map(|f| f.0).collect();
        assert!(names.contains(&"logs/system-service/current.log".to_owned()));
        assert!(!names.contains(&"logs/server/2026-12-20_00-00-00.log".to_owned()));
        assert!(p
            .manifest
            .contains("server/2026-12-20_00-00-00.log: size limit"));
        assert!(p.missing >= 1);
    }

    /// Whatever trips the check at the end takes only itself out.
    #[test]
    fn qrd_diagpack_one_leak_does_not_stop_the_rest() {
        let s = scrubber(&[]);
        let missing = vec![Missing {
            name: "x".to_owned(),
            why: "987654321".to_owned(),
        }];
        let texts = vec![("settings.txt", Text::Plain("a = b\n".to_owned()))];
        let p = build(3, &s, texts, vec![], missing, ZIP_MAX).unwrap();
        assert!(!p.manifest.contains("987654321"));
        assert!(p.manifest.contains("Missing:\n  [a line was left out]\n"));
        assert_eq!(unzip(&p.zip).len(), 2);
    }

    /// Logs of every month and hour: their names look like addresses to a careless rule.
    #[test]
    fn qrd_diagpack_log_names_of_a_whole_year() {
        let s = scrubber(&[]);
        let logs: Vec<_> = (1..=12)
            .flat_map(|m| (0..24).map(move |h| (m, h)))
            .flat_map(|(m, h)| [1, 10, 28].map(|d| (m, d, h)))
            .map(|(m, d, h)| {
                let file = format!(
                    "QRDesk_r2026-{m:02}-{d:02}_{h:02}-{:02}-59.log",
                    (h * 7) % 60
                );
                Log {
                    name: log_name("server", &file).unwrap(),
                    text: format!(
                        "x\n[2026-{m:02}-{d:02} {h:02}:11:12.123456 +08:00] a\n\
                         [2026-{m:02}-{d:02} {h:02}:59:58.123456 +08:00] b\nc\n"
                    ),
                }
            })
            .collect();
        let names: Vec<_> = logs.iter().map(|l| l.name.clone()).collect();
        let missing = names
            .iter()
            .map(|n| Missing {
                name: format!("system-{n}"),
                why: "size limit".to_owned(),
            })
            .collect();
        let p = build(7, &s, vec![], logs, missing, ZIP_MAX).unwrap();
        assert!(!p.manifest.contains("left out"), "{}", p.manifest);
        for n in &names {
            let (day, hour) = (&n[7..17], &n[18..20]);
            let line = format!(
                "  logs/{n} (80 bytes, {day} {hour}:11:12 +08:00 to {day} {hour}:59:58 +08:00)\n"
            );
            assert!(p.manifest.contains(&line), "{line} {}", p.manifest);
            assert!(p.manifest.contains(&format!("  system-{n}: size")), "{n}");
        }
        assert_eq!(unzip(&p.zip).len(), names.len() + 1);
    }

    #[test]
    fn qrd_diagpack_stops_inside_a_file() {
        let root = dir("stop");
        let line = "[2026-12-23 10:11:12.123456 +08:00] INFO to 987654321\n";
        put(&root, "server/QRDesk_rCURRENT.log", &line.repeat(20_000));
        let s = scrubber(&[]);
        for threads in [1, 3] {
            let progress = Progress::default();
            let enough = || progress.done.load(Ordering::Relaxed) > 100_000;
            let limits = Limits { threads, ..ALL };
            let missing = super::collect(&root, 3, &s, limits, &progress, &enough, |_| {
                panic!("whole")
            });
            assert!(missing.is_empty());
            let done = progress.done.load(Ordering::Relaxed);
            assert!(done < line.len() * 10_000, "{done}");
            assert_eq!(progress.total.load(Ordering::Relaxed), line.len() * 20_000);
        }
        let limits = Limits {
            time: Duration::from_millis(20),
            ..ALL
        };
        let missing = collect(&root, 3, &s, limits, |_| panic!("whole"));
        assert_eq!(missing[0].why, "time limit");
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn qrd_diagpack_long_lists_are_cut() {
        let item = |i: usize| (Class::Name, format!("name \"{i}\""));
        let items: Vec<_> = (0..3000).chain(0..3000).map(item).collect();
        let (few, left_out) = limited(items.clone(), ITEMS_MAX, KNOWN_MAX);
        assert_eq!((few.len(), left_out), (ITEMS_MAX, 1000));
        assert_eq!(few[0], item(0));
        let (few, left_out) = limited(items, 5000, 10_000);
        assert_eq!(few.len() + left_out, 3000);
        let salt = [255; 16];
        let text = serde_json::to_string(&Known { salt, items: few }).unwrap();
        assert!(text.len() < 10_000 + 200, "{}", text.len());
        // What is sent is always taken.
        let long: Vec<_> = (0..3000)
            .map(|i| (Class::Dev, format!("{i}{}", "\"".repeat(200))))
            .collect();
        let items = limited(long, ITEMS_MAX, KNOWN_MAX - 1024).0;
        let text = serde_json::to_string(&Known { salt, items }).unwrap();
        assert!(parse_known(&Secret(text)).is_ok());
    }

    #[test]
    fn qrd_diagpack_the_service_rests() {
        let busy = loop {
            match Busy::take() {
                Some(b) => break b,
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        assert!(Busy::take().is_none());
        std::thread::sleep(Duration::from_millis(300));
        drop(busy);
        assert!(Busy::take().is_none());
    }

    #[test]
    fn qrd_diagpack_what_the_service_may_answer() {
        let mut a = Answer::default();
        let mut add = |n: &str, t: &str, e: &str| a.add(n.into(), t.into(), false, e.into());
        add("service/current.log", "a", "");
        add("service/current.log", "b", "");
        add("../../x", "c", "");
        add("server/current.log", "", "size limit");
        add("x", "", "secret 987654321");
        assert_eq!(
            a.logs,
            [Log {
                name: "service/current.log".into(),
                text: "ab".into()
            }]
        );
        assert_eq!(a.missing[0].name, "system-server/current.log");
        assert_eq!(
            (a.missing[1].name.as_str(), a.missing[1].why.as_str()),
            ("logs of the service", "unknown")
        );
        assert!(a.add(String::new(), String::new(), true, String::new()));
        // More than was agreed.
        let big = "x".repeat(SERVICE_MAX + FILE_MAX as usize + 1);
        assert!(a.add("cm/current.log".into(), big, false, String::new()));
    }

    #[test]
    fn qrd_diagpack_the_request() {
        let ok = |s: &str| parse_known(&Secret(s.to_owned())).is_ok();
        let salt = "[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]";
        assert!(ok(&format!(r#"{{"salt":{salt},"items":[["DEV","1"]]}}"#)));
        assert!(!ok("{}"));
        assert!(!ok(&format!(r#"{{"salt":[1],"items":[]}}"#)));
        assert!(!ok(&" ".repeat(KNOWN_MAX + 1)));
        // There is no place for a path, neither beside the days nor among the names.
        let parse = |s: &str| serde_json::from_str::<Data>(s).ok();
        let request =
            |more: &str| format!(r#"{{"t":"QrdDiagLogs","c":{{"days":3,"known":"x"{more}}}}}"#);
        assert!(parse(&request("")).is_some());
        assert!(parse(&request(r#","path":"/etc/passwd""#)).is_none());
        assert!(!ok(&format!(
            r#"{{"salt":{salt},"items":[],"path":"/etc"}}"#
        )));
        // Not in the log.
        let d = Data::QrdDiagLogs(QrdDiagLogsRequest {
            days: 3,
            known: Secret("hunter2".into()),
        });
        assert!(!format!("{d:?}").contains("hunter2"));
    }

    /// The answer as it goes over the wire: scrubbed already, and one request at a time.
    #[cfg(unix)]
    #[test]
    fn qrd_diagpack_the_answer_is_scrubbed() {
        // The log folder of the test home; without one there is nothing to read.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let known = json!({"salt": vec![1; 16], "items": [["DEV", "987654321"]]}).to_string();
        rt.block_on(async {
            let ask = |known: String| async move {
                let (a, b) = tokio::net::UnixStream::pair().unwrap();
                let mut service = ConnectionTmpl::new(a);
                let mut caller = ConnectionTmpl::new(b);
                let work = tokio::spawn(async move {
                    send_logs(3, Secret(known), &mut service).await;
                });
                let mut parts = Vec::new();
                while let Ok(Some(d)) = caller.next_timeout(120_000).await {
                    let done = matches!(&d, Data::QrdDiagLogsPart { done: true, .. });
                    parts.push(format!("{d:?}"));
                    if done {
                        break;
                    }
                }
                work.await.unwrap();
                parts
            };
            // After each request, and beside other tests, it rests for a moment.
            let ask_until = |known: String| async move {
                loop {
                    let parts = ask(known.clone()).await;
                    assert!(!parts.is_empty());
                    if !parts[0].contains("busy") {
                        return parts.concat();
                    }
                    hbb_common::sleep(0.05).await;
                }
            };
            assert!(!ask_until(known.clone()).await.contains("987654321"));
            let refused = ask_until("{\"path\":\"/etc\"}".to_owned()).await;
            assert!(refused.contains("refused"), "{refused}");
            let _busy = loop {
                if let Some(b) = Busy::take() {
                    break b;
                }
                hbb_common::sleep(0.05).await;
            };
            assert!(ask(known).await[0].contains("busy"));
        });
    }

    #[test]
    fn qrd_diagpack_alone() {
        if crate::qrd_status::tests::alone().is_none() {
            return;
        }
        let entry = "[2026-12-23 1] INFO to 987654321 at rs.example.com\n";
        let own = Config::log_path();
        put(&own, "server/QRDesk_rCURRENT.log", entry);
        gui_command("qrd-diagpack-start:3").unwrap();
        let state = || -> Value {
            serde_json::from_str(&gui_command("qrd-diagpack-state").unwrap()).unwrap()
        };
        while state()["state"] == "working" {
            std::thread::sleep(Duration::from_millis(50));
        }
        println!("{}", state());
        let to = std::env::temp_dir().join(format!("{}.zip", crate::get_app_name()));
        let save = format!("qrd-diagpack-save:{}", to.display());
        assert_eq!(gui_command(&save).unwrap(), "OK");
        gui_command("qrd-diagpack-drop");
        assert_eq!(state()["state"], "none");
        assert!(gui_command(&save).unwrap().starts_with("ERR"));
        let text = "id: 987654321\nserver: rs.example.com";
        let text = gui_command(&format!("qrd-diagpack-scrub-text:{text}")).unwrap();
        assert!(
            text.starts_with("id: DEV-") && !text.contains("example"),
            "{text}"
        );
        let files = unzip(&std::fs::read(&to).unwrap());
        std::fs::remove_file(&to).ok();
        let names: Vec<_> = files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(
            names,
            [
                "manifest.txt",
                "status.json",
                "settings.txt",
                "last-connection.json",
                "logs/server/current.log"
            ]
        );
        let all: String = files.iter().map(|f| f.1.as_str()).collect();
        for bad in ["987654321", "rs.example", &Config::get_id()] {
            assert!(!all.contains(bad), "{bad}: {all}");
        }
        println!("package complete");
    }

    /// The whole way, as the window goes it, against a `--server` of its own and without a service.
    #[test]
    fn qrd_diagpack_from_start_to_file() {
        let test = "qrd_diag_pack::tests::qrd_diagpack_alone";
        let (code, text, home) = crate::qrd_status::tests::run_alone(test, "live");
        std::fs::remove_dir_all(home).ok();
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("package complete"), "{text}");
        // On Windows a program that is not installed has no service to ask, whatever else is
        // installed there: it goes by the name of the program, which is the test's own.
        let service = text.contains("logs of the service: the service is not running");
        assert_eq!(service, !cfg!(windows), "{text}");
    }

    #[test]
    fn qrd_diagpack_settings_show_no_text() {
        let all = |k: &str| match k {
            "enable-audio" => "N".to_owned(),
            "approve-mode" => "password-click".to_owned(),
            "direct-access-port" => "21118".to_owned(),
            "whitelist" | "key" | "custom-rendezvous-server" => "192.0.2.7,secret".to_owned(),
            "access-mode" => "Custom Text 1".to_owned(),
            _ => String::new(),
        };
        let text = settings_text(all, |_| String::new());
        assert!(text.contains("enable-audio = N\n"));
        assert!(text.contains("approve-mode = password-click\n"));
        assert!(text.contains("direct-access-port = 21118\n"));
        assert!(text.contains("access-mode = (set)\n"));
        assert!(text.contains("whitelist is set\n") && text.contains("key is set\n"));
        assert!(!text.contains("192.0.2.7") && !text.contains("secret"));
        // The rules must leave the list alone.
        let s = scrubber(&[]);
        assert_eq!(s.scrub(&text), text);
    }

    #[test]
    fn qrd_diagpack_saves_a_whole_file_or_none() {
        let d = dir("save");
        let to = d.join("a.zip");
        save(b"one", &to).unwrap();
        save(b"two", &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"two");
        assert!(save(b"x", &d.join("no-such-dir/a.zip")).is_err());
        assert!(save(b"x", Path::new("a.zip")).is_err());
        // The place is taken by a folder: the rename fails, and the first file goes as well.
        std::fs::create_dir(d.join("b.zip")).unwrap();
        std::fs::write(d.join("b.zip/x"), "x").unwrap();
        assert!(save(b"x", &d.join("b.zip")).is_err());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn qrd_diagpack_without_a_dialog_replaces_nothing() {
        let d = dir("save-new");
        let to = d.join("a.b.zip");
        assert_eq!(save_new(b"one", &to).unwrap(), to);
        assert_eq!(save_new(b"two", &to).unwrap(), d.join("a.b (1).zip"));
        // Also not through a link that leads nowhere.
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("a.b (2).zip")).unwrap();
        #[cfg(unix)]
        assert_eq!(save_new(b"three", &to).unwrap(), d.join("a.b (3).zip"));
        assert!(!d.join("elsewhere").exists());
        assert_eq!(std::fs::read(&to).unwrap(), b"one");
        assert_eq!(std::fs::read(d.join("a.b (1).zip")).unwrap(), b"two");
        assert!(save_new(b"x", &d.join("no-such-dir/a.zip")).is_err());
        assert!(save_new(b"x", Path::new("a.zip")).is_err());
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn qrd_diagpack_hosts() {
        assert_eq!(host_of("https://rs.example.com:41120/x"), "rs.example.com");
        assert_eq!(host_of("rs.example.com:41116"), "rs.example.com");
        assert_eq!(host_of("[2001:db8::7]:41116"), "2001:db8::7");
        assert_eq!(host_of("2001:db8::7"), "2001:db8::7");
    }

    #[test]
    fn qrd_diagpack_names_out_of_the_lists() {
        let v = json!({"access_token": "t0ken", "ab_entries": [{"name": "Book", "peers": [
            {"id": "123456789", "hash": "h", "alias": "Attic", "tags": ["blue"]}]}]});
        let mut got = Vec::new();
        named_values(&v, &mut |c, s| got.push((c, s.to_owned())));
        for (c, s) in [
            (Class::Dev, "123456789"),
            (Class::Name, "Attic"),
            (Class::Name, "blue"),
            (Class::Name, "Book"),
        ] {
            assert!(got.contains(&(c, s.to_owned())), "{s}");
        }
        assert_eq!(got.len(), 4);
    }
}
