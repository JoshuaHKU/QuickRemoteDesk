//! Why the host process (`--server`) ended, and how often in a row (doc 74 A6).
//!
//! Who keeps the record is whoever learns the exit code. On Windows and Linux that is the service
//! that starts `--server`. On macOS launchd starts it and keeps the last exit code, so the next
//! `--server` asks launchd about the one before it. `--status` and the diagnostic package show it.
//!
//! A stop, a restart on purpose and an update must not look like a crash. The one who ends the
//! process says so first ([`expect`], [`leaving`]); the rest follows from the exit code, the build
//! and the boot of the computer. A crash counts as a crash whatever was announced.
//!
//! Everything is bounded: a process that dies three times a second makes one growing entry, a few
//! log lines and a few writes. No text from outside is stored.
//!
//! 被控进程（`--server`）为什么退出、连着退出几次（文档 74 A6）。
//!
//! 由得知退出码的一方记录：Windows 和 Linux 上是启动它的服务；macOS 上由 launchd 启动并保留上次的
//! 退出码，所以由下一个 `--server` 向 launchd 询问。`--status` 和诊断包会显示。
//!
//! 停止、有意的重启和更新不能看成崩溃：结束它的一方先说明（[`expect`]、[`leaving`]），其余按退出
//! 码、build 和本次开机判断。只要是崩溃，不管事先说过什么都算崩溃。
//!
//! 一切都有上限：每秒死三次的进程只占一条不断累加的记录、几行日志和几次写盘。不保存任何外来文字。

use hbb_common::{chrono, config::Config, log, serde_json};
use serde_derive::{Deserialize, Serialize};
use std::sync::Mutex;

/// `--server` gives up on its own (the main channel is taken, PipeWire died). Not -1, which means
/// "told to close".
///
/// `--server` 自己放弃运行时的退出码；不用 -1，那个表示“被要求关闭”。
pub const EXIT_GAVE_UP: i32 = 70;

/// Exits this close together count as "in a row", and as recent.
const WINDOW: i64 = 600;
const MAX_EXITS: usize = 20;
const MAX_RECENT: usize = 100;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The service stopped, or the process ended by itself without an error.
    Stopped,
    /// Told to close, by QRDesk itself.
    Closed,
    /// Ended on purpose, to start another: change of user or screen, or the regular restart.
    Restarted,
    Updated,
    /// The computer was shut down or restarted.
    Reboot,
    Crash,
    /// Ended from outside without notice: a person, a tool, or the system short of memory.
    Killed,
    Error,
    #[default]
    #[serde(other)]
    Unknown,
}

impl Kind {
    fn unexpected(self) -> bool {
        matches!(self, Kind::Crash | Kind::Killed | Kind::Error)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exit {
    /// Unix seconds, when it was noticed; with `times` above 1, the last time.
    at: i64,
    kind: Kind,
    code: Option<i64>,
    signal: Option<i32>,
    build: i64,
    /// How long that process had run.
    up_secs: i64,
    times: u32,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Running {
    since: i64,
    build: i64,
    boot: Option<String>,
    /// Why it is about to end, if somebody said so.
    leaving: Option<Kind>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Book {
    running: Option<Running>,
    /// Oldest first.
    exits: Vec<Exit>,
    /// Times of the latest unexpected exits.
    recent: Vec<i64>,
    in_a_row: u32,
}

/// What others get to see.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    unexpected_10min: usize,
    in_a_row: u32,
    /// Newest first.
    list: Vec<Exit>,
}

/// The exit as the system tells it.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct End {
    pub code: Option<i64>,
    pub signal: Option<i32>,
}

fn crash_signal(s: i64) -> bool {
    // QUIT, ILL, TRAP, ABRT, 7 (BUS on Linux, EMT on macOS), FPE, 10 (BUS on macOS), SEGV, SYS.
    matches!(s, 3 | 4 | 5 | 6 | 7 | 8 | 10 | 11 | 12 | 31)
}

/// `said`: what was announced. `windows`: exit codes there are 32-bit and may be NTSTATUS values.
///
/// `said`：事先说明的原因。`windows`：Windows 的退出码是 32 位，可能是 NTSTATUS。
fn classify(end: End, said: Option<Kind>, windows: bool) -> Kind {
    // Our own crash handler and the shell both report 128 + signal.
    let by_code = end
        .code
        .filter(|c| (129..=159).contains(c))
        .map(|c| c - 128);
    let signal = end.signal.map(i64::from).or(by_code);
    let code = end.code.map(|c| c as u32);
    let nt_crash =
        windows && code.is_some_and(|c| c >= 0x8000_0000 && c != 0xFFFF_FFFF && c != 0xC000_013A);
    if signal.is_some_and(crash_signal) || nt_crash {
        return Kind::Crash;
    }
    if let Some(said) = said {
        return said;
    }
    if signal.is_some() {
        return Kind::Killed;
    }
    match code {
        None => Kind::Unknown,
        Some(0) => Kind::Stopped,
        // `exit(-1)`, see `Data::Close`: 255 on unix.
        Some(255) if !windows => Kind::Closed,
        Some(0xFFFF_FFFF) => Kind::Closed,
        // `taskkill /F`; Ctrl-C or the end of the login session.
        Some(1) | Some(0xC000_013A) if windows => Kind::Killed,
        _ => Kind::Error,
    }
}

/// The process before this one, when nobody saw it end. `end`: what launchd says, if anything;
/// `reloaded`: its job was removed and added again since, which is how the service is stopped.
///
/// 没有人看到上一个进程结束时，推断它怎么结束的。`end`：launchd 的说法（如果有）；`reloaded`：期间
/// 任务被卸载并重新加载过，停止服务就是这样做的。
fn lost(was: &Running, build: i64, boot: Option<&str>, end: Option<End>, reloaded: bool) -> Kind {
    if crate::qrd_boot::compare(was.boot.as_deref(), boot) == crate::qrd_boot::BootMatch::Restarted
    {
        return Kind::Reboot;
    }
    let planned = if was.build != build {
        Some(Kind::Updated)
    } else if reloaded {
        Some(Kind::Stopped)
    } else {
        was.leaving
    };
    // After a reload launchd has forgotten the exit code.
    match end.filter(|_| !reloaded) {
        None => planned.unwrap_or_default(),
        Some(end) => match classify(end, planned, false) {
            // launchd ends an agent with SIGTERM when it is told to restart it.
            Kind::Killed if end.signal == Some(15) => Kind::Restarted,
            kind => kind,
        },
    }
}

impl Book {
    fn started(&mut self, now: i64, build: i64, boot: Option<String>) {
        self.running = Some(Running {
            since: now,
            build,
            boot,
            leaving: None,
        });
    }

    /// Notes the end of the running process; the text to log, if it is worth a line.
    fn ended(&mut self, now: i64, kind: Kind, end: End) -> Option<String> {
        let was = self.running.take()?;
        // The clock may have been set back.
        let up_secs = (now - was.since).max(0);
        if !kind.unexpected() {
            self.in_a_row = 0;
        } else if up_secs >= WINDOW {
            self.in_a_row = 1;
        } else {
            self.in_a_row = self.in_a_row.saturating_add(1);
        }
        if kind.unexpected() {
            self.recent.push(now);
            if self.recent.len() > MAX_RECENT {
                self.recent.remove(0);
            }
        }
        let exit = Exit {
            at: now,
            kind,
            code: end.code,
            signal: end.signal,
            build: was.build,
            up_secs,
            times: 1,
        };
        let text = format!(
            "host process ended: {kind:?}, code {:?}, signal {:?}, build {}, after {up_secs} s",
            exit.code, exit.signal, exit.build
        );
        self.add(exit);
        if !kind.unexpected() {
            return Some(text);
        }
        let n = self.in_a_row;
        (n <= 5 || n % 100 == 0).then(|| format!("{text}; {n} in a row"))
    }

    /// The same again within the window adds to the last entry. When full, what happened on
    /// purpose goes first.
    fn add(&mut self, exit: Exit) {
        if let Some(last) = self.exits.last_mut() {
            let same = (last.kind, last.code, last.signal, last.build)
                == (exit.kind, exit.code, exit.signal, exit.build);
            if same && (0..WINDOW).contains(&(exit.at - last.at)) {
                last.at = exit.at;
                last.up_secs = exit.up_secs;
                last.times = last.times.saturating_add(1);
                return;
            }
        }
        self.exits.push(exit);
        while self.exits.len() > MAX_EXITS {
            let i = self.exits.iter().position(|e| !e.kind.unexpected());
            self.exits.remove(i.unwrap_or(0));
        }
    }

    /// A service that starts: what is still open ended with the service before it, and a stop
    /// followed by another build was an update.
    ///
    /// 服务启动时：仍未了结的那个进程，是随上一个服务一起结束的；停止之后换了 build，就是更新。
    fn service_started(&mut self, now: i64, build: i64, boot: Option<&str>) -> Option<String> {
        let was = self.running.clone();
        if let Some(was) = was {
            let kind = match lost(&was, build, boot, None, false) {
                Kind::Unknown => Kind::Stopped,
                kind => kind,
            };
            return self.ended(now, kind, End::default());
        }
        if let Some(last) = self.exits.last_mut() {
            if last.kind == Kind::Stopped && last.build != build {
                last.kind = Kind::Updated;
            }
        }
        None
    }

    fn report(&self, now: i64) -> Report {
        let recent = |t: &&i64| (0..WINDOW).contains(&(now - **t));
        let unexpected_10min = self.recent.iter().filter(recent).count();
        Report {
            unexpected_10min,
            in_a_row: self.in_a_row,
            list: self.exits.iter().rev().take(MAX_EXITS).cloned().collect(),
        }
    }

    /// From the file, which the user can write on macOS: not more than we would write ourselves.
    fn parse(text: &str) -> Self {
        let mut b: Book = serde_json::from_str(text).unwrap_or_default();
        b.exits.truncate(MAX_EXITS);
        b.recent.truncate(MAX_RECENT);
        b
    }
}

impl Report {
    pub fn parse(text: &str) -> Option<Self> {
        let mut r: Report = serde_json::from_str(text).ok()?;
        r.list.truncate(MAX_EXITS);
        Some(r)
    }

    /// For `--status` without `--json`.
    pub fn line(&self) -> Option<String> {
        let last = self.list.first()?;
        Some(format!(
            "Host process: {} unexpected exit(s) in 10 minutes, {} in a row; last: {:?} at {}",
            self.unexpected_10min,
            self.in_a_row,
            last.kind,
            chrono::DateTime::from_timestamp(last.at, 0)
                .map(|t| t.format("%Y-%m-%d %H:%M:%SZ").to_string())
                .unwrap_or_default()
        ))
    }
}

/// None: this process keeps no record.
static BOOK: Mutex<Option<Book>> = Mutex::new(None);

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn file() -> std::path::PathBuf {
    Config::path("qrd_host_exits.json")
}

fn load() -> Book {
    use std::io::Read;
    let mut text = String::new();
    if let Ok(f) = std::fs::File::open(file()) {
        f.take(256 * 1024).read_to_string(&mut text).ok();
    }
    Book::parse(&text)
}

/// Replaces the file as a whole, so that a reader never sees half of it.
fn store(book: &Book) {
    let write = || -> std::io::Result<()> {
        let path = file();
        let tmp = path.with_extension("tmp");
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&tmp, serde_json::to_vec(book)?)?;
        std::fs::rename(&tmp, &path)
    };
    if let Err(e) = write() {
        log::warn!("host exits: cannot write the record: {e}");
    }
}

/// Whether the record must be written now. A service keeps it in memory and writes down a process
/// that keeps dying only as often as it is logged. On macOS every `--server` begins with what the
/// file says, so there it must always be written; launchd starts one only every few seconds.
///
/// 现在是否必须写盘。服务把记录留在内存里，进程反复死掉时写盘与写日志一样少。macOS 上每个 `--server`
/// 都从文件读起，所以每次都要写；launchd 每隔几秒才会启动一个。
fn must_store(book: &Book, logged: bool, in_memory: bool) -> bool {
    !in_memory || logged || book.in_a_row <= 5
}

/// Runs `f` on the record of this process, if it keeps one, and logs what `f` returns.
///
/// 对本进程保管的记录执行 `f`，并把它返回的文字写进日志。
fn with(f: impl FnOnce(&mut Book) -> Option<String>) {
    let mut guard = BOOK.lock().unwrap();
    let Some(book) = guard.as_mut() else {
        return;
    };
    let text = f(book);
    let write = must_store(book, text.is_some(), !cfg!(target_os = "macos"));
    if let Some(text) = text {
        if book.in_a_row > 0 {
            log::warn!("{text}");
        } else {
            log::info!("{text}");
        }
    }
    if write {
        store(book);
    }
}

/// The service (Windows, Linux) starts; from now on it keeps the record.
///
/// 服务启动（Windows、Linux），此后由它保管记录。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn service_started() {
    *BOOK.lock().unwrap() = Some(load());
    let boot = crate::qrd_boot::boot_id();
    with(|b| b.service_started(now(), crate::qrd_update::build(), boot.as_deref()));
}

/// The service has just started a `--server`. One that it had not seen end was replaced.
///
/// 服务刚启动了一个 `--server`。之前那个若没有看到它结束，就是被替换了。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn launched() {
    let boot = crate::qrd_boot::boot_id();
    with(|b| {
        let text = b.ended(now(), Kind::Restarted, End::default());
        b.started(now(), crate::qrd_update::build(), boot);
        text
    });
}

/// The service is about to end its `--server`.
///
/// 服务即将结束它的 `--server`。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn expect(kind: Kind) {
    if let Some(r) = BOOK
        .lock()
        .unwrap()
        .as_mut()
        .and_then(|b| b.running.as_mut())
    {
        r.leaving = Some(kind);
    }
}

/// The service has seen its `--server` end.
///
/// 服务看到它的 `--server` 结束了。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn ended(end: End) {
    with(|b| {
        let said = b.running.as_ref()?.leaving;
        b.ended(now(), classify(end, said, cfg!(windows)), end)
    });
}

#[cfg(target_os = "linux")]
impl From<std::process::ExitStatus> for End {
    fn from(s: std::process::ExitStatus) -> Self {
        use std::os::unix::process::ExitStatusExt;
        End {
            code: s.code().map(i64::from),
            signal: s.signal(),
        }
    }
}

/// macOS, `--server`: this process ends on purpose.
///
/// macOS 的 `--server`：本进程有意退出。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn leaving(kind: Kind) {
    if cfg!(target_os = "macos") {
        with(|b| {
            b.running.as_mut()?.leaving = Some(kind);
            None
        });
    }
}

/// macOS, `--server`: notes how the one before it ended. Only under launchd, and only its job:
/// a `--server` started by hand leaves the record alone.
///
/// macOS 的 `--server`：记录上一个是怎么结束的。只在由 launchd 按本应用的任务启动时才做；手工启动的
/// 不碰这份记录。
#[cfg(target_os = "macos")]
pub fn agent_started() {
    let label = format!("{}_server", crate::get_full_name());
    if std::env::var("XPC_SERVICE_NAME").ok().as_deref() != Some(&label) {
        return;
    }
    // launchctl may be slow while the computer starts.
    std::thread::spawn(move || {
        // SAFETY: getuid takes no arguments, touches no memory and cannot fail.
        let uid = unsafe { hbb_common::libc::getuid() };
        let job = ["gui", "user"].iter().find_map(|domain| {
            let out = std::process::Command::new("/bin/launchctl")
                .args(["print", &format!("{domain}/{uid}/{label}")])
                .output()
                .ok()
                .filter(|o| o.status.success())?;
            Some(launchd_job(&String::from_utf8_lossy(&out.stdout)))
        });
        let boot = crate::qrd_boot::boot_id();
        let build = crate::qrd_update::build();
        *BOOK.lock().unwrap() = Some(load());
        with(|b| {
            let mut text = None;
            if let Some(was) = b.running.clone() {
                let (reloaded, end) = job.unwrap_or_default();
                let kind = lost(&was, build, boot.as_deref(), end, reloaded);
                text = b.ended(now(), kind, end.unwrap_or_default());
            }
            b.started(now(), build, boot);
            text
        });
    });
}

/// From `launchctl print`: whether this is the first run since the job was loaded, and how the
/// run before it ended.
///
/// 取自 `launchctl print`：这是否是任务加载后的第一次运行，以及上一次运行怎么结束的。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn launchd_job(out: &str) -> (bool, Option<End>) {
    // The job's own values are indented once, those of its parts more.
    let value = |name: &str| {
        out.lines()
            .filter_map(|l| l.strip_prefix('\t').filter(|l| !l.starts_with('\t')))
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(" = "))
    };
    // "139", "78: EX_CONFIG", "Killed: 9", "(never exited)".
    let number = |v: &str| v.split(':').find_map(|p| p.trim().parse::<i32>().ok());
    let end = End {
        code: value("last exit code").and_then(number).map(i64::from),
        signal: value("last terminating signal").and_then(number),
    };
    let first = value("runs").and_then(number) == Some(1);
    (first, (end != End::default()).then_some(end))
}

/// The record this process keeps.
pub fn report() -> Option<Report> {
    let guard = BOOK.lock().unwrap();
    Some(guard.as_ref()?.report(now()))
}

pub fn report_json() -> String {
    serde_json::to_string(&report().unwrap_or_default()).unwrap_or_default()
}

/// The record, from whoever keeps it. None: nobody answered.
///
/// 向保管者取记录。None 表示没有应答。
pub async fn ask() -> Option<Report> {
    if let Some(r) = report() {
        return Some(r);
    }
    #[cfg(target_os = "macos")]
    return file().exists().then(|| load().report(now()));
    #[cfg(not(target_os = "macos"))]
    {
        use crate::ipc::{connect_service, Data};
        // Not that of the installed program.
        if cfg!(test) {
            return None;
        }
        let mut c = connect_service(400).await.ok()?;
        c.send(&Data::QrdHostExits(None)).await.ok()?;
        match c.next_timeout(400).await.ok()? {
            Some(Data::QrdHostExits(Some(text))) => Report::parse(&text),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(c: i64) -> End {
        End {
            code: Some(c),
            signal: None,
        }
    }

    fn signal(s: i32) -> End {
        End {
            code: None,
            signal: Some(s),
        }
    }

    #[test]
    fn qrd_exits_a_crash_is_not_a_stop() {
        for (end, windows, kind) in [
            (code(0), false, Kind::Stopped),
            (code(255), false, Kind::Closed),
            (code(0xFFFF_FFFF), true, Kind::Closed),
            (code(-1), true, Kind::Closed),
            (code(139), false, Kind::Crash),
            (code(139), true, Kind::Crash),
            (code(0xC000_0005), true, Kind::Crash),
            (code(0xC000_0409), true, Kind::Crash),
            (code(-1073741819), true, Kind::Crash),
            (signal(6), false, Kind::Crash),
            (signal(9), false, Kind::Killed),
            (code(137), false, Kind::Killed),
            (code(143), false, Kind::Killed),
            (code(1), true, Kind::Killed),
            (code(1), false, Kind::Error),
            (code(EXIT_GAVE_UP as _), false, Kind::Error),
            (code(EXIT_GAVE_UP as _), true, Kind::Error),
            (End::default(), false, Kind::Unknown),
        ] {
            assert_eq!(classify(end, None, windows), kind, "{end:?}");
        }
        // Announced, but it crashed on the way out.
        let said = Some(Kind::Restarted);
        assert_eq!(classify(signal(9), said, false), Kind::Restarted);
        assert_eq!(classify(code(255), said, false), Kind::Restarted);
        assert_eq!(classify(code(139), said, false), Kind::Crash);
        assert_eq!(classify(code(0xC000_0005), said, true), Kind::Crash);
    }

    #[test]
    fn qrd_exits_nobody_saw_it_end() {
        let was = Running {
            since: 0,
            build: 80,
            boot: Some("a".into()),
            leaving: None,
        };
        let same = Some("a");
        assert_eq!(lost(&was, 80, Some("b"), None, true), Kind::Reboot);
        assert_eq!(lost(&was, 81, same, None, true), Kind::Updated);
        assert_eq!(lost(&was, 81, same, Some(signal(15)), false), Kind::Updated);
        assert_eq!(lost(&was, 80, same, None, true), Kind::Stopped);
        assert_eq!(lost(&was, 80, same, None, false), Kind::Unknown);
        let end = |e| lost(&was, 80, same, Some(e), false);
        assert_eq!(end(signal(15)), Kind::Restarted);
        assert_eq!(end(signal(9)), Kind::Killed);
        assert_eq!(end(signal(6)), Kind::Crash);
        assert_eq!(end(code(139)), Kind::Crash);
        // A crash of the old build right before the update is still a crash.
        assert_eq!(lost(&was, 81, same, Some(code(139)), false), Kind::Crash);
        // Not known which boot it was: no restart is made up.
        assert_eq!(lost(&was, 80, None, None, false), Kind::Unknown);
    }

    #[test]
    fn qrd_exits_a_loop_stays_small() {
        let mut b = Book::default();
        let mut lines = 0;
        for i in 0..10_000 {
            let t = 1000 + i / 3;
            b.started(t, 81, None);
            lines += b.ended(t, Kind::Crash, code(139)).is_some() as u32;
        }
        assert_eq!(b.exits.len(), 1);
        assert_eq!((b.exits[0].times, b.in_a_row), (10_000, 10_000));
        assert!(lines <= 110, "{lines}");
        assert!(serde_json::to_string(&b).unwrap().len() < 4096);
        let now = 1000 + 10_000 / 3;
        assert_eq!(b.report(now).unexpected_10min, MAX_RECENT);
        assert_eq!(b.report(now + WINDOW).unexpected_10min, 0);
        // Different ones in turn: still bounded, and the crashes are what is kept.
        for i in 0..200 {
            b.started(i, 81, None);
            b.ended(i, Kind::Restarted, code(i));
            b.started(i, 81, None);
            b.ended(i, Kind::Crash, code(i));
        }
        assert_eq!(b.exits.len(), MAX_EXITS);
        assert!(b.exits.iter().rev().skip(1).all(|e| e.kind == Kind::Crash));
    }

    /// macOS: every process knows only what the one before it has written.
    #[test]
    fn qrd_exits_a_loop_over_many_processes() {
        for (in_memory, times) in [(false, 700), (true, 700)] {
            let mut file = String::new();
            let mut kept = Book::default();
            let mut writes = 0;
            for i in 0..=700 {
                let mut b = if in_memory { kept } else { Book::parse(&file) };
                let t = 1000 + i;
                let logged = b.ended(t, Kind::Crash, code(139)).is_some();
                b.started(t, 81, None);
                if must_store(&b, logged, in_memory) {
                    file = serde_json::to_string(&b).unwrap();
                    writes += 1;
                }
                kept = b;
            }
            assert_eq!((kept.in_a_row, kept.exits[0].times), (times, times));
            assert_eq!(kept.exits[0].up_secs, 1);
            assert_eq!(writes < 20, in_memory, "{writes}");
        }
    }

    #[test]
    fn qrd_exits_in_a_row() {
        let mut b = Book::default();
        let mut one = |from, to, kind| {
            b.started(from, 81, None);
            b.ended(to, kind, End::default());
            b.in_a_row
        };
        assert_eq!(one(0, 5, Kind::Crash), 1);
        assert_eq!(one(5, 9, Kind::Killed), 2);
        // It ran for a while in between.
        assert_eq!(one(9, 9 + WINDOW, Kind::Crash), 1);
        assert_eq!(one(700, 701, Kind::Crash), 2);
        assert_eq!(one(701, 702, Kind::Restarted), 0);
        // The clock went back.
        assert_eq!(one(9000, 100, Kind::Crash), 1);
        // Nothing was running: nothing ended.
        assert_eq!(b.ended(1, Kind::Crash, End::default()), None);
        assert_eq!(b.in_a_row, 1);
    }

    #[test]
    fn qrd_exits_stop_then_another_build_is_an_update() {
        let mut b = Book::default();
        b.started(0, 80, Some("a".into()));
        b.ended(50, Kind::Stopped, End::default());
        assert_eq!(b.service_started(60, 81, Some("a")), None);
        assert_eq!(b.exits[0].kind, Kind::Updated);
        // The service was killed together with it.
        b.started(60, 81, Some("a".into()));
        assert!(b.service_started(70, 81, Some("a")).is_some());
        assert_eq!(b.exits[1].kind, Kind::Stopped);
        b.started(70, 81, Some("a".into()));
        b.service_started(80, 81, Some("b"));
        assert_eq!(b.exits[2].kind, Kind::Reboot);
        assert_eq!(b.in_a_row, 0);
    }

    #[test]
    fn qrd_exits_reads_launchctl() {
        let out = |code: &str, more: &str| {
            format!(
                "gui/501/x = {{\n\tstate = running\n\truns = 4\n\tlast exit code = {code}\n{more}\
                 \n\tpart = {{\n\t\truns = 1\n\t\tlast exit code = 1\n\t}}\n}}\n"
            )
        };
        assert_eq!(launchd_job(&out("139", "")), (false, Some(code(139))));
        assert_eq!(launchd_job(&out("78: EX_CONFIG", "")).1, Some(code(78)));
        assert_eq!(launchd_job(&out("(never exited)", "")).1, None);
        let killed = "\tlast terminating signal = Killed: 9";
        let got = launchd_job(&out("(never exited)", killed));
        assert_eq!(got, (false, Some(signal(9))));
        assert!(launchd_job("x = {\n\truns = 1\n}").0);
        assert_eq!(launchd_job("garbage"), (false, None));
    }

    #[test]
    fn qrd_exits_the_report_tells_no_boot() {
        let mut b = Book::default();
        b.started(0, 81, Some("3f2504e0".into()));
        b.ended(5, Kind::Crash, code(139));
        b.started(6, 81, Some("3f2504e0".into()));
        let text = serde_json::to_string(&b.report(7)).unwrap();
        assert!(!text.contains("3f2504e0"));
        let r = Report::parse(&text).unwrap();
        assert_eq!((r.unexpected_10min, r.in_a_row, r.list.len()), (1, 1, 1));
        assert!(r.line().unwrap().contains("Crash at 1970-01-01 00:00:05Z"));
        // A record from a later build, or spoiled by somebody.
        assert_eq!(Book::parse("{\"exits\":7"), Book::default());
        let odd = r#"{"list":[{"kind":"of_the_future","at":1}]}"#;
        assert_eq!(Report::parse(odd).unwrap().list[0].kind, Kind::Unknown);
    }
}
