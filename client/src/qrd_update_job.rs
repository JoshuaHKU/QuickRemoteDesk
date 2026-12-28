//! The order of a Windows update (`--update`) and what keeps it from getting stuck: time limits
//! for calls that may never answer, one update at a time, and a way back at every step. What each
//! step does is in `platform/windows/qrd_update_host.rs`; nothing here but `has_ended` is Windows
//! code, so it is tested everywhere.
//!
//! Background: on a computer whose print service hung, `EnumPrinters` never returned. The update
//! had closed the windows by then and asked for the printer before it stopped the service, so it
//! stayed there, without a word in the log, until the watchdog ended it.
//!
//! Windows 升级（`--update`）的步骤次序，以及怎样不会卡住：可能永远不返回的调用都有时限；同一时
//! 间只有一次升级；每一步都能退回。各步具体做什么在 `platform/windows/qrd_update_host.rs`；本文件
//! 除 `has_ended` 外不含 Windows 代码，因此在任何平台上都能测试。
//!
//! 起因：有一台电脑的打印服务卡死，`EnumPrinters` 不返回。当时升级先关了窗口，在停服务之前去查打印
//! 机，于是停在那里，日志里什么也没有，直到被看门狗结束。

use hbb_common::{
    bail, log,
    sysinfo::{Pid, Process, System},
    ResultType,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicIsize, AtomicU8, Ordering},
        mpsc::{channel, RecvTimeoutError, Sender},
        Arc, Condvar, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

// ------------------------------------------------------------------ calls that may never answer

/// How long a question to the print service may take. A working one answers in milliseconds.
pub const ASK_LIMIT: Duration = Duration::from_secs(5);
/// The same on the thread that draws the window.
pub const ASK_LIMIT_UI: Duration = Duration::from_secs(2);
/// Adding or removing the printer, which includes installing its driver.
pub const PRINTER_LIMIT: Duration = Duration::from_secs(120);

const RUNNING: u8 = 0;
const ANSWERED: u8 = 1;
const GIVEN_UP: u8 = 2;

/// Puts calls to one outside service on a thread of their own and stops waiting for them after a
/// while. The thread cannot be ended, so while one is still held there, later calls are not made.
///
/// 把对某个外部服务的调用放到单独的线程，超过时限就不再等。线程没有办法结束，所以只要还有一个卡
/// 在里面，后面的调用就不再发出，直接按“没有回应”处理。
pub struct Asker {
    held: AtomicIsize,
}

/// Runs when the call is over, also after a panic.
struct Over {
    state: Arc<AtomicU8>,
    asker: &'static Asker,
}

impl Drop for Over {
    fn drop(&mut self) {
        if self.state.swap(ANSWERED, Ordering::SeqCst) == GIVEN_UP {
            self.asker.held.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Asker {
    pub const fn new() -> Self {
        Self {
            held: AtomicIsize::new(0),
        }
    }

    /// The answer of `f`, or `None`: not within `limit`, or not asked because an earlier call has
    /// not come back.
    pub fn ask<T: Send + 'static>(
        &'static self,
        limit: Duration,
        what: &str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        if self.held.load(Ordering::SeqCst) > 0 {
            log::warn!("{what}: not asked, an earlier call has not come back");
            return None;
        }
        let state = Arc::new(AtomicU8::new(RUNNING));
        let (tx, rx) = channel();
        let over = Over {
            state: state.clone(),
            asker: self,
        };
        let spawned = std::thread::Builder::new().spawn(move || {
            let _over = over;
            tx.send(f()).ok();
        });
        if let Err(e) = spawned {
            log::error!("{what}: no thread: {e}");
            return None;
        }
        match rx.recv_timeout(limit) {
            Ok(v) => Some(v),
            Err(RecvTimeoutError::Disconnected) => {
                log::error!("{what}: ended without an answer");
                None
            }
            Err(RecvTimeoutError::Timeout) => {
                self.held.fetch_add(1, Ordering::SeqCst);
                if state.swap(GIVEN_UP, Ordering::SeqCst) == ANSWERED {
                    // It came back just now.
                    self.held.fetch_sub(1, Ordering::SeqCst);
                    return rx.try_recv().ok();
                }
                log::warn!("{what}: no answer within {limit:?}, going on without it");
                None
            }
        }
    }
}

/// The printer step (`--install-remote-printer`, `--uninstall-remote-printer`): the print service
/// is asked something simple first, so that one that hangs costs seconds.
///
/// 打印机步骤：先问打印服务一个简单的问题，卡死时只损失几秒；没有回应就不做。
pub fn printer_step(
    asker: &'static Asker,
    what: &str,
    limits: (Duration, Duration),
    probe: impl FnOnce() + Send + 'static,
    job: impl FnOnce() -> ResultType<()> + Send + 'static,
) -> ResultType<()> {
    if asker.ask(limits.0, "print service", probe).is_none() {
        bail!("{what} skipped: the print service does not answer");
    }
    match asker.ask(limits.1, what, job) {
        Some(r) => r,
        None => bail!("{what}: not finished within {:?}", limits.1),
    }
}

// ------------------------------------------------------------------ one update at a time

/// An update older than this is not coming back: longer than [`Limits::TOTAL`], the way back and
/// the printer together. One that is still restoring must not be ended: the service would stay
/// stopped.
///
/// 超过这个时间的升级程序才算卡死，必须大于总时限、退回时限与打印机步骤之和：正在恢复的不能结束，否则
/// 服务会一直停着。
const STALE_SECS: u64 = 1200;

/// Why an update was not started; also the end of the key of its text, `qrd_update_`.
pub const STILL_RUNNING: &str = "still_running";

/// What is left of the previous update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Previous {
    None,
    Running,
    /// Long past every limit (a build without them): these may be ended.
    Stale(Vec<u32>),
}

/// Judges the ages, in seconds, of the `--update` processes found, with their pids.
fn previous_of(found: &[(u32, u64)]) -> Previous {
    if found.is_empty() {
        Previous::None
    } else if found.iter().any(|(_, age)| *age < STALE_SECS) {
        Previous::Running
    } else {
        Previous::Stale(found.iter().map(|(pid, _)| *pid).collect())
    }
}

/// `QRDesk.exe --update`, or the installer (`QRDesk-….exe --update`) that unpacks it.
fn is_update_process(name: &str, cmd: &[String], app: &str) -> bool {
    name.to_lowercase().starts_with(&app.to_lowercase())
        && cmd.get(1).is_some_and(|a| a == "--update")
}

fn update_processes(app: &str) -> Vec<(u32, u64)> {
    let me = std::process::id();
    System::new_all()
        .processes()
        .iter()
        .filter(|(pid, p)| {
            pid.as_u32() != me
                && is_update_process(p.name(), p.cmd(), app)
                && !has_ended(pid.as_u32())
        })
        .map(|(pid, p)| (pid.as_u32(), p.run_time()))
        .collect()
}

/// Whether an earlier update is still at work. One that is long dead is ended here.
///
/// 上一次升级是否还在进行。早已超过所有时限的（没有时限的旧版本留下的）在这里结束掉。
pub fn previous_running(app: &str, watch: Option<&Watch>) -> bool {
    if watch.is_some_and(|w| w.is_on()) {
        return true;
    }
    match previous_of(&update_processes(app)) {
        Previous::None => false,
        Previous::Running => true,
        Previous::Stale(pids) => {
            log::warn!("update: ending {pids:?}, left over from an earlier update");
            end_processes(app, pids.into_iter().map(Pid::from_u32).collect(), true).is_err()
        }
    }
}

/// Whether the installer that was started is still there (also while it unpacks).
pub fn installer_alive(app: &str) -> bool {
    !update_processes(app).is_empty()
}

/// Whether the process is over. Windows keeps its number and its name for as long as anybody holds
/// a handle to it, so that they are there does not mean that it runs; ending it is then refused.
///
/// 进程是否已经结束。Windows 上只要还有人拿着它的句柄，进程号和名字就一直查得到，这不表示它还在
/// 运行；这时再去结束它会被拒绝。
fn has_ended(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use winapi::um::{
            handleapi::CloseHandle, processthreadsapi::OpenProcess, synchapi::WaitForSingleObject,
            winbase::WAIT_OBJECT_0, winnt::SYNCHRONIZE,
        };
        // SAFETY: the handle is checked, used only here and closed once.
        unsafe {
            let h = OpenProcess(SYNCHRONIZE, 0, pid);
            if h.is_null() {
                // Not there, or not ours to ask: whoever looks for it by name finds out.
                return false;
            }
            let ended = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
            CloseHandle(h);
            ended
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

/// What is found under a process number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    /// Nothing, or a process that is over.
    Gone,
    /// Another program has that number now.
    Other,
    Ours,
}

/// Ends one process. It may end by itself at any moment, also between `look` and `kill`, and may
/// take a moment to end after it was told to: only one that is still there after `patience` is a
/// failure.
fn end_one(
    mut look: impl FnMut() -> Found,
    kill: impl FnOnce() -> bool,
    patience: Duration,
) -> Result<Found, ()> {
    match look() {
        Found::Ours => {}
        other => return Ok(other),
    }
    let killed = kill();
    let start = Instant::now();
    loop {
        if look() != Found::Ours {
            return Ok(Found::Ours);
        }
        if start.elapsed() >= patience {
            // It was told to end, and ends when Windows is done with it.
            return if killed { Ok(Found::Ours) } else { Err(()) };
        }
        std::thread::sleep(Duration::from_millis(50).min(patience));
    }
}

/// Ends the processes `pids`, all named `name` (or beginning with it). One that is gone already is
/// what was wanted; a number that now belongs to another program is left alone.
///
/// 结束 `pids` 这些进程。已经自己退出的不算失败；进程号已经被别的程序用上的，不动它。
pub fn end_processes(name: &str, pids: Vec<Pid>, prefix: bool) -> ResultType<()> {
    let name = name.to_lowercase();
    let ours = |p: &Process| {
        let n = p.name().to_lowercase();
        n == name || prefix && n.starts_with(&name)
    };
    for pid in pids {
        let look = || {
            let mut s = System::new();
            if !s.refresh_process(pid) || has_ended(pid.as_u32()) {
                return Found::Gone;
            }
            match s.process(pid) {
                Some(p) if ours(p) => Found::Ours,
                Some(_) => Found::Other,
                None => Found::Gone,
            }
        };
        let kill = || {
            let mut s = System::new();
            s.refresh_process(pid) && s.process(pid).is_some_and(|p| ours(p) && p.kill())
        };
        match end_one(look, kill, Duration::from_secs(3)) {
            Ok(Found::Ours) => {}
            Ok(Found::Gone) => log::info!("process {pid} had ended by itself"),
            Ok(Found::Other) => log::info!("process {pid} is another program now, left alone"),
            Err(()) => bail!("Failed to end process {pid}"),
        }
    }
    Ok(())
}

/// Whether two paths of a program are the same, as Windows sees it.
fn same_program(a: &Path, b: &Path) -> bool {
    let plain = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
    };
    !a.as_os_str().is_empty() && plain(a) == plain(b)
}

/// Those of `pids` that run the program file `exe`, and not another one of the same name.
pub fn running_from(pids: Vec<Pid>, exe: &Path) -> Vec<Pid> {
    pids.into_iter()
        .filter(|pid| {
            let mut s = System::new();
            s.refresh_process(*pid) && s.process(*pid).is_some_and(|p| same_program(p.exe(), exe))
        })
        .collect()
}

// ------------------------------------------------------------------ commands that can be ended

/// The commands of an update that run now, if any. Once `stop` was called no more are begun: the
/// way back must not have them run beside it.
///
/// 升级当前正在执行的批处理。调用 `stop` 之后不再开始新的：退回时不能让它们还在旁边改文件。
pub struct Commands(Mutex<(bool, Option<u32>)>);

impl Commands {
    pub const fn new() -> Self {
        Self(Mutex::new((false, None)))
    }

    fn lock(&self) -> MutexGuard<'_, (bool, Option<u32>)> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stopped(&self) -> bool {
        self.lock().0
    }

    /// Tells that process `pid` was started for them. False: it must be ended right away.
    pub fn started(&self, pid: u32) -> bool {
        let mut s = self.lock();
        if s.0 {
            return false;
        }
        s.1 = Some(pid);
        true
    }

    /// Before the handle of the process is closed, so that its number cannot mean another one.
    pub fn ended(&self) {
        self.lock().1 = None;
    }

    /// Ends what runs, with `end`, and lets nothing begin any more.
    pub fn stop(&self, end: impl FnOnce(u32)) {
        let mut s = self.lock();
        s.0 = true;
        if let Some(pid) = s.1 {
            end(pid);
        }
    }
}

/// What a program writes, when it ends within `limit`; whatever its exit code.
pub fn output_within(cmd: &mut std::process::Command, limit: Duration) -> ResultType<String> {
    use std::{io::Read, process::Stdio};
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let (tx, rx) = channel();
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut s = String::new();
            out.read_to_string(&mut s).ok();
            tx.send(s).ok();
        });
    }
    let r = rx.recv_timeout(limit);
    // It has closed its output, or takes too long.
    child.kill().ok();
    child.wait().ok();
    r.map_err(|_| hbb_common::anyhow::anyhow!("not finished within {limit:?}"))
}

/// How many are connected, from the answer of `--status --json`; `None` when it does not say.
pub fn sessions_of(status: &str) -> Option<u64> {
    let v: hbb_common::serde_json::Value = hbb_common::serde_json::from_str(status).ok()?;
    let s = v.get("sessions")?.as_object()?;
    if s.is_empty() {
        return None;
    }
    s.values().map(|n| n.as_u64()).sum()
}

/// Waits until `count` says that nobody is connected; false when that did not happen within
/// `limit`. Not known is not "nobody".
///
/// 等到没有人连接为止；等满 `limit` 返回 false。问不出来不能当作没有人。
pub fn wait_idle(mut count: impl FnMut() -> Option<u64>, every: Duration, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        if count() == Some(0) {
            return true;
        }
        if start.elapsed() + every > limit {
            return false;
        }
        std::thread::sleep(every);
    }
}

/// Runs a program of the system to its end, or for `limit`.
pub fn run_within(cmd: &mut std::process::Command, limit: Duration) -> ResultType<i32> {
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st.code().unwrap_or(-1));
        }
        if start.elapsed() >= limit {
            child.kill().ok();
            child.wait().ok();
            bail!("not finished within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ------------------------------------------------------------------ the watchdog

/// How an update that did not succeed left the installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing was touched: there is nothing to restore.
    Unchanged,
    /// Files may have been replaced: the old ones have to come back.
    Failed,
}

/// A few small files in the update directory, between the updater, the watchdog task and the server
/// that started them: `watching` is there while the watchdog waits, `outcome` tells it not to wait
/// any longer, `restoring` is there while it copies the old files back, `ready` says that it has
/// started, `restored` that every old file is back and the service was started. `updater` names the
/// updater at work. Without `watching` (an update started by an older build, or by hand) there is
/// nobody to tell.
///
/// 更新目录里的几个小文件，供升级程序、看门狗任务和启动它们的服务端进程互相通知：`watching` 在看门
/// 狗等待期间存在；`outcome` 告诉它不用再等；`restoring` 在它复制旧文件期间存在；`ready` 表示它已开始运行；
/// `restored` 表示旧文件已全部恢复、服务已启动。`updater` 记着正在工作的升级程序。没有 `watching`（由旧版本或手工启动的升级）就没有人可通知。
#[derive(Clone, Debug)]
pub struct Watch {
    dir: PathBuf,
}

pub const WATCHING_FILE: &str = "watching";
pub const OUTCOME_FILE: &str = "outcome";
pub const RESTORING_FILE: &str = "restoring";
pub const READY_FILE: &str = "ready";
pub const RESTORED_FILE: &str = "restored";
pub const UPDATER_FILE: &str = "updater";
const NO_ROOM_FILE: &str = "no-room";

/// Whether something is at `p`. A file that Windows is still deleting, or that somebody holds,
/// cannot be looked at; that does not mean that it is gone.
///
/// `p` 是否存在。Windows 上正在被删除或被占用的文件会打不开，这不等于已经没有了。
fn there(p: &Path) -> bool {
    match std::fs::metadata(p) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

impl Watch {
    /// `dir` must be the secured update directory.
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn watching(&self) -> PathBuf {
        self.dir.join(WATCHING_FILE)
    }

    pub fn outcome(&self) -> PathBuf {
        self.dir.join(OUTCOME_FILE)
    }

    pub fn ready(&self) -> PathBuf {
        self.dir.join(READY_FILE)
    }

    pub fn restored(&self) -> PathBuf {
        self.dir.join(RESTORED_FILE)
    }

    /// This process is the updater at work; it listens to a watchdog, or is one's owner.
    pub fn claim(&self) {
        let p = self.dir.join(UPDATER_FILE);
        if let Err(e) = std::fs::write(p, std::process::id().to_string()) {
            log::error!("update: cannot note who is at work: {e}");
        }
    }

    /// The updater that was at work last; it may be gone.
    fn claimed_by(&self) -> Option<u32> {
        std::fs::read_to_string(self.dir.join(UPDATER_FILE))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// Whether another updater that uses these files (b83 or later) runs now.
    pub fn is_claimed(&self, app: &str) -> bool {
        self.claimed_by()
            .is_some_and(|pid| update_processes(app).iter().any(|(p, _)| *p == pid))
    }

    /// The updater found no room, and has said so to whoever started it.
    pub fn set_no_room(&self, e: &NoRoom) {
        if let Err(e) = std::fs::write(self.dir.join(NO_ROOM_FILE), e.to_string()) {
            log::error!("update: cannot tell that there is no room: {e}");
        }
    }

    pub fn no_room(&self) -> Option<NoRoom> {
        NoRoom::parse(&std::fs::read_to_string(self.dir.join(NO_ROOM_FILE)).ok()?)
    }

    pub fn restoring(&self) -> PathBuf {
        self.dir.join(RESTORING_FILE)
    }

    /// Before the watchdog task is started.
    pub fn arm(&self) -> std::io::Result<()> {
        let _ = std::fs::remove_file(self.outcome());
        let _ = std::fs::remove_file(self.restoring());
        let _ = std::fs::remove_file(self.ready());
        let _ = std::fs::remove_file(self.restored());
        let _ = std::fs::remove_file(self.dir.join(NO_ROOM_FILE));
        // Made anew: its time tells an abandoned one.
        let _ = std::fs::remove_file(self.watching());
        std::fs::write(self.watching(), b"")
    }

    /// The task could not be started, was taken back, or its work was done without it.
    pub fn disarm(&self) {
        let _ = std::fs::remove_file(self.watching());
        let _ = std::fs::remove_file(self.restoring());
        let _ = std::fs::remove_file(self.ready());
    }

    /// A watchdog waits; it renews the time of the file while it does. An old one is left from a
    /// computer that was switched off meanwhile.
    pub fn is_on(&self) -> bool {
        for _ in 0..5 {
            match std::fs::metadata(self.watching()).and_then(|m| m.modified()) {
                Ok(t) => return t.elapsed().map_or(true, |a| a.as_secs() < STALE_SECS),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
                // Held by somebody for a moment.
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        false
    }

    /// A watchdog that waits has begun to restore the files in `install`, or an updater has begun
    /// to replace them. Whoever ended the watchdog now would leave a mixture of two builds.
    ///
    /// 看门狗已开始恢复，或升级程序已开始替换文件。这时结束看门狗会留下新旧混合的文件。
    pub fn is_half_way(&self, install: &Path) -> bool {
        self.is_on()
            && (there(&self.restoring()) || there(&install.join(crate::qrd_update::UPGRADING_FILE)))
    }

    /// What the updater told.
    pub fn told(&self) -> Option<Outcome> {
        let s = std::fs::read_to_string(self.outcome()).ok()?;
        match s.split_whitespace().next()? {
            "unchanged" => Some(Outcome::Unchanged),
            "failed" => Some(Outcome::Failed),
            _ => None,
        }
    }

    /// Tells the watchdog. The process id is for the one process it must not end while it
    /// restores: the updater still has to open the windows again.
    pub fn tell(&self, o: Outcome) -> bool {
        if !self.is_on() {
            return false;
        }
        let word = match o {
            Outcome::Unchanged => "unchanged",
            Outcome::Failed => "failed",
        };
        let text = format!("{word} {}", std::process::id());
        for _ in 0..5 {
            match std::fs::write(self.outcome(), &text) {
                Ok(()) => return true,
                Err(e) => log::error!("update: the watchdog could not be told: {e}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// Waits until the watchdog runs.
    pub fn wait_ready(&self, limit: Duration) -> bool {
        let start = Instant::now();
        while !self.ready().exists() {
            if start.elapsed() >= limit {
                return false;
            }
            std::thread::sleep(Duration::from_millis(200).min(limit / 4));
        }
        true
    }

    /// Waits until the watchdog has restored the old files: `begin` for it to start copying, `whole`
    /// for all of it. True only when it says that they are back; that its marks are gone is not
    /// enough, for it removes them one after the other, and also when it could not restore
    /// everything. A mark left behind does not hold this up for longer.
    ///
    /// 等看门狗恢复旧文件。只有它明确写下“已恢复”才返回 true：标记不在了不算数，它是一个一个删的，
    /// 没能全部恢复时也会删。
    pub fn wait_restored(&self, begin: Duration, whole: Duration) -> bool {
        let start = Instant::now();
        let mut begun = false;
        loop {
            // In this order: it says so before it takes the mark away.
            let on = there(&self.watching());
            if there(&self.restored()) {
                return true;
            }
            begun |= there(&self.restoring());
            if !on || start.elapsed() >= if begun { whole } else { begin } {
                return false;
            }
            std::thread::sleep(Duration::from_millis(200).min(begin / 4));
        }
    }
}

/// Whether a build up to 82 started this updater: `from` is the build being replaced, 0 when that
/// is not known. `watched`: a watchdog that listens is there, which may be that of another updater.
pub fn started_by_old_build(from: i64, watched: bool) -> bool {
    match from {
        0 => !watched,
        n => n < 83,
    }
}

/// How waiting for the installer ended, when it did not end this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotInstalled {
    /// Nothing was changed.
    Unchanged(&'static str),
    /// Not known; whoever starts next finds out (`after_start`).
    Unknown(&'static str),
}

/// The server that started the installer waits here; a successful update ends it meanwhile.
/// It comes back only when that did not happen. `installer_alive` is asked every `every`.
///
/// 启动安装程序的服务端进程在这里等；升级顺利时它会在等待中被替换掉。只有没装上才会返回，界面可以
/// 马上说明；等满 `limit` 也返回，不会一直停在“安装中”。
pub fn follow(
    watch: &Watch,
    limit: Duration,
    every: Duration,
    mut installer_alive: impl FnMut() -> bool,
) -> NotInstalled {
    let start = Instant::now();
    let (mut missing, mut over) = (0, 0);
    while start.elapsed() < limit {
        std::thread::sleep(every);
        match watch.told() {
            Some(Outcome::Unchanged) => {
                return NotInstalled::Unchanged("the installer stopped before it changed anything")
            }
            // The watchdog ends this process and restores the files.
            told => {
                if !watch.is_on() {
                    over += 1;
                    if over >= 3 {
                        return NotInstalled::Unknown(
                            "the update is over, but nothing replaced this",
                        );
                    }
                    continue;
                }
                if told.is_some() {
                    continue;
                }
            }
        }
        // The updater ends this process before it replaces a file. One that is gone, without a
        // word, while this process lives has not got that far. Asked a few times: between the
        // installer and the program it unpacks there may be a moment with neither.
        missing = if installer_alive() { 0 } else { missing + 1 };
        if missing >= 3 {
            watch.tell(Outcome::Unchanged);
            return NotInstalled::Unchanged("the installer ended without doing anything");
        }
    }
    NotInstalled::Unknown("no sign of an end of the update")
}

// ------------------------------------------------------------------ the steps

/// What the steps do on this computer.
pub trait Host: Send + Sync + 'static {
    /// Ends the main window and the tray icon.
    fn close_windows(&self) -> ResultType<()>;
    /// Stops the service and copies the files.
    fn copy(&self) -> ResultType<()>;
    /// Compares the installed files with those that were to be copied.
    fn check(&self) -> ResultType<()>;
    /// Records the new version and starts the service.
    fn finish(&self) -> ResultType<()>;
    /// What may fail without failing the update (the printer).
    fn extras(&self);
    /// A watchdog this updater has started by itself.
    fn watch(&self) -> Option<Watch>;
    /// Ends the commands that run, and lets no more begin.
    fn stop_commands(&self);
    /// Copies the backup of the old files back and starts the service, in place of a watchdog that
    /// is not there, does not listen (one of an older build) or did not finish. True when the old
    /// files are known to be there again.
    fn put_back(&self) -> bool;
    /// Starts the service from the files that are there, when nothing else is left to do.
    fn start_service(&self);
    /// Opens the window and the tray icon that were there before.
    fn reopen(&self);
}

/// Time limits of one update.
#[derive(Clone, Copy)]
pub struct Limits {
    pub total: Duration,
    /// For the watchdog to begin putting the old files back.
    pub restore: Duration,
    /// For it to finish.
    pub restored: Duration,
    /// For the commands of a step to be ended, and again for the step to end after that.
    pub leave: Duration,
    /// For the way back on the other thread, all of it.
    pub way_back: Duration,
    /// Between two attempts to copy.
    pub retry: Duration,
}

impl Limits {
    /// Less than the watchdog waits (7 minutes from about when the update starts).
    pub const TOTAL: Duration = Duration::from_secs(360);
    /// For stopping the service and copying, and for starting it.
    pub const COPY: Duration = Duration::from_secs(120);
    pub const FINISH: Duration = Duration::from_secs(60);

    // The steps of `Host::put_back` on Windows.
    /// One command to the task scheduler; there are two tasks.
    pub const TASK: Duration = Duration::from_secs(10);
    /// Stopping and starting the service, ending the programs: each.
    pub const SHORT: Duration = Duration::from_secs(15);
    /// For the service to end what it has started.
    pub const ENDING: Duration = Duration::from_secs(3);
    /// All rounds of copying, and comparing, together.
    pub const PUT_BACK_FILES: Duration = Duration::from_secs(150);
    /// Between two rounds, for a file that is in use. Within the limit above.
    pub const PAUSE: Duration = Duration::from_secs(2);
    /// Waiting for the windows to be open again.
    pub const REOPEN: Duration = Duration::from_secs(5);

    /// The longest way back: every step at its limit. It has to stay below `way_back`, or the
    /// process ends in the middle of it, with the service stopped. A step added to
    /// `Host::put_back` belongs here, too.
    ///
    /// 退回最长要多久：每一步都用满时限。必须小于 `way_back`，否则进程会在恢复半途退出，服务也停着。
    /// `Host::put_back` 里新增步骤时，这里也要加上。
    pub fn longest_way_back(&self) -> Duration {
        let put_back = Self::TASK * 2      // the watchdogs are ended
            + Self::SHORT * 2              // the service, the programs
            + Self::ENDING
            + Self::PUT_BACK_FILES
            + Self::TASK * 2               // the watchdogs go, or begin anew
            + Self::SHORT; // the service again
        self.leave * 2 + self.restore.max(self.restored) + put_back + Self::REOPEN
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: Self::TOTAL,
            restore: Duration::from_secs(90),
            restored: Duration::from_secs(240),
            leave: Duration::from_secs(15),
            way_back: Duration::from_secs(660),
            retry: Duration::from_secs(2),
        }
    }
}

/// How far an update has got; decides the way back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Step {
    /// Asking about this computer; everything is as it was.
    Asking,
    Closing,
    Copying,
    Finishing,
    Done,
}

/// The step and whether the way back (or the end) was begun belong together, under one lock:
/// nobody enters a step once somebody else goes back.
///
/// 当前步骤与“是否已开始退回”必须在同一把锁下：一旦有人开始退回，另一个线程不能再进入下一步。
struct State {
    step: Step,
    settled: bool,
    /// The way back is done.
    over: bool,
    /// The main thread is inside a step.
    busy: bool,
}

struct Job<H: Host, D> {
    host: std::sync::OnceLock<H>,
    watch: Option<Watch>,
    /// Called when nothing was changed, after the windows are open again.
    unchanged: D,
    limits: Limits,
    state: Mutex<State>,
    changed: Condvar,
}

impl<H: Host, D: Fn() + Send + Sync + 'static> Job<H, D> {
    /// The watchdog that listens, whoever started it.
    fn watch(&self) -> Option<Watch> {
        self.watch
            .clone()
            .or_else(|| self.host.get().and_then(|h| h.watch()))
    }

    /// Ends the commands that run. Not even that may hold up the way back.
    ///
    /// 结束正在跑的批处理。连这一步也不能把退回卡住。
    fn stop_commands(self: &Arc<Self>) {
        let (tx, rx) = channel();
        let job = self.clone();
        std::thread::spawn(move || {
            if let Some(h) = job.host.get() {
                h.stop_commands();
            }
            tx.send(()).ok();
        });
        if rx.recv_timeout(self.limits.leave).is_err() {
            log::error!("update: the commands could not be ended in time");
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn at(&self) -> Step {
        self.lock().step
    }

    /// Waits until `done`, at most for `limit`.
    fn wait(&self, limit: Duration, done: impl Fn(&State) -> bool) -> bool {
        let (s, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| !done(s))
            .unwrap_or_else(|e| e.into_inner());
        done(&s)
    }

    /// Enters `step` and does `f`, unless the way back has begun.
    fn step<T>(&self, step: Step, f: impl FnOnce() -> ResultType<T>) -> ResultType<T> {
        {
            let mut s = self.lock();
            if s.settled {
                bail!("given up before {step:?}");
            }
            if s.step != step {
                log::info!("update: {step:?}");
            }
            s.step = step;
            s.busy = true;
        }
        let r = f();
        self.lock().busy = false;
        self.changed.notify_all();
        r
    }

    fn go(&self, prepare: impl FnOnce() -> ResultType<H>) -> ResultType<()> {
        // Everything that has to be asked comes before the first window is closed.
        let host = self.step(Step::Asking, prepare)?;
        let host = self.host.get_or_init(|| host);
        self.step(Step::Closing, || host.close_windows())?;
        self.step(Step::Copying, || host.copy())?;
        if let Err(e) = self.step(Step::Copying, || host.check()) {
            // A program that was still ending keeps its files a moment longer.
            log::warn!("update: {e}; copying once more");
            std::thread::sleep(self.limits.retry);
            self.step(Step::Copying, || host.copy())?;
            self.step(Step::Copying, || host.check())?;
        }
        self.step(Step::Finishing, || host.finish())?;
        self.step(Step::Done, || Ok(()))
    }

    /// The way back, or the end; only once. False when the other thread did it, which is then
    /// done, too.
    ///
    /// 退回（或正常结束），只做一次。另一个线程已经在做时，等它做完再返回 false：先返回会让进程
    /// 退出，恢复文件、打开窗口就做不完了。
    fn settle(self: &Arc<Self>) -> bool {
        let step = {
            let mut s = self.lock();
            if s.settled {
                drop(s);
                if !self.wait(self.limits.way_back, |s| s.over) {
                    log::error!("update: the way back takes too long");
                }
                return false;
            }
            s.settled = true;
            s.step
        };
        if step != Step::Done {
            self.stop_commands();
            if !self.wait(self.limits.leave, |s| !s.busy) {
                log::error!("update: {step:?} does not end; going back all the same");
            }
        }
        match step {
            Step::Asking | Step::Closing => {
                if let Some(w) = self.watch() {
                    w.tell(Outcome::Unchanged);
                }
            }
            Step::Copying | Step::Finishing => self.restore(),
            Step::Done => {}
        }
        if step != Step::Asking {
            if let Some(h) = self.host.get() {
                h.reopen();
            }
        }
        if matches!(step, Step::Asking | Step::Closing) {
            (self.unchanged)();
        }
        self.lock().over = true;
        self.changed.notify_all();
        true
    }

    /// The old files have to come back, and the service has to run.
    fn restore(&self) {
        let watch = self.watch();
        if let Some(w) = &watch {
            if w.tell(Outcome::Failed) && w.wait_restored(self.limits.restore, self.limits.restored)
            {
                log::info!("update: the previous files are back");
                return;
            }
            log::error!("update: the watchdog did not restore the files");
        }
        let Some(h) = self.host.get() else { return };
        if h.put_back() {
            log::info!("update: the previous files were put back from here");
            if let Some(w) = &watch {
                w.disarm();
            }
        } else {
            h.start_service();
        }
    }
}

/// Runs one update: asks first, closes the windows only then, and whatever happens after that,
/// opens them again. When `limits.total` is over, says where it was held up, goes the way back and
/// calls `out_of_time`, which is to end the process. `unchanged` is called last when nothing
/// was changed.
///
/// 执行一次升级：先把要问的都问完，才关窗口；从那以后无论发生什么，都会重新打开窗口。总时限到了，
/// 在日志里写明卡在哪一步，退回，然后调用 `out_of_time`（结束本进程）。
pub fn run<H: Host>(
    watch: Option<Watch>,
    limits: Limits,
    unchanged: impl Fn() + Send + Sync + 'static,
    prepare: impl FnOnce() -> ResultType<H>,
    out_of_time: impl FnOnce() + Send + 'static,
) -> ResultType<()> {
    let job = Arc::new(Job {
        host: std::sync::OnceLock::new(),
        watch,
        unchanged,
        limits,
        state: Mutex::new(State {
            step: Step::Asking,
            settled: false,
            over: false,
            busy: false,
        }),
        changed: Condvar::new(),
    });
    let late = job.clone();
    let deadline = Deadline::start(limits.total, move || {
        let held_up = late.at();
        late.settle();
        if late.at() == Step::Done {
            // It was done just in time.
            return;
        }
        log::error!(
            "update: not finished within {:?}, held up at {held_up:?}",
            limits.total
        );
        out_of_time();
    });
    let r = job.go(prepare);
    if let Err(e) = &r {
        log::error!("update: failed at {:?}: {e}", job.at());
    }
    let mine = job.settle();
    // What follows has limits of its own and must not be cut off.
    drop(deadline);
    r?;
    if !mine && job.at() != Step::Done {
        bail!("out of time");
    }
    // Last: the windows do not wait for it.
    if let Some(h) = job.host.get() {
        h.extras();
    }
    Ok(())
}

/// Calls `f` after `limit`, unless dropped before.
struct Deadline(Option<Sender<()>>);

impl Deadline {
    fn start(limit: Duration, f: impl FnOnce() + Send + 'static) -> Self {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            if rx.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
                f();
            }
        });
        Self(Some(tx))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.0.take();
    }
}

// ------------------------------------------------------------------ whether the files were copied

/// What the installation puts into its folder itself, in lower case: `src` has its own only if it
/// is a copy of an installed folder, and need not be the same. `brokers` are the programs of the
/// privacy mode, which come from Windows (`copy_exe_cmd`).
///
/// 安装过程自己放进安装目录的文件（小写）。只有从别处拷来的安装目录里才会有它们，内容不必相同。`brokers` 是
/// 隐私模式用的程序，来自 Windows 本身（`copy_exe_cmd`）。
pub fn made_here(app: &str, brokers: &[&str]) -> Vec<String> {
    let own = [
        // Made anew by `install_me`.
        format!("Uninstall {app}.lnk"),
        // Only there while an update copies.
        crate::qrd_update::UPGRADING_FILE.to_owned(),
    ];
    let brokers = brokers.iter().map(|b| b.to_string());
    own.into_iter()
        .chain(brokers)
        .map(|n| n.to_lowercase())
        .collect()
}

/// Compares every file under `src` with the one under `dst`. `exe` is the name of the program file
/// in `src`, installed as `app_exe`; `skip` are the names of [`made_here`].
///
/// 逐个核对 `src` 下的文件与 `dst` 下的是否一致。XCOPY 用了 `/C`，出错也会继续，不能凭它的返回值
/// 认定已经复制完成。
pub fn check_copied(
    src: &Path,
    dst: &Path,
    exe: &str,
    app_exe: &str,
    skip: &[String],
) -> ResultType<usize> {
    let mut bad: Vec<String> = Vec::new();
    let mut count = 0;
    let mut dirs = vec![PathBuf::new()];
    while let Some(rel) = dirs.pop() {
        for e in std::fs::read_dir(src.join(&rel))? {
            let e = e?;
            let name = e.file_name();
            let kind = e.file_type()?;
            if kind.is_dir() {
                dirs.push(rel.join(&name));
                continue;
            }
            let text = name.to_string_lossy();
            let top = rel.as_os_str().is_empty();
            if !kind.is_file() || (top && skip.contains(&text.to_lowercase())) {
                continue;
            }
            count += 1;
            let to = if top && text.eq_ignore_ascii_case(exe) {
                dst.join(app_exe)
            } else {
                dst.join(&rel).join(&name)
            };
            if !same_content(&e.path(), &to) {
                bad.push(rel.join(&name).display().to_string());
            }
        }
    }
    if count == 0 {
        bail!("no files in {}", src.display());
    }
    if !bad.is_empty() {
        bad.sort();
        return Err(NotCopied { bad, count }.into());
    }
    Ok(count)
}

/// These files are missing or not the new ones.
#[derive(Debug)]
pub struct NotCopied {
    bad: Vec<String>,
    count: usize,
}

impl NotCopied {
    const SHOWN: usize = 5;

    fn shown(&self) -> &[String] {
        &self.bad[..self.bad.len().min(Self::SHOWN)]
    }
}

impl std::fmt::Display for NotCopied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (n, of, shown) = (self.bad.len(), self.count, self.shown().join(", "));
        write!(f, "{n} of {of} files were not copied: {shown}")
    }
}

impl std::error::Error for NotCopied {}

/// What the user is told about it: `text` with the files in the place of `{}`, one in a line.
pub fn incomplete_text(text: &str, err: &hbb_common::anyhow::Error) -> String {
    let files = match err.downcast_ref::<NotCopied>() {
        Some(e) => {
            let more = if e.bad.len() > NotCopied::SHOWN {
                "\n..."
            } else {
                ""
            };
            e.shown().join("\n") + more
        }
        None => err.to_string(),
    };
    text.replace("{}", &files)
}

/// Both can be read and hold the same bytes.
fn same_content(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    let open = |p: &Path| std::fs::File::open(p);
    let (Ok(a), Ok(b)) = (open(a), open(b)) else {
        return false;
    };
    let len = |f: &std::fs::File| f.metadata().map(|m| m.len()).ok();
    if len(&a).is_none() || len(&a) != len(&b) {
        return false;
    }
    const PART: u64 = 1 << 20;
    let (mut x, mut y) = (Vec::new(), Vec::new());
    let (mut a, mut b) = (a, b);
    loop {
        x.clear();
        y.clear();
        if a.by_ref().take(PART).read_to_end(&mut x).is_err()
            || b.by_ref().take(PART).read_to_end(&mut y).is_err()
            || x != y
        {
            return false;
        }
        if x.is_empty() {
            return true;
        }
    }
}

mod backup;
pub use backup::*;

#[cfg(test)]
mod tests;
