//! `qrdesk --status [--json]` and the exit codes of the command line (doc 72 §5).
//!
//! Only reads: it changes no setting, starts nothing and needs no administrator. The answer comes
//! from the running `--server` (`Data::QrdStatus`), because only that process knows whether it is
//! online, and on macOS only its own permissions count. What nobody could tell is `null` and
//! listed in `unknown`; it is never guessed.
//!
//! The text may end up in a ticket or a script's log, so it holds this device's ID but no address,
//! key, password, token, account or other device. What `--server` sends is read into the types
//! below, so that nothing else can get through.
//!
//! `qrdesk --status [--json]` 与命令行的退出码（文档 72 §5）。
//!
//! 只读：不改设置，不启动任何东西，不需要管理员。内容由正在运行的 `--server` 提供
//! （`Data::QrdStatus`）：是否在线只有它知道，macOS 的权限也只有它自己的才算数。谁都说不出的写
//! `null` 并列入 `unknown`，绝不猜。
//!
//! 这段文字可能进工单或脚本日志，所以只有本机编号，没有地址、密钥、密码、令牌、账号和其他设备。
//! `--server` 的应答按下面的类型读入，多出来的内容过不去。

use crate::{
    ipc::{self, Data},
    qrd_host_exits::{self, Report},
};
use hbb_common::{config, config::Config, tokio};
use serde_derive::{Deserialize, Serialize};
use std::{io::Write, sync::mpsc, time::Duration};

pub const OK: i32 = 0;
/// Something went wrong here, or what was to be written was not.
pub const FAILED: i32 = 1;
pub const BAD_ARGUMENT: i32 = 2;
pub const NOT_RUNNING: i32 = 3;
pub const OFFLINE: i32 = 4;
/// Not allowed, or the other process does not answer.
pub const NO_ACCESS: i32 = 5;

/// The whole command. After it the caller is told what is known by then.
const LIMIT: Duration = Duration::from_secs(3);
const CONNECT_MS: u64 = 1000;
const ANSWER_MS: u64 = 1300;

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    schema: u32,
    version: String,
    build: i64,
    id: Option<String>,
    platform: String,
    service: Service,
    host: Host,
    sessions: Option<Sessions>,
    permissions: Permissions,
    update: Update,
    /// How the host process ended before (doc 74 A6).
    exits: Option<Report>,
    unknown: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Service {
    installed: Option<bool>,
    running: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Host {
    running: Option<bool>,
    online: Option<bool>,
    stopped_by_user: Option<bool>,
    servers: Option<Vec<IdServer>>,
}

/// An ID server by its place in the list; its address is not told.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct IdServer {
    index: usize,
    online: Option<bool>,
    latency_ms: Option<i64>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Sessions {
    control: usize,
    view: usize,
    file: usize,
    terminal: usize,
    tunnel: usize,
    web: usize,
}

/// macOS only. The other systems have no such switches, and null says so.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Permissions {
    screen: Option<bool>,
    accessibility: Option<bool>,
    input_monitoring: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Update {
    channel: Option<String>,
    pending_build: Option<i64>,
}

/// What came of asking `--server`.
#[derive(Debug, PartialEq)]
enum Asked {
    Answer(Box<Status>),
    /// Something is there, but it refused or did not answer in time.
    Silent,
    Absent,
}

/// Ends a command-line call. `core_main` can only say "do not open the window", which the program
/// around it turns into success, so whoever failed must end the process itself.
///
/// 结束一次命令行调用。`core_main` 只能表示“不开窗口”，外层程序会把它当成成功，所以失败时要自己
/// 结束进程。
pub fn qrd_cli_exit(code: i32) -> ! {
    std::io::stdout().flush().ok();
    std::io::stderr().flush().ok();
    std::process::exit(code)
}

/// Runs `--status`; `args` are the arguments after it. Never returns, so that no window opens
/// whatever the arguments are.
///
/// 执行 `--status`，`args` 是它后面的参数。绝不返回，所以无论参数是什么都不会打开窗口。
pub fn run(args: &[String]) -> ! {
    #[cfg(windows)]
    attach_console();
    let json = match parse(args) {
        Ok(json) => json,
        Err(bad) => {
            eprintln!("Unknown argument: {bad}\nUsage: --status [--json]");
            qrd_cli_exit(BAD_ARGUMENT);
        }
    };
    let (status, code) = local();
    let text = if json {
        hbb_common::serde_json::to_string(&status).unwrap_or_default()
    } else {
        status.lines()
    };
    // A closed pipe must not turn into a panic, nor into "all is well".
    if text.is_empty() || writeln!(std::io::stdout(), "{text}").is_err() {
        qrd_cli_exit(FAILED);
    }
    match code {
        NOT_RUNNING => eprintln!("QRDesk is not running."),
        OFFLINE => eprintln!("QRDesk is running but not online."),
        NO_ACCESS => eprintln!("QRDesk did not answer, or belongs to another user."),
        _ => {}
    }
    qrd_cli_exit(code)
}

fn parse(args: &[String]) -> Result<bool, &str> {
    let mut json = false;
    for a in args {
        // Windows: an argument may still carry the NUL it was copied with.
        match a.trim_end_matches('\0') {
            "--json" => json = true,
            _ => return Err(a),
        }
    }
    Ok(json)
}

/// The status as this process can get it, and the exit code. At most `LIMIT`, whatever hangs.
///
/// 本进程能取得的状态和退出码。无论哪一步卡住，最多用 `LIMIT`。
pub fn local() -> (Status, i32) {
    // Each part on its own, so that one that hangs does not take the others with it.
    fn start<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> mpsc::Receiver<T> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(f()).ok());
        rx
    }
    let begun = std::time::Instant::now();
    let left = || LIMIT.saturating_sub(begun.elapsed());
    let asked = start(ask);
    let service = start(service);
    let mut asked = asked.recv_timeout(left()).unwrap_or(Asked::Silent);
    // `--server` knows; if it does not run, this is where one wants to see why.
    let exits = match &mut asked {
        Asked::Answer(a) => a.exits.take(),
        _ => None,
    };
    let exits = exits.or_else(|| start(exits_here).recv_timeout(left()).ok().flatten());
    let service = service.recv_timeout(left()).unwrap_or_default();
    finish(asked, service, exits)
}

#[tokio::main(flavor = "current_thread")]
async fn exits_here() -> Option<Report> {
    qrd_host_exits::ask().await
}

fn finish(asked: Asked, service: Service, exits: Option<Report>) -> (Status, i32) {
    let mut s = Status::default();
    let silent = asked == Asked::Silent;
    match asked {
        Asked::Answer(a) => {
            s = *a;
            s.host.running = Some(true);
        }
        Asked::Silent => s.host.running = Some(true),
        Asked::Absent => s.host.running = Some(false),
    }
    s.schema = 1;
    s.version = crate::VERSION.to_owned();
    s.build = crate::qrd_update::build();
    s.platform = std::env::consts::OS.to_owned();
    s.service = service;
    s.exits = exits;
    s.tidy();
    let code = if silent { NO_ACCESS } else { s.code() };
    (s, code)
}

impl Status {
    /// 0 only if a server is known to be reached and sharing is not stopped.
    ///
    /// 只有确知连上了服务器、且没有停止共享，才是 0。
    fn code(&self) -> i32 {
        if self.host.running == Some(false) {
            NOT_RUNNING
        } else if self.host.stopped_by_user == Some(true) || self.host.online == Some(false) {
            OFFLINE
        } else if self.host.online == Some(true) {
            OK
        } else {
            NO_ACCESS
        }
    }

    /// Drops a text that is not what it should be, and lists what is not known.
    ///
    /// 去掉不成样子的文字，并列出不知道的各项。
    fn tidy(&mut self) {
        let word = |s: &String, max: usize| {
            !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        self.id = self.id.take().filter(|v| word(v, 32));
        self.update.channel = self.update.channel.take().filter(|v| word(v, 16));
        let mut missing: Vec<String> = Vec::new();
        let mut check = |name: &str, known: bool| {
            if !known {
                missing.push(name.to_owned());
            }
        };
        check("id", self.id.is_some());
        check("service.installed", self.service.installed.is_some());
        check("service.running", self.service.running.is_some());
        check("host.online", self.host.online.is_some());
        check("host.stopped_by_user", self.host.stopped_by_user.is_some());
        check("host.servers", self.host.servers.is_some());
        check("sessions", self.sessions.is_some());
        let p = &self.permissions;
        check("permissions.screen", p.screen.is_some());
        check("permissions.accessibility", p.accessibility.is_some());
        check("permissions.input_monitoring", p.input_monitoring.is_some());
        check("update.channel", self.update.channel.is_some());
        check("exits", self.exits.is_some());
        self.unknown = missing;
    }

    /// For people; the format may change.
    fn lines(&self) -> String {
        let say = |v: Option<bool>| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let mut out = vec![
            format!(
                "QRDesk {} build {} ({})",
                self.version, self.build, self.platform
            ),
            format!("ID: {}", self.id.as_deref().unwrap_or("unknown")),
            format!(
                "Service: installed {}, running {}",
                say(self.service.installed),
                say(self.service.running)
            ),
            format!(
                "Host: running {}, online {}, stopped by the user {}",
                say(self.host.running),
                say(self.host.online),
                say(self.host.stopped_by_user)
            ),
        ];
        for s in self.host.servers.iter().flatten() {
            let ms = s.latency_ms.map(|v| format!(", {v} ms"));
            out.push(format!(
                "Server {}: online {}{}",
                s.index,
                say(s.online),
                ms.unwrap_or_default()
            ));
        }
        if let Some(s) = &self.sessions {
            out.push(format!(
                "Sessions: control {}, view {}, file {}, terminal {}, tunnel {}, web {}",
                s.control, s.view, s.file, s.terminal, s.tunnel, s.web
            ));
        }
        out.extend(self.exits.as_ref().and_then(|e| e.line()));
        out.join("\n")
    }
}

/// The question to `--server`. As root on macOS and Linux: that of the desktop user, like the
/// other commands.
///
/// 向 `--server` 提问。在 macOS、Linux 上以 root 运行时，问的是桌面用户的 `--server`，与其他命令
/// 一致。
fn ask() -> Asked {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _scope = (crate::platform::is_installed() && crate::platform::is_root())
        .then(ipc::UserMainIpcScope::new);
    match ask_server() {
        Asked::Absent if a_server_runs() => Asked::Silent,
        asked => asked,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn ask_server() -> Asked {
    let mut conn = match ipc::connect(CONNECT_MS, "").await {
        Ok(conn) => conn,
        Err(e) => return no_connection(&e),
    };
    if conn.send(&Data::QrdStatus(None)).await.is_err() {
        return Asked::Silent;
    }
    match conn.next_timeout(ANSWER_MS).await {
        Ok(Some(Data::QrdStatus(Some(text)))) => {
            match hbb_common::serde_json::from_str::<Status>(&text) {
                Ok(s) => Asked::Answer(Box::new(s)),
                Err(_) => Asked::Silent,
            }
        }
        _ => Asked::Silent,
    }
}

/// Nothing to connect to means nobody is there. Anything else (refused, timed out) means somebody
/// is, and that is not the same as "not running".
///
/// 没有可连接的对象才算没有运行；其他错误（被拒绝、超时）说明有进程在，不能说成“没有运行”。
fn no_connection(e: &hbb_common::anyhow::Error) -> Asked {
    use std::io::ErrorKind::{ConnectionRefused, NotFound, PermissionDenied};
    match e.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
        Some(NotFound) | Some(ConnectionRefused) => Asked::Absent,
        Some(PermissionDenied) => Asked::Silent,
        Some(_) => Asked::Silent,
        // As root: no `--server` process was found, or it is not clear which one is meant.
        None if e.to_string().starts_with("No --server") => Asked::Absent,
        None => Asked::Silent,
    }
}

/// Whether `ipc::connect` failed with `e` because there is no `--server` at all.
pub(crate) fn nobody_runs(e: &hbb_common::anyhow::Error) -> bool {
    no_connection(e) == Asked::Absent && !a_server_runs()
}

/// The exit code of `--option <key> <value>` and `--config`, and what to say about it.
///
/// `--option <键> <值>` 和 `--config` 的退出码，以及要说明的话。
pub fn written_code(all: &[ipc::QrdWritten]) -> (i32, Option<&'static str>) {
    use ipc::QrdWritten::*;
    if all.contains(&Unconfirmed) {
        (
            FAILED,
            Some("QRDesk is running but did not confirm the change."),
        )
    } else if all.contains(&ForTheNextStart) {
        (
            NOT_RUNNING,
            Some("QRDesk is not running. Written; takes effect when QRDesk starts."),
        )
    } else {
        (OK, None)
    }
}

/// Ends the command unless the change was confirmed.
pub fn finish_written(all: &[ipc::QrdWritten]) {
    let (code, text) = written_code(all);
    if let Some(text) = text {
        eprintln!("{text}");
        qrd_cli_exit(code);
    }
}

/// Another user's `--server` listens where this user cannot look, so ask the process list.
///
/// 别的用户的 `--server` 监听在本用户看不到的地方，所以要看进程列表。
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn a_server_runs() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    // Not one in a container on this machine.
    #[cfg(target_os = "linux")]
    return !hbb_common::qrd_linux_procs::own(hbb_common::qrd_linux_procs::PROC.as_ref(), |p| {
        lists_a_server(&p.line(), &exe.to_string_lossy())
    })
    .is_empty();
    #[cfg(target_os = "macos")]
    let out = std::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "args="])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    #[cfg(target_os = "macos")]
    out.is_ok_and(|o| lists_a_server(&String::from_utf8_lossy(&o.stdout), &exe.to_string_lossy()))
}

#[cfg(windows)]
fn a_server_runs() -> bool {
    // One pipe name for all users: `ask_server` has already seen it.
    false
}

#[cfg_attr(windows, allow(dead_code))]
fn lists_a_server(processes: &str, exe: &str) -> bool {
    let start = format!("{exe} --server");
    processes
        .lines()
        .any(|l| l.trim_end() == start || l.starts_with(&format!("{start} ")))
}

fn service() -> Service {
    #[cfg(target_os = "macos")]
    let installed = Some(crate::platform::is_installed_daemon(false));
    #[cfg(target_os = "linux")]
    let installed = {
        let name = crate::get_app_name().to_lowercase();
        let dirs = ["/etc", "/usr/lib", "/lib"];
        let there =
            |d: &&str| std::path::Path::new(&format!("{d}/systemd/system/{name}.service")).exists();
        Some(dirs.iter().any(there))
    };
    #[cfg(windows)]
    let installed = crate::platform::windows::qrd_service_installed();
    #[cfg(windows)]
    let running = Some(crate::platform::is_self_service_running());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let running = service_answers();
    Service { installed, running }
}

/// Whether root's channel is there. A socket somebody else opened does not count.
///
/// root 的通道是否存在。别人打开的套接字不算。
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::main(flavor = "current_thread")]
async fn service_answers() -> Option<bool> {
    match ipc::connect_service(CONNECT_MS).await {
        Ok(_) => Some(true),
        Err(e) => match no_connection(&e) {
            Asked::Absent => Some(false),
            _ => None,
        },
    }
}

/// `--server`'s part of the answer. Whoever may ask has been checked when it connected.
///
/// 由 `--server` 填写的部分。谁能提问，在对方连接时已经核对过。
pub async fn answer() -> String {
    let permissions = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(permissions),
    );
    let (permissions, exits) = tokio::join!(permissions, qrd_host_exits::ask());
    let mut s = Status {
        id: Some(Config::get_id()),
        permissions: permissions.ok().and_then(|p| p.ok()).unwrap_or_default(),
        sessions: Some(sessions()),
        exits,
        ..Default::default()
    };
    let list: Vec<_> = Config::get_rendezvous_servers()
        .iter()
        .map(|h| crate::check_port(h, config::RENDEZVOUS_PORT))
        .collect();
    s.host.servers = Some(id_servers(&list, Config::qrd_online_of));
    s.host.online = Some(config::get_online_state() > 0);
    s.host.stopped_by_user = Some(config::option2bool(
        "stop-service",
        &Config::get_option("stop-service"),
    ));
    (s.update.channel, s.update.pending_build) = crate::qrd_update::status_part();
    hbb_common::serde_json::to_string(&s).unwrap_or_default()
}

/// `latency_us`: microseconds, 0 or less when the server does not answer, None when this process
/// has not asked it (with the session broker, root does).
///
/// `latency_us`：微秒；不大于 0 表示服务器没有应答，None 表示本进程没有问过它（启用会话代理时由
/// root 联系服务器）。
fn id_servers(list: &[String], latency_us: impl Fn(&str) -> Option<i64>) -> Vec<IdServer> {
    list.iter()
        .enumerate()
        .map(|(index, host)| {
            let us = latency_us(host);
            IdServer {
                index,
                online: us.map(|v| v > 0),
                latency_ms: us.filter(|v| *v > 0).map(|v| (v + 500) / 1000),
            }
        })
        .collect()
}

fn permissions() -> Permissions {
    #[cfg(target_os = "macos")]
    return Permissions {
        screen: Some(crate::platform::is_can_screen_recording(false)),
        accessibility: Some(crate::platform::is_process_trusted(false)),
        input_monitoring: Some(crate::platform::is_can_input_monitoring(false)),
    };
    #[cfg(not(target_os = "macos"))]
    Default::default()
}

fn sessions() -> Sessions {
    use crate::server::AuthConnType::*;
    let mut s = Sessions::default();
    for c in crate::server::AUTHED_CONNS.lock().unwrap().iter() {
        *match c.conn_type {
            Remote => &mut s.control,
            ViewCamera => &mut s.view,
            FileTransfer | WebFiles => &mut s.file,
            Terminal => &mut s.terminal,
            PortForward => &mut s.tunnel,
            Web => &mut s.web,
        } += 1;
    }
    s
}

/// A window program has no console of its own. Uses the caller's, unless the output already goes
/// to a file or a pipe: that must stay as it is.
///
/// 图形程序自己没有控制台，借用调用者的；输出已重定向到文件或管道时绝不改动。
#[cfg(windows)]
fn attach_console() {
    use winapi::um::{
        fileapi::GetFileType,
        handleapi::INVALID_HANDLE_VALUE,
        processenv::GetStdHandle,
        winbase::{FILE_TYPE_UNKNOWN, STD_OUTPUT_HANDLE},
        wincon::{AttachConsole, ATTACH_PARENT_PROCESS},
    };
    // SAFETY: none of the three takes a pointer; the handle is only looked at, and only if there
    // is one. Runs before any other thread of this process uses the standard handles.
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        let redirected =
            !out.is_null() && out != INVALID_HANDLE_VALUE && GetFileType(out) != FILE_TYPE_UNKNOWN;
        if !redirected {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hbb_common::serde_json::{from_str, to_string, Value};

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn answered(online: Option<bool>, stopped: Option<bool>) -> Asked {
        Asked::Answer(Box::new(Status {
            id: Some("123456789".into()),
            host: Host {
                online,
                stopped_by_user: stopped,
                ..Default::default()
            },
            ..Default::default()
        }))
    }

    #[test]
    fn qrd_status_takes_no_other_argument() {
        assert_eq!(parse(&args(&[])), Ok(false));
        assert_eq!(parse(&args(&["--json"])), Ok(true));
        assert_eq!(parse(&args(&["--json\0"])), Ok(true));
        assert_eq!(parse(&args(&["--jsn"])), Err("--jsn"));
        assert_eq!(parse(&args(&["--json", "x"])), Err("x"));
        assert_eq!(parse(&args(&["--server"])), Err("--server"));
    }

    #[test]
    fn qrd_status_codes() {
        let yes = Some(true);
        let no = Some(false);
        for (asked, code, running) in [
            (answered(yes, no), OK, true),
            (answered(no, no), OFFLINE, true),
            (answered(yes, yes), OFFLINE, true),
            // Not known is never success.
            (answered(None, no), NO_ACCESS, true),
            (Asked::Silent, NO_ACCESS, true),
            (Asked::Absent, NOT_RUNNING, false),
        ] {
            let (s, got) = finish(asked, Service::default(), None);
            assert_eq!(got, code, "{s:?}");
            assert_eq!(s.host.running, Some(running));
        }
    }

    #[test]
    fn qrd_status_what_is_not_known_is_null_and_listed() {
        let (s, _) = finish(Asked::Absent, Service::default(), None);
        let v: Value = from_str(&to_string(&s).unwrap()).unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["build"], crate::qrd_update::build());
        assert!(v["id"].is_null() && v["sessions"].is_null());
        let unknown = v["unknown"].as_array().unwrap();
        for name in ["id", "sessions", "host.online", "permissions.screen"] {
            assert!(unknown.contains(&name.into()), "{name}");
        }
        assert!(!unknown.contains(&"host.running".into()));
        assert!(!to_string(&s).unwrap().contains('\n'));
    }

    /// Whatever the other side says, only the listed fields get out.
    #[test]
    fn qrd_status_lets_nothing_else_through() {
        let text = r#"{"id":"rs.example.com:41116","key":"c2VjcmV0","schema":9,"version":"x",
            "host":{"online":true,"password":"hunter2","servers":[{"index":0,"online":true,
            "latency_ms":12,"host":"rs.example.com"}]},"update":{"channel":"token abc"}}"#;
        let s: Status = from_str(text).unwrap();
        let (s, code) = finish(Asked::Answer(Box::new(s)), Service::default(), None);
        let out = to_string(&s).unwrap() + &s.lines();
        for bad in ["example", "c2VjcmV0", "hunter2", "token", "password"] {
            assert!(!out.contains(bad), "{bad} in {out}");
        }
        assert_eq!((code, s.schema), (OK, 1));
        assert_eq!(s.host.servers.unwrap()[0].latency_ms, Some(12));
    }

    #[test]
    fn qrd_status_servers_by_place_only() {
        let list = args(&["a.example.com:1", "b.example.com:1", "c.example.com:1"]);
        let got = id_servers(&list, |h| match h {
            "a.example.com:1" => Some(12_400),
            "b.example.com:1" => Some(-1),
            _ => None,
        });
        assert_eq!(
            got.iter()
                .map(|s| (s.index, s.online, s.latency_ms))
                .collect::<Vec<_>>(),
            [
                (0, Some(true), Some(12)),
                (1, Some(false), None),
                (2, None, None)
            ]
        );
    }

    #[test]
    fn qrd_status_refused_is_not_absent() {
        use std::io::{Error, ErrorKind};
        let kind = |k: ErrorKind| no_connection(&Error::from(k).into());
        assert_eq!(kind(ErrorKind::NotFound), Asked::Absent);
        assert_eq!(kind(ErrorKind::ConnectionRefused), Asked::Absent);
        assert_eq!(kind(ErrorKind::PermissionDenied), Asked::Silent);
        assert_eq!(kind(ErrorKind::TimedOut), Asked::Silent);
    }

    #[test]
    fn qrd_status_a_setting_is_confirmed_or_not() {
        use ipc::QrdWritten::*;
        for (all, code) in [
            (vec![Confirmed, Confirmed], OK),
            (vec![ForTheNextStart], NOT_RUNNING),
            (vec![Unconfirmed], FAILED),
            // It was started or stopped in between: not all of it is certain.
            (vec![ForTheNextStart, Confirmed], NOT_RUNNING),
            (vec![ForTheNextStart, Unconfirmed], FAILED),
        ] {
            let (got, text) = written_code(&all);
            assert_eq!((got, text.is_some()), (code, code != OK), "{all:?}");
        }
        assert!(written_code(&[ForTheNextStart])
            .1
            .unwrap()
            .contains("Written"));
    }

    #[test]
    fn qrd_status_sees_the_server_of_another_user() {
        let exe = "/Applications/QRDesk.app/Contents/MacOS/QRDesk";
        let ps = |l: &str| lists_a_server(&format!("/sbin/launchd\n{l}\n"), exe);
        assert!(ps(&format!("{exe} --server")));
        assert!(!ps(&format!("{exe} --service")));
        assert!(!ps(&format!("{exe} --server-x")));
        assert!(!ps("/tmp/other --server"));
        assert!(!ps(&format!("grep {exe} --server")));
    }

    /// Runs one test function of this program as a program of its own, with a home and a name of
    /// its own, so that it cannot meet the installed QRDesk. Exit code and output.
    pub(crate) fn run_alone(test: &str, mode: &str) -> (Option<i32>, String, std::path::PathBuf) {
        // One for each call: tests run side by side, and each removes its own at the end.
        static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let home =
            std::env::temp_dir().join(format!("qrd-alone-{mode}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env("QRD_TEST_ALONE", mode)
            .env("HOME", &home)
            .env("QRD_TEST_CONFIG_ROOT", home.join("qrd"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        #[cfg(unix)]
        let sockets = config::qrd_ipc_parent_dir(
            &format!("QRDeskAlone{}", child.id()),
            Some(&home.join("qrd")),
            // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
            unsafe { hbb_common::libc::geteuid() },
            "",
        );
        let out = child.wait_with_output().unwrap();
        // Its socket stays behind when it ends itself.
        #[cfg(unix)]
        {
            let left = std::fs::remove_dir_all(&sockets).is_ok();
            assert_eq!(left, mode == "live", "{sockets}");
        }
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.status.code(), text, home)
    }

    /// In the program that `run_alone` started: what to do; None anywhere else. `live`: with the
    /// main channel of a `--server` that has no server to talk to.
    pub(crate) fn alone() -> Option<String> {
        let mode = std::env::var("QRD_TEST_ALONE").ok()?;
        let name = format!("QRDeskAlone{}", std::process::id());
        *config::APP_NAME.write().unwrap() = name;
        if mode == "live" {
            std::thread::spawn(|| ipc::start("").ok());
            std::thread::sleep(Duration::from_millis(800));
        }
        Some(mode)
    }

    #[test]
    fn qrd_status_alone() {
        match alone().as_deref() {
            None => {}
            // A setting while no `--server` runs. Only the way there: nothing is written.
            Some("option") => {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let written = rt.block_on(ipc::qrd_hand_over_options(Default::default()));
                finish_written(&[written]);
            }
            Some("bad") => run(&args(&["--jsn"])),
            Some("text") => run(&[]),
            Some(_) => run(&args(&["--json"])),
        }
    }

    #[test]
    fn qrd_status_ends_the_program_with_its_code() {
        let run = |mode| {
            let (code, text, home) = run_alone("qrd_status::tests::qrd_status_alone", mode);
            std::fs::remove_dir_all(home).ok();
            (code, text)
        };
        assert_eq!(run("bad").0, Some(BAD_ARGUMENT));
        assert_eq!(run("option").0, Some(NOT_RUNNING));
        let (code, text) = run("text");
        assert_eq!(code, Some(NOT_RUNNING));
        assert!(text.contains("Host: running no"), "{text}");
        let (code, text) = run("absent");
        assert_eq!(code, Some(NOT_RUNNING));
        let v: Value = from_str(&text[text.find('{').unwrap()..]).unwrap();
        assert_eq!(v["host"]["running"], false);
        let (code, text) = run("live");
        assert_eq!(code, Some(OFFLINE), "{text}");
        let v: Value = from_str(&text[text.find('{').unwrap()..]).unwrap();
        assert_eq!(
            (&v["host"]["running"], &v["host"]["online"]),
            (&true.into(), &false.into())
        );
        assert!(v["id"].is_string() && v["sessions"]["control"] == 0, "{v}");
    }

    #[test]
    fn qrd_status_the_answer_has_no_address() {
        let text = tokio::runtime::Runtime::new().unwrap().block_on(answer());
        let v: Value = from_str(&text).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        let mut expected = args(&[
            "schema",
            "version",
            "build",
            "id",
            "platform",
            "service",
            "host",
            "sessions",
            "permissions",
            "update",
            "exits",
            "unknown",
        ]);
        expected.sort();
        assert_eq!(keys, expected);
        assert!(!text.contains("41116"));
    }
}
