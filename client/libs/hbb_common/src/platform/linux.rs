use crate::ResultType;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use users::{get_current_uid, get_user_by_uid, os::unix::UserExt};

use sctk::{
    output::OutputData,
    output::{OutputHandler, OutputState},
    reexports::client::protocol::wl_output::WlOutput,
    reexports::client::{globals, Proxy},
    reexports::client::{Connection, QueueHandle},
    registry::{ProvidesRegistryState, RegistryState},
};

lazy_static::lazy_static! {
    pub static ref DISTRO: Distro = Distro::new();
}

// to-do: There seems to be some runtime issue that causes the audit logs to be generated.
// We may need to fix this and remove this workaround in the future.
//
// We use the pre-search method to find the command path to avoid the audit logs on some systems.
// No idea why the audit logs happen.
// Though the audit logs may disappear after rebooting.
//
// See https://github.com/rustdesk/rustdesk/discussions/11959
//
// `ausearch -x /usr/share/rustdesk/rustdesk` will return
// ...
// time->Tue Jun 24 10:40:43 2025
// type=PROCTITLE msg=audit(1750776043.446:192757): proctitle=2F7573722F62696E2F727573746465736B002D2D73657276696365
// type=PATH msg=audit(1750776043.446:192757): item=0 name="/usr/local/bin/sh" nametype=UNKNOWN cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
// type=CWD msg=audit(1750776043.446:192757): cwd="/"
// type=SYSCALL msg=audit(1750776043.446:192757): arch=c000003e syscall=59 success=no exit=-2 a0=7fb7dbd22da0 a1=1d65f2c0 a2=7ffc25193360 a3=7ffc25194ec0 items=1 ppid=172208 pid=267565 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="rustdesk" exe="/usr/share/rustdesk/rustdesk" subj=unconfined key="processos_criados"
// ----
// time->Tue Jun 24 10:40:43 2025
// type=PROCTITLE msg=audit(1750776043.446:192758): proctitle=2F7573722F62696E2F727573746465736B002D2D73657276696365
// type=PATH msg=audit(1750776043.446:192758): item=0 name="/usr/sbin/sh" nametype=UNKNOWN cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
// ...
lazy_static::lazy_static! {
    pub static ref CMD_LOGINCTL: String = find_cmd_path("loginctl");
    pub static ref CMD_PS: String = find_cmd_path("ps");
    pub static ref CMD_SH: String = find_cmd_path("sh");
}

pub const DISPLAY_SERVER_WAYLAND: &str = "wayland";
pub const DISPLAY_SERVER_X11: &str = "x11";
pub const DISPLAY_DESKTOP_KDE: &str = "KDE";

pub const XDG_CURRENT_DESKTOP: &str = "XDG_CURRENT_DESKTOP";

pub struct Distro {
    pub name: String,
    pub version_id: String,
}

impl Distro {
    fn new() -> Self {
        let name = run_cmds("awk -F'=' '/^NAME=/ {print $2}' /etc/os-release")
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .to_string();
        let version_id = run_cmds("awk -F'=' '/^VERSION_ID=/ {print $2}' /etc/os-release")
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .to_string();
        Self { name, version_id }
    }
}

fn find_cmd_path(cmd: &'static str) -> String {
    let test_cmd = format!("/bin/{}", cmd);
    if std::path::Path::new(&test_cmd).exists() {
        return test_cmd;
    }
    let test_cmd = format!("/usr/bin/{}", cmd);
    if std::path::Path::new(&test_cmd).exists() {
        return test_cmd;
    }
    if let Ok(output) = Command::new("which").arg(cmd).output() {
        if output.status.success() {
            return String::from_utf8_lossy(&output.stdout).trim().to_string();
        }
    }
    cmd.to_string()
}

// Deprecated. Use `hbb_common::platform::linux::is_kde_session()` instead for now.
// Or we need to set the correct environment variable in the server process.
#[inline]
pub fn is_kde() -> bool {
    if let Ok(env) = std::env::var(XDG_CURRENT_DESKTOP) {
        env == DISPLAY_DESKTOP_KDE
    } else {
        false
    }
}

// Don't use `hbb_common::platform::linux::is_kde()` here.
// It's not correct in the server process.
pub fn is_kde_session() -> bool {
    use crate::qrd_linux_procs;
    // kded5, kded6. Not one in a container.
    let numbered = |line: &str| {
        line.match_indices("kded")
            .any(|(i, k)| line[i + k.len()..].starts_with(|c: char| c.is_ascii_digit()))
    };
    let proc = std::path::Path::new(qrd_linux_procs::PROC);
    !qrd_linux_procs::own(proc, |p| numbered(&p.line())).is_empty()
}

#[inline]
pub fn is_gdm_user(username: &str) -> bool {
    // QRDesk (doc 36 A.13): GDM 49+ runs its greeter as `gdm-greeter` (and `gdm-greeter-N`
    // for further seats); Ubuntu 26.04 has it. Without this the greeter counted as a user
    // session and a `--server` was started for it with a full user environment.
    username == "gdm" || username == "sddm" || is_gdm_greeter_user(username)
    // || username == "lightgdm"
}

#[inline]
fn is_gdm_greeter_user(username: &str) -> bool {
    username == "gdm-greeter"
        || username.strip_prefix("gdm-greeter-").map_or(false, |n| {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
        })
}

#[inline]
pub fn is_desktop_wayland() -> bool {
    get_display_server() == DISPLAY_SERVER_WAYLAND
}

#[inline]
pub fn is_x11_or_headless() -> bool {
    !is_desktop_wayland()
}

// -1
const INVALID_SESSION: &str = "4294967295";

pub fn get_display_server() -> String {
    // Check for forced display server environment variable first
    if let Ok(forced_display) = std::env::var("RUSTDESK_FORCED_DISPLAY_SERVER") {
        return forced_display;
    }

    // Check if `loginctl` can be called successfully
    if run_loginctl(None).is_err() {
        return DISPLAY_SERVER_X11.to_owned();
    }

    let mut session = get_values_of_seat0(&[0])[0].clone();
    if session.is_empty() {
        // loginctl has not given the expected output.  try something else.
        if let Ok(sid) = std::env::var("XDG_SESSION_ID") {
            // could also execute "cat /proc/self/sessionid"
            session = sid;
        }
        if session.is_empty() {
            session = run_cmds("cat /proc/self/sessionid").unwrap_or_default();
            if session == INVALID_SESSION {
                session = "".to_owned();
            }
        }
    }
    if session.is_empty() {
        std::env::var("XDG_SESSION_TYPE").unwrap_or("x11".to_owned())
    } else {
        get_display_server_of_session(&session)
    }
}

pub fn get_display_server_of_session(session: &str) -> String {
    let mut display_server = if let Ok(output) =
        run_loginctl(Some(vec!["show-session", "-p", "Type", session]))
    // Check session type of the session
    {
        String::from_utf8_lossy(&output.stdout)
            .replace("Type=", "")
            .trim_end()
            .into()
    } else {
        "".to_owned()
    };
    if display_server.is_empty() || display_server == "tty" || display_server == "unspecified" {
        if let Ok(sestype) = std::env::var("XDG_SESSION_TYPE") {
            if !sestype.is_empty() {
                return sestype.to_lowercase();
            }
        }
        display_server = "x11".to_owned();
    }
    display_server.to_lowercase()
}

#[inline]
fn line_values(indices: &[usize], line: &str) -> Vec<String> {
    indices
        .into_iter()
        .map(|idx| line.split_whitespace().nth(*idx).unwrap_or("").to_owned())
        .collect::<Vec<String>>()
}

#[inline]
pub fn get_values_of_seat0(indices: &[usize]) -> Vec<String> {
    _get_values_of_seat0(indices, true)
}

#[inline]
pub fn get_values_of_seat0_with_gdm_wayland(indices: &[usize]) -> Vec<String> {
    _get_values_of_seat0(indices, false)
}

// Ignore "3 sessions listed."
fn ignore_loginctl_line(line: &str) -> bool {
    line.contains("sessions") || line.split(" ").count() < 4
}

fn _get_values_of_seat0(indices: &[usize], ignore_gdm_wayland: bool) -> Vec<String> {
    if let Ok(output) = run_loginctl(None) {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if ignore_loginctl_line(line) {
                continue;
            }
            if line.contains("seat0") {
                if let Some(sid) = line.split_whitespace().next() {
                    if is_active(sid) {
                        if ignore_gdm_wayland {
                            if is_gdm_user(line.split_whitespace().nth(2).unwrap_or(""))
                                && get_display_server_of_session(sid) == DISPLAY_SERVER_WAYLAND
                            {
                                continue;
                            }
                        }
                        return line_values(indices, line);
                    }
                }
            }
        }

        // some case, there is no seat0 https://github.com/rustdesk/rustdesk/issues/73
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if ignore_loginctl_line(line) {
                continue;
            }
            if let Some(sid) = line.split_whitespace().next() {
                if is_active(sid) {
                    // QRDesk (doc 36 A.13): the raw Type. `get_display_server_of_session` turns
                    // "tty" and "unspecified" into "x11" (or $XDG_SESSION_TYPE), so upstream's
                    // tty/unspecified check below it never fired: with seat0 at the greeter, GDM's
                    // seatless manager session ("unspecified") or an SSH login ("tty") was taken
                    // as an X11 desktop, and the server captured an empty Xwayland.
                    let d = session_type_raw(sid);
                    if d != DISPLAY_SERVER_WAYLAND && d != DISPLAY_SERVER_X11 {
                        continue;
                    }
                    if ignore_gdm_wayland {
                        if is_gdm_user(line.split_whitespace().nth(2).unwrap_or(""))
                            && d == DISPLAY_SERVER_WAYLAND
                        {
                            continue;
                        }
                    }
                    return line_values(indices, line);
                }
            }
        }
    }

    line_values(indices, "")
}

/// `loginctl show-session -p Type` as it is (lowercase), without the x11 fallback of
/// `get_display_server_of_session`.
fn session_type_raw(sid: &str) -> String {
    run_loginctl(Some(vec!["show-session", "-p", "Type", sid]))
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .trim_start_matches("Type=")
                .to_lowercase()
        })
        .unwrap_or_default()
}

/// QRDesk (doc 36 A.13): the first active graphical session of a logged-in (non-greeter) user
/// that has no seat, e.g. the headless session GNOME Remote Login (gnome-remote-desktop) gives an
/// RDP client. Used when seat0 only shows the greeter. Same `indices` as `get_values_of_seat0`.
pub fn get_values_of_seatless_user_session(indices: &[usize]) -> Vec<String> {
    if let Ok(output) = run_loginctl(None) {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if ignore_loginctl_line(line) {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(sid), Some(_uid), Some(user)) = (it.next(), it.next(), it.next()) else {
                continue;
            };
            if is_gdm_user(user) {
                continue;
            }
            if let Ok(o) = run_loginctl(Some(vec![
                "show-session",
                "-p",
                "Type",
                "-p",
                "Class",
                "-p",
                "State",
                "-p",
                "Seat",
                sid,
            ])) {
                if is_seatless_graphical_user(&String::from_utf8_lossy(&o.stdout)) {
                    return line_values(indices, line);
                }
            }
        }
    }
    line_values(indices, "")
}

/// `loginctl show-session -p Type -p Class -p State -p Seat` output of an active, seatless,
/// graphical user session. Reads `Type` itself: `get_display_server_of_session` turns a tty
/// (an SSH login) into "x11".
fn is_seatless_graphical_user(props: &str) -> bool {
    let get = |k: &str| {
        props
            .lines()
            .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    matches!(get("Type").as_str(), "wayland" | "x11")
        && get("Class") == "user"
        && get("State") == "active"
        && get("Seat").is_empty()
}

pub fn is_active(sid: &str) -> bool {
    if let Ok(output) = run_loginctl(Some(vec!["show-session", "-p", "State", sid])) {
        String::from_utf8_lossy(&output.stdout).contains("active")
    } else {
        false
    }
}

pub fn is_active_and_seat0(sid: &str) -> bool {
    if let Ok(output) = run_loginctl(Some(vec!["show-session", sid])) {
        String::from_utf8_lossy(&output.stdout).contains("State=active")
            && String::from_utf8_lossy(&output.stdout).contains("Seat=seat0")
    } else {
        false
    }
}

// Check both "Lock" and "Switch user"
pub fn is_session_locked(sid: &str) -> bool {
    if let Ok(output) = run_loginctl(Some(vec!["show-session", sid, "--property=LockedHint"])) {
        String::from_utf8_lossy(&output.stdout).contains("LockedHint=yes")
    } else {
        false
    }
}

// **Note** that the return value here, the last character is '\n'.
// Use `run_cmds_trim_newline()` if you want to remove '\n' at the end.
pub fn run_cmds(cmds: &str) -> ResultType<String> {
    let output = std::process::Command::new(CMD_SH.as_str())
        .args(vec!["-c", cmds])
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub fn run_cmds_trim_newline(cmds: &str) -> ResultType<String> {
    let output = std::process::Command::new(CMD_SH.as_str())
        .args(vec!["-c", cmds])
        .output()?;
    let out = String::from_utf8_lossy(&output.stdout);
    Ok(if out.ends_with('\n') {
        out[..out.len() - 1].to_string()
    } else {
        out.to_string()
    })
}

/// Where systemd-logind keeps a file for each session.
const LOGIND_SESSIONS: &str = "/run/systemd/sessions";

thread_local! {
    /// Within [`asking_logind`]: whether a call of `loginctl` has failed.
    static LOGINCTL_FAILED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static FAKE_LOGINCTL: std::cell::RefCell<Option<(Vec<String>, PathBuf)>> =
        const { std::cell::RefCell::new(None) };
}

/// How long [`asking_logind`] waits for one call. An answer takes a few milliseconds; by itself
/// `loginctl` gives up after 25 s only.
const LOGINCTL_LIMIT: Duration = Duration::from_secs(3);

/// For tests: `command` instead of `loginctl`, and `sessions` instead of the folder of logind, in this
/// thread alone.
#[doc(hidden)]
pub fn use_fake_loginctl(command: Vec<String>, sessions: PathBuf) {
    FAKE_LOGINCTL.with(|f| *f.borrow_mut() = Some((command, sessions)));
}

/// What `ask` finds out with `loginctl`, or `None` if a call failed. The functions here take a failure
/// for an empty answer, as if nobody were logged in; whoever acts on that has to know the difference.
/// After a failure no further call is made: each may take [`LOGINCTL_LIMIT`].
///
/// `ask` 用 `loginctl` 问到的结果；其中有一次调用失败就返回 `None`。这里的各个函数把失败当成空的回答，看上去就像
/// 没有人登录；要据此行动的调用者必须分得清。失败之后不再继续调用：每次都可能要等满 [`LOGINCTL_LIMIT`]。
pub fn asking_logind<T>(ask: impl FnOnce() -> T) -> Option<T> {
    LOGINCTL_FAILED.with(|f| f.set(Some(false)));
    let answer = ask();
    let failed = LOGINCTL_FAILED.with(|f| f.replace(None));
    (failed == Some(false)).then_some(answer)
}

/// Whether `loginctl` could not tell. It also reports an error when asked about a session that has
/// ended, and that is an answer: the file of the session is gone then.
///
/// `loginctl` 是否没能回答。问的会话已经结束时它同样报错，但那是回答：这时会话的文件已经不在。
fn could_not_tell(
    out: &std::io::Result<std::process::Output>,
    args: &[&str],
    sessions: &Path,
) -> bool {
    match out {
        Ok(o) if o.status.success() => false,
        Ok(_) if args.first() == Some(&"show-session") => {
            args[1..].iter().any(|a| sessions.join(a).exists())
        }
        _ => true,
    }
}

/// Calls `loginctl`. A failure is noted for [`asking_logind`].
pub fn run_loginctl(args: Option<Vec<&str>>) -> std::io::Result<std::process::Output> {
    let failed = LOGINCTL_FAILED.with(|f| f.get());
    if failed == Some(true) {
        return Err(std::io::ErrorKind::Other.into());
    }
    let out = call_loginctl(args.clone(), failed.map(|_| LOGINCTL_LIMIT));
    if failed.is_some() {
        let args = args.unwrap_or_default();
        let fake = FAKE_LOGINCTL.with(|f| f.borrow().as_ref().map(|f| f.1.clone()));
        let sessions = fake.unwrap_or_else(|| LOGIND_SESSIONS.into());
        let failed = could_not_tell(&out, &args, &sessions);
        LOGINCTL_FAILED.with(|f| f.set(Some(failed)));
    }
    out
}

/// How much longer than `limit` the child may take to be gone after the time was up: the
/// group has been asked to end, and this is only the wait for what cannot be hurried.
///
/// 时间到之后再给子进程这么多时间消失：进程组已被要求结束，这只是在等催不动的部分。
const GONE_AFTER: Duration = Duration::from_secs(2);

/// Ends the group that `child` was started in. The child may have left the pipe to a grandchild and be
/// gone itself. Only before it was waited for: until then nobody else can have its number.
///
/// 结束 `child` 所在的整个进程组：它可能把管道留给了孙进程，自己已经不在了。只能在收尸之前调用：在那之前
/// 它的编号不会给别人。
fn end_group(child: &std::process::Child) {
    let id = child.id() as libc::pid_t;
    // SAFETY: only numbers; see above for whose they are. 安全性：只传数字；是谁的编号见上。
    unsafe {
        libc::kill(-id, libc::SIGKILL);
        libc::kill(id, libc::SIGKILL);
    }
}

/// `Command::output`, ended after `limit`. The child runs in a group of its own: when the
/// time is up the whole group is asked to go — a grandchild that holds the pipe would keep
/// the reader waiting otherwise — and the child itself is waited for only a little longer,
/// never without end. Whatever is still there then is ended too, also a child that had closed its
/// output long before.
///
/// `Command::output`，到 `limit` 为止。子进程单独成组：时间一到整组一起结束——不然占着管道的孙进程
/// 会让读取线程一直等——子进程本身也只再等一小会儿，绝不无限等。到那时还在的也一并结束，包括早就关掉了
/// 输出却没有退出的子进程。
fn output_within(
    cmd: &mut std::process::Command,
    limit: Option<Duration>,
) -> std::io::Result<std::process::Output> {
    use std::{io::Read, os::unix::process::CommandExt, process::Stdio};
    let Some(limit) = limit else {
        return cmd.output();
    };
    let begun = std::time::Instant::now();
    // Only a group holds every writer of the pipe, so only a group can be ended all at once.
    // 只有组能涵盖管道的所有写者，也只有组能被一次性结束。
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut pipe = child.stdout.take();
    let (tell, told) = std::sync::mpsc::channel();
    // Its output is read elsewhere, or a full pipe would stop it.
    let reader = std::thread::Builder::new().spawn(move || {
        let mut stdout = Vec::new();
        let read = pipe.as_mut().map(|p| p.read_to_end(&mut stdout));
        tell.send(read.transpose().map(|_| stdout)).ok();
    });
    let stdout = match reader {
        Ok(_) => told.recv_timeout(limit),
        Err(_) => Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
    };
    if stdout.is_err() {
        end_group(&child);
    }
    // Not `wait`, which has no end: a child in an unbreakable sleep (D state) cannot be
    // hurried, and the answer is the same after this — the time was up.
    // 不用没有尽头的 `wait`：不可中断睡眠（D 状态）的子进程催不动，过了这个时限答案也一样——
    // 时间到了。
    let deadline = begun + limit + GONE_AFTER;
    let status = loop {
        if let Some(end) = child.try_wait()? {
            break end;
        }
        if std::time::Instant::now() >= deadline {
            end_group(&child);
            // Once more, or it would stay behind as a zombie. A signal takes a moment.
            // 再收一次尸，不然会留下僵尸进程。信号要一点时间才生效。
            std::thread::sleep(Duration::from_millis(100));
            child.try_wait().ok();
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    match stdout {
        Ok(stdout) => Ok(std::process::Output {
            status,
            stdout: stdout?,
            stderr: Vec::new(),
        }),
        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

fn call_loginctl(
    args: Option<Vec<&str>>,
    limit: Option<Duration>,
) -> std::io::Result<std::process::Output> {
    if let Some((fake, _)) = FAKE_LOGINCTL.with(|f| f.borrow().clone()) {
        let mut cmd = std::process::Command::new(&fake[0]);
        cmd.args(&fake[1..]).args(args.unwrap_or_default());
        return output_within(&mut cmd, limit);
    }
    if std::env::var("FLATPAK_ID").is_ok() {
        let mut l_args = CMD_LOGINCTL.to_string();
        if let Some(a) = args.as_ref() {
            l_args = format!("{} {}", l_args, a.join(" "));
        }
        let mut cmd = std::process::Command::new("flatpak-spawn");
        cmd.args(vec![String::from("--host"), l_args]);
        let res = output_within(&mut cmd, limit);
        if res.is_ok() {
            return res;
        }
    }
    let mut cmd = std::process::Command::new(CMD_LOGINCTL.as_str());
    if let Some(a) = args {
        cmd.args(a);
    }
    output_within(&mut cmd, limit)
}

/// forever: may not work
#[cfg(target_os = "linux")]
pub fn system_message(title: &str, msg: &str, forever: bool) -> ResultType<()> {
    let cmds: HashMap<&str, Vec<&str>> = HashMap::from([
        ("notify-send", [title, msg].to_vec()),
        (
            "zenity",
            [
                "--info",
                "--timeout",
                if forever { "0" } else { "3" },
                "--title",
                title,
                "--text",
                msg,
            ]
            .to_vec(),
        ),
        ("kdialog", ["--title", title, "--msgbox", msg].to_vec()),
        (
            "xmessage",
            [
                "-center",
                "-timeout",
                if forever { "0" } else { "3" },
                title,
                msg,
            ]
            .to_vec(),
        ),
    ]);
    for (k, v) in cmds {
        if Command::new(k).args(v).spawn().is_ok() {
            return Ok(());
        }
    }
    crate::bail!("failed to post system message");
}

#[derive(Debug, Clone)]
pub struct WaylandDisplayInfo {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub logical_size: Option<(i32, i32)>,
    pub refresh_rate: i32,
}

// Retrieves information about all connected displays via the Wayland protocol.
pub fn get_wayland_displays() -> ResultType<Vec<WaylandDisplayInfo>> {
    struct WaylandEnv {
        registry_state: RegistryState,
        output_state: OutputState,
    }

    impl OutputHandler for WaylandEnv {
        fn output_state(&mut self) -> &mut OutputState {
            &mut self.output_state
        }

        fn new_output(&mut self, _: &Connection, _: &QueueHandle<Self>, _: WlOutput) {}
        fn update_output(&mut self, _: &Connection, _: &QueueHandle<Self>, _: WlOutput) {}
        fn output_destroyed(&mut self, _: &Connection, _: &QueueHandle<Self>, _: WlOutput) {}
    }

    impl ProvidesRegistryState for WaylandEnv {
        fn registry(&mut self) -> &mut RegistryState {
            &mut self.registry_state
        }

        sctk::registry_handlers!();
    }

    sctk::delegate_output!(WaylandEnv);
    sctk::delegate_registry!(WaylandEnv);

    let conn = Connection::connect_to_env()?;
    let (globals, mut event_queue) = globals::registry_queue_init(&conn)?;
    let queue_handle = event_queue.handle();

    let registry_state = RegistryState::new(&globals);
    let output_state = OutputState::new(&globals, &queue_handle);

    let mut environment = WaylandEnv {
        registry_state,
        output_state,
    };

    event_queue.roundtrip(&mut environment)?;

    let outputs: Vec<_> = environment.output_state.outputs().collect();
    let mut display_infos = Vec::new();

    for output in outputs {
        if let Some(output_data) = output.data::<OutputData>() {
            output_data.with_output_info(|info| {
                if let Some(mode) = info.modes.iter().find(|m| m.current) {
                    let (x, y) = info.location;
                    let (width, height) = mode.dimensions;
                    let refresh_rate = mode.refresh_rate;
                    let name = info.name.clone().unwrap_or_default();
                    let logical_size = info.logical_size;
                    display_infos.push(WaylandDisplayInfo {
                        name,
                        x,
                        y,
                        width,
                        height,
                        logical_size,
                        refresh_rate,
                    });
                }
            });
        }
    }

    Ok(display_infos)
}

/// Escape a string for safe use in shell commands by wrapping in single quotes.
///
/// This function handles the edge case of single quotes within the string by:
/// 1. Ending the current single-quoted section
/// 2. Adding an escaped single quote
/// 3. Starting a new single-quoted section
///
/// Example: "it's here" -> "'it'\''s here'"
#[inline]
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace("'", "'\\''"))
}

/// Get the current user's home directory via getpwuid (trusted source).
///
/// This function uses the system's password database (via `getpwuid`) to retrieve
/// the home directory, avoiding the security risk of relying on the `HOME`
/// environment variable which can be manipulated by untrusted input.
///
/// # Returns
/// - `Some(PathBuf)` if the home directory was found and exists
/// - `None` if the user lookup failed or the directory doesn't exist
///
/// # Security
/// This function is designed to be safe against confused-deputy attacks where
/// an attacker might manipulate environment variables to influence privileged
/// operations.
pub fn get_home_dir_trusted() -> Option<PathBuf> {
    let uid = get_current_uid();
    match get_user_by_uid(uid) {
        Some(user) => {
            let home = user.home_dir();
            if Path::is_dir(home) {
                Some(PathBuf::from(home))
            } else {
                log::warn!(
                    "Home directory for uid {} does not exist or is not a directory: {:?}",
                    uid,
                    home
                );
                None
            }
        }
        None => {
            log::warn!("Failed to get user info for uid {}", uid);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_cmds_trim_newline() {
        assert_eq!(run_cmds_trim_newline("echo -n 123").unwrap(), "123");
        assert_eq!(run_cmds_trim_newline("echo 123").unwrap(), "123");
        assert_eq!(
            run_cmds_trim_newline("whoami").unwrap() + "\n",
            run_cmds("whoami").unwrap()
        );
    }

    /// Test get_home_dir_trusted: returns valid path and ignores HOME env var
    #[test]
    fn test_get_home_dir_trusted() {
        let original_home = std::env::var("HOME").ok();

        // Set HOME to a fake/malicious path
        std::env::set_var("HOME", "/tmp/fake_malicious_home");
        let result = get_home_dir_trusted();

        // Restore original HOME
        match original_home {
            Some(home) => std::env::set_var("HOME", home),
            None => std::env::remove_var("HOME"),
        }

        // Verify: returns valid path that is NOT the fake HOME
        if let Some(path) = result {
            assert!(path.is_absolute(), "Path should be absolute: {:?}", path);
            assert!(path.is_dir(), "Path should be a directory: {:?}", path);
            assert_ne!(
                path.to_string_lossy(),
                "/tmp/fake_malicious_home",
                "Should not use HOME env var"
            );
        }
    }

    /// Test shell_quote with normal strings
    #[test]
    fn test_shell_quote_normal() {
        assert_eq!(shell_quote("hello"), "'hello'");
        assert_eq!(shell_quote("/home/user"), "'/home/user'");
    }

    /// Test shell_quote with spaces
    #[test]
    fn test_shell_quote_spaces() {
        assert_eq!(shell_quote("/home/my user/file"), "'/home/my user/file'");
        assert_eq!(shell_quote("path with spaces"), "'path with spaces'");
    }

    /// Test shell_quote with single quotes (the tricky case)
    #[test]
    fn test_shell_quote_single_quotes() {
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("don't stop"), "'don'\\''t stop'");
    }

    /// Test shell_quote with shell metacharacters
    #[test]
    fn test_shell_quote_metacharacters() {
        // These should all be safely quoted
        assert_eq!(shell_quote("test;rm -rf /"), "'test;rm -rf /'");
        assert_eq!(shell_quote("$(whoami)"), "'$(whoami)'");
        assert_eq!(shell_quote("`id`"), "'`id`'");
        assert_eq!(shell_quote("a && b"), "'a && b'");
        assert_eq!(shell_quote("a | b"), "'a | b'");
    }

    /// Doc 92 A7 (93 N5): a grandchild that holds the pipe is ended with the command, and
    /// the answer comes when the time is up, not when the system feels like it.
    ///
    /// 文档 92 A7（93 N5）：占着管道的孙进程随命令一起结束，答案在时间到时给出，而不是随系统的性子。
    #[test]
    fn qrd_a_grandchild_that_holds_the_pipe_is_ended_with_the_command() {
        let token = format!("qrd-a7-{}", std::process::id());
        // The child starts a grandchild that holds the pipe far past the limit, then leaves.
        // 子进程启动一个占着管道远超时限的孙进程，然后自己退场。
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c")
            .arg(format!("sh -c 'sleep 30; echo {token}' & echo begun"));
        let begun = std::time::Instant::now();
        let out = output_within(&mut cmd, Some(Duration::from_millis(700)));
        assert_eq!(out.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        // Within the limit and the grace, not a moment without end.
        // 在时限与宽限之内，而不是没有尽头。
        assert!(begun.elapsed() < GONE_AFTER + Duration::from_secs(1));
        // The grandchild is gone with the group. 去孙进程所在的组里找它，它不在了。
        let found = || {
            std::fs::read_dir("/proc").map_or(false, |dir| {
                dir.filter_map(|e| e.ok()).any(|e| {
                    let name = e.file_name();
                    let digits = name.to_string_lossy();
                    digits.chars().all(|c| c.is_ascii_digit())
                        && std::fs::read_to_string(e.path().join("cmdline"))
                            .map_or(false, |c| c.contains(&token))
                })
            })
        };
        let mut gone = false;
        for _ in 0..50 {
            if !found() {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(gone, "the grandchild is still holding the pipe");
    }
}

#[cfg(test)]
mod qrd_session_tests {
    use super::*;

    #[test]
    fn qrd_logind_a_failure_is_told_from_an_empty_answer() {
        let dir = std::env::temp_dir().join(format!("qrd-logind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("2"), "").unwrap();
        let exit = |code: &str| {
            let args = ["-c", &format!("exit {code}")];
            std::process::Command::new("sh").args(args).output()
        };
        let show = |sid| ["show-session", "-p", "State", sid];
        assert!(
            !could_not_tell(&exit("0"), &[], &dir),
            "nobody is logged in"
        );
        assert!(could_not_tell(&exit("1"), &[], &dir), "no answer");
        assert!(could_not_tell(&exit("1"), &show("2"), &dir));
        assert!(
            !could_not_tell(&exit("1"), &show("3"), &dir),
            "it has ended"
        );
        let missing = || Err(std::io::ErrorKind::NotFound.into());
        assert!(
            could_not_tell(&missing(), &show("3"), &dir),
            "could not run"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn qrd_logind_one_that_hangs_is_ended() {
        let sh = |script: &str, ms: u64| {
            let mut cmd = std::process::Command::new("sh");
            output_within(cmd.args(["-c", script]), Some(Duration::from_millis(ms)))
        };
        let start = std::time::Instant::now();
        let hung = sh("exec sleep 30", 100);
        assert_eq!(hung.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(10));
        // More than a pipe holds.
        let out = sh("head -c 200000 /dev/zero; exit 3", 20_000).unwrap();
        assert_eq!((out.stdout.len(), out.status.code()), (200_000, Some(3)));
    }

    /// One that closes its output and stays is ended as well, and leaves no zombie.
    ///
    /// 关掉输出却不退出的同样会被结束，也不留僵尸进程。
    #[test]
    fn qrd_logind_one_that_only_closes_its_output_is_ended() {
        let file = std::env::temp_dir().join(format!("qrd-closed-{}", std::process::id()));
        let script = format!("echo $$ > '{}'; exec >&-; sleep 30", file.display());
        let mut cmd = std::process::Command::new("sh");
        let out = output_within(cmd.args(["-c", &script]), Some(Duration::from_millis(500)));
        assert_eq!(out.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        let id = std::fs::read_to_string(&file).unwrap();
        std::fs::remove_file(&file).ok();
        // SAFETY: only asks whether it is there. A zombie still is.
        // 安全性：只问它在不在。僵尸进程也算在。
        let there = unsafe { libc::kill(id.trim().parse().unwrap(), 0) } == 0;
        assert!(!there, "it is still there");
    }

    /// One failed call spoils the whole answer, no more are made, and the next question is unaffected.
    #[test]
    fn qrd_logind_one_failure_counts_for_the_whole_question() {
        let fail = || LOGINCTL_FAILED.with(|f| f.set(Some(true)));
        assert_eq!(asking_logind(|| 1), Some(1));
        let answer = asking_logind(|| {
            fail();
            assert!(run_loginctl(None).is_err());
            get_values_of_seat0(&[0])
        });
        assert_eq!(answer, None);
        assert_eq!(asking_logind(|| 2), Some(2));
    }

    #[test]
    fn gdm_greeter_users_are_greeters() {
        assert!(is_gdm_user("gdm"));
        assert!(is_gdm_user("sddm"));
        assert!(is_gdm_user("gdm-greeter"));
        assert!(is_gdm_user("gdm-greeter-2"));
        assert!(!is_gdm_user("gdm-greeter-"));
        assert!(!is_gdm_user("gdm-greeterx"));
        assert!(!is_gdm_user("alice"));
    }

    #[test]
    fn seatless_graphical_user_session() {
        // As measured on the 26.04 test host: GNOME Remote Login session, then an SSH login.
        let rdp = "Seat=\nType=wayland\nClass=user\nState=active\n";
        assert!(is_seatless_graphical_user(rdp));
        assert!(!is_seatless_graphical_user(
            "Seat=\nType=tty\nClass=user\nState=active\n"
        ));
        assert!(!is_seatless_graphical_user(
            "Seat=seat0\nType=wayland\nClass=user\nState=active\n"
        ));
        assert!(!is_seatless_graphical_user(
            "Seat=\nType=wayland\nClass=greeter\nState=active\n"
        ));
        assert!(!is_seatless_graphical_user(
            "Seat=\nType=wayland\nClass=user\nState=online\n"
        ));
    }
}
