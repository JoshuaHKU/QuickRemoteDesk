//! How often the Linux service looks at the sessions and processes of the machine (doc 89b §1).
//!
//! The service loop ran `loginctl` and read all of `/proc` several times in every round, which kept a
//! third of a core busy on an idle machine with many processes. Here is decided when either has to be
//! asked again. Nothing is remembered for long, so nothing has to be judged stale: one reading of
//! `/proc` serves all questions of a round and is used for two seconds at most (and for as long as
//! `loginctl` takes in that round), the sessions for five.
//! What tells that something changed sooner is cheap to look at in every round.
//!
//! Linux 后台服务隔多久看一次本机的会话和进程（文档 89b §1）。
//!
//! 服务循环以前每一轮都运行 `loginctl`，并把 `/proc` 读好几遍；进程多的机器，空闲时也占三分之一个核。
//! 这里决定什么时候需要重问。结果都不长期保留，所以不必判断它是否过期：读一遍 `/proc` 回答一轮里的所有
//! 问题，最多用两秒（外加这一轮 `loginctl` 花的时间）；会话最多用五秒。能提前看出变化的那几样东西很便宜，
//! 每一轮都看。

#[cfg(target_os = "macos")]
use super::qrd_linux_procs::{Look, Proc};
#[cfg(target_os = "linux")]
use hbb_common::qrd_linux_procs::{Look, Proc};
use hbb_common::{log, regex::Regex};
use std::{
    collections::HashMap,
    hash::Hash,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

/// Where systemd-logind keeps its state.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const LOGIND: &str = "/run/systemd";

/// The sessions are asked for at least this often, in case a change was not seen.
const ASK_EVERY: Duration = Duration::from_secs(5);
const LOOK_EVERY: Duration = Duration::from_secs(2);
/// So long after a session began, what is still missing is looked for in every round.
const STARTING: Duration = Duration::from_secs(30);
/// So long after its last answer, `loginctl` that keeps failing counts as "nobody is logged in", if
/// nothing about the seat and the session has changed meanwhile. A busy machine and a logind that is
/// slow to come back are over by then. Not longer: these files are only a sign, not an answer.
///
/// `loginctl` 一直失败、而座位和会话都没有变化时，距上次问到这么久之后，才按“没有人登录”处理。机器很忙、logind
/// 恢复得慢，到这时都该过去了。不能更长：这些文件只是迹象，不是回答。
const HOLD: Duration = Duration::from_secs(60);
/// The same once something about them has changed: another user may be at the machine now, and would
/// get the input meant for the one before. It is also asked at least [`TRIES`] times by then.
///
/// 座位或会话有变化之后，同上：这时在用本机的可能已经是另一个用户，发给前一个用户的输入会进到他那里。
/// 到那时也至少已经问过 [`TRIES`] 次。
const CHANGED: Duration = Duration::from_secs(3);
/// One call may take all of that time on a busy machine, and must not cut anybody off by itself. If
/// every call hangs, the session is held for 16 s at most (measured: 9.5 to 15.5).
///
/// 机器很忙时，一次调用就可能用完上面的时间；不能因为这一次就断开正在远程的人。
/// 如果每次都卡满，最多沿用 16 秒（实测 9.5 到 15.5 秒）。
const TRIES: u32 = 2;
/// What can no longer be found counts as gone after this.
const MISSING: Duration = Duration::from_secs(3);

/// The state files of the seats and sessions: folder, name, inode and time of the last change.
/// systemd replaces a file whenever something about it changes. What is in them is a private format
/// of systemd and is not read; `sd_login_monitor`, its public way to be told, watches these folders.
///
/// 座位和会话的状态文件：所在文件夹、名称、inode、最后修改时间。有任何变化时，systemd 都会替换相应的文件。
/// 文件内容是 systemd 的私有格式，这里不读；systemd 公开的通知方式 `sd_login_monitor` 监视的也是这些文件夹。
#[derive(Clone, Debug, PartialEq)]
pub struct Marks(Vec<(&'static str, std::ffi::OsString, u64, i64, i64)>);

impl Marks {
    /// Those of all seats, and of session `sid` if it has no seat. The seat tells of a switch and of a
    /// logout; the file of the session changes with a lock too (systemd 256 on), which does not count.
    ///
    /// 所有座位的文件；会话 `sid` 没有座位时，加上它自己的。切换用户、注销都会改座位的文件；会话的文件在锁屏时
    /// 也会变（systemd 256 起），那不算。
    fn about(&self, sid: &str, seated: bool) -> Self {
        let own = |name: &std::ffi::OsString| !seated && *name == *sid;
        let these = self.0.iter().filter(|m| m.0 == "seats" || own(&m.1));
        Self(these.cloned().collect())
    }

    fn has_session(&self, sid: &str) -> bool {
        self.0.iter().any(|m| m.0 == "sessions" && m.1 == *sid)
    }

    /// `None` without systemd-logind.
    pub fn read(logind: &Path) -> Option<Self> {
        let mut all = Vec::new();
        for folder in ["seats", "sessions"] {
            let entries = match std::fs::read_dir(logind.join(folder)) {
                Ok(entries) => entries,
                Err(_) if folder == "seats" => continue,
                Err(_) => return None,
            };
            for e in entries.flatten() {
                // A new file on its way to replace another.
                if e.file_name().as_encoded_bytes().starts_with(b".") {
                    continue;
                }
                if let Ok(m) = e.metadata() {
                    all.push((folder, e.file_name(), m.ino(), m.mtime(), m.mtime_nsec()));
                }
            }
        }
        all.sort();
        Some(Self(all))
    }
}

/// Which file a path leads to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FileId(u64, u64);

impl FileId {
    /// `None` if there is none.
    pub fn of(path: &str) -> Option<Self> {
        let m = std::fs::metadata(path).ok()?;
        Some(Self(m.dev(), m.ino()))
    }
}

type Stat = Box<dyn Fn(&str) -> Option<FileId> + Send>;

/// Looks at a file without waiting for it. The path comes from the user's session and may lead to a
/// network disk that does not answer; the service loop must go on then. A thread of its own looks,
/// one file at a time, so no more than that one thread is ever stuck.
///
/// 查看一个文件，但不等它。路径来自用户的会话，可能在没有回应的网络盘上，这时服务循环必须能继续。由单独的线程
/// 查看，一次只看一个文件，所以最多只有这一个线程被卡住。
struct FileWatch {
    ask: mpsc::Sender<String>,
    told: mpsc::Receiver<(String, Option<FileId>)>,
    busy: bool,
    #[cfg(test)]
    patient: bool,
}

impl FileWatch {
    /// A file on this machine takes microseconds.
    const WAIT: Duration = Duration::from_millis(20);

    fn new(stat: Stat) -> Self {
        let (ask, asked) = mpsc::channel::<String>();
        let (tell, told) = mpsc::channel();
        let look = move || {
            for path in asked {
                let id = stat(&path);
                if tell.send((path, id)).is_err() {
                    break;
                }
            }
        };
        // Without the thread nothing is ever told, and the looks every two seconds have to do.
        std::thread::Builder::new()
            .name("xauth-watch".into())
            .spawn(look)
            .ok();
        Self {
            ask,
            told,
            busy: false,
            #[cfg(test)]
            patient: false,
        }
    }

    /// `None` if that is not known now.
    fn look(&mut self, path: &str) -> Option<Option<FileId>> {
        // One that did not answer in the last round is not waited for again.
        let wait = if self.busy {
            Duration::ZERO
        } else {
            self.ask.send(path.to_owned()).ok()?;
            Self::WAIT
        };
        #[cfg(test)]
        let wait = if self.patient { MISSING * 10 } else { wait };
        let told = self.told.recv_timeout(wait).ok();
        self.busy = told.is_none();
        told.filter(|(p, _)| p == path).map(|(_, id)| id)
    }
}

fn about(marks: &Option<Marks>, sid: &str, seated: bool) -> Option<Marks> {
    marks.as_ref().map(|m| m.about(sid, seated))
}

/// Whether to go on with what `loginctl` said last while it fails. The files of logind tell when that
/// is no longer safe: when a user is switched to, the session of the one before goes on, but the seat
/// changes. A login elsewhere, over SSH for one, changes neither the seat nor the session served.
///
/// `loginctl` 失败期间，是否沿用它上次的回答。从 logind 的文件能看出什么时候不能再放心沿用：切换用户时，前一个
/// 用户的会话还在，但座位变了。别处的登录（例如 SSH）既不改变座位，也不改变正在服务的会话。
pub struct Hold {
    /// Who asks, for the log.
    who: &'static str,
    answered: Option<Instant>,
    /// The files when it answered.
    marks: Option<Marks>,
    /// When it was first seen, during a failure, that they had changed.
    changed: Option<Instant>,
    /// How often it has failed since then.
    failed: u32,
    /// Whether the session has a seat.
    seated: bool,
    said: Said,
    #[cfg(test)]
    lines: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Said {
    Nothing,
    Fails,
    GaveUp,
}

impl Hold {
    pub fn new(who: &'static str) -> Self {
        Self {
            who,
            answered: None,
            marks: None,
            changed: None,
            failed: 0,
            seated: false,
            said: Said::Nothing,
            #[cfg(test)]
            lines: 0,
        }
    }

    /// `marks` were read before asking.
    pub fn answered(&mut self, now: Instant, marks: &Option<Marks>) {
        self.answered = Some(now);
        self.marks = marks.clone();
        self.changed = None;
        self.failed = 0;
        if self.said != Said::Nothing {
            self.say(Said::Nothing, "loginctl answers again");
        }
    }

    /// It failed. `sid`: the session to go on with, may be empty. `seen`: when `marks` were read. Not
    /// to go on if the file of the session is gone: logind has ended it, whether `loginctl` can say so
    /// or not.
    ///
    /// 它失败了。`sid`：要沿用的会话，可以为空。`seen`：读取 `marks` 的时间。会话的文件已经不在时不沿用：不论
    /// `loginctl` 能否说出来，logind 已经结束了它。
    pub fn goes_on(
        &mut self,
        seen: Instant,
        now: Instant,
        marks: &Option<Marks>,
        sid: &str,
    ) -> bool {
        if self.said == Said::Nothing {
            self.say(Said::Fails, &format!("loginctl fails; session '{sid}'"));
        }
        if self.is_changed(marks, sid) {
            self.changed.get_or_insert(seen);
        }
        self.failed += self.changed.is_some() as u32;
        let gone = |m: &Marks| !sid.is_empty() && !m.has_session(sid);
        let ended = marks.as_ref().is_some_and(gone);
        let changed = self.failed >= TRIES && is_over(self.changed, now, CHANGED);
        let goes_on = !ended && !changed && !is_over(self.answered, now, HOLD);
        if !goes_on && self.said == Said::Fails && !sid.is_empty() {
            let what = format!("loginctl still fails; session '{sid}' counts as over");
            self.say(Said::GaveUp, &what);
        }
        goes_on
    }

    /// Whether something about the seats or session `sid` has changed since the last answer.
    fn is_changed(&self, marks: &Option<Marks>, sid: &str) -> bool {
        about(marks, sid, self.seated) != about(&self.marks, sid, self.seated)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub fn long_ago(&mut self) {
        self.changed = self.changed.and_then(|t| t.checked_sub(CHANGED));
    }

    fn say(&mut self, said: Said, what: &str) {
        self.said = said;
        log::warn!("{}: {what}", self.who);
        #[cfg(test)]
        {
            self.lines += 1;
        }
    }
}

/// How long the user found by the service loop may be relied on without looking at the files again.
/// The loop finds him anew every half second.
const FRESH: Duration = Duration::from_secs(1);

/// By this a finding about session `sid` is checked by others than the service loop, which may be held
/// up, by `loginctl` for one.
///
/// 服务循环之外的地方，凭它核对关于会话 `sid` 的结论是否还有效：服务循环可能正停着，例如在等 `loginctl`。
#[derive(Clone, Debug)]
pub struct Proof {
    logind: PathBuf,
    sid: String,
    seated: bool,
    at: Instant,
    marks: Option<Marks>,
}

impl Proof {
    pub fn holds(&self, now: Instant) -> bool {
        !is_over(Some(self.at), now, FRESH)
            || about(&Marks::read(&self.logind), &self.sid, self.seated) == self.marks
    }
}

/// What is looked at in every round.
#[derive(Clone, Debug)]
pub struct Facts {
    pub now: Instant,
    pub marks: Option<Marks>,
    /// The headless login screen to serve, and whether one is on its way. The service decides that by
    /// itself, so the files of the sessions need not change with it.
    ///
    /// 要服务的无头登录界面，以及是否正在等一个。这由服务自己决定，会话的文件不一定随之变化。
    pub greeter: (String, bool),
    /// Whether everything the session should have was found.
    pub complete: bool,
    /// The X authority file in use.
    pub xauth: Option<FileId>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Need {
    /// Ask `loginctl` again.
    pub sessions: bool,
    /// Read `/proc` again.
    pub look: bool,
}

struct Pace {
    marks: Option<Marks>,
    greeter: (String, bool),
    xauth: Option<FileId>,
    asked: Option<Instant>,
    hold: Hold,
    /// When this round began.
    seen: Option<Instant>,
    looked: Option<Instant>,
    began: Option<Instant>,
}

fn is_over(since: Option<Instant>, now: Instant, after: Duration) -> bool {
    since.map_or(true, |t| now.saturating_duration_since(t) >= after)
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            marks: None,
            greeter: Default::default(),
            xauth: None,
            asked: None,
            hold: Hold::new("Service"),
            seen: None,
            looked: None,
            began: None,
        }
    }
}

impl Pace {
    /// What has to be asked again in this round. The caller does so: `f` counts as seen from here on.
    /// It was gathered before asking, so a change in between is seen in the next round.
    ///
    /// 这一轮要重问什么。调用者随即照做：从这里起，`f` 就算看过了。`f` 是在询问之前取的，所以两者之间的
    /// 变化会在下一轮看到。
    fn need(&mut self, f: &Facts) -> Need {
        let changed = f.marks != self.marks;
        let sessions = changed
            || f.marks.is_none()
            || f.greeter != self.greeter
            || is_over(self.asked, f.now, ASK_EVERY);
        let starting = !is_over(self.began, f.now, STARTING);
        let look = changed
            || f.xauth != self.xauth
            || (starting && !f.complete)
            || is_over(self.looked, f.now, LOOK_EVERY);
        self.marks = f.marks.clone();
        self.greeter = f.greeter.clone();
        self.xauth = f.xauth;
        self.seen = Some(f.now);
        if sessions {
            self.asked = Some(f.now);
        }
        if look {
            self.looked = Some(f.now);
        }
        Need { sessions, look }
    }

    /// `loginctl` failed: it is asked again in the next round. Returns whether to go on with session
    /// `sid` meanwhile.
    ///
    /// `loginctl` 失败：下一轮再问。返回这期间是否继续用会话 `sid`。
    fn failed(&mut self, now: Instant, sid: &str) -> bool {
        self.asked = None;
        let seen = self.seen.unwrap_or(now);
        self.hold.goes_on(seen, now, &self.marks, sid)
    }
}

/// What a `--server` needs to reach a session.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Env {
    pub display: String,
    pub xauth: String,
    pub wl_display: String,
    pub dbus: String,
}

/// Where the variables of a session are found, and which of them it should have.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// With an Xwayland: a display and its authority file.
    Xwayland,
    /// Wayland alone: the socket and the session bus.
    Wayland,
    /// GNOME's login screen: the session bus.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Greeter,
}

const DISPLAY: &str = "DISPLAY";
const XAUTHORITY: &str = "XAUTHORITY";
const WAYLAND_DISPLAY: &str = "WAYLAND_DISPLAY";
const BUS: &str = "DBUS_SESSION_BUS_ADDRESS";

/// xdg-desktop-portal runs on all Wayland desktops (GNOME, KDE, wlroots, etc.)
const PORTAL: &str = "xdg-desktop-portal";

impl Kind {
    pub fn is_complete(self, e: &Env) -> bool {
        match self {
            Kind::Xwayland => !e.display.is_empty() && !e.xauth.is_empty(),
            // NOTE: On some systems (e.g. Ubuntu 25.10), `DISPLAY`/`XAUTHORITY` may exist even when
            // Xwayland is not running, so they do not count here.
            Kind::Wayland => !e.wl_display.is_empty() && !e.dbus.is_empty(),
            Kind::Greeter => !e.dbus.is_empty(),
        }
    }

    /// The variables of a session of user `uid`. `tray`: the pattern of our own tray.
    pub fn read(self, look: &Look, uid: &str, tray: &str) -> Env {
        let env = |pat: &str| -> Env {
            let (Ok(uid), Ok(re)) = (uid.parse(), Regex::new(pat)) else {
                return Env::default();
            };
            let names = [DISPLAY, XAUTHORITY, WAYLAND_DISPLAY, BUS];
            let fits = |line: &str| re.is_match(line) && !line.contains("grep");
            let [display, xauth, wl_display, dbus] = look.env_of_last(uid, fits, names);
            Env {
                display,
                xauth,
                wl_display,
                dbus,
            }
        };
        match self {
            Kind::Xwayland => {
                let mut e = Env::default();
                for pat in [
                    PORTAL,
                    "Xwayland",
                    "ibus-daemon",
                    "goa-daemon",
                    "kded[0-9]+",
                    tray,
                ] {
                    e = env(pat);
                    if self.is_complete(&e) {
                        break;
                    }
                }
                e
            }
            // Prefer Wayland-related variables first when multiple portal processes match.
            Kind::Wayland => {
                let [wl_display, dbus, display, xauth] = get_envs(
                    look,
                    uid,
                    PORTAL,
                    [WAYLAND_DISPLAY, BUS, DISPLAY, XAUTHORITY],
                );
                Env {
                    display,
                    xauth,
                    wl_display,
                    dbus,
                }
            }
            // The bus is systemd's per-user one, the Wayland socket is read from its gnome-shell
            // (doc 36 A.15).
            Kind::Greeter => {
                let bus = format!("/run/user/{uid}/bus");
                let mut e = Env::default();
                if Path::new(&bus).exists() {
                    e.dbus = format!("unix:path={bus}");
                }
                e.wl_display = env("gnome-shell").wl_display;
                if e.wl_display.is_empty() && !e.dbus.is_empty() {
                    e.wl_display = "wayland-0".to_owned();
                }
                e
            }
        }
    }
}

/// `names` from the one process of user `uid` that has most of them; those named first count more.
/// (Upstream's `get_envs`, from one reading of `/proc`.)
fn get_envs<const N: usize>(look: &Look, uid: &str, pat: &str, names: [&str; N]) -> [String; N] {
    let mut best = names.map(|_| String::new());
    let (Ok(uid), Ok(re)) = (uid.parse::<u32>(), Regex::new(pat)) else {
        return best;
    };
    let mut best_rank = (0, [false; N]);
    for p in look.own(|p: &Proc| p.uid == uid && re.is_match(&p.line())) {
        let env = look.environ(p);
        // The first one of a name that is not empty.
        let found = names.map(|name| {
            let mut values = env.split(|b| *b == 0).filter_map(|v| {
                let v = v.strip_prefix(name.as_bytes())?;
                v.strip_prefix(b"=")
            });
            let value = values.find(|v| !v.is_empty()).unwrap_or_default();
            String::from_utf8_lossy(value).into_owned()
        });
        let has = std::array::from_fn(|i| !found[i].is_empty());
        let rank = (has.iter().filter(|h| **h).count(), has);
        if rank > best_rank {
            best_rank = rank;
            best = found;
        }
        if best_rank.0 == N {
            break;
        }
    }
    best
}

/// Which variables to go on with after a new look at a running session. What is missing for a moment,
/// as while a portal restarts, does not count yet: an empty display would restart `--server` and cut
/// off who is connected.
///
/// 对正在运行的会话重新看过之后，用哪一份变量。暂时取不全的先不算，例如 portal 正在重启：显示变成空会让
/// `--server` 重启，断开正在进行的远程。
pub fn settle(
    old: &Env,
    new: Env,
    complete: bool,
    missing_since: Option<Instant>,
    now: Instant,
) -> Env {
    let waited = missing_since.is_some_and(|t| now.saturating_duration_since(t) >= MISSING);
    if complete || waited {
        new
    } else {
        old.clone()
    }
}

/// What the service loop knows of the machine, and when that was looked at.
///
/// 服务循环对本机的了解，以及是什么时候看的。
pub struct Watch {
    proc: PathBuf,
    logind: PathBuf,
    pace: Pace,
    look: Look,
    missing_since: Option<Instant>,
    /// Whether the variables of this session are looked up again and again. An X11 session has those
    /// it began with.
    follows: bool,
    xauth: FileWatch,
    #[cfg(test)]
    looks: usize,
}

impl Watch {
    pub fn new(proc: &Path, logind: &Path) -> Self {
        Self {
            proc: proc.to_owned(),
            logind: logind.to_owned(),
            pace: Pace::default(),
            look: Look::default(),
            missing_since: None,
            follows: false,
            xauth: FileWatch::new(Box::new(FileId::of)),
            #[cfg(test)]
            looks: 0,
        }
    }

    /// The last reading of `/proc`.
    pub fn look(&self) -> &Look {
        &self.look
    }

    pub fn look_again(&mut self, now: Instant) {
        self.look = Look::take(&self.proc);
        self.pace.looked = Some(now);
        #[cfg(test)]
        {
            self.looks += 1;
        }
    }

    /// The start of a round: reads `/proc` if it is time. Returns what was needed.
    ///
    /// 一轮的开头：先把便宜的事实收进来（logind 席位/会话文件的 `Marks`、greeter、xauth 指纹），
    /// 交给 `pace` 判断本轮还缺什么，需要时才去读 `/proc`（`look_again`）或由外层去问 `loginctl`。
    /// 顺序不变量：先读标记、后决定外问——若反过来，外问期间发生的会话切换会被旧标记掩盖而漏掉。
    pub fn round(&mut self, now: Instant, greeter: (String, bool), xauth: &str) -> Need {
        // What is not known counts as unchanged.
        let id = self.follows.then(|| self.xauth.look(xauth)).flatten();
        let need = self.pace.need(&Facts {
            now,
            marks: Marks::read(&self.logind),
            greeter,
            complete: self.missing_since.is_none(),
            xauth: id.unwrap_or(self.pace.xauth),
        });
        if need.look {
            self.look_again(now);
        }
        need
    }

    /// Goes on from what `loginctl` said, `None` if it failed. `T`: another session, or `None` if it is
    /// still `sid`. When it has failed for too long, `nobody` is taken for the answer.
    ///
    /// 根据 `loginctl` 的回答决定怎么办，`None` 表示它失败了。`T`：换成的会话，仍是 `sid` 则为 `None`。失败太久时，
    /// 以 `nobody` 作为回答。
    pub fn answered<T>(
        &mut self,
        answer: Option<Option<T>>,
        now: Instant,
        sid: &str,
        nobody: impl FnOnce() -> T,
    ) -> Option<T> {
        match answer {
            Some(answer) => {
                self.pace.hold.answered(now, &self.pace.marks);
                answer
            }
            None if self.pace.failed(now, sid) => None,
            None => Some(nobody()),
        }
    }

    /// For the user of session `sid`. `None` if he is only assumed to be still there: `loginctl` fails,
    /// and something has changed since it answered.
    ///
    /// 用于会话 `sid` 的用户。如果只是假定他还在，返回 `None`：`loginctl` 失败，而且从它上次回答之后有了变化。
    pub fn proof(&self, sid: &str) -> Option<Proof> {
        let sure = !self.pace.hold.is_changed(&self.pace.marks, sid);
        sure.then_some(())?;
        Some(Proof {
            logind: self.logind.clone(),
            sid: sid.to_owned(),
            seated: self.pace.hold.seated,
            at: self.pace.seen?,
            marks: about(&self.pace.marks, sid, self.pace.hold.seated),
        })
    }

    /// Another session is served from now on, or none. `seated`: it has a seat.
    pub fn session_changed(&mut self, now: Instant, seated: bool) {
        self.pace.hold.seated = seated;
        self.follows = false;
        self.pace.began = Some(now);
        self.missing_since = None;
        self.look_again(now);
    }

    /// The variables of the session as they are now, from the last reading of `/proc`, and whether
    /// all are there.
    pub fn read(&mut self, now: Instant, kind: Kind, uid: &str, tray: &str) -> (Env, bool) {
        self.follows = true;
        let env = kind.read(&self.look, uid, tray);
        let complete = kind.is_complete(&env);
        self.missing_since = (!complete).then(|| self.missing_since.unwrap_or(now));
        (env, complete)
    }

    /// The variables to go on with in a session that runs, see [`settle`].
    pub fn env(&mut self, now: Instant, kind: Kind, uid: &str, tray: &str, old: &Env) -> Env {
        let (new, complete) = self.read(now, kind, uid, tray);
        settle(old, new, complete, self.missing_since, now)
    }

    /// Nothing is looked for in this kind of session.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn nothing_missing(&mut self) {
        self.follows = false;
        self.missing_since = None;
    }
}

/// Answers of `loginctl` that hold while the state files of the sessions stay the same, [`ASK_EVERY`]
/// at most. Kept by what was asked: GDM may name the session of a display after the session began, when
/// its files change no more. That `loginctl` failed is not kept.
///
/// `loginctl` 的回答，在会话的状态文件不变时沿用，最多 [`ASK_EVERY`]。按问的内容分别保存：GDM 可能在会话开始
/// 之后才填上显示对应的会话编号，那时会话的文件已经不再变化。`loginctl` 失败的结果不保存。
pub struct Kept<K, V> {
    marks: Option<Marks>,
    answers: HashMap<K, (Instant, V)>,
}

impl<K, V> Default for Kept<K, V> {
    fn default() -> Self {
        Self {
            marks: None,
            answers: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash, V: Clone> Kept<K, V> {
    /// Before asking anything. `marks` have to be read by then, or a change in between is missed.
    pub fn begin(&mut self, marks: Option<Marks>, now: Instant) {
        if marks.is_none() || marks != self.marks {
            self.answers.clear();
        }
        self.marks = marks;
        self.answers
            .retain(|_, a| !is_over(Some(a.0), now, ASK_EVERY));
    }

    /// `ask` returns `None` if it failed.
    pub fn get(&mut self, key: K, now: Instant, ask: impl FnOnce() -> Option<V>) -> Option<V> {
        if let Some((_, answer)) = self.answers.get(&key) {
            return Some(answer.clone());
        }
        let answer = ask()?;
        self.answers.insert(key, (now, answer.clone()));
        Some(answer)
    }
}

/// Whether `--server` is to be restarted for having no connections.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Restart {
    No,
    /// Terminal sessions still run; nothing changes until they end.
    Terminals,
    /// Someone has connected since the last reading of `/proc`.
    Connected,
    Yes,
}

/// Restarts when all connections have closed, or every hour, as upstream does. `cm0`: there was a
/// connection manager; `since`: how long ago the last restart was. `has_cm` looks anew: the last
/// reading may be two seconds old, and whoever connected in the meantime would be cut off.
///
/// 所有连接都断开后重启一次，或每小时重启一次，与上游相同。`cm0`：之前有连接管理进程；`since`：距上次重启多久。
/// `has_cm` 重新看一遍：手上的结果可能是两秒前的，不重看就会断开这期间刚连上的人。
pub fn restart_due(
    cm0: bool,
    since: Duration,
    terminals: impl FnOnce() -> usize,
    has_cm: impl FnOnce() -> bool,
) -> Restart {
    let secs = since.as_secs();
    if !(cm0 && secs > 60 || secs > 3600) {
        return Restart::No;
    }
    if terminals() > 0 {
        return Restart::Terminals;
    }
    if has_cm() {
        return Restart::Connected;
    }
    Restart::Yes
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::cell::Cell;

    const EXE: &str = "/usr/share/qrdesk/qrdesk";

    /// A small `/proc` and `/run/systemd`.
    pub struct Fake(pub PathBuf);

    impl Fake {
        pub fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("qrd-pace-{}-{name}", std::process::id()));
            std::fs::remove_dir_all(&d).ok();
            let f = Self(d);
            for d in ["proc/self/ns", "run/seats", "run/sessions"] {
                std::fs::create_dir_all(f.0.join(d)).unwrap();
            }
            f.space("self");
            f
        }

        fn space(&self, pid: &str) {
            let ns = self.0.join("proc").join(pid).join("ns");
            std::fs::create_dir_all(&ns).unwrap();
            std::os::unix::fs::symlink("pid:[1]", ns.join("pid")).unwrap();
        }

        pub fn process(&self, pid: i32, args: &[&str], env: &str) {
            let d = self.0.join("proc").join(pid.to_string());
            self.space(&pid.to_string());
            let name = args[0].rsplit('/').next().unwrap();
            std::fs::write(d.join("cmdline"), args.join("\0") + "\0").unwrap();
            std::fs::write(d.join("comm"), name).unwrap();
            std::fs::write(d.join("environ"), env).unwrap();
        }

        fn end(&self, pid: i32) {
            std::fs::remove_dir_all(self.0.join("proc").join(pid.to_string())).unwrap();
        }

        /// As systemd does: another file takes the place of the old one.
        pub fn session(&self, sid: &str, state: &str) {
            let new = self.0.join("run/new");
            std::fs::write(&new, state).unwrap();
            std::fs::rename(&new, self.0.join("run/sessions").join(sid)).unwrap();
        }

        /// Another session is shown on the seat, or someone logs in or out there.
        pub fn seat(&self, active: &str) {
            let new = self.0.join("run/new");
            std::fs::write(&new, active).unwrap();
            std::fs::rename(&new, self.0.join("run/seats/seat0")).unwrap();
        }

        pub fn watch(&self) -> Watch {
            Watch::new(&self.0.join("proc"), &self.0.join("run"))
        }

        pub fn uid(&self) -> String {
            std::fs::metadata(&self.0).unwrap().uid().to_string()
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn none() -> (String, bool) {
        Default::default()
    }

    const HALF: Duration = Duration::from_millis(500);

    fn facts(now: Instant) -> Facts {
        Facts {
            now,
            marks: Some(Marks(vec![])),
            greeter: none(),
            complete: true,
            xauth: Some(FileId(1, 1)),
        }
    }

    /// A pace that has just asked and looked, for a session that began long ago.
    fn settled() -> (Pace, Facts) {
        let f = facts(Instant::now());
        let mut p = Pace::default();
        let all = Need {
            sessions: true,
            look: true,
        };
        assert_eq!(p.need(&f), all);
        (p, f)
    }

    fn need(sessions: bool, look: bool) -> Need {
        Need { sessions, look }
    }

    #[test]
    fn qrd_pace_an_idle_minute() {
        let (mut p, mut f) = settled();
        let (mut sessions, mut looks) = (0, 0);
        for _ in 0..120 {
            f.now += HALF;
            let n = p.need(&f);
            sessions += n.sessions as i32;
            looks += n.look as i32;
        }
        assert_eq!((sessions, looks), (12, 30));
    }

    #[test]
    fn qrd_pace_a_change_is_acted_on_at_once() {
        let (mut p, mut f) = settled();
        f.now += HALF;
        assert_eq!(p.need(&f), need(false, false));
        f.marks = Some(Marks(vec![("sessions", "2".into(), 1, 1, 1)]));
        assert_eq!(p.need(&f), need(true, true));
        assert_eq!(p.need(&f), need(false, false), "only once");
        f.marks = Some(Marks(vec![("sessions", "2".into(), 1, 1, 2)]));
        assert_eq!(p.need(&f), need(true, true), "a nanosecond later");
    }

    /// The service may decide on another login screen with no file changing.
    #[test]
    fn qrd_pace_the_headless_login_screen_comes_up() {
        let (mut p, mut f) = settled();
        f.now += HALF;
        f.greeter = (String::new(), true);
        assert_eq!(p.need(&f), need(true, false), "one is on its way");
        f.greeter = ("c4".to_owned(), false);
        assert_eq!(p.need(&f), need(true, false), "it is there");
        assert_eq!(p.need(&f), need(false, false));
        f.greeter = none();
        assert_eq!(p.need(&f), need(true, false), "it is gone");
    }

    #[test]
    fn qrd_pace_without_logind_as_before() {
        let (mut p, mut f) = settled();
        f.marks = None;
        p.need(&f);
        for i in 1..=8 {
            f.now += HALF;
            assert_eq!(p.need(&f), need(true, i % 4 == 0));
        }
    }

    #[test]
    fn qrd_pace_a_new_session_is_still_coming_up() {
        let (mut p, mut f) = settled();
        p.began = Some(f.now);
        f.complete = false;
        for _ in 0..59 {
            f.now += HALF;
            assert!(p.need(&f).look);
        }
        // Not for ever.
        f.now += HALF;
        p.need(&f);
        f.now += HALF;
        assert!(!p.need(&f).look);
        // All is there: no hurry.
        p.began = Some(f.now);
        f.complete = true;
        assert!(!p.need(&f).look);
    }

    #[test]
    fn qrd_pace_the_authority_file_is_replaced_or_gone() {
        let dir = Fake::new("xauth");
        let file = dir.0.join("auth");
        let path = file.to_str().unwrap();
        std::fs::write(&file, "1").unwrap();
        let mut w = dir.watch();
        // On a busy machine the thread may need more than the 20 ms.
        w.xauth.patient = true;
        w.follows = true;
        let start = Instant::now();
        let mut now = start;
        let mut round = |w: &mut Watch| {
            now += Duration::from_millis(100);
            w.round(now, none(), path).look
        };
        assert!(round(&mut w));
        assert!(!round(&mut w));
        // Another file under the same name.
        let new = dir.0.join("new");
        std::fs::write(&new, "2").unwrap();
        std::fs::rename(&new, &file).unwrap();
        assert!(round(&mut w), "replaced");
        assert!(!round(&mut w));
        std::fs::remove_file(&file).unwrap();
        assert!(round(&mut w), "gone");
        // It stays away: no reading in every round.
        assert!((0..15).all(|_| !round(&mut w)));
    }

    #[test]
    fn qrd_pace_marks_tell_every_change() {
        let f = Fake::new("marks");
        let run = f.0.join("run");
        let mut last = Marks::read(&run).unwrap();
        let mut changed = || {
            let new = Marks::read(&run).unwrap();
            std::mem::replace(&mut last, new.clone()) != new
        };
        assert!(!changed());
        f.session("2", "STATE=active");
        assert!(changed(), "login");
        assert!(!changed());
        f.session("2", "STATE=online");
        assert!(changed(), "switched away from");
        std::fs::write(f.0.join("run/seats/seat0"), "ACTIVE=2").unwrap();
        assert!(changed(), "another seat");
        std::fs::remove_file(f.0.join("run/sessions/2")).unwrap();
        assert!(changed(), "logout");
        assert_eq!(Marks::read(&f.0.join("nothing")), None);
    }

    /// The whole of it: a minute of the service loop on an idle desktop.
    #[test]
    fn qrd_pace_an_idle_minute_reads_proc_31_times_at_most() {
        let f = Fake::new("minute");
        f.session("2", "STATE=active");
        f.process(10, &["/usr/bin/Xwayland", ":0"], "");
        let env = "DISPLAY=:0\0XAUTHORITY=/x\0WAYLAND_DISPLAY=wayland-0\0";
        f.process(11, &["/usr/libexec/xdg-desktop-portal"], env);
        let (mut w, uid) = (f.watch(), f.uid());
        let mut now = Instant::now();
        w.session_changed(now, false);
        w.looks = 0;
        let mut have = Env::default();
        let mut sessions = 0;
        for _ in 0..120 {
            now += HALF;
            let n = w.round(now, none(), &have.xauth);
            sessions += n.sessions as i32;
            if n.look {
                have = w.env(now, Kind::Xwayland, &uid, "qrdesk +--tray", &have);
            }
            assert!(!w.look().has_cm(EXE.into()));
            assert!(w.look().own(|p| p.line().contains("--server")).is_empty());
        }
        assert_eq!(have.display, ":0");
        assert!(w.looks <= 31, "{} readings", w.looks);
        assert!(sessions <= 13, "{sessions} times asked");
    }

    #[test]
    fn qrd_pace_a_portal_that_restarts_blanks_nothing() {
        let f = Fake::new("portal");
        let env = "WAYLAND_DISPLAY=wayland-0\0DBUS_SESSION_BUS_ADDRESS=unix:x\0";
        let portal = ["/usr/libexec/xdg-desktop-portal"];
        f.process(11, &portal, env);
        let (mut w, uid) = (f.watch(), f.uid());
        let start = Instant::now();
        let mut have = Env::default();
        let mut at = |w: &mut Watch, ms: u64| {
            let now = start + Duration::from_millis(ms);
            w.look_again(now);
            have = w.env(now, Kind::Wayland, &uid, "tray", &have);
            have.wl_display.clone()
        };
        assert_eq!(at(&mut w, 0), "wayland-0");
        f.end(11);
        assert_eq!(at(&mut w, 1000), "wayland-0");
        assert_eq!(at(&mut w, 3500), "wayland-0");
        // It is back, and goes again: counted from the start.
        f.process(12, &portal, env);
        assert_eq!(at(&mut w, 3900), "wayland-0");
        f.end(12);
        assert_eq!(at(&mut w, 4500), "wayland-0");
        assert_eq!(at(&mut w, 7000), "wayland-0");
        assert_eq!(at(&mut w, 7500), "", "gone for three seconds");
    }

    #[test]
    fn qrd_pace_variables_of_each_kind() {
        let f = Fake::new("kinds");
        let uid = f.uid();
        f.process(20, &["/usr/libexec/xdg-desktop-portal"], "DISPLAY=:1\0");
        f.process(21, &["/usr/bin/ibus-daemon"], "DISPLAY=:2\0XAUTHORITY=/a\0");
        f.process(22, &[EXE, "--tray"], "DISPLAY=:3\0XAUTHORITY=/b\0");
        let look = |f: &Fake| Look::take(&f.0.join("proc"));
        let read = |k: Kind, f: &Fake| k.read(&look(f), &uid, "qrdesk +--tray");
        // The first program that has both, in the order of the list.
        let e = read(Kind::Xwayland, &f);
        assert_eq!((&*e.display, &*e.xauth), (":2", "/a"));
        f.end(21);
        assert_eq!(read(Kind::Xwayland, &f).display, ":3");
        // Of several portals the one that knows most; the socket counts more than the display.
        f.process(
            23,
            &["/usr/libexec/xdg-desktop-portal"],
            "WAYLAND_DISPLAY=w\0",
        );
        f.process(24, &["/usr/libexec/xdg-desktop-portal"], "XAUTHORITY=/c\0");
        let e = read(Kind::Wayland, &f);
        assert_eq!((&*e.wl_display, &*e.display), ("w", ""));
        assert!(!Kind::Wayland.is_complete(&e));
        // Another user's are not taken.
        let other = Kind::Xwayland.read(&look(&f), "12345678", "tray");
        assert_eq!(other, Env::default());
    }

    /// The last reading shows no connection manager, but one has started since.
    #[test]
    fn qrd_pace_who_has_just_connected_is_not_cut_off() {
        let f = Fake::new("cm");
        let mut w = f.watch();
        let now = Instant::now();
        w.round(now, none(), "");
        f.process(30, &[EXE, "--cm"], "");
        assert!(!w.look().has_cm(EXE.into()));
        let hour = Duration::from_secs(3601);
        let due = restart_due(
            false,
            hour,
            || 0,
            || {
                w.look_again(now);
                w.look().has_cm(EXE.into())
            },
        );
        assert_eq!(due, Restart::Connected);
    }

    #[test]
    fn qrd_pace_when_a_restart_is_due() {
        let asked = Cell::new(0);
        let due = |cm0: bool, secs: u64, terminals: usize| {
            let since = Duration::from_secs(secs);
            restart_due(
                cm0,
                since,
                || terminals,
                || {
                    asked.set(asked.get() + 1);
                    false
                },
            )
        };
        assert_eq!(due(true, 60, 0), Restart::No);
        assert_eq!(due(false, 3600, 0), Restart::No);
        // This lasts as long as the terminal: no reading of /proc twice a second.
        assert_eq!(due(true, 61, 1), Restart::Terminals);
        assert_eq!(asked.get(), 0);
        assert_eq!(due(true, 61, 0), Restart::Yes);
        assert_eq!(due(false, 3601, 0), Restart::Yes);
        assert_eq!(asked.get(), 2);
    }

    #[test]
    fn qrd_pace_answers_are_kept_by_session() {
        let asked = Cell::new(0);
        let mut kept = Kept::<&str, i32>::default();
        let start = Instant::now();
        let mut get = |marks: Option<u64>, secs: u64, key| {
            let now = start + Duration::from_secs(secs);
            let marks = marks.map(|m| Marks(vec![("sessions", "2".into(), m, 0, 0)]));
            kept.begin(marks, now);
            kept.get(key, now, || {
                asked.set(asked.get() + 1);
                Some(asked.get())
            })
            .unwrap()
        };
        assert_eq!(get(Some(1), 0, "c4"), 1);
        assert_eq!(get(Some(1), 2, "c4"), 1);
        // GDM names it only now; nothing changed in the files.
        assert_eq!(get(Some(1), 2, "c5"), 2);
        assert_eq!(get(Some(1), 5, "c4"), 3, "five seconds");
        assert_eq!(get(Some(2), 5, "c4"), 4, "the files changed");
        assert_eq!(get(None, 5, "c4"), 5);
        assert_eq!(get(None, 5, "c4"), 6, "nothing to go by");
    }

    /// `refresh` and the headless login screen each go by what they saw themselves.
    #[test]
    fn qrd_pace_one_does_not_use_up_the_change_of_the_other() {
        let f = Fake::new("two");
        let mut w = f.watch();
        let mut kept = Kept::<(), i32>::default();
        let now = Instant::now();
        let mut tick = |n: i32| {
            kept.begin(Marks::read(&f.0.join("run")), now);
            kept.get((), now, || Some(n)).unwrap()
        };
        w.round(now, none(), "");
        assert_eq!(tick(1), 1);
        f.session("2", "STATE=active");
        assert_eq!(tick(2), 2);
        assert!(w.round(now, none(), "").sessions);
        f.session("2", "STATE=closing");
        assert!(w.round(now, none(), "").sessions);
        assert_eq!(tick(3), 3);
    }

    /// A session whose start brought not everything: what turns up later is taken at once.
    #[test]
    fn qrd_pace_a_slow_start_is_not_forgotten() {
        let f = Fake::new("slow");
        let (mut w, uid) = (f.watch(), f.uid());
        let start = Instant::now();
        w.session_changed(start, false);
        assert!(!w.read(start, Kind::Xwayland, &uid, "tray").1);
        let soon = start + Duration::from_millis(3100);
        assert!(w.round(soon, none(), "").look);
        let soon = soon + HALF;
        assert!(w.round(soon, none(), "").look, "in every round");
        let env = "DISPLAY=:0\0XAUTHORITY=/x\0";
        f.process(9, &["/usr/bin/ibus-daemon"], env);
        let soon = soon + HALF;
        assert!(w.round(soon, none(), "").look);
        let e = w.env(soon, Kind::Xwayland, &uid, "tray", &Env::default());
        assert_eq!(e.display, ":0");
        let soon = soon + HALF;
        assert!(!w.round(soon, none(), "").look);
    }

    /// The file is on a network disk that does not answer.
    #[test]
    fn qrd_pace_a_disk_that_hangs_does_not_stop_the_service() {
        let f = Fake::new("hang");
        let mut w = f.watch();
        w.follows = true;
        let (go_on, wait) = mpsc::channel::<()>();
        let (called, calls) = mpsc::channel();
        w.xauth = FileWatch::new(Box::new(move |_| {
            called.send(()).unwrap();
            wait.recv().ok();
            Some(FileId(7, 7))
        }));
        let start = Instant::now();
        let (done, rounds) = mpsc::channel();
        std::thread::spawn(move || {
            for i in 0..12 {
                w.round(start + HALF * i, none(), "/home/u/.Xauthority");
            }
            done.send(w).ok();
        });
        let w = rounds.recv_timeout(Duration::from_secs(20));
        let mut w = w.expect("the service loop hangs");
        assert_eq!(w.looks, 3, "every two seconds all the same");
        calls.recv().unwrap();
        assert!(calls.try_recv().is_err(), "one at a time");
        // It answers again, and then a change is seen.
        go_on.send(()).unwrap();
        w.xauth.patient = true;
        assert!(
            w.round(start + HALF * 11, none(), "/home/u/.Xauthority")
                .look
        );
    }

    /// An X11 session keeps the variables it began with, so its file is not looked at.
    #[test]
    fn qrd_pace_the_file_of_an_x11_session_is_left_alone() {
        let f = Fake::new("x11");
        let mut w = f.watch();
        let (called, calls) = mpsc::channel();
        w.xauth = FileWatch::new(Box::new(move |_| {
            called.send(()).unwrap();
            None
        }));
        let now = Instant::now();
        w.session_changed(now, false);
        w.round(now, none(), "/home/u/.Xauthority");
        // One look at a Wayland session before does not change that.
        w.read(now, Kind::Wayland, &f.uid(), "tray");
        w.nothing_missing();
        w.round(now, none(), "/home/u/.Xauthority");
        drop(w);
        assert!(calls.recv().is_err(), "it was looked at");
    }

    /// `loginctl` fails while a session is served: it goes on, and is asked for in the next round.
    #[test]
    fn qrd_pace_a_failure_is_not_an_answer() {
        let f = Fake::new("failure");
        f.session("2", "STATE=active");
        let mut w = f.watch();
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let nobody = || "nobody";
        assert!(w.round(at(0), none(), "").sessions);
        assert_eq!(w.answered(Some(Some("2")), at(0), "", nobody), Some("2"));
        // Someone logs in over SSH; the machine is busy.
        f.session("3", "STATE=active");
        assert!(w.round(at(500), none(), "").sessions);
        assert_eq!(w.answered(None, at(500), "2", nobody), None, "it goes on");
        assert!(
            w.round(at(1000), none(), "").sessions,
            "asked again at once"
        );
        assert_eq!(w.answered(Some(None), at(1000), "2", nobody), None);
        assert!(!w.round(at(1500), none(), "").sessions, "as usual");
        // An answer that there is no session counts at once.
        f.session("3", "STATE=closing");
        assert!(w.round(at(2000), none(), "").sessions);
        let other = w.answered(Some(Some("4")), at(2000), "2", nobody);
        assert_eq!(other, Some("4"));
    }

    #[test]
    fn qrd_pace_failures_end_a_session_after_a_minute() {
        let f = Fake::new("failures");
        f.session("2", "STATE=active");
        let mut w = f.watch();
        let start = Instant::now();
        w.round(start, none(), "");
        w.answered(Some(Some(0)), start, "", || 9);
        let mut fail = |secs: u64| {
            let now = start + Duration::from_secs(secs);
            assert!(w.round(now, none(), "").sessions);
            w.answered(None, now, "2", || 9)
        };
        assert_eq!(fail(5), None);
        assert_eq!(fail(59), None);
        assert_eq!(fail(60), Some(9));
    }

    /// `loginctl` fails, but the session has ended: its file is gone.
    #[test]
    fn qrd_pace_an_ended_session_is_not_held() {
        let f = Fake::new("ended");
        f.session("2", "STATE=active");
        let mut w = f.watch();
        let now = Instant::now();
        w.round(now, none(), "");
        w.answered(Some(Some(0)), now, "", || 9);
        assert_eq!(w.answered(None, now, "2", || 9), None);
        std::fs::remove_file(f.0.join("run/sessions/2")).unwrap();
        w.round(now, none(), "");
        assert_eq!(w.answered(None, now, "2", || 9), Some(9));
    }

    /// The same for the headless login screen.
    #[test]
    fn qrd_pace_failures_are_not_kept() {
        let mut kept = Kept::<&str, i32>::default();
        let start = Instant::now();
        let mut get = |mark: u64, secs: u64, answer: Option<i32>| {
            let now = start + Duration::from_secs(secs);
            let marks = Marks(vec![("sessions", "2".into(), mark, 0, 0)]);
            kept.begin(Some(marks), now);
            kept.get("c4", now, || answer)
        };
        assert_eq!(get(1, 0, None), None);
        assert_eq!(get(1, 0, Some(1)), Some(1), "asked again at once");
        assert_eq!(get(1, 2, None), Some(1), "not asked");
        assert_eq!(get(2, 2, None), None);
        assert_eq!(get(2, 2, Some(2)), Some(2), "asked again at once");
    }

    /// Users are switched while `loginctl` fails: the session of the first goes on, its file is there.
    #[test]
    fn qrd_pace_a_switched_user_is_not_held() {
        let f = Fake::new("switched");
        let mut w = f.watch();
        f.session("2", "STATE=active");
        f.seat("2");
        let start = Instant::now();
        let mut ask = |ms: u64, answer: Option<Option<i32>>| {
            let now = start + Duration::from_millis(ms);
            w.round(now, none(), "");
            let other = w.answered(answer, now, "2", || 9);
            (other, w.proof("2"))
        };
        let (_, before) = ask(0, Some(Some(0)));
        let before = before.unwrap();
        // Someone else logs in over SSH.
        f.session("3", "STATE=active");
        let (other, proof) = ask(30_000, None);
        assert_eq!(other, None, "as long as nothing changes here");
        assert!(proof.is_some());
        let later = start + Duration::from_secs(40);
        assert!(before.holds(later));

        f.seat("3");
        assert!(!before.holds(later), "without the service loop too");
        let (other, proof) = ask(30_500, None);
        assert_eq!(other, None, "it is asked a few times more");
        assert!(proof.is_none(), "but he is not relied on");
        assert_eq!(ask(33_000, None).0, None);
        assert_eq!(ask(33_500, None).0, Some(9), "three seconds, two failures");
        // An answer counts again.
        assert!(ask(34_000, Some(None)).1.is_some());
    }

    /// The session itself changes, as when its user logs out and a program of his goes on.
    #[test]
    fn qrd_pace_a_session_that_changed_is_not_held() {
        let f = Fake::new("closing");
        let mut w = f.watch();
        f.session("2", "STATE=active");
        let start = Instant::now();
        w.round(start, none(), "");
        w.answered(Some(Some(0)), start, "", || 9);
        f.session("2", "STATE=closing");
        let mut fail = |ms: u64| {
            let now = start + Duration::from_millis(ms);
            w.round(now, none(), "");
            w.answered(None, now, "2", || 9)
        };
        assert_eq!(fail(500), None);
        assert_eq!(fail(3500), Some(9));
    }

    /// The machine is busy, and one call takes all of the three seconds.
    #[test]
    fn qrd_pace_one_slow_answer_cuts_nobody_off() {
        let f = Fake::new("slow-answer");
        let mut w = f.watch();
        f.session("2", "STATE=active");
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        w.round(start, none(), "");
        w.answered(Some(Some(0)), start, "", || 9);
        f.seat("2");
        w.round(at(500), none(), "");
        assert_eq!(w.answered(None, at(3500), "2", || 9), None, "asked once");
        assert!(w.proof("2").is_none(), "he is not relied on meanwhile");
        w.round(at(4000), none(), "");
        assert_eq!(w.answered(Some(None), at(4010), "2", || 9), None);
        // The next change begins anew.
        f.seat("2");
        w.round(at(5000), none(), "");
        assert_eq!(w.answered(None, at(8000), "2", || 9), None);
        w.round(at(8500), none(), "");
        assert_eq!(w.answered(None, at(11_500), "2", || 9), Some(9));
    }

    /// The screen is locked: from systemd 256 on that writes the file of the session anew.
    #[test]
    fn qrd_pace_a_locked_screen_is_no_other_user() {
        let f = Fake::new("locked");
        let mut w = f.watch();
        f.session("2", "LOCKED=0");
        f.seat("2");
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        w.round(start, none(), "");
        w.answered(Some(Some(0)), start, "", || 9);
        w.session_changed(start, true);
        let before = w.proof("2").unwrap();
        f.session("2", "LOCKED=1");
        for secs in [5, 20, 59] {
            w.round(at(secs), none(), "");
            assert_eq!(w.answered(None, at(secs), "2", || 9), None);
            assert!(w.proof("2").is_some() && before.holds(at(secs)));
        }
        // Without a seat only its own file tells.
        w.session_changed(at(59), false);
        assert!(w.proof("2").is_none());
    }

    /// Without logind it fails twice a second, for ever.
    #[test]
    fn qrd_pace_failures_do_not_fill_the_log() {
        let f = Fake::new("log");
        f.session("2", "STATE=active");
        let mut w = f.watch();
        let start = Instant::now();
        let mut lines = |from: u32, answer: Option<Option<i32>>, sid: &str| {
            for i in from..from + 400 {
                let now = start + HALF * i;
                w.round(now, none(), "");
                w.answered(answer, now, sid, || 9);
            }
            w.pace.hold.lines
        };
        assert_eq!(lines(0, Some(None), "2"), 0);
        assert_eq!(lines(400, None, "2"), 2, "it fails, it is given up");
        assert_eq!(lines(800, None, ""), 2);
        assert_eq!(lines(1200, Some(None), ""), 3, "it is back");
    }
}
