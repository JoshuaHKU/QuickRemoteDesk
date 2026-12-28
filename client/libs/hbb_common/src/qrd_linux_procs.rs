//! Finding processes on Linux without counting those of containers.
//!
//! The processes of a container on this machine are in `/proc` (and in `ps`) like any other, with
//! the paths they have inside. A copy of this program in a container therefore looked like ours: when
//! its connection manager ended, the service here restarted the real `--server`, and stopping the
//! servers here ended those in there as well. A process is ours if it is in our PID namespace. What
//! cannot be read counts as ours, as it did before: an unneeded restart is better than ending
//! sessions because their manager was overlooked. A container that shares the PID namespace of the
//! host (`--pid=host`) cannot be told apart this way.
//!
//! 在 Linux 上查找进程，但不把容器里的算进来。
//!
//! 同机容器里的进程也出现在 `/proc`（和 `ps`）里，路径是容器内的路径，所以容器里装的本程序看上去就像
//! 我们自己的：它的连接管理进程一结束，宿主机的服务就重启真正的 `--server`；这里停止服务时，也会结束
//! 容器里的进程。判断标准是与本进程在同一个 PID 命名空间。读不到信息的按“是自己的”处理，与以前一致：
//! 宁可多重启一次，也不能漏认连接管理进程而断掉正在进行的会话。与宿主机共用 PID 命名空间的容器
//! （`--pid=host`）用这个办法分不出来。

use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub const PROC: &str = "/proc";

pub struct Proc {
    pub pid: i32,
    /// The effective user, as `ps -u` goes by.
    pub uid: u32,
    /// The arguments, `argv[0]` first.
    pub args: Vec<String>,
}

impl Proc {
    /// As `ps` shows it.
    pub fn line(&self) -> String {
        self.args.join(" ")
    }
}

/// Whether `status`, which everybody may read, shows that the process is in a namespace below the one
/// this /proc is of: it has a number in each of them.
fn is_inside(proc: &Path, pid: &str) -> bool {
    let status = std::fs::read_to_string(proc.join(pid).join("status")).unwrap_or_default();
    let numbers = status.lines().find_map(|l| l.strip_prefix("NSpid:"));
    numbers.is_some_and(|n| n.split_whitespace().count() > 1)
}

/// Whether process `pid` is in our PID namespace. One that is gone is not; see the top of the file for
/// one that cannot be read.
///
/// 进程 `pid` 是否与我们在同一个 PID 命名空间。已经退出的不算；读不到的怎样处理见文件开头。
pub fn is_own(proc: &Path, pid: &str) -> bool {
    let space = |p: &str| std::fs::read_link(proc.join(p).join("ns/pid"));
    match (space("self"), space(pid)) {
        (Ok(ours), Ok(theirs)) => ours == theirs,
        _ => proc.join(pid).exists() && !is_inside(proc, pid),
    }
}

/// The folder of a process with extra rights (gnome-shell may have some) belongs to root, so it only
/// counts where `status` cannot be read.
fn euid(folder: &Path) -> Option<u32> {
    let status = std::fs::read_to_string(folder.join("status")).unwrap_or_default();
    // Real, effective, saved, file system.
    let ids = status.lines().find_map(|l| l.strip_prefix("Uid:"));
    let told = ids.and_then(|l| l.split_whitespace().nth(1)?.parse().ok());
    told.or_else(|| Some(std::fs::metadata(folder).ok()?.uid()))
}

/// One reading of all processes with a command line, by rising number. The service loop takes one
/// every two seconds and answers all its questions from it; each question used to read `/proc` anew.
/// Whether a process is ours, and its other files, are looked at when asked for, so one that has
/// ended since is not found.
///
/// 一次读到的全部有命令行的进程，按进程号排序。服务循环每两秒读一次，用它回答所有问题；以前每个问题都重读
/// 一遍 `/proc`。进程是否属于我们、它的其他文件，都在询问时才读，所以这期间已退出的进程不会被找到。
#[derive(Default)]
pub struct Look {
    proc: PathBuf,
    procs: Vec<Proc>,
}

impl Look {
    pub fn take(proc: &Path) -> Self {
        let mut procs: Vec<Proc> = std::fs::read_dir(proc)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let pid = e.file_name().to_str()?.parse().ok()?;
                // Empty for kernel threads and for what has just ended. Read first: most processes
                // of a big machine are kernel threads, and `status` is what costs most.
                let raw = std::fs::read(e.path().join("cmdline")).ok()?;
                let raw = raw.strip_suffix(b"\0").unwrap_or(&raw);
                if raw.is_empty() {
                    return None;
                }
                let args = raw
                    .split(|b| *b == 0)
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect();
                let uid = euid(&e.path())?;
                Some(Proc { pid, uid, args })
            })
            .collect();
        procs.sort_by_key(|p| p.pid);
        Self {
            proc: proc.to_owned(),
            procs,
        }
    }

    fn fits(&self, p: &Proc, fits: impl Fn(&Proc) -> bool) -> bool {
        fits(p) && is_own(&self.proc, &p.pid.to_string())
    }

    /// Our processes whose command line fits. The namespace is only looked at for those that fit.
    pub fn own(&self, fits: impl Fn(&Proc) -> bool) -> Vec<&Proc> {
        let procs = self.procs.iter();
        procs.filter(|p| self.fits(p, &fits)).collect()
    }

    /// See [`has_cm`].
    pub fn has_cm(&self, exe: PathBuf) -> bool {
        let ours = program(exe);
        let by_line = format!("{ours} --cm");
        let is_cm = |p: &Proc| {
            let by_args = p.args.get(1).is_some_and(|a| a.starts_with("--cm"));
            // Asked for twice a second, so the file is only looked up for those it can matter for.
            if !by_args && !p.line().contains(&by_line) {
                return false;
            }
            match std::fs::read_link(self.folder(p).join("exe")) {
                Ok(e) => program(e) == ours && by_args,
                Err(_) => p.line().contains(&by_line),
            }
        };
        self.procs.iter().any(|p| self.fits(p, is_cm))
    }

    /// See [`named`].
    pub fn named(&self, name: &str) -> Vec<&Proc> {
        self.own(|p| is_named(&self.folder(p), name))
    }

    fn folder(&self, p: &Proc) -> PathBuf {
        self.proc.join(p.pid.to_string())
    }

    /// The environment `p` was started with; empty if it cannot be read.
    pub fn environ(&self, p: &Proc) -> Vec<u8> {
        std::fs::read(self.folder(p).join("environ")).unwrap_or_default()
    }

    /// Variables from the environment of our last process of user `uid` whose command line fits, in
    /// the order of `names`; empty where there is none.
    pub fn env_of_last<const N: usize>(
        &self,
        uid: u32,
        fits: impl Fn(&str) -> bool,
        names: [&str; N],
    ) -> [String; N] {
        let found = self.own(|p| p.uid == uid && fits(&p.line()));
        let env = found.last().map(|p| self.environ(p)).unwrap_or_default();
        names.map(|name| {
            let mut values = env.split(|b| *b == 0).filter_map(|v| {
                let v = v.strip_prefix(name.as_bytes())?;
                v.strip_prefix(b"=")
            });
            let last = values.next_back().unwrap_or_default();
            String::from_utf8_lossy(last).trim_end().to_owned()
        })
    }
}

fn is_named(folder: &Path, name: &str) -> bool {
    std::fs::read_to_string(folder.join("comm")).is_ok_and(|c| c.contains(name))
}

/// Our processes whose command line fits, by rising number. The namespace is only looked at for
/// those that fit.
pub fn own(proc: &Path, fits: impl Fn(&Proc) -> bool) -> Vec<Proc> {
    let mut look = Look::take(proc);
    let mut procs = std::mem::take(&mut look.procs);
    procs.retain(|p| look.fits(p, &fits));
    procs
}

/// The path of a program without the mark that Linux adds once the file was replaced by an upgrade.
fn program(p: PathBuf) -> String {
    let p = p.to_string_lossy();
    p.strip_suffix(" (deleted)").unwrap_or(&p).to_owned()
}

/// Whether a connection manager (`--cm`, `--cm-no-ui`) of the program at `exe` runs here, for any user.
/// The program is told by the file that runs, which stays the same after an upgrade except for the
/// mark; where that cannot be read, by the command line.
///
/// `exe` 这个程序的连接管理进程（`--cm`、`--cm-no-ui`）是否在运行，不分用户。按实际运行的文件认程序：
/// 升级后除了多一个“(deleted)”标记，路径不变；读不到时按命令行认。
pub fn has_cm(proc: &Path, exe: PathBuf) -> bool {
    Look::take(proc).has_cm(exe)
}

/// Our processes with `name` in the name of their program, as `pgrep` finds them.
pub fn named(proc: &Path, name: &str) -> Vec<Proc> {
    own(proc, |p| is_named(&proc.join(p.pid.to_string()), name))
}

/// A variable from the environment of our last process of user `uid` whose command line fits; empty
/// if there is none.
pub fn env_of_last(proc: &Path, name: &str, uid: u32, fits: impl Fn(&str) -> bool) -> String {
    let [value] = Look::take(proc).env_of_last(uid, fits, [name]);
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const EXE: &str = "/usr/share/qrdesk/qrdesk";
    const HERE: &str = "pid:[4026531836]";
    const BOX: &str = "pid:[4026533001]";

    struct Fake(PathBuf);

    impl Fake {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("qrd-procs-{}-{name}", std::process::id()));
            std::fs::remove_dir_all(&d).ok();
            let f = Self(d);
            f.space("self", HERE);
            // What else is in /proc.
            std::fs::write(f.0.join("uptime"), "1 1").unwrap();
            f
        }

        fn space(&self, pid: &str, ns: &str) {
            std::fs::create_dir_all(self.0.join(pid).join("ns")).unwrap();
            symlink(ns, self.0.join(pid).join("ns/pid")).unwrap();
        }

        /// `ns` and `exe`: `None` if they cannot be read.
        fn add(&self, pid: i32, ns: Option<&str>, exe: Option<&str>, args: &[&str]) -> &Self {
            let name = pid.to_string();
            let d = self.0.join(&name);
            std::fs::create_dir_all(&d).unwrap();
            if let Some(ns) = ns {
                self.space(&name, ns);
            }
            if let Some(exe) = exe {
                symlink(exe, d.join("exe")).unwrap();
            }
            let mut line = args.join("\0");
            if !line.is_empty() {
                line.push('\0');
            }
            std::fs::write(d.join("cmdline"), line).unwrap();
            self
        }

        fn has_cm(&self) -> bool {
            has_cm(&self.0, EXE.into())
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[test]
    fn qrd_procs_cm_in_a_container_is_not_ours() {
        let f = Fake::new("box");
        f.add(70, Some(BOX), Some(EXE), &[EXE, "--cm"]);
        f.add(71, Some(BOX), Some(EXE), &[EXE, "--cm-no-ui", "--with-ui"]);
        assert!(!f.has_cm());
        f.add(72, Some(HERE), Some(EXE), &[EXE, "--cm-no-ui", "--with-ui"]);
        assert!(f.has_cm());
    }

    #[test]
    fn qrd_procs_our_cm_is_never_missed() {
        let gone = format!("{EXE} (deleted)");
        for (name, ns, exe, args) in [
            ("plain", Some(HERE), Some(EXE), &[EXE, "--cm"][..]),
            (
                "demand",
                Some(HERE),
                Some(EXE),
                &[EXE, "--cm", "--on-demand"],
            ),
            // Upgraded while it ran.
            ("deleted", Some(HERE), Some(&*gone), &[EXE, "--cm"]),
            // Started through a link.
            ("link", Some(HERE), Some(EXE), &["qrdesk", "--cm"]),
            ("no-exe", Some(HERE), None, &[EXE, "--cm"]),
            ("no-ns", None, Some(EXE), &[EXE, "--cm"]),
            ("nothing", None, None, &[EXE, "--cm"]),
        ] {
            let f = Fake::new(name);
            f.add(80, ns, exe, args);
            assert!(f.has_cm(), "{}", name);
            // The service was replaced as well: its own path has the mark then.
            assert!(has_cm(&f.0, gone.clone().into()), "{}", name);
        }
        // Our own namespace cannot be read: nothing can be ruled out.
        let f = Fake::new("no-self");
        std::fs::remove_dir_all(f.0.join("self")).unwrap();
        f.add(81, Some(BOX), Some(EXE), &[EXE, "--cm"]);
        assert!(f.has_cm());
    }

    /// Another user's process: the link of its namespace is not for us to read.
    #[test]
    fn qrd_procs_told_by_the_status() {
        let f = Fake::new("status");
        for (pid, line) in [
            ("90", "NSpid:\t90\t7\n"),
            ("91", "NSpid:\t91\n"),
            ("92", ""),
        ] {
            f.add(pid.parse().unwrap(), None, None, &[EXE, "--server"]);
            std::fs::write(f.0.join(pid).join("status"), format!("Name:\tx\n{line}")).unwrap();
        }
        let own = |pid| is_own(&f.0, pid);
        assert!(!own("90") && own("91") && own("92") && !own("93"));
    }

    #[test]
    fn qrd_procs_others_are_no_cm() {
        let f = Fake::new("others");
        f.add(1, Some(HERE), Some(EXE), &[EXE, "--service"]);
        f.add(2, Some(HERE), Some(EXE), &[EXE, "--server"]);
        f.add(3, Some(HERE), Some("/usr/bin/vim"), &["vim", "--cm"]);
        let line = format!("{EXE} --cm");
        f.add(4, Some(HERE), Some("/usr/bin/grep"), &["grep", &line]);
        f.add(5, Some(HERE), None, &[]);
        assert!(!f.has_cm());
        assert!(!has_cm(Path::new("/nowhere/proc"), EXE.into()));
    }

    #[test]
    fn qrd_procs_own_in_order() {
        let f = Fake::new("order");
        f.add(100, Some(HERE), None, &[EXE, "--server"]);
        f.add(9, Some(HERE), None, &["sudo", "-E", EXE, "--server"]);
        f.add(50, Some(BOX), None, &[EXE, "--server"]);
        f.add(51, None, None, &[EXE, "--server"]);
        let servers = own(&f.0, |p| p.line().contains("qrdesk --server"));
        let pids: Vec<i32> = servers.iter().map(|p| p.pid).collect();
        assert_eq!(pids, [9, 51, 100]);
    }

    #[test]
    fn qrd_procs_by_the_name_of_the_program() {
        let f = Fake::new("named");
        for (pid, ns, name) in [
            (5, BOX, "Xwayland"),
            (6, HERE, "Xwayland"),
            (7, HERE, "vim"),
        ] {
            f.add(
                pid,
                Some(ns),
                None,
                &["/usr/bin/Xwayland", &format!(":{pid}")],
            );
            std::fs::write(f.0.join(pid.to_string()).join("comm"), format!("{name}\n")).unwrap();
        }
        let found = named(&f.0, "Xwayland");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].args[1], ":6");
    }

    #[test]
    fn qrd_procs_environment_of_the_last_one() {
        let f = Fake::new("env");
        let me = std::fs::metadata(&f.0).unwrap().uid();
        for (pid, ns, env) in [
            (20, HERE, "DISPLAY=:1\0DISPLAY_X=no\0"),
            (100, HERE, "HOME=/home/a\0DISPLAY=:2\0"),
            (200, BOX, "DISPLAY=:99\0"),
        ] {
            f.add(pid, Some(ns), None, &["/usr/bin/gnome-shell"]);
            std::fs::write(f.0.join(pid.to_string()).join("environ"), env).unwrap();
        }
        let get = |name, uid| env_of_last(&f.0, name, uid, |l| l.contains("gnome-shell"));
        assert_eq!(get("DISPLAY", me), ":2");
        assert_eq!(get("XAUTHORITY", me), "");
        assert_eq!(get("DISPLAY", me + 1), "");
        let status = format!("Name:\tx\nUid:\t0\t{}\t0\t0\nGid:\t0\t0\t0\t0\n", me + 1);
        std::fs::write(f.0.join("100/status"), status).unwrap();
        assert_eq!(get("DISPLAY", me + 1), ":2");
        assert_eq!(get("DISPLAY", me), ":1");
    }

    /// Reading `status` of over a thousand kernel threads was most of the cost. Here it is a pipe
    /// nobody writes to: whoever reads it is stuck.
    #[test]
    fn qrd_procs_kernel_threads_cost_no_status() {
        let f = Fake::new("kernel");
        f.add(2, Some(HERE), None, &[]);
        f.add(80, Some(HERE), Some(EXE), &[EXE, "--server"]);
        let pipe = f.0.join("2/status");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        let proc = f.0.clone();
        std::thread::spawn(move || tx.send(own(&proc, |_| true).len()));
        let found = rx.recv_timeout(std::time::Duration::from_secs(5));
        // Lets a stuck reader go.
        let mut hold = std::fs::OpenOptions::new();
        hold.read(true).write(true).open(&pipe).ok();
        assert_eq!(found, Ok(1), "a kernel thread's status was read");
    }

    /// All answers from one reading are what separate readings give.
    #[test]
    fn qrd_procs_one_look_answers_all() {
        let f = Fake::new("look");
        let me = std::fs::metadata(&f.0).unwrap().uid();
        for (pid, ns, comm, args) in [
            (10, HERE, "Xwayland", &["/usr/bin/Xwayland", ":0"][..]),
            (11, BOX, "Xwayland", &["/usr/bin/Xwayland", ":9"]),
            (12, HERE, "qrdesk", &[EXE, "--cm"]),
            (13, HERE, "portal", &["/usr/libexec/xdg-desktop-portal"]),
            (14, BOX, "portal", &["/usr/libexec/xdg-desktop-portal"]),
        ] {
            f.add(pid, Some(ns), Some(args[0]), args);
            let d = f.0.join(pid.to_string());
            std::fs::write(d.join("comm"), comm).unwrap();
            std::fs::write(d.join("environ"), format!("A={pid}\0B=b \0")).unwrap();
        }
        let look = Look::take(&f.0);
        let pids = |l: Vec<&Proc>| l.iter().map(|p| p.pid).collect::<Vec<_>>();
        assert_eq!(pids(look.named("Xwayland")), [10]);
        assert_eq!(pids(look.own(|_| true)), [10, 12, 13]);
        assert!(look.has_cm(EXE.into()));
        let env = look.env_of_last(me, |l| l.contains("portal"), ["A", "B", "C"]);
        assert_eq!(env, ["13", "b", ""]);
        assert_eq!(env_of_last(&f.0, "A", me, |l| l.contains("portal")), env[0]);
        // One that ended since the reading is not found.
        std::fs::remove_dir_all(f.0.join("12")).unwrap();
        assert!(!look.has_cm(EXE.into()));
    }
}
