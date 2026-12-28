use super::{backup::to_disk, *};
use std::sync::{atomic::AtomicBool, Mutex};

fn leak() -> &'static Asker {
    Box::leak(Box::new(Asker::new()))
}

/// Stands in for a print service that hangs until it is let go.
fn hung() -> (Sender<()>, impl FnOnce() -> bool + Send + 'static) {
    let (tx, rx) = channel::<()>();
    (tx, move || {
        rx.recv().ok();
        true
    })
}

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_secs(20);

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("qrd-update-job-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn qrd_update_a_hung_service_is_not_waited_for() {
    let a = leak();
    assert_eq!(a.ask(LONG, "test", || 7), Some(7));
    let (go, call) = hung();
    let start = Instant::now();
    assert_eq!(a.ask(SHORT, "test", call), None);
    assert!(start.elapsed() < LONG / 2);
    // While it hangs, the next caller does not even wait.
    let asked = Arc::new(AtomicBool::new(false));
    let seen = asked.clone();
    let start = Instant::now();
    let r = a.ask(LONG, "test", move || seen.store(true, Ordering::SeqCst));
    assert_eq!(r, None);
    assert!(start.elapsed() < LONG / 2);
    assert!(!asked.load(Ordering::SeqCst));
    // It works again: so do the questions.
    go.send(()).unwrap();
    let start = Instant::now();
    while a.held.load(Ordering::SeqCst) > 0 {
        assert!(start.elapsed() < LONG);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(a.ask(LONG, "test", || 8), Some(8));
}

#[test]
fn qrd_update_printer_step_is_skipped_or_ended() {
    let done = Arc::new(AtomicBool::new(false));
    let job = |d: &Arc<AtomicBool>| {
        let d = d.clone();
        move || {
            d.store(true, Ordering::SeqCst);
            Ok(())
        }
    };
    let (_go, call) = hung();
    let r = printer_step(
        leak(),
        "printer",
        (SHORT, LONG),
        move || {
            call();
        },
        job(&done),
    );
    assert!(r.unwrap_err().to_string().contains("does not answer"));
    assert!(!done.load(Ordering::SeqCst));
    // It answers, but then hangs in the work itself.
    let (_go, call) = hung();
    let r = printer_step(
        leak(),
        "printer",
        (LONG, SHORT),
        || {},
        move || {
            call();
            Ok(())
        },
    );
    assert!(r.unwrap_err().to_string().contains("not finished"));
    printer_step(leak(), "printer", (LONG, LONG), || {}, job(&done)).unwrap();
    assert!(done.load(Ordering::SeqCst));
}

/// Records what was done; `fail` names the steps that go wrong, each as often as it is listed.
#[derive(Clone, Default)]
struct Fake {
    log: Arc<Mutex<Vec<&'static str>>>,
    fail: Arc<Mutex<Vec<&'static str>>>,
    hang: Option<&'static str>,
    /// Ends what hangs.
    stopped: Arc<AtomicBool>,
    /// Hangs a second longer.
    deaf: bool,
    stop_hangs: bool,
    own_watch: Option<Watch>,
    backup: bool,
}

impl Fake {
    fn failing(steps: &[&'static str]) -> Self {
        Self {
            fail: Arc::new(Mutex::new(steps.to_vec())),
            ..Default::default()
        }
    }
    fn step(&self, s: &'static str) -> ResultType<()> {
        self.log.lock().unwrap().push(s);
        if self.hang == Some(s) {
            // Not only for a while: on a busy computer that may be over before the time is up.
            let start = Instant::now();
            while !self.stopped.load(Ordering::SeqCst) && start.elapsed() < LONG {
                std::thread::sleep(Duration::from_millis(2));
            }
            if self.deaf {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        let mut f = self.fail.lock().unwrap();
        if let Some(i) = f.iter().position(|x| *x == s) {
            f.remove(i);
            bail!("{s} failed");
        }
        Ok(())
    }
    fn seen(&self) -> Vec<&'static str> {
        self.log.lock().unwrap().clone()
    }
}

impl Host for Fake {
    fn close_windows(&self) -> ResultType<()> {
        self.step("close")
    }
    fn copy(&self) -> ResultType<()> {
        self.step("copy")
    }
    fn check(&self) -> ResultType<()> {
        self.step("check")
    }
    fn finish(&self) -> ResultType<()> {
        self.step("finish")
    }
    fn extras(&self) {
        self.step("extras").ok();
    }
    fn watch(&self) -> Option<Watch> {
        self.own_watch.clone()
    }
    fn stop_commands(&self) {
        // What hangs hears of it even when this does not come back.
        self.stopped.store(true, Ordering::SeqCst);
        if self.stop_hangs {
            std::thread::sleep(LONG);
        }
    }
    fn put_back(&self) -> bool {
        self.step("back").ok();
        self.backup
    }
    fn start_service(&self) {
        self.step("service").ok();
    }
    fn reopen(&self) {
        self.step("reopen").ok();
    }
}

fn limits() -> Limits {
    Limits {
        total: LONG,
        restore: Duration::from_millis(300),
        restored: LONG,
        leave: Duration::from_millis(100),
        way_back: LONG,
        retry: Duration::from_millis(1),
    }
}

fn go(f: &Fake, watch: Option<Watch>) -> ResultType<()> {
    let h = f.clone();
    run(
        watch,
        limits(),
        || {},
        move || h.step("ask").map(|_| h),
        || {},
    )
}

#[test]
fn qrd_update_windows_come_back_whatever_fails() {
    let all = [
        "ask", "close", "copy", "check", "finish", "reopen", "extras",
    ];
    let f = Fake::default();
    go(&f, None).unwrap();
    assert_eq!(f.seen(), all);
    // Nothing is closed when a question fails.
    let f = Fake::failing(&["ask"]);
    assert!(go(&f, None).is_err());
    assert_eq!(f.seen(), ["ask"]);
    let f = Fake::failing(&["close"]);
    assert!(go(&f, None).is_err());
    assert_eq!(f.seen(), ["ask", "close", "reopen"]);
    let f = Fake::failing(&["copy"]);
    assert!(go(&f, None).is_err());
    assert_eq!(
        f.seen(),
        ["ask", "close", "copy", "back", "service", "reopen"]
    );
    let f = Fake::failing(&["finish"]);
    assert!(go(&f, None).is_err());
    assert_eq!(
        f.seen(),
        ["ask", "close", "copy", "check", "finish", "back", "service", "reopen"]
    );
}

#[test]
fn qrd_update_files_that_did_not_arrive_are_a_failure() {
    let f = Fake::failing(&["check"]);
    go(&f, None).unwrap();
    assert_eq!(
        f.seen(),
        ["ask", "close", "copy", "check", "copy", "check", "finish", "reopen", "extras"]
    );
    let f = Fake::failing(&["check", "check"]);
    assert!(go(&f, None).is_err());
    assert!(!f.seen().contains(&"finish"));
    assert_eq!(f.seen().last(), Some(&"reopen"));
}

#[test]
fn qrd_update_goes_on_without_the_print_service() {
    let f = Fake::default();
    let h = f.clone();
    let (_go, call) = hung();
    run(
        None,
        limits(),
        || {},
        move || {
            // As `plan` does it: unknown counts as "no printer".
            assert!(!leak().ask(SHORT, "printer", call).unwrap_or(false));
            Ok(h)
        },
        || {},
    )
    .unwrap();
    assert!(f.seen().contains(&"finish"));
}

/// What the watchdog does when every old file is back.
fn dog_done(w: &Watch) {
    std::fs::write(w.restored(), b"1").unwrap();
    w.disarm();
}

/// Runs one that hangs at `hang`, waits until both threads are done, and tells what was done.
fn out_of_time_at(
    hang: &'static str,
    deaf: bool,
    backup: bool,
    watch: Option<Watch>,
) -> Vec<&'static str> {
    out_of_time_after(Duration::from_millis(200), hang, deaf, backup, watch)
}

/// The same without a watchdog. A busy computer may need all the time there is for the way to `hang`; then
/// once more with ten times as much.
fn out_of_time_in(hang: &'static str, deaf: bool, backup: bool) -> Vec<&'static str> {
    let mut seen = vec![];
    for total in [200, 2_000, 20_000] {
        seen = out_of_time_after(Duration::from_millis(total), hang, deaf, backup, None);
        if seen.contains(&hang) {
            break;
        }
    }
    seen
}

fn out_of_time_after(
    total: Duration,
    hang: &'static str,
    deaf: bool,
    backup: bool,
    watch: Option<Watch>,
) -> Vec<&'static str> {
    let f = Fake {
        hang: Some(hang),
        deaf,
        backup,
        ..Default::default()
    };
    let (tx, rx) = channel();
    let h = f.clone();
    let l = Limits { total, ..limits() };
    let main = std::thread::spawn(move || {
        run(
            watch,
            l,
            || {},
            move || Ok(h),
            move || {
                tx.send(()).ok();
            },
        )
        .is_err()
    });
    rx.recv_timeout(LONG * 3).unwrap();
    assert!(main.join().unwrap());
    f.seen()
}

#[test]
fn qrd_update_out_of_time_no_step_begins_after_the_way_back() {
    // `deaf`: the step goes on for a while although its commands were ended.
    for deaf in [false, true] {
        // The windows took too long: nothing is copied any more.
        let seen = out_of_time_in("close", deaf, false);
        assert_eq!(seen, ["close", "reopen"]);
        // Held up in the copy: neither compared, finished nor copied again.
        let seen = out_of_time_in("copy", deaf, false);
        assert_eq!(seen, ["close", "copy", "back", "service", "reopen"]);
        let seen = out_of_time_in("finish", deaf, true);
        assert_eq!(seen, ["close", "copy", "check", "finish", "back", "reopen"]);
    }
}

#[test]
fn qrd_update_out_of_time_while_the_watchdog_restores() {
    let d = scratch("late-watch");
    let w = Watch::new(d.clone());
    w.arm().unwrap();
    assert_eq!(
        out_of_time_at("close", true, true, Some(w.clone())),
        ["close", "reopen"]
    );
    assert_eq!(w.told(), Some(Outcome::Unchanged));
    w.arm().unwrap();
    let dog = w.clone();
    let t = std::thread::spawn(move || {
        while dog.told().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::write(dog.restoring(), b"").unwrap();
        std::thread::sleep(Duration::from_secs(1));
        dog_done(&dog);
    });
    // The main thread gets out of the copy meanwhile, and does nothing more.
    assert_eq!(
        out_of_time_at("copy", true, true, Some(w)),
        ["close", "copy", "reopen"]
    );
    t.join().unwrap();
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_a_restore_under_way_is_waited_for() {
    let d = scratch("restoring");
    let w = Watch::new(d.clone());
    w.arm().unwrap();
    let f = Fake::failing(&["finish"]);
    let (dog, log) = (w.clone(), f.log.clone());
    let t = std::thread::spawn(move || {
        while dog.told().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::write(dog.restoring(), b"").unwrap();
        // Longer than it may take to begin.
        std::thread::sleep(limits().restore * 3);
        log.lock().unwrap().push("restored");
        dog_done(&dog);
    });
    assert!(go(&f, Some(w)).is_err());
    t.join().unwrap();
    // Not by the watchdog, which never does that: what it says must still be there to be read.
    std::fs::remove_dir_all(&d).unwrap();
    assert_eq!(f.seen()[5..], ["restored", "reopen"]);
}

/// The marks go one after the other, and whoever looks in between sees only some of them.
#[test]
fn qrd_update_restored_is_what_the_watchdog_says() {
    let d = scratch("gap");
    let w = Watch::new(d.clone());
    let quick = Duration::from_millis(40);
    let run_dog = |complete: bool| {
        w.arm().unwrap();
        assert!(!w.restored().exists());
        std::fs::write(w.restoring(), b"1").unwrap();
        let dog = w.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(quick * 3);
            if complete {
                std::fs::write(dog.restored(), b"1").unwrap();
            }
            std::fs::remove_file(dog.restoring()).unwrap();
            std::thread::sleep(quick * 3);
            std::fs::remove_file(dog.watching()).unwrap();
        });
        let r = w.wait_restored(quick, LONG);
        t.join().unwrap();
        r
    };
    assert!(run_dog(true));
    // Gone, but it did not say so: the files are not all back.
    let start = Instant::now();
    assert!(!run_dog(false));
    assert!(start.elapsed() < LONG);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A file that cannot be looked at is not a file that is gone.
#[cfg(unix)]
#[test]
fn qrd_update_a_mark_that_cannot_be_read_is_still_there() {
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("denied");
    let w = Watch::new(d.clone());
    w.arm().unwrap();
    let mode = |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).unwrap();
    std::fs::write(w.restoring(), b"1").unwrap();
    mode(0o000);
    let readable = std::fs::metadata(w.watching()).is_ok();
    let seen = there(&w.watching());
    mode(0o700);
    // (Root reads everything.)
    assert!(readable || seen);
    assert!(!there(&d.join("none")));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_a_second_updater_of_an_old_build() {
    assert!(started_by_old_build(81, false) && started_by_old_build(82, true));
    assert!(!started_by_old_build(83, true) && !started_by_old_build(84, false));
    // Not known: as the marks say.
    assert!(started_by_old_build(0, false) && !started_by_old_build(0, true));
    let d = scratch("claim");
    let w = Watch::new(d.clone());
    assert_eq!(w.claimed_by(), None);
    w.claim();
    assert_eq!(w.claimed_by(), Some(std::process::id()));
    // Only before the first file is touched may a watchdog be taken away.
    let install = d.join("install");
    std::fs::create_dir(&install).unwrap();
    w.arm().unwrap();
    assert!(!w.is_half_way(&install));
    std::fs::write(w.restoring(), b"1").unwrap();
    assert!(w.is_half_way(&install));
    std::fs::remove_file(w.restoring()).unwrap();
    std::fs::write(install.join(crate::qrd_update::UPGRADING_FILE), b"").unwrap();
    assert!(w.is_half_way(&install));
    w.disarm();
    assert!(!w.is_half_way(&install));
    // One that is gone, or this very process, is not another updater.
    assert!(!w.is_claimed("QrdNoSuchApp"));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_only_the_installed_program_is_ended() {
    let same = |a: &str, b: &str| same_program(Path::new(a), Path::new(b));
    assert!(same(
        r"C:\Program Files\QRDesk\QRDesk.exe",
        r"\\?\c:\program files\qrdesk\QRDesk.exe"
    ));
    assert!(!same(
        r"C:\Temp\QRDesk.exe",
        r"C:\Program Files\QRDesk\QRDesk.exe"
    ));
    assert!(!same("", ""));
    let me = Pid::from_u32(std::process::id());
    let exe = std::env::current_exe().unwrap();
    assert_eq!(running_from(vec![me], &exe), [me]);
    assert!(running_from(vec![me], Path::new("/other")).is_empty());
}

#[test]
fn qrd_update_restores_from_here_when_nobody_else_does() {
    // Started by an older build, whose watchdog does not listen.
    let f = Fake {
        backup: true,
        ..Fake::failing(&["check", "check"])
    };
    assert!(go(&f, None).is_err());
    assert_eq!(f.seen()[6..], ["back", "reopen"]);
    // A watchdog that began and never ended is not waited for without end.
    let d = scratch("stuck-dog");
    let w = Watch::new(d.clone());
    w.arm().unwrap();
    std::fs::write(w.restoring(), b"").unwrap();
    let quick = Duration::from_millis(60);
    assert!(!w.wait_restored(quick, quick * 2));
    let f = Fake {
        backup: true,
        ..Fake::failing(&["copy"])
    };
    let h = f.clone();
    let l = Limits {
        restore: quick,
        restored: quick * 2,
        ..limits()
    };
    assert!(run(Some(w.clone()), l, || {}, move || Ok(h), || {}).is_err());
    assert_eq!(f.seen()[2..], ["back", "reopen"]);
    // The next update may begin.
    assert!(!w.is_on() && !w.restoring().exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_says_when_nothing_changed() {
    for (fail, want) in [("ask", 1), ("close", 1), ("copy", 0)] {
        let n = Arc::new(AtomicIsize::new(0));
        let (f, m) = (Fake::failing(&[fail]), n.clone());
        let r = run(
            None,
            limits(),
            move || {
                m.fetch_add(1, Ordering::SeqCst);
            },
            move || f.step("ask").map(|_| f),
            || {},
        );
        assert!(r.is_err());
        assert_eq!(n.load(Ordering::SeqCst), want, "{fail}");
    }
}

#[test]
fn qrd_update_commands_that_cannot_be_ended_do_not_hold_up_the_way_back() {
    let f = Fake {
        hang: Some("copy"),
        deaf: true,
        stop_hangs: true,
        backup: true,
        ..Default::default()
    };
    let h = f.clone();
    let l = Limits {
        total: Duration::from_millis(100),
        ..limits()
    };
    let start = Instant::now();
    assert!(run(None, l, || {}, move || Ok(h), || {}).is_err());
    assert!(start.elapsed() < LONG);
    assert_eq!(f.seen(), ["close", "copy", "back", "reopen"]);
}

#[test]
fn qrd_update_a_watchdog_of_its_own_is_told() {
    let d = scratch("own");
    let w = Watch::new(d.clone());
    for (fail, want) in [("close", Outcome::Unchanged), ("copy", Outcome::Failed)] {
        w.arm().unwrap();
        assert!(!w.wait_ready(Duration::from_millis(20)));
        std::fs::write(w.ready(), b"1").unwrap();
        assert!(w.wait_ready(LONG));
        let f = Fake {
            own_watch: Some(w.clone()),
            ..Fake::failing(&[fail])
        };
        let dog = w.clone();
        let t = std::thread::spawn(move || {
            while dog.told().is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
            let told = dog.told();
            dog_done(&dog);
            told
        });
        let (h, log) = (f.clone(), f.log.clone());
        let r = run(
            None,
            limits(),
            move || log.lock().unwrap().push("unchanged"),
            move || Ok(h),
            || {},
        );
        assert!(r.is_err());
        assert_eq!(t.join().unwrap(), Some(want));
        assert!(!w.ready().exists());
        let seen = f.seen();
        // The old build's own window is seen to after everything is open again.
        if want == Outcome::Unchanged {
            assert_eq!(seen, ["close", "reopen", "unchanged"]);
        } else {
            assert_eq!(seen, ["close", "copy", "reopen"]);
        }
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_nobody_is_cut_off() {
    let answer = |s: &str| format!(r#"{{"build":81,"sessions":{s}}}"#);
    assert_eq!(sessions_of(&answer(r#"{"control":0,"web":0}"#)), Some(0));
    assert_eq!(sessions_of(&answer(r#"{"control":1,"web":2}"#)), Some(3));
    for unknown in ["null", "{}", r#"{"control":null,"web":0}"#] {
        assert_eq!(sessions_of(&answer(unknown)), None, "{unknown}");
    }
    assert_eq!(sessions_of(""), None);
    let tick = Duration::from_millis(1);
    let mut left = 3;
    assert!(wait_idle(
        || {
            left -= 1;
            Some(left)
        },
        tick,
        LONG
    ));
    assert_eq!(left, 0);
    assert!(!wait_idle(|| Some(1), tick, SHORT));
    assert!(!wait_idle(|| None, tick, SHORT));
}

#[test]
fn qrd_update_commands_do_not_begin_after_the_stop() {
    let c = Commands::new();
    assert!(!c.stopped());
    assert!(c.started(7));
    c.ended();
    c.stop(|_| panic!("nothing runs"));
    // One that was being started at that moment is ended by whoever started it.
    assert!(c.stopped() && !c.started(8));
    let c = Commands::new();
    assert!(c.started(9));
    let mut ended = 0;
    c.stop(|pid| ended = pid);
    assert_eq!(ended, 9);
}

#[test]
fn qrd_update_programs_of_the_system_have_a_limit() {
    use std::process::Command;
    #[cfg(unix)]
    let (mut quick, mut slow) = {
        let mut q = Command::new("sh");
        q.args(["-c", "exit 3"]);
        let mut s = Command::new("sleep");
        s.arg("60");
        (q, s)
    };
    #[cfg(windows)]
    let (mut quick, mut slow) = {
        let mut q = Command::new("cmd");
        q.args(["/C", "exit 3"]);
        let mut s = Command::new("ping");
        s.args(["-n", "60", "127.0.0.1"]);
        (q, s)
    };
    assert_eq!(run_within(&mut quick, LONG).unwrap(), 3);
    let start = Instant::now();
    assert!(run_within(&mut slow, SHORT).is_err());
    assert!(start.elapsed() < LONG);
    assert!(run_within(&mut Command::new("qrd-no-such-program"), LONG).is_err());
    let start = Instant::now();
    assert!(output_within(&mut slow, SHORT).is_err());
    assert!(start.elapsed() < LONG);
    #[cfg(unix)]
    let mut says = Command::new("echo");
    #[cfg(windows)]
    let mut says = Command::new("cmd");
    #[cfg(windows)]
    says.args(["/C", "echo"]);
    says.arg("yes");
    assert_eq!(output_within(&mut says, LONG).unwrap().trim(), "yes");
}

#[test]
fn qrd_update_tells_the_watchdog_what_happened() {
    let d = scratch("watch");
    let w = Watch::new(d.clone());
    // Nobody watches: nothing is written.
    assert!(!w.is_on());
    assert!(!w.tell(Outcome::Failed));
    assert_eq!(w.told(), None);
    // The files are as they were.
    w.arm().unwrap();
    let f = Fake::failing(&["close"]);
    assert!(go(&f, Some(w.clone())).is_err());
    assert_eq!(w.told(), Some(Outcome::Unchanged));
    // A new update forgets that.
    w.arm().unwrap();
    assert_eq!(w.told(), None);
    // Files were replaced; the watchdog (here a thread) puts them back before the windows open.
    let f = Fake::failing(&["finish"]);
    let (dog, log) = (w.clone(), f.log.clone());
    let t = std::thread::spawn(move || {
        while dog.told().is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        log.lock().unwrap().push("restored");
        dog_done(&dog);
        dog.told()
    });
    let r = run(
        Some(w.clone()),
        Limits {
            restore: LONG,
            ..limits()
        },
        || panic!("the watchdog is told"),
        {
            let h = f.clone();
            move || Ok(h)
        },
        || {},
    );
    assert!(r.is_err());
    assert_eq!(t.join().unwrap(), Some(Outcome::Failed));
    assert_eq!(f.seen()[4..], ["restored", "reopen"]);
    // The process the watchdog must leave alone.
    let text = std::fs::read_to_string(w.outcome()).unwrap();
    assert_eq!(text, format!("failed {}", std::process::id()));
    // A watchdog that does not answer: the service is started here.
    w.arm().unwrap();
    let f = Fake::failing(&["copy"]);
    assert!(go(&f, Some(w.clone())).is_err());
    assert_eq!(f.seen()[3..], ["back", "service", "reopen"]);
    // A success leaves the judgement to the health check.
    w.arm().unwrap();
    go(&Fake::default(), Some(w.clone())).unwrap();
    assert_eq!(w.told(), None);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_is_followed_until_it_is_decided() {
    let d = scratch("follow");
    let w = Watch::new(d.clone());
    let every = Duration::from_millis(2);
    let unchanged = |r| matches!(r, NotInstalled::Unchanged(_));
    w.arm().unwrap();
    // The installer never got going (it could not unpack, say).
    assert!(unchanged(follow(&w, LONG, every, || false)));
    assert_eq!(w.told(), Some(Outcome::Unchanged));
    assert!(unchanged(follow(&w, LONG, every, || true)));
    w.arm().unwrap();
    // A moment without a process, between the installer and the program, means nothing. But the
    // window does not say "installing" for ever.
    let mut n = 0;
    let quick = Duration::from_millis(100);
    let r = follow(&w, quick, every, || {
        n += 1;
        n % 3 == 0
    });
    assert!(!unchanged(r));
    assert_eq!(w.told(), None);
    // The old files are to come back; what this process sees of it is its own end.
    w.tell(Outcome::Failed);
    let start = Instant::now();
    assert!(!unchanged(follow(&w, quick, every, || false)));
    assert!(start.elapsed() >= quick);
    w.arm().unwrap();
    w.disarm();
    assert!(!unchanged(follow(&w, LONG, every, || true)));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_one_at_a_time() {
    assert_eq!(previous_of(&[]), Previous::None);
    assert_eq!(previous_of(&[(4, 30)]), Previous::Running);
    assert_eq!(
        previous_of(&[(4, STALE_SECS), (5, STALE_SECS - 1)]),
        Previous::Running
    );
    assert_eq!(
        previous_of(&[(4, STALE_SECS), (5, 9999)]),
        Previous::Stale(vec![4, 5])
    );
    let cmd = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let up = cmd(&["x", "--update"]);
    assert!(is_update_process("QRDesk.exe", &up, "QRDesk"));
    assert!(is_update_process("qrdesk-1.0.0-x64.exe", &up, "QRDesk"));
    assert!(!is_update_process("other.exe", &up, "QRDesk"));
    assert!(!is_update_process("QRDesk.exe", &cmd(&["x"]), "QRDesk"));
    assert!(!is_update_process(
        "QRDesk.exe",
        &cmd(&["x", "--server"]),
        "QRDesk"
    ));
    // A waiting watchdog counts too, one that was forgotten does not.
    let d = scratch("one");
    let w = Watch::new(d.clone());
    let app = "qrd-no-such-program";
    assert!(!previous_running(app, Some(&w)));
    w.arm().unwrap();
    assert!(previous_running(app, Some(&w)));
    let old = std::time::SystemTime::now() - Duration::from_secs(STALE_SECS + 5);
    let f = std::fs::File::options()
        .write(true)
        .open(w.watching())
        .unwrap();
    f.set_modified(old).unwrap();
    drop(f);
    assert!(!previous_running(app, Some(&w)));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_a_process_that_ended_by_itself_is_no_failure() {
    let me = Pid::from_u32(std::process::id());
    // Another program has that number now: neither ended nor an error.
    end_processes("qrd-no-such-program", vec![me], false).unwrap();
    #[cfg(unix)]
    let (name, mut child) = (
        "sleep",
        std::process::Command::new("sleep").arg("60").spawn(),
    );
    #[cfg(windows)]
    let (name, mut child) = (
        "ping.exe",
        std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn(),
    );
    let child = child.as_mut().unwrap();
    let pid = Pid::from_u32(child.id());
    end_processes(name, vec![pid], false).unwrap();
    child.wait().unwrap();
    end_processes(name, vec![pid], false).unwrap();
}

#[test]
fn qrd_update_a_process_that_is_ending_is_no_failure() {
    let run = |seen: &[Found], kill: Option<bool>| {
        // Only one that never ends is waited for to the end.
        let patience = if seen == [Found::Ours] { SHORT } else { LONG };
        let mut seen = seen.iter().copied();
        let mut last = Found::Gone;
        end_one(
            move || {
                last = seen.next().unwrap_or(last);
                last
            },
            || kill.expect("not to be ended"),
            patience,
        )
    };
    use Found::*;
    assert_eq!(run(&[Gone], None), Ok(Gone));
    assert_eq!(run(&[Other], None), Ok(Other));
    assert_eq!(run(&[Ours, Gone], Some(true)), Ok(Ours));
    // It ended between the two calls, at once or a moment later: ending it was refused.
    assert_eq!(run(&[Ours, Gone], Some(false)), Ok(Ours));
    assert_eq!(run(&[Ours, Ours, Other], Some(false)), Ok(Ours));
    // It runs and cannot be ended.
    assert_eq!(run(&[Ours], Some(false)), Err(()));
}

#[test]
fn qrd_update_backup_of_an_earlier_update_is_not_used() {
    let d = scratch("backup");
    let (now, prev) = (d.join("now"), d.join("prev"));
    for p in [&now, &prev] {
        std::fs::create_dir_all(p.join("data")).unwrap();
        std::fs::write(p.join("QRDesk.exe"), b"82").unwrap();
        std::fs::write(p.join("data/a"), b"a").unwrap();
    }
    let ok = || compare_backup(&prev, &now, "QRDesk.exe", &Owned::default()).is_ok();
    assert!(ok());
    // Restoring would take away a file.
    std::fs::write(now.join("extra.dll"), b"x").unwrap();
    assert!(!ok());
    std::fs::remove_file(now.join("extra.dll")).unwrap();
    std::fs::write(prev.join("QRDesk.exe"), b"81").unwrap();
    assert!(!ok());
    std::fs::remove_file(prev.join("QRDesk.exe")).unwrap();
    std::fs::remove_file(now.join("QRDesk.exe")).unwrap();
    assert!(!ok());
    std::fs::remove_dir_all(&d).unwrap();
    assert!(!ok());
}

#[test]
fn qrd_update_copied_files_are_compared() {
    let d = scratch("copied");
    let (src, dst) = (d.join("src"), d.join("dst"));
    for p in [&src, &dst] {
        std::fs::create_dir_all(p.join("data")).unwrap();
        std::fs::write(p.join("lib.dll"), b"new").unwrap();
        std::fs::write(p.join("data/a.bin"), vec![1u8; 3 << 20]).unwrap();
    }
    std::fs::write(src.join("qrdesk-x.exe"), b"program").unwrap();
    std::fs::write(dst.join("QRDesk.exe"), b"program").unwrap();
    std::fs::write(src.join("Broker.exe"), b"system copy").unwrap();
    std::fs::write(dst.join("driver.sys"), b"only there").unwrap();
    let skip = made_here("QRDesk", &["Broker.exe"]);
    let check = || check_copied(&src, &dst, "QRDesk-x.exe", "QRDesk.exe", &skip);
    assert_eq!(check().unwrap(), 3);
    // From a copy of an installed folder: what the installer makes itself is another one.
    for name in ["Uninstall QRDesk.lnk", "qrd-upgrading"] {
        std::fs::write(src.join(name), b"of the other computer").unwrap();
        assert_eq!(check().unwrap(), 3, "{name} is not there");
        std::fs::write(dst.join(name), b"made here").unwrap();
        assert_eq!(check().unwrap(), 3, "{name}");
    }
    // Only there, and nothing else of that kind.
    for name in ["data/Uninstall QRDesk.lnk", "Uninstall Other.lnk"] {
        std::fs::write(src.join(name), b"a").unwrap();
        assert!(check().is_err(), "{name}");
        std::fs::remove_file(src.join(name)).unwrap();
    }
    // Same size, old content.
    std::fs::write(dst.join("lib.dll"), b"old").unwrap();
    let e = check().unwrap_err().to_string();
    assert!(e.contains("1 of 3") && e.contains("lib.dll"), "{e}");
    std::fs::remove_file(dst.join("QRDesk.exe")).unwrap();
    std::fs::remove_file(dst.join("data/a.bin")).unwrap();
    let e = check().unwrap_err();
    assert!(e.to_string().contains("3 of 3"));
    // For the user: the files only, whatever the language.
    let text = incomplete_text("Not all:\n{}\nAgain.", &e).replace('\\', "/");
    assert_eq!(text, "Not all:\ndata/a.bin\nlib.dll\nqrdesk-x.exe\nAgain.");
    for n in 0..4 {
        std::fs::write(src.join(format!("n{n}")), b"n").unwrap();
    }
    let text = incomplete_text("{}", &check().unwrap_err());
    assert!(
        text.lines().count() == 6 && text.ends_with("\n..."),
        "{text}"
    );
    std::fs::remove_dir_all(&src).unwrap();
    assert!(check().is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

// ------------------------------------------------------------------ the backup, with real files

const EXE: &str = "App.exe";
/// All of the way back, and between two rounds.
const QUICK: (Duration, Duration) = (LONG, Duration::from_millis(1));

fn tree(dir: &Path) -> Vec<(String, String)> {
    let mut v: Vec<_> = files_of(dir)
        .unwrap_or_default()
        .into_iter()
        .map(|rel| {
            let text = std::fs::read_to_string(dir.join(&rel)).unwrap();
            (rel.to_string_lossy().replace('\\', "/"), text)
        })
        .collect();
    v.sort();
    v
}

fn put(dir: &Path, build: &str) {
    std::fs::create_dir_all(dir.join("data")).unwrap();
    for f in [
        EXE,
        "a.dll",
        "b.dll",
        "libqrdesk.dll",
        "flutter_windows.dll",
        "data/app.so",
        "data/icudtl.dat",
    ] {
        std::fs::write(dir.join(f), format!("{f} of {build}")).unwrap();
    }
}

fn mirror(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    for (name, text) in tree(from) {
        std::fs::create_dir_all(to.join(&name).parent().unwrap()).unwrap();
        std::fs::write(to.join(name), text).unwrap();
    }
}

/// An update that replaces some of the files and then fails.
struct Real {
    kept: Backups,
    install: PathBuf,
    backup: PathBuf,
    /// A file is in use, and stays the new one.
    in_use: bool,
    succeeds: bool,
}

impl Host for Real {
    fn close_windows(&self) -> ResultType<()> {
        Ok(())
    }
    fn copy(&self) -> ResultType<()> {
        self.kept.begin()?;
        put(&self.install, "new");
        if !self.succeeds {
            bail!("the disk is gone");
        }
        Ok(())
    }
    fn check(&self) -> ResultType<()> {
        Ok(())
    }
    fn finish(&self) -> ResultType<()> {
        Ok(())
    }
    fn extras(&self) {}
    fn watch(&self) -> Option<Watch> {
        None
    }
    fn stop_commands(&self) {}
    fn put_back(&self) -> bool {
        let in_use = self.in_use;
        let copy = move |from: &Path, to: &Path| {
            if in_use && to.ends_with("b.dll") {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            replace_file(from, to)
        };
        let ok = self
            .kept
            .put_back(&self.backup, &self.install, EXE, QUICK, copy);
        if ok {
            self.kept.settled();
        } else {
            self.kept.failed();
        }
        ok
    }
    fn start_service(&self) {}
    fn reopen(&self) {}
}

#[test]
fn qrd_update_a_whole_backup_stays_until_an_update_succeeds() {
    // Builds up to 82 copy what is installed to `prev` each time, whatever it is.
    for by_old_build in [true, false] {
        let d = scratch(if by_old_build { "keep-old" } else { "keep" });
        let install = d.join("install");
        put(&install, "old");
        let old = tree(&install);
        let update = |in_use: bool, succeeds: bool| {
            // As after a restart of the computer: nothing is known but what is on the disk.
            let kept = Backups::new(d.clone());
            if by_old_build {
                mirror(&install, &kept.prev());
            }
            let choose = || {
                let backup = kept.choose(&install, EXE, |to| {
                    mirror(&install, to);
                    Ok(())
                });
                backup.unwrap()
            };
            let backup = choose();
            // The service has asked, too, and must have got the same answer.
            assert_eq!(choose(), backup);
            assert!(!kept.prev().exists(), "two copies are enough");
            let h = Real {
                kept: kept.clone(),
                install: install.clone(),
                backup,
                in_use,
                succeeds,
            };
            let r = run(None, limits(), || {}, move || Ok(h), || {});
            assert_eq!(r.is_ok(), succeeds);
            kept
        };
        let kept = update(true, false);
        assert_ne!(tree(&install), old);
        assert!(kept.is_mixed(false) && kept.is_mixed(true));
        // Again, and again not completely.
        let kept = update(true, false);
        assert!(kept.is_mixed(false));
        assert_eq!(tree(&kept.good()), old);
        // The next one fails as well, but everything can be restored.
        let kept = update(false, false);
        assert_eq!(tree(&install), old);
        assert!(!kept.is_mixed(false) && !kept.half().exists());
        // One that succeeds: the backup stays until that is confirmed, and is made anew after it.
        let kept = update(false, true);
        assert!(kept.half().exists() && !kept.is_mixed(true));
        assert_eq!(tree(&kept.good()), old);
        kept.settled();
        let kept = update(false, false);
        assert_eq!(tree(&kept.good()), tree(&install));
        assert_ne!(tree(&install), old);
        std::fs::remove_dir_all(&d).unwrap();
    }
}

#[test]
fn qrd_update_a_doubtful_copy_is_never_taken_for_a_whole_one() {
    let d = scratch("doubt");
    let (install, kept) = (d.join("install"), Backups::new(d.clone()));
    put(&install, "old");
    // Cut off under a build up to 82, which has left its mark and a backup of whatever was there.
    let mark = install.join(crate::qrd_update::UPGRADING_FILE);
    std::fs::write(&mark, "1").unwrap();
    assert!(kept.may_copy(EXE));
    let copy = |to: &Path| {
        mirror(&install, to);
        Ok(())
    };
    assert_eq!(kept.choose(&install, EXE, copy).unwrap(), kept.prev());
    assert!(!kept.good().exists() && !kept.may_copy(EXE));
    std::fs::remove_file(&mark).unwrap();
    // A backup that is not complete is refused; nothing has been closed then.
    std::fs::write(kept.prev().join("a.dll"), "another").unwrap();
    let e = kept.choose(&install, EXE, |to| {
        std::fs::create_dir_all(to).unwrap();
        Ok(())
    });
    assert!(e.is_err());
    // Begun, but nothing was replaced: that is seen, and forgotten.
    kept.choose(&install, EXE, copy).unwrap();
    kept.begin().unwrap();
    assert_eq!(kept.choose(&install, EXE, copy).unwrap(), kept.good());
    assert!(!kept.half().exists());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_room_is_counted_for_each_disk() {
    const MB: u64 = 1 << 20;
    let needs = [
        (PathBuf::from("/c/update/not-yet"), 100 * MB),
        (PathBuf::from("/d/install"), 50 * MB),
        (PathBuf::from("/c/unpack"), 30 * MB),
    ];
    let disk = |p: &Path| p.to_string_lossy()[..2].to_owned();
    let on = |c: u64, e: u64| {
        // Asked about "/", which is what there is of these.
        let n = std::cell::Cell::new(0);
        room_on(&needs, disk, move |_| {
            n.set(n.get() + 1);
            Some(if n.get() == 2 { e } else { c })
        })
    };
    let (c, e) = (130 * MB + SPARE, 50 * MB + SPARE);
    assert_eq!(on(c, e), Ok(()));
    let short = on(c - 1, e).unwrap_err();
    assert_eq!((short.need_mb, short.free_mb), (331, 329));
    assert_eq!(short.volume, "/c");
    assert_eq!(on(c, e - 1).unwrap_err().volume, "/d");
    // A disk that does not tell does not stop the update.
    assert_eq!(room_on(&needs, disk, |_| None), Ok(()));
    // The window gets the numbers back out of the text.
    let n = NoRoom {
        volume: "C:".into(),
        need_mb: 650,
        free_mb: 12,
    };
    assert_eq!(NoRoom::parse(&n.to_string()), Some(n.clone()));
    assert_eq!(NoRoom::parse("bad signature"), None);
    assert_eq!(NoRoom::parse("not enough free space on"), None);
    // And the service from the updater.
    let d = scratch("room");
    std::fs::write(d.join("f"), [0u8; 1000]).unwrap();
    assert_eq!(size_of(&d), 1000);
    let w = Watch::new(d.clone());
    w.set_no_room(&n);
    assert_eq!(w.no_room(), Some(n));
    w.arm().unwrap();
    assert_eq!(w.no_room(), None);
    std::fs::remove_dir_all(&d).unwrap();
}

/// Not even a window is closed when there is no room.
#[test]
fn qrd_update_without_room_nothing_is_touched() {
    let f = Fake::default();
    let r = run(
        None,
        limits(),
        || {},
        || {
            let here = [(std::env::temp_dir(), 1)];
            check_room(&here, |_| Some(5))?;
            Ok(f.clone())
        },
        || {},
    );
    assert!(NoRoom::parse(&r.unwrap_err().to_string()).is_some());
    assert!(f.seen().is_empty());
}

/// Like robocopy: passes over what has the right size and time, and links.
fn lazy_copy(from: &Path, to: &Path) {
    for rel in files_of(from).unwrap() {
        let (a, b) = (from.join(&rel), to.join(&rel));
        let m = std::fs::symlink_metadata(&a).unwrap();
        let looks_same = std::fs::metadata(&b)
            .is_ok_and(|n| n.len() == m.len() && n.modified().unwrap() == m.modified().unwrap());
        if !m.is_file() || looks_same {
            continue;
        }
        std::fs::create_dir_all(b.parent().unwrap()).unwrap();
        std::fs::copy(&a, &b).unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&b).unwrap();
        f.set_modified(m.modified().unwrap()).unwrap();
    }
}

#[test]
fn qrd_update_a_backup_that_only_looks_right_is_made_anew() {
    let d = scratch("spoilt");
    let (install, kept) = (d.join("install"), Backups::new(d.clone()));
    put(&install, "old");
    let copies = std::cell::Cell::new(0);
    let choose = || {
        kept.choose(&install, EXE, |to| {
            copies.set(copies.get() + 1);
            lazy_copy(&install, to);
            Ok(())
        })
    };
    let spoil = || {
        let f = kept.good().join("a.dll");
        let m = std::fs::metadata(&f).unwrap();
        std::fs::write(&f, vec![0u8; m.len() as usize]).unwrap();
        let o = std::fs::OpenOptions::new().write(true).open(&f).unwrap();
        o.set_modified(m.modified().unwrap()).unwrap();
    };
    choose().unwrap();
    assert_eq!(copies.take(), 1);
    spoil();
    assert_eq!(choose().unwrap(), kept.good());
    assert_eq!(copies.take(), 2);
    assert_eq!(tree(&kept.good()), tree(&install));
    // With the mark, or with a file missing, it may be the only one: it is not touched.
    kept.begin().unwrap();
    put(&install, "new");
    let before = tree(&kept.good());
    assert_eq!(choose().unwrap(), kept.good());
    kept.settled();
    std::fs::remove_file(install.join("libqrdesk.dll")).unwrap();
    assert_eq!(choose().unwrap(), kept.good());
    assert_eq!((copies.take(), tree(&kept.good())), (0, before));
    // Not even while it is being made.
    put(&install, "new");
    let r = kept.choose(&install, EXE, |_| {
        kept.begin()?;
        Ok(())
    });
    assert!(r.is_err() && kept.good().join(EXE).is_file());
    // Never right: it stops, and does not go on without end.
    kept.settled();
    assert!(kept.choose(&install, EXE, |_| Ok(())).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn qrd_update_files_of_others_do_not_stop_it() {
    let d = scratch("others");
    let (install, kept) = (d.join("install"), Backups::new(d.join("update")));
    std::fs::create_dir_all(d.join("update")).unwrap();
    put(&install, "old");
    std::fs::create_dir_all(install.join("mine")).unwrap();
    let writing = |n: usize| {
        for f in ["busy.log", "mine/tool.dll"] {
            std::fs::write(install.join(f), "x".repeat(n)).unwrap();
        }
    };
    writing(1);
    #[cfg(unix)]
    {
        // To a directory that contains it: whoever follows it never comes back.
        std::os::unix::fs::symlink(&d, install.join("link")).unwrap();
        assert_eq!(links_in(&install), [PathBuf::from("link")]);
    }
    let n = std::cell::Cell::new(1);
    let good = kept
        .choose(&install, EXE, |to| {
            lazy_copy(&install, to);
            n.set(n.get() + 1);
            writing(n.get());
            Ok(())
        })
        .unwrap();
    assert_eq!(n.get(), 2);
    assert!(!good.join("link").exists());
    // But everything of the program counts.
    for f in ["b.dll", "data/app.so"] {
        let old = std::fs::read(install.join(f)).unwrap();
        std::fs::write(install.join(f), "else").unwrap();
        assert!(kept.compare(&good, &install, EXE).is_err(), "{f}");
        std::fs::remove_file(install.join(f)).unwrap();
        assert!(kept.compare(&good, &install, EXE).is_err(), "{f}");
        std::fs::write(install.join(f), old).unwrap();
    }
    // Also what only the new package has, and could not be removed; wherever it is.
    let package = d.join("package");
    std::fs::create_dir_all(package.join("Models")).unwrap();
    std::fs::write(package.join("Models/a.bin"), "1").unwrap();
    std::fs::create_dir_all(install.join("models")).unwrap();
    std::fs::write(install.join("models/A.bin"), "1").unwrap();
    kept.compare(&good, &install, EXE).unwrap();
    kept.note_files(&package).unwrap();
    assert!(kept.compare(&good, &install, EXE).is_err());
    std::fs::remove_dir_all(install.join("models")).unwrap();
    kept.compare(&good, &install, EXE).unwrap();
    // A backup would not hold the program if that is somewhere else.
    #[cfg(unix)]
    {
        std::fs::rename(install.join("data"), d.join("data")).unwrap();
        std::os::unix::fs::symlink(d.join("data"), install.join("data")).unwrap();
        let e = kept.compare(&good, &install, EXE).unwrap_err();
        assert!(e.to_string().contains("is a link"), "{e}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// A file that could not be read is not in the backup, and one that is older than the user's last
/// change is in it: neither may cost the user anything.
#[test]
fn qrd_update_the_way_back_leaves_the_files_of_the_user_alone() {
    let d = scratch("mine");
    let (install, kept) = (d.join("install"), Backups::new(d.join("update")));
    std::fs::create_dir_all(d.join("update")).unwrap();
    std::fs::create_dir_all(install.join("mine")).unwrap();
    put(&install, "old");
    let write = |f: &str, s: &str| std::fs::write(install.join(f), s).unwrap();
    write("mine/locked.txt", "locked");
    write("notes.txt", "1");
    write("gone.txt", "1");
    let copy = |to: &Path| {
        lazy_copy(&install, to);
        // Robocopy says 8 and goes on.
        std::fs::remove_file(to.join("mine/locked.txt")).unwrap();
        Ok(())
    };
    let good = kept.choose(&install, EXE, copy).unwrap();
    assert!(good.join("notes.txt").is_file());
    // The program has a directory more in the new build.
    let package = d.join("package");
    put(&package, "new");
    std::fs::create_dir_all(package.join("models")).unwrap();
    std::fs::write(package.join("models/a.bin"), "new").unwrap();
    std::fs::write(package.join("c.dll"), "new").unwrap();
    std::fs::write(package.join("data/new.dat"), "new").unwrap();
    // The second time the first update could not be undone: the older backup is kept, and the user
    // has gone on working meanwhile.
    for round in 0..2 {
        if round == 1 {
            write("b.dll", "of another build");
            kept.failed();
            write("notes.txt", "2");
            write("later.txt", "later");
            write("mine/later.dll", "later");
            std::fs::remove_file(install.join("gone.txt")).unwrap();
        }
        assert_eq!(kept.choose(&install, EXE, |_| panic!()).unwrap(), good);
        let before: Vec<_> = tree(&install)
            .into_iter()
            .map(|(f, s)| match f.as_str() {
                "b.dll" => (f, "b.dll of old".to_owned()),
                _ => (f, s),
            })
            .collect();
        kept.note_files(&package).unwrap();
        for (f, s) in tree(&package) {
            std::fs::create_dir_all(install.join(&f).parent().unwrap()).unwrap();
            write(&f, &s);
        }
        assert!(kept.put_back(&good, &install, EXE, QUICK, replace_file));
        kept.settled();
        assert_eq!(tree(&install), before, "round {round}");
    }
    // A backup without a program removes nothing.
    let before = tree(&install);
    std::fs::create_dir_all(d.join("empty")).unwrap();
    assert!(!kept.put_back(&d.join("empty"), &install, EXE, QUICK, replace_file));
    assert_eq!(tree(&install), before);
    std::fs::remove_dir_all(&d).unwrap();
}

#[cfg(unix)]
#[test]
fn qrd_update_links_are_passed_by_on_the_way_back() {
    use std::os::unix::fs::symlink;
    let d = scratch("links-back");
    let (good, install, away) = (d.join("good"), d.join("install"), d.join("away"));
    let kept = Backups::new(d.clone());
    std::fs::write(kept.files(), "x/a.bin").unwrap();
    for p in [&good, &install, &away] {
        put(p, "old");
    }
    std::fs::create_dir_all(good.join("x")).unwrap();
    std::fs::write(good.join("x/a.bin"), "a").unwrap();
    std::fs::write(away.join("extra.dll"), "mine").unwrap();
    std::fs::write(away.join("a.bin"), "mine").unwrap();
    // Where the program has a directory, elsewhere, and in its data.
    for f in ["x", "else", "data/dir"] {
        symlink(&away, install.join(f)).unwrap();
    }
    std::fs::remove_file(install.join("b.dll")).unwrap();
    symlink(away.join("b.dll"), install.join("b.dll")).unwrap();
    std::fs::write(away.join("b.dll"), "mine").unwrap();
    std::fs::write(install.join("a.dll"), "new").unwrap();
    let before = tree(&away);
    // It cannot be whole like this, but nothing behind the links is touched.
    assert!(!kept.put_back(&good, &install, EXE, QUICK, replace_file));
    assert_eq!(tree(&away), before);
    assert_eq!(
        std::fs::read(install.join("a.dll")).unwrap(),
        b"a.dll of old"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Same size and time, other contents: robocopy leaves such a file as it is. One that is in use
/// for a while does not keep the others from being put back.
#[test]
fn qrd_update_every_file_that_differs_is_put_back() {
    let d = scratch("differs");
    let (good, install, kept) = (d.join("good"), d.join("install"), Backups::new(d.clone()));
    put(&good, "old");
    lazy_copy(&good, &install);
    for f in ["data/app.so", "b.dll"] {
        let time = std::fs::metadata(good.join(f)).unwrap().modified().unwrap();
        std::fs::write(install.join(f), format!("{f} of bad")).unwrap();
        let o = std::fs::OpenOptions::new()
            .write(true)
            .open(install.join(f));
        o.unwrap().set_modified(time).unwrap();
    }
    lazy_copy(&good, &install);
    assert!(kept.compare(&good, &install, EXE).is_err());
    let tries = std::sync::Arc::new(Mutex::new(Vec::new()));
    let seen = tries.clone();
    let copy = move |from: &Path, to: &Path| {
        let mut t = seen.lock().unwrap();
        t.push(to.file_name().unwrap().to_string_lossy().to_string());
        if to.ends_with("b.dll") && t.iter().filter(|f| *f == "b.dll").count() < 3 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        replace_file(from, to)
    };
    assert!(kept.put_back(&good, &install, EXE, QUICK, copy));
    assert_eq!(tree(&install), tree(&good));
    // Only what differs, and only that again.
    let mut tries = tries.lock().unwrap().clone();
    tries.sort();
    assert_eq!(tries, ["app.so", "b.dll", "b.dll", "b.dll"]);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A copy of a read-only file is read-only: it could not be opened to be flushed.
#[test]
fn qrd_update_what_is_put_back_reaches_the_disk() {
    let d = scratch("disk");
    let (from, to) = (d.join("from"), d.join("x/to"));
    std::fs::write(&from, "old").unwrap();
    let mut p = std::fs::metadata(&from).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&from, p).unwrap();
    replace_file(&from, &to).unwrap();
    assert!(std::fs::metadata(&to).unwrap().permissions().readonly());
    to_disk(&to).unwrap();
    assert!(std::fs::metadata(&to).unwrap().permissions().readonly());
    assert_eq!(std::fs::read(&to).unwrap(), b"old");
    assert!(to_disk(&d.join("none")).is_err());
    // A new version is on the disk before its mark goes.
    let host = include_str!("../platform/windows/qrd_update_host.rs");
    let check = host.split("fn check(").nth(1).unwrap();
    assert!(check
        .split("fn finish(")
        .next()
        .unwrap()
        .contains("flush_installed("));
    #[cfg(windows)]
    for f in [&from, &to] {
        let mut p = std::fs::metadata(f).unwrap().permissions();
        p.set_readonly(false);
        std::fs::set_permissions(f, p).unwrap();
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// A file that hangs does not hold up the way back, and nothing is copied after it was given up.
#[test]
fn qrd_update_a_file_that_hangs_does_not_hold_up_the_way_back() {
    let d = scratch("hangs");
    let (good, install, kept) = (d.join("good"), d.join("install"), Backups::new(d.clone()));
    put(&good, "old");
    put(&install, "new");
    // A busy machine may not get as far as the first file within a short limit: that says nothing.
    // Then nothing was touched, and it is tried again with a longer one.
    let mut limit = SHORT;
    let (go, done) = loop {
        let (go, wait) = channel::<()>();
        let (said, done) = channel::<()>();
        let copy = move |_: &Path, _: &Path| {
            said.send(()).unwrap();
            wait.recv().ok();
            Ok(())
        };
        let start = Instant::now();
        assert!(!kept.put_back(&good, &install, EXE, (limit, SHORT), copy));
        // It cannot have ended by itself: the file hangs until `go` is dropped.
        assert!(start.elapsed() < limit + LONG / 2);
        // Waits for the first file, or for the end of the thread.
        if done.recv().is_ok() {
            break (go, done);
        }
        limit *= 2;
        assert!(limit < LONG, "never began to copy");
    };
    drop(go);
    // It ends without a second file.
    assert!(done
        .recv_timeout(LONG)
        .is_err_and(|e| e == RecvTimeoutError::Disconnected));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Whoever waits for the way back ends the process when it takes longer: every step together has
/// to be shorter than that.
#[test]
fn qrd_update_the_whole_way_back_fits_into_its_limit() {
    let l = Limits::default();
    let longest = l.longest_way_back();
    assert!(longest < l.way_back, "{longest:?} of {:?}", l.way_back);
    // One that still goes back is not taken for one that hangs, nor one at the printer.
    let all = Limits::TOTAL + l.way_back;
    assert!(all < Duration::from_secs(STALE_SECS), "{all:?}");
    assert!(all + PRINTER_LIMIT < Duration::from_secs(STALE_SECS));
    // Asking a build up to 82 to start its server anew takes less than that.
    let old = l.leave * 2 + Limits::REOPEN + Limits::TASK * 4 + Duration::from_secs(300 + 10 + 9);
    assert!(old < l.way_back, "{old:?}");
    // The host has no limits of its own that are not in the sum.
    let host = include_str!("../platform/windows/qrd_update_host.rs");
    for f in ["fn put_back(", "fn start_service(", "fn watchdog_task("] {
        let body = host.split(f).nth(1).unwrap();
        let body = body.split("\n    fn ").next().unwrap();
        let body = body.split("\nfn ").next().unwrap();
        assert!(!body.contains("Duration::from_"), "{f}");
    }
    let body = host.split("fn put_back(").nth(1).unwrap();
    let body = body.split("\n    fn ").next().unwrap();
    let count = |s: &str| body.matches(s).count();
    assert_eq!(count("Limits::SHORT"), 2);
    assert_eq!(count("Limits::ENDING"), 1);
    assert_eq!(count("Limits::PUT_BACK_FILES"), 1);
    // The second and the third exclude each other.
    assert_eq!(count("watchdog_task("), 3);
    assert_eq!(count("system_command("), 2);
}
