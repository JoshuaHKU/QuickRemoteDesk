//! Tests of `qrd_display_restore`, on displays that exist only here.

use super::*;

const A: Mode = mode(2560, 1440, 144);
const B: Mode = mode(1920, 1080, 60);
const C: Mode = mode(1280, 720, 60);

/// The day all of this happens.
const NOW: i64 = 1_766_400_000;

const fn mode(w: i32, h: i32, hz: u32) -> Mode {
    Mode { w, h, hz: Some(hz) }
}

struct Screen {
    name: &'static str,
    id: &'static str,
    now: Mode,
    modes: Vec<Mode>,
}

#[derive(Default)]
struct Fake {
    screens: Vec<Screen>,
    privacy: bool,
    /// So many of the next changes are refused; so many are accepted and not made.
    refuses: u32,
    ignores: u32,
    is_virtual: bool,
    set: Vec<(String, Mode)>,
}

impl Fake {
    fn one(now: Mode) -> Self {
        Self::default().and("D1", "one", now)
    }

    fn and(mut self, name: &'static str, id: &'static str, now: Mode) -> Self {
        self.screens.push(Screen {
            name,
            id,
            now,
            modes: vec![A, B, C],
        });
        self
    }

    /// What `connection.rs` does.
    fn change(&mut self, t: &mut Tracker, here: &Here, name: &str, to: Mode) {
        let now = self.mode(name).unwrap().size();
        t.changing(self, here, name, now, to.size(), true);
        let s = self.screens.iter_mut().find(|s| s.name == name).unwrap();
        s.now = to;
    }
}

impl Host for Fake {
    fn displays(&self) -> Vec<(String, String)> {
        let screens = self.screens.iter();
        screens.map(|s| (s.name.into(), s.id.into())).collect()
    }

    fn mode(&self, name: &str) -> Option<Mode> {
        self.screens.iter().find(|s| s.name == name).map(|s| s.now)
    }

    fn offers(&self, name: &str, mode: &Mode) -> bool {
        let screen = self.screens.iter().find(|s| s.name == name);
        screen.map_or(false, |s| s.modes.contains(mode))
    }

    fn set(&mut self, name: &str, mode: &Mode) -> Result<(), String> {
        self.set.push((name.to_owned(), *mode));
        if self.refuses > 0 {
            self.refuses -= 1;
            return Err("refused".to_owned());
        }
        if self.ignores > 0 {
            self.ignores -= 1;
            return Ok(());
        }
        let screen = self.screens.iter_mut().find(|s| s.name == name);
        screen.unwrap().now = *mode;
        Ok(())
    }

    fn in_privacy_mode(&self) -> bool {
        self.privacy
    }

    fn is_virtual(&self, _name: &str) -> bool {
        self.is_virtual
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let name = format!("qrd-restore-{}", hbb_common::uuid::Uuid::new_v4());
        Self(std::env::temp_dir().join(name))
    }

    fn file(&self) -> PathBuf {
        self.0.join(FILE)
    }

    fn tracker(&self) -> Tracker {
        Tracker::new(self.file())
    }

    /// The next process.
    fn next(&self, host: &Fake, here: &Here) -> Tracker {
        let mut t = self.tracker();
        t.load(host, here);
        t
    }

    fn write(&self, text: &str) {
        fs::create_dir_all(&self.0).unwrap();
        fs::write(self.file(), text).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn windows() -> Here {
    Here {
        boot: Some("b1".to_owned()),
        session: None,
        modes_end: false,
        now: NOW,
    }
}

fn unix(boot: Option<&str>, session: Option<&str>) -> Here {
    Here {
        boot: boot.map(str::to_owned),
        session: session.map(str::to_owned),
        modes_end: true,
        now: NOW,
    }
}

fn item() -> Item {
    Item {
        monitor: "one".to_owned(),
        original: A,
        changed: Mode::new(B.size()),
        before: None,
        boot: Some("b1".to_owned()),
        session: Some("s1".to_owned()),
        at: NOW,
    }
}

fn seen(now: Option<Mode>) -> Seen {
    Seen {
        now,
        offered: true,
        privacy: false,
    }
}

#[test]
fn qrd_judges_the_current_mode() {
    let here = unix(Some("b1"), Some("s1"));
    assert_eq!(judge(&item(), &seen(Some(B)), &here), Verdict::Restore);
    let forget = |now, item: &Item| matches!(judge(item, &now, &here), Verdict::Forget(_));
    assert!(forget(seen(Some(A)), &item()));
    assert!(forget(seen(Some(C)), &item()));
    assert_eq!(judge(&item(), &seen(None), &here), Verdict::Wait);
    // kept in memory only: nothing to recognise it by later
    let mut nameless = item();
    nameless.monitor.clear();
    assert!(forget(seen(None), &nameless));
    let not_offered = Seen {
        offered: false,
        ..seen(Some(B))
    };
    assert!(forget(not_offered, &item()));
    let private = Seen {
        privacy: true,
        ..seen(Some(B))
    };
    assert_eq!(judge(&item(), &private, &here), Verdict::Wait);
    // the last change failed or was cut short
    let mut second = item();
    second.changed = Mode::new(C.size());
    second.before = Some(B);
    assert_eq!(judge(&second, &seen(Some(B)), &here), Verdict::Restore);
}

#[test]
fn qrd_judges_the_rate() {
    let here = windows();
    let slow = Some(Mode { hz: Some(60), ..A });
    // set back to the original size by the controller, the driver chose the rate
    let mut back = item();
    back.changed = Mode::new(A.size());
    assert_eq!(judge(&back, &seen(slow), &here), Verdict::Restore);
    // nobody but the user set that size
    let v = judge(&item(), &seen(slow), &here);
    assert!(matches!(v, Verdict::Forget(_)));
    // 143 for 143.99
    let near = Some(Mode { hz: Some(143), ..A });
    let v = judge(&back, &seen(near), &here);
    assert!(matches!(v, Verdict::Forget(_)));
}

#[test]
fn qrd_judges_the_boot() {
    let v = |here: Here, monitor: &str| {
        let mut i = item();
        i.monitor = monitor.to_owned();
        judge(&i, &seen(Some(B)), &here) == Verdict::Restore
    };
    assert!(v(unix(Some("b1"), Some("s1")), "one"));
    assert!(v(unix(Some("b1"), None), "one"));
    assert!(!v(unix(Some("b1"), Some("s2")), "one"), "logged out since");
    assert!(!v(unix(Some("b2"), Some("s1")), "one"), "restarted");
    // not known: neither the same nor another boot, so only the mode counts
    assert!(v(unix(None, Some("s2")), "one"));
    assert!(v(unix(None, None), "x11:DP-1#0011223344556677"));
    assert!(!v(unix(None, None), "x11:DP-1"));
    assert!(v(unix(Some("b1"), Some("s1")), "x11:DP-1"));
    // Windows keeps the mode over a restart
    let mut restarted = windows();
    restarted.boot = Some("b2".to_owned());
    assert!(v(restarted, "one"));
}

#[test]
fn qrd_normal_end() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    assert!(dir.file().exists());
    assert_eq!(t.seen("D1", (0, 0)), Some(A.size()));
    host.change(&mut t, &here, "D1", C);
    assert_eq!(t.seen("D1", (0, 0)), Some(A.size()));
    t.restore(&mut host, &here);
    assert_eq!(host.set, vec![("D1".to_owned(), A)]);
    assert!(t.entries.is_empty() && !dir.file().exists());
}

/// Killed, then the controller is back: whether it changes the mode again or not, the end of its
/// session brings the first one back.
#[test]
fn qrd_killed_in_a_session() {
    for again in [false, true] {
        for here in [windows(), unix(Some("b1"), Some("s1"))] {
            let dir = Dir::new();
            let mut host = Fake::one(A);
            host.change(&mut dir.tracker(), &here, "D1", B);
            host.screens[0].name = "D7"; // numbered anew
            let mut t = dir.next(&host, &here);
            assert_eq!(t.seen("D7", (0, 0)), Some(A.size()));
            if again {
                host.change(&mut t, &here, "D7", C);
            }
            t.restore(&mut host, &here);
            assert_eq!(host.screens[0].now, A, "again: {again}");
            assert!(!dir.file().exists());
        }
    }
}

#[test]
fn qrd_restarted_computer() {
    let dir = Dir::new();
    let mut host = Fake::one(A);
    let here = unix(Some("b1"), Some("s1"));
    host.change(&mut dir.tracker(), &here, "D1", B);
    let t = dir.next(&host, &unix(Some("b2"), Some("s1")));
    assert!(t.entries.is_empty() && !dir.file().exists());
}

#[test]
fn qrd_two_displays_one_unplugged() {
    let (dir, here) = (Dir::new(), windows());
    let mut host = Fake::one(A).and("D2", "two", B).and("D3", "three", A);
    let mut t = dir.tracker();
    host.change(&mut t, &here, "D1", B);
    host.change(&mut t, &here, "D2", C);
    let two = host.screens.remove(1);
    t.restore(&mut host, &here);
    assert_eq!(host.set.len(), 1);
    // it waits, also for the next process, and a new display with its old name is another one
    let mut t = dir.next(&host, &here);
    assert_eq!((t.entries.len(), t.seen("D2", (0, 0))), (1, None));
    host.screens.push(Screen { name: "D4", ..two });
    t.restore(&mut host, &here);
    assert_eq!(host.set[1], ("D4".to_owned(), B));
    assert!(!dir.file().exists());
}

#[test]
fn qrd_waits_for_the_end_of_privacy_mode() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.privacy = true;
    t.restore(&mut host, &here);
    assert!(host.set.is_empty() && dir.file().exists());
    host.privacy = false;
    t.restore(&mut host, &here);
    assert_eq!(host.screens[0].now, A);
}

/// The first attempt meets the change to the lock screen.
#[test]
fn qrd_a_refusal_is_tried_again() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.refuses = 1;
    t.restore(&mut host, &here);
    assert!(host.screens[0].now == B && dir.file().exists());
    t.restore(&mut host, &here);
    assert_eq!(host.screens[0].now, A);
    assert!(t.entries.is_empty() && !dir.file().exists());
}

#[test]
fn qrd_attempts_come_to_an_end() {
    // refused, or accepted without any change
    for ignores in [false, true] {
        let (dir, here) = (Dir::new(), windows());
        let (mut host, mut t) = (Fake::one(A), dir.tracker());
        host.change(&mut t, &here, "D1", B);
        *(if ignores {
            &mut host.ignores
        } else {
            &mut host.refuses
        }) = u32::MAX;
        for n in 1..=MAX_ATTEMPTS as usize + 3 {
            t.restore(&mut host, &here);
            let limit = MAX_ATTEMPTS as usize;
            assert_eq!(host.set.len(), n.min(limit));
            assert_eq!(dir.file().exists(), n < limit);
        }
        assert_eq!(host.screens[0].now, B);
    }
}

#[test]
fn qrd_accepted_is_not_yet_back() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.ignores = 1;
    t.restore(&mut host, &here);
    assert_eq!((t.entries.len(), host.screens[0].now), (1, B));
    t.restore(&mut host, &here);
    assert_eq!((t.entries.len(), host.screens[0].now), (0, A));
}

#[test]
fn qrd_no_second_attempt_after_the_users_choice() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.refuses = 1;
    t.restore(&mut host, &here);
    host.screens[0].now = C;
    t.restore(&mut host, &here);
    assert_eq!((host.set.len(), host.screens[0].now), (1, C));
    assert!(t.entries.is_empty() && !dir.file().exists());
}

/// A mode that is not offered is not even tried.
#[test]
fn qrd_a_mode_that_is_gone_is_given_up_at_once() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.screens[0].modes.retain(|m| *m != A);
    t.restore(&mut host, &here);
    assert!(host.set.is_empty() && t.entries.is_empty() && !dir.file().exists());
}

#[test]
fn qrd_not_recorded() {
    let (dir, here) = (Dir::new(), windows());
    let mut t = dir.tracker();
    let mut host = Fake::one(A);
    host.is_virtual = true;
    host.change(&mut t, &here, "D1", B);
    assert!(t.entries.is_empty());
    // two that cannot be told apart: only as long as this process lives
    let mut host = Fake::one(A).and("D2", "one", A);
    host.change(&mut t, &here, "D2", B);
    assert!(!dir.file().exists());
    t.restore(&mut host, &here);
    assert_eq!(host.set, vec![("D2".to_owned(), A)]);
}

#[test]
fn qrd_cut_short_while_writing() {
    let (dir, here) = (Dir::new(), windows());
    let mut host = Fake::one(A);
    // only the temporary file: nothing was changed yet
    dir.write("");
    fs::remove_file(dir.file()).unwrap();
    let tmp = dir.file().with_extension("json.tmp");
    fs::write(&tmp, "{\"v\":1,\"it").unwrap();
    let mut t = dir.next(&host, &here);
    assert!(t.entries.is_empty());
    // and it is in nobody's way
    host.change(&mut t, &here, "D1", B);
    assert!(!tmp.exists());
    assert_eq!(dir.next(&host, &here).entries.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn qrd_damaged_files() {
    let host = Fake::one(B);
    let one = serde_json::to_string(&item()).unwrap();
    let many = vec![one.clone(); MAX_ITEMS + 1].join(",");
    let zero = one.replace("2560", "0");
    let negative = one.replace("1440", "-1440");
    let nobody = one.replace("\"one\"", "\"\"");
    for text in [
        String::new(),
        "{".to_owned(),
        "[]".to_owned(),
        format!("{{\"v\":2,\"items\":[{one}]}}"),
        format!("{{\"v\":1,\"items\":[{many}]}}"),
        format!("{{\"v\":1,\"items\":[{zero}]}}"),
        format!("{{\"v\":1,\"items\":[{negative}]}}"),
        format!("{{\"v\":1,\"items\":[{nobody}]}}"),
        " ".repeat(MAX_FILE_SIZE as usize + 1),
    ] {
        let dir = Dir::new();
        dir.write(&text);
        let t = dir.next(&host, &windows());
        assert!(t.entries.is_empty(), "{text}");
        assert!(!dir.file().exists());
    }
    // the format as designed
    let dir = Dir::new();
    dir.write(
        r#"{"v":1,"items":[{"monitor":"one","original":{"w":2560,"h":1440,"hz":144},
        "changed":{"w":1920,"h":1080},"boot":"b1","session":"","at":1766400000}]}"#,
    );
    assert_eq!(dir.next(&host, &windows()).entries.len(), 1);
}

/// A -> B by the controller, C by the user, B by the controller: back to C, and to C's rate.
#[test]
fn qrd_the_users_choice_is_the_new_original() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.screens[0].now = C;
    host.change(&mut t, &here, "D1", B);
    assert_eq!(t.seen("D1", B.size()), Some(C.size()));
    let mut t = dir.next(&host, &here);
    t.restore(&mut host, &here);
    assert_eq!(host.screens[0].now, C);
    // another rate at the original size is a choice too
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    let slow = Mode { hz: Some(60), ..A };
    host.screens[0].now = slow;
    host.screens[0].modes.push(slow);
    host.change(&mut t, &here, "D1", B);
    t.restore(&mut host, &here);
    assert_eq!(host.screens[0].now, slow);
}

/// A -> B -> C by the controller, then B by the user, who keeps it.
#[test]
fn qrd_only_the_last_change_is_ours_once_seen() {
    let here = windows();
    for seen in [false, true] {
        let dir = Dir::new();
        let (mut host, mut t) = (Fake::one(A), dir.tracker());
        host.change(&mut t, &here, "D1", B);
        host.change(&mut t, &here, "D1", C);
        // still the old size: the change takes a moment
        t.seen("D1", B.size());
        assert!(t.entries[0].item.before.is_some());
        if seen {
            assert_eq!(t.seen("D1", C.size()), Some(A.size()));
            assert!(t.entries[0].item.before.is_none());
        }
        host.screens[0].now = B;
        let mut t = dir.next(&host, &here);
        t.restore(&mut host, &here);
        assert_eq!(host.screens[0].now, if seen { B } else { A });
    }
}

#[test]
fn qrd_waiting_writes_nothing_and_ends() {
    let (dir, here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A).and("D2", "two", A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    host.change(&mut t, &here, "D2", B);
    host.screens.remove(1);
    t.restore(&mut host, &here);
    assert_eq!(dir.next(&host, &here).entries.len(), 1);
    // a rewrite would bring the file back
    fs::remove_file(dir.file()).unwrap();
    t.restore(&mut host, &here);
    assert!(t.entries.len() == 1 && !dir.file().exists());
    t.save();
    let at = |days: i64| Here {
        now: NOW + days * 24 * 3600,
        ..here.clone()
    };
    t.restore(&mut host, &at(30));
    assert_eq!(t.entries.len(), 1);
    t.restore(&mut host, &at(31));
    assert!(t.entries.is_empty() && !dir.file().exists());
}

#[test]
fn qrd_old_records_are_not_taken_over() {
    let dir = Dir::new();
    let mut host = Fake::one(A);
    let mut t = dir.tracker();
    host.change(&mut t, &windows(), "D1", B);
    t.gnome = Some(GnomeItem {
        layout: Value::Null,
        boot: None,
        session: None,
        at: NOW,
    });
    t.save();
    let mut later = windows();
    later.now += 31 * 24 * 3600;
    let t = dir.next(&host, &later);
    assert!(t.entries.is_empty() && t.gnome.is_none() && !dir.file().exists());
}

/// `at` comes from a file that may be damaged.
#[test]
fn qrd_any_time_can_be_compared() {
    let here = windows();
    assert!(here.is_too_old(i64::MIN) && here.is_too_old(0));
    assert!(!here.is_too_old(i64::MAX) && !here.is_too_old(NOW));
}

/// A long session is no reason to leave the display changed: only waiting is limited.
#[test]
fn qrd_a_long_session_is_restored() {
    let (dir, mut here) = (Dir::new(), windows());
    let (mut host, mut t) = (Fake::one(A), dir.tracker());
    host.change(&mut t, &here, "D1", B);
    here.now += 40 * 24 * 3600;
    t.restore(&mut host, &here);
    assert_eq!(host.screens[0].now, A);
}

#[test]
fn qrd_waits_longer_each_time() {
    let mut d = RETRY;
    let mut all = vec![];
    for _ in 0..7 {
        all.push(d.as_secs());
        d = next_delay(d);
    }
    assert_eq!(all, [20, 40, 80, 160, 320, 600, 600]);
}

/// After a crash a file transfer may end before the controller is back.
#[test]
fn qrd_only_a_controller_ends_the_control() {
    assert!(ends_control(true, 0));
    assert!(!ends_control(true, 1));
    assert!(!ends_control(false, 0));
    assert!(!ends_control(false, 1));
}

/// Mutter's layout is carried along and dropped after a restart.
#[test]
fn qrd_gnome_layout() {
    let dir = Dir::new();
    let mut t = dir.tracker();
    t.gnome = Some(GnomeItem {
        layout: serde_json::json!({"original": []}),
        boot: Some("b1".to_owned()),
        session: Some("s1".to_owned()),
        at: NOW,
    });
    t.save();
    let host = Fake::default();
    let next = dir.next(&host, &unix(Some("b1"), Some("s1")));
    assert_eq!(next.gnome, t.gnome);
    assert!(dir.next(&host, &unix(None, None)).gnome.is_some());
    let next = dir.next(&host, &unix(Some("b2"), Some("s1")));
    assert!(next.gnome.is_none() && !dir.file().exists());
}

#[test]
fn qrd_xrandr() {
    let edid = "00ffffffffffff0010ac64a04c3031";
    let text = format!(
        "Screen 0: minimum 320 x 200, current 4000 x 1920, maximum 16384 x 16384\n\
         eDP-1 connected primary 1920x1080+0+0 (normal left inverted right x axis y axis) 344mm x 193mm\n\
         \tEDID: \n\t\t{edid}\n\t\t{edid}\n\
         \tnon-desktop: 0 \n\t\tsupported: 0, 1\n\
         \x20  1920x1080     60.01*+  59.97  \n\
         \x20  1920x1080i    60.00  \n\
         \x20  1680x1050     59.95  \n\
         DP-1 connected 1080x1920+1920+0 left (normal left inverted right x axis y axis) 0mm x 0mm\n\
         \x20  1920x1080     60.00 +\n\
         \x20  1280x720      60.00*\n\
         HDMI-1 disconnected (normal left inverted right x axis y axis)\n\
         \tnon-desktop: 0 \n\
         DP-2 connected (normal left inverted right x axis y axis)\n\
         \x20  800x600       60.32\n"
    );
    let v = parse_xrandr(&text);
    let names: Vec<_> = v.iter().map(|o| o.name.as_str()).collect();
    assert_eq!(names, ["eDP-1", "DP-1", "DP-2"]);
    assert_eq!(v[0].now, Some((1920, 1080)));
    assert_eq!(v[0].modes, vec![(1920, 1080), (1680, 1050)]);
    assert!(v[0].id.starts_with("x11:eDP-1#") && !is_weak_id(&v[0].id));
    // as the mode list has it, not turned
    assert_eq!(v[1].now, Some((1280, 720)));
    assert!(v[1].id == "x11:DP-1" && is_weak_id(&v[1].id));
    assert_eq!(v[2].now, None);
    let other = parse_xrandr(&text.replace("4c3031", "4c3032"));
    assert_ne!(other[0].id, v[0].id);
}

/// Only reads: no test changes a mode of this computer.
#[cfg(target_os = "macos")]
#[test]
fn qrd_reads_this_computer() {
    let system = System::new();
    let displays = system.displays();
    for (name, id) in &displays {
        assert!(hbb_common::uuid::Uuid::parse_str(id).is_ok(), "{id}");
        assert!(system.mode(name).map_or(false, |m| m.is_sane()));
    }
    let here = here();
    assert!(here.boot.is_some() && here.modes_end);
}
