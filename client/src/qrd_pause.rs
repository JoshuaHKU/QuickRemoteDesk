//! Stops the picture of a session window that nobody can see (doc 70 §5).
//!
//! One connection can feed several windows, so what the host has to send is worked out here for
//! all of them together, and `flutter::sessions::qrd_update_capture` is the only place that sends
//! `CaptureDisplays`. A list sent from elsewhere would start a stopped picture again.
//!
//! When in doubt the window counts as seen: a picture sent for nothing costs traffic, one stopped
//! by mistake looks like a frozen session.
//!
//! 会话窗口没人看得见时停止传画面（文档 70 §5）。
//!
//! 一条连接可能同时供多个窗口使用，所以被控端该传哪些显示器在这里统一计算，也只有
//! `flutter::sessions::qrd_update_capture` 发送 `CaptureDisplays`；别处另发一份会把停下的画面又打开。
//!
//! 拿不准就当看得见：多传画面只费流量，误停则像会话卡死。

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

/// On unless it is "N".
pub const OPTION: &str = hbb_common::config::keys::OPTION_QRD_PAUSE_HIDDEN;

/// Starting again can cost the host a new encoder, so quick looks elsewhere do not count.
pub const HIDDEN_FOR: Duration = Duration::from_secs(5);
/// No picture this long after starting again: ask once more.
const ASK_AGAIN: Duration = Duration::from_secs(3);
/// After this the window stops saying that the picture is on its way.
const GIVE_UP: Duration = Duration::from_secs(10);

/// A session window as it is now.
#[derive(Clone, Debug)]
pub struct Window {
    pub id: Uuid,
    /// `None` while it can be seen.
    pub hidden_since: Option<Instant>,
    /// Empty: not known yet.
    pub displays: Vec<usize>,
}

/// What else decides whether the picture may stop.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// Which connection this is; counts up with every reconnect.
    pub round: u32,
    /// Connected and logged in.
    pub live: bool,
    /// Remote control (no camera, file transfer, terminal, tunnel), and not switched off.
    pub wanted: bool,
    /// The host says that it can stop and start.
    pub host: bool,
    pub first_image: bool,
    pub recording: bool,
    /// An AI assistant operates the session, or waits to be let in.
    pub agent: bool,
}

/// Whether the picture may stop at all.
///
/// 画面是否允许停下。
pub fn may_pause(f: &Facts) -> bool {
    f.live && f.wanted && f.host && f.first_image && !f.recording && !f.agent
}

/// Why the list is worked out.
#[derive(Clone, Debug, PartialEq)]
pub enum Why {
    /// Time has passed, or a window was shown or hidden.
    Look,
    /// A window turned to these displays; the host may already be sending one of them.
    Switched(Vec<usize>),
    /// A window for these displays joined.
    Added(Vec<usize>),
    /// A window was closed.
    Removed,
    /// Something needs the picture now, before its own state says so.
    Wake,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Capture {
    Set(Vec<i32>),
    Add(Vec<i32>),
}

/// What to do, in this order.
#[derive(Debug, Default, PartialEq)]
pub struct Todo {
    pub capture: Option<Capture>,
    pub refresh: Vec<i32>,
    /// What a window is to show: "paused", "resuming" or "live".
    pub tell: Vec<(Uuid, &'static str)>,
}

#[derive(Default)]
pub struct Pause {
    round: u32,
    /// Counting starts no earlier than this.
    settled: Option<Instant>,
    /// Windows whose picture is not asked for.
    paused: HashSet<Uuid>,
    /// The last list left out something that a window shows.
    narrowed: bool,
    /// The host said again who it is, on the same connection.
    resumed: bool,
    /// Displays asked for again that sent nothing yet, since when, and whether we asked twice.
    awaiting: BTreeSet<usize>,
    awaiting_since: Option<Instant>,
    asked_again: bool,
    told: HashMap<Uuid, &'static str>,
}

fn needed(windows: &[Window], paused: &HashSet<Uuid>) -> BTreeSet<usize> {
    windows
        .iter()
        .filter(|w| !paused.contains(&w.id))
        .flat_map(|w| w.displays.iter().copied())
        .collect()
}

fn list<'a>(displays: impl IntoIterator<Item = &'a usize>) -> Vec<i32> {
    displays.into_iter().map(|d| *d as i32).collect()
}

impl Pause {
    /// Works out what the host is to send, and what has to be said for it.
    ///
    /// A window whose picture has stopped stays stopped through a switch of displays; one that is
    /// only hidden starts counting anew. Whatever forbids a pause ends it at once, and counting
    /// starts anew when that is over.
    ///
    /// While the displays of a window are not known, no whole list is sent: it would stop the
    /// picture of that window. Displays are only added then.
    ///
    /// 计算被控端该传什么、为此要发什么。已停的窗口切换显示器后仍然停着；只是刚隐藏的重新计时。
    /// 一旦出现不允许暂停的情形立即恢复，情形结束后重新计时。
    ///
    /// 只要有窗口的显示器还不知道，就不发完整清单，否则会停掉那个窗口的画面；这时只追加。
    pub fn step(&mut self, now: Instant, why: Why, windows: &[Window], f: &Facts) -> Todo {
        if f.round != self.round {
            // The host starts with its own choice on a new connection.
            *self = Pause {
                round: f.round,
                told: std::mem::take(&mut self.told),
                ..Default::default()
            };
        }
        let before = needed(windows, &self.paused);
        let unknown = windows.iter().any(|w| w.displays.is_empty());
        // Answered once the whole list is known.
        let resumed = !unknown && std::mem::take(&mut self.resumed);
        let blocked = !may_pause(f) || unknown;
        if blocked || resumed || why == Wake {
            self.paused.clear();
        }
        if blocked || resumed || why != Look || self.settled.is_none() {
            self.settled = Some(now);
        }
        self.paused.retain(|id| {
            windows
                .iter()
                .any(|w| w.id == *id && w.hidden_since.is_some())
        });
        if !blocked {
            for w in windows {
                let Some(hidden) = w.hidden_since else {
                    continue;
                };
                let from = self.settled.map_or(hidden, |s| s.max(hidden));
                if now.saturating_duration_since(from) >= HIDDEN_FOR {
                    self.paused.insert(w.id);
                }
            }
        }
        let after = needed(windows, &self.paused);

        let mut todo = Todo::default();
        let mut gained: Vec<usize> = Vec::new();
        match &why {
            Switched(_) if !unknown => todo.capture = Some(Capture::Set(list(&after))),
            Added(displays) | Switched(displays) => {
                let add: Vec<_> = displays.iter().filter(|d| after.contains(d)).collect();
                if !add.is_empty() {
                    todo.capture = Some(Capture::Add(list(add)));
                }
            }
            Removed if unknown => {}
            Removed if !windows.is_empty() => todo.capture = Some(Capture::Set(list(&after))),
            _ => {}
        }
        // The broker of a host that changed its session repeats our last list (doc 53).
        let repeat = resumed && self.narrowed;
        if f.live && (after != before || repeat) {
            gained = after
                .iter()
                .filter(|d| repeat || !before.contains(d))
                .copied()
                .collect();
            todo.capture = Some(if unknown {
                Capture::Add(list(&gained))
            } else {
                Capture::Set(list(&after))
            });
        }
        if todo.capture.is_some() && !unknown {
            self.narrowed = after != needed(windows, &HashSet::new());
        }

        self.awaiting.retain(|d| after.contains(d));
        if !gained.is_empty() {
            self.awaiting.extend(&gained);
            self.awaiting_since = Some(now);
            self.asked_again = false;
            todo.refresh = list(&gained);
        } else if !self.awaiting.is_empty() {
            let waited = self
                .awaiting_since
                .map_or(GIVE_UP, |t| now.saturating_duration_since(t));
            if waited >= GIVE_UP {
                self.awaiting.clear();
            } else if waited >= ASK_AGAIN && !self.asked_again {
                self.asked_again = true;
                todo.refresh = list(&self.awaiting);
            }
        }

        self.told
            .retain(|id, _| windows.iter().any(|w| w.id == *id));
        for w in windows {
            let state =
                if self.paused.contains(&w.id) && !w.displays.iter().any(|d| after.contains(d)) {
                    "paused"
                } else if !w.displays.is_empty()
                    && !self.paused.contains(&w.id)
                    && w.displays.iter().all(|d| self.awaiting.contains(d))
                {
                    "resuming"
                } else {
                    "live"
                };
            if *self.told.get(&w.id).unwrap_or(&"live") != state {
                self.told.insert(w.id, state);
                todo.tell.push((w.id, state));
            }
        }
        todo
    }

    /// The displays that the host is to send.
    pub fn needed(&self, windows: &[Window]) -> Vec<i32> {
        list(&needed(windows, &self.paused))
    }

    /// Whether `step` has to be called as time passes.
    pub fn busy(&self, windows: &[Window]) -> bool {
        windows.iter().any(|w| w.hidden_since.is_some())
            || !self.paused.is_empty()
            || !self.awaiting.is_empty()
    }
}

use Why::*;

/// `Pause` with what other threads report to it.
#[derive(Default)]
pub struct Shared {
    state: Mutex<Pause>,
    host: AtomicBool,
    first_image: AtomicBool,
    awaiting: AtomicBool,
}

impl Shared {
    pub fn state(&self) -> MutexGuard<'_, Pause> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs one step and leaves its lock held, so that what it asks for is sent in this order.
    /// `windows` is called under the lock: an older view of them must not come after a newer one.
    ///
    /// 执行一步并保持加锁，保证各线程算出的结果按同样的次序发出。`windows` 在锁内取，避免旧的窗口
    /// 状态排到新的后面。
    pub fn step(
        &self,
        why: Why,
        windows: impl FnOnce() -> Vec<Window>,
        mut facts: Facts,
    ) -> (MutexGuard<'_, Pause>, Vec<Window>, Todo) {
        let mut state = self.state();
        let windows = windows();
        facts.host = self.host.load(Ordering::Relaxed);
        facts.first_image = self.first_image.load(Ordering::Relaxed);
        let todo = state.step(Instant::now(), why, &windows, &facts);
        self.awaiting
            .store(!state.awaiting.is_empty(), Ordering::Relaxed);
        (state, windows, todo)
    }

    pub fn busy(&self, windows: impl FnOnce() -> Vec<Window>) -> bool {
        let state = self.state();
        state.busy(&windows())
    }

    /// With every login, also the one that a host sends after it changed its session.
    pub fn login(&self, platform_additions: &str) {
        let mut state = self.state();
        state.resumed = true;
        self.first_image.store(false, Ordering::Relaxed);
        self.host.store(
            host_flag(platform_additions).unwrap_or(false),
            Ordering::Relaxed,
        );
    }

    /// What is missing in an update stays as it was.
    pub fn additions(&self, platform_additions: &str) {
        if let Some(v) = host_flag(platform_additions) {
            self.host.store(v, Ordering::Relaxed);
        }
    }

    /// The displays of the host changed: their pictures have to come first.
    pub fn changed(&self) {
        self.state().settled = Some(Instant::now());
    }

    /// For every picture, so it takes no lock unless one is waited for.
    pub fn picture(&self, display: usize) {
        self.first_image.store(true, Ordering::Relaxed);
        if self.awaiting.load(Ordering::Relaxed) {
            self.state().awaiting.remove(&display);
        }
    }
}

fn host_flag(platform_additions: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(platform_additions).ok()?;
    v["qrd_pause"].as_i64().map(|v| v != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: Facts = Facts {
        round: 1,
        live: true,
        wanted: true,
        host: true,
        first_image: true,
        recording: false,
        agent: false,
    };

    /// Windows on a clock that the test moves.
    struct Bench {
        pause: Pause,
        now: Instant,
        windows: Vec<Window>,
        facts: Facts,
    }

    impl Bench {
        fn new(displays: &[&[usize]]) -> Self {
            let mut b = Self {
                pause: Pause::default(),
                now: Instant::now(),
                windows: displays
                    .iter()
                    .map(|d| Window {
                        id: Uuid::new_v4(),
                        hidden_since: None,
                        displays: d.to_vec(),
                    })
                    .collect(),
                facts: GOOD,
            };
            assert_eq!(b.go(Look), Todo::default());
            b.after(60_000);
            b
        }

        fn go(&mut self, why: Why) -> Todo {
            self.pause.step(self.now, why, &self.windows, &self.facts)
        }

        fn after(&mut self, ms: u64) -> Todo {
            self.now += Duration::from_millis(ms);
            self.go(Look)
        }

        fn hide(&mut self, i: usize) -> Todo {
            self.windows[i].hidden_since = Some(self.now);
            self.go(Look)
        }

        fn show(&mut self, i: usize) -> Todo {
            self.windows[i].hidden_since = None;
            self.go(Look)
        }

        fn switch(&mut self, i: usize, to: &[usize]) -> Todo {
            self.windows[i].displays = to.to_vec();
            self.go(Switched(to.to_vec()))
        }

        /// The picture of the only window has stopped.
        fn stopped(displays: &[usize]) -> Self {
            let mut b = Self::new(&[displays]);
            b.hide(0);
            assert_eq!(b.after(5_000).capture, set(&[]));
            b
        }
    }

    fn set(d: &[i32]) -> Option<Capture> {
        Some(Capture::Set(d.to_vec()))
    }

    fn add(d: &[i32]) -> Option<Capture> {
        Some(Capture::Add(d.to_vec()))
    }

    #[test]
    fn qrd_pause_who_may() {
        assert!(may_pause(&GOOD));
        for f in [
            Facts {
                live: false,
                ..GOOD
            },
            Facts {
                wanted: false,
                ..GOOD
            },
            Facts {
                host: false,
                ..GOOD
            },
            Facts {
                first_image: false,
                ..GOOD
            },
            Facts {
                recording: true,
                ..GOOD
            },
            Facts {
                agent: true,
                ..GOOD
            },
        ] {
            assert!(!may_pause(&f), "{f:?}");
            let mut b = Bench::new(&[&[0]]);
            b.facts = f;
            b.hide(0);
            assert_eq!(b.after(600_000), Todo::default(), "{f:?}");
        }
    }

    #[test]
    fn qrd_pause_after_five_seconds() {
        let mut b = Bench::new(&[&[0]]);
        assert_eq!(b.hide(0), Todo::default());
        assert_eq!(b.after(4_900), Todo::default());
        assert_eq!(b.show(0), Todo::default());
        // The seconds do not add up.
        b.hide(0);
        assert_eq!(b.after(4_900), Todo::default());
        let id = b.windows[0].id;
        assert_eq!(
            b.after(100),
            Todo {
                capture: set(&[]),
                refresh: vec![],
                tell: vec![(id, "paused")],
            }
        );
        // Said once.
        assert_eq!(b.after(60_000), Todo::default());
        assert_eq!(
            b.show(0),
            Todo {
                capture: set(&[0]),
                refresh: vec![0],
                tell: vec![(id, "resuming")],
            }
        );
        b.pause.awaiting.remove(&0);
        assert_eq!(b.after(100).tell, vec![(id, "live")]);
    }

    #[test]
    fn qrd_pause_two_windows() {
        let mut b = Bench::new(&[&[0], &[1]]);
        b.hide(0);
        assert_eq!(b.after(5_000).capture, set(&[1]));
        b.hide(1);
        assert_eq!(b.after(4_900).capture, None);
        assert_eq!(b.after(100).capture, set(&[]));
        let t = b.show(0);
        assert_eq!((t.capture, t.refresh), (set(&[0]), vec![0]));
        let t = b.show(1);
        assert_eq!((t.capture, t.refresh), (set(&[0, 1]), vec![1]));

        // Both show the same display.
        let mut b = Bench::new(&[&[0], &[0]]);
        b.hide(0);
        assert_eq!(b.after(9_000), Todo::default());
        b.hide(1);
        assert_eq!(b.after(5_000).capture, set(&[]));
        assert_eq!(b.show(1).capture, set(&[0]));
    }

    #[test]
    fn qrd_pause_survives_every_switch() {
        // Another display, several of them, and a display that the host numbered anew.
        for to in [&[1][..], &[0, 1, 2], &[0]] {
            let mut b = Bench::stopped(&[0]);
            let t = b.switch(0, to);
            assert_eq!((t.capture, t.refresh), (set(&[]), vec![]));
            assert_eq!(b.after(60_000), Todo::default());
            let t = b.show(0);
            let to: Vec<i32> = list(to);
            assert_eq!((t.capture, t.refresh), (set(&to), to));
        }
        // A visible window beside it switches or joins: only that one is sent.
        let mut b = Bench::new(&[&[0], &[1]]);
        b.hide(0);
        b.after(5_000);
        assert_eq!(b.switch(1, &[2]).capture, set(&[2]));
        let new = Window {
            id: Uuid::new_v4(),
            hidden_since: None,
            displays: vec![3],
        };
        b.windows.push(new);
        b.now += Duration::from_secs(1);
        // `step` cannot tell from the outside what the host has: the whole list is right too.
        let t = b.go(Added(vec![3]));
        assert_eq!(t.capture, Some(Capture::Add(vec![3])));
        // It goes; the stopped one stays stopped.
        b.windows.pop();
        assert_eq!(b.go(Removed).capture, set(&[2]));
        b.windows.pop();
        assert_eq!(b.go(Removed).capture, set(&[]));
    }

    #[test]
    fn qrd_pause_entries_without_a_pause() {
        let mut b = Bench::new(&[&[0], &[1]]);
        let t = b.switch(0, &[2]);
        assert_eq!((t.capture, t.refresh), (set(&[1, 2]), vec![]));
        assert_eq!(b.go(Added(vec![1])).capture, Some(Capture::Add(vec![1])));
        // Windows that do not know their displays yet.
        for w in &mut b.windows {
            w.displays.clear();
        }
        assert_eq!(b.go(Removed).capture, None);
        b.hide(0);
        b.hide(1);
        assert_eq!(b.after(60_000), Todo::default());
        // An older host is told as before.
        let mut b = Bench::new(&[&[0], &[1]]);
        b.facts.host = false;
        assert_eq!(b.switch(0, &[2]).capture, set(&[1, 2]));
    }

    #[test]
    fn qrd_pause_counts_anew_after_a_switch() {
        let mut b = Bench::new(&[&[0]]);
        b.hide(0);
        b.after(4_000);
        assert_eq!(b.switch(0, &[1]).capture, set(&[1]));
        assert_eq!(b.after(4_900), Todo::default());
        assert_eq!(b.after(100).capture, set(&[]));
    }

    #[test]
    fn qrd_pause_recording_and_agent() {
        for f in [
            Facts {
                recording: true,
                ..GOOD
            },
            Facts {
                agent: true,
                ..GOOD
            },
        ] {
            let mut b = Bench::stopped(&[0]);
            // Before its own state shows it.
            let t = b.go(Wake);
            assert_eq!((t.capture, t.refresh), (set(&[0]), vec![0]));
            b.facts = f;
            assert_eq!(b.after(500).capture, None);
            assert_eq!(b.after(600_000).capture, None);
            // Over: five seconds from then.
            b.facts = GOOD;
            assert_eq!(b.after(4_900).capture, None);
            assert_eq!(b.after(5_000).capture, set(&[]));
            // Also without `Wake`.
            b.facts = f;
            assert_eq!(b.after(500).capture, set(&[0]));
        }
    }

    #[test]
    fn qrd_pause_reconnect() {
        let mut b = Bench::stopped(&[1]);
        let id = b.windows[0].id;
        b.facts = Facts {
            round: 2,
            live: false,
            first_image: false,
            ..GOOD
        };
        // The host starts by itself on the new connection.
        assert_eq!(
            b.after(500),
            Todo {
                tell: vec![(id, "live")],
                ..Default::default()
            }
        );
        b.facts.live = true;
        b.pause.resumed = true;
        assert_eq!(b.after(500), Todo::default());
        b.facts.first_image = true;
        assert_eq!(b.after(500), Todo::default());
        assert_eq!(b.after(4_000).capture, None);
        assert_eq!(b.after(1_000).capture, set(&[]));
    }

    #[test]
    fn qrd_pause_host_changes_its_session() {
        // Same connection, and the host repeats our empty list to its new process.
        let mut b = Bench::stopped(&[0]);
        b.pause.resumed = true;
        b.facts.first_image = false;
        let t = b.after(500);
        assert_eq!((t.capture, t.refresh), (set(&[0]), vec![0]));
        b.facts.first_image = true;
        assert_eq!(b.after(500).capture, None);
        assert_eq!(b.after(5_000).capture, set(&[]));
        // The window comes back before the list was repeated.
        b.pause.resumed = true;
        b.facts.first_image = false;
        assert_eq!(b.show(0).capture, set(&[0]));
        // Nothing was left out: nothing to repeat.
        b.pause.resumed = true;
        assert_eq!(b.after(500).capture, None);
    }

    #[test]
    fn qrd_pause_window_not_known_yet() {
        // The first window has not said what it shows; the host sends it something all the same.
        let mut b = Bench::new(&[&[], &[1]]);
        let t = b.switch(1, &[2]);
        assert_eq!((t.capture, t.refresh), (add(&[2]), vec![]));
        assert_eq!(b.go(Added(vec![3])).capture, None);
        b.windows.push(Window {
            id: Uuid::new_v4(),
            hidden_since: None,
            displays: vec![3],
        });
        assert_eq!(b.go(Added(vec![3])).capture, add(&[3]));
        b.windows.pop();
        assert_eq!(b.go(Removed).capture, None);
        b.hide(1);
        assert_eq!(b.after(60_000), Todo::default());
        // Known: whole lists again.
        b.windows[0].displays = vec![0];
        assert_eq!(b.go(Removed).capture, set(&[0, 2]));

        // One is stopped when the other stops being known: it comes back, nothing is taken away.
        let mut b = Bench::new(&[&[0], &[1]]);
        b.hide(1);
        assert_eq!(b.after(5_000).capture, set(&[0]));
        b.windows[0].displays.clear();
        let t = b.after(500);
        assert_eq!((t.capture, t.refresh), (add(&[1]), vec![1]));
    }

    #[test]
    fn qrd_pause_host_changes_its_session_before_the_window_is_known() {
        let mut b = Bench::stopped(&[0]);
        b.pause.resumed = true;
        b.facts.first_image = false;
        b.windows[0].displays.clear();
        // Not an empty list, which would leave the picture stopped for good.
        for _ in 0..3 {
            assert_eq!(b.after(500).capture, None);
        }
        assert!(b.pause.resumed);
        b.windows[0].displays = vec![0];
        let t = b.after(500);
        assert_eq!((t.capture, t.refresh), (set(&[0]), vec![0]));
        assert_eq!(b.after(500).capture, None);

        // Switched to another display on the way: the host starts with its own.
        let mut b = Bench::stopped(&[1]);
        b.pause.resumed = true;
        b.facts.first_image = false;
        b.windows[0].displays = vec![0];
        assert_eq!(b.after(500).capture, set(&[0]));
    }

    #[test]
    fn qrd_pause_second_window_after_a_reconnect() {
        let mut b = Bench::new(&[&[0]]);
        b.facts.round = 2;
        b.pause.resumed = true;
        assert_eq!(b.after(500), Todo::default());
        b.windows.push(Window {
            id: Uuid::new_v4(),
            hidden_since: None,
            displays: vec![1],
        });
        assert_eq!(b.go(Added(vec![1])).capture, add(&[1]));
        // It turns to another display and closes; the first one stays on the list.
        assert_eq!(b.switch(1, &[2]).capture, set(&[0, 2]));
        b.windows.pop();
        assert_eq!(b.go(Removed).capture, set(&[0]));
        // The same size as before, and still it can stop.
        b.hide(0);
        assert_eq!(b.after(5_000).capture, set(&[]));
    }

    #[test]
    fn qrd_pause_asks_twice() {
        let mut b = Bench::stopped(&[0]);
        let id = b.windows[0].id;
        assert_eq!(b.show(0).refresh, vec![0]);
        assert_eq!(b.after(2_900), Todo::default());
        let t = b.after(100);
        assert_eq!((t.capture, t.refresh), (None, vec![0]));
        assert_eq!(b.after(3_000), Todo::default());
        assert_eq!(b.after(5_000).tell, vec![(id, "live")]);
        assert!(!b.pause.busy(&b.windows));
    }

    #[test]
    fn qrd_pause_shared() {
        assert_eq!(host_flag(r#"{"qrd_pause":1}"#), Some(true));
        assert_eq!(host_flag(r#"{"qrd_pause":0}"#), Some(false));
        assert_eq!((host_flag("{}"), host_flag("")), (None, None));
        let s = Shared::default();
        s.login(r#"{"qrd_pause":1}"#);
        s.additions("{}");
        assert!(s.host.load(Ordering::Relaxed));
        s.picture(0);
        assert!(s.first_image.load(Ordering::Relaxed));
        // An older version on the next connection.
        s.login("");
        assert!(!s.host.load(Ordering::Relaxed) && !s.first_image.load(Ordering::Relaxed));
        assert!(s.state().resumed);
    }
}
