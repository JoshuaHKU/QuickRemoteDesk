//! QRDesk (doc 36 A.21): the modes of real monitors on GNOME/Wayland, read and set through
//! `org.gnome.Mutter.DisplayConfig`.
//!
//! xrandr is no use there: it talks to Xwayland, which offers only modes up to the current one
//! and emulates a change for X11 programs without touching the monitor.
//!
//! A change is temporary (not written to monitors.xml). The layout from before the first change
//! is kept and put back when the last controller has gone, unless somebody changed the modes at
//! the machine meanwhile.
//!
//! 经 `org.gnome.Mutter.DisplayConfig` 读取和设置真实显示器的分辨率；xrandr 只对着 Xwayland，
//! 改不了真实显示器。
//!
//! 修改是临时的，不写入 monitors.xml。第一次修改前的布局会记下来，最后一个控制端离开时恢复；
//! 期间有人在机器上改过，就不恢复。

use super::{
    display::clear_wayland_displays_cache,
    mutter::{
        area_size, mode_is_current, pick_scale, LogicalMonitor, Mode, Monitor, MonitorSpec, DC,
        TIMEOUT,
    },
};
use dbus::{
    arg::{PropMap, RefArg, Variant},
    blocking::SyncConnection,
};
use hbb_common::{anyhow::anyhow, bail, log, ResultType};
use serde::{Deserialize, Serialize};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// Smaller modes are left out of the menu: the desktop is unusable there.
const MIN: (i32, i32) = (640, 480);
/// A chosen mode keeps the monitor's scale, but not below this many logical pixels across.
const MIN_LOGICAL_WIDTH: f64 = 1280.0;
/// ApplyMonitorsConfig takes effect asynchronously.
const SETTLE: Duration = Duration::from_secs(2);

/// A logical monitor to apply: x, y, scale, transform, primary, its (connector, mode id).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Place {
    x: i32,
    y: i32,
    scale: f64,
    transform: u32,
    primary: bool,
    monitors: Vec<(String, String)>,
    /// Size on the desktop.
    size: (i32, i32),
}

/// More monitors than any desktop has: a file that says so was damaged.
const MAX_MONITORS: usize = 32;

/// What it takes to put the modes back, also by the next process when this one is killed
/// (doc 70 §2.3).
///
/// 恢复分辨率所需的全部内容；本进程被强行结束时，由下一个进程接着恢复（文档 70 §2.3）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedLayout {
    /// The layout from before the first change.
    original: Vec<Place>,
    /// Its monitors: connector, vendor, product, serial.
    monitors: Vec<MonitorSpec>,
    /// The (connector, mode id) set last.
    applied: Vec<(String, String)>,
    /// Those set before that, still in effect when the last change failed or was cut short.
    #[serde(default)]
    before: Option<Vec<(String, String)>>,
    /// The layout that came of the last change, for telling whether somebody has moved or scaled
    /// a monitor since. None until the change has taken effect. Only compared, never applied.
    #[serde(default)]
    shown: Option<Vec<Place>>,
}

impl SavedLayout {
    /// Every field may come from a damaged file.
    ///
    /// 各项都可能来自被改坏的文件，用之前先核对。
    fn is_sane(&self) -> bool {
        let count = |n: usize| (1..=MAX_MONITORS).contains(&n);
        count(self.original.len())
            && count(self.monitors.len())
            && count(self.applied.len())
            && self.before.as_ref().map_or(true, |b| count(b.len()))
            && self.shown.as_ref().map_or(true, |s| count(s.len()))
            && self.original.iter().all(|p| {
                count(p.monitors.len())
                    && p.scale.is_finite()
                    && (0.1..=10.0).contains(&p.scale)
                    && p.transform < 8
                    && p.size.0 > 0
                    && p.size.1 > 0
                    && p.monitors
                        .iter()
                        .all(|(c, _)| self.monitors.iter().any(|m| m.0 == *c))
            })
    }

    /// (connector, size before the first change, size set last) of the changed monitors, for
    /// what the controller is told. A mode id starts with its size.
    pub fn sizes(&self) -> Vec<(String, (i32, i32), (i32, i32))> {
        let parse = |id: &str| -> Option<(i32, i32)> {
            let (w, h) = id.split('@').next()?.split_once('x')?;
            let h: String = h.chars().take_while(|c| c.is_ascii_digit()).collect();
            Some((w.parse().ok()?, h.parse().ok()?))
        };
        let mut v = vec![];
        for p in &self.original {
            for (connector, id) in &p.monitors {
                let now = self.applied.iter().find(|a| a.0 == *connector);
                let (Some(old), Some(new)) = (parse(id), now.and_then(|a| parse(&a.1))) else {
                    continue;
                };
                if old != new {
                    let (old, new) = (
                        turned(old.0, old.1, p.transform),
                        turned(new.0, new.1, p.transform),
                    );
                    v.push((connector.clone(), old, new));
                }
            }
        }
        v
    }
}

/// Told of every change before it is made (Some), and when nothing is left to restore (None).
/// Called with the modes locked: it must not call back into this module.
///
/// 每次修改之前通知（Some）；没有东西要恢复时也通知（None）。调用时持有锁，不能再调回本模块。
pub type OnChange = fn(Option<&SavedLayout>);

#[derive(Default)]
struct Modes {
    /// What the controller asked for, until the video service has ended the session.
    pending: Option<(String, i32, i32)>,
    /// Since the first change.
    saved: Option<SavedLayout>,
    /// How often `restore` could not reach Mutter for it.
    failures: u32,
    on_change: Option<OnChange>,
}

impl Modes {
    fn save(&mut self, saved: Option<SavedLayout>) {
        if let Some(f) = self.on_change {
            f(saved.as_ref());
        }
        self.saved = saved;
        self.failures = 0;
    }
}

lazy_static::lazy_static! {
    static ref MODES: Mutex<Modes> = Mutex::new(Modes::default());
}

/// Registers who keeps the layout on disk.
pub fn set_on_change(f: OnChange) {
    MODES.lock().unwrap().on_change = Some(f);
}

/// Takes over what a killed process left to be restored. Before the first change of this one.
/// False if it makes no sense.
///
/// 接过上一个进程没来得及恢复的布局，必须早于本进程的第一次修改。内容不合理时返回 false。
pub fn adopt(saved: SavedLayout) -> bool {
    let mut modes = MODES.lock().unwrap();
    if modes.saved.is_some() || !saved.is_sane() {
        return false;
    }
    modes.saved = Some(saved);
    true
}

/// Whether `restore` has something left to do: a monitor was missing or Mutter did not answer.
pub fn is_restore_pending() -> bool {
    MODES.lock().unwrap().saved.is_some()
}

/// Gives up on what `restore` still waits for: it is too old.
pub fn forget_restore() {
    MODES.lock().unwrap().save(None);
}

/// What to do with a saved layout.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Verdict {
    Restore,
    /// A monitor of the layout is not there: wait until it is back.
    Wait,
    Forget(&'static str),
}

/// `GetCurrentState`; `serial` ties a change to the layout it was made from.
struct State {
    serial: u32,
    monitors: Vec<Monitor>,
    logical: Vec<LogicalMonitor>,
    /// 1 logical: the layout is in scaled pixels; 2 physical: in the modes' pixels.
    scaled_layout: bool,
    global_scale: bool,
}

fn state(conn: &SyncConnection) -> ResultType<State> {
    let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
    let (serial, monitors, logical, props): (u32, Vec<Monitor>, Vec<LogicalMonitor>, PropMap) =
        dc.method_call(DC, "GetCurrentState", ())?;
    Ok(State {
        serial,
        monitors,
        logical,
        scaled_layout: props.get("layout-mode").and_then(|v| v.0.as_u64()) != Some(2),
        global_scale: flag(&props, "global-scale-required"),
    })
}

fn flag(props: &PropMap, key: &str) -> bool {
    props
        .get(key)
        .and_then(|v| v.0.as_i64())
        .map_or(false, |v| v != 0)
}

/// A size as it is seen on the desktop: turned by 90 degrees for odd transforms.
fn turned(w: i32, h: i32, transform: u32) -> (i32, i32) {
    if transform % 2 == 1 {
        (h, w)
    } else {
        (w, h)
    }
}

impl State {
    fn modes(&self, spec: &MonitorSpec) -> Option<&[Mode]> {
        let m = self.monitors.iter().find(|m| m.0 == *spec)?;
        Some(&m.1)
    }

    fn current(&self, spec: &MonitorSpec) -> Option<&Mode> {
        self.modes(spec)?.iter().find(|m| mode_is_current(m))
    }

    fn area(&self, mode: &Mode, scale: f64, transform: u32) -> Option<(i32, i32)> {
        let scale = if self.scaled_layout { scale } else { 1.0 };
        area_size((mode.1, mode.2), scale, transform)
    }

    /// The layout as it is.
    fn layout(&self) -> Option<Vec<Place>> {
        self.logical
            .iter()
            .map(|l| {
                let monitors =
                    l.5.iter()
                        .map(|s| Some((s.0.clone(), self.current(s)?.0.clone())))
                        .collect::<Option<Vec<_>>>()?;
                Some(Place {
                    x: l.0,
                    y: l.1,
                    scale: l.2,
                    transform: l.3,
                    primary: l.4,
                    monitors,
                    size: self.area(self.current(l.5.first()?)?, l.2, l.3)?,
                })
            })
            .collect()
    }

    /// The logical monitor that shows `connector`.
    fn index_of(&self, connector: &str) -> Option<usize> {
        self.logical
            .iter()
            .position(|l| l.5.iter().any(|s| s.0 == connector))
    }

    /// Sizes every monitor of the logical monitor showing `connector` has a mode for (mirrored
    /// monitors have one size), largest first, as seen on the desktop.
    fn resolutions(&self, connector: &str) -> Vec<(i32, i32)> {
        let Some(l) = self.index_of(connector).map(|i| &self.logical[i]) else {
            return vec![];
        };
        let Some(first) = l.5.first().and_then(|s| self.modes(s)) else {
            return vec![];
        };
        let mut v: Vec<(i32, i32)> = vec![];
        for m in first {
            let small = m.1 < MIN.0 || m.2 < MIN.1;
            let everywhere = l.5.iter().all(|s| {
                self.modes(s)
                    .map_or(false, |ms| ms.iter().any(|o| (o.1, o.2) == (m.1, m.2)))
            });
            let size = turned(m.1, m.2, l.3);
            if (!small || mode_is_current(m)) && everywhere && !v.contains(&size) {
                v.push(size);
            }
        }
        v.sort_by_key(|(w, h)| std::cmp::Reverse((*w as i64 * *h as i64, *w)));
        v
    }

    /// The layout with `w` x `h` on the monitor at `connector`: everything right of it and below
    /// it moves along.
    ///
    /// 只换一个显示器的分辨率时的新布局：它右边和下边的显示器跟着移动。
    fn with_mode(&self, connector: &str, w: i32, h: i32) -> ResultType<Vec<Place>> {
        let i = self
            .index_of(connector)
            .ok_or_else(|| anyhow!("no active monitor at {connector}"))?;
        let mut layout = self
            .layout()
            .ok_or_else(|| anyhow!("layout not understood"))?;
        let l = &self.logical[i];
        let px = turned(w, h, l.3);
        let mut chosen = vec![];
        for spec in &l.5 {
            let hz = self.current(spec).map_or(60.0, |m| m.3);
            let mode = self
                .modes(spec)
                .and_then(|ms| pick_mode(ms, px, hz))
                .ok_or_else(|| anyhow!("{} has no mode {}x{}", spec.0, px.0, px.1))?;
            chosen.push((spec.0.clone(), mode));
        }
        let Some((_, mode)) = chosen.first() else {
            bail!("no monitor at {connector}");
        };
        // Without fractional scaling all monitors of the desktop share one scale.
        let shared = self.global_scale && self.logical.len() > 1;
        let want = if shared {
            l.2
        } else {
            l.2.min(w as f64 / MIN_LOGICAL_WIDTH).max(1.0)
        };
        let scale = pick_scale(&mode.5, want).unwrap_or(1.0);
        let size = self
            .area(mode, scale, l.3)
            .ok_or_else(|| anyhow!("mode {} not understood", mode.0))?;
        let old = layout[i].clone();
        for (j, p) in layout.iter_mut().enumerate() {
            if j == i {
                p.scale = scale;
                p.size = size;
                p.monitors = chosen
                    .iter()
                    .map(|(c, m)| (c.clone(), m.0.clone()))
                    .collect();
                continue;
            }
            if p.x >= old.x + old.size.0 {
                p.x += size.0 - old.size.0;
            }
            if p.y >= old.y + old.size.1 {
                p.y += size.1 - old.size.1;
            }
        }
        Ok(layout)
    }

    /// Temporary (method 1): monitors.xml stays as it is, and the desktop does not ask whether
    /// to keep the change.
    ///
    /// 只临时生效：不写入 monitors.xml，桌面也不会弹出“是否保留更改”。
    fn apply(&self, conn: &SyncConnection, layout: &[Place]) -> Result<(), dbus::Error> {
        let config: Vec<_> = layout
            .iter()
            .map(|p| {
                let monitors: Vec<_> = p
                    .monitors
                    .iter()
                    .map(|(c, mode)| (c.as_str(), mode.as_str(), self.kept_props(c)))
                    .collect();
                (p.x, p.y, p.scale, p.transform, p.primary, monitors)
            })
            .collect();
        let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
        dc.method_call::<(), _, _, _>(
            DC,
            "ApplyMonitorsConfig",
            (self.serial, 1u32, config, PropMap::new()),
        )
    }

    /// Settings of a monitor that would go back to their defaults when left out.
    fn kept_props(&self, connector: &str) -> PropMap {
        let mut kept = PropMap::new();
        let Some(m) = self.monitors.iter().find(|m| m.0 .0 == connector) else {
            return kept;
        };
        if flag(&m.2, "is-underscanning") {
            kept.insert("underscanning".to_owned(), Variant(Box::new(true)));
        }
        for key in ["color-mode", "rgb-range"] {
            if let Some(v) = m.2.get(key).and_then(|v| v.0.as_u64()) {
                kept.insert(key.to_owned(), Variant(Box::new(v as u32)));
            }
        }
        kept
    }

    /// Every monitor named here is in the mode given with it.
    fn shows(&self, modes: &[(String, String)]) -> bool {
        modes.iter().all(|(connector, id)| {
            self.monitors.iter().any(|m| {
                m.0 .0 == *connector && m.1.iter().any(|o| o.0 == *id && mode_is_current(o))
            })
        })
    }
}

impl State {
    /// Only modes that are still the ones set for the controller are taken back.
    ///
    /// 只有当前仍是我们设过的模式才恢复。
    fn judge(&self, saved: &SavedLayout) -> Verdict {
        if !saved
            .monitors
            .iter()
            .all(|spec| self.current(spec).is_some())
        {
            return Verdict::Wait;
        }
        // Applying a layout turns off every monitor it does not name.
        // 应用布局时，没有列出的显示器会被关掉。
        let added = |s: &MonitorSpec| !is_virtual(s) && !saved.monitors.contains(s);
        if self.specs().iter().any(added) {
            return Verdict::Forget("a monitor was added");
        }
        if !self.is_ours(saved) {
            return Verdict::Forget("the layout was changed at the machine, or is back already");
        }
        let offered = saved
            .original
            .iter()
            .flat_map(|p| &p.monitors)
            .all(|(c, id)| {
                self.monitors
                    .iter()
                    .any(|m| m.0 .0 == *c && m.1.iter().any(|o| o.0 == *id))
            });
        if offered {
            Verdict::Restore
        } else {
            Verdict::Forget("a monitor does not offer its former mode")
        }
    }

    /// Nobody has changed the layout since we did: neither a mode nor, as far as we saw what came
    /// of our change, a scale, a position or the primary monitor.
    ///
    /// 我们改过之后没有别人再改：模式没变；如果记下了我们修改后的实际布局，缩放、位置和主显示器也没变。
    fn is_ours(&self, saved: &SavedLayout) -> bool {
        if saved.before.as_ref().map_or(false, |b| self.shows(b)) {
            return true;
        }
        self.shows(&saved.applied)
            && match (&saved.shown, self.layout()) {
                (Some(then), Some(now)) => same_layout(then, &now, &saved.monitors),
                _ => true,
            }
    }

    /// The same monitors are in use, in any order.
    fn has_just(&self, specs: &[MonitorSpec]) -> bool {
        let now = self.specs();
        now.len() == specs.len() && now.iter().all(|s| specs.contains(s))
    }

    /// The monitors in use.
    fn specs(&self) -> Vec<MonitorSpec> {
        self.logical.iter().flat_map(|l| l.5.clone()).collect()
    }
}

/// Mutter's name for the monitor of a virtual stream; it goes with the session that made it.
fn is_virtual(spec: &MonitorSpec) -> bool {
    spec.0.starts_with("Meta-")
}

/// Compares only the places of `monitors`: one of our virtual monitors may come and go.
fn same_layout(a: &[Place], b: &[Place], monitors: &[MonitorSpec]) -> bool {
    let known = |p: &&Place| {
        p.monitors
            .iter()
            .any(|(c, _)| monitors.iter().any(|m| m.0 == *c))
    };
    let same = |p: &Place, q: &Place| {
        // A scale from the file may differ in its last digit.
        (p.scale - q.scale).abs() < 0.001
            && (p.x, p.y, p.transform, p.primary) == (q.x, q.y, q.transform, q.primary)
            && p.monitors == q.monitors
    };
    let b: Vec<_> = b.iter().filter(known).collect();
    let a: Vec<_> = a.iter().filter(known).collect();
    a.len() == b.len() && a.iter().all(|p| b.iter().any(|q| same(p, q)))
}

/// Of the modes of size `px`: a progressive one with a fixed rate, nearest to `hz`.
fn pick_mode(modes: &[Mode], px: (i32, i32), hz: f64) -> Option<&Mode> {
    let rank = |m: &Mode| {
        let variable =
            m.6.get("refresh-rate-mode")
                .and_then(|v| v.0.as_str())
                .map_or(false, |v| v == "variable");
        (flag(&m.6, "is-interlaced"), variable)
    };
    modes.iter().filter(|m| (m.1, m.2) == px).min_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then((a.3 - hz).abs().total_cmp(&(b.3 - hz).abs()))
    })
}

/// All monitors side by side, for when Mutter refuses the moved ones (gaps, overlaps).
fn in_a_row(layout: &[Place]) -> Vec<Place> {
    let mut row = layout.to_vec();
    row.sort_by_key(|p| (p.x, p.y));
    let mut x = 0;
    for p in row.iter_mut() {
        p.x = x;
        p.y = 0;
        x += p.size.0;
    }
    row
}

/// Sizes for the controller's resolution menu of the monitor at `connector`, largest first.
pub fn resolutions(connector: &str) -> Vec<(usize, usize)> {
    if connector.is_empty() {
        return vec![];
    }
    match SyncConnection::new_session()
        .map_err(Into::into)
        .and_then(|conn| state(&conn))
    {
        Ok(s) => s
            .resolutions(connector)
            .into_iter()
            .map(|(w, h)| (w as usize, h as usize))
            .collect(),
        Err(e) => {
            log::warn!("mutter: reading the modes of {connector} failed: {e}");
            vec![]
        }
    }
}

/// Remembers the mode to set; `apply_pending` sets it when no capture is running.
pub(super) fn set_pending(connector: &str, w: usize, h: usize) {
    MODES.lock().unwrap().pending = Some((connector.to_owned(), w as i32, h as i32));
}

/// Set the mode asked for, if any, and wait until it is there. After a failure capture goes on
/// with the mode the monitor has.
///
/// 设置等待中的分辨率并等它生效。先让指针读取放开显示器，否则旧版 Mutter 可能崩溃。失败时
/// 继续用原来的分辨率采集。
pub(super) fn apply_pending() {
    let mut modes = MODES.lock().unwrap();
    let Some((connector, w, h)) = modes.pending.take() else {
        return;
    };
    super::mutter_cursor::release_monitors();
    match change(&mut modes, &connector, w, h) {
        Ok(()) => log::info!("mutter: {connector} switched to {w}x{h}"),
        Err(e) => log::error!("mutter: switching {connector} to {w}x{h} failed: {e}"),
    }
    clear_wayland_displays_cache();
}

/// Sets the mode. The layout from before the first change is kept for `restore`, on disk too, and
/// before the change is made: a process killed in between must not leave the monitor changed with
/// nobody knowing.
///
/// 设置分辨率。第一次修改前的布局留给 `restore`，并且先写盘再修改：中途被强行结束时，不能出现“改了
/// 却没有记录”。
fn change(modes: &mut Modes, connector: &str, w: i32, h: i32) -> ResultType<()> {
    let conn = SyncConnection::new_session()?;
    let before = state(&conn)?;
    let layout = before.with_mode(connector, w, h)?;
    let applied: Vec<_> = layout.iter().flat_map(|p| p.monitors.clone()).collect();
    let earlier = modes.saved.clone();
    if let Some(next) = next_saved(earlier.as_ref(), &before, applied.clone()) {
        modes.save(Some(next));
    }
    let r = before.apply(&conn, &layout).or_else(|e| {
        if layout.len() < 2 {
            return Err(e.into());
        }
        log::warn!("mutter: layout refused ({e}); putting the monitors side by side");
        ResultType::Ok(state(&conn)?.apply(&conn, &in_a_row(&layout))?)
    });
    if r.is_err() {
        modes.save(earlier);
        return r;
    }
    let start = Instant::now();
    loop {
        let now = state(&conn)?;
        if now.shows(&applied) {
            if let Some(saved) = modes.saved.clone() {
                modes.save(Some(confirmed(saved, &now)));
            }
            return Ok(());
        }
        if start.elapsed() > SETTLE {
            bail!("accepted, but the monitor kept its mode");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The last change has taken effect: the modes before it are not ours any more, so that somebody
/// who chooses one of them later keeps it.
///
/// 最近一次修改已生效：再之前的模式不再算我们设的，以后有人自己选了它就不动。
fn confirmed(saved: SavedLayout, now: &State) -> SavedLayout {
    SavedLayout {
        before: None,
        shown: now.layout(),
        ..saved
    }
}

/// The original layout stays the one from before the first change, also when that was made by a
/// process that was killed since. It starts anew with the layout of now when somebody changed
/// that at the machine, whose choice is then the one to go back to, and when monitors came or
/// went: the old layout does not fit these.
///
/// 原布局保持第一次修改之前的那一份，即使第一次修改是上一个被强行结束的进程做的。两种情况以当前布局
/// 重新开始：有人在机器上改过（以后就恢复成他选的）；接入的显示器变了（旧布局已不适用）。
fn next_saved(
    earlier: Option<&SavedLayout>,
    now: &State,
    applied: Vec<(String, String)>,
) -> Option<SavedLayout> {
    let earlier = earlier.filter(|s| now.has_just(&s.monitors) && now.is_ours(s));
    Some(match earlier {
        Some(s) => SavedLayout {
            // What is there now: when the last change never took effect, the one before it.
            before: Some(if now.shows(&s.applied) {
                s.applied.clone()
            } else {
                s.before.clone().unwrap_or_else(|| s.applied.clone())
            }),
            applied,
            shown: None,
            ..s.clone()
        },
        _ => SavedLayout {
            original: now.layout()?,
            monitors: now.specs(),
            applied,
            before: None,
            shown: None,
        },
    })
}

/// Why Mutter did not take a layout.
#[derive(Debug, Clone, PartialEq)]
enum Failure {
    /// The monitors have changed since the state was read.
    Stale,
    /// No answer: it says nothing about the layout.
    Unreachable(String),
    Refused(String),
}

/// Mutter has no error of its own for an old serial: AccessDenied with this message.
fn failure(name: Option<&str>, message: Option<&str>) -> Failure {
    let text = format!("{}: {}", name.unwrap_or("?"), message.unwrap_or(""));
    if message.map_or(false, |m| m.contains("stale information")) {
        return Failure::Stale;
    }
    match name.and_then(|n| n.strip_prefix("org.freedesktop.DBus.Error.")) {
        Some(
            "NoReply" | "Timeout" | "TimedOut" | "Disconnected" | "NoServer" | "ServiceUnknown"
            | "NameHasNoOwner" | "NoMemory" | "LimitsExceeded",
        ) => Failure::Unreachable(text),
        _ => Failure::Refused(text),
    }
}

/// After this many times without an answer the layout is given up. The caller asks at growing
/// intervals.
const MAX_FAILURES: u32 = 5;

#[derive(Debug, Clone, PartialEq)]
enum Outcome {
    Restored,
    /// Keep it, a monitor is missing.
    Wait,
    /// Keep it, but not for ever.
    Unreachable(String),
    Forget(String),
}

/// Reads the state and restores if that is due; once more when the state was outdated meanwhile.
///
/// 读取当前状态，该恢复就恢复；期间状态过期则重读再试一次。
fn try_restore(
    saved: &SavedLayout,
    mut read: impl FnMut() -> ResultType<State>,
    mut apply: impl FnMut(&State, &[Place]) -> Result<(), Failure>,
) -> Outcome {
    for _ in 0..2 {
        let now = match read() {
            Ok(now) => now,
            Err(e) => return Outcome::Unreachable(e.to_string()),
        };
        match now.judge(saved) {
            Verdict::Wait => return Outcome::Wait,
            Verdict::Forget(why) => return Outcome::Forget(why.to_owned()),
            Verdict::Restore => {}
        }
        match apply(&now, &saved.original) {
            Ok(()) => return Outcome::Restored,
            Err(Failure::Stale) => continue,
            Err(Failure::Unreachable(e)) => return Outcome::Unreachable(e),
            Err(Failure::Refused(e)) => return Outcome::Forget(format!("refused: {e}")),
        }
    }
    Outcome::Unreachable("the monitors keep changing".to_owned())
}

/// Put back the layout from before the first change. True when something was changed. A layout
/// with a monitor that is not there now is kept (`is_restore_pending`), also when Mutter does not
/// answer, that only `MAX_FAILURES` times.
///
/// 恢复第一次修改前的布局；期间有人在机器上改过就不动。真的改了才返回 true。布局里有显示器不在时
/// 先留着（`is_restore_pending`）；Mutter 没有应答时也留着，但最多 `MAX_FAILURES` 次。
pub(super) fn restore() -> bool {
    let mut modes = MODES.lock().unwrap();
    modes.pending = None;
    let Some(saved) = modes.saved.clone() else {
        return false;
    };
    super::mutter_cursor::release_monitors();
    let outcome = match SyncConnection::new_session() {
        Ok(conn) => try_restore(
            &saved,
            || state(&conn),
            |now, layout| {
                now.apply(&conn, layout)
                    .map_err(|e| failure(e.name(), e.message()))
            },
        ),
        Err(e) => Outcome::Unreachable(e.to_string()),
    };
    clear_wayland_displays_cache();
    match &outcome {
        Outcome::Wait => return false,
        Outcome::Unreachable(e) => {
            modes.failures += 1;
            log::warn!(
                "mutter: monitor modes not restored, attempt {}: {e}",
                modes.failures
            );
            if modes.failures < MAX_FAILURES {
                return false;
            }
        }
        Outcome::Restored => log::info!("mutter: monitor modes restored"),
        Outcome::Forget(why) => log::info!("mutter: not restoring the monitor modes: {why}"),
    }
    modes.save(None);
    outcome == Outcome::Restored
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::serde_json;

    fn spec(c: &str) -> MonitorSpec {
        (c.to_owned(), "v".to_owned(), "p".to_owned(), "s".to_owned())
    }

    fn mode(w: i32, h: i32, hz: f64, current: bool) -> Mode {
        let mut props = PropMap::new();
        if current {
            props.insert("is-current".to_owned(), Variant(Box::new(true)));
        }
        (
            format!("{w}x{h}@{hz}"),
            w,
            h,
            hz,
            1.0,
            vec![1.0, 1.25, 1.5, 2.0],
            props,
        )
    }

    fn two(transform: u32, scale: f64) -> State {
        let a = vec![
            mode(1920, 1080, 50.0, false),
            mode(1920, 1080, 60.0, false),
            mode(1680, 1050, 59.95, true),
            mode(800, 600, 60.0, false),
            mode(320, 240, 60.0, false),
        ];
        let b = vec![mode(1280, 1024, 60.0, true)];
        let width = if transform % 2 == 1 { 1050.0 } else { 1680.0 };
        let right = (width / scale).round() as i32;
        State {
            serial: 1,
            monitors: vec![
                (spec("A"), a, PropMap::new()),
                (spec("B"), b, PropMap::new()),
            ],
            logical: vec![
                (
                    0,
                    0,
                    scale,
                    transform,
                    true,
                    vec![spec("A")],
                    PropMap::new(),
                ),
                (right, 0, 1.0, 0, false, vec![spec("B")], PropMap::new()),
            ],
            scaled_layout: true,
            global_scale: false,
        }
    }

    #[test]
    fn menu() {
        assert_eq!(
            two(0, 1.0).resolutions("A"),
            vec![(1920, 1080), (1680, 1050), (800, 600)]
        );
        assert_eq!(two(1, 1.0).resolutions("A")[0], (1080, 1920));
        assert!(two(0, 1.0).resolutions("C").is_empty());
    }

    #[test]
    fn mode_change_moves_the_neighbour() {
        let l = two(0, 1.0).with_mode("A", 1920, 1080).unwrap();
        assert_eq!(
            l[0].monitors,
            vec![("A".to_owned(), "1920x1080@60".to_owned())]
        );
        assert_eq!((l[0].x, l[0].y, l[0].size), (0, 0, (1920, 1080)));
        assert_eq!((l[1].x, l[1].y), (1920, 0));
        // turned: the controller asks for what it sees
        let l = two(1, 1.0).with_mode("A", 1080, 1920).unwrap();
        assert_eq!((l[0].size, l[1].x), ((1080, 1920), 1080));
        assert!(two(0, 1.0).with_mode("A", 1234, 567).is_err());
        assert!(two(0, 1.0).with_mode("C", 1920, 1080).is_err());
    }

    #[test]
    fn scale_fits_the_mode() {
        let l = two(0, 1.25).with_mode("A", 1920, 1080).unwrap();
        assert_eq!((l[0].scale, l[1].x), (1.25, 1536));
        let l = two(0, 1.25).with_mode("A", 800, 600).unwrap();
        assert_eq!((l[0].scale, l[1].x), (1.0, 800));
    }

    #[test]
    fn row() {
        let l = in_a_row(&two(0, 1.0).with_mode("A", 800, 600).unwrap());
        assert_eq!((l[0].x, l[1].x, l[1].y), (0, 800, 0));
    }

    fn saved(s: &State, applied: &str) -> SavedLayout {
        let applied = vec![
            ("A".to_owned(), applied.to_owned()),
            ("B".to_owned(), "1280x1024@60".to_owned()),
        ];
        next_saved(None, s, applied).unwrap()
    }

    /// `two` with another current mode on A.
    fn showing(id: &str) -> State {
        let mut s = two(0, 1.0);
        for m in s.monitors[0].1.iter_mut() {
            m.6 = mode(m.1, m.2, m.3, m.0 == id).6;
        }
        s
    }

    #[test]
    fn qrd_only_our_own_modes_are_taken_back() {
        let ours = saved(&two(0, 1.0), "1920x1080@60");
        assert_eq!(showing("1920x1080@60").judge(&ours), Verdict::Restore);
        assert!(matches!(two(0, 1.0).judge(&ours), Verdict::Forget(_)));
        let other = showing("800x600@60").judge(&ours);
        assert!(matches!(other, Verdict::Forget(_)));
        // unplugged, or another monitor on the same connector
        let mut s = showing("1920x1080@60");
        s.monitors.remove(1);
        assert_eq!(s.judge(&ours), Verdict::Wait);
        let mut s = showing("1920x1080@60");
        s.monitors[1].0 .3 = "other".to_owned();
        assert_eq!(s.judge(&ours), Verdict::Wait);
        // the former mode is not offered any more
        let mut s = showing("1920x1080@60");
        s.monitors[0].1.retain(|m| m.0 != "1680x1050@59.95");
        assert!(matches!(s.judge(&ours), Verdict::Forget(_)));
    }

    /// Killed after a change, then either changed again or not: the first layout counts.
    #[test]
    fn qrd_the_next_process_keeps_the_original() {
        let left = saved(&two(0, 1.0), "1920x1080@60");
        let json = serde_json::to_string(&left).unwrap();
        let left: SavedLayout = serde_json::from_str(&json).unwrap();
        assert!(left.is_sane());
        // not changed again
        let now = showing("1920x1080@60");
        assert_eq!(now.judge(&left), Verdict::Restore);
        assert_eq!(left.original, two(0, 1.0).layout().unwrap());
        // changed again
        let applied = vec![("A".to_owned(), "800x600@60".to_owned())];
        let next = next_saved(Some(&left), &now, applied).unwrap();
        assert_eq!(next.original, left.original);
        assert_eq!(showing("800x600@60").judge(&next), Verdict::Restore);
        // killed before that change was made
        assert_eq!(now.judge(&next), Verdict::Restore);
    }

    fn set(id: &str) -> Vec<(String, String)> {
        vec![
            ("A".to_owned(), id.to_owned()),
            ("B".to_owned(), "1280x1024@60".to_owned()),
        ]
    }

    /// Unplugged in a session: the next change starts anew instead of waiting for ever.
    #[test]
    fn qrd_other_monitors_start_anew() {
        let old = saved(&two(0, 1.0), "1920x1080@60");
        let mut one = showing("1920x1080@60");
        one.monitors.remove(1);
        one.logical.remove(1);
        assert_eq!(one.judge(&old), Verdict::Wait);
        let applied = vec![("A".to_owned(), "800x600@60".to_owned())];
        let next = next_saved(Some(&old), &one, applied).unwrap();
        assert_eq!(next.original, one.layout().unwrap());
        assert_eq!(next.monitors, vec![spec("A")]);
        let mut changed = showing("800x600@60");
        changed.monitors.remove(1);
        changed.logical.remove(1);
        assert_eq!(changed.judge(&next), Verdict::Restore);
        // plugged in again: as many as before, but another one
        let mut other = showing("1920x1080@60");
        other.monitors[1].0 .3 = "other".to_owned();
        other.logical[1].5[0].3 = "other".to_owned();
        let next = next_saved(Some(&old), &other, set("800x600@60")).unwrap();
        assert_eq!(next.original, other.layout().unwrap());
    }

    /// Plugged in after the change, and Mutter kept our mode: the old layout would turn it off.
    #[test]
    fn qrd_an_added_monitor_is_not_turned_off() {
        let only_a = |id: &str| {
            let mut s = showing(id);
            s.monitors.remove(1);
            s.logical.remove(1);
            s
        };
        let applied = vec![("A".to_owned(), "1920x1080@60".to_owned())];
        let ours = next_saved(None, &only_a("1680x1050@59.95"), applied).unwrap();
        for ours in [
            ours.clone(),
            confirmed(ours.clone(), &only_a("1920x1080@60")),
        ] {
            assert_eq!(only_a("1920x1080@60").judge(&ours), Verdict::Restore);
            let both = showing("1920x1080@60");
            assert!(matches!(both.judge(&ours), Verdict::Forget(_)));
            // connected but not in use: nothing to turn off
            let mut unused = showing("1920x1080@60");
            unused.logical.remove(1);
            assert_eq!(unused.judge(&ours), Verdict::Restore);
            let mut with_virtual = showing("1920x1080@60");
            with_virtual.monitors[1].0 = spec("Meta-0");
            with_virtual.logical[1].5 = vec![spec("Meta-0")];
            assert_eq!(with_virtual.judge(&ours), Verdict::Restore);
        }
    }

    /// 1680 -> 1920 by the controller, 800 by the user, 1920 by the controller: back to 800.
    #[test]
    fn qrd_the_users_mode_is_the_new_original() {
        let first = saved(&two(0, 1.0), "1920x1080@60");
        let users = showing("800x600@60");
        let next = next_saved(Some(&first), &users, set("1920x1080@60")).unwrap();
        assert_eq!(next.original, users.layout().unwrap());
        assert_eq!(next.before, None);
        assert_eq!(showing("1920x1080@60").judge(&next), Verdict::Restore);
        assert!(matches!(users.judge(&next), Verdict::Forget(_)));
    }

    /// Once 800 is there, 1920 is nobody's but the user's.
    #[test]
    fn qrd_a_confirmed_change_is_the_only_one() {
        let first = confirmed(
            saved(&two(0, 1.0), "1920x1080@60"),
            &showing("1920x1080@60"),
        );
        let next = next_saved(Some(&first), &showing("1920x1080@60"), set("800x600@60")).unwrap();
        assert_eq!(next.original, first.original);
        assert_eq!(showing("1920x1080@60").judge(&next), Verdict::Restore);
        let next = confirmed(next, &showing("800x600@60"));
        assert_eq!(showing("800x600@60").judge(&next), Verdict::Restore);
        let users = showing("1920x1080@60").judge(&next);
        assert!(matches!(users, Verdict::Forget(_)));
    }

    /// A change that never took effect does not hide the one before it.
    #[test]
    fn qrd_two_failed_changes() {
        let now = showing("1920x1080@60");
        let first = saved(&two(0, 1.0), "1920x1080@60");
        let second = next_saved(Some(&first), &now, set("800x600@60")).unwrap();
        let third = next_saved(Some(&second), &now, set("1920x1080@50")).unwrap();
        assert_eq!(third.original, first.original);
        assert_eq!(now.judge(&third), Verdict::Restore);
    }

    #[test]
    fn qrd_scale_position_and_primary_are_the_users() {
        let now = || showing("1920x1080@60");
        let ours = confirmed(saved(&two(0, 1.0), "1920x1080@60"), &now());
        assert_eq!(now().judge(&ours), Verdict::Restore);
        let json = serde_json::to_string(&ours).unwrap();
        assert!(serde_json::from_str::<SavedLayout>(&json)
            .unwrap()
            .is_sane());
        let left_alone = |change: fn(&mut State)| {
            let mut s = now();
            change(&mut s);
            assert!(matches!(s.judge(&ours), Verdict::Forget(_)));
            // and it is what a later change goes back to
            let next = next_saved(Some(&ours), &s, set("800x600@60")).unwrap();
            assert_eq!(next.original, s.layout().unwrap());
        };
        left_alone(|s| s.logical[0].2 = 1.25);
        left_alone(|s| s.logical[1].1 = 500);
        left_alone(|s| {
            s.logical[0].4 = false;
            s.logical[1].4 = true;
        });
        // another order, a rounded scale and a virtual monitor are no change
        let mut s = now();
        s.logical.swap(0, 1);
        s.logical[0].2 += 1e-9;
        s.monitors.push((
            spec("Meta-0"),
            vec![mode(1024, 768, 60.0, true)],
            PropMap::new(),
        ));
        s.logical
            .push((9000, 0, 1.0, 0, false, vec![spec("Meta-0")], PropMap::new()));
        assert_eq!(s.judge(&ours), Verdict::Restore);
    }

    #[test]
    fn qrd_restore_retries_only_what_may_pass() {
        let ours = saved(&two(0, 1.0), "1920x1080@60");
        let run = |answers: Vec<Result<(), Failure>>| {
            let (mut reads, mut answers) = (0, answers.into_iter());
            let r = try_restore(
                &ours,
                || {
                    reads += 1;
                    Ok(showing("1920x1080@60"))
                },
                |_, layout| {
                    assert_eq!(layout, ours.original);
                    answers.next().unwrap()
                },
            );
            (r, reads)
        };
        let gone = Failure::Unreachable("gone".to_owned());
        assert_eq!(run(vec![Ok(())]), (Outcome::Restored, 1));
        assert_eq!(
            run(vec![Err(Failure::Stale), Ok(())]),
            (Outcome::Restored, 2)
        );
        let r = run(vec![Err(Failure::Stale), Err(Failure::Stale)]);
        assert!(matches!(r, (Outcome::Unreachable(_), 2)));
        assert!(matches!(run(vec![Err(gone)]), (Outcome::Unreachable(_), 1)));
        let r = run(vec![Err(Failure::Refused("no".to_owned()))]);
        assert!(matches!(r, (Outcome::Forget(_), 1)));
        let r = try_restore(&ours, || bail!("no state"), |_, _| Ok(()));
        assert!(matches!(r, Outcome::Unreachable(_)));
        // the state read again is judged again
        let mut states = vec![showing("800x600@60"), showing("1920x1080@60")];
        let r = try_restore(
            &ours,
            || Ok(states.pop().unwrap()),
            |_, _| Err(Failure::Stale),
        );
        assert!(matches!(r, Outcome::Forget(_)));
    }

    #[test]
    fn qrd_what_mutter_answers() {
        let f = |name: &str, message| {
            failure(
                Some(&format!("org.freedesktop.DBus.Error.{name}")),
                Some(message),
            )
        };
        let stale = "The requested configuration is based on stale information";
        assert_eq!(f("AccessDenied", stale), Failure::Stale);
        assert!(matches!(
            f(
                "AccessDenied",
                "Monitor configuration via D-Bus is disabled"
            ),
            Failure::Refused(_)
        ));
        assert!(matches!(
            f("InvalidArgs", "Logical monitors not adjacent"),
            Failure::Refused(_)
        ));
        for name in ["NoReply", "ServiceUnknown", "Disconnected"] {
            assert!(matches!(f(name, ""), Failure::Unreachable(_)), "{}", name);
        }
        assert!(matches!(failure(None, None), Failure::Refused(_)));
    }

    #[test]
    fn qrd_damaged_layouts_are_refused() {
        let good = saved(&two(0, 1.0), "1920x1080@60");
        let bad = |f: fn(&mut SavedLayout)| {
            let mut s = good.clone();
            f(&mut s);
            assert!(!s.is_sane(), "{:?}", s);
        };
        bad(|s| s.original.clear());
        bad(|s| s.monitors.clear());
        bad(|s| s.applied.clear());
        bad(|s| s.before = Some(vec![]));
        bad(|s| s.shown = Some(vec![]));
        bad(|s| s.original[0].scale = f64::NAN);
        bad(|s| s.original[0].scale = 0.0);
        bad(|s| s.original[0].transform = 8);
        bad(|s| s.original[0].size = (0, 1080));
        bad(|s| s.original[0].monitors.clear());
        bad(|s| s.original[0].monitors[0].0 = "C".to_owned());
        bad(|s| s.original = vec![s.original[0].clone(); MAX_MONITORS + 1]);
    }

    #[test]
    fn qrd_sizes_for_the_controller() {
        let s = saved(&two(0, 1.0), "1920x1080@60");
        assert_eq!(
            s.sizes(),
            vec![("A".to_owned(), (1680, 1050), (1920, 1080))]
        );
        let s = saved(&two(1, 1.0), "1920x1080@60");
        assert_eq!(
            s.sizes(),
            vec![("A".to_owned(), (1050, 1680), (1080, 1920))]
        );
    }

    /// On a running GNOME whose monitor has several modes: cargo test … -- --ignored live_modes
    #[test]
    #[ignore]
    fn live_modes() {
        let conn = SyncConnection::new_session().unwrap();
        let s = state(&conn).unwrap();
        let before = s.layout().unwrap();
        let connector = before[0].monitors[0].0.clone();
        let sizes = resolutions(&connector);
        println!("{connector}: {before:?}\nmenu {sizes:?}");
        for (w, h) in sizes.iter().take(3) {
            set_pending(&connector, *w, *h);
            apply_pending();
            let now = state(&conn).unwrap().layout().unwrap();
            println!("asked {w}x{h}, is {:?} {:?}", now[0].size, now[0].monitors);
            assert_eq!(
                now[0].monitors[0].1.split('@').next(),
                Some(&*format!("{w}x{h}"))
            );
            // a new session records the monitor at this size
            let (conn, streams, session) = super::super::mutter::request_session().unwrap();
            let names: Vec<_> = streams
                .iter()
                .map(|s| super::super::mutter::stream_connector(s.path as u32))
                .collect();
            println!("streams {names:?} {streams:?}");
            assert_eq!(names[0].as_deref(), Some(connector.as_str()));
            assert_eq!(streams[0].get_size(), (*w, *h));
            super::super::mutter::stop_session(&conn, &session);
        }
        assert!(restore());
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(state(&conn).unwrap().layout().unwrap(), before);
        println!("restored");
    }
}
