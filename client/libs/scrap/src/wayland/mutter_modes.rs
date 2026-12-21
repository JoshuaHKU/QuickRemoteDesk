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
#[derive(Debug, Clone, PartialEq)]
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

#[derive(Default)]
struct Modes {
    /// What the controller asked for, until the video service has ended the session.
    pending: Option<(String, i32, i32)>,
    /// The layout from before the first change.
    original: Option<Vec<Place>>,
    /// The (connector, mode id) set last.
    applied: Vec<(String, String)>,
}

lazy_static::lazy_static! {
    static ref MODES: Mutex<Modes> = Mutex::new(Modes::default());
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
    fn apply(&self, conn: &SyncConnection, layout: &[Place]) -> ResultType<()> {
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
        )?;
        Ok(())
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

/// Sets the mode and, on the first change, keeps the layout from before it.
///
/// 第一次修改时保存修改前的布局，供 `restore` 恢复。
fn change(modes: &mut Modes, connector: &str, w: i32, h: i32) -> ResultType<()> {
    let conn = SyncConnection::new_session()?;
    let before = state(&conn)?;
    let original = before.layout();
    let layout = before.with_mode(connector, w, h)?;
    if let Err(e) = before.apply(&conn, &layout) {
        if layout.len() < 2 {
            return Err(e);
        }
        log::warn!("mutter: layout refused ({e}); putting the monitors side by side");
        state(&conn)?.apply(&conn, &in_a_row(&layout))?;
    }
    if modes.original.is_none() {
        modes.original = original;
    }
    modes.applied = layout.into_iter().flat_map(|p| p.monitors).collect();
    let start = Instant::now();
    while !state(&conn)?.shows(&modes.applied) {
        if start.elapsed() > SETTLE {
            bail!("accepted, but the monitor kept its mode");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Put back the layout from before the first change. True when something was changed.
///
/// 恢复第一次修改前的布局；期间有人在机器上改过就不动。真的改了才返回 true。
pub(super) fn restore() -> bool {
    let mut modes = MODES.lock().unwrap();
    modes.pending = None;
    let applied = std::mem::take(&mut modes.applied);
    let Some(original) = modes.original.take() else {
        return false;
    };
    super::mutter_cursor::release_monitors();
    let r = (|| -> ResultType<bool> {
        let conn = SyncConnection::new_session()?;
        let now = state(&conn)?;
        if !now.shows(&applied) {
            log::info!("mutter: the modes were changed at the machine; not restoring them");
            return Ok(false);
        }
        now.apply(&conn, &original)?;
        Ok(true)
    })();
    clear_wayland_displays_cache();
    match r {
        Ok(done) => {
            if done {
                log::info!("mutter: monitor modes restored");
            }
            done
        }
        Err(e) => {
            log::error!("mutter: restoring the monitor modes failed: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
