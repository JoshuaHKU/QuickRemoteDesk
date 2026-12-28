//! QRDesk (doc 36 §4; L0 appendix A.1, A.9, A.11, A.12 items 1 and 3): screen capture and
//! input on GNOME through Mutter's own D-Bus interfaces, `org.gnome.Mutter.ScreenCast` and
//! `org.gnome.Mutter.RemoteDesktop`, instead of the xdg-desktop-portal.
//!
//! Mutter grants these to any client of the session bus of the user running it, so there is no
//! share dialog, no restore token and no root-owned uinput device; and when the session has no
//! monitor at all (GNOME Remote Login's headless session once its RDP client has gone, a
//! machine with no screen attached) the session records a temporary virtual monitor, which
//! Mutter removes again when the session ends (this process drops its D-Bus connection or
//! calls Stop).
//!
//! The session is built to look like a portal session to the rest of the code: a session bus
//! connection, the RemoteDesktop session path and one `PwStreamInfo` per stream. Capture then
//! goes through the same `PipeWireRecorder`, which connects to the session's default PipeWire
//! remote instead of a portal fd (`PwStreamInfo::mutter`), and input goes through
//! `super::remote_desktop`, which sends a call to Mutter or to the portal by the session path.
//!
//! The portal stays as the fallback: when Mutter's interfaces are not on the bus (another
//! desktop, or a future GNOME that closes them), or when `QRD_WAYLAND_PORTAL=1` is set.
//!
//! GNOME 上直接用 Mutter 自己的 D-Bus 接口采集和输入，不经过 xdg-desktop-portal：同一用户的
//! 会话总线上的程序都可以用，没有共享确认框。桌面一个显示器都没有时，录制一个临时的虚拟
//! 显示器，会话结束就由 Mutter 删除。
//!
//! 这样建出来的会话做成与 portal 会话相同的样子，其余代码不必区分。Mutter 的接口不在总线上，
//! 或设了 `QRD_WAYLAND_PORTAL=1` 时，仍走 portal。

use super::pipewire::{MutterTarget, PwStreamInfo};
use dbus::{
    arg::{AppendAll, PropMap, RefArg, Variant},
    blocking::{stdintf::org_freedesktop_dbus::Properties, SyncConnection},
    message::MatchRule,
    Path,
};
use hbb_common::{bail, log, serde_json, ResultType};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub(super) const SC: &str = "org.gnome.Mutter.ScreenCast";
const RD: &str = "org.gnome.Mutter.RemoteDesktop";
pub(super) const DC: &str = "org.gnome.Mutter.DisplayConfig";
pub(super) const TIMEOUT: Duration = Duration::from_secs(5);
/// Object paths of Mutter's RemoteDesktop sessions start with this; portal sessions do not.
const SESSION_PREFIX: &str = "/org/gnome/Mutter/RemoteDesktop/Session";
/// Mutter's `cursor-mode`: 0 hidden, 1 embedded, 2 metadata. Hidden, as the portal path asks
/// for in server mode: the controlling side draws its own cursor. Its shape is read from a
/// stream of its own, see `super::mutter_cursor`.
const CURSOR_MODE_HIDDEN: u32 = 0;
/// Default mode of the temporary virtual monitor, when the controller did not say its size.
/// Mutter sizes a virtual monitor after what its consumer negotiates, so the size is what the
/// recorder asks for in its caps.
pub const VIRTUAL_SIZE: (usize, usize) = (1920, 1080);
/// Limits of a virtual monitor, in pixels (as the macOS virtual displays).
const VIRTUAL_MIN: (f64, f64) = (1280.0, 720.0);
const VIRTUAL_CAP: (f64, f64) = (6144.0, 3840.0);
/// How long to trust a negative `is_available` before asking the bus again.
const RECHECK_UNAVAILABLE: Duration = Duration::from_secs(10);

lazy_static::lazy_static! {
    static ref AVAILABLE: Mutex<Option<(bool, Instant)>> = Mutex::new(None);
    /// PipeWire node id -> Mutter stream object path, for NotifyPointerMotionAbsolute, which
    /// takes the stream's path where the portal takes the node id.
    static ref STREAM_PATHS: Mutex<HashMap<u32, String>> = Mutex::new(HashMap::new());
    /// PipeWire node id -> connector of the monitor it shows (not for our virtual monitor).
    static ref STREAM_CONNECTORS: Mutex<HashMap<u32, String>> = Mutex::new(HashMap::new());
    /// PipeWire node id -> scale of its monitor. Mutter takes absolute pointer positions in
    /// the monitor's logical space, while the controller sends stream pixels (measured on
    /// 26.04: scale 1.5, (100, 100) put the cursor at stream pixel (150, 150)).
    static ref STREAM_SCALES: Mutex<HashMap<u32, f64>> = Mutex::new(HashMap::new());
    /// Pixel size and scale for the next virtual monitor (the controller's main display, or
    /// the size from its resolution menu).
    static ref VIRTUAL_TARGET: Mutex<Option<((usize, usize), f64)>> = Mutex::new(None);
    /// The controller's own scale, kept apart so that resizes derive from it, not from each
    /// other (a 1920x1080 choice must not leave a later 4K one at scale 1).
    static ref CONTROLLER_SCALE: Mutex<f64> = Mutex::new(1.0);
}

/// The virtual monitor for a controller whose main display is `w` x `h` points at `scale`
/// (`ClientDisplayInfo`): its pixel size, landscape, even, within the limits, and the scale
/// to give it. None when the controller sent no size.
///
/// 根据控制端主显示器的大小算出虚拟显示器的像素尺寸和缩放；数值来自对方，限制在允许范围内。
pub fn virtual_target_from(w: i32, h: i32, scale: f64) -> Option<((usize, usize), f64)> {
    if w <= 0 || h <= 0 {
        return None;
    }
    let scale = if scale.is_finite() && scale >= 1.0 {
        scale.min(4.0)
    } else {
        1.0
    };
    let (mut pw, mut ph) = (w as f64 * scale, h as f64 * scale);
    if ph > pw {
        std::mem::swap(&mut pw, &mut ph); // a phone held upright: landscape
    }
    let up = (VIRTUAL_MIN.0 / pw).max(VIRTUAL_MIN.1 / ph);
    if up > 1.0 {
        pw *= up;
        ph *= up;
    }
    let down = (VIRTUAL_CAP.0 / pw).min(VIRTUAL_CAP.1 / ph);
    if down < 1.0 {
        pw *= down;
        ph *= down;
    }
    let px = ((pw.round() as usize) & !1, (ph.round() as usize) & !1);
    Some((px, scale))
}

/// Whether the current session records a virtual monitor of ours.
static VIRTUAL_ACTIVE: AtomicBool = AtomicBool::new(false);
/// A resize of the virtual monitor is waiting for the video service to restart capture.
static RESIZE_PENDING: AtomicBool = AtomicBool::new(false);

/// The controller asked for `w` x `h` (its resolution menu). With a virtual monitor of ours
/// this is done by recreating the session at that size: Mutter sizes a virtual monitor once,
/// from its consumer. Returns false when there is no such monitor (the caller goes on with
/// the normal resolution change). The scale keeps the controller's, but not so far that the
/// desktop gets narrower than 1920 logical pixels (a 1920x1080 choice gets scale 1).
///
/// 虚拟显示器的大小只在创建时确定一次，所以换尺寸要重建会话。返回 false 表示没有我们的虚拟
/// 显示器，调用方按普通的分辨率切换处理。
pub fn request_virtual_resize(w: usize, h: usize) -> bool {
    if !VIRTUAL_ACTIVE.load(Ordering::SeqCst) {
        return false;
    }
    if w < 640 || h < 480 || w as f64 > VIRTUAL_CAP.0 || h as f64 > VIRTUAL_CAP.1 {
        log::warn!("mutter: virtual monitor size {w}x{h} refused");
        return true;
    }
    let want = *CONTROLLER_SCALE.lock().unwrap();
    let scale = want.min(w as f64 / 1920.0).max(1.0);
    let px = (w & !1, h & !1);
    log::info!(
        "mutter: virtual monitor target {}x{} scale {} (resize)",
        px.0,
        px.1,
        scale
    );
    *VIRTUAL_TARGET.lock().unwrap() = Some((px, scale));
    request_restart();
    true
}

lazy_static::lazy_static! {
    /// Pixel size of the virtual monitor of the current session, and the controller's own
    /// display in pixels (the top of the resolution menu).
    static ref CURRENT_PX: Mutex<Option<(usize, usize)>> = Mutex::new(None);
    static ref CONTROLLER_PX: Mutex<Option<(usize, usize)>> = Mutex::new(None);
}

/// Whether the current session shows a virtual monitor of ours (the display is "virtual"
/// for the controller: its resolution menu offers any size).
pub fn is_virtual_active() -> bool {
    VIRTUAL_ACTIVE.load(Ordering::SeqCst)
}

/// Sizes for the controller's resolution menu while our virtual monitor is shown: common
/// 16:9 / 16:10 modes up to the controller's own display, that display, and the current size.
pub fn virtual_resolutions() -> Vec<(usize, usize)> {
    const COMMON: [(usize, usize); 12] = [
        (3840, 2160),
        (3200, 1800),
        (2880, 1800),
        (2560, 1600),
        (2560, 1440),
        (1920, 1200),
        (1920, 1080),
        (1680, 1050),
        (1600, 900),
        (1440, 900),
        (1366, 768),
        (1280, 720),
    ];
    let top = (*CONTROLLER_PX.lock().unwrap()).unwrap_or((3840, 2160));
    let mut v: Vec<(usize, usize)> = COMMON
        .iter()
        .copied()
        .filter(|(w, h)| *w <= top.0 && *h <= top.1)
        .collect();
    let current = *CURRENT_PX.lock().unwrap();
    for extra in vec![Some(top), current].into_iter().flatten() {
        if !v.contains(&extra) {
            v.push(extra);
        }
    }
    v.sort_by(|a, b| (b.0 * b.1).cmp(&(a.0 * a.1)).then(b.0.cmp(&a.0)));
    v
}

/// A new connection logs in while a session (with a virtual monitor of another size) is
/// still up, e.g. the same controller reconnecting before the last connection was gone:
/// resize it to this controller's target, as a fresh session would have been.
pub fn follow_target() {
    if !is_virtual_active() {
        return;
    }
    let (px, _) = virtual_target();
    if *CURRENT_PX.lock().unwrap() != Some(px) {
        log::info!(
            "mutter: session reused; virtual monitor follows the controller to {}x{}",
            px.0,
            px.1
        );
        request_restart();
    }
}

/// Counts the requested restarts: every display's video service has to restart, not only the
/// one that ends the session.
static RESTARTS: AtomicU64 = AtomicU64::new(0);

lazy_static::lazy_static! {
    /// Displays whose capture restarted for a resize and has to tell the clients the new size.
    static ref RESIZE_ANNOUNCE: Mutex<HashSet<usize>> = Mutex::new(HashSet::new());
}

/// Makes every capture start again; the pending size is applied once the old ones are gone.
///
/// 让所有采集重新开始；等旧的都结束后才应用新尺寸。
fn request_restart() {
    RESIZE_PENDING.store(true, Ordering::SeqCst);
    RESTARTS.fetch_add(1, Ordering::SeqCst);
}

/// For the video service, when it starts: to be given to `restart_requested`.
pub fn restarts() -> u64 {
    RESTARTS.load(Ordering::SeqCst)
}

/// For the video service of `display`: a resize was requested after `seen`, or is waiting.
pub fn restart_requested(display: usize, seen: u64) -> bool {
    let v = RESIZE_PENDING.load(Ordering::SeqCst) || restarts() != seen;
    if v {
        RESIZE_ANNOUNCE.lock().unwrap().insert(display);
    }
    v
}

/// True for one caller per resize: it ends the session and calls `apply_pending_mode`.
///
/// 每次改尺寸只有一个调用方得到 true，由它结束会话并调用 `apply_pending_mode`。
pub fn take_resize_request() -> bool {
    RESIZE_PENDING.swap(false, Ordering::SeqCst)
}

/// For the video service, once capture is up again after a resize: send the clients the
/// display's new size (SwitchDisplay). Without it a client keeps mapping the pointer onto
/// the old size while showing the new frames.
pub fn take_resize_announce(display: usize) -> bool {
    RESIZE_ANNOUNCE.lock().unwrap().remove(&display)
}

/// The next captures of `displays` displays belong to another session than the clients know, whose
/// sizes may differ: tell them (`take_resize_announce`).
pub fn announce_sizes(displays: usize) {
    RESIZE_ANNOUNCE.lock().unwrap().extend(0..displays);
}

/// End a Mutter RemoteDesktop session now (its ScreenCast session and virtual monitor go with
/// it). Other holders of the connection (input) would otherwise keep it alive.
///
/// 立即结束会话，虚拟显示器随之消失。只丢掉自己的引用不够：输入那边还拿着同一个连接。
pub fn stop_session(conn: &SyncConnection, session: &Path) {
    if !is_mutter_session(session) {
        return;
    }
    if VIRTUAL_ACTIVE.swap(false, Ordering::SeqCst) {
        super::mutter_cursor::release_monitors();
    }
    if let Err(e) = call(conn, session, "Stop", ()) {
        log::debug!("mutter: Stop {session}: {e}");
    }
}

/// Set the size of the virtual monitor the next session creates (if it needs one).
pub fn set_virtual_target(px: (usize, usize), scale: f64) {
    log::info!(
        "mutter: virtual monitor target {}x{} scale {}",
        px.0,
        px.1,
        scale
    );
    *CONTROLLER_SCALE.lock().unwrap() = scale;
    *CONTROLLER_PX.lock().unwrap() = Some(px);
    *VIRTUAL_TARGET.lock().unwrap() = Some((px, scale));
}

/// Size in pixels and scale the temporary virtual monitor is to get.
fn virtual_target() -> ((usize, usize), f64) {
    VIRTUAL_TARGET
        .lock()
        .unwrap()
        .unwrap_or((VIRTUAL_SIZE, 1.0))
}

/// Of the scales Mutter offers for a mode, the one nearest `want`; on a tie the larger one
/// (text too big beats text too small).
pub(super) fn pick_scale(supported: &[f64], want: f64) -> Option<f64> {
    supported
        .iter()
        .copied()
        .fold(None, |best: Option<f64>, s| match best {
            None => Some(s),
            Some(b) => {
                let (db, ds) = ((b - want).abs(), (s - want).abs());
                if ds < db - 1e-6 || ((ds - db).abs() <= 1e-6 && s > b) {
                    Some(s)
                } else {
                    Some(b)
                }
            }
        })
}

/// Once the virtual monitor of `px` exists (it appears when the recorder negotiates), give it
/// `scale`, if it is the only monitor of the desktop: a temporary ApplyMonitorsConfig, which
/// lasts as long as the monitor. Then read back the scale it really has for the pointer: a
/// new virtual monitor is `Meta-0` again and Mutter may hand it the scale the previous one was
/// given, so even a wanted scale of 1 is set and checked. Runs on its own thread.
///
/// 虚拟显示器出现后设置缩放，再读回实际值供指针换算；新建的虚拟显示器可能沿用上一个的缩放，
/// 所以要的是 1 也照样设置并核对。在单独的线程上运行。
fn apply_virtual_scale(node: u32, px: (usize, usize), scale: f64) {
    let r = std::thread::Builder::new()
        .name("qrd-mutter-scale".into())
        .spawn(move || {
            let Ok(conn) = SyncConnection::new_session() else {
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                match try_apply_scale(&conn, px, scale) {
                    Ok(true) => {
                        // ApplyMonitorsConfig takes effect asynchronously; read after a moment.
                        std::thread::sleep(Duration::from_millis(300));
                        if let Some(applied) = current_scale(&conn, px) {
                            log::info!("mutter: virtual monitor scale is {applied} (node {node})");
                            STREAM_SCALES.lock().unwrap().insert(node, applied);
                        }
                        return;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        log::warn!("mutter: setting the virtual monitor scale failed: {e}");
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            log::warn!(
                "mutter: virtual monitor {}x{} did not appear; scale not set",
                px.0,
                px.1
            );
        });
    if let Err(e) = r {
        log::warn!("mutter: cannot start the scale thread: {e}");
    }
}

/// Scale of the logical monitor showing the current mode of size `px`.
fn current_scale(conn: &SyncConnection, px: (usize, usize)) -> Option<f64> {
    let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
    let (_s, monitors, logical, _p): (u32, Vec<Monitor>, Vec<LogicalMonitor>, PropMap) =
        dc.method_call(DC, "GetCurrentState", ()).ok()?;
    let connector = monitors.iter().find_map(|(spec, modes, _)| {
        modes
            .iter()
            .any(|m| m.1 as usize == px.0 && m.2 as usize == px.1 && mode_is_current(m))
            .then(|| spec.0.clone())
    })?;
    logical
        .iter()
        .find(|l| l.5.iter().any(|s| s.0 == connector))
        .map(|l| l.2)
}

/// The flag is a D-Bus boolean, which the dbus crate hands out as a number.
pub(super) fn mode_is_current(m: &Mode) -> bool {
    m.6.get("is-current")
        .and_then(|v| v.0.as_u64().or_else(|| v.0.as_i64().map(|x| x as u64)))
        .map_or(false, |x| x != 0)
}

/// Ok(true) when done (or nothing to do), Ok(false) when the monitor is not there yet.
fn try_apply_scale(conn: &SyncConnection, px: (usize, usize), want: f64) -> ResultType<bool> {
    let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
    let (serial, monitors, logical, _props): (u32, Vec<Monitor>, Vec<LogicalMonitor>, PropMap) =
        dc.method_call(DC, "GetCurrentState", ())?;
    let Some((connector, mode_id, scales)) = monitors.iter().find_map(|(spec, modes, _)| {
        modes
            .iter()
            .find(|m| mode_is_current(m) && m.1 as usize == px.0 && m.2 as usize == px.1)
            .map(|m| (spec.0.clone(), m.0.clone(), m.5.clone()))
    }) else {
        return Ok(false);
    };
    if logical.len() != 1 || logical[0].5.first().map(|s| &s.0) != Some(&connector) {
        log::info!("mutter: not the only monitor; leaving the virtual monitor's scale alone");
        return Ok(true);
    }
    let Some(scale) = pick_scale(&scales, want) else {
        return Ok(true);
    };
    if (scale - logical[0].2).abs() < 1e-6 {
        return Ok(true);
    }
    let l = &logical[0];
    let config = vec![(
        l.0,
        l.1,
        scale,
        l.3,
        true,
        vec![(connector.clone(), mode_id, PropMap::new())],
    )];
    // method 1: temporary (not written to monitors.xml)
    dc.method_call::<(), _, _, _>(
        DC,
        "ApplyMonitorsConfig",
        (serial, 1u32, config, PropMap::new()),
    )?;
    log::info!(
        "mutter: virtual monitor {} {}x{} scale {} (controller {}, offered {:?})",
        connector,
        px.0,
        px.1,
        scale,
        want,
        scales
    );
    Ok(true)
}

/// Whether captures and input should go to Mutter directly: both interfaces have an owner on
/// the session bus of this process. A positive answer is kept for the process; a negative one
/// is asked again after a while (gnome-shell may come up after the server).
///
/// 是否直接用 Mutter。肯定的结论保留到进程结束；否定的过一会儿再问，桌面可能比服务启动得晚。
pub fn is_available() -> bool {
    let mut lock = AVAILABLE.lock().unwrap();
    match *lock {
        Some((true, _)) => return true,
        Some((false, t)) if t.elapsed() < RECHECK_UNAVAILABLE => return false,
        _ => {}
    }
    let v = probe();
    if lock.map(|(old, _)| old) != Some(v) {
        log::info!(
            "mutter: ScreenCast/RemoteDesktop {}",
            if v {
                "available, capturing and injecting input through Mutter"
            } else {
                "not available, using the portal"
            }
        );
    }
    *lock = Some((v, Instant::now()));
    v
}

/// Both Mutter services are on the bus. `QRD_WAYLAND_PORTAL=1` forces the portal path.
fn probe() -> bool {
    if std::env::var("QRD_WAYLAND_PORTAL").map_or(false, |v| v == "1") {
        return false;
    }
    let Ok(conn) = SyncConnection::new_session() else {
        return false;
    };
    let bus = conn.with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", TIMEOUT);
    [SC, RD].iter().all(|name| {
        bus.method_call::<(bool,), _, _, _>("org.freedesktop.DBus", "NameHasOwner", (*name,))
            .map_or(false, |(owned,)| owned)
    })
}

#[inline]
pub fn is_mutter_session(session: &Path) -> bool {
    session.starts_with(SESSION_PREFIX)
}

pub(super) type MonitorSpec = (String, String, String, String);
pub(super) type LogicalMonitor = (i32, i32, f64, u32, bool, Vec<MonitorSpec>, PropMap);
pub(super) type Mode = (String, i32, i32, f64, f64, Vec<f64>, PropMap);
pub(super) type Monitor = (MonitorSpec, Vec<Mode>, PropMap);

/// Connectors of the monitors that are part of the desktop (in a logical monitor), with the
/// scale of their logical monitor, from DisplayConfig.GetCurrentState.
pub(super) fn active_connectors(conn: &SyncConnection) -> ResultType<Vec<(String, f64)>> {
    let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
    let (_serial, _monitors, logical, _props): (u32, Vec<Monitor>, Vec<LogicalMonitor>, PropMap) =
        dc.method_call(DC, "GetCurrentState", ())?;
    Ok(primary_first(logical)
        .into_iter()
        .flat_map(|l| {
            let scale = l.2;
            l.5.into_iter().map(move |spec| (spec.0, scale))
        })
        .collect())
}

/// The session opens on the first stream, so the primary monitor (`l.4`) comes first.
fn primary_first(mut logical: Vec<LogicalMonitor>) -> Vec<LogicalMonitor> {
    logical.sort_by_key(|l| !l.4); // stable
    logical
}

/// Position and size of the rectangle around all monitors, in the desktop's coordinates. None
/// without a monitor.
pub(super) fn desktop_area(conn: &SyncConnection) -> ResultType<Option<(i32, i32, i32, i32)>> {
    let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
    let (_serial, monitors, logical, props): (u32, Vec<Monitor>, Vec<LogicalMonitor>, PropMap) =
        dc.method_call(DC, "GetCurrentState", ())?;
    // 1 logical: the layout is in scaled pixels; 2 physical: in the modes' pixels.
    let scaled = props.get("layout-mode").and_then(|v| v.0.as_u64()) != Some(2);
    let areas = logical.iter().filter_map(|l| {
        let modes = &monitors.iter().find(|m| l.5.contains(&m.0))?.1;
        let mode = modes.iter().find(|m| {
            let current = m.6.get("is-current").and_then(|v| v.0.as_i64());
            current.unwrap_or(0) != 0
        })?;
        let (w, h) = area_size((mode.1, mode.2), if scaled { l.2 } else { 1.0 }, l.3)?;
        Some((l.0, l.1, w, h))
    });
    Ok(bounding(areas))
}

/// The rectangle around `areas` (x, y, width, height).
fn bounding(areas: impl Iterator<Item = (i32, i32, i32, i32)>) -> Option<(i32, i32, i32, i32)> {
    areas
        .map(|(x, y, w, h)| (x, y, x + w, y + h))
        .reduce(|a, b| (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3)))
        .map(|(x0, y0, x1, y1)| (x0, y0, x1 - x0, y1 - y0))
}

/// Size on the desktop of a monitor with mode `px`; odd transforms are turned by 90 degrees.
pub(super) fn area_size(px: (i32, i32), scale: f64, transform: u32) -> Option<(i32, i32)> {
    if px.0 <= 0 || px.1 <= 0 || !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    let (w, h) = if transform % 2 == 1 { (px.1, px.0) } else { px };
    let on_desktop = |v: i32| ((v as f64 / scale).round() as i32).max(1);
    Some((on_desktop(w), on_desktop(h)))
}

/// The PipeWire `object.serial` of node `id`. A stream connects to Mutter's node by serial
/// (`target.object`); current PipeWire no longer takes a node id there (L0 A.11).
fn object_serial(id: u32) -> Option<u64> {
    let out = std::process::Command::new("pw-dump")
        .arg(id.to_string())
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    v.as_array()?
        .iter()
        .find(|o| o["id"].as_u64() == Some(id as u64))?["info"]["props"]["object.serial"]
        .as_u64()
}

/// `object_serial`, for a node that was only just announced.
pub(super) fn wait_object_serial(id: u32) -> Option<u64> {
    for _ in 0..10 {
        if let Some(serial) = object_serial(id) {
            return Some(serial);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    object_serial(id)
}

/// An `(ii)` value of a stream's `parameters` (`position`, `size`).
fn pair(params: &PropMap, key: &str) -> Option<(i64, i64)> {
    let mut it = params.get(key)?.0.as_iter()?;
    // a{sv} value is a variant holding the (ii) struct
    let inner = it.next()?;
    let v: Vec<i64> = match inner.as_iter() {
        Some(fields) => fields.filter_map(|x| x.as_i64()).collect(),
        None => std::iter::once(inner)
            .chain(it)
            .filter_map(|x| x.as_i64())
            .collect(),
    };
    (v.len() == 2).then(|| (v[0], v[1]))
}

/// Create a Mutter RemoteDesktop session with a linked ScreenCast session that records every
/// monitor of the desktop, or a virtual monitor when there is none, and start it. Returns the
/// connection (the session lives as long as it does), the streams, and the RemoteDesktop
/// session path for input.
///
/// 建立并启动会话，录制所有显示器，没有显示器时录制一个虚拟的。会话与返回的连接同寿命。
pub fn request_session() -> ResultType<(SyncConnection, Vec<PwStreamInfo>, Path<'static>)> {
    let conn = SyncConnection::new_session()?;
    let rd = conn.with_proxy(RD, "/org/gnome/Mutter/RemoteDesktop", TIMEOUT);
    let (rd_session,): (Path<'static>,) = rd.method_call(RD, "CreateSession", ())?;
    let rds = conn.with_proxy(RD, rd_session.clone(), TIMEOUT);
    let session_id: String = rds.get(&format!("{RD}.Session"), "SessionId")?;

    let sc = conn.with_proxy(SC, "/org/gnome/Mutter/ScreenCast", TIMEOUT);
    let mut opts = PropMap::new();
    opts.insert(
        "remote-desktop-session-id".to_owned(),
        Variant(Box::new(session_id)),
    );
    let (sc_session,): (Path<'static>,) = sc.method_call(SC, "CreateSession", (opts,))?;
    let scs = conn.with_proxy(SC, sc_session.clone(), TIMEOUT);
    let sc_iface = format!("{SC}.Session");

    let connectors = active_connectors(&conn).unwrap_or_else(|e| {
        log::warn!("mutter: DisplayConfig.GetCurrentState failed: {e}");
        vec![]
    });
    // (stream path, connector or None for the virtual monitor, scale)
    let mut recorded: Vec<(Path<'static>, Option<String>, f64)> = vec![];
    for (connector, scale) in &connectors {
        let mut o = PropMap::new();
        o.insert(
            "cursor-mode".to_owned(),
            Variant(Box::new(CURSOR_MODE_HIDDEN)),
        );
        match scs.method_call::<(Path<'static>,), _, _, _>(
            sc_iface.as_str(),
            "RecordMonitor",
            (connector.as_str(), o),
        ) {
            Ok((p,)) => recorded.push((p, Some(connector.clone()), *scale)),
            Err(e) => log::warn!("mutter: RecordMonitor {connector} failed: {e}"),
        }
    }
    let (vpx, vscale) = virtual_target();
    VIRTUAL_ACTIVE.store(false, Ordering::SeqCst);
    if recorded.is_empty() {
        let mut o = PropMap::new();
        o.insert(
            "cursor-mode".to_owned(),
            Variant(Box::new(CURSOR_MODE_HIDDEN)),
        );
        // A platform monitor: the desktop treats it as a real one (panel, windows, primary).
        o.insert("is-platform".to_owned(), Variant(Box::new(true)));
        let (p,): (Path<'static>,) = scs.method_call(sc_iface.as_str(), "RecordVirtual", (o,))?;
        log::info!(
            "mutter: no monitor in the session; recording a temporary {}x{} virtual monitor",
            vpx.0,
            vpx.1
        );
        recorded.push((p, None, 1.0));
        *CURRENT_PX.lock().unwrap() = Some(vpx);
        VIRTUAL_ACTIVE.store(true, Ordering::SeqCst);
    }

    let nodes: Arc<Mutex<HashMap<String, u32>>> = Arc::new(Mutex::new(HashMap::new()));
    for (p, _, _) in &recorded {
        let nodes = nodes.clone();
        let key = p.to_string();
        let rule = MatchRule::new_signal(format!("{SC}.Stream"), "PipeWireStreamAdded")
            .with_path(p.clone());
        conn.add_match(rule, move |(node,): (u32,), _, _| {
            nodes.lock().unwrap().insert(key.clone(), node);
            true
        })?;
    }
    rds.method_call::<(), _, _, _>(format!("{RD}.Session"), "Start", ())?;

    let deadline = Instant::now() + TIMEOUT;
    while nodes.lock().unwrap().len() < recorded.len() && Instant::now() < deadline {
        conn.process(Duration::from_millis(100))?;
    }
    let nodes = nodes.lock().unwrap().clone();

    let mut streams = vec![];
    for (p, connector, scale) in recorded {
        let is_virtual = connector.is_none();
        let Some(&node) = nodes.get(&p.to_string()) else {
            log::warn!("mutter: no PipeWire node for {p}");
            continue;
        };
        let params: PropMap = conn
            .with_proxy(SC, p.clone(), TIMEOUT)
            .get(&format!("{SC}.Stream"), "Parameters")
            .unwrap_or_default();
        let position = pair(&params, "position").unwrap_or((0, 0));
        let mut size = pair(&params, "size")
            .map(|(w, h)| (w.max(0) as usize, h.max(0) as usize))
            .unwrap_or((0, 0));
        STREAM_SCALES.lock().unwrap().insert(node, scale);
        if is_virtual {
            size = vpx;
            apply_virtual_scale(node, vpx, vscale);
        }
        let serial = wait_object_serial(node);
        log::info!(
            "mutter: stream {p} node {node} serial {serial:?} at {position:?} size {size:?}{}",
            if is_virtual { " (virtual)" } else { "" }
        );
        STREAM_PATHS.lock().unwrap().insert(node, p.to_string());
        match connector {
            Some(c) => STREAM_CONNECTORS.lock().unwrap().insert(node, c),
            None => STREAM_CONNECTORS.lock().unwrap().remove(&node),
        };
        streams.push(PwStreamInfo::mutter(
            node as u64,
            (position.0 as i32, position.1 as i32),
            size,
            MutterTarget {
                serial: serial.unwrap_or(0),
                virtual_size: is_virtual.then_some(vpx),
            },
        ));
    }
    if streams.is_empty() {
        let _ = rds.method_call::<(), _, _, _>(format!("{RD}.Session"), "Stop", ());
        bail!("mutter: no stream came up");
    }
    forget_last_end();
    Ok((conn, streams, rd_session))
}

/// Call a method of the RemoteDesktop session `session` (input).
pub(super) fn call<A: AppendAll>(
    conn: &SyncConnection,
    session: &Path,
    method: &str,
    args: A,
) -> Result<(), dbus::Error> {
    conn.with_proxy(RD, session.clone(), TIMEOUT)
        .method_call::<(), _, _, _>(format!("{RD}.Session"), method, args)
}

/// The controller sends logical coordinates already (several displays, see
/// `set_logical_input`).
static LOGICAL_INPUT: AtomicBool = AtomicBool::new(false);

/// With several displays the controller gets each one's scale and sends positions in the
/// desktop's logical space; with one it gets scale 1 and sends stream pixels.
pub fn set_logical_input(v: bool) {
    LOGICAL_INPUT.store(v, Ordering::SeqCst);
}

/// Whether Mutter has ended the session of `stream_nodes` by itself (the screen was locked,
/// a recorded monitor went away): its objects are gone from the bus. Any other failure of
/// the question does not count.
pub(super) fn streams_gone(conn: &SyncConnection, nodes: &[u32]) -> bool {
    nodes.iter().filter_map(|n| stream_path(*n)).any(|p| {
        let r = conn
            .with_proxy(SC, Path::from(p), Duration::from_secs(1))
            .method_call::<(PropMap,), _, _, _>(
                "org.freedesktop.DBus.Properties",
                "GetAll",
                (format!("{SC}.Stream"),),
            );
        match r {
            Ok(_) => false,
            Err(e) => matches!(
                e.name(),
                Some(
                    "org.freedesktop.DBus.Error.UnknownObject"
                        | "org.freedesktop.DBus.Error.UnknownMethod"
                        | "org.freedesktop.DBus.Error.UnknownInterface"
                )
            ),
        }
    })
}

/// Whether Mutter lets a session be created now; it refuses while the screen is locked
/// ("Session creation inhibited"). logind's LockedHint may lag behind, so ask Mutter.
///
/// 现在能否建立会话：锁屏时 Mutter 会拒绝。logind 的锁屏标记可能滞后，所以直接问 Mutter。
pub fn can_create_session() -> bool {
    let Ok(conn) = SyncConnection::new_session() else {
        return false;
    };
    let rd = conn.with_proxy(RD, "/org/gnome/Mutter/RemoteDesktop", TIMEOUT);
    // Never started: it goes away with this connection.
    rd.method_call::<(Path<'static>,), _, _, _>(RD, "CreateSession", ())
        .is_ok()
}

/// What the video service finds when it looks at the session from time to time.
///
/// 视频服务定期检查会话时得到的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Alive,
    /// The screen is locked: capture starts again once Mutter allows it.
    Locked,
    /// Ended by the desktop (a lock that is over, a monitor change): start capture again.
    Ended,
    /// Somebody at this computer pressed the desktop's "stop sharing" button.
    StoppedByUser,
}

/// The session was ended by a lock. Holds until the next session.
static ENDED_BY_LOCK: AtomicBool = AtomicBool::new(false);

/// Somebody has been told that the user stopped the session. Holds until the next session.
static USER_STOP_TAKEN: AtomicBool = AtomicBool::new(false);

lazy_static::lazy_static! {
    /// The layout's serial when the session was last seen alive.
    static ref LAYOUT_SERIAL: Mutex<Option<u32>> = Mutex::new(None);
}

/// Mutter counts this up with every change of the monitor layout.
fn layout_serial(conn: &SyncConnection) -> Option<u32> {
    let dc = conn.with_proxy(DC, "/org/gnome/Mutter/DisplayConfig", TIMEOUT);
    dc.method_call::<(u32, Vec<Monitor>, Vec<LogicalMonitor>, PropMap), _, _, _>(
        DC,
        "GetCurrentState",
        (),
    )
    .ok()
    .map(|s| s.0)
}

/// Mutter does not say why it ended a session (doc 45, section 6), so everything else that
/// ends one is ruled out: a lock, a change of the monitors. Asked every few seconds.
///
/// Mutter 不说明为什么结束会话，只能逐一排除锁屏和显示器变化；都不是，就当作用户在本机按了
/// “停止共享”。
pub(super) fn session_state(conn: &SyncConnection, nodes: &[u32]) -> SessionState {
    // The virtual monitor goes away with the session, which changes the layout by itself.
    let real_monitors = nodes.iter().any(|n| stream_connector(*n).is_some());
    if !streams_gone(conn, nodes) {
        if real_monitors {
            if let Some(serial) = layout_serial(conn) {
                *LAYOUT_SERIAL.lock().unwrap() = Some(serial);
            }
        }
        return SessionState::Alive;
    }
    let can_create = can_create_session();
    if !can_create {
        ENDED_BY_LOCK.store(true, Ordering::SeqCst);
    }
    let layout_changed = real_monitors && {
        let seen = *LAYOUT_SERIAL.lock().unwrap();
        // Never seen alive, or no answer now: unknown, so not the user's doing.
        seen.is_none() || seen != layout_serial(conn)
    };
    ended_state(
        can_create,
        ENDED_BY_LOCK.load(Ordering::SeqCst),
        layout_changed,
    )
}

/// The decision of `session_state`, without D-Bus.
///
/// `session_state` 的判断部分，不涉及 D-Bus，可单独测试。
fn ended_state(can_create: bool, was_locked: bool, layout_changed: bool) -> SessionState {
    if !can_create {
        SessionState::Locked
    } else if was_locked || layout_changed {
        SessionState::Ended
    } else {
        SessionState::StoppedByUser
    }
}

/// For a new session.
fn forget_last_end() {
    ENDED_BY_LOCK.store(false, Ordering::SeqCst);
    USER_STOP_TAKEN.store(false, Ordering::SeqCst);
    *LAYOUT_SERIAL.lock().unwrap() = None;
}

/// For the video service, on `SessionState::StoppedByUser`: true for one caller per session. The
/// state itself stays, also for those who connect later.
///
/// 每个会话只有一个调用方得到 true；状态本身会一直保持，之后连入的人也会看到。
pub fn take_user_stop() -> bool {
    !USER_STOP_TAKEN.swap(true, Ordering::SeqCst)
}

/// For the video service, when the session has ended: start capture again.
pub fn restart_ended_session() {
    log::info!("mutter: the session has ended; starting capture again");
    request_restart();
}

/// What to divide a position on the stream of `node` by for Mutter, which takes the
/// monitor's logical space (1 when unknown).
pub(super) fn stream_scale(node: u32) -> f64 {
    if LOGICAL_INPUT.load(Ordering::SeqCst) {
        return 1.0;
    }
    STREAM_SCALES
        .lock()
        .unwrap()
        .get(&node)
        .copied()
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or(1.0)
}

/// The Mutter stream path of PipeWire node `node`, for absolute pointer motion.
pub(super) fn stream_path(node: u32) -> Option<String> {
    STREAM_PATHS.lock().unwrap().get(&node).cloned()
}

/// The connector of the monitor behind PipeWire node `node`; None for our virtual monitor.
pub fn stream_connector(node: u32) -> Option<String> {
    STREAM_CONNECTORS.lock().unwrap().get(&node).cloned()
}

/// The controller chose `w` x `h` for the monitor at `connector`. The mode is set between two
/// sessions (`apply_pending_mode`), so that nothing records the monitor meanwhile.
pub fn request_mode(connector: &str, w: usize, h: usize) {
    super::mutter_modes::set_pending(connector, w, h);
    request_restart();
}

/// For the one `take_resize_request` chose, after it ended the session.
pub fn apply_pending_mode() {
    super::mutter_modes::apply_pending();
}

/// The last controller is gone: give the monitors back the modes they had.
///
/// 最后一个控制端离开后，把显示器恢复到原来的分辨率。
pub fn restore_modes() {
    if super::mutter_modes::restore() && super::pipewire::is_rdp_session_hold() {
        // Somebody connected meanwhile and captures the size that just went.
        request_restart();
    }
}

pub use super::mutter_modes::{
    adopt, forget_restore, is_restore_pending, resolutions, set_on_change, OnChange, SavedLayout,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutter_session_paths() {
        assert!(is_mutter_session(&Path::from(
            "/org/gnome/Mutter/RemoteDesktop/Session/u1"
        )));
        assert!(!is_mutter_session(&Path::from(
            "/org/freedesktop/portal/desktop/session/1_42/u1"
        )));
    }

    #[test]
    fn virtual_targets() {
        // A 4K display at 150 %, reported as 2560x1440 points at 1.5
        assert_eq!(
            virtual_target_from(2560, 1440, 1.5),
            Some(((3840, 2160), 1.5))
        );
        // Retina Mac
        assert_eq!(
            virtual_target_from(1512, 982, 2.0),
            Some(((3024, 1964), 2.0))
        );
        assert_eq!(
            virtual_target_from(1920, 1080, 1.0),
            Some(((1920, 1080), 1.0))
        );
        // upright phone, small: landscape, raised to the minimum
        assert_eq!(
            virtual_target_from(390, 844, 3.0),
            Some(((2532, 1170), 3.0))
        );
        // too big: capped
        assert_eq!(
            virtual_target_from(7680, 4320, 1.0),
            Some(((6144, 3456), 1.0))
        );
        assert_eq!(virtual_target_from(0, 0, 1.0), None);
    }

    #[test]
    fn virtual_menu() {
        *CONTROLLER_PX.lock().unwrap() = Some((3840, 2160));
        *CURRENT_PX.lock().unwrap() = Some((1920, 1080));
        let v = virtual_resolutions();
        assert_eq!(v.first(), Some(&(3840, 2160)));
        assert!(v.contains(&(1920, 1080)) && v.contains(&(2560, 1440)));
        *CONTROLLER_PX.lock().unwrap() = Some((2560, 1440));
        let v = virtual_resolutions();
        assert_eq!(v.first(), Some(&(2560, 1440)));
        assert!(!v.contains(&(3840, 2160)));
    }

    #[test]
    fn only_an_unexplained_end_is_the_user() {
        assert_eq!(ended_state(false, true, false), SessionState::Locked);
        assert_eq!(ended_state(true, true, false), SessionState::Ended);
        assert_eq!(ended_state(true, false, true), SessionState::Ended);
        assert_eq!(ended_state(true, false, false), SessionState::StoppedByUser);
    }

    #[test]
    fn scale_choice() {
        assert_eq!(pick_scale(&[1.0, 1.25, 1.5, 1.75, 2.0], 1.5), Some(1.5));
        assert_eq!(pick_scale(&[1.0, 2.0], 1.5), Some(2.0));
        assert_eq!(pick_scale(&[1.0, 2.0], 1.25), Some(1.0));
        assert_eq!(pick_scale(&[], 1.5), None);
    }

    #[test]
    fn primary_monitor_comes_first() {
        let l = |x: i32, primary: bool| (x, 0, 1.0, 0, primary, vec![], PropMap::new());
        let order: Vec<i32> = primary_first(vec![l(0, false), l(1, false), l(2, true)])
            .iter()
            .map(|l| l.0)
            .collect();
        assert_eq!(order, [2, 0, 1]);
    }

    #[test]
    fn area_sizes() {
        assert_eq!(area_size((3840, 2160), 1.5, 0), Some((2560, 1440)));
        assert_eq!(area_size((1920, 1080), 1.0, 1), Some((1080, 1920)));
        assert_eq!(area_size((1920, 1080), 1.0, 2), Some((1920, 1080)));
        assert_eq!(area_size((0, 1080), 1.0, 0), None);
        assert_eq!(area_size((1920, 1080), 0.0, 0), None);
        let two = vec![(1920, 0, 1280, 1024), (0, -80, 1920, 1080)];
        assert_eq!(bounding(two.into_iter()), Some((0, -80, 3200, 1104)));
        assert_eq!(bounding(std::iter::empty()), None);
    }

    #[test]
    fn stream_parameters() {
        let mut p = PropMap::new();
        p.insert("position".to_owned(), Variant(Box::new((2560i32, 0i32))));
        p.insert("size".to_owned(), Variant(Box::new((1920i32, 1080i32))));
        assert_eq!(pair(&p, "position"), Some((2560, 0)));
        assert_eq!(pair(&p, "size"), Some((1920, 1080)));
        assert_eq!(pair(&p, "missing"), None);
    }
}
