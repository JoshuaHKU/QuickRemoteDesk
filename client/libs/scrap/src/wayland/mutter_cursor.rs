//! QRDesk (doc 36 A.19): the pointer's shape on GNOME Wayland.
//!
//! XFixes only knows the cursor X11 clients set, so over native Wayland windows it keeps
//! reporting the same arrow. Mutter sends the real shape as metadata of a screen cast stream
//! recorded with `cursor-mode` 2. That is a session of its own, next to the one the picture is
//! captured from: pointer moves then do not produce video frames, and the capture is unchanged.
//!
//! It records the area of the whole desktop (`RecordArea`), never a monitor: Mutter 50 crashes,
//! and takes the desktop session with it, when a monitor recorded with cursor metadata goes away
//! and the cursor changes at that moment, as at the end of every connection that had a temporary
//! virtual monitor. Area streams do not look at monitors. One area rather than one per monitor,
//! because Mutter may not tell an area that the pointer came into it until the next move. With
//! monitors of different scales, shapes have the size for the largest scale.
//!
//! Mutter up to 47 (Ubuntu 24.04 has 46) crashes as soon as an area stream has a shape to send:
//! it passes scale and transform in the wrong order, so the scale is 0. There each monitor is
//! recorded, as gnome-remote-desktop does. Those versions too crash if a monitor goes away
//! meanwhile, so [`release_monitors`] ends the reading before our virtual monitor is removed.
//! What is left is a real monitor unplugged at the moment the cursor changes.
//!
//! [`current_id`] starts a supervisor thread; it records the desktop, starts again when the
//! monitors change (a resized virtual monitor is a new one) and ends once nobody has asked for
//! the shape for a while.
//!
//! GNOME Wayland 上指针的形状。XFixes 只知道 X11 程序设置的指针，所以另开一个带指针元数据的
//! 录屏会话来读；与采集画面的会话分开，移动指针不会产生视频帧。
//!
//! 录制方式按版本区分，选错会让用户的整个桌面崩溃：Mutter 48 起只录整个桌面的区域，不录
//! 显示器（Mutter 50 在被录的显示器消失、指针同时变化时崩溃）；47 及以前录区域必定崩溃，只能
//! 逐个录显示器，所以删除我们的虚拟显示器之前必须先调用 [`release_monitors`]。剩下防不住的是：
//! 真实显示器恰好在指针变化时被拔掉。

use super::mutter::{self, DC, SC, TIMEOUT};
use dbus::{
    arg::{PropMap, Variant},
    blocking::{stdintf::org_freedesktop_dbus::Properties, Proxy, SyncConnection},
    message::MatchRule,
    Path,
};
use hbb_common::{bail, log, ResultType};
use std::{
    collections::{HashMap, VecDeque},
    convert::TryFrom,
    os::raw::{c_int, c_void},
    sync::{
        atomic::{AtomicBool, AtomicI32, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const CURSOR_MODE_METADATA: u32 = 2;
/// Mutter copies a whole picture per frame of this stream, also when only the picture changes.
/// 15 halves that cost against 30 and still brings a new shape within a frame (67 ms).
const MAX_FPS: u32 = 15;
/// Without a request for this long, the streams are closed.
const IDLE: Duration = Duration::from_secs(3);
/// An application may take the shape away for a moment before it sets the next one.
const HIDDEN_AFTER: Duration = Duration::from_millis(300);
/// Shapes kept for `get_cursor_data`; the least recently shown goes first.
const MAX_SHAPES: usize = 64;
/// Pause after a failed or lost stream.
const RETRY: Duration = Duration::from_secs(2);
/// Monitor changes come in bursts (size, then scale).
const SETTLE: Duration = Duration::from_millis(300);
/// First GNOME Shell (Mutter has the same number) whose area streams can send the shape.
///
/// 从这个版本起录区域才安全；更早的版本录区域会使桌面崩溃。
const FIRST_AREA_SHELL: u32 = 48;
/// How long nothing is recorded after `release_monitors`: the monitor is gone by then.
const RELEASE: Duration = Duration::from_secs(1);
/// Id of the 1x1 transparent shape sent while an application hides the pointer.
pub const HIDDEN_ID: u64 = u64::MAX;

extern "C" {
    fn qrd_cursor_run(
        serial: u64,
        max_fps: u32,
        stop: *const c_int,
        cb: extern "C" fn(*mut c_void, *const u8, u32, u32, u32, i32, i32, i32, c_int),
        ud: *mut c_void,
    ) -> c_int;
}

/// A pointer shape: tightly packed RGBA, premultiplied (as XFixes gives it).
#[derive(Debug, PartialEq)]
pub struct Shape {
    pub id: u64,
    pub width: u32,
    pub height: u32,
    pub hotx: i32,
    pub hoty: i32,
    pub rgba: Vec<u8>,
}

impl Shape {
    /// Mutter numbers every shape 1, so the id is made from the content.
    fn new(width: u32, height: u32, hotx: i32, hoty: i32, rgba: Vec<u8>) -> Self {
        let mut id: u64 = 14695981039346656037;
        let mut add = |v: u64| id = (id ^ v).wrapping_mul(1099511628211);
        add(width as u64);
        add(height as u64);
        add(hotx as u32 as u64);
        add(hoty as u32 as u64);
        for p in rgba.chunks_exact(4) {
            add(u32::from_le_bytes([p[0], p[1], p[2], p[3]]) as u64);
        }
        // 0 is "none yet" and the maximum is `HIDDEN_ID` for the callers.
        if id == 0 || id == HIDDEN_ID {
            id = 1;
        }
        Self {
            id,
            width,
            height,
            hotx,
            hoty,
            rgba,
        }
    }

    fn hidden() -> Self {
        Self {
            id: HIDDEN_ID,
            width: 1,
            height: 1,
            hotx: 0,
            hoty: 0,
            rgba: vec![0; 4],
        }
    }
}

/// Rows of `stride` bytes to packed RGBA. None when the sizes do not add up.
fn pack(data: &[u8], w: u32, h: u32, stride: i32, bgra: bool) -> Option<Vec<u8>> {
    let (w, h, stride) = (w as usize, h as usize, usize::try_from(stride).ok()?);
    if w == 0 || h == 0 || stride < w * 4 || data.len() < stride * (h - 1) + w * 4 {
        return None;
    }
    let mut out = Vec::with_capacity(w * h * 4);
    for row in data.chunks(stride).take(h) {
        out.extend_from_slice(&row[..w * 4]);
    }
    if bgra {
        out.chunks_exact_mut(4).for_each(|p| p.swap(0, 2));
    }
    Some(out)
}

#[derive(Default)]
struct State {
    /// Whether the present stream has sent a shape.
    seen: bool,
    /// The last shape was empty: an application hides the pointer.
    empty: bool,
    /// The last shape seen, kept while the stream is set up again.
    last: Option<u64>,
    hidden_since: Option<Instant>,
    shapes: HashMap<u64, Arc<Shape>>,
    order: VecDeque<u64>,
    used_at: Option<Instant>,
    running: bool,
    /// The stream the pointer was last seen in.
    stream: usize,
    /// Monitors are being recorded, or about to be.
    on_monitors: bool,
    /// No monitor may be recorded until then.
    released_until: Option<Instant>,
}

impl State {
    /// A new stream, which has not said anything about the pointer yet.
    fn begin(&mut self) {
        self.seen = false;
        self.empty = false;
        self.hidden_since = None;
    }

    fn show(&mut self, shape: Shape) {
        let id = shape.id;
        self.seen = true;
        self.empty = false;
        self.hidden_since = None;
        self.last = Some(id);
        if self.shapes.insert(id, Arc::new(shape)).is_some() {
            self.order.retain(|x| *x != id);
        }
        self.order.push_back(id);
        while self.order.len() > MAX_SHAPES {
            if let Some(old) = self.order.pop_front() {
                self.shapes.remove(&old);
            }
        }
    }

    /// The pointer is on the desktop, with the shape sent last.
    fn moved(&mut self) {
        if !self.empty {
            self.hidden_since = None;
        }
    }

    /// The shape is empty.
    fn hide(&mut self, now: Instant) {
        self.empty = true;
        self.left(now);
    }

    /// The pointer is not shown on the desktop.
    fn left(&mut self, now: Instant) {
        if !self.seen {
            // A new monitor starts with an empty shape and only sends the real one when it next
            // changes, although the pointer shows: unknown (an arrow, mostly), not hidden.
            self.last = None;
        } else if self.hidden_since.is_none() {
            self.hidden_since = Some(now);
        }
    }

    /// None until a shape has been seen.
    fn id(&self, now: Instant) -> Option<u64> {
        let last = self.last?;
        match self.hidden_since {
            Some(t) if now.saturating_duration_since(t) >= HIDDEN_AFTER => Some(HIDDEN_ID),
            _ => Some(last),
        }
    }
}

lazy_static::lazy_static! {
    static ref STATE: Mutex<State> = Default::default();
}

/// Id of the pointer's present shape, None as long as it is not known. Keeps the reader alive.
///
/// 指针当前形状的编号，还不知道时为 None。调用它就会让读取线程保持运行，一段时间没人调用
/// 线程自行结束。
pub fn current_id() -> Option<u64> {
    let now = Instant::now();
    let mut st = STATE.lock().unwrap();
    st.used_at = Some(now);
    if !st.running {
        st.running = std::thread::Builder::new()
            .name("qrd-cursor".to_owned())
            .spawn(supervise)
            .map_err(|e| log::warn!("mutter cursor: no thread: {e}"))
            .is_ok();
    }
    st.id(now)
}

/// A shape `current_id` named.
pub fn shape(id: u64) -> Option<Arc<Shape>> {
    if id == HIDDEN_ID {
        return Some(Arc::new(Shape::hidden()));
    }
    STATE.lock().unwrap().shapes.get(&id).cloned()
}

/// Somebody asked for the shape within `IDLE`.
fn wanted() -> bool {
    let st = STATE.lock().unwrap();
    st.used_at.map_or(false, |t| t.elapsed() < IDLE)
}

/// `release_monitors` was called a moment ago: no new stream on a monitor yet.
fn released() -> bool {
    let st = STATE.lock().unwrap();
    st.released_until.map_or(false, |t| Instant::now() < t)
}

/// To be called before a monitor of ours is removed: returns once no monitor is recorded, and
/// none will be for a moment. Does nothing where an area is recorded.
///
/// 删除我们的显示器之前必须调用：返回时已没有显示器在被录制，之后片刻内也不会开始录制。超时
/// 只写日志并返回。
pub fn release_monitors() {
    let start = Instant::now();
    loop {
        {
            let mut st = STATE.lock().unwrap();
            st.released_until = Some(Instant::now() + RELEASE);
            if !st.on_monitors {
                return;
            }
        }
        if start.elapsed() > TIMEOUT {
            log::warn!("mutter cursor: the streams did not end in time");
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Monitors are recorded as long as this lives.
///
/// 存在期间表示正在录制显示器，`release_monitors` 会等它被丢弃。
struct OnMonitors;

impl OnMonitors {
    /// None while `release_monitors` forbids it.
    fn new() -> Option<Self> {
        let mut st = STATE.lock().unwrap();
        if st.released_until.map_or(false, |t| Instant::now() < t) {
            return None;
        }
        st.on_monitors = true;
        Some(Self)
    }
}

impl Drop for OnMonitors {
    fn drop(&mut self) {
        STATE.lock().unwrap().on_monitors = false;
    }
}

/// Body of the reader thread: keeps a stream up while the shape is wanted, then ends.
///
/// 读取线程：有人需要时保持录制，否则结束。结束的判断在锁内做，新的请求要么看到线程还在，
/// 要么启动一个新的。
fn supervise() {
    let mut last_err = String::new();
    loop {
        {
            // Under the lock, so a request either sees the thread running or starts a new one.
            let mut st = STATE.lock().unwrap();
            if st.used_at.map_or(true, |t| t.elapsed() >= IDLE) {
                st.running = false;
                // The next user starts from what the pointer looks like then.
                st.last = None;
                st.hidden_since = None;
                break;
            }
        }
        match record() {
            Ok(()) => last_err.clear(),
            Err(e) => {
                let e = e.to_string();
                if e != last_err {
                    log::warn!("mutter cursor: {e}");
                    last_err = e;
                }
                let until = Instant::now() + RETRY;
                while wanted() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}

/// `ud` is the number of the stream.
///
/// 由 C 一侧在读取线程上调用；`pixels` 只在本次回调期间有效，必须复制。
extern "C" fn on_cursor(
    ud: *mut c_void,
    pixels: *const u8,
    len: u32,
    w: u32,
    h: u32,
    stride: i32,
    hotx: i32,
    hoty: i32,
    bgra: c_int,
) {
    let stream = ud as usize;
    if pixels.is_null() {
        let mut st = STATE.lock().unwrap();
        // The POINTER_ values of qrd_cursor.c.
        match w {
            1 => {
                st.stream = stream;
                st.hide(Instant::now())
            }
            2 => {
                st.stream = stream;
                st.moved()
            }
            // Gone to another monitor, which said so first.
            _ if st.seen && st.stream != stream => {}
            _ => st.left(Instant::now()),
        }
        return;
    }
    // SAFETY: `pixels` has `len` readable bytes for the duration of this callback.
    // SAFETY：`pixels` 在本次回调期间有 `len` 字节可读，C 侧已核对过边界。
    let data = unsafe { std::slice::from_raw_parts(pixels, len as usize) };
    if let Some(rgba) = pack(data, w, h, stride, bgra != 0) {
        let shape = Shape::new(w, h, hotx, hoty, rgba);
        let mut st = STATE.lock().unwrap();
        st.stream = stream;
        st.show(shape);
    }
}

/// "46.0" -> 46, "50.beta" -> 50.
fn major(version: &str) -> Option<u32> {
    version.split('.').next()?.trim().parse().ok()
}

/// "GNOME 50.1" once known; asks in the background, so it never holds up a login.
pub fn desktop_version() -> Option<String> {
    static VERSION: Mutex<Option<String>> = Mutex::new(None);
    static ASKING: AtomicBool = AtomicBool::new(false);
    let v = VERSION.lock().unwrap().clone();
    if v.is_none() && !ASKING.swap(true, Ordering::SeqCst) {
        std::thread::spawn(|| {
            if let Ok(v) = SyncConnection::new_session()
                .map_err(Into::into)
                .and_then(|c| shell_version(&c))
            {
                *VERSION.lock().unwrap() = Some(format!("GNOME {v}"));
            }
            ASKING.store(false, Ordering::SeqCst);
        });
    }
    v
}

fn shell_version(conn: &SyncConnection) -> ResultType<String> {
    Ok(conn
        .with_proxy("org.gnome.Shell", "/org/gnome/Shell", TIMEOUT)
        .get("org.gnome.Shell", "ShellVersion")?)
}

/// Records the desktop until the monitors change, the stream ends or nobody asks any more.
///
/// 录制到显示器变化、流结束或没人再需要为止。先问清 GNOME 版本，问不到就不录。
fn record() -> ResultType<()> {
    let conn = SyncConnection::new_session()?;
    // Asked before anything is recorded; without an answer nothing is.
    let version = shell_version(&conn)?;
    let Some(major) = major(&version) else {
        bail!("unknown GNOME Shell version {version:?}");
    };
    let changed = Arc::new(AtomicBool::new(false));
    let flag = changed.clone();
    conn.add_match(
        MatchRule::new_signal(DC, "MonitorsChanged"),
        move |_: (), _, _| {
            flag.store(true, Ordering::SeqCst);
            true
        },
    )?;
    // Lives until the session is stopped, on every way out.
    let on_monitors = if major < FIRST_AREA_SHELL {
        let Some(v) = OnMonitors::new() else {
            std::thread::sleep(Duration::from_millis(100));
            return Ok(());
        };
        Some(v)
    } else {
        None
    };
    let sc = conn.with_proxy(SC, "/org/gnome/Mutter/ScreenCast", TIMEOUT);
    let (session,): (Path<'static>,) = sc.method_call(SC, "CreateSession", (PropMap::new(),))?;
    let scs = conn.with_proxy(SC, session, TIMEOUT);
    let res = record_session(&conn, &scs, &changed, on_monitors.is_some());
    let _ = scs.method_call::<(), _, _, _>(format!("{SC}.Session").as_str(), "Stop", ());
    drop(on_monitors);
    if res.is_ok() && changed.swap(false, Ordering::SeqCst) {
        while wait_for_change(&conn, &changed, SETTLE)? {}
    }
    res
}

/// Records the desktop in one Mutter session until the monitors change or nobody asks.
fn record_session(
    conn: &SyncConnection,
    session: &Proxy<&SyncConnection>,
    changed: &AtomicBool,
    by_monitor: bool,
) -> ResultType<()> {
    let iface = format!("{SC}.Session");
    let options = || {
        let mut o = PropMap::new();
        o.insert(
            "cursor-mode".to_owned(),
            Variant(Box::new(CURSOR_MODE_METADATA)),
        );
        o
    };
    let mut paths: Vec<Path<'static>> = vec![];
    if by_monitor {
        for (connector, _) in mutter::active_connectors(conn)? {
            let (p,): (Path<'static>,) =
                session.method_call(iface.as_str(), "RecordMonitor", (connector, options()))?;
            paths.push(p);
        }
    } else if let Some((x, y, w, h)) = mutter::desktop_area(conn)? {
        let (p,): (Path<'static>,) =
            session.method_call(iface.as_str(), "RecordArea", (x, y, w, h, options()))?;
        paths.push(p);
    }
    if paths.is_empty() {
        // The virtual monitor is not up yet.
        wait_for_change(conn, changed, RETRY)?;
        return Ok(());
    }
    let count = paths.len();
    let nodes: Arc<Mutex<Vec<u32>>> = Default::default();
    for path in paths {
        let nodes = nodes.clone();
        conn.add_match(
            MatchRule::new_signal(format!("{SC}.Stream"), "PipeWireStreamAdded").with_path(path),
            move |(node,): (u32,), _, _| {
                nodes.lock().unwrap().push(node);
                true
            },
        )?;
    }
    session.method_call::<(), _, _, _>(iface.as_str(), "Start", ())?;
    let deadline = Instant::now() + TIMEOUT;
    while nodes.lock().unwrap().len() < count && Instant::now() < deadline {
        conn.process(Duration::from_millis(50))?;
    }
    let nodes = nodes.lock().unwrap().clone();
    let serials: Vec<u64> = nodes
        .into_iter()
        .filter_map(mutter::wait_object_serial)
        .collect();
    if serials.len() < count {
        bail!("{} of {count} streams came up", serials.len());
    }
    log::info!(
        "mutter cursor: reading the pointer's shape from {}",
        if by_monitor {
            format!("{count} monitor(s)")
        } else {
            "the desktop's area".to_owned()
        }
    );

    STATE.lock().unwrap().begin();
    let stop = Arc::new(AtomicI32::new(0));
    let ended = Arc::new(AtomicBool::new(false));
    let threads: Vec<_> = serials
        .into_iter()
        .enumerate()
        .map(|(stream, serial)| {
            let (stop, ended) = (stop.clone(), ended.clone());
            std::thread::spawn(move || {
                let ud = stream as *mut c_void;
                // SAFETY: the call blocks until it is stopped; this thread's own `Arc` keeps `stop` alive
                // meanwhile. `ud` is only a number and `on_cursor` copies what it is given.
                // SAFETY：调用一直阻塞到停止为止，期间本线程自己的 `Arc` 保证 `stop` 有效；`ud` 只是一个
                // 编号，`on_cursor` 会复制收到的数据。
                if unsafe { qrd_cursor_run(serial, MAX_FPS, stop.as_ptr(), on_cursor, ud) } != 0 {
                    ended.store(true, Ordering::SeqCst);
                }
            })
        })
        .collect();
    // `release_monitors` waits for this loop.
    let step = Duration::from_millis(if by_monitor { 50 } else { 200 });
    let mut res = Ok(());
    while wanted()
        && !(by_monitor && released())
        && !changed.load(Ordering::SeqCst)
        && !ended.load(Ordering::SeqCst)
    {
        if let Err(e) = conn.process(step) {
            res = Err(e.into());
            break;
        }
    }
    if by_monitor {
        // First of all: from here on Mutter does not look at the monitors any more.
        let _ = session.method_call::<(), _, _, _>(iface.as_str(), "Stop", ());
    }
    stop.store(1, Ordering::SeqCst);
    for t in threads {
        let _ = t.join();
    }
    if ended.load(Ordering::SeqCst)
        && res.is_ok()
        && !changed.load(Ordering::SeqCst)
        && !(by_monitor && released())
    {
        bail!("the stream ended");
    }
    res
}

/// Whether the monitors changed within `time`; clears the flag.
fn wait_for_change(
    conn: &SyncConnection,
    changed: &AtomicBool,
    time: Duration,
) -> ResultType<bool> {
    let until = Instant::now() + time;
    while wanted() && Instant::now() < until {
        conn.process(Duration::from_millis(50))?;
        if changed.swap(false, Ordering::SeqCst) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u8) -> Shape {
        Shape::new(1, 1, 0, 0, vec![n, 0, 0, 255])
    }

    #[test]
    fn shell_versions() {
        assert_eq!(major("46.0"), Some(46));
        assert_eq!(major("50.1"), Some(50));
        assert_eq!(major("48.beta"), Some(48));
        assert_eq!(major("3.38.4"), Some(3));
        assert_eq!(major(""), None);
    }

    #[test]
    fn id_is_made_from_content() {
        assert_eq!(s(1).id, s(1).id);
        assert_ne!(s(1).id, s(2).id);
        let px = vec![9; 16];
        let a = Shape::new(2, 2, 0, 0, px.clone()).id;
        assert_ne!(a, Shape::new(2, 2, 1, 0, px.clone()).id);
        assert_ne!(a, Shape::new(4, 1, 0, 0, px).id);
    }

    #[test]
    fn rows_are_packed_and_turned_to_rgba() {
        // 1x2, stride 8; the last row may lack its padding
        let data = [1, 2, 3, 4, 0, 0, 0, 0, 5, 6, 7, 8];
        assert_eq!(
            pack(&data, 1, 2, 8, false).unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(
            pack(&data, 1, 2, 8, true).unwrap(),
            [3, 2, 1, 4, 7, 6, 5, 8]
        );
        assert!(pack(&data, 1, 3, 8, false).is_none());
        assert!(pack(&data, 2, 1, 4, false).is_none());
        assert!(pack(&data, 1, 1, -8, false).is_none());
        assert!(pack(&data, 0, 1, 8, false).is_none());
    }

    #[test]
    fn unknown_until_a_shape_came() {
        let now = Instant::now();
        let mut st = State::default();
        st.begin();
        assert_eq!(st.id(now), None);
        // empty at first, as on a headless session before the pointer moved
        st.hide(now);
        st.moved();
        assert_eq!(st.id(now + HIDDEN_AFTER), None);
        st.show(s(1));
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(s(1).id));
    }

    #[test]
    fn hidden_only_after_a_moment() {
        let now = Instant::now();
        let mut st = State::default();
        st.begin();
        st.show(s(1));
        st.left(now);
        assert_eq!(st.id(now), Some(s(1).id));
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(HIDDEN_ID));
        // back without a new shape
        st.moved();
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(s(1).id));
    }

    #[test]
    fn hidden_by_an_application_while_it_moves() {
        let now = Instant::now();
        let mut st = State::default();
        st.begin();
        st.show(s(1));
        st.hide(now);
        st.moved();
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(HIDDEN_ID));
        st.show(s(1));
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(s(1).id));
    }

    #[test]
    fn a_new_stream_keeps_the_last_shape() {
        let now = Instant::now();
        let mut st = State::default();
        st.begin();
        st.show(s(1));
        st.left(now);
        st.begin();
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(s(1).id));
        // ... until it says it is not known
        st.left(now);
        assert_eq!(st.id(now + HIDDEN_AFTER), None);
        st.show(s(2));
        st.left(now);
        assert_eq!(st.id(now + HIDDEN_AFTER), Some(HIDDEN_ID));
    }

    #[test]
    fn old_shapes_go_and_used_ones_stay() {
        let mut st = State::default();
        st.begin();
        st.show(s(0));
        for n in 1..MAX_SHAPES as u8 {
            st.show(s(n));
        }
        st.show(s(0)); // used again
        st.show(s(200));
        assert_eq!(st.shapes.len(), MAX_SHAPES);
        assert!(st.shapes.contains_key(&s(0).id));
        assert!(!st.shapes.contains_key(&s(1).id));
        assert!(st.shapes.contains_key(&s(200).id));
    }

    /// On a GNOME Wayland session: `QRD_CURSOR_SECS=20 <test binary> --ignored --nocapture live`
    /// prints the shape each time it changes, polling as the cursor service does.
    #[test]
    #[ignore]
    fn live() {
        let secs = std::env::var("QRD_CURSOR_SECS").map_or(10, |v| v.parse().unwrap());
        let start = Instant::now();
        let mut last = None;
        // For a test script: while the file "release" is there, as before a monitor is removed.
        let dir = std::env::var("B").unwrap_or_default();
        let (ask, done) = (format!("{dir}/release"), format!("{dir}/released"));
        while start.elapsed() < Duration::from_secs(secs) {
            if !dir.is_empty() && std::fs::remove_file(&ask).is_ok() {
                release_monitors();
                std::fs::write(&done, "").unwrap();
            }
            let id = current_id();
            if id != last {
                last = id;
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis()
                    % 1_000_000;
                match id.and_then(shape) {
                    Some(s) => println!(
                        "{t} {:016x} {}x{} hot {},{}",
                        s.id, s.width, s.height, s.hotx, s.hoty
                    ),
                    None => println!("{t} none"),
                }
            }
            std::thread::sleep(Duration::from_millis(33));
        }
        std::thread::sleep(IDLE + Duration::from_millis(1500));
        println!(
            "thread running after idle: {}",
            STATE.lock().unwrap().running
        );
    }
}
