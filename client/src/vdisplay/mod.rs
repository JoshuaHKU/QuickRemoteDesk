//! QRDesk: virtual displays.
//!
//! Doc 36 §7.2 (36a L4a): this file is the platform-neutral manager; a platform
//! provides a `VdBackend`. macOS: `macos.rs`, whose native half is
//! `src/platform/macos_vdisplay.m`.
//!
//! Model: every entry point (login, toolbar toggle, tray, CLI, settings page)
//! only edits the *demand* for a slot; `reconcile()` is the one place that
//! creates or destroys displays to match it. Three demand sources stack:
//! persistent (from config), session (toolbar, reclaimed after the last session
//! ends) and local (tray/CLI, kept until `--server` exits).
//!
//! 1.8 (non-blocking virtual display): the manager is owned by one thread, `vd-actor`. Native create /
//! destroy (up to ~3.5 s) used to run under a global mutex that every new
//! connection also took for `platform_additions()`, so one display being created
//! held up every other login. Entry points now hand the actor a job (`call`
//! waits for its result, `post` does not); after every job and every 1 s tick
//! the actor publishes a `Snapshot` that `platform_additions()`, the tray and
//! the status query read without waiting. The native calls still run off the
//! main thread, which keeps pumping NSEvents (CGVirtualDisplay needs that).
//!
//! 虚拟显示器管理，与平台无关；平台相关的部分由 `VdBackend` 提供。
//!
//! 各个入口（登录、工具栏、托盘、命令行、设置页）只修改某个槽位的“需求”，由
//! `reconcile()` 统一创建和销毁，别处不能直接动。需求有三种来源：持久（来自配置）、
//! 会话（最后一个会话结束后回收）、本地（托盘 / 命令行，保留到 `--server` 退出）。
//!
//! 状态归 `vd-actor` 一个线程所有。创建、销毁可能要几秒，入口把任务交给它；读状态的一方
//! 只看它发布的快照，不会被挡住。原生调用不在主线程上，主线程要一直处理 NSEvent。

use hbb_common::{config::Config, log, message_proto::ClientDisplayInfo};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{mpsc, Arc, OnceLock},
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
mod macos;
pub use backend::{is_headless, is_vd, probe_report};
#[cfg(target_os = "macos")]
use macos as backend;
#[cfg(target_os = "macos")]
pub use macos::run_nsapp_forever;

/// What a platform provides to the manager (doc 36 §7.2). Demand, the actor,
/// `reconcile`, configuration, status and the controller-facing keys are shared;
/// only making, removing and placing displays (and telling ours apart) is not.
///
/// 平台要提供的部分：探测、创建、销毁、摆放，以及认出哪些是自己建的显示器。
pub(crate) trait VdBackend: Send + Default {
    /// `idd_impl` in `platform_additions`: tells the controller which kind it is.
    const IDD_IMPL: &'static str;
    /// Runs the platform probe: (failures, report).
    fn probe(&mut self) -> (i32, String);
    /// Why virtual displays are unavailable when the probe fails.
    fn unavailable_reason(&self) -> String;
    /// Whether this copy is installed (a portable / unpacked copy has none).
    fn installed(&self) -> bool;
    /// Creates a display for `c`. `live` are the display ids the manager holds.
    /// Returns its id and the slot config actually used (an identity may change).
    fn create(&mut self, c: &SlotConfig, live: &[u32]) -> Result<(u32, SlotConfig), String>;
    /// Removes a display; `settle` waits for the display layout to calm down.
    /// True when it went offline.
    fn destroy(&mut self, display_id: u32, settle: bool) -> bool;
    /// Displays other than `display_id` that can show the desktop.
    fn other_displays(&self, display_id: u32) -> usize;
    /// A portable machine: losing its last display puts it to sleep.
    fn has_battery(&self) -> bool;
    /// "Become a second screen": puts `display_id` next to the main display.
    fn place(&mut self, display_id: u32, placement: i32);
}

/// Matches the controlling side's menu (`kMaxVirtualDisplayCount`).
pub const MAX_SLOTS: u8 = 4;
/// Largest pixel size we declare: 6K-class. Beyond it a 2x (HiDPI) mode falls back
/// to 1x, which keeps capture and VideoToolbox encoding within reach.
const PIXEL_CAP: (u32, u32) = (6144, 3840);
/// Smallest looks-like size; a phone controller is scaled up to at least this.
const LOGICAL_MIN: (u32, u32) = (1024, 640);
/// Used when the controller does not report its display (older clients).
const DEFAULT_LOGICAL: (u32, u32) = (1920, 1080);

pub const IDD_IMPL: &str = <backend::Backend as VdBackend>::IDD_IMPL;

pub const OPT_SLOTS: &str = "mac-virtual-displays";
pub const OPT_HEADLESS: &str = "mac-vd-headless";
pub const OPT_ALLOW_REMOTE: &str = "mac-vd-allow-remote";
pub const OPT_KEEP: &str = "mac-vd-keep";
pub const OPT_HIDPI: &str = "mac-vd-hidpi";

// ------------------------------------------------------------------ config

fn default_true() -> bool {
    true
}
fn default_refresh() -> u32 {
    60
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SlotConfig {
    pub slot: u8,
    #[serde(default)]
    pub name: String,
    pub w: u32,
    pub h: u32,
    #[serde(default = "default_true")]
    pub hidpi: bool,
    /// HiDPI is wanted but off because twice this size is over `PIXEL_CAP`.
    /// It comes back as soon as a size fits again (doc 63 item 21).
    #[serde(default)]
    pub hidpi_held: bool,
    #[serde(default = "default_refresh")]
    pub refresh: u32,
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub follow: bool,
    #[serde(default)]
    pub serial: u32,
}

impl SlotConfig {
    fn new(slot: u8, w: u32, h: u32, hidpi: bool) -> Self {
        Self {
            slot,
            name: default_name(slot),
            w,
            h,
            hidpi,
            hidpi_held: false,
            refresh: 60,
            persistent: false,
            follow: false,
            serial: new_serial(),
        }
    }

    /// A display of the size `resolve_target` chose. Not HiDPI although the
    /// option is on means the size did not allow it.
    fn for_target(slot: u8, (w, h, hidpi): (u32, u32, bool)) -> Self {
        let mut c = Self::new(slot, w, h, hidpi);
        c.hidpi_held = !hidpi && opt_bool(OPT_HIDPI, true);
        c
    }

    /// Set a size, with HiDPI if it is wanted and fits.
    fn resize(&mut self, w: u32, h: u32, want_hidpi: bool) {
        self.w = w & !1;
        self.h = h & !1;
        self.hidpi = want_hidpi && self.w * 2 <= PIXEL_CAP.0 && self.h * 2 <= PIXEL_CAP.1;
        self.hidpi_held = want_hidpi && !self.hidpi;
    }

    /// The HiDPI choice, whether or not the present size allows it.
    fn wants_hidpi(&self) -> bool {
        self.hidpi || self.hidpi_held
    }

    /// Pixel size of the target mode.
    fn px(&self) -> (u32, u32) {
        if self.hidpi {
            (self.w * 2, self.h * 2)
        } else {
            (self.w, self.h)
        }
    }

    fn label(&self) -> String {
        format!(
            "{}×{}{}",
            self.w,
            self.h,
            if self.hidpi { " HiDPI" } else { "" }
        )
    }
}

/// Name of a "become a second screen" display. Also how a leftover one (from a
/// crash mid-session) is recognised and dropped at startup.
pub const SECOND_SCREEN_NAME: &str = "QRDesk Second Screen";

fn default_name(slot: u8) -> String {
    format!("QRDesk Virtual Display {}", slot)
}

fn new_serial() -> u32 {
    let v: u32 = hbb_common::rand::random();
    v.max(1)
}

fn load_configs() -> Vec<SlotConfig> {
    let raw = Config::get_option(OPT_SLOTS);
    if raw.is_empty() {
        return vec![];
    }
    match serde_json::from_str::<Vec<SlotConfig>>(&raw) {
        Ok(mut v) => {
            v.retain(|c| c.slot >= 1 && c.slot <= MAX_SLOTS && c.w > 0 && c.h > 0);
            v.sort_by_key(|c| c.slot);
            v.dedup_by_key(|c| c.slot);
            v
        }
        Err(e) => {
            log::error!("vdisplay: bad {} option ({}), ignoring", OPT_SLOTS, e);
            vec![]
        }
    }
}

fn save_configs(v: &[SlotConfig]) {
    let s = serde_json::to_string(v).unwrap_or_default();
    Config::set_option(OPT_SLOTS.to_owned(), s);
}

fn opt_bool(key: &str, default: bool) -> bool {
    match Config::get_option(key).as_str() {
        "Y" => true,
        "N" => false,
        _ => default,
    }
}

fn keep_secs() -> i64 {
    Config::get_option(OPT_KEEP).parse::<i64>().unwrap_or(30)
}

// ------------------------------------------------------------------ pure helpers

/// Target looks-like size for a session from the controller's display.
pub fn resolve_target(cdi: Option<&ClientDisplayInfo>, allow_hidpi: bool) -> (u32, u32, bool) {
    let (mut w, mut h) = match cdi {
        Some(c) if c.width > 0 && c.height > 0 => (c.width as f64, c.height as f64),
        _ => (DEFAULT_LOGICAL.0 as f64, DEFAULT_LOGICAL.1 as f64),
    };
    if h > w {
        std::mem::swap(&mut w, &mut h); // a phone held upright: use landscape
    }
    let up = (LOGICAL_MIN.0 as f64 / w).max(LOGICAL_MIN.1 as f64 / h);
    if up > 1.0 {
        w *= up;
        h *= up;
    }
    let mut hidpi = allow_hidpi && w * 2.0 <= PIXEL_CAP.0 as f64 && h * 2.0 <= PIXEL_CAP.1 as f64;
    if !hidpi {
        let down = (PIXEL_CAP.0 as f64 / w).min(PIXEL_CAP.1 as f64 / h);
        if down < 1.0 {
            w *= down;
            h *= down;
        }
    }
    let (w, h) = ((w.round() as u32) & !1, (h.round() as u32) & !1);
    if w == 0 || h == 0 {
        hidpi = allow_hidpi;
        return (DEFAULT_LOGICAL.0, DEFAULT_LOGICAL.1, hidpi);
    }
    (w, h, hidpi)
}

// ------------------------------------------------------------------ manager

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Source {
    Persistent,
    Local,
    Session(i32),
}

#[derive(Clone, Debug)]
struct Live {
    display_id: u32,
    cfg: SlotConfig,
}

/// Owned by the `vd-actor` thread; nothing else touches it.
///
/// 只归 `vd-actor` 线程所有，其他线程一律通过任务访问。
#[derive(Default)]
struct Manager {
    demand: HashMap<u8, BTreeSet<Source>>,
    live: HashMap<u8, Live>,
    sessions: HashSet<i32>,
    /// Per-session target size (from the controller's display), for toolbar adds.
    targets: HashMap<i32, (u32, u32, bool)>,
    reclaim_at: Option<Instant>,
    probe: Option<(bool, String)>,
    inited: bool,
    /// legacy 1.6.0: conn id -> slot of its "become a second screen" display.
    second: HashMap<i32, u8>,
    backend: backend::Backend,
}

// ------------------------------------------------------------------ actor

type Job<S> = Box<dyn FnOnce(&mut S) + Send>;

/// One thread owning a state `S`; jobs run there in order. Generic so the
/// mechanics are testable without the native layer.
pub(crate) struct Executor<S> {
    tx: mpsc::Sender<Job<S>>,
}

impl<S: Send + 'static> Executor<S> {
    /// `idle` runs every `period` without a job; `after` runs after every job
    /// and every idle round (here: publishing the snapshot).
    pub(crate) fn spawn(
        name: &str,
        mut state: S,
        period: Duration,
        idle: fn(&mut S),
        after: fn(&mut S),
    ) -> Self {
        let (tx, rx) = mpsc::channel::<Job<S>>();
        let spawned = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                after(&mut state);
                loop {
                    match rx.recv_timeout(period) {
                        Ok(job) => {
                            // A panicking job must not take the actor (and with it
                            // every later caller) down.
                            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                job(&mut state)
                            }))
                            .is_err()
                            {
                                log::error!("vdisplay: a job panicked; the actor keeps running");
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => idle(&mut state),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    after(&mut state);
                }
            });
        if let Err(e) = spawned {
            log::error!("vdisplay: cannot start the actor thread: {}", e);
        }
        Self { tx }
    }

    /// Runs `f` on the actor and waits for its result. Blocking: async callers
    /// use spawn_blocking (and a timeout where a slow create must not hold
    /// them up).
    ///
    /// 会阻塞到任务做完：异步代码里要放进 spawn_blocking；也不能在 actor 自己的任务里调用，
    /// 那样会等待自己。
    pub(crate) fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut S) -> R + Send + 'static,
    ) -> Result<R, String> {
        let (rtx, rrx) = mpsc::sync_channel(1);
        self.tx
            .send(Box::new(move |s: &mut S| {
                let _ = rtx.send(f(s));
            }))
            .map_err(|_| "virtual display actor is not running".to_owned())?;
        rrx.recv()
            .map_err(|_| "virtual display actor dropped the request".to_owned())
    }

    /// Queues `f` without waiting.
    pub(crate) fn post(&self, f: impl FnOnce(&mut S) + Send + 'static) {
        if self.tx.send(Box::new(f)).is_err() {
            log::error!("vdisplay: actor not running, job dropped");
        }
    }
}

/// What readers may know without asking the actor.
#[derive(Clone, Debug)]
struct Snapshot {
    /// None until the actor has probed CGVirtualDisplay.
    supported: Option<Result<(), String>>,
    /// slot -> display id of the live displays.
    live: Vec<(u8, u32)>,
    status: String,
}

static SNAPSHOT: OnceLock<parking_lot::RwLock<Arc<Snapshot>>> = OnceLock::new();
static ACTOR: OnceLock<Executor<Manager>> = OnceLock::new();

fn snapshot_cell() -> &'static parking_lot::RwLock<Arc<Snapshot>> {
    SNAPSHOT.get_or_init(|| {
        parking_lot::RwLock::new(Arc::new(Snapshot {
            supported: None,
            live: Vec::new(),
            status: String::new(),
        }))
    })
}

fn snapshot() -> Arc<Snapshot> {
    snapshot_cell().read().clone()
}

fn publish(m: &mut Manager) {
    let status = m.status_value().to_string();
    let mut live: Vec<(u8, u32)> = m.live.iter().map(|(s, l)| (*s, l.display_id)).collect();
    live.sort();
    *snapshot_cell().write() = Arc::new(Snapshot {
        supported: Some(supported_reason(m)),
        live,
        status,
    });
}

fn actor() -> &'static Executor<Manager> {
    ACTOR.get_or_init(|| {
        Executor::spawn(
            "vd-actor",
            Manager::default(),
            Duration::from_secs(1),
            tick,
            publish,
        )
    })
}

fn probe_result(m: &mut Manager) -> (bool, String) {
    if m.probe.is_none() {
        let (fails, report) = m.backend.probe();
        log::info!(
            "vdisplay: probe {} failure(s)\n{}",
            fails,
            report.trim_end()
        );
        m.probe = Some((fails == 0, report));
    }
    m.probe.clone().unwrap_or_default()
}

/// Supported = private API present and QRDesk installed.
fn supported_reason(m: &mut Manager) -> Result<(), String> {
    let (ok, _) = probe_result(m);
    if !ok {
        return Err(m.backend.unavailable_reason());
    }
    if !m.backend.installed() {
        return Err("not installed".to_owned());
    }
    Ok(())
}

pub fn is_supported() -> bool {
    match &snapshot().supported {
        Some(r) => r.is_ok(),
        None => actor()
            .call(|m| supported_reason(m).is_ok())
            .unwrap_or(false),
    }
}

impl Manager {
    fn create(&mut self, c: &SlotConfig) -> Result<u32, String> {
        let live: Vec<u32> = self.live.values().map(|l| l.display_id).collect();
        let (id, cfg) = self.backend.create(c, &live)?;
        self.live.insert(
            cfg.slot,
            Live {
                display_id: id,
                cfg,
            },
        );
        Ok(id)
    }

    fn destroy(&mut self, slot: u8) {
        if let Some(l) = self.live.remove(&slot) {
            let offline = self.backend.destroy(l.display_id, true);
            log::info!(
                "vdisplay: destroyed slot {} id {} ({})",
                slot,
                l.display_id,
                if offline { "offline" } else { "still online" }
            );
        }
    }

    /// Whether removing `slot` leaves the machine with something to show (legacy virtual-display notes 8.5).
    ///
    /// 删掉 `slot` 之后机器是否还有画面可显示。还有会话时不删最后一个显示器；笔记本失去
    /// 最后一个显示器会立即睡眠，所以也不删。
    fn can_remove(&self, slot: u8) -> bool {
        let Some(l) = self.live.get(&slot) else {
            return true;
        };
        let others = self.backend.other_displays(l.display_id);
        if others > 0 {
            return true;
        }
        if !self.sessions.is_empty() {
            return false;
        }
        // Losing the last display on a portable sends it into clamshell sleep at
        // once, even under a power assertion (Crisp, measured).
        !self.backend.has_battery()
    }

    /// Makes the live displays match the demand. The only place that creates or destroys them.
    ///
    /// 让现有的显示器与需求一致，是创建和销毁的唯一入口。会话需求创建失败后清掉该需求，
    /// 不无限重试；持久需求保留，下次再试。
    fn reconcile(&mut self) {
        let configs = load_configs();
        // Persistent demand follows the config.
        for s in 1..=MAX_SLOTS {
            let persistent = configs.iter().any(|c| c.slot == s && c.persistent);
            let set = self.demand.entry(s).or_default();
            if persistent {
                set.insert(Source::Persistent);
            } else {
                set.remove(&Source::Persistent);
            }
        }
        for s in 1..=MAX_SLOTS {
            let want = self.demand.get(&s).map(|d| !d.is_empty()).unwrap_or(false);
            let cfg = configs.iter().find(|c| c.slot == s).cloned();
            let have = self.live.contains_key(&s);
            match (want, have, cfg) {
                (true, false, Some(c)) => {
                    if self.create(&c).is_err() {
                        // Do not retry a failing session request forever.
                        if let Some(d) = self.demand.get_mut(&s) {
                            d.retain(|x| matches!(x, Source::Persistent));
                        }
                    }
                }
                (true, false, None) => {
                    if let Some(d) = self.demand.get_mut(&s) {
                        d.clear();
                    }
                }
                (false, true, _) | (true, true, None) => {
                    if self.can_remove(s) {
                        self.destroy(s);
                    } else {
                        log::info!("vdisplay: keeping slot {}: it is the last display", s);
                    }
                }
                (true, true, Some(c)) => {
                    let live = self.live.get(&s).cloned();
                    if let Some(l) = live {
                        if l.cfg.w != c.w
                            || l.cfg.h != c.h
                            || l.cfg.hidpi != c.hidpi
                            || l.cfg.refresh != c.refresh
                        {
                            self.reshape(s, &c);
                        } else if l.cfg != c {
                            // name/persistent/follow only: no display change
                            if let Some(x) = self.live.get_mut(&s) {
                                x.cfg = c;
                            }
                        }
                    }
                }
                (false, false, _) => {}
            }
        }
    }

    /// Changes a live slot to `c` by creating it again with the same identity: the modes
    /// are fixed when a display is created (legacy virtual-display notes 8.5).
    ///
    /// 可用的分辨率在创建时就定死了，换尺寸只能重建；沿用同一身份，macOS 记住的排列不丢。
    fn reshape(&mut self, slot: u8, c: &SlotConfig) {
        // A display only offers the modes declared at creation, which are derived
        // from the target size, so a new size means recreating it with the same
        // identity (macOS keeps its arrangement per identity).
        let Some(old) = self.live.remove(&slot) else {
            return;
        };
        log::info!(
            "vdisplay: slot {} recreate {} -> {}",
            slot,
            old.cfg.label(),
            c.label()
        );
        self.backend.destroy(old.display_id, false);
        let _ = self.create(c);
    }

    fn status_value(&mut self) -> serde_json::Value {
        let supported = supported_reason(self);
        let configs = load_configs();
        let slots: Vec<serde_json::Value> = configs
            .iter()
            .map(|c| {
                let live = self.live.get(&c.slot);
                let sources: Vec<&str> = self
                    .demand
                    .get(&c.slot)
                    .map(|d| {
                        d.iter()
                            .map(|s| match s {
                                Source::Persistent => "persistent",
                                Source::Local => "local",
                                Source::Session(_) => "session",
                            })
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect()
                    })
                    .unwrap_or_default();
                serde_json::json!({
                    "slot": c.slot, "name": c.name, "w": c.w, "h": c.h, "hidpi": c.hidpi,
                    "refresh": c.refresh, "persistent": c.persistent, "follow": c.follow,
                    "label": c.label(),
                    "active": live.is_some(),
                    "display_id": live.map(|l| l.display_id).unwrap_or(0),
                    "sources": sources,
                })
            })
            .collect();
        let reclaim_in = self
            .reclaim_at
            .map(|t| t.saturating_duration_since(Instant::now()).as_secs());
        serde_json::json!({
            "supported": supported.is_ok(),
            "reason": supported.err().unwrap_or_default(),
            "probe": self.probe.as_ref().map(|p| p.1.clone()).unwrap_or_default(),
            "headless": is_headless(),
            "sessions": self.sessions.len(),
            "reclaim_in": reclaim_in,
            "options": {
                "headless": opt_bool(OPT_HEADLESS, true),
                "allow_remote": opt_bool(OPT_ALLOW_REMOTE, true),
                "hidpi": opt_bool(OPT_HIDPI, true),
                "keep": keep_secs(),
            },
            "max_slots": MAX_SLOTS,
            "slots": slots,
        })
    }

    fn first_free_slot(configs: &[SlotConfig]) -> Option<u8> {
        (1..=MAX_SLOTS).find(|s| !configs.iter().any(|c| c.slot == *s))
    }
}

// ------------------------------------------------------------------ public API

/// Start the manager in `--server`: create persistent displays; the actor's
/// 1 s tick runs the reclaim timer from then on. Safe to call more than once.
///
/// 在 `--server` 里启动管理：先丢掉上次异常退出留下的“第二屏”，再创建持久的显示器。
pub fn init() {
    actor().post(|m| {
        if m.inited {
            return;
        }
        m.inited = true;
        // Let WindowServer settle after login before creating anything (Crisp).
        std::thread::sleep(Duration::from_millis(800));
        if let Err(e) = supported_reason(m) {
            log::info!("vdisplay: unavailable: {}", e);
            return;
        }
        // A second-screen slot only lives as long as its session.
        let mut configs = load_configs();
        let before = configs.len();
        configs.retain(|c| c.name != SECOND_SCREEN_NAME);
        if configs.len() != before {
            log::info!(
                "vdisplay: dropped {} leftover second-screen slot(s)",
                before - configs.len()
            );
            save_configs(&configs);
        }
        m.reconcile();
    });
}

/// Every second on the actor (idle rounds): reclaim session displays.
///
/// 每秒一次：到期且没有会话时，回收会话需求的显示器。
fn tick(m: &mut Manager) {
    if !m.inited {
        return;
    }
    if let Some(t) = m.reclaim_at {
        if Instant::now() >= t && m.sessions.is_empty() {
            log::info!("vdisplay: reclaiming session displays");
            for d in m.demand.values_mut() {
                d.retain(|s| !matches!(s, Source::Session(_)));
            }
            m.reclaim_at = None;
            m.reconcile();
        }
    }
}

/// Called before the display list is built for a new remote session.
/// Returns the display id the session should start on, if any (decisions 1-3).
/// Blocks until the actor has done it (a create takes up to ~3.5 s): the
/// connection runs it in spawn_blocking with a timeout.
///
/// 建立显示器列表之前调用，返回会话应当从哪个显示器开始。会阻塞（创建最长约 3.5 秒），
/// 调用方要放进 spawn_blocking 并加超时。
pub fn on_login(conn_id: i32, cdi: Option<ClientDisplayInfo>) -> Option<u32> {
    actor()
        .call(move |m| on_login_in(m, conn_id, cdi.as_ref()))
        .unwrap_or_else(|e| {
            log::warn!("vdisplay: login of conn {}: {}", conn_id, e);
            None
        })
}

fn on_login_in(m: &mut Manager, conn_id: i32, cdi: Option<&ClientDisplayInfo>) -> Option<u32> {
    if let Err(e) = supported_reason(m) {
        log::debug!("vdisplay: unavailable for conn {}: {}", conn_id, e);
        return None;
    }
    m.sessions.insert(conn_id);
    m.reclaim_at = None;
    let (tw, th, thidpi) = resolve_target(cdi, opt_bool(OPT_HIDPI, true));
    m.targets.insert(conn_id, (tw, th, thidpi));
    if let Some(c) = cdi.filter(|c| c.second_screen) {
        return second_screen_login(m, conn_id, (tw, th, thidpi), c.placement);
    }
    log::info!(
        "vdisplay: conn {} controller {:?} -> target {}x{} hidpi={}",
        conn_id,
        cdi.map(|c| (c.width, c.height, c.scale)),
        tw,
        th,
        thidpi
    );
    let mut configs = load_configs();
    let sole = m.sessions.len() == 1;
    if let Some(p) = configs.iter_mut().find(|c| c.persistent) {
        // Only follow a controller that told us its size: an old client sends
        // nothing, and resizing to the default would just undo the last choice.
        let told = cdi.map(|c| c.width > 0 && c.height > 0).unwrap_or(false);
        if sole && told && p.follow && (p.w, p.h, p.hidpi) != (tw, th, thidpi) {
            log::info!("vdisplay: slot {} follows controller {}x{}", p.slot, tw, th);
            p.resize(tw, th, opt_bool(OPT_HIDPI, true));
            let slot = p.slot;
            save_configs(&configs);
            m.reconcile();
            return m.live.get(&slot).map(|l| l.display_id);
        }
        let slot = p.slot;
        m.reconcile();
        return m.live.get(&slot).map(|l| l.display_id);
    }
    if is_headless() && opt_bool(OPT_HEADLESS, true) {
        let slot = Manager::first_free_slot(&configs).unwrap_or(1);
        configs.retain(|c| c.slot != slot);
        let mut c = SlotConfig::for_target(slot, (tw, th, thidpi));
        c.persistent = true;
        c.follow = true;
        log::info!(
            "vdisplay: headless, creating persistent slot {} {}",
            slot,
            c.label()
        );
        configs.push(c);
        configs.sort_by_key(|c| c.slot);
        save_configs(&configs);
        m.reconcile();
        return m.live.get(&slot).map(|l| l.display_id);
    }
    None
}

/// Where to put a second screen of size (w, h) next to `main` (x, y, w, h), all in
/// points. placement: 0 right, 1 left, 2 above, 3 below; top or left edges aligned.
pub fn second_screen_origin(
    main: (i32, i32, i32, i32),
    w: i32,
    h: i32,
    placement: i32,
) -> (i32, i32) {
    let (mx, my, mw, mh) = main;
    match placement {
        1 => (mx - w, my),
        2 => (mx, my - h),
        3 => (mx, my + mh),
        _ => (mx + mw, my),
    }
}

/// legacy 1.6.0: a dedicated display the size of the
/// controller's screen, next to the main display, for this session only.
///
/// 给这个会话单独建一个与控制端屏幕一样大的显示器，放在主屏旁边，会话结束就删。关闭了
/// “允许远程更改”时不建。
fn second_screen_login(
    m: &mut Manager,
    conn_id: i32,
    target: (u32, u32, bool),
    placement: i32,
) -> Option<u32> {
    if !opt_bool(OPT_ALLOW_REMOTE, true) {
        log::info!(
            "vdisplay: second screen refused for conn {}: remote changes disabled",
            conn_id
        );
        return None;
    }
    let mut configs = load_configs();
    // A free slot, else one that is neither persistent nor in use.
    let slot = Manager::first_free_slot(&configs).or_else(|| {
        configs
            .iter()
            .find(|c| !c.persistent && !m.live.contains_key(&c.slot))
            .map(|c| c.slot)
    });
    let Some(slot) = slot else {
        log::warn!(
            "vdisplay: second screen for conn {}: all {} slots busy",
            conn_id,
            MAX_SLOTS
        );
        return None;
    };
    let (w, h, hidpi) = target;
    configs.retain(|c| c.slot != slot);
    let mut c = SlotConfig::for_target(slot, (w, h, hidpi));
    c.name = SECOND_SCREEN_NAME.to_owned();
    log::info!(
        "vdisplay: conn {} second screen, slot {} {} placement {}",
        conn_id,
        slot,
        c.label(),
        placement
    );
    configs.push(c);
    configs.sort_by_key(|c| c.slot);
    save_configs(&configs);
    m.demand
        .entry(slot)
        .or_default()
        .insert(Source::Session(conn_id));
    m.second.insert(conn_id, slot);
    m.reconcile();
    let did = m.live.get(&slot).map(|l| l.display_id)?;
    m.backend.place(did, placement);
    Some(did)
}

/// Called when a remote connection ends; `remote_left` is the number still open.
/// Runs from a destructor (connection.rs), so it only queues the work.
///
/// 在析构函数里调用，只排队，不等待。第二屏立即删除，其余会话显示器过保留时间再回收。
pub fn on_conn_closed(conn_id: i32, remote_left: usize) {
    actor().post(move |m| on_conn_closed_in(m, conn_id, remote_left));
}

fn on_conn_closed_in(m: &mut Manager, conn_id: i32, remote_left: usize) {
    m.targets.remove(&conn_id);
    // A second screen goes away with its session, at once: windows left on a
    // display nobody can see are worse than a reconnect re-creating it.
    if let Some(slot) = m.second.remove(&conn_id) {
        log::info!(
            "vdisplay: conn {} ended, removing second screen slot {}",
            conn_id,
            slot
        );
        if let Some(d) = m.demand.get_mut(&slot) {
            d.retain(|s| *s != Source::Session(conn_id));
        }
        let mut configs = load_configs();
        configs.retain(|c| !(c.slot == slot && c.name == SECOND_SCREEN_NAME));
        save_configs(&configs);
        m.reconcile();
    }
    if !m.sessions.remove(&conn_id) && remote_left > 0 {
        return;
    }
    if remote_left == 0 {
        m.sessions.clear();
        let keep = keep_secs();
        let has_session_demand = m
            .demand
            .values()
            .any(|d| d.iter().any(|s| matches!(s, Source::Session(_))));
        if has_session_demand && keep >= 0 {
            m.reclaim_at = Some(Instant::now() + Duration::from_secs(keep as u64));
            log::info!("vdisplay: last session closed, reclaim in {} s", keep);
        }
    }
}

/// Toolbar `ToggleVirtualDisplay` (slot 1..=4, or -1 for all session displays).
pub fn toggle(conn_id: i32, slot: i32, on: bool) -> Result<(), String> {
    actor().call(move |m| toggle_in(m, conn_id, slot, on))?
}

fn toggle_in(m: &mut Manager, conn_id: i32, slot: i32, on: bool) -> Result<(), String> {
    supported_reason(m)?;
    if !opt_bool(OPT_ALLOW_REMOTE, true) {
        return Err("mac_vd_remote_disabled_tip".to_owned());
    }
    let mut configs = load_configs();
    if slot == -1 {
        if on {
            return Err("invalid".to_owned());
        }
        for d in m.demand.values_mut() {
            d.retain(|s| !matches!(s, Source::Session(_) | Source::Local));
        }
        m.reconcile();
        return Ok(());
    }
    if slot < 1 || slot > MAX_SLOTS as i32 {
        return Err(format!("bad slot {}", slot));
    }
    let slot = slot as u8;
    if on {
        if !configs.iter().any(|c| c.slot == slot) {
            // New displays take the requesting controller's size.
            let (w, h, hidpi) = m
                .targets
                .get(&conn_id)
                .cloned()
                .unwrap_or_else(|| resolve_target(None, opt_bool(OPT_HIDPI, true)));
            configs.push(SlotConfig::for_target(slot, (w, h, hidpi)));
            configs.sort_by_key(|c| c.slot);
            save_configs(&configs);
        }
        m.demand
            .entry(slot)
            .or_default()
            .insert(Source::Session(conn_id));
    } else {
        if configs.iter().any(|c| c.slot == slot && c.persistent) {
            return Err("mac_vd_persistent_tip".to_owned());
        }
        if let Some(d) = m.demand.get_mut(&slot) {
            d.retain(|s| !matches!(s, Source::Session(_) | Source::Local));
        }
        if m.live.contains_key(&slot) && !m.can_remove(slot) {
            return Err("mac_vd_last_display_tip".to_owned());
        }
    }
    m.reconcile();
    if on && !m.live.contains_key(&slot) {
        return Err("Failed to create the virtual display".to_owned());
    }
    Ok(())
}

/// `ChangeResolution` for one of our displays. False = not ours, use the
/// normal path. True = queued on the actor (the connection's message loop
/// must not wait for a recreate); failures are logged.
pub fn set_resolution(display_id: u32, w: u32, h: u32) -> bool {
    if !snapshot().live.iter().any(|(_, d)| *d == display_id) {
        return false;
    }
    actor().post(move |m| match set_resolution_in(m, display_id, w, h) {
        Some(Err(e)) => log::error!(
            "vdisplay: change resolution of {} failed: {}",
            display_id,
            e
        ),
        Some(Ok(())) => log::info!("vdisplay: display {} now {}x{}", display_id, w, h),
        None => log::warn!("vdisplay: display {} is no longer ours", display_id),
    });
    true
}

fn set_resolution_in(
    m: &mut Manager,
    display_id: u32,
    w: u32,
    h: u32,
) -> Option<Result<(), String>> {
    let slot = m
        .live
        .iter()
        .find(|(_, l)| l.display_id == display_id)
        .map(|(s, _)| *s)?;
    if w < 640 || h < 480 || w > PIXEL_CAP.0 || h > PIXEL_CAP.1 {
        return Some(Err(format!("unsupported resolution {}x{}", w, h)));
    }
    let mut configs = load_configs();
    let Some(c) = configs.iter_mut().find(|c| c.slot == slot) else {
        return Some(Err("slot has no config".to_owned()));
    };
    c.resize(w, h, c.wants_hidpi());
    c.follow = false; // an explicit choice wins over following the controller
    save_configs(&configs);
    m.reconcile();
    let ok = m
        .live
        .get(&slot)
        .map(|l| l.cfg.w == w & !1 && l.cfg.h == h & !1)
        .unwrap_or(false);
    Some(if ok {
        Ok(())
    } else {
        Err("resolution change failed".to_owned())
    })
}

/// Peer-info additions for the controlling side (legacy virtual-display notes 8.6).
/// Reads the snapshot only: every login calls this, and it must never wait
/// behind a create. Before the first probe it reports nothing, like an
/// unsupported Mac.
///
/// 每次登录都会调用，只读快照，绝不等待创建；第一次探测完成之前当作不支持。
pub fn platform_additions() -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    let snap = snapshot();
    if !matches!(snap.supported, Some(Ok(()))) {
        return map;
    }
    let configs = load_configs();
    let live: Vec<u8> = snap.live.iter().map(|(s, _)| *s).collect();
    let slots: Vec<serde_json::Value> = (1..=MAX_SLOTS)
        .map(|s| {
            let c = configs.iter().find(|c| c.slot == s);
            serde_json::json!({
                "slot": s,
                "label": c.map(|c| c.label()).unwrap_or_default(),
                "active": live.contains(&s),
                "persistent": c.map(|c| c.persistent).unwrap_or(false),
            })
        })
        .collect();
    map.insert("idd_impl".into(), serde_json::json!(IDD_IMPL));
    // legacy 1.6.0: the controller offers "become a second screen".
    map.insert(
        "qrd_second_screen".into(),
        serde_json::json!(opt_bool(OPT_ALLOW_REMOTE, true) as i32),
    );
    map.insert("rustdesk_virtual_displays".into(), serde_json::json!(live));
    map.insert("mac_vd_slots".into(), serde_json::json!(slots));
    map.insert(
        "mac_vd_allow_remote".into(),
        serde_json::json!(opt_bool(OPT_ALLOW_REMOTE, true)),
    );
    map
}

/// Status JSON (legacy virtual-display notes 8.2). Never blocks: the tray calls this on the main thread.
pub fn status_json_cached() -> String {
    snapshot().status.clone()
}

/// Status JSON for the settings page / CLI: the snapshot, which the actor
/// refreshes after every job and every second, so it does not wait behind a
/// create either. Only before the actor's first round does it ask the actor.
pub fn status_json() -> String {
    let s = snapshot();
    if !s.status.is_empty() {
        return s.status.clone();
    }
    actor()
        .call(|m| m.status_value().to_string())
        .unwrap_or_default()
}

#[derive(Deserialize, Default)]
struct Cmd {
    cmd: String,
    #[serde(default)]
    slot: Option<serde_json::Value>,
    name: Option<String>,
    w: Option<u32>,
    h: Option<u32>,
    hidpi: Option<bool>,
    refresh: Option<u32>,
    persistent: Option<bool>,
    follow: Option<bool>,
    key: Option<String>,
    value: Option<String>,
}

fn validate_size(w: u32, h: u32, hidpi: bool) -> Result<bool, String> {
    if w < 640 || h < 480 || w > PIXEL_CAP.0 || h > PIXEL_CAP.1 {
        return Err(format!("unsupported resolution {}x{}", w, h));
    }
    Ok(hidpi && w * 2 <= PIXEL_CAP.0 && h * 2 <= PIXEL_CAP.1)
}

/// Local management command (legacy virtual-display notes 8.2). Returns a short result text.
pub fn command(json: &str) -> Result<String, String> {
    let c: Cmd = serde_json::from_str(json).map_err(|e| format!("bad command: {}", e))?;
    actor().call(move |m| command_in(m, c))?
}

fn command_in(m: &mut Manager, c: Cmd) -> Result<String, String> {
    if c.cmd != "opt" {
        supported_reason(m)?;
    }
    let mut configs = load_configs();
    let slot_num = |v: &Option<serde_json::Value>| -> Option<u8> {
        v.as_ref()
            .and_then(|x| {
                x.as_u64()
                    .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
            })
            .filter(|s| *s >= 1 && *s <= MAX_SLOTS as u64)
            .map(|s| s as u8)
    };
    let all = c.slot.as_ref().and_then(|v| v.as_str()) == Some("all");
    let res = match c.cmd.as_str() {
        "on" => {
            let s = slot_num(&c.slot).ok_or("slot required")?;
            if !configs.iter().any(|x| x.slot == s) {
                let (w, h, hidpi) = resolve_target(None, opt_bool(OPT_HIDPI, true));
                configs.push(SlotConfig::for_target(s, (w, h, hidpi)));
                configs.sort_by_key(|x| x.slot);
                save_configs(&configs);
            }
            m.demand.entry(s).or_default().insert(Source::Local);
            m.reconcile();
            if m.live.contains_key(&s) {
                Ok(format!("slot {} on", s))
            } else {
                Err(format!("slot {} failed to start", s))
            }
        }
        "off" => {
            let targets: Vec<u8> = if all {
                (1..=MAX_SLOTS).collect()
            } else {
                vec![slot_num(&c.slot).ok_or("slot required")?]
            };
            let mut refused = vec![];
            for s in targets {
                if configs.iter().any(|x| x.slot == s && x.persistent) {
                    if !all {
                        refused.push(format!("slot {} is persistent", s));
                    }
                    continue;
                }
                if let Some(d) = m.demand.get_mut(&s) {
                    d.retain(|x| matches!(x, Source::Persistent));
                }
            }
            m.reconcile();
            if refused.is_empty() {
                Ok("off".to_owned())
            } else {
                Err(refused.join("; "))
            }
        }
        "add" => {
            let s = Manager::first_free_slot(&configs).ok_or("all slots are in use")?;
            let w = c.w.unwrap_or(DEFAULT_LOGICAL.0);
            let h = c.h.unwrap_or(DEFAULT_LOGICAL.1);
            let want = c.hidpi.unwrap_or(true);
            let hidpi = validate_size(w, h, want)?;
            let mut n = SlotConfig::new(s, w & !1, h & !1, hidpi);
            n.hidpi_held = want && !hidpi;
            if let Some(name) = c.name.filter(|x| !x.trim().is_empty()) {
                n.name = name;
            }
            n.refresh = match c.refresh {
                Some(30) => 30,
                _ => 60,
            };
            n.persistent = c.persistent.unwrap_or(false);
            n.follow = c.follow.unwrap_or(false);
            configs.push(n);
            configs.sort_by_key(|x| x.slot);
            save_configs(&configs);
            m.reconcile();
            Ok(format!("slot {} added", s))
        }
        "set" => {
            let s = slot_num(&c.slot).ok_or("slot required")?;
            let x = configs
                .iter_mut()
                .find(|x| x.slot == s)
                .ok_or(format!("slot {} not configured", s))?;
            if let Some(name) = c.name {
                x.name = if name.trim().is_empty() {
                    default_name(s)
                } else {
                    name
                };
            }
            let w = c.w.unwrap_or(x.w);
            let h = c.h.unwrap_or(x.h);
            let want = c.hidpi.unwrap_or(x.wants_hidpi());
            validate_size(w, h, want)?;
            x.resize(w, h, want);
            if let Some(r) = c.refresh {
                x.refresh = if r == 30 { 30 } else { 60 };
            }
            if let Some(p) = c.persistent {
                x.persistent = p;
            }
            if let Some(f) = c.follow {
                x.follow = f;
            }
            save_configs(&configs);
            m.reconcile();
            Ok(format!("slot {} updated", s))
        }
        "rm" => {
            let s = slot_num(&c.slot).ok_or("slot required")?;
            if !configs.iter().any(|x| x.slot == s) {
                return Err(format!("slot {} not configured", s));
            }
            if m.live.contains_key(&s) && !m.can_remove(s) {
                return Err("mac_vd_last_display_tip".to_owned());
            }
            if let Some(d) = m.demand.get_mut(&s) {
                d.clear();
            }
            configs.retain(|x| x.slot != s);
            save_configs(&configs);
            m.reconcile();
            Ok(format!("slot {} removed", s))
        }
        "opt" => {
            let key = c.key.ok_or("key required")?;
            let value = c.value.unwrap_or_default();
            let (k, v) = match key.as_str() {
                "headless" => (OPT_HEADLESS, yn(&value)?),
                "allow-remote" | "allow_remote" => (OPT_ALLOW_REMOTE, yn(&value)?),
                "hidpi" => (OPT_HIDPI, yn(&value)?),
                "keep" => {
                    let n: i64 = value.parse().map_err(|_| "keep must be seconds or -1")?;
                    (OPT_KEEP, n.max(-1).to_string())
                }
                _ => return Err(format!("unknown option {}", key)),
            };
            Config::set_option(k.to_owned(), v);
            Ok("ok".to_owned())
        }
        other => Err(format!("unknown command {}", other)),
    };
    res
}

fn yn(v: &str) -> Result<String, String> {
    match v.to_ascii_lowercase().as_str() {
        "y" | "yes" | "on" | "true" | "1" => Ok("Y".to_owned()),
        "n" | "no" | "off" | "false" | "0" => Ok("N".to_owned()),
        _ => Err(format!("expected on/off, got {}", v)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------- actor

    #[derive(Default)]
    struct Probe {
        jobs: Vec<u32>,
        idle: u32,
        // Per executor, not a shared static: tests run in parallel and every
        // executor's idle rounds call `after`, so a static was overwritten with
        // 0 by other tests (it failed every run once the suite got slower).
        published: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }

    fn idle(p: &mut Probe) {
        p.idle += 1;
    }

    fn after(p: &mut Probe) {
        p.published
            .store(p.jobs.len() as u32, std::sync::atomic::Ordering::SeqCst);
    }

    fn exec() -> Executor<Probe> {
        exec_with(Probe::default())
    }

    fn exec_with(p: Probe) -> Executor<Probe> {
        Executor::spawn("vd-test", p, Duration::from_millis(50), idle, after)
    }

    #[test]
    fn post_does_not_wait_and_jobs_run_in_order() {
        let e = exec();
        let (go, wait) = mpsc::channel();
        let (done, seen) = mpsc::channel();
        e.post(move |p| {
            // Without the signal there is nothing sent below.
            if wait.recv_timeout(Duration::from_secs(20)).is_ok() {
                done.send(()).ok();
            }
            p.jobs.push(1);
        });
        e.post(|p| p.jobs.push(2));
        // Both came back although the first job cannot end before this.
        go.send(()).expect("post waited");
        seen.recv().expect("post waited");
        let order = e.call(|p| {
            p.jobs.push(3);
            p.jobs.clone()
        });
        assert_eq!(order.unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn a_waiting_caller_can_give_up_while_the_job_finishes() {
        let e = std::sync::Arc::new(exec());
        let e2 = e.clone();
        let (tx, rx) = mpsc::channel();
        // Like connection.rs: the login waits at most a bounded time.
        std::thread::spawn(move || {
            let r = e2.call(|p| {
                std::thread::sleep(Duration::from_millis(400));
                p.jobs.push(7);
                7
            });
            let _ = tx.send(r);
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "should still be running"
        );
        // The work is not lost: the next call sees it.
        assert_eq!(e.call(|p| p.jobs.clone()).unwrap(), vec![7]);
        assert_eq!(rx.recv().unwrap().unwrap(), 7);
    }

    #[test]
    fn a_panicking_job_does_not_stop_the_actor() {
        let e = exec();
        e.post(|_| panic!("boom"));
        assert_eq!(
            e.call(|p| {
                p.jobs.push(9);
                p.jobs.len()
            })
            .unwrap(),
            1
        );
    }

    #[test]
    fn idle_rounds_tick_and_publish() {
        let published = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let e = exec_with(Probe {
            published: published.clone(),
            ..Default::default()
        });
        std::thread::sleep(Duration::from_millis(250));
        let n = e.call(|p| p.idle).unwrap();
        assert!(n >= 2, "idle ran {} times", n);
        e.call(|p| p.jobs.push(1)).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(published.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    #[test]
    fn readers_never_wait_behind_a_slow_job() {
        // The snapshot is what platform_additions() and the tray read: it must
        // answer while the actor is busy with a create.
        let e = exec();
        e.post(|_| std::thread::sleep(Duration::from_millis(500)));
        let t = Instant::now();
        let _ = platform_additions();
        let _ = status_json_cached();
        assert!(
            t.elapsed() < Duration::from_millis(50),
            "a reader waited {:?}",
            t.elapsed()
        );
    }

    fn cdi(w: i32, h: i32) -> ClientDisplayInfo {
        ClientDisplayInfo {
            width: w,
            height: h,
            scale: 1.0,
            ..Default::default()
        }
    }

    #[test]
    fn second_screen_placement() {
        let main = (0, 0, 2560, 1440);
        assert_eq!(second_screen_origin(main, 1920, 1080, 0), (2560, 0));
        assert_eq!(second_screen_origin(main, 1920, 1080, 1), (-1920, 0));
        assert_eq!(second_screen_origin(main, 1920, 1080, 2), (0, -1080));
        assert_eq!(second_screen_origin(main, 1920, 1080, 3), (0, 1440));
        assert_eq!(second_screen_origin(main, 1920, 1080, 9), (2560, 0));
    }

    #[test]
    fn target_from_controller() {
        assert_eq!(
            resolve_target(Some(&cdi(1920, 1080)), true),
            (1920, 1080, true)
        );
        assert_eq!(
            resolve_target(Some(&cdi(1280, 832)), true),
            (1280, 832, true)
        );
        // 4K at 100%: 2x would exceed the cap, so 1x
        assert_eq!(
            resolve_target(Some(&cdi(3840, 2160)), true),
            (3840, 2160, false)
        );
        // no controller info
        assert_eq!(resolve_target(None, true), (1920, 1080, true));
        assert_eq!(resolve_target(None, false), (1920, 1080, false));
        // phone held upright, logical 412x915: landscape and scaled up to the minimum
        let (w, h, hi) = resolve_target(Some(&cdi(412, 915)), true);
        assert!(w >= 1024 && h >= 640 && w > h && hi, "{w}x{h}");
        assert!(((w as f64 / h as f64) - 915.0 / 412.0).abs() < 0.02);
        // odd sizes become even
        assert_eq!(
            resolve_target(Some(&cdi(1513, 983)), true),
            (1512, 982, true)
        );
        // huge: scaled into the cap keeping the aspect
        let (w, h, hi) = resolve_target(Some(&cdi(7680, 4320)), true);
        assert!(!hi && w <= PIXEL_CAP.0 && h <= PIXEL_CAP.1, "{w}x{h}");
    }

    #[test]
    fn hidpi_choice_survives_a_size_that_is_too_big() {
        let mut c = SlotConfig::new(1, 1920, 1080, true);
        // 100% of a 4K screen: twice that is over the cap, so 1x.
        c.resize(3840, 2160, c.wants_hidpi());
        assert_eq!((c.w, c.h, c.hidpi), (3840, 2160, false));
        // It survives a restart of the service in between.
        let json = serde_json::to_string(&c).unwrap();
        let mut c: SlotConfig = serde_json::from_str(&json).unwrap();
        c.resize(1920, 1080, c.wants_hidpi());
        assert_eq!((c.w, c.h, c.hidpi, c.hidpi_held), (1920, 1080, true, false));

        // Turned off by the user: stays off at every size.
        let mut c = SlotConfig::new(1, 1920, 1080, false);
        c.resize(3840, 2160, c.wants_hidpi());
        c.resize(1920, 1080, c.wants_hidpi());
        assert!(!c.hidpi && !c.hidpi_held);
        // A file written by an older version says nothing about it.
        let c: SlotConfig =
            serde_json::from_str(r#"{"slot":1,"w":3840,"h":2160,"hidpi":false}"#).unwrap();
        assert!(!c.wants_hidpi());
    }

    #[test]
    fn config_roundtrip_defaults() {
        let v: Vec<SlotConfig> = serde_json::from_str(r#"[{"slot":2,"w":1600,"h":900}]"#).unwrap();
        assert_eq!(v[0].refresh, 60);
        assert!(v[0].hidpi);
        assert!(!v[0].persistent);
        assert_eq!(v[0].label(), "1600×900 HiDPI");
    }
}
