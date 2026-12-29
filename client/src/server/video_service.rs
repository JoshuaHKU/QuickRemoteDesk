// 24FPS (actually 23.976FPS) is what video professionals ages ago determined to be the
// slowest playback rate that still looks smooth enough to feel real.
// Our eyes can see a slight difference and even though 30FPS actually shows
// more information and is more realistic.
// 60FPS is commonly used in game, teamviewer 12 support this for video editing user.

// how to capture with mouse cursor:
// https://docs.microsoft.com/zh-cn/windows/win32/direct3ddxgi/desktop-dup-api?redirectedfrom=MSDN

// RECORD: The following Project has implemented audio capture, hardware codec and mouse cursor drawn.
// https://github.com/PHZ76/DesktopSharing

// dxgi memory leak issue
// https://stackoverflow.com/questions/47801238/memory-leak-in-creating-direct2d-device
// but per my test, it is more related to AcquireNextFrame,
// https://forums.developer.nvidia.com/t/dxgi-outputduplication-memory-leak-when-using-nv-but-not-amd-drivers/108582

// to-do:
// https://slhck.info/video/2017/03/01/rate-control.html

#[cfg(any(windows, target_os = "macos"))]
use super::qrd_encode_target;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::qrd_static_refine::{self, StaticRefine};
use super::{
    display_service::check_display_changed,
    qrd_capture_rate::CaptureRate,
    qrd_keyframe::{self, Dropped, KeyframeGate},
    service::ServiceTmpl,
    video_qos::VideoQoS,
    *,
};
#[cfg(windows)]
use super::{
    qrd_encode_speed,
    qrd_encode_target::{Lost, Wanted},
    qrd_encoded_size,
};
#[cfg(target_os = "linux")]
use crate::common::SimpleCallOnReturn;
#[cfg(target_os = "linux")]
use crate::platform::linux::is_x11;
use crate::privacy_mode::{get_privacy_mode_conn_id, INVALID_PRIVACY_MODE_CONN_ID};
#[cfg(windows)]
use crate::{
    platform::windows::is_process_consent_running,
    privacy_mode::{is_current_privacy_mode_impl, PRIVACY_MODE_IMPL_WIN_MAG},
    ui_interface::is_installed,
};
use hbb_common::{
    anyhow::anyhow,
    config,
    tokio::sync::{
        mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
        Mutex as TokioMutex,
    },
};
#[cfg(feature = "hwcodec")]
use scrap::hwcodec::{HwRamEncoder, HwRamEncoderConfig};
#[cfg(feature = "vram")]
use scrap::vram::{VRamEncoder, VRamEncoderConfig};
#[cfg(not(windows))]
use scrap::Capturer;
use scrap::{
    aom::AomEncoderConfig,
    codec::{Encoder, EncoderCfg},
    record::{Recorder, RecorderContext},
    vpxcodec::{VpxEncoderConfig, VpxVideoCodecId},
    CodecFormat, Display, EncodeInput, TraitCapturer, TraitPixelBuffer,
};
#[cfg(windows)]
use std::sync::Once;
use std::{
    collections::HashSet,
    io::ErrorKind::WouldBlock,
    ops::{Deref, DerefMut},
    time::{self, Duration, Instant},
};
#[cfg(target_os = "macos")]
use {
    super::{qrd_capture_health, qrd_h264_size},
    scrap::vtenc::held::HeldSurface,
};

pub const OPTION_REFRESH: &'static str = "refresh";

type FrameFetchedNotifierSender = UnboundedSender<(i32, Option<Instant>)>;
type FrameFetchedNotifierReceiver = Arc<TokioMutex<UnboundedReceiver<(i32, Option<Instant>)>>>;

lazy_static::lazy_static! {
    static ref FRAME_FETCHED_NOTIFIERS: Mutex<HashMap<usize, (FrameFetchedNotifierSender, FrameFetchedNotifierReceiver)>> = Mutex::new(HashMap::default());

    // display_idx -> set of conn id.
    // Used to record which connections need to be notified when
    // 1. A new frame is received from a web client.
    //   Because web client does not send the display index in message `VideoReceived`.
    // 2. The client is closing.
    static ref DISPLAY_CONN_IDS: Arc<Mutex<HashMap<usize, HashSet<i32>>>> = Default::default();
    pub static ref VIDEO_QOS: Arc<Mutex<VideoQoS>> = Default::default();
    pub static ref IS_UAC_RUNNING: Arc<Mutex<bool>> = Default::default();
    pub static ref IS_FOREGROUND_WINDOW_ELEVATED: Arc<Mutex<bool>> = Default::default();
    // LOCAL FORK (fast.6): connections that acknowledge each video frame
    // (LoginRequest.video_ack_required). Only their acks mean "arrived at the
    // client"; for everyone else "fetched" means "handed to our own socket".
    static ref VIDEO_ACK_CONNS: Mutex<HashSet<i32>> = Default::default();
    static ref SCREENSHOTS: Mutex<HashMap<(VideoSource, usize), Screenshot>> = Default::default();
}

struct Screenshot {
    sid: String,
    tx: Sender,
    restore_vram: bool,
}

/// LOCAL FORK (fast.6): record whether a connection acknowledges frames.
pub fn set_conn_video_ack(conn_id: i32, on: bool) {
    let mut set = VIDEO_ACK_CONNS.lock().unwrap();
    if on {
        set.insert(conn_id);
    } else {
        set.remove(&conn_id);
    }
}

/// LOCAL FORK (fast.6): true when there is at least one QoS user and every one
/// of them acknowledges frames -- the precondition for capture downscale, since
/// only fast.5+ clients both ack and are known to stretch a smaller frame to
/// the display size.
#[cfg(target_os = "macos")]
fn all_users_ack() -> bool {
    let acks = VIDEO_ACK_CONNS.lock().unwrap().clone();
    let qos = VIDEO_QOS.lock().unwrap();
    let ids = qos.user_ids();
    !ids.is_empty() && ids.iter().all(|id| acks.contains(id))
}

/// Whether an earlier picture may go out again on Wayland. A locked Mutter screen sends nothing: do
/// not show what was there before.
///
/// Wayland 上能不能把之前的画面再发一次。Mutter 锁屏后不再送画面，不能把锁屏前的画面发给别人。
#[cfg(target_os = "linux")]
fn mutter_live(source: VideoSource) -> bool {
    is_x11()
        || !source.is_monitor()
        || matches!(
            scrap::wayland::pipewire::mutter_session_state(),
            scrap::wayland::mutter::SessionState::Alive
        )
}

/// What `handle_one_frame` returns if the encoder failed on an extra picture of a still screen.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const EXTRA_FAILED: &str = "the encoder failed on an extra picture";

/// LOCAL FORK (fast.6): frames an acknowledging connection may have in flight.
/// 1 reproduces upstream's stop-and-wait; 2 (default) lets the next frame use
/// the round trip the previous one is spending, which on a 235 ms link is the
/// difference between a ~4 fps ceiling and ~8.
fn video_inflight_limit() -> usize {
    Config::get_option("qrd-video-inflight")
        .parse::<usize>()
        // 1.9 congestion response: 3, was 2. With 2 in flight the frame rate is bounded
        // by 2000 / latency_ms (23-30 fps at 65-85 ms) and any KCP
        // retransmission stalls the sender: blocked 72 % of the time in the
        // 98 test. Congestion still drops it to 1 (link_tight).
        .unwrap_or(3)
        .clamp(1, 4)
}

#[inline]
pub fn notify_video_frame_fetched(display_idx: usize, conn_id: i32, frame_tm: Option<Instant>) {
    if let Some(notifier) = FRAME_FETCHED_NOTIFIERS.lock().unwrap().get(&display_idx) {
        notifier.0.send((conn_id, frame_tm)).ok();
    }
}

#[inline]
pub fn notify_video_frame_fetched_by_conn_id(conn_id: i32, frame_tm: Option<Instant>) {
    let vec_display_idx: Vec<usize> = {
        let display_conn_ids = DISPLAY_CONN_IDS.lock().unwrap();
        display_conn_ids
            .iter()
            .filter_map(|(display_idx, conn_ids)| {
                if conn_ids.contains(&conn_id) {
                    Some(*display_idx)
                } else {
                    None
                }
            })
            .collect()
    };
    let notifiers = FRAME_FETCHED_NOTIFIERS.lock().unwrap();
    for display_idx in vec_display_idx {
        if let Some(notifier) = notifiers.get(&display_idx) {
            notifier.0.send((conn_id, frame_tm)).ok();
        }
    }
}

struct InFlight {
    sent: Instant,
    bytes: usize,
    /// Whether its ack says something about the link. Not so for the extra pictures of a still
    /// screen (`qrd_static_refine`), nor for one that left behind such a picture and had to wait
    /// for it: they would pass for congestion, and the next movement would start held back.
    counts: bool,
    /// An extra picture itself. Only this one may keep a later frame from counting: if a frame
    /// that waited did so too, none would count until the queue is empty once.
    extra: bool,
}

struct VideoFrameController {
    display_idx: usize,
    cur: Instant,
    send_conn_ids: HashSet<i32>,
    // LOCAL FORK (fast.6): per connection, frames sent and not yet fetched or
    // acknowledged.
    inflight: HashMap<i32, std::collections::VecDeque<InFlight>>,
    // Per acknowledging connection: when its last ack arrived. For capacity
    // samples, see on_fetched and VideoQoS.
    last_ack: HashMap<i32, Instant>,
    inflight_limit: usize,
    // LOCAL FORK (1.9 congestion response): frames sent in the last PACE_WINDOW, for the
    // send budget (see `pace`), and the budget factor (0 = off).
    sent_window: std::collections::VecDeque<(Instant, usize)>,
    pace_factor: f32,
    paced: Duration,
    paced_logged: Instant,
    /// The longest that an extra picture took to arrive since this was last read.
    extra_took: Option<Duration>,
}

/// LOCAL FORK (1.9 congestion response): window and longest single wait of the send budget.
const PACE_WINDOW: Duration = Duration::from_secs(1);
const PACE_MAX_WAIT: Duration = Duration::from_millis(250);
/// A wait for acks longer than this is told to `VideoQoS` while it lasts.
const TELL_AFTER: Duration = Duration::from_millis(200);

/// `qrd-video-pace` = budget as a multiple of the target bitrate over one
/// second (default 1.5, 0 = off, else 1.0..=4.0).
fn video_pace_factor() -> f32 {
    match Config::get_option("qrd-video-pace").trim().parse::<f32>() {
        Ok(v) if v == 0.0 => 0.0,
        Ok(v) => v.clamp(1.0, 4.0),
        Err(_) => 1.5,
    }
}

/// Connection `id` has received an extra picture, or will not say so any more. How much longer that
/// took than a small frame takes.
fn extra_took(_id: i32, sent: Instant, now: Instant) -> Option<Duration> {
    let floor = VIDEO_QOS.lock().unwrap().link_floor();
    let took = now.duration_since(sent).saturating_sub(floor);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    qrd_static_refine::took(_id, took, now);
    Some(took)
}

impl VideoFrameController {
    fn new(display_idx: usize) -> Self {
        Self {
            display_idx,
            cur: Instant::now(),
            send_conn_ids: HashSet::new(),
            inflight: HashMap::new(),
            last_ack: HashMap::new(),
            inflight_limit: video_inflight_limit(),
            sent_window: Default::default(),
            pace_factor: video_pace_factor(),
            paced: Duration::ZERO,
            paced_logged: Instant::now(),
            extra_took: None,
        }
    }

    /// LOCAL FORK (1.9 congestion response): hold the next capture while more than
    /// `pace_factor` x the target (capped) bitrate went out in the last second.
    ///
    /// VideoToolbox overshoots on bursts of change (window drags at 4K): the
    /// 97 test saw 9-14 Mbps per 2 s against a 3.3 Mbps target, which queued
    /// on the VPN and showed up as 370-720 ms latency. DataRateLimits did not
    /// hold it. Encoded frames cannot be dropped (later frames reference
    /// them), so the budget delays the next capture instead: during a burst
    /// the frame rate drops, the bitrate stays near the target.
    fn pace(&mut self) {
        if self.pace_factor <= 0.0 {
            return;
        }
        let target = {
            let q = VIDEO_QOS.lock().unwrap();
            let b = q.bitrate();
            match q.link_cap_kbps() {
                Some(c) if b > 0 => c.min(b),
                Some(c) => c,
                None => b,
            }
        };
        if target == 0 {
            return;
        }
        let begin = Instant::now();
        loop {
            let wait = self.pace_wait(target, begin, Instant::now());
            if wait.is_zero() {
                break;
            }
            std::thread::sleep(wait);
        }
        self.paced += begin.elapsed();
        if self.paced_logged.elapsed() >= Duration::from_secs(10) {
            if self.paced >= Duration::from_millis(50) {
                log::debug!(
                    "pace: held captures {:?} in the last {:?} (target {} kbps x {})",
                    self.paced,
                    self.paced_logged.elapsed(),
                    target,
                    self.pace_factor
                );
            }
            self.paced = Duration::ZERO;
            self.paced_logged = Instant::now();
        }
    }

    /// How long to sleep before the budget is looked at again, held since `begin`; zero: no longer.
    ///
    /// 发送限速下的单次等待时长：按 `PACE_WINDOW` 滑窗统计已发字节，超出 `target_kbps * pace_factor` 预算时
    /// 返回 5 毫秒让调用者睡后再看，预算内或本次连续已等待满 `PACE_MAX_WAIT`（自 `begin` 起算）时返回 0 放行。
    /// 防止把码率预算变成对采集线程的无限阻塞；调用者保证 `target_kbps` 非 0、`begin` 为本次等待起点。
    fn pace_wait(&mut self, target_kbps: u32, begin: Instant, now: Instant) -> Duration {
        let budget_bits = target_kbps as f64 * 1000.0 * self.pace_factor as f64;
        while matches!(self.sent_window.front(), Some((t, _)) if now.duration_since(*t) > PACE_WINDOW)
        {
            self.sent_window.pop_front();
        }
        let bits: f64 = self.sent_window.iter().map(|x| x.1 as f64 * 8.0).sum();
        if bits <= budget_bits || now.duration_since(begin) >= PACE_MAX_WAIT {
            Duration::ZERO
        } else {
            Duration::from_millis(5)
        }
    }

    fn reset(&mut self) {
        self.send_conn_ids.clear();
    }

    /// Record a frame of `bytes` sent to `conn_ids` at `tm`.
    fn set_send(&mut self, tm: Instant, conn_ids: HashSet<i32>, bytes: usize) {
        self.record_send(tm, conn_ids, bytes, false)
    }

    /// An extra picture of a still screen. It takes a place in flight, but the link is not judged
    /// by it, and it does not hold the next capture.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn set_send_extra(&mut self, tm: Instant, conn_ids: HashSet<i32>, bytes: usize) {
        self.record_send(tm, conn_ids, bytes, true)
    }

    fn record_send(&mut self, tm: Instant, conn_ids: HashSet<i32>, bytes: usize, extra: bool) {
        if !conn_ids.is_empty() {
            self.cur = tm;
            // Forget connections that are no longer subscribed.
            self.inflight.retain(|id, _| conn_ids.contains(id));
            self.last_ack.retain(|id, _| conn_ids.contains(id));
            for id in conn_ids.iter() {
                let q = self.inflight.entry(*id).or_default();
                let counts = !extra && q.iter().all(|x| !x.extra);
                q.push_back(InFlight {
                    sent: tm,
                    bytes,
                    counts,
                    extra,
                });
            }
            if !extra {
                self.sent_window.push_back((tm, bytes));
            }
            self.send_conn_ids = conn_ids;
            self.publish_conn_ids();
        }
    }

    /// Whether everything sent has arrived.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn all_acked(&self) -> bool {
        self.inflight.values().all(|q| q.is_empty())
    }

    /// Route acks (which carry no display index) to this display for every
    /// connection that still has a frame in flight here. Upstream removed the
    /// entry right after each wait; with more than one frame in flight an ack
    /// can legitimately arrive after the wait ended, and must not be dropped.
    fn publish_conn_ids(&self) {
        let ids: HashSet<i32> = self
            .inflight
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .map(|(id, _)| *id)
            .collect();
        let mut map = DISPLAY_CONN_IDS.lock().unwrap();
        if ids.is_empty() {
            map.remove(&self.display_idx);
        } else {
            map.insert(self.display_idx, ids);
        }
    }

    /// Connection `id` fetched (or, if it acknowledges, received) its oldest
    /// in-flight frame. For acknowledging connections this also feeds a
    /// latency sample, and a capacity sample when the frame was back-to-back,
    /// to `VideoQoS::link_ack`.
    fn on_fetched(&mut self, id: i32, ack_conns: &HashSet<i32>) {
        let Some(InFlight {
            sent,
            bytes,
            counts,
            extra,
        }) = self.inflight.get_mut(&id).and_then(|q| q.pop_front())
        else {
            return;
        };
        if !ack_conns.contains(&id) {
            return;
        }
        let now = Instant::now();
        if extra {
            self.extra_took = self.extra_took.max(extra_took(id, sent, now));
        }
        if !counts {
            self.last_ack.insert(id, now);
            return;
        }
        let latency_ms = now.duration_since(sent).as_millis() as u32;
        // Back-to-back: this frame left before the previous one was acked, so
        // the gap between the two acks is at least this frame's transmit time.
        let rate = match self.last_ack.get(&id) {
            Some(prev) if sent < *prev => {
                let dt = now.duration_since(*prev).as_secs_f32().max(0.010);
                Some(((bytes as f32 * 8.0 / 1000.0) / dt) as u32)
            }
            _ => None,
        };
        self.last_ack.insert(id, now);
        VIDEO_QOS
            .lock()
            .unwrap()
            .link_ack(id, rate, latency_ms, bytes);
    }

    /// In-flight limit for one connection: `qrd-video-inflight` for those
    /// that acknowledge frames, 1 (upstream behaviour) for the rest.
    fn limit_for(&self, id: &i32, ack_conns: &HashSet<i32>) -> usize {
        if ack_conns.contains(id) {
            self.inflight_limit
        } else {
            1
        }
    }

    /// Whether a connection is at its in-flight limit, and if so, whether that says something
    /// about the link: waiting behind an extra picture does not.
    fn blocked(&self, ack_conns: &HashSet<i32>) -> Option<bool> {
        self.inflight
            .iter()
            .filter(|(id, q)| q.len() >= self.limit_for(id, ack_conns))
            .map(|(_, q)| q.iter().all(|x| x.counts))
            .reduce(|a, b| a || b)
    }

    /// The connections at their in-flight limit for which that says something about the link.
    fn blocking(&self, ack_conns: &HashSet<i32>) -> Vec<i32> {
        self.inflight
            .iter()
            .filter(|(id, q)| q.len() >= self.limit_for(id, ack_conns))
            .filter(|(_, q)| q.iter().all(|x| x.counts))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Wait until every connection is below its in-flight limit, or timeout.
    /// Non-acknowledging connections have a limit of 1, which is exactly
    /// upstream's "wait until the current frame was fetched".
    fn wait_inflight(&mut self, timeout_millis: u64) {
        if self.inflight.values().all(|q| q.is_empty()) {
            // Nothing sent and unconfirmed (e.g. a static screen): no reason to
            // spin up a runtime just to find an empty channel.
            return;
        }
        let ack_conns = VIDEO_ACK_CONNS.lock().unwrap().clone();
        // LOCAL FORK (1.9 congestion response): one frame in flight while the link is
        // congested, so the standing queue is one frame, not two.
        let tight = VIDEO_QOS.lock().unwrap().link_tight();
        let saved_limit = self.inflight_limit;
        if tight {
            self.inflight_limit = 1;
        }
        let begin = Instant::now();
        // Take whatever has already arrived without blocking.
        for id in self.drain_fetched(0) {
            self.on_fetched(id, &ack_conns);
        }
        let mut blocked_for = Duration::ZERO;
        let mut blocked_by: HashMap<i32, Duration> = HashMap::new();
        let mut told = false;
        while let Some(counts) = self.blocked(&ack_conns) {
            let since = Instant::now();
            if begin.elapsed().as_millis() >= timeout_millis as u128 {
                // Give up on frames that never got fetched/acked, as upstream
                // did by simply moving on; otherwise one lost ack would block
                // every following frame until timeout.
                let limits: Vec<(i32, usize)> = self
                    .inflight
                    .keys()
                    .map(|id| (*id, self.limit_for(id, &ack_conns)))
                    .collect();
                for (id, limit) in limits {
                    if let Some(q) = self.inflight.get_mut(&id) {
                        while q.len() >= limit {
                            if let Some(x) = q.pop_front().filter(|x| x.extra) {
                                self.extra_took =
                                    self.extra_took.max(extra_took(id, x.sent, since));
                            }
                        }
                    }
                }
                break;
            }
            let by = self.blocking(&ack_conns);
            // Not for the usual short wait between two frames.
            if since.duration_since(begin) >= TELL_AFTER {
                told = true;
                VIDEO_QOS.lock().unwrap().link_waiting(&by, begin);
            }
            for id in self.drain_fetched(300) {
                self.on_fetched(id, &ack_conns);
            }
            if counts {
                blocked_for += since.elapsed();
            }
            for id in by {
                *blocked_by.entry(id).or_default() += since.elapsed();
            }
        }
        if told {
            VIDEO_QOS.lock().unwrap().link_waiting(&[], begin);
        }
        if !blocked_for.is_zero() {
            let mut qos = VIDEO_QOS.lock().unwrap();
            qos.link_blocked(blocked_for);
            for (id, d) in blocked_by {
                qos.link_blocked_by(id, d);
            }
        }
        self.inflight_limit = saved_limit;
        self.publish_conn_ids();
    }

    /// Fetch notifications as a list of connection ids, one entry per
    /// notification (several frames may be fetched by one connection).
    #[tokio::main(flavor = "current_thread")]
    async fn drain_fetched(&mut self, timeout_millis: u64) -> Vec<i32> {
        let mut out = Vec::new();
        let receiver = {
            match FRAME_FETCHED_NOTIFIERS
                .lock()
                .unwrap()
                .get(&self.display_idx)
            {
                Some(notifier) => notifier.1.clone(),
                None => return out,
            }
        };
        let mut guard = receiver.lock().await;
        if timeout_millis > 0 {
            if let Ok(Some((id, _))) =
                tokio::time::timeout(Duration::from_millis(timeout_millis), guard.recv()).await
            {
                out.push(id);
            }
        }
        while let Ok((id, _)) = guard.try_recv() {
            out.push(id);
        }
        out
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum VideoSource {
    Monitor,
    Camera,
}

impl VideoSource {
    pub fn service_name_prefix(&self) -> &'static str {
        match self {
            VideoSource::Monitor => "monitor",
            VideoSource::Camera => "camera",
        }
    }

    pub fn is_monitor(&self) -> bool {
        matches!(self, VideoSource::Monitor)
    }

    pub fn is_camera(&self) -> bool {
        matches!(self, VideoSource::Camera)
    }
}

#[derive(Clone)]
pub struct VideoService {
    sp: GenericService,
    idx: usize,
    source: VideoSource,
}

impl Deref for VideoService {
    type Target = ServiceTmpl<ConnInner>;

    fn deref(&self) -> &Self::Target {
        &self.sp
    }
}

impl DerefMut for VideoService {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.sp
    }
}

pub fn get_service_name(source: VideoSource, idx: usize) -> String {
    format!("{}{}", source.service_name_prefix(), idx)
}

pub fn new(source: VideoSource, idx: usize) -> GenericService {
    let _ = FRAME_FETCHED_NOTIFIERS
        .lock()
        .unwrap()
        .entry(idx)
        .or_insert_with(|| {
            let (tx, rx) = unbounded_channel();
            (tx, Arc::new(TokioMutex::new(rx)))
        });
    let vs = VideoService {
        sp: GenericService::new(get_service_name(source, idx), true),
        idx,
        source,
    };
    GenericService::run(&vs, run);
    vs.sp
}

// Capturer object is expensive, avoiding to create it frequently.
fn create_capturer(
    privacy_mode_id: i32,
    display: Display,
    _current: usize,
    _portable_service_running: bool,
    _size: Option<(usize, usize)>,
) -> ResultType<Box<dyn TraitCapturer>> {
    #[cfg(not(windows))]
    let c: Option<Box<dyn TraitCapturer>> = None;
    #[cfg(windows)]
    let mut c: Option<Box<dyn TraitCapturer>> = None;
    if privacy_mode_id > 0 {
        #[cfg(windows)]
        {
            // Windows Mode 1 can cover every local monitor with overlay windows,
            // but the legacy magnifier capture backend is still single-monitor
            // constrained. Keep display-switch gating aligned with that backend
            // limit, not just the overlay coverage.
            if let Some(c1) = crate::privacy_mode::win_mag::create_capturer(
                privacy_mode_id,
                display.origin(),
                display.width(),
                display.height(),
            )? {
                c = Some(Box::new(c1));
            }
        }
    }

    match c {
        Some(c1) => return Ok(c1),
        None => {
            #[cfg(windows)]
            {
                log::debug!("Create capturer dxgi|gdi");
                return crate::portable_service::client::create_capturer(
                    _current,
                    display,
                    _portable_service_running,
                );
            }
            #[cfg(not(windows))]
            {
                log::debug!("Create capturer from scrap");
                #[cfg(target_os = "macos")]
                if let Some((w, h)) = _size {
                    return Ok(Box::new(
                        Capturer::new_with_size(display, w, h)
                            .with_context(|| "Failed to create capturer")?,
                    ));
                }
                return Ok(Box::new(
                    Capturer::new(display).with_context(|| "Failed to create capturer")?,
                ));
            }
        }
    };
}

// This function works on privacy mode. Windows only for now.
pub fn test_create_capturer(
    privacy_mode_id: i32,
    display_idx: usize,
    timeout_millis: u64,
) -> String {
    let test_begin = Instant::now();
    loop {
        let err = match Display::all() {
            Ok(mut displays) => {
                if displays.len() <= display_idx {
                    anyhow!(
                        "Failed to get display {}, the displays' count is {}",
                        display_idx,
                        displays.len()
                    )
                } else {
                    let display = displays.remove(display_idx);
                    match create_capturer(privacy_mode_id, display, display_idx, false, None) {
                        Ok(_) => return "".to_owned(),
                        Err(e) => e,
                    }
                }
            }
            Err(e) => e.into(),
        };
        if test_begin.elapsed().as_millis() >= timeout_millis as _ {
            return err.to_string();
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

// Note: This function is extremely expensive, do not call it frequently.
#[cfg(windows)]
fn check_uac_switch(privacy_mode_id: i32, capturer_privacy_mode_id: i32) -> ResultType<()> {
    if capturer_privacy_mode_id != INVALID_PRIVACY_MODE_CONN_ID
        && is_current_privacy_mode_impl(PRIVACY_MODE_IMPL_WIN_MAG)
    {
        if !is_installed() {
            if privacy_mode_id != capturer_privacy_mode_id {
                if !is_process_consent_running()? {
                    bail!("consent.exe is not running");
                }
            }
            if is_process_consent_running()? {
                bail!("consent.exe is running");
            }
        }
    }
    Ok(())
}

pub(super) struct CapturerInfo {
    pub origin: (i32, i32),
    pub width: usize,
    pub height: usize,
    pub ndisplay: usize,
    pub current: usize,
    pub privacy_mode_id: i32,
    pub _capturer_privacy_mode_id: i32,
    pub capturer: Box<dyn TraitCapturer>,
    // LOCAL FORK (fast.6): encode/capture size when it differs from the
    // display (downscaled capture). `width`/`height` stay the DISPLAY size: they are
    // compared against the display list to detect real display changes, and
    // the client keeps mapping the mouse in display coordinates.
    pub enc_override: Option<(usize, usize)>,
    /// `enc_override` is as small as it is because of the encoder, which the viewers are told.
    /// `enc_override` 之所以这么小是因为编码器（显卡）编不动，要告诉控制端。
    pub card_limited: bool,
}

impl CapturerInfo {
    /// Width the capturer produces and the encoder is configured for.
    pub fn enc_width(&self) -> usize {
        self.enc_override.map(|x| x.0).unwrap_or(self.width)
    }
    /// Height the capturer produces and the encoder is configured for.
    pub fn enc_height(&self) -> usize {
        self.enc_override.map(|x| x.1).unwrap_or(self.height)
    }
    /// Encode size relative to the display, 1.0 when not downscaled.
    pub fn scale(&self) -> f32 {
        match self.enc_override {
            Some((w, _)) if self.width > 0 => w as f32 / self.width as f32,
            _ => 1.0,
        }
    }
}

impl Deref for CapturerInfo {
    type Target = Box<dyn TraitCapturer>;

    fn deref(&self) -> &Self::Target {
        &self.capturer
    }
}

impl DerefMut for CapturerInfo {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.capturer
    }
}

/// Whether the resolution must stay as it is, by the host's setting or a viewer's wish.
#[cfg(any(windows, target_os = "macos"))]
fn keep_resolution() -> bool {
    VIDEO_QOS.lock().unwrap().keeps_resolution()
}

fn get_capturer_monitor(
    current: usize,
    portable_service_running: bool,
) -> ResultType<CapturerInfo> {
    #[cfg(target_os = "linux")]
    {
        if !is_x11() {
            return super::wayland::get_capturer_for_display(current);
        }
    }

    let mut displays = Display::all()?;
    let ndisplay = displays.len();
    if ndisplay <= current {
        bail!(
            "Failed to get display {}, displays len: {}",
            current,
            ndisplay
        );
    }

    let display = displays.remove(current);

    #[cfg(target_os = "linux")]
    if let Display::X11(inner) = &display {
        if let Err(err) = inner.get_shm_status() {
            log::warn!(
                "MIT-SHM extension not working properly on select X11 server: {:?}",
                err
            );
        }
    }

    let (origin, width, height) = (display.origin(), display.width(), display.height());
    let name = display.name();
    log::debug!(
        "#displays={}, current={}, origin: {:?}, width={}, height={}, cpus={}/{}, name:{}",
        ndisplay,
        current,
        &origin,
        width,
        height,
        num_cpus::get_physical(),
        num_cpus::get(),
        &name,
    );

    let privacy_mode_id = get_privacy_mode_conn_id().unwrap_or(INVALID_PRIVACY_MODE_CONN_ID);
    #[cfg(not(windows))]
    let capturer_privacy_mode_id = privacy_mode_id;
    #[cfg(windows)]
    let mut capturer_privacy_mode_id = privacy_mode_id;
    #[cfg(windows)]
    {
        if capturer_privacy_mode_id != INVALID_PRIVACY_MODE_CONN_ID
            && is_current_privacy_mode_impl(PRIVACY_MODE_IMPL_WIN_MAG)
        {
            if !is_installed() {
                if is_process_consent_running()? {
                    capturer_privacy_mode_id = INVALID_PRIVACY_MODE_CONN_ID;
                }
            }
        }
    }
    log::debug!(
        "Try create capturer with capturer privacy mode id {}",
        capturer_privacy_mode_id,
    );

    if privacy_mode_id != INVALID_PRIVACY_MODE_CONN_ID {
        if privacy_mode_id != capturer_privacy_mode_id {
            log::info!("In privacy mode, but show UAC prompt window for now");
        } else {
            log::info!("In privacy mode, the peer side cannot watch the screen");
        }
    }
    // LOCAL FORK (fast.6): downscaled capture. On macOS ScreenCaptureKit scales on the GPU, from
    // the start; on Windows the capturer is asked later, see `choose_size`.
    #[cfg(target_os = "macos")]
    let (enc_override, card_limited) = {
        let all_ack = all_users_ack();
        let wanted = VIDEO_QOS
            .lock()
            .unwrap()
            .capture_scale(width, height, all_ack);
        let s = qrd_h264_size::limit(wanted, width, height, keep_resolution());
        let size = qrd_encode_target::scaled((width, height), s);
        if let Some(size) = size {
            log::info!(
                "capture {}x{} at scale {} -> {}x{}",
                width,
                height,
                s,
                size.0,
                size.1
            );
        }
        (size, size.is_some() && s < wanted - 0.01)
    };
    #[cfg(not(target_os = "macos"))]
    let (enc_override, card_limited): (Option<(usize, usize)>, bool) = (None, false);
    let capturer = create_capturer(
        capturer_privacy_mode_id,
        display,
        current,
        portable_service_running,
        enc_override,
    )?;
    Ok(CapturerInfo {
        origin,
        width,
        height,
        ndisplay,
        current,
        privacy_mode_id,
        _capturer_privacy_mode_id: capturer_privacy_mode_id,
        capturer,
        enc_override,
        card_limited,
    })
}

#[cfg(windows)]
fn use_gdi_if_needed(c: &mut CapturerInfo, remote_session: bool) {
    if !scrap::codec::enable_directx_capture() && !c.is_gdi() {
        log::info!("disable dxgi with option, fall back to gdi");
        c.set_gdi();
    }
    if remote_session && !c.is_gdi() {
        log::info!("remote desktop session, capture with gdi");
        c.set_gdi();
    }
}

/// How often a capturer that refused to make its pictures smaller is asked again. Longer than a graphics
/// card is left alone after it failed at that (ten minutes, `scrap::qrd_output_size`), so that one time is
/// enough.
///
/// 采集器拒绝缩小画面后，隔多久再问一次。比显卡缩小失败后的停用时间（十分钟，见 `scrap::qrd_output_size`）长，
/// 所以问一次就够。
#[cfg(windows)]
const ASK_SIZE_AGAIN: Duration = Duration::from_secs(11 * 60);

#[cfg(windows)]
lazy_static::lazy_static! {
    /// By the name of the video service, thus for each display: the smaller pictures that stopped coming.
    /// It outlives a run of the service, as it is what keeps the runs from following each other without end.
    ///
    /// 以视频服务的名字（即每个显示器）区分，记下小画面中途丢失的情况。它要比一次运行活得久，正是靠它才不会没完没
    /// 了地重启。
    static ref LOST_SIZES: Mutex<HashMap<String, Lost>> = Default::default();
}

/// The hardware encoder that `get_encoder_config` is going to take for this monitor, None for
/// software. Should it take another one after all, only the measured speed does not count.
///
/// `get_encoder_config` 将为这个显示器选用的硬件编码器；软件编码返回 None。万一最后选了别的，只是测得的速度不
/// 起作用。
#[cfg(windows)]
fn likely_encoder(c: &CapturerInfo, _name: &str, _portable: bool) -> Option<String> {
    #[cfg(feature = "vram")]
    update_encoders(c, _name.to_owned(), _portable, VideoSource::Monitor);
    let _codec = Encoder::negotiated_codec();
    #[cfg(feature = "vram")]
    if let Some(f) = VRamEncoder::try_get(&c.device(), _codec) {
        // Has the card and the codec.
        return Some(format!("{f:?}"));
    }
    #[cfg(feature = "hwcodec")]
    if let Some(hw) = HwRamEncoder::try_get(_codec) {
        return Some(hw.name);
    }
    None
}

/// The hardware encoder of `cfg`, None for software. Named as in `likely_encoder`: what is measured with
/// this one has to be found under that name when the next size is chosen.
///
/// `cfg` 里的硬件编码器，软件编码返回 None。名字必须与 `likely_encoder` 给出的一致：用它测得的结果，下次定尺寸时
/// 要按那个名字查到。
#[cfg(windows)]
fn hardware_encoder(cfg: &EncoderCfg) -> Option<String> {
    match cfg {
        #[cfg(feature = "vram")]
        EncoderCfg::VRAM(v) => Some(format!("{:?}", v.feature)),
        #[cfg(feature = "hwcodec")]
        EncoderCfg::HWRAM(hw) => Some(hw.name.clone()),
        _ => None,
    }
}

/// The size that the pictures of this monitor should have now (doc 98). What the link carries does
/// not count on Windows yet.
///
/// 这个显示器的画面现在应该多大（文档 98）。Windows 上暂时不看线路带得动多少。
#[cfg(windows)]
fn wanted_size(c: &CapturerInfo, name: &str, encoder: Option<&str>) -> Wanted {
    let lost = LOST_SIZES.lock().unwrap();
    if lost.get(name).map_or(false, |l| !l.may_ask(Instant::now())) {
        return Wanted::FULL;
    }
    drop(lost);
    let (window, keep) = {
        let qos = VIDEO_QOS.lock().unwrap();
        (qos.view_scale(c.width, c.height), qos.keeps_resolution())
    };
    let card = encoder.filter(|_| !keep).map_or(1.0, |encoder| {
        qrd_encode_speed::scale(encoder, c.width, c.height)
    });
    Wanted::new((c.width, c.height), window, card)
}

/// Asks the capturer for the wanted size, and returns what was wanted. The loop compares with that and
/// not with what came of it: with a capturer that cannot make its pictures smaller, it would restart
/// without end.
///
/// 向采集器要求想要的尺寸，并返回想要的是什么。主循环拿它来比，而不是拿实际得到的来比：采集器不能缩小画面时，
/// 后者会让视频没完没了地重启。
#[cfg(windows)]
fn choose_size(c: &mut CapturerInfo, name: &str, encoder: Option<&str>) -> Wanted {
    let wanted = wanted_size(c, name, encoder);
    let given = c.set_output_size(wanted.size);
    // The encoder goes by what the capturer says and never by the wish: it would take smaller pictures
    // than it was made for without a word, and put them into a corner.
    // 编码器只按采集器给出的尺寸来建，绝不按想要的尺寸：画面比编码器小时不会报错，只会被放在一角。
    if given {
        c.enc_override = c.output_size();
        c.card_limited = wanted.card_limited && c.enc_override.is_some();
    }
    if let Some((w, h)) = wanted.size {
        log::info!(
            "{name}: {}x{} as {w}x{h}, because of the {}{}",
            c.width,
            c.height,
            if wanted.card_limited {
                "graphics card"
            } else {
                "window"
            },
            if given {
                ""
            } else {
                ": this capturer cannot do it"
            }
        );
    }
    wanted
}

/// `now`: the size of the pictures if it is not that of the display. An error if that is not what the
/// encoder was made for: the video starts anew then, and `Lost` sees to it that this comes to an end.
///
/// `now`：画面与显示器尺寸不同时的尺寸。与建编码器时用的（`agreed`）不一致就返回错误，视频随之重新开始；`Lost`
/// 保证不会这样一直重复下去。
#[cfg(windows)]
fn check_output_size(
    now: Option<(usize, usize)>,
    agreed: Option<(usize, usize)>,
    name: &str,
) -> ResultType<()> {
    if now == agreed {
        return Ok(());
    }
    log::warn!("switch: {name} gives pictures of {now:?} and not of {agreed:?}");
    let mut lost = LOST_SIZES.lock().unwrap();
    lost.entry(name.to_owned())
        .or_default()
        .lost(Instant::now());
    bail!("SWITCH");
}

/// Answers a request for a screenshot, if there is one, with a picture as large as the display. The
/// video has its own size and may keep the pictures on the graphics card, so this has a capturer of its
/// own, before that of the video is made. If it gives nothing in time, the request stays and the video
/// answers it with its next picture.
///
/// 有截图请求时，用与显示器一样大的画面来回答。视频的画面可能缩小过，也可能只在显卡里，所以在建视频的采集器之前
/// 单独用一个采集器来取。没能及时取到时，请求留着，由视频用下一张画面回答。
#[cfg(windows)]
fn full_screenshot(
    sp: &GenericService,
    display_idx: usize,
    portable_service: bool,
    remote_session: bool,
) -> ResultType<()> {
    let key = (VideoSource::Monitor, display_idx);
    if !SCREENSHOTS.lock().unwrap().contains_key(&key) {
        return Ok(());
    }
    // An error comes again when the video starts, and is handled there.
    // 这里的错误在视频启动时还会出现，在那里处理。
    let Ok(mut c) = get_capturer_monitor(display_idx, portable_service) else {
        return Ok(());
    };
    use_gdi_if_needed(&mut c, remote_session);
    let begin = Instant::now();
    while sp.ok() && begin.elapsed() < Duration::from_secs(2) {
        let picture = match c.frame(Duration::from_millis(100)) {
            Ok(frame) if frame.valid() => match &frame {
                scrap::Frame::PixelBuffer(f) => {
                    Some(scrap::to_rgba(f).map(|rgba| (f.width(), f.height(), rgba)))
                }
                scrap::Frame::Texture(_) => return Ok(()),
            },
            Ok(_) => None,
            Err(e) => {
                let slow = begin.elapsed() > Duration::from_millis(700);
                let give_up = !c.is_gdi() && (slow || e.kind() != WouldBlock);
                // Without GDI, as with the magnifier, the same error may come again at once.
                // 不能改用 GDI 时（例如放大镜采集），同样的错误可能马上又来。
                if !(give_up && c.set_gdi()) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                None
            }
        };
        let Some(picture) = picture else {
            continue;
        };
        // The picture may be from before privacy mode was switched on.
        // 这张画面可能是打开隐私模式之前的。
        check_privacy_mode_changed(sp, display_idx, &c)?;
        let (msg, w, h, rgba) = match picture {
            Ok((w, h, rgba)) => (String::new(), w, h, rgba),
            Err(e) => {
                log::error!("No screenshot of this picture: {e}");
                (SCREENSHOT_FAILED.to_owned(), 0, 0, vec![])
            }
        };
        if let Some(screenshot) = SCREENSHOTS.lock().unwrap().remove(&key) {
            log::info!("screenshot of display {display_idx}: {w}x{h}");
            // The video had already given up the encoder of the graphics card for it, see below in `run`.
            // Nothing else would bring that back before the next restart.
            // 视频已经为这次截图停用了显卡里的编码器（见 `run`），这里不恢复，就要等到下次重启。
            #[cfg(feature = "vram")]
            if screenshot.restore_vram {
                VRamEncoder::set_not_use(sp.name(), false);
            }
            std::thread::spawn(move || handle_screenshot(screenshot, msg, w, h, rgba));
        }
        return Ok(());
    }
    log::warn!("no picture for a screenshot of display {display_idx} yet");
    Ok(())
}

/// Tells a viewer that the pictures are `w` x `h` because the encoder does not manage more. Viewers
/// before b88 do not know the reason and go on guessing.
///
/// 告诉控制端：画面是 `w` x `h`，因为编码器应付不了更大的。b88 以前的控制端不认识这个原因，照旧自己猜。
fn card_limit_msg(w: usize, h: usize) -> Message {
    let mut misc = Misc::new();
    misc.set_qrd_quality_event(QrdQualityEvent {
        kind: "scale".to_owned(),
        width: w as _,
        height: h as _,
        reason: "gpu".to_owned(),
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_misc(misc);
    msg
}

fn get_capturer_camera(current: usize) -> ResultType<CapturerInfo> {
    let cameras = camera::Cameras::get_sync_cameras();
    let ncamera = cameras.len();
    if ncamera <= current {
        bail!("Failed to get camera {}, cameras len: {}", current, ncamera,);
    }
    let Some(camera) = cameras.get(current) else {
        bail!(
            "Camera of index {} doesn't exist or platform not supported",
            current
        );
    };
    let capturer = camera::Cameras::get_capturer(current)?;
    let (width, height) = (camera.width as usize, camera.height as usize);
    let origin = (camera.x as i32, camera.y as i32);
    let name = &camera.name;
    let privacy_mode_id = get_privacy_mode_conn_id().unwrap_or(INVALID_PRIVACY_MODE_CONN_ID);
    let _capturer_privacy_mode_id = privacy_mode_id;
    log::debug!(
        "#cameras={}, current={}, origin: {:?}, width={}, height={}, cpus={}/{}, name:{}",
        ncamera,
        current,
        &origin,
        width,
        height,
        num_cpus::get_physical(),
        num_cpus::get(),
        name,
    );
    return Ok(CapturerInfo {
        origin,
        width,
        height,
        ndisplay: ncamera,
        current,
        privacy_mode_id,
        _capturer_privacy_mode_id: privacy_mode_id,
        capturer,
        enc_override: None,
        card_limited: false,
    });
}
fn get_capturer(
    source: VideoSource,
    current: usize,
    portable_service_running: bool,
) -> ResultType<CapturerInfo> {
    match source {
        VideoSource::Monitor => get_capturer_monitor(current, portable_service_running),
        VideoSource::Camera => get_capturer_camera(current),
    }
}

fn run(vs: VideoService) -> ResultType<()> {
    let mut _raii = Raii::new(vs.idx, vs.sp.name());
    // Wayland only support one video capturer for now. It is ok to call ensure_inited() here.
    //
    // ensure_inited() is needed because clear() may be called.
    // to-do: wayland ensure_inited should pass current display index.
    // But for now, we do not support multi-screen capture on wayland.
    #[cfg(target_os = "linux")]
    super::wayland::wait_restart();
    #[cfg(target_os = "linux")]
    if !is_x11() && vs.source.is_monitor() && !super::wayland::wait_for_session(&vs.sp) {
        return Ok(());
    }
    // QRDesk (doc 36 A.21): a resize asked for from here on restarts this capture.
    #[cfg(target_os = "linux")]
    let mutter_restarts = scrap::wayland::mutter::restarts();
    #[cfg(target_os = "linux")]
    super::wayland::ensure_inited()?;
    #[cfg(target_os = "linux")]
    let _wayland_call_on_ret = {
        // Increment active display count when starting
        let _display_count = super::wayland::increment_active_display_count();

        SimpleCallOnReturn {
            b: true,
            f: Box::new(|| {
                // Decrement active display count and only clear if this was the last display
                let remaining_count = super::wayland::decrement_active_display_count();
                if remaining_count == 0 {
                    super::wayland::clear();
                }
            }),
        }
    };

    #[cfg(windows)]
    let last_portable_service_running = crate::portable_service::client::running();
    #[cfg(not(windows))]
    let last_portable_service_running = false;

    let display_idx = vs.idx;
    let sp = vs.sp;
    // QRD (Windows capture failures): DXGI cannot capture a Remote Desktop session; go straight
    // to GDI there, and tell the viewer if no picture comes.
    #[cfg(windows)]
    let qrd_remote_session = vs.source.is_monitor() && qrd_capture::in_remote_session();
    #[cfg(target_os = "macos")]
    if vs.source.is_monitor() {
        qrd_capture_health::wait(&sp, display_idx);
        if !sp.ok() {
            qrd_capture_health::forget(display_idx);
            return Ok(());
        }
    }
    #[cfg(windows)]
    if vs.source.is_monitor() {
        full_screenshot(
            &sp,
            display_idx,
            last_portable_service_running,
            qrd_remote_session,
        )?;
    }
    let mut c = match get_capturer(vs.source, display_idx, last_portable_service_running) {
        Ok(c) => c,
        Err(e) => {
            #[cfg(target_os = "macos")]
            if vs.source.is_monitor() {
                qrd_capture_health::tell(&sp, display_idx, None);
            }
            #[cfg(windows)]
            if vs.source.is_monitor() {
                qrd_capture::check(&sp, qrd_remote_session, Some(&e.to_string()));
            }
            return Err(e);
        }
    };
    #[cfg(windows)]
    use_gdi_if_needed(&mut c, qrd_remote_session);
    // Before the encoder is made, which then has this size from the start.
    // 在建编码器之前定尺寸，编码器一开始就按它来建。
    #[cfg(windows)]
    let (speed_key, wanted) = if vs.source.is_monitor() {
        let encoder = likely_encoder(&c, &sp.name(), last_portable_service_running);
        let wanted = choose_size(&mut c, &sp.name(), encoder.as_deref());
        (encoder, wanted)
    } else {
        (None, Wanted::FULL)
    };
    #[cfg(windows)]
    let agreed = c.enc_override;
    #[cfg(windows)]
    let refused = agreed != wanted.size;
    // The size wanted lately, and since when.
    // 最近想要的尺寸，以及从何时起。
    #[cfg(windows)]
    let mut other_size: Option<(Option<(usize, usize)>, Instant)> = None;
    #[cfg(windows)]
    let mut asked_size = Instant::now();
    #[cfg(windows)]
    let mut qrd_healthy = false;
    let mut video_qos = VIDEO_QOS.lock().unwrap();
    let mut spf = video_qos.spf();
    let mut quality = video_qos.ratio();
    let record_incoming = config::option2bool(
        "allow-auto-record-incoming",
        &Config::get_option("allow-auto-record-incoming"),
    );
    let client_record = video_qos.record();
    drop(video_qos);
    let (mut encoder, encoder_cfg, codec_format, use_i444, recorder) = match setup_encoder(
        &c,
        sp.name(),
        quality,
        client_record,
        record_incoming,
        last_portable_service_running,
        vs.source,
        display_idx,
    ) {
        Ok(result) => result,
        Err(err) => {
            log::error!("Failed to create encoder: {err:?}, fallback to VP9");
            Encoder::set_fallback(&EncoderCfg::VPX(VpxEncoderConfig {
                width: c.enc_width() as _,
                height: c.enc_height() as _,
                quality,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval: None,
            }));
            setup_encoder(
                &c,
                sp.name(),
                quality,
                client_record,
                record_incoming,
                last_portable_service_running,
                vs.source,
                display_idx,
            )?
        }
    };
    #[cfg(feature = "vram")]
    c.set_output_texture(encoder.input_texture());
    #[cfg(target_os = "android")]
    if vs.source.is_monitor() {
        if let Err(e) = check_change_scale(&sp, encoder.is_hardware()) {
            try_broadcast_display_changed(&sp, display_idx, &c, true).ok();
            bail!(e);
        }
    }
    // QRDesk (doc 36 A.12 item 3): capture is back after a resize of our Mutter virtual monitor;
    // the new size is in the sync list (wayland::check_init), so tell the clients, as the display
    // change check does on X11 (it does nothing on Wayland). Snapshot too: a client that
    // subscribes before the first frame still gets it.
    #[cfg(target_os = "linux")]
    if !is_x11()
        && vs.source.is_monitor()
        && scrap::wayland::mutter::take_resize_announce(display_idx)
    {
        if let Some(msg_out) = make_display_changed_msg(display_idx, None, VideoSource::Monitor) {
            log::info!("mutter: announcing the resized display {}", display_idx);
            let msg_out = Arc::new(msg_out);
            sp.send_shared(msg_out.clone());
            sp.snapshot(move |sps| {
                sps.send_shared(msg_out.clone());
                Ok(())
            })?;
        }
    }
    {
        // Design 63, item 10: the first picture, a key frame, already keeps to what this link
        // took last time.
        let mut qos = VIDEO_QOS.lock().unwrap();
        let start = qos.start_profile(encoder.bitrate());
        if start < quality && encoder.support_changing_quality() {
            log::info!("start at quality {start}, not {quality}, for this link");
            if encoder.set_quality(start).is_ok() {
                quality = start;
            }
        }
        qos.store_bitrate(encoder.bitrate());
    }
    VIDEO_QOS
        .lock()
        .unwrap()
        .set_support_changing_quality(&sp.name(), encoder.support_changing_quality());
    log::info!("initial quality: {quality:?}");

    if sp.is_option_true(OPTION_REFRESH) {
        sp.set_option_bool(OPTION_REFRESH, false);
    }

    let mut frame_controller = VideoFrameController::new(display_idx);

    let start = time::Instant::now();
    let mut last_check_displays = time::Instant::now();
    #[cfg(windows)]
    let mut try_gdi = 1;
    #[cfg(windows)]
    log::info!("gdi: {}", c.is_gdi());
    #[cfg(windows)]
    start_uac_elevation_check();

    #[cfg(target_os = "linux")]
    let mut would_block_count = 0u32;
    #[cfg(target_os = "linux")]
    let mut mutter_checked = Instant::now();
    let mut yuv = Vec::new();
    let mut mid_data = Vec::new();
    let mut repeat_encode_counter = 0;
    let repeat_encode_max = 10;
    let mut encode_fail_counter = 0;
    let mut first_frame = true;
    let mut gate = KeyframeGate::default();
    let mut capture_rate = CaptureRate::default();
    let mut last_capture: Option<Instant> = None;
    // Without a first picture: since when one could have come, and whether somebody asked for it.
    #[cfg(target_os = "macos")]
    let (mut awake_since, mut asked) = (Instant::now(), false);
    // The last picture, for a key frame while the screen is still; `yuv` serves the encoders that
    // do not take a surface. Privacy mode changes, display changes and changed excluded windows all
    // end this run, and the picture goes with it: never keep it anywhere that outlives `run`.
    // 最近一帧，画面静止时用来编关键帧；不收 surface 的编码器用 `yuv`。隐私模式、显示器、排除窗口
    // 一有变化本次运行就结束，画面随之扔掉：不要把它存到比 `run` 活得更久的地方。
    #[cfg(target_os = "macos")]
    let mut held: Option<HeldSurface> = None;
    // Of the pictures that go out, for a recording too: what the capturer gives, or less if the
    // encoder makes it smaller (doc 97). The display keeps its own size in `c`.
    // 发出去的画面的尺寸，录像也用它：等于采集给出的；编码器自己缩小时（文档 97）则更小。显示器本身的尺寸
    // 仍在 `c` 里。
    let (capture_width, capture_height) = encoder
        .reduced_size()
        .unwrap_or((c.enc_width(), c.enc_height()));
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(unused_mut))]
    let mut card_msg = (vs.source.is_monitor()
        && (c.card_limited || encoder.reduced_size().is_some()))
    .then(|| card_limit_msg(capture_width, capture_height));
    let mut card_told = HashSet::new();
    // Before the first picture, so that no viewer puts it into a decoder of the old size (b106).
    // 在第一张画面之前发，免得控制端用旧尺寸的解码器去解（b106）。
    #[cfg(windows)]
    if vs.source.is_monitor()
        && qrd_encoded_size::begin(&sp.name(), codec_format, (capture_width, capture_height))
    {
        log::info!("the pictures are {capture_width}x{capture_height} now, telling the viewers");
        if let Some(msg) = make_display_changed_msg(display_idx, None, VideoSource::Monitor) {
            sp.send_shared(Arc::new(msg));
        }
    }
    if let Some(msg) = &card_msg {
        sp.send_once_per_conn(msg.clone(), &mut card_told);
    }
    // Only where the size can follow what is measured.
    // 只在尺寸能跟着测量结果变的时候才测。
    #[cfg(windows)]
    let mut speed = hardware_encoder(&encoder_cfg)
        .filter(|_| vs.source.is_monitor() && !refused)
        .map(|key| (key, qrd_encode_speed::Meter::default()));
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let mut refine = {
        #[cfg(target_os = "macos")]
        let videotoolbox = encoder.input_surface();
        #[cfg(not(target_os = "macos"))]
        let videotoolbox = false;
        let cost = qrd_static_refine::chosen(
            encoder.still_cost().filter(|_| vs.source.is_monitor()),
            videotoolbox,
            &Config::get_option("qrd-still"),
        );
        let name = format!("{} {codec_format:?}", sp.name());
        StaticRefine::new(name, cost, (capture_width, capture_height))
    };
    #[cfg(feature = "vram")]
    c.keep_texture(encoder.input_texture() && refine.used());
    #[cfg(target_os = "macos")]
    let mut wake_watch = qrd_capture_health::WakeWatch::default();
    // LOCAL FORK (fast.6): the capture scale this capturer was built with; when
    // VIDEO_QOS wants another, restart (see the check in the loop).
    #[cfg(target_os = "macos")]
    let built_scale = c.scale();
    let (mut second_instant, mut send_counter) = (Instant::now(), 0);

    while sp.ok() {
        #[cfg(windows)]
        if !qrd_healthy && vs.source.is_monitor() {
            qrd_capture::check(&sp, qrd_remote_session, None);
        }
        #[cfg(windows)]
        check_uac_switch(c.privacy_mode_id, c._capturer_privacy_mode_id)?;
        check_qos(
            &mut encoder,
            &mut quality,
            &mut spf,
            client_record,
            &mut send_counter,
            &mut second_instant,
            &sp.name(),
        )?;
        // Design 63, item 1. Not before the first frame: that one should come soon.
        if !first_frame {
            let want = {
                let q = VIDEO_QOS.lock().unwrap();
                (q.capture_fps(), q.target_fps())
            };
            if capture_rate.due(want, Instant::now()) {
                let (capture, target) = want;
                let ok = c.set_max_fps(capture);
                encoder.set_framerate(target);
                capture_rate.done(want, ok, Instant::now());
            }
        }
        // Host-reported quality events: tell the controllers why the stream changed.
        for ev in VIDEO_QOS.lock().unwrap().take_quality_events() {
            let mut misc = Misc::new();
            misc.set_qrd_quality_event(ev);
            let mut msg = Message::new();
            msg.set_misc(misc);
            sp.send(msg);
        }
        // The encoder has become the reason for the size since then, which itself is the same.
        // 尺寸没变，但原因变成了编码器。
        #[cfg(any(windows, target_os = "macos"))]
        let mut card_now = false;
        // GDI cannot make the pictures smaller, so there another size would be asked for in vain.
        // The viewers hear of the new size from the next run, before its first picture and only if
        // it really is another one (`qrd_encoded_size`).
        // GDI 不能缩小画面，换尺寸也是白要求。新尺寸由下一次运行在第一张画面之前告诉控制端，而且确实变了才说
        // （`qrd_encoded_size`）。
        #[cfg(windows)]
        if vs.source.is_monitor() && !first_frame && !c.is_gdi() {
            let want = wanted_size(&c, &sp.name(), speed_key.as_deref());
            // A viewer who has just come tells its window's size a moment later.
            // 刚连入的控制端，稍后才会报窗口大小。
            let since = match other_size {
                Some((size, since)) if size == want.size => since,
                _ => Instant::now(),
            };
            other_size = Some((want.size, since));
            card_now = !refused && want.size == wanted.size && want.card_limited;
            if !refused && want.size != wanted.size && since.elapsed() >= Duration::from_millis(300)
            {
                log::info!(
                    "switch due to encoded size {:?} -> {:?} of {}x{}, because of the {}",
                    wanted.size,
                    want.size,
                    c.width,
                    c.height,
                    if want.card_limited || wanted.card_limited {
                        "graphics card"
                    } else {
                        "window"
                    }
                );
                bail!("SWITCH");
            }
            // A capturer that refused would refuse the next size too, so a changed window is no reason
            // to start anew. It leaves a graphics card alone for ten minutes after repeated failures;
            // then it is asked for what is wanted by now, and only if it agrees is the video restarted.
            // 拒绝过的采集器换个尺寸也会拒绝，所以窗口变了不必重启。显卡屡次失败后，采集器会停用缩小十分钟；
            // 过后按当时想要的尺寸再问一次，答应了才重启视频。
            if refused && want.size.is_some() && asked_size.elapsed() >= ASK_SIZE_AGAIN {
                asked_size = Instant::now();
                if c.set_output_size(want.size) {
                    log::info!("switch: the pictures can be made smaller again");
                    bail!("SWITCH");
                }
            }
        }
        // QRDesk (doc 36 A.12 item 3, A.21): a resize of our Mutter virtual monitor or another
        // mode for a real one. One display's service ends the session and sets the mode; all of
        // them restart, build a new session at the new size and tell the clients.
        #[cfg(target_os = "linux")]
        if !is_x11()
            && vs.source.is_monitor()
            && scrap::wayland::mutter::restart_requested(display_idx, mutter_restarts)
        {
            if scrap::wayland::mutter::take_resize_request() {
                log::info!("switch to resize the monitor");
                super::wayland::begin_restart();
                scrap::wayland::pipewire::close_session();
                scrap::wayland::mutter::apply_pending_mode();
            }
            bail!("SWITCH");
        }
        if sp.is_option_true(OPTION_REFRESH) {
            // Cleared first: a refresh that comes in from here on is a new one.
            sp.set_option_bool(OPTION_REFRESH, false);
            #[cfg(target_os = "macos")]
            {
                asked = true;
            }
            if vs.source.is_monitor() {
                // An error means the display changed, which takes a restart.
                try_broadcast_display_changed(&sp, display_idx, &c, true)?;
            }
            // A screenshot needs a new capture, and a still screen gives none without a restart.
            let screenshot = SCREENSHOTS
                .lock()
                .unwrap()
                .contains_key(&(vs.source, display_idx));
            let key_frames = encoder.can_request_keyframe();
            let stuck = key_frames && !gate.refresh(Instant::now(), last_capture);
            if refresh_restarts(screenshot, stuck, key_frames) {
                if screenshot || stuck {
                    c.discard();
                }
                log::info!("switch to refresh");
                bail!("SWITCH");
            }
            log::debug!("refresh: key frame of {}", sp.name());
        }
        // LOCAL FORK (fast.6): downscaled capture. Rebuild the capture pipeline when the
        // link wants another capture scale. The display size the client sees
        // is unchanged, so this is not a display change for it -- just a new
        // keyframe at a different resolution. Since b27 the ScreenCaptureKit
        // stream itself survives the rebuild (scrap quartz.rs parks it and the
        // new capturer only changes its output size); the encoder is new.
        #[cfg(target_os = "macos")]
        if vs.source.is_monitor() {
            let all_ack = all_users_ack();
            let wish = VIDEO_QOS
                .lock()
                .unwrap()
                .capture_scale(c.width, c.height, all_ack);
            let want = qrd_h264_size::limit(wish, c.width, c.height, keep_resolution());
            card_now = c.enc_override.is_some() && want < wish - 0.01;
            if (want - built_scale).abs() > 0.01 {
                log::info!("switch due to capture scale {} -> {}", built_scale, want);
                // 1.9 b106: tell the client first. The display info is the same,
                // but a SwitchDisplay makes every client (old ones too) rebuild
                // its decoder. A hardware decoder kept from before writes the
                // smaller frames into its old-size surface, so the client showed
                // them in the top-left corner over the stale full frame. Frames
                // queued before this message are all at the old size; the next
                // one is the new capturer's keyframe.
                if let Some(msg) = make_display_changed_msg(display_idx, None, VideoSource::Monitor)
                {
                    sp.send_shared(Arc::new(msg));
                }
                bail!("SWITCH");
            }
        }
        #[cfg(any(windows, target_os = "macos"))]
        if card_now && card_msg.is_none() {
            log::info!("{}: now the encoder is what limits the size", sp.name());
            let msg = card_limit_msg(capture_width, capture_height);
            sp.send_once_per_conn(msg.clone(), &mut card_told);
            card_msg = Some(msg);
        }
        if codec_format != Encoder::negotiated_codec() {
            log::info!(
                "switch due to codec changed, {:?} -> {:?}",
                codec_format,
                Encoder::negotiated_codec()
            );
            bail!("SWITCH");
        }
        #[cfg(windows)]
        if last_portable_service_running != crate::portable_service::client::running() {
            log::info!("switch due to portable service running changed");
            bail!("SWITCH");
        }
        if Encoder::use_i444(&encoder_cfg) != use_i444 {
            log::info!("switch due to i444 changed");
            bail!("SWITCH");
        }
        #[cfg(all(windows, feature = "vram"))]
        if c.is_gdi() && encoder.input_texture() {
            log::info!("changed to gdi when using vram");
            VRamEncoder::set_fallback_gdi(sp.name(), true);
            bail!("SWITCH");
        }
        #[cfg(windows)]
        check_output_size(c.output_size(), agreed, &sp.name())?;
        if vs.source.is_monitor() {
            check_privacy_mode_changed(&sp, display_idx, &c)?;
        }
        #[cfg(windows)]
        {
            if crate::platform::windows::desktop_changed()
                && !crate::portable_service::client::running()
            {
                bail!("Desktop changed");
            }
        }
        let now = time::Instant::now();
        if vs.source.is_monitor() && last_check_displays.elapsed().as_millis() > 1000 {
            last_check_displays = now;
            // This check may be redundant, but it is better to be safe.
            // The previous check in `sp.is_option_true(OPTION_REFRESH)` block may be enough.
            try_broadcast_display_changed(&sp, display_idx, &c, false)?;
            // Whoever came in the meantime.
            // 期间新接入的控制端。
            if let Some(msg) = &card_msg {
                sp.send_once_per_conn(msg.clone(), &mut card_told);
            }
        }

        frame_controller.reset();

        let time = now - start;
        let ms = (time.as_secs() * 1000 + time.subsec_millis() as u64) as i64;
        let res = match c.frame(spf) {
            Ok(frame) => {
                repeat_encode_counter = 0;
                if frame.valid() {
                    #[cfg(target_os = "macos")]
                    if last_capture.is_none() && vs.source.is_monitor() {
                        qrd_capture_health::with(display_idx, |h| h.first_picture());
                    }
                    let screenshot_key = (vs.source, display_idx);
                    let screenshot = SCREENSHOTS.lock().unwrap().remove(&screenshot_key);
                    if let Some(mut screenshot) = screenshot {
                        let restore_vram = screenshot.restore_vram;
                        let (msg, w, h, data) = match &frame {
                            scrap::Frame::PixelBuffer(f) => match scrap::to_rgba(f) {
                                Ok(rgba) => ("".to_owned(), f.width(), f.height(), rgba),
                                Err(e) => {
                                    log::error!("No screenshot of this picture: {e}");
                                    (SCREENSHOT_FAILED.to_owned(), 0, 0, vec![])
                                }
                            },
                            scrap::Frame::Texture(_) => {
                                if restore_vram {
                                    // Already set one time, just ignore to break infinite loop.
                                    // Though it's unreachable, this branch is kept to avoid infinite loop.
                                    (
                                        "Please change codec and try again.".to_owned(),
                                        0,
                                        0,
                                        vec![],
                                    )
                                } else {
                                    #[cfg(all(windows, feature = "vram"))]
                                    VRamEncoder::set_not_use(sp.name(), true);
                                    screenshot.restore_vram = true;
                                    SCREENSHOTS
                                        .lock()
                                        .unwrap()
                                        .insert(screenshot_key, screenshot);
                                    _raii.try_vram = false;
                                    bail!("SWITCH");
                                }
                            }
                        };
                        std::thread::spawn(move || {
                            handle_screenshot(screenshot, msg, w, h, data);
                        });
                        if restore_vram {
                            bail!("SWITCH");
                        }
                    }

                    // The zero-copy encoder wants the surface itself; everything
                    // else wants YUV. Asking the encoder keeps the decision in one
                    // place instead of duplicating the platform checks here.
                    let conv_start = Instant::now();
                    #[cfg(target_os = "macos")]
                    let frame = if encoder.input_surface() {
                        frame.to_surface()?
                    } else {
                        frame.to(encoder.yuvfmt(), &mut yuv, &mut mid_data)?
                    };
                    // The capturer may only have noticed while it fetched this picture that it cannot
                    // make it smaller any more. The encoder must not get it.
                    // 采集器可能在取这张画面时才发现不能再缩小。这样的画面不能交给编码器。
                    #[cfg(windows)]
                    let texture = match &frame {
                        scrap::Frame::Texture(t) => Some(*t),
                        scrap::Frame::PixelBuffer(f) => {
                            if agreed.is_some() {
                                let size = Some((f.width(), f.height()));
                                check_output_size(size, agreed, &sp.name())?;
                            }
                            None
                        }
                    };
                    #[cfg(windows)]
                    let frame = if let Some(texture) = texture {
                        check_output_size(c.output_size(), agreed, &sp.name())?;
                        EncodeInput::Texture(texture)
                    } else {
                        frame.to(encoder.yuvfmt(), &mut yuv, &mut mid_data)?
                    };
                    #[cfg(not(any(windows, target_os = "macos")))]
                    let frame = frame.to(encoder.yuvfmt(), &mut yuv, &mut mid_data)?;
                    let conv = conv_start.elapsed();
                    last_capture = Some(now);
                    #[cfg(target_os = "macos")]
                    if let EncodeInput::Surface(s) = &frame {
                        held = Some(HeldSurface::new(s));
                    }
                    let send_conn_ids = handle_one_frame(
                        display_idx,
                        &sp,
                        frame,
                        ms,
                        &mut encoder,
                        recorder.clone(),
                        &mut encode_fail_counter,
                        &mut first_frame,
                        capture_width,
                        capture_height,
                        &mut gate,
                        None,
                    )?;
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    refine.changed(send_conn_ids.1, qrd_static_refine::last_input(), now);
                    #[cfg(windows)]
                    if let Some((key, meter)) = &mut speed {
                        let (encoded, at) = (send_conn_ids.2, Instant::now());
                        if !encoded.is_zero() && !c.is_gdi() {
                            // What it takes from the capture to the coded picture. For an encoder that
                            // takes the picture from memory, reading it back from the graphics card
                            // and turning it into YUV grow with its size too. A texture has neither.
                            // Not timed: sending, and waiting for the screen to change.
                            // 从采集到编完的用时。编码器从内存取画面时，从显卡读回内存、转换成 YUV 的用时也随尺寸
                            // 增长，一起算；用纹理时没有这两步。发送和等待屏幕变化不算。
                            let read = c
                                .last_frame_at()
                                .filter(|_| texture.is_none())
                                .map_or(Duration::ZERO, |came| {
                                    conv_start.saturating_duration_since(came.max(now))
                                });
                            if let Some(measured) = meter.on_picture(read + conv + encoded, at) {
                                if !keep_resolution() {
                                    qrd_encode_speed::judge(
                                        key,
                                        measured,
                                        capture_width * capture_height,
                                        c.width * c.height,
                                        at,
                                    );
                                }
                            }
                        }
                    }
                    frame_controller.set_send(now, send_conn_ids.0, send_conn_ids.1);
                    send_counter += 1;
                    qrd_encode_time::record_capture(
                        display_idx,
                        c.last_frame_at()
                            .map(|t| conv_start.saturating_duration_since(t)),
                        conv,
                        c.backend(),
                    );
                }
                #[cfg(windows)]
                {
                    #[cfg(feature = "vram")]
                    if try_gdi == 1 && !c.is_gdi() {
                        VRamEncoder::set_fallback_gdi(sp.name(), false);
                    }
                    try_gdi = 0;
                    if !qrd_healthy {
                        qrd_healthy = true;
                        qrd_capture::ok(&sp.name());
                    }
                }
                Ok(())
            }
            Err(err) => Err(err),
        };

        match res {
            Err(ref e) if e.kind() == WouldBlock => {
                #[cfg(windows)]
                check_output_size(c.output_size(), agreed, &sp.name())?;
                #[cfg(windows)]
                if try_gdi > 0 && !c.is_gdi() {
                    if try_gdi > 3 {
                        c.set_gdi();
                        try_gdi = 0;
                        log::info!("No image, fall back to gdi");
                    }
                    try_gdi += 1;
                }
                #[cfg(target_os = "linux")]
                {
                    would_block_count += 1;
                    // Mutter ends the session when the screen is locked or a recorded monitor
                    // goes away, and no error comes from the stream. Mutter refuses a new
                    // session while locked: wait until somebody unlocks (a login does).
                    // The desktop's "stop sharing" button ends it the same way.
                    if !is_x11()
                        && vs.source.is_monitor()
                        && mutter_checked.elapsed() > Duration::from_secs(2)
                    {
                        mutter_checked = Instant::now();
                        use scrap::wayland::mutter::SessionState;
                        match scrap::wayland::pipewire::mutter_session_state() {
                            SessionState::Alive | SessionState::Locked => {}
                            SessionState::Ended => {
                                scrap::wayland::mutter::restart_ended_session();
                            }
                            // Doc 45, section 6: the local user wants nobody to see the screen.
                            SessionState::StoppedByUser => {
                                if scrap::wayland::mutter::take_user_stop() {
                                    let n = crate::server::qrd_close_stopped_locally();
                                    log::info!(
                                        "the desktop's stop button was pressed, closing {n} connection(s)"
                                    );
                                }
                                crate::server::qrd_drop_ended(&sp);
                                // Whoever is left came afterwards.
                                // 剩下的都是停止之后才连入的。
                                if !sp.subscriber_ids().is_empty() {
                                    scrap::wayland::mutter::restart_ended_session();
                                }
                            }
                        }
                    }
                    if !is_x11() {
                        if would_block_count >= 100 {
                            // to-do: Unknown reason for WouldBlock 100 times (seconds = 100 * 1 / fps)
                            // https://github.com/rustdesk/rustdesk/blob/63e6b2f8ab51743e77a151e2b7ff18816f5fa2fb/libs/scrap/src/common/wayland.rs#L81
                            //
                            // Do not reset the capturer for now, as it will cause the prompt to show every few minutes.
                            // https://github.com/rustdesk/rustdesk/issues/4276
                            //
                            // super::wayland::clear();
                            // bail!("Wayland capturer none 100 times, try restart capture");
                        }
                    }
                }
                // Nothing since the capture started. A still screen gives one picture for a new or
                // a taken over stream, and no other; if that one got lost, so would every viewer.
                #[cfg(target_os = "macos")]
                if last_capture.is_none() && vs.source.is_monitor() {
                    let asleep = c.asleep();
                    if asleep {
                        awake_since = Instant::now();
                    }
                    let waited = awake_since.elapsed();
                    qrd_capture_health::tell_paused(&sp, display_idx, waited);
                    let viewers = sp.subscriber_ids();
                    if qrd_capture_health::with(display_idx, |h| {
                        let hurry = asked || h.newcomer(&viewers);
                        let overdue = h.overdue(waited, asleep, hurry);
                        if overdue {
                            h.no_first_picture();
                        }
                        overdue
                    }) {
                        qrd_capture_health::tell(&sp, display_idx, None);
                        c.discard();
                        log::warn!("switch: no picture for {waited:?}");
                        bail!("SWITCH");
                    }
                }
                #[cfg(target_os = "macos")]
                if let Some(last) = last_capture.filter(|_| vs.source.is_monitor()) {
                    if wake_watch.overdue(|| c.asleep(), last, now, std::time::SystemTime::now()) {
                        c.discard();
                        log::warn!("switch: no new picture since the screen woke up");
                        bail!("SWITCH");
                    }
                }
                if !encoder.latency_free() && yuv.len() > 0 {
                    // yun.len() > 0 means the frame is not texture.
                    if repeat_encode_counter < repeat_encode_max {
                        repeat_encode_counter += 1;
                        let send_conn_ids = handle_one_frame(
                            display_idx,
                            &sp,
                            EncodeInput::YUV(&yuv),
                            ms,
                            &mut encoder,
                            recorder.clone(),
                            &mut encode_fail_counter,
                            &mut first_frame,
                            capture_width,
                            capture_height,
                            &mut gate,
                            None,
                        )?;
                        frame_controller.set_send(now, send_conn_ids.0, send_conn_ids.1);
                        send_counter += 1;
                    }
                }
                // Design 63, item 4: a key frame is wanted and the screen is still, so encode the
                // last picture again.
                // 设计 63 第 4 项：需要关键帧而画面静止，就把最近一帧再编一次。
                if c.take_blanked() {
                    yuv.clear();
                    #[cfg(feature = "vram")]
                    c.keep_texture(encoder.input_texture() && refine.used());
                    #[cfg(target_os = "macos")]
                    {
                        held = None;
                    }
                }
                // Also a picture that the encoder left out, or failed on: nothing else would bring
                // it.
                // 编码器丢掉或编码出错的那一帧也在这里补，否则不会再有别的机会。
                if last_capture.is_some() && encoder.can_request_keyframe() {
                    if sp.has_waiting() {
                        gate.request(now);
                    }
                    let key_wanted = gate.due(now);
                    if key_wanted || gate.missing(now) {
                        // `frame` may have waited for a while. Everything kept belongs to this run,
                        // so leaving it here throws the old picture away.
                        // `frame` 可能等了一阵，所以发旧画面之前再核对一次隐私模式；一旦变化就
                        // 退出本次运行，留住的画面随之扔掉。
                        if vs.source.is_monitor() {
                            check_privacy_mode_changed(&sp, display_idx, &c)?;
                        }
                        #[cfg(target_os = "linux")]
                        if !mutter_live(vs.source) {
                            log::info!(
                                "switch: a key frame is wanted, but the session is not live"
                            );
                            bail!("SWITCH");
                        }
                        #[cfg(target_os = "macos")]
                        let kept = if encoder.input_surface() {
                            held.as_ref().map(|h| EncodeInput::Surface(h.surface()))
                        } else {
                            Some(&yuv)
                                .filter(|y| !y.is_empty())
                                .map(|y| EncodeInput::YUV(y))
                        };
                        #[cfg(not(target_os = "macos"))]
                        let kept = Some(&yuv)
                            .filter(|y| !y.is_empty())
                            .map(|y| EncodeInput::YUV(y));
                        if let Some(kept) = kept {
                            let send_conn_ids = handle_one_frame(
                                display_idx,
                                &sp,
                                kept,
                                ms,
                                &mut encoder,
                                recorder.clone(),
                                &mut encode_fail_counter,
                                &mut first_frame,
                                capture_width,
                                capture_height,
                                &mut gate,
                                None,
                            )?;
                            // A key frame is less clear than what was there: begin anew.
                            // 关键帧比原来的画面糊，所以重新开始变清晰。
                            #[cfg(not(any(target_os = "android", target_os = "ios")))]
                            if key_wanted {
                                let input = qrd_static_refine::last_input();
                                refine.changed(send_conn_ids.1, input, now);
                            }
                            frame_controller.set_send(now, send_conn_ids.0, send_conn_ids.1);
                            send_counter += 1;
                        } else if gate.no_picture(now) {
                            c.discard();
                            log::info!("switch: a key frame is wanted, but there is no picture");
                            bail!("SWITCH");
                        }
                    }
                }
                // Design 63, item 9, and doc 89d. `send_counter` and `last_capture` stay as they
                // are: this is not a moving screen.
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                if let Some(boosted) = StaticRefine::ratio(quality).filter(|_| refine.used()) {
                    #[cfg(target_os = "macos")]
                    let surface = encoder.input_surface();
                    #[cfg(not(target_os = "macos"))]
                    let surface = false;
                    let kept = Some(&yuv)
                        .filter(|y| !y.is_empty())
                        .map(|y| EncodeInput::YUV(y));
                    #[cfg(target_os = "macos")]
                    let kept = if surface {
                        held.as_ref().map(|h| EncodeInput::Surface(h.surface()))
                    } else {
                        kept
                    };
                    #[cfg(feature = "vram")]
                    let kept = if encoder.input_texture() {
                        c.kept_texture().map(|t| EncodeInput::Texture((t, 0)))
                    } else {
                        kept
                    };
                    let (room, kbps, target_kbps) = {
                        let q = VIDEO_QOS.lock().unwrap();
                        (q.link_has_room(), q.link_seen_kbps(), q.bitrate())
                    };
                    let subscribers = sp.subscriber_ids();
                    let state = qrd_static_refine::Now {
                        screen: vs.source.is_monitor(),
                        started: !first_frame,
                        kept: kept.is_some(),
                        viewers: !subscribers.is_empty(),
                        acks: surface
                            || qrd_static_refine::all_say(
                                &subscribers,
                                &VIDEO_ACK_CONNS.lock().unwrap(),
                            ),
                        arrived: frame_controller.all_acked(),
                        room,
                        // A viewer who waits needs a key frame, and that one goes first.
                        waiting: sp.has_waiting(),
                        owed: encoder.can_request_keyframe() && gate.wants_any(),
                    };
                    let viewers: Vec<i32> = frame_controller.inflight.keys().copied().collect();
                    let link = qrd_static_refine::Link {
                        kbps,
                        target_kbps,
                        viewers: &viewers,
                    };
                    refine.arrived(frame_controller.extra_took.take(), state.arrived);
                    let input = qrd_static_refine::last_input();
                    if let Some(kept) = kept.filter(|_| refine.wants(&state, &link, input, now)) {
                        let mut key = false;
                        let sent = qrd_static_refine::encode_again(
                            &mut encoder,
                            (boosted, quality),
                            // As above: never send the old picture after a privacy mode change.
                            || check_privacy_mode_changed(&sp, display_idx, &c),
                            #[cfg(target_os = "linux")]
                            || mutter_live(vs.source),
                            #[cfg(not(target_os = "linux"))]
                            || true,
                            |encoder| {
                                refine.on_round(now);
                                handle_one_frame(
                                    display_idx,
                                    &sp,
                                    kept,
                                    ms,
                                    encoder,
                                    recorder.clone(),
                                    &mut encode_fail_counter,
                                    &mut first_frame,
                                    capture_width,
                                    capture_height,
                                    // If this one is dropped nobody misses it.
                                    &mut Default::default(),
                                    Some(&mut key),
                                )
                            },
                        );
                        match sent {
                            Ok(Some(((ids, bytes, _), time))) => {
                                refine.sent(bytes, key, time, now);
                                frame_controller.set_send_extra(now, ids, bytes);
                            }
                            Ok(None) => refine.end("the desktop session is not live"),
                            Err(e) if e.to_string() == EXTRA_FAILED => refine.end(EXTRA_FAILED),
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            Err(err) => {
                c.discard();
                // This check may be redundant, but it is better to be safe.
                // The previous check in `sp.is_option_true(OPTION_REFRESH)` block may be enough.
                if vs.source.is_monitor() {
                    try_broadcast_display_changed(&sp, display_idx, &c, true)?;
                }
                // Not for a changed display, above: that one should be back at once.
                #[cfg(target_os = "macos")]
                if let Some(why) = c.stop_reason().filter(|_| vs.source.is_monitor()) {
                    let why = qrd_capture_health::why_stopped(why, || c.stop_reason());
                    log::warn!("the system ended the capture ({why:?})");
                    if why == scrap::sck::StopReason::User {
                        // All connections are being closed, see `server::new`.
                        crate::server::qrd_drop_ended(&sp);
                        qrd_capture_health::forget(display_idx);
                    } else {
                        qrd_capture_health::with(display_idx, |h| {
                            h.stopped(start.elapsed(), Instant::now())
                        });
                        qrd_capture_health::tell(&sp, display_idx, Some(why));
                    }
                }

                #[cfg(windows)]
                if !c.is_gdi() {
                    log::info!("dxgi error, fall back to gdi: {:?}", err);
                    if c.set_gdi() {
                        continue;
                    }
                    // Going on would ask the same again at once, without end: begin anew.
                    // 继续只会立刻再出同样的错，没完没了：改为重建采集。
                    log::warn!("gdi cannot be used either");
                }
                #[cfg(windows)]
                if vs.source.is_monitor() {
                    qrd_capture::check(&sp, qrd_remote_session, Some(&err.to_string()));
                }
                return Err(err.into());
            }
            _ => {
                #[cfg(target_os = "linux")]
                {
                    would_block_count = 0;
                }
            }
        }

        // LOCAL FORK (fast.6): in-flight window instead of "wait until the
        // current frame was fetched by everyone"; see wait_inflight.
        if vs.source.is_monitor() {
            check_privacy_mode_changed(&sp, display_idx, &c)?;
        }
        frame_controller.wait_inflight(3_000);
        frame_controller.pace();

        let elapsed = now.elapsed();
        // may need to enable frame(timeout)
        log::trace!("{:?} {:?}", time::Instant::now(), elapsed);
        if elapsed < spf {
            std::thread::sleep(spf - elapsed);
        }
    }

    #[cfg(target_os = "macos")]
    if vs.source.is_monitor() {
        qrd_capture_health::forget(display_idx);
    }
    Ok(())
}

struct Raii {
    display_idx: usize,
    name: String,
    try_vram: bool,
}

impl Raii {
    fn new(display_idx: usize, name: String) -> Self {
        log::info!("new video service: {}", name);
        VIDEO_QOS.lock().unwrap().new_display(name.clone());
        Raii {
            display_idx,
            name,
            try_vram: true,
        }
    }
}

impl Drop for Raii {
    fn drop(&mut self) {
        log::info!("stop video service: {}", self.name);
        #[cfg(feature = "vram")]
        if self.try_vram {
            VRamEncoder::set_not_use(self.name.clone(), false);
        }
        #[cfg(feature = "vram")]
        Encoder::update(scrap::codec::EncodingUpdate::Check);
        VIDEO_QOS.lock().unwrap().remove_display(&self.name);
        DISPLAY_CONN_IDS.lock().unwrap().remove(&self.display_idx);
    }
}

fn setup_encoder(
    c: &CapturerInfo,
    name: String,
    quality: f32,
    client_record: bool,
    record_incoming: bool,
    last_portable_service_running: bool,
    source: VideoSource,
    display_idx: usize,
) -> ResultType<(
    Encoder,
    EncoderCfg,
    CodecFormat,
    bool,
    Arc<Mutex<Option<Recorder>>>,
)> {
    let encoder_cfg = get_encoder_config(
        &c,
        name.to_string(),
        quality,
        client_record || record_incoming,
        last_portable_service_running,
        source,
    );
    Encoder::set_fallback(&encoder_cfg);
    let codec_format = Encoder::negotiated_codec();
    let recorder = get_recorder(record_incoming, display_idx, source == VideoSource::Camera);
    let use_i444 = Encoder::use_i444(&encoder_cfg);
    let encoder = Encoder::new(encoder_cfg.clone(), use_i444)?;
    Ok((encoder, encoder_cfg, codec_format, use_i444, recorder))
}

/// Leave out the encoders that this capture does not go with, and settle on a codec.
/// 去掉与这种采集方式不配的编码器，并确定编码格式。
#[cfg(feature = "vram")]
fn update_encoders(c: &CapturerInfo, name: String, portable_service: bool, source: VideoSource) {
    #[cfg(windows)]
    if portable_service || c.is_gdi() || source == VideoSource::Camera {
        log::info!("gdi:{}, portable:{}", c.is_gdi(), portable_service);
        VRamEncoder::set_not_use(name, true);
    }
    Encoder::update(scrap::codec::EncodingUpdate::Check);
}

fn get_encoder_config(
    c: &CapturerInfo,
    _name: String,
    quality: f32,
    record: bool,
    _portable_service: bool,
    _source: VideoSource,
) -> EncoderCfg {
    #[cfg(feature = "vram")]
    update_encoders(c, _name, _portable_service, _source);
    // https://www.wowza.com/community/t/the-correct-keyframe-interval-in-obs-studio/95162
    let keyframe_interval = if record { Some(240) } else { None };
    let negotiated_codec = Encoder::negotiated_codec();
    match negotiated_codec {
        CodecFormat::H264 | CodecFormat::H265 => {
            #[cfg(feature = "vram")]
            if let Some(feature) = VRamEncoder::try_get(&c.device(), negotiated_codec) {
                return EncoderCfg::VRAM(VRamEncoderConfig {
                    device: c.device(),
                    width: c.enc_width(),
                    height: c.enc_height(),
                    quality,
                    feature,
                    keyframe_interval,
                });
            }
            // LOCAL FORK (macOS): prefer the zero-copy VideoToolbox encoder.
            // It takes the captured IOSurface directly, so the frame never
            // makes the two full-frame trips the hwcodec path needs (out of the
            // surface, then into an AVFrame).
            //
            // H264 only if this Mac's encoder does it and the picture is not
            // too large (design 63, item 20); else VP9 below.
            //
            // RUSTDESK_VT_ZEROCOPY=0 forces the old path without a rebuild.
            //
            // `target_os`, not `cfg(quartz)`: that cfg is emitted by scrap's own
            // build.rs and is never set for this crate, so gating on it here
            // silently compiles the branch out -- which is exactly what happened
            // the first time.
            #[cfg(target_os = "macos")]
            if let Some(codec) = {
                use scrap::vtenc::{self, encoder::CodecKind};
                if negotiated_codec == CodecFormat::H265 {
                    vtenc::rest::h265_usable().then_some(CodecKind::H265)
                } else {
                    (vtenc::h264::usable() && vtenc::h264::fits(c.enc_width(), c.enc_height()))
                        .then_some(CodecKind::H264)
                }
            } {
                log::info!("using zero-copy VideoToolbox encoder for {codec:?}");
                return EncoderCfg::VTENC(scrap::vtenc::encoder::VtEncoderConfig {
                    codec,
                    width: c.enc_width(),
                    height: c.enc_height(),
                    quality,
                    keyframe_interval,
                });
            }
            #[cfg(feature = "hwcodec")]
            if let Some(hw) = HwRamEncoder::try_get(negotiated_codec) {
                return EncoderCfg::HWRAM(HwRamEncoderConfig {
                    name: hw.name,
                    mc_name: hw.mc_name,
                    width: c.enc_width(),
                    height: c.enc_height(),
                    quality,
                    keyframe_interval,
                });
            }
            EncoderCfg::VPX(VpxEncoderConfig {
                width: c.enc_width() as _,
                height: c.enc_height() as _,
                quality,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval,
            })
        }
        format @ (CodecFormat::VP8 | CodecFormat::VP9) => EncoderCfg::VPX(VpxEncoderConfig {
            width: c.enc_width() as _,
            height: c.enc_height() as _,
            quality,
            codec: if format == CodecFormat::VP8 {
                VpxVideoCodecId::VP8
            } else {
                VpxVideoCodecId::VP9
            },
            keyframe_interval,
        }),
        CodecFormat::AV1 => EncoderCfg::AOM(AomEncoderConfig {
            width: c.enc_width() as _,
            height: c.enc_height() as _,
            quality,
            keyframe_interval,
        }),
        _ => EncoderCfg::VPX(VpxEncoderConfig {
            width: c.enc_width() as _,
            height: c.enc_height() as _,
            quality,
            codec: VpxVideoCodecId::VP9,
            keyframe_interval,
        }),
    }
}

fn get_recorder(
    record_incoming: bool,
    display_idx: usize,
    camera: bool,
) -> Arc<Mutex<Option<Recorder>>> {
    #[cfg(windows)]
    let root = crate::platform::is_root();
    #[cfg(not(windows))]
    let root = false;
    let recorder = if record_incoming {
        use crate::hbbs_http::record_upload;

        let tx = if record_upload::is_enable() {
            let (tx, rx) = std::sync::mpsc::channel();
            record_upload::run(rx);
            Some(tx)
        } else {
            None
        };
        Recorder::new(RecorderContext {
            server: true,
            id: Config::get_id(),
            dir: crate::ui_interface::video_save_directory(root),
            display_idx,
            camera,
            tx,
        })
        .map_or(Default::default(), |r| Arc::new(Mutex::new(Some(r))))
    } else {
        Default::default()
    };

    recorder
}

#[cfg(target_os = "android")]
fn tell_capture_stopped(sp: &GenericService) {
    lazy_static::lazy_static! {
        static ref TOLD: Mutex<std::collections::HashSet<i32>> = Default::default();
    }
    let mut mb = MessageBox::new();
    mb.msgtype = "custom-nocancel-nook-hasclose".to_owned();
    mb.title = "Share screen".to_owned();
    mb.text = "qrd_android_capture_stopped".to_owned();
    let mut msg = Message::new();
    msg.set_message_box(mb);
    let n = sp.send_once_per_conn(msg, &mut TOLD.lock().unwrap());
    if n > 0 {
        log::info!("told {n} viewer(s) that the screen capture has stopped");
    }
}

#[cfg(target_os = "android")]
fn check_change_scale(sp: &GenericService, hardware: bool) -> ResultType<()> {
    use hbb_common::config::keys::OPTION_ENABLE_ANDROID_SOFTWARE_ENCODING_HALF_SCALE as SCALE_SOFT;

    // isStart flag is set at the end of startCapture() in Android, wait it to be set.
    // QRD: ask for the capture ourselves, so it comes back once the person at the device has
    // allowed screen recording again; MainService only starts it when a client is authorized.
    // QRD：主动要求开始采集。MainService 只在控制端通过验证时才开始采集，
    // 设备前的人重新允许录屏后，要靠这里重新开始。
    if scrap::is_start() != Some(true) {
        scrap::android::call_main_service_set_by_name("start_capture", None, None).ok();
    }
    let n = 60; // 3s
    for i in 0..n {
        if scrap::is_start() == Some(true) {
            log::info!("start flag is set");
            break;
        }
        log::info!("wait for start, {i}");
        std::thread::sleep(Duration::from_millis(50));
        if i == n - 1 {
            log::error!("wait for start timeout");
        }
    }
    if scrap::is_start() != Some(true) {
        // QRD: the screen-recording consent is gone (doc 85 K10). Say so to each viewer once,
        // instead of leaving it at "waiting for the picture" forever; the service retries.
        // QRD：录屏授权已经失效（文档 85 K10）。给每个控制端说一次，
        // 不要让它一直停在“等待画面传输”；视频服务会继续重试。
        tell_capture_stopped(sp);
        bail!("android: screen capture is not started");
    }
    let screen_size = scrap::screen_size();
    let scale_soft = hbb_common::config::option2bool(SCALE_SOFT, &Config::get_option(SCALE_SOFT));
    let half_scale = !hardware && scale_soft;
    log::info!("hardware: {hardware}, scale_soft: {scale_soft}, screen_size: {screen_size:?}",);
    scrap::android::call_main_service_set_by_name(
        "half_scale",
        Some(half_scale.to_string().as_str()),
        None,
    )
    .ok();
    let old_scale = screen_size.2;
    let new_scale = scrap::screen_size().2;
    log::info!("old_scale: {old_scale}, new_scale: {new_scale}");
    if old_scale != new_scale {
        log::info!("switch due to scale changed, {old_scale} -> {new_scale}");
        // switch is not a must, but it is better to do so.
        bail!("SWITCH");
    }
    Ok(())
}

fn check_privacy_mode_changed(
    sp: &GenericService,
    display_idx: usize,
    ci: &CapturerInfo,
) -> ResultType<()> {
    let privacy_mode_id_2 = get_privacy_mode_conn_id().unwrap_or(INVALID_PRIVACY_MODE_CONN_ID);
    if ci.privacy_mode_id != privacy_mode_id_2 {
        if privacy_mode_id_2 != INVALID_PRIVACY_MODE_CONN_ID {
            let msg_out = crate::common::make_privacy_mode_msg(
                back_notification::PrivacyModeState::PrvOnByOther,
                "".to_owned(),
            );
            sp.send_to_others(msg_out, privacy_mode_id_2);
        }
        log::info!("switch due to privacy mode changed");
        try_broadcast_display_changed(&sp, display_idx, ci, true).ok();
        bail!("SWITCH");
    }
    Ok(())
}

/// Host encode time: per display, sent to the viewers about once a second.
mod qrd_encode_time {
    use super::*;

    #[derive(Default)]
    pub(super) struct Acc {
        total_us: u64,
        max_us: u32,
        frames: u32,
        enc_us: u64,
        queue_us: u64,
        new_frames: u32,
        conv_us: u64,
        waits: u32,
        wait_us: u64,
        wait_max_us: u32,
        capture: QrdCapture,
        pub(super) hardware: bool,
        since: Option<Instant>,
    }

    fn us(d: Duration) -> u32 {
        d.as_micros().min(u32::MAX as u128) as u32
    }

    fn avg(total: u64, n: u32) -> u32 {
        total.checked_div(n as u64).unwrap_or(0) as u32
    }

    lazy_static::lazy_static! {
        static ref ACC: Mutex<HashMap<usize, Acc>> = Default::default();
    }

    impl Acc {
        /// A frame that came from the capture (doc 38 A.2); repeats of the last one are not
        /// counted here, they would pull the averages to zero.
        pub(super) fn add_capture(
            &mut self,
            wait: Option<Duration>,
            conv: Duration,
            capture: QrdCapture,
        ) {
            self.new_frames += 1;
            self.conv_us += us(conv) as u64;
            self.capture = capture;
            if let Some(w) = wait {
                self.waits += 1;
                self.wait_us += us(w) as u64;
                self.wait_max_us = self.wait_max_us.max(us(w));
            }
        }

        /// Adds one sent frame; returns the report when a second has passed.
        pub(super) fn add(
            &mut self,
            enc: Duration,
            queue: Duration,
            now: Instant,
        ) -> Option<QrdEncodeMs> {
            let since = *self.since.get_or_insert(now);
            let total = us(enc + queue);
            self.total_us += total as u64;
            self.max_us = self.max_us.max(total);
            self.enc_us += us(enc) as u64;
            self.queue_us += us(queue) as u64;
            self.frames += 1;
            if now.duration_since(since) < Duration::from_secs(1) {
                return None;
            }
            let r = QrdEncodeMs {
                avg_us: avg(self.total_us, self.frames),
                max_us: self.max_us,
                frames: self.frames,
                cap_wait_us: avg(self.wait_us, self.waits),
                conv_us: avg(self.conv_us, self.new_frames),
                // 0 means "an older host" to the controller.
                enc_us: avg(self.enc_us, self.frames).max(1),
                queue_us: avg(self.queue_us, self.frames),
                cap_wait_max_us: self.wait_max_us,
                new_frames: self.new_frames,
                capture: self.capture.into(),
                encoder: 1 + self.hardware as u32,
                ..Default::default()
            };
            *self = Acc {
                since: Some(now),
                capture: self.capture,
                ..Default::default()
            };
            Some(r)
        }
    }

    /// One captured frame; `wait` is `None` where the backend gives no time of arrival.
    pub(super) fn record_capture(
        display: usize,
        wait: Option<Duration>,
        conv: Duration,
        backend: scrap::CaptureBackend,
    ) {
        use scrap::CaptureBackend::*;
        let capture = match backend {
            Unknown => QrdCapture::QRD_CAP_UNKNOWN,
            Sck => QrdCapture::QRD_CAP_SCK,
            Dxgi => QrdCapture::QRD_CAP_DXGI,
            Gdi => QrdCapture::QRD_CAP_GDI,
            Mutter => QrdCapture::QRD_CAP_MUTTER,
            Portal => QrdCapture::QRD_CAP_PORTAL,
            X11 => QrdCapture::QRD_CAP_X11,
            Drm => QrdCapture::QRD_CAP_DRM,
        };
        ACC.lock()
            .unwrap()
            .entry(display)
            .or_default()
            .add_capture(wait, conv, capture);
    }

    /// One encoded frame; sends the averages to the viewers once a second.
    pub(super) fn record(
        display: usize,
        sp: &GenericService,
        enc: Duration,
        queue: Duration,
        hardware: bool,
    ) {
        let report = {
            let mut accs = ACC.lock().unwrap();
            let acc = accs.entry(display).or_default();
            acc.hardware = hardware;
            acc.add(enc, queue, Instant::now())
        };
        if let Some(mut r) = report {
            r.display = display as _;
            let mut misc = Misc::new();
            misc.set_qrd_encode_ms(r);
            let mut msg = Message::new();
            msg.set_misc(misc);
            sp.send(msg);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn qrd_reports_average_and_max_once_a_second() {
            let t0 = Instant::now();
            let mut a = Acc::default();
            let mut add = |us: u64, at: Instant| {
                a.add(
                    Duration::from_micros(us - 500),
                    Duration::from_micros(500),
                    at,
                )
            };
            assert!(add(2000, t0).is_none());
            assert!(add(4000, t0 + Duration::from_millis(500)).is_none());
            let r = add(6000, t0 + Duration::from_millis(1000)).unwrap();
            assert_eq!((r.avg_us, r.max_us, r.frames), (4000, 6000, 3));
            // A new window starts at the report.
            assert!(add(1000, t0 + Duration::from_millis(1500)).is_none());
            let r = add(3000, t0 + Duration::from_millis(2000)).unwrap();
            assert_eq!((r.avg_us, r.max_us, r.frames), (2000, 3000, 2));
            assert_eq!((r.enc_us, r.queue_us), (1500, 500));
        }

        #[test]
        fn qrd_repeated_frames_do_not_count_as_captured() {
            let ms = Duration::from_millis;
            let t0 = Instant::now();
            let mut a = Acc::default();
            a.add_capture(Some(ms(10)), ms(2), QrdCapture::QRD_CAP_MUTTER);
            a.add_capture(Some(ms(30)), ms(4), QrdCapture::QRD_CAP_MUTTER);
            a.add_capture(None, ms(6), QrdCapture::QRD_CAP_MUTTER);
            for _ in 0..8 {
                assert!(a.add(ms(1), ms(0), t0).is_none());
            }
            let r = a.add(ms(1), ms(0), t0 + ms(1000)).unwrap();
            assert_eq!((r.frames, r.new_frames), (9, 3));
            assert_eq!((r.cap_wait_us, r.cap_wait_max_us), (20_000, 30_000));
            assert_eq!(r.conv_us, 4000);
            // A still screen: only repeats, and the capture is still known.
            let r = a.add(ms(1), ms(0), t0 + ms(2000)).unwrap();
            assert_eq!((r.new_frames, r.cap_wait_us, r.conv_us), (0, 0, 0));
            assert_eq!(r.capture, QrdCapture::QRD_CAP_MUTTER.into());
        }
    }
}

/// Whether a refresh takes a new capture and encoder, and not only a key frame. For an encoder that
/// gives none on request it does (doc 89d §3.5).
fn refresh_restarts(screenshot: bool, capture_stuck: bool, key_frames: bool) -> bool {
    screenshot || capture_stuck || !key_frames
}

#[inline]
fn handle_one_frame(
    display: usize,
    sp: &GenericService,
    frame: EncodeInput,
    ms: i64,
    encoder: &mut Encoder,
    recorder: Arc<Mutex<Option<Recorder>>>,
    encode_fail_counter: &mut usize,
    first_frame: &mut bool,
    width: usize,
    height: usize,
    gate: &mut KeyframeGate,
    // An extra picture of a still screen (doc 89d). If the encoder fails on it nobody misses
    // anything, so that says nothing about the encoder.
    // It is set to whether a key frame came out.
    // 静止画面补的（文档 89d）。编码失败时谁也没有少看到什么，所以不拿它判断编码器好坏。
    extra: Option<&mut bool>,
    // To whom it went, its bytes, and how long the encoder took; zero if nothing came out.
) -> ResultType<(HashSet<i32>, usize, Duration)> {
    if *first_frame {
        // A new encoder starts with a key frame, which serves everybody.
        sp.snapshot(|_| Ok(()))?;
    } else if encoder.can_request_keyframe() {
        // New viewers wait in the service until a key frame came out (below).
        if sp.has_waiting() {
            gate.request(Instant::now());
        }
    } else {
        // An extra picture takes this road on purpose too (doc 89d T10): an encoder that cannot
        // ask for a key frame serves a new subscriber only by being made anew, whatever picture it
        // is encoding.
        // 补编的一张也有意走这条路（文档 89d T10）：不能按需出关键帧的编码器，无论正在编哪张画面，
        // 都只有重建才能让新订阅者得到画面。
        sp.snapshot(|sps| {
            // so that new sub and old sub share the same encoder after switch
            if sps.has_subscribes() {
                log::info!("switch due to new subscriber");
                bail!("SWITCH");
            }
            Ok(())
        })?;
    }
    let forced = gate.due(Instant::now()) && encoder.request_keyframe();

    let mut send_conn_ids: HashSet<i32> = Default::default();
    let mut bytes = 0usize;
    let mut took = Duration::ZERO;
    let first = *first_frame;
    let encode_start = time::Instant::now();
    let encoded = if extra.is_some() {
        encoder.encode_extra(frame, ms)
    } else {
        encoder.encode_to_message(frame, ms)
    };
    match encoded {
        Ok(mut vf) => {
            let encoded = encode_start.elapsed();
            took = encoded;
            #[cfg(target_os = "macos")]
            if encoder.input_surface() && vf.has_h264s() {
                qrd_h264_size::on_encoded(encoded, width, height, Instant::now());
            }
            if extra.is_none() {
                *encode_fail_counter = 0;
            }
            *first_frame = false;
            let key = has_keyframe(&vf);
            if let Some(extra) = extra {
                *extra = key;
            }
            if forced && !key {
                log::warn!("switch: the encoder ignored the key frame request");
                bail!("SWITCH");
            }
            gate.on_encoded(key, Instant::now());
            if gate.has_worked(Instant::now()) {
                qrd_keyframe::remember(Encoder::negotiated_codec());
            }
            if key && !first {
                sp.snapshot(|_| Ok(()))?;
            }
            vf.display = display as _;
            let mut msg = Message::new();
            msg.set_video_frame(vf);
            recorder
                .lock()
                .unwrap()
                .as_mut()
                .map(|r| r.write_message(&msg, width, height));
            bytes = msg.compute_size() as usize;
            send_conn_ids = sp.send_video_frame(msg);
            qrd_encode_time::record(
                display,
                sp,
                encoded,
                encode_start.elapsed().saturating_sub(encoded),
                encoder.is_hardware(),
            );
            if first {
                // The first frame of every (re)started video service -- its
                // size is what the viewer waits for before a picture.
                log::debug!(
                    "first frame of monitor{display}: {width}x{height}, {bytes} bytes, encoded in {} ms",
                    encode_start.elapsed().as_millis()
                );
            }
        }
        // Not an error: the encoder still works.
        Err(e) if e.to_string() == scrap::codec::ENCODE_DROPPED => {
            log::debug!("monitor{display}: {e}");
            match gate.on_dropped(forced || first, Instant::now()) {
                Dropped::GoOn => {}
                Dropped::Restart => {
                    log::warn!("switch: the encoder drops every frame");
                    bail!("SWITCH");
                }
                Dropped::GiveUp if qrd_keyframe::forget(Encoder::negotiated_codec()) => {
                    log::warn!(
                        "switch: the encoder drops every frame, though it has worked before"
                    );
                    bail!("SWITCH");
                }
                Dropped::GiveUp => {
                    encoder.disable();
                    log::error!("switch: this encoder never gets going, taking another one");
                    bail!("SWITCH");
                }
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Err(e) if extra.is_some() => {
            log::debug!("monitor{display}: extra picture: {e:?}");
            // Of a software encoder this is mostly its rate control, which has left the picture
            // out; the next one may come out.
            // 软件编码器多半是码率控制丢掉了这一张，下一张可能就有了。
            if encoder.is_hardware() {
                bail!(EXTRA_FAILED);
            }
        }
        Err(e) => {
            *encode_fail_counter += 1;
            // The screen may stand still now, then there is no next picture to make up for this.
            gate.on_failed(Instant::now());
            // Encoding errors are not frequent except on Android
            if !cfg!(target_os = "android") {
                log::error!("encode fail: {e:?}, times: {}", *encode_fail_counter,);
            }
            let max_fail_times = if cfg!(target_os = "android") && encoder.is_hardware() {
                9
            } else {
                3
            };
            let repeat = !encoder.latency_free();
            // repeat encoders can reach max_fail_times on the first frame
            if (first && !repeat) || *encode_fail_counter >= max_fail_times {
                *encode_fail_counter = 0;
                if encoder.is_hardware() {
                    encoder.disable();
                    log::error!("switch due to encoding fails, first frame: {first}, error: {e:?}");
                    bail!("SWITCH");
                }
            }
            match e.to_string().as_str() {
                scrap::codec::ENCODE_NEED_SWITCH => {
                    encoder.disable();
                    log::error!("switch due to encoder need switch");
                    bail!("SWITCH");
                }
                _ => {}
            }
            // A hardware encoder is tried again until it counts as broken, above: one that is made
            // anew each time would never get there.
            if forced && !encoder.is_hardware() {
                log::info!("switch: the forced key frame failed");
                bail!("SWITCH");
            }
        }
    }
    Ok((send_conn_ids, bytes, took))
}

fn has_keyframe(vf: &VideoFrame) -> bool {
    use video_frame::Union::*;
    match &vf.union {
        Some(Vp9s(f) | Vp8s(f) | Av1s(f) | H264s(f) | H265s(f)) => f.frames.iter().any(|f| f.key),
        _ => false,
    }
}

#[inline]
pub fn refresh() {
    #[cfg(target_os = "android")]
    Display::refresh_size();
}

#[cfg(windows)]
fn start_uac_elevation_check() {
    static START: Once = Once::new();
    START.call_once(|| {
        if !crate::platform::is_installed() && !crate::platform::is_root() {
            std::thread::spawn(|| loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if let Ok(uac) = is_process_consent_running() {
                    *IS_UAC_RUNNING.lock().unwrap() = uac;
                }
                if !crate::platform::is_elevated(None).unwrap_or(false) {
                    if let Ok(elevated) = crate::platform::is_foreground_window_elevated() {
                        *IS_FOREGROUND_WINDOW_ELEVATED.lock().unwrap() = elevated;
                    }
                }
            });
        }
    });
}

#[inline]
fn try_broadcast_display_changed(
    sp: &GenericService,
    display_idx: usize,
    cap: &CapturerInfo,
    refresh: bool,
) -> ResultType<()> {
    if refresh {
        // Get display information immediately.
        crate::display_service::check_displays_changed().ok();
    }
    if let Some(display) = check_display_changed(
        cap.ndisplay,
        cap.current,
        (cap.origin.0, cap.origin.1, cap.width, cap.height),
    ) {
        log::info!("Display {} changed", display);
        if let Some(msg_out) =
            make_display_changed_msg(display_idx, Some(display), VideoSource::Monitor)
        {
            let msg_out = Arc::new(msg_out);
            sp.send_shared(msg_out.clone());
            #[cfg(windows)]
            qrd_encoded_size::told(&sp.name());
            // switch display may occur before the first video frame, add snapshot to send to new subscribers
            sp.snapshot(move |sps| {
                sps.send_shared(msg_out.clone());
                Ok(())
            })?;
            bail!("SWITCH");
        }
    }
    Ok(())
}

pub fn make_display_changed_msg(
    display_idx: usize,
    opt_display: Option<DisplayInfo>,
    source: VideoSource,
) -> Option<Message> {
    let display = match opt_display {
        Some(d) => d,
        None => match source {
            VideoSource::Monitor => display_service::get_display_info(display_idx)?,
            VideoSource::Camera => camera::Cameras::get_sync_cameras()
                .get(display_idx)?
                .clone(),
        },
    };
    let mut misc = Misc::new();
    misc.set_switch_display(SwitchDisplay {
        display: display_idx as _,
        x: display.x,
        y: display.y,
        width: display.width,
        height: display.height,
        cursor_embedded: match source {
            VideoSource::Monitor => display_service::capture_cursor_embedded(),
            VideoSource::Camera => false,
        },
        #[cfg(not(target_os = "android"))]
        resolutions: Some(SupportedResolutions {
            resolutions: match source {
                VideoSource::Monitor => {
                    // QRDesk (doc 36 A.12 item 3): a Wayland display has no name, but our Mutter
                    // virtual monitor has its menu sizes; without them a SwitchDisplay (a resize)
                    // would empty the controller's resolution menu.
                    #[cfg(target_os = "linux")]
                    let unnamed_ok = !is_x11() && scrap::wayland::mutter::is_virtual_active();
                    #[cfg(not(target_os = "linux"))]
                    let unnamed_ok = false;
                    if display.name.is_empty() && !unnamed_ok {
                        vec![]
                    } else {
                        crate::platform::resolutions(&display.name)
                    }
                }
                VideoSource::Camera => camera::Cameras::get_camera_resolution(display_idx)
                    .ok()
                    .into_iter()
                    .collect(),
            },
            ..SupportedResolutions::default()
        })
        .into(),
        original_resolution: display.original_resolution,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_misc(misc);
    Some(msg_out)
}

fn check_qos(
    encoder: &mut Encoder,
    ratio: &mut f32,
    spf: &mut Duration,
    client_record: bool,
    send_counter: &mut usize,
    second_instant: &mut Instant,
    name: &str,
) -> ResultType<()> {
    let mut video_qos = VIDEO_QOS.lock().unwrap();
    *spf = video_qos.spf();
    if *ratio != video_qos.ratio() {
        *ratio = video_qos.ratio();
        if encoder.support_changing_quality() {
            allow_err!(encoder.set_quality(*ratio));
            video_qos.store_bitrate(encoder.bitrate());
        } else {
            // Now only vaapi doesn't support changing quality
            if !video_qos.in_vbr_state() && !video_qos.latest_quality().is_custom() {
                log::info!("switch to change quality");
                bail!("SWITCH");
            }
        }
    }
    if client_record != video_qos.record() {
        log::info!("switch due to record changed");
        bail!("SWITCH");
    }
    if second_instant.elapsed() > Duration::from_secs(1) {
        *second_instant = Instant::now();
        video_qos.update_display_data(&name, *send_counter);
        *send_counter = 0;
    }
    drop(video_qos);
    Ok(())
}

pub fn set_take_screenshot(source: VideoSource, display_idx: usize, sid: String, tx: Sender) {
    SCREENSHOTS.lock().unwrap().insert(
        (source, display_idx),
        Screenshot {
            sid,
            tx,
            restore_vram: false,
        },
    );
}

const SCREENSHOT_FAILED: &str = "Failed to take screenshot, please try again later.";

fn handle_screenshot(screenshot: Screenshot, msg: String, w: usize, h: usize, data: Vec<u8>) {
    let mut response = ScreenshotResponse::new();
    response.sid = screenshot.sid;
    if msg.is_empty() {
        if data.is_empty() {
            response.msg = SCREENSHOT_FAILED.to_owned();
        } else {
            fn encode_png(width: usize, height: usize, rgba: Vec<u8>) -> ResultType<Vec<u8>> {
                let mut png = Vec::new();
                let mut encoder =
                    repng::Options::smallest(width as _, height as _).build(&mut png)?;
                encoder.write(&rgba)?;
                encoder.finish()?;
                Ok(png)
            }
            match encode_png(w as _, h as _, data) {
                Ok(png) => {
                    response.data = png.into();
                }
                Err(e) => {
                    response.msg = format!("Error encoding png: {}", e);
                }
            }
        }
    } else {
        response.msg = msg;
    }
    let mut msg_out = Message::new();
    msg_out.set_screenshot_response(response);
    if let Err(e) = screenshot
        .tx
        .send((hbb_common::tokio::time::Instant::now(), Arc::new(msg_out)))
    {
        log::error!("Failed to send screenshot, {}", e);
    }
}

#[cfg(test)]
mod qrd_pace_tests {
    use super::*;

    // Named qrd_* so release/run-tests.sh picks it up.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn qrd_extra_pictures_take_a_place_but_do_not_judge_the_link() {
        let mut c = VideoFrameController::new(0);
        let now = Instant::now();
        let ids = HashSet::from([1]);
        c.set_send(now, ids.clone(), 1000);
        c.set_send_extra(now, ids.clone(), 200_000);
        c.set_send(now, ids, 2000);
        let counts = |c: &VideoFrameController| -> Vec<bool> {
            c.inflight[&1].iter().map(|x| x.counts).collect()
        };
        // The third had to wait behind the second.
        assert_eq!(counts(&c), [true, false, false]);
        // The next capture is not held for the extra one.
        assert_eq!(c.sent_window.iter().map(|x| x.1).sum::<usize>(), 3000);
    }

    /// The round trip takes longer than a frame, so the queue is never empty while the screen
    /// moves: only the frames that waited for the extra picture may stay out of the judgement.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn qrd_after_an_extra_picture_the_link_is_judged_again_at_once() {
        for in_flight in 1..4 {
            let mut c = VideoFrameController::new(0);
            let ids = HashSet::from([1]);
            c.set_send_extra(Instant::now(), ids.clone(), 20_000);
            for _ in 1..in_flight {
                c.set_send(Instant::now(), ids.clone(), 1000);
            }
            let mut counted = vec![];
            for _ in 0..100 {
                c.set_send(Instant::now(), ids.clone(), 1000);
                counted.push(c.inflight[&1].back().unwrap().counts);
                c.on_fetched(1, &ids);
                assert_eq!(c.inflight[&1].len(), in_flight);
            }
            // The first of them left before the extra one had arrived.
            assert!(!counted[0]);
            assert!(counted[1..].iter().all(|x| *x), "{in_flight}: {counted:?}");
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn qrd_waiting_behind_an_extra_picture_is_not_a_blocked_link() {
        let mut c = VideoFrameController::new(0);
        c.inflight_limit = 2;
        let ids = HashSet::from([1]);
        c.set_send_extra(Instant::now(), ids.clone(), 200_000);
        assert_eq!(c.blocked(&ids), None);
        c.set_send(Instant::now(), ids.clone(), 1000);
        assert_eq!(c.blocked(&ids), Some(false));
        c.on_fetched(1, &ids);
        assert_eq!(c.blocked(&ids), None);
        c.set_send(Instant::now(), ids.clone(), 1000);
        // Still behind the one that waited.
        assert_eq!(c.blocked(&ids), Some(false));
        c.on_fetched(1, &ids);
        c.set_send(Instant::now(), ids.clone(), 1000);
        assert_eq!(c.blocked(&ids), Some(true));
    }

    #[test]
    fn qrd_pace_holds_over_budget_and_not_under() {
        const TARGET: u32 = 1000;
        VIDEO_QOS.lock().unwrap().store_bitrate(TARGET);
        let mut c = VideoFrameController::new(99);
        c.pace_factor = 1.5;
        // How long it is held from `begin` on, by a clock that only the waits move.
        let held = |c: &mut VideoFrameController, begin: Instant| {
            let mut now = begin;
            loop {
                match c.pace_wait(TARGET, begin, now) {
                    Duration::ZERO => return now - begin,
                    wait => now += wait,
                }
            }
        };
        let t = Instant::now();
        // 0.75 Mbit in the last second: under the 1.5 Mbit budget.
        c.sent_window.push_back((t, 93_750));
        assert_eq!(held(&mut c, t), Duration::ZERO);
        // 2.4 Mbit more: over budget, held up to PACE_MAX_WAIT.
        c.sent_window.push_back((t, 300_000));
        assert_eq!(held(&mut c, t), PACE_MAX_WAIT);
        // Only until enough of it is a second ago.
        let short = held(&mut c, t + PACE_WINDOW - Duration::from_millis(100));
        assert_eq!(short, Duration::from_millis(105));
        assert!(c.sent_window.is_empty());
        // The capture itself is held: a sleep is never shorter than asked for. The frame lies ahead, so
        // that it does not get too old if this computer pauses.
        let ahead = Instant::now() + Duration::from_secs(600);
        c.sent_window.push_back((ahead, 300_000));
        let t = Instant::now();
        c.pace();
        assert!(t.elapsed() >= PACE_MAX_WAIT, "{:?}", t.elapsed());
        // Off: nothing is even looked at.
        c.sent_window.push_front((t - PACE_WINDOW * 2, 1));
        let paced = c.paced;
        c.pace_factor = 0.0;
        c.pace();
        assert_eq!((c.paced, c.sent_window.len()), (paced, 2));
    }
}

/// QRD (Windows capture failures): tell the viewer why there is no picture when a Windows host
/// cannot capture, instead of leaving it on "waiting for image" / black.
#[cfg(windows)]
mod qrd_capture {
    use super::*;
    use std::collections::HashMap;

    /// No frame for this long (since the service first tried, across its
    /// restarts) before the viewer is told; the acceptance bound is 3 s.
    const NOTICE_AFTER: time::Duration = time::Duration::from_millis(1500);

    struct Health {
        since: Instant,
        failed: bool,
    }

    lazy_static::lazy_static! {
        static ref HEALTH: Mutex<HashMap<String, Health>> = Default::default();
        static ref SENT: Mutex<HashMap<String, HashSet<i32>>> = Default::default();
    }

    /// This process runs in a session other than the physical console
    /// (in practice: a Remote Desktop session).
    pub fn in_remote_session() -> bool {
        crate::platform::windows::is_physical_console_session() == Some(false)
    }

    /// Capture is not working yet (`err` when it just failed).
    pub fn check(sp: &GenericService, remote_session: bool, err: Option<&str>) {
        let name = sp.name();
        let tip = {
            let mut lock = HEALTH.lock().unwrap();
            let h = lock.entry(name.clone()).or_insert_with(|| Health {
                since: Instant::now(),
                failed: false,
            });
            if err.is_some() {
                h.failed = true;
            }
            if h.since.elapsed() < NOTICE_AFTER {
                return;
            }
            if remote_session {
                "qrd_rdp_capture_tip"
            } else if h.failed {
                "qrd_capture_failed_tip"
            } else {
                return;
            }
        };
        let mut mb = MessageBox::new();
        mb.msgtype = "custom-nocancel-nook-hasclose".to_owned();
        mb.title = "qrd_capture_title".to_owned();
        mb.text = tip.to_owned();
        let mut msg = Message::new();
        msg.set_message_box(mb);
        let mut sent = SENT.lock().unwrap();
        let n = sp.send_once_per_conn(msg, sent.entry(name.clone()).or_default());
        if n > 0 {
            log::info!("{name}: no picture, told {n} viewer(s): {tip} (last error: {err:?})");
        }
    }

    /// A frame was captured: forget the failure, notify again next time.
    pub fn ok(name: &str) {
        if HEALTH.lock().unwrap().remove(name).is_some() {
            SENT.lock().unwrap().remove(name);
        }
    }
}

#[cfg(test)]
mod qrd_join_tests {
    use super::*;
    use hbb_common::tokio::sync::mpsc::unbounded_channel;

    type Rx = UnboundedReceiver<(hbb_common::tokio::time::Instant, Arc<Message>)>;

    fn viewer(id: i32) -> (ConnInner, Rx) {
        let (tx, rx) = unbounded_channel();
        (ConnInner::new(id, None, Some(tx)), rx)
    }

    fn keys(rx: &mut Rx) -> Vec<bool> {
        let mut v = vec![];
        while let Ok((_, m)) = rx.try_recv() {
            if let Some(message::Union::VideoFrame(vf)) = &m.union {
                v.push(has_keyframe(vf));
            }
        }
        v
    }

    /// Design 63, item 4: a second viewer starts with a key frame, and the first one keeps getting
    /// every frame of the same encoder.
    #[test]
    fn qrd_second_viewer_starts_with_a_key_frame_without_a_restart() {
        let sp = GenericService::new("qrd-test".to_owned(), true);
        let mut encoder = Encoder::new(
            EncoderCfg::VPX(VpxEncoderConfig {
                width: 320,
                height: 240,
                quality: 1.0,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval: None,
            }),
            false,
        )
        .unwrap();
        let yuv = vec![128u8; 512 * 512 * 2];
        let mut gate = KeyframeGate::default();
        let (mut fails, mut first, mut ms) = (0, true, 0);
        let mut encode = |gate: &mut KeyframeGate| {
            ms += 33;
            let recorder = Default::default();
            handle_one_frame(
                0,
                &sp,
                EncodeInput::YUV(&yuv),
                ms,
                &mut encoder,
                recorder,
                &mut fails,
                &mut first,
                320,
                240,
                gate,
                None,
            )
            .unwrap()
            .0
        };

        let (a, mut rx_a) = viewer(1);
        sp.on_subscribe(a);
        encode(&mut gate);
        encode(&mut gate);
        assert_eq!(keys(&mut rx_a), [true, false]);

        // Too soon after the last key frame: the new viewer gets nothing yet, the first one goes on.
        let (b, mut rx_b) = viewer(2);
        sp.on_subscribe(b);
        assert_eq!(encode(&mut gate), HashSet::from([1]));
        assert!(keys(&mut rx_b).is_empty());

        std::thread::sleep(Duration::from_millis(550));
        assert_eq!(encode(&mut gate), HashSet::from([1, 2]));
        encode(&mut gate);
        assert_eq!(keys(&mut rx_a), [false, true, false]);
        assert_eq!(keys(&mut rx_b), [true, false]);
        assert!(!sp.has_waiting());
    }

    /// A hardware encoder: no key frame on request, and one that can be made to fail.
    struct Hardware {
        fails: bool,
        given_up: Arc<Mutex<bool>>,
        /// Those it was set to.
        qualities: Arc<Mutex<Vec<f32>>>,
        keys: bool,
    }

    impl scrap::codec::EncoderApi for Hardware {
        fn new(_cfg: EncoderCfg, _i444: bool) -> ResultType<Self> {
            bail!("not used")
        }
        fn encode_to_message(&mut self, _: EncodeInput, _: i64) -> ResultType<VideoFrame> {
            if self.fails {
                bail!("no valid frame");
            }
            let mut vf = VideoFrame::new();
            vf.set_h265s(EncodedVideoFrames {
                frames: vec![EncodedVideoFrame {
                    key: self.keys,
                    ..Default::default()
                }],
                ..Default::default()
            });
            Ok(vf)
        }
        fn yuvfmt(&self) -> scrap::EncodeYuvFormat {
            unreachable!()
        }
        #[cfg(feature = "vram")]
        fn input_texture(&self) -> bool {
            false
        }
        fn set_quality(&mut self, ratio: f32) -> ResultType<()> {
            self.qualities.lock().unwrap().push(ratio);
            Ok(())
        }
        fn bitrate(&self) -> u32 {
            0
        }
        fn support_changing_quality(&self) -> bool {
            true
        }
        fn latency_free(&self) -> bool {
            true
        }
        fn is_hardware(&self) -> bool {
            true
        }
        fn disable(&self) {
            *self.given_up.lock().unwrap() = true;
        }
    }

    /// Encodes a picture; the state of a running video service.
    struct Running {
        sp: GenericService,
        encoder: Encoder,
        fails: usize,
        first: bool,
        gate: KeyframeGate,
    }

    impl Running {
        fn hardware(fails: bool) -> (Self, Arc<Mutex<bool>>) {
            let given_up = Arc::new(Mutex::new(false));
            let encoder = Self::encoder(Hardware {
                fails,
                given_up: given_up.clone(),
                qualities: Default::default(),
                keys: false,
            });
            let running = Self {
                sp: GenericService::new("qrd-test".to_owned(), true),
                encoder,
                fails: 0,
                first: false,
                gate: Default::default(),
            };
            (running, given_up)
        }

        fn encoder(codec: Hardware) -> Encoder {
            Encoder {
                codec: Box::new(codec),
            }
        }

        fn encode(&mut self, extra: bool) -> ResultType<(HashSet<i32>, usize, Duration)> {
            self.encode_key(extra.then_some(&mut false))
        }

        fn encode_key(
            &mut self,
            extra: Option<&mut bool>,
        ) -> ResultType<(HashSet<i32>, usize, Duration)> {
            handle_one_frame(
                0,
                &self.sp,
                EncodeInput::YUV(&[]),
                0,
                &mut self.encoder,
                Default::default(),
                &mut self.fails,
                &mut self.first,
                320,
                240,
                &mut self.gate,
                extra,
            )
        }
    }

    /// Doc 89d T8: nothing depends on an extra picture, so its failures do not count.
    #[test]
    fn qrd_a_failed_extra_picture_does_not_give_up_the_encoder() {
        let (mut r, given_up) = Running::hardware(true);
        assert!(r.encode(false).is_ok());
        for _ in 0..10 {
            assert_eq!(r.encode(true).unwrap_err().to_string(), EXTRA_FAILED);
        }
        assert_eq!(r.fails, 1);
        // Nor does one that works make good for the other failures.
        let (worked, _) = Running::hardware(false);
        let failing = std::mem::replace(&mut r.encoder, worked.encoder);
        assert!(r.encode(true).is_ok());
        assert_eq!(r.fails, 1);
        r.encoder = failing;
        assert!(!*given_up.lock().unwrap());
        assert!(r.encode(false).is_ok());
        assert_eq!(r.encode(false).unwrap_err().to_string(), "SWITCH");
        assert!(*given_up.lock().unwrap());
    }

    /// Doc 89d T10: a hardware encoder gives no key frame on request, so whoever joins or refreshes
    /// gets a new one, extra pictures or not. That is also how a capture gets from GDI back to DXGI.
    #[test]
    fn qrd_a_hardware_encoder_is_made_anew_for_a_viewer_or_a_refresh() {
        for extra in [false, true] {
            let (mut r, given_up) = Running::hardware(false);
            let (a, _rx_a) = viewer(1);
            r.first = true;
            r.sp.on_subscribe(a);
            assert_eq!(r.encode(false).unwrap().0, HashSet::from([1]));
            assert_eq!(r.encode(extra).unwrap().0, HashSet::from([1]));
            let (b, _rx_b) = viewer(2);
            r.sp.on_subscribe(b);
            assert_eq!(r.encode(extra).unwrap_err().to_string(), "SWITCH");
            assert!(!*given_up.lock().unwrap());
        }
        assert!(refresh_restarts(false, false, false));
        assert!(!refresh_restarts(false, false, true));
        assert!(refresh_restarts(true, false, true) && refresh_restarts(false, true, true));
    }

    #[test]
    fn qrd_an_extra_key_frame_is_noticed() {
        for keys in [false, true] {
            let (mut r, given_up) = Running::hardware(false);
            r.encoder = Running::encoder(Hardware {
                fails: false,
                given_up,
                qualities: Default::default(),
                keys,
            });
            let mut key = !keys;
            r.encode_key(Some(&mut key)).unwrap();
            assert_eq!(key, keys);
        }
    }

    /// Doc 89d §3.4: privacy mode and the session first, and the quality is always put back.
    #[test]
    fn qrd_an_extra_picture_leaves_the_quality_as_it_was() {
        let again = |privacy: bool, live: bool, encode: ResultType<usize>| {
            let qualities = Arc::new(Mutex::new(vec![]));
            let mut encoder = Running::encoder(Hardware {
                fails: false,
                given_up: Default::default(),
                qualities: qualities.clone(),
                keys: false,
            });
            let seen = std::cell::RefCell::new(vec![]);
            let res = qrd_static_refine::encode_again(
                &mut encoder,
                (1.34, 0.67),
                || {
                    seen.borrow_mut().push("privacy");
                    if privacy {
                        Ok(())
                    } else {
                        bail!("SWITCH")
                    }
                },
                || {
                    seen.borrow_mut().push("live");
                    live
                },
                |_| {
                    seen.borrow_mut().push("encode");
                    assert_eq!(*qualities.lock().unwrap(), [1.34]);
                    encode
                },
            );
            let res = res.map(|x| x.map(|x| x.0)).map_err(|e| e.to_string());
            let qualities = qualities.lock().unwrap().clone();
            (res, seen.into_inner(), qualities)
        };
        let all = vec!["privacy", "live", "encode"];
        // One that went out, one that the encoder left out, and a failure.
        for bytes in [1000, 0] {
            let want = (Ok(Some(bytes)), all.clone(), vec![1.34, 0.67]);
            assert_eq!(again(true, true, Ok(bytes)), want);
        }
        let failed = again(true, true, Err(anyhow!(EXTRA_FAILED)));
        assert_eq!(
            failed,
            (Err(EXTRA_FAILED.to_owned()), all, vec![1.34, 0.67])
        );
        // Nothing is encoded.
        let changed = again(false, true, Ok(1));
        assert_eq!(changed, (Err("SWITCH".to_owned()), vec!["privacy"], vec![]));
        let locked = again(true, false, Ok(1));
        assert_eq!(locked, (Ok(None), vec!["privacy", "live"], vec![]));
    }
}
