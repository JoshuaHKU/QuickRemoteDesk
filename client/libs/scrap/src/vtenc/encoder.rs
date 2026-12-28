//! `EncoderApi` implementation that feeds an IOSurface straight to
//! VTCompressionSession.
//!
//! Everything the rest of the pipeline sees is unchanged -- same `VideoFrame`
//! with Annex-B H265 payloads, same bitrate maths as the hwcodec path so image
//! quality at a given "quality" setting is comparable. The only difference is
//! that the pixels never come back to the CPU.
//!
//! 把 IOSurface 直接交给 VTCompressionSession 编码，像素不回到 CPU。对其余部分来说没有变化：同样
//! 的 `VideoFrame`，码率算法也与 hwcodec 一致，相同质量设置下画质可比。

use crate::codec::{base_bitrate, EncoderApi, EncoderCfg, ENCODE_DROPPED};
use crate::still::StillCost;
use crate::vtenc::{annexb, bitstream};
use crate::{EncodeInput, EncodeYuvFormat, Pixfmt};
use apple_cf::{
    cf::{AsCFType, CFDictionary, CFType},
    cm::{CMSampleBuffer, CMTime},
    cv::CVPixelBuffer,
    iosurface::IOSurface,
};
use hbb_common::{
    anyhow::{anyhow, bail, Context},
    bytes::Bytes,
    log,
    message_proto::{EncodedVideoFrame, EncodedVideoFrames, VideoFrame},
    ResultType,
};
use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context as TaskContext, Poll, Wake},
    time::{Duration, Instant},
};
use videotoolbox::compression::{CompressionSession, ProfileLevel};
use videotoolbox::ffi;
use videotoolbox::session::Codec;
use videotoolbox::VTError;

/// Timescale for presentation timestamps. Milliseconds -- the caller hands us
/// `ms` and nothing downstream depends on a finer unit.
const TIMESCALE: i32 = 1000;

/// The frame rate a session is built for, until `set_framerate`.
const DEFAULT_FPS: u32 = 30;

/// How long to wait for a forced key frame. The slowest one measured took 47 ms.
const FORCED_KEY_TIMEOUT: Duration = Duration::from_millis(500);

/// The first picture of a new session may have to start the encoder service.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Average frame time of the H.264 profile below is the same as H.265's, but only while no other
/// program encodes (design 63, stage 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecKind {
    H264,
    H265,
}

#[derive(Debug, Clone)]
pub struct VtEncoderConfig {
    pub codec: CodecKind,
    pub width: usize,
    pub height: usize,
    pub quality: f32,
    pub keyframe_interval: Option<usize>,
}

pub struct VtEncoder {
    session: CompressionSession,
    config: VtEncoderConfig,
    bitrate: u32,
    /// Reused across frames so the per-frame path does not allocate.
    scratch: Vec<u8>,
    force_key: bool,
    /// Expected frame rate, kept for a rebuilt session.
    fps: u32,
    /// When the session was last replaced after an error.
    renewed: Option<Instant>,
}

/// An error this soon after the session was replaced is not cured by replacing it again.
const RENEW_GAP: Duration = Duration::from_secs(10);

impl VtEncoder {
    /// Same curve the hwcodec path uses, so a given quality slider position
    /// produces a comparable picture whichever encoder is active. Diverging here
    /// would look like a quality regression when the zero-copy path turns on.
    pub fn calc_bitrate(width: usize, height: usize, ratio: f32) -> u32 {
        let base = base_bitrate(width as _, height as _) as f32 * ratio;
        let threshold = 2000.0;
        let decay_rate = 0.001;
        let factor: f32 = if base > threshold {
            1.0 + 0.5 / (1.0 + (base - threshold) * decay_rate)
        } else {
            1.5
        };
        (base * factor) as u32
    }

    fn build_session(cfg: &VtEncoderConfig, bitrate_kbps: u32) -> ResultType<CompressionSession> {
        let session = Self::build_session_(cfg, bitrate_kbps)?;
        let _ = set_rate_limit(&session, bitrate_kbps);
        Ok(session)
    }

    fn build_session_(cfg: &VtEncoderConfig, bitrate_kbps: u32) -> ResultType<CompressionSession> {
        let codec = match cfg.codec {
            CodecKind::H264 => Codec::H264,
            CodecKind::H265 => Codec::HEVC,
        };
        let mut builder = CompressionSession::builder(cfg.width as i32, cfg.height as i32, codec)
            // `true` lets the encoder save power by running slower: a 4K HEVC session then falls to
            // about 25 fps after a few seconds, against a steady 30 with `false` (design 63, stage
            // 0, Apple M4). It only takes effect when the session is created.
            .with_real_time(false)
            // No B-frames: reordering adds latency and delivers frames out of
            // presentation order, neither of which suits a live desktop stream.
            .with_allow_frame_reordering(false)
            .with_average_bit_rate((bitrate_kbps as i32).saturating_mul(1000))
            .with_expected_frame_rate(DEFAULT_FPS as f64)
            .with_max_keyframe_interval(cfg.keyframe_interval.unwrap_or(300) as i32);
        if cfg.codec == CodecKind::H264 {
            // Every browser takes Constrained High; Baseline would cost picture quality.
            builder = builder.with_profile_level(ProfileLevel::H264ConstrainedHighAutoLevel);
        }
        let session = builder
            .build()
            .map_err(|e| anyhow!("create VideoToolbox {:?} session: {e:?}", cfg.codec))?;
        if cfg.codec == CodecKind::H264 {
            set_colour(&session);
        }
        Ok(session)
    }

    /// Encode one picture on a new session and check what comes out: a key frame with its
    /// parameter sets, made by the hardware.
    pub(super) fn probe(codec: CodecKind, width: usize, height: usize) -> ResultType<()> {
        let cfg = VtEncoderConfig {
            codec,
            width,
            height,
            quality: 1.0,
            keyframe_interval: None,
        };
        let session = Self::build_session(&cfg, Self::calc_bitrate(width, height, 1.0))?;
        let surface = IOSurface::create(width, height, 0x42475241, 4)
            .ok_or_else(|| anyhow!("no surface for the test picture"))?;
        let sample = encode_forced_key(&session, &surface, 0, PROBE_TIMEOUT)?;
        if !bitstream::is_keyframe(&sample)
            || bitstream::parameter_sets(&sample, codec == CodecKind::H265).is_none()
        {
            bail!("the test picture is not a key frame with parameter sets");
        }
        if !uses_hardware(&session) {
            bail!("the encoder is a software one");
        }
        Ok(())
    }

    /// Encode one surface. Returns Annex-B bytes plus whether it was a keyframe.
    fn encode_surface(&mut self, surface: &IOSurface, ms: i64) -> ResultType<(Vec<u8>, bool)> {
        if std::mem::take(&mut self.force_key) {
            let sample = encode_forced_key(&self.session, surface, ms, FORCED_KEY_TIMEOUT)?;
            let block = sample
                .data_buffer()
                .ok_or_else(|| anyhow!("forced key frame carries no data"))?;
            let data = block
                .copy_data_bytes(0, block.data_length())
                .ok_or_else(|| anyhow!("forced key frame could not be copied"))?;
            return self.to_annexb(&sample, &data);
        }
        let frame = self
            .session
            .encode(surface, (ms, TIMESCALE))
            .map_err(|e| anyhow!("VideoToolbox encode failed: {e:?}"))?;
        let sample = frame
            .cm_sample_buffer()
            .ok_or_else(|| anyhow!(ENCODE_DROPPED))?;
        self.to_annexb(sample, &frame.data)
    }

    fn may_renew(&mut self, now: Instant) -> bool {
        let may = self
            .renewed
            .map_or(true, |t| now.saturating_duration_since(t) >= RENEW_GAP);
        if may {
            self.renewed = Some(now);
        }
        may
    }

    fn to_annexb(&mut self, sample: &CMSampleBuffer, data: &[u8]) -> ResultType<(Vec<u8>, bool)> {
        let key = bitstream::is_keyframe(sample);
        let ps = bitstream::parameter_sets(sample, self.config.codec == CodecKind::H265);
        let nal_len = ps.as_ref().map(|p| p.nal_length_size).unwrap_or(4);

        self.scratch.clear();
        // Parameter sets ride ahead of every keyframe. VideoToolbox keeps them out
        // of the bitstream, and a client joining mid-session (or recovering from
        // loss) has nothing to configure its decoder with otherwise.
        if key {
            if let Some(ps) = &ps {
                annexb::append_parameter_sets(&ps.sets, &mut self.scratch);
            }
        }
        annexb::append_annexb(data, nal_len, &mut self.scratch)
            .map_err(|e| anyhow!("Annex-B conversion: {e}"))?;
        Ok((std::mem::take(&mut self.scratch), key))
    }
}

impl EncoderApi for VtEncoder {
    fn new(cfg: EncoderCfg, _i444: bool) -> ResultType<Self>
    where
        Self: Sized,
    {
        match cfg {
            EncoderCfg::VTENC(config) => {
                let bitrate = Self::calc_bitrate(config.width, config.height, config.quality);
                let session = Self::build_session(&config, bitrate).map_err(|e| {
                    super::rest::mark_failed(config.codec);
                    e
                })?;
                log::info!(
                    "VideoToolbox zero-copy {:?} encoder: {}x{} @ {} kbps",
                    config.codec,
                    config.width,
                    config.height,
                    bitrate
                );
                Ok(Self {
                    session,
                    config,
                    bitrate,
                    scratch: Vec::new(),
                    force_key: false,
                    fps: DEFAULT_FPS,
                    renewed: None,
                })
            }
            _ => bail!("VtEncoder requires EncoderCfg::VTENC"),
        }
    }

    fn encode_to_message(&mut self, input: EncodeInput, ms: i64) -> ResultType<VideoFrame> {
        let surface = input
            .surface()
            .with_context(|| "VtEncoder needs a Surface input")?;
        let (data, key) = match self.encode_surface(surface, ms) {
            // The lid closed, another graphics chip took over: a new session may well work. Its
            // first picture is a key frame.
            Err(e) if e.to_string() != ENCODE_DROPPED && self.may_renew(Instant::now()) => {
                log::warn!("{e}; trying a new encoder session");
                self.session = Self::build_session(&self.config, self.bitrate)?;
                let _ = set_expected_fps(&self.session, self.fps);
                self.encode_surface(surface, ms)?
            }
            r => r?,
        };
        if data.is_empty() {
            bail!(ENCODE_DROPPED);
        }
        let mut vf = VideoFrame::new();
        let frames = EncodedVideoFrames {
            frames: vec![EncodedVideoFrame {
                data: Bytes::from(data),
                key,
                pts: ms,
                ..Default::default()
            }]
            .into(),
            ..Default::default()
        };
        match self.config.codec {
            CodecKind::H264 => vf.set_h264s(frames),
            CodecKind::H265 => {
                super::rest::h265_works();
                vf.set_h265s(frames)
            }
        }
        Ok(vf)
    }

    /// Only meaningful for the RAM path. The zero-copy path never converts, but
    /// the trait requires an answer, so report what the surface actually is.
    fn yuvfmt(&self) -> EncodeYuvFormat {
        EncodeYuvFormat {
            pixfmt: Pixfmt::NV12,
            w: self.config.width,
            h: self.config.height,
            stride: vec![self.config.width, self.config.width],
            u: self.config.width * self.config.height,
            v: 0,
        }
    }

    #[cfg(feature = "vram")]
    fn input_texture(&self) -> bool {
        // Not a D3D11 texture -- that flag drives the Windows VRAM path. The
        // surface input is selected by the encoder type, not by this.
        false
    }

    fn input_surface(&self) -> bool {
        true
    }

    /// Measured: 0.05 bytes a pixel at 4K, 0.062 at 1440 lines full of text.
    fn still_cost(&self) -> Option<StillCost> {
        Some(StillCost::OneLarge {
            per_byte: 16,
            may_be_first: false,
        })
    }

    fn set_quality(&mut self, ratio: f32) -> ResultType<()> {
        let bitrate = Self::calc_bitrate(self.config.width, self.config.height, ratio);
        if bitrate == 0 {
            bail!("invalid bitrate");
        }
        self.config.quality = ratio;
        // LOCAL FORK (fast.6): change the bitrate on the live session. This
        // used to rebuild the session on the theory that quality changes are
        // user-initiated and rare -- they are not: the host's ABR adjusts the
        // ratio every 3 s on a high-delay link, and every rebuild forced a
        // keyframe, i.e. a full-size frame every 3 s on exactly the links that
        // can least afford one. AverageBitRate is documented as settable at any
        // time; fall back to the rebuild only if VideoToolbox refuses.
        let bps: i32 = (bitrate as i32).saturating_mul(1000);
        let live = unsafe {
            use videotoolbox::ffi;
            let num = ffi::CFNumberCreate(
                ffi::kCFAllocatorDefault,
                ffi::kCFNumberSInt32Type,
                (&bps as *const i32).cast(),
            );
            let r = self
                .session
                .set_property(ffi::kVTCompressionPropertyKey_AverageBitRate, num.cast());
            ffi::CFRelease(num.cast());
            r
        };
        if let Err(e) = live {
            log::warn!("live bitrate change refused ({e:?}); rebuilding the session");
            self.session = Self::build_session(&self.config, bitrate)?;
            let _ = set_expected_fps(&self.session, self.fps);
        } else {
            let _ = set_rate_limit(&self.session, bitrate);
        }
        self.bitrate = bitrate;
        Ok(())
    }

    fn bitrate(&self) -> u32 {
        self.bitrate
    }

    fn support_changing_quality(&self) -> bool {
        true
    }

    fn latency_free(&self) -> bool {
        // Matches how the hwcodec path classifies videotoolbox: the encoder can
        // hold a frame before emitting it, so the caller must not assume
        // one-in-one-out.
        false
    }

    fn is_hardware(&self) -> bool {
        true
    }

    fn set_framerate(&mut self, fps: u32) {
        self.fps = fps.max(1);
        let _ = set_expected_fps(&self.session, self.fps);
    }

    fn disable(&self) {
        // Choose again without it for a while. For H.265 that is first the encoder
        // that takes its pictures from memory; H.264 has no such second path.
        super::rest::mark_failed(self.config.codec);
        crate::codec::Encoder::update(crate::codec::EncodingUpdate::Check);
    }

    fn can_request_keyframe(&self) -> bool {
        true
    }

    fn request_keyframe(&mut self) -> bool {
        self.force_key = true;
        true
    }
}

// ------------------------------------------------------------------ design 63, item 4

struct Unpark(std::thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark()
    }
}

/// Wait for `f` on this thread, at most `limit`. The video loop must never hang on the encoder.
fn wait_for<F: Future>(f: F, limit: Duration) -> Option<F::Output> {
    let end = Instant::now() + limit;
    let mut f = pin!(f);
    let waker = Arc::new(Unpark(std::thread::current())).into();
    let mut cx = TaskContext::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Some(v);
        }
        std::thread::park_timeout(end.checked_duration_since(Instant::now())?);
    }
}

/// Encode `surface` with the per-frame ForceKeyFrame option, on the same session. The crate only
/// takes per-frame options through its async call.
fn encode_forced_key(
    session: &CompressionSession,
    surface: &IOSurface,
    ms: i64,
    limit: Duration,
) -> ResultType<CMSampleBuffer> {
    let buffer = CVPixelBuffer::create_with_io_surface(surface)
        .map_err(|e| anyhow!("wrap the surface: {e:?}"))?;
    // SAFETY: both are constants of the system frameworks, valid for the life of the process;
    // `from_raw_retained` takes a reference of its own, which the wrapper releases.
    let (key, yes) = unsafe {
        (
            CFType::from_raw_retained(ffi::kVTEncodeFrameOptionKey_ForceKeyFrame as *mut _),
            CFType::from_raw_retained(ffi::kCFBooleanTrue as *mut _),
        )
    };
    let (Some(key), Some(yes)) = (key, yes) else {
        bail!("ForceKeyFrame is not available");
    };
    let options = CFDictionary::from_pairs(&[(&key as &dyn AsCFType, &yes as &dyn AsCFType)]);
    wait_for(
        session.encode_frame_async(
            buffer,
            CMTime::new(ms, TIMESCALE),
            CMTime::INVALID,
            Some(options),
        ),
        limit,
    )
    .ok_or_else(|| anyhow!("no forced key frame in {limit:?}"))?
    .map_err(|e| match e {
        // How the crate reports a call without an error and without a picture.
        VTError::EncoderCallback(-1) => anyhow!(ENCODE_DROPPED),
        e => anyhow!("VideoToolbox forced key frame failed: {e:?}"),
    })
}

// ------------------------------------------------------------------ 1.9 (P0-2)

/// The hard ceiling as a multiple of the average target, over `RATE_WINDOW_S`.
pub const RATE_LIMIT_FACTOR: f64 = 1.5;
pub const RATE_WINDOW_S: f64 = 1.0;

/// Bytes allowed per window for an average target of `bitrate_kbps`.
pub fn rate_limit_bytes(bitrate_kbps: u32) -> i64 {
    (bitrate_kbps as f64 * 1000.0 / 8.0 * RATE_LIMIT_FACTOR * RATE_WINDOW_S) as i64
}

#[link(name = "CoreVideo", kind = "framework")]
extern "C" {
    static kCVImageBufferColorPrimaries_ITU_R_709_2: *const std::ffi::c_void;
    static kCVImageBufferTransferFunction_sRGB: *const std::ffi::c_void;
    static kCVImageBufferYCbCrMatrix_ITU_R_601_4: *const std::ffi::c_void;
}

/// Say in the stream which colours it carries, as set in `sck::stream_configuration`: sRGB (whose
/// primaries are those of BT.709), converted with the BT.601 matrix. A browser guesses the BT.709
/// matrix for large pictures when nothing is said. H.265 says nothing so far: what the native
/// controllers make of the mark on each system has not been checked.
fn set_colour(session: &CompressionSession) {
    // SAFETY: keys and values are constants of the system frameworks, valid for the life of the
    // process.
    let r = unsafe {
        session
            .set_property(
                ffi::kVTCompressionPropertyKey_ColorPrimaries,
                kCVImageBufferColorPrimaries_ITU_R_709_2.cast(),
            )
            .and_then(|_| {
                session.set_property(
                    ffi::kVTCompressionPropertyKey_TransferFunction,
                    kCVImageBufferTransferFunction_sRGB.cast(),
                )
            })
            .and_then(|_| {
                session.set_property(
                    ffi::kVTCompressionPropertyKey_YCbCrMatrix,
                    kCVImageBufferYCbCrMatrix_ITU_R_601_4.cast(),
                )
            })
    };
    if let Err(e) = r {
        log::warn!("VideoToolbox refused the colour description ({e:?})");
    }
}

#[repr(C)]
struct CFArrayCallBacks {
    _private: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFTypeArrayCallBacks: CFArrayCallBacks;
    fn CFArrayCreate(
        allocator: *const std::ffi::c_void,
        values: *const *const std::ffi::c_void,
        num_values: isize,
        callbacks: *const CFArrayCallBacks,
    ) -> *const std::ffi::c_void;
}

/// legacy 1.9 (P0-2): `AverageBitRate` is only a target. Measured on a
/// 4K desktop at a 3.3 Mbps target, the encoder sent 8.2 Mbps peaks while
/// windows were dragged, which on a thin link means loss, retransmission and
/// stalls. `DataRateLimits` is a hard cap that VideoToolbox enforces by raising
/// the quantizer (and dropping frames if it must). Best effort: logged if the
/// encoder refuses it.
///
/// `AverageBitRate` 只是目标，实测峰值可达两倍多，窄带线路会因此丢包和卡顿；`DataRateLimits` 才是
/// 硬上限。编码器拒绝时只写日志，继续用平均码率。
fn set_rate_limit(session: &CompressionSession, bitrate_kbps: u32) -> bool {
    use videotoolbox::ffi;
    let bytes: i64 = rate_limit_bytes(bitrate_kbps);
    let secs: f64 = RATE_WINDOW_S;
    // SAFETY: `bytes` and `secs` match the number types named and are copied by CFNumberCreate; the
    // array holds its own references to the numbers, so all three are released here, once each.
    // SAFETY：`bytes`、`secs` 与所写的数值类型一致，并由 CFNumberCreate 复制；数组自己持有数字的
    // 引用，所以三个对象都在这里各释放一次。
    let r = unsafe {
        let n_bytes = ffi::CFNumberCreate(
            ffi::kCFAllocatorDefault,
            4, /* kCFNumberSInt64Type */
            (&bytes as *const i64).cast(),
        );
        let n_secs = ffi::CFNumberCreate(
            ffi::kCFAllocatorDefault,
            ffi::kCFNumberFloat64Type,
            (&secs as *const f64).cast(),
        );
        let values: [*const std::ffi::c_void; 2] = [n_bytes.cast(), n_secs.cast()];
        let arr = CFArrayCreate(std::ptr::null(), values.as_ptr(), 2, &kCFTypeArrayCallBacks);
        let r = session.set_property(ffi::kVTCompressionPropertyKey_DataRateLimits, arr.cast());
        ffi::CFRelease(arr.cast());
        ffi::CFRelease(n_bytes.cast());
        ffi::CFRelease(n_secs.cast());
        r
    };
    match r {
        Ok(_) => {
            log::debug!("VideoToolbox rate limit {} bytes / {} s", bytes, secs);
            true
        }
        Err(e) => {
            log::warn!("VideoToolbox refused DataRateLimits ({e:?}); average bitrate only");
            false
        }
    }
}

/// Whether the session runs on the hardware encoder. Unknown counts as no.
fn uses_hardware(session: &CompressionSession) -> bool {
    // SAFETY: the key is a constant of the framework; the returned object owns its reference.
    unsafe {
        session
            .copy_property(ffi::kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder)
            .ok()
            .flatten()
            .map_or(false, |v| {
                v.as_ptr() as *const std::ffi::c_void
                    == ffi::kCFBooleanTrue as *const std::ffi::c_void
            })
    }
}

/// The expected frame rate is only a hint, which VideoToolbox takes at any time.
fn set_expected_fps(session: &CompressionSession, fps: u32) -> bool {
    let fps = fps as f64;
    // SAFETY: `fps` matches the number type named and is copied by CFNumberCreate; the number is
    // released here, once.
    let r = unsafe {
        let num = ffi::CFNumberCreate(
            ffi::kCFAllocatorDefault,
            ffi::kCFNumberFloat64Type,
            (&fps as *const f64).cast(),
        );
        let r = session.set_property(
            ffi::kVTCompressionPropertyKey_ExpectedFrameRate,
            num.cast(),
        );
        ffi::CFRelease(num.cast());
        r
    };
    if let Err(e) = &r {
        log::warn!("VideoToolbox refused ExpectedFrameRate ({e:?})");
    }
    r.is_ok()
}

#[cfg(test)]
mod rate_tests {
    use super::*;

    #[test]
    fn limit_is_one_and_a_half_times_the_target_per_second() {
        // 3333 kbps -> 416 625 B/s average -> 624 937 B per 1 s window.
        assert_eq!(rate_limit_bytes(3333), 624_937);
        assert_eq!(rate_limit_bytes(0), 0);
    }

    /// On real hardware: the HEVC session takes the hard limit,
    /// initially and again after a live bitrate change.
    #[test]
    fn hardware_session_accepts_the_limit() {
        let cfg = VtEncoderConfig {
            codec: CodecKind::H265,
            width: 3840,
            height: 2160,
            quality: 0.5,
            keyframe_interval: None,
        };
        let session = match VtEncoder::build_session_(&cfg, 3333) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("no VideoToolbox HEVC encoder here ({e}); skipped");
                return;
            }
        };
        assert!(
            set_rate_limit(&session, 3333),
            "DataRateLimits refused at creation"
        );
        assert!(
            set_rate_limit(&session, 900),
            "DataRateLimits refused on change"
        );
        assert!(set_expected_fps(&session, 60), "ExpectedFrameRate refused");
    }

    /// On real hardware: one key frame per request, moving on with the same session, also when the
    /// same surface is encoded again (a still screen).
    #[test]
    fn qrd_a_requested_key_frame_comes_out_once() {
        requested_key_frame(CodecKind::H265);
        if crate::vtenc::h264::usable() {
            requested_key_frame(CodecKind::H264);
        }
    }

    fn requested_key_frame(codec: CodecKind) {
        let cfg = VtEncoderConfig {
            codec,
            width: 1280,
            height: 720,
            quality: 0.5,
            keyframe_interval: None,
        };
        let mut enc = match VtEncoder::new(EncoderCfg::VTENC(cfg), false) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("no VideoToolbox {codec:?} encoder here ({e}); skipped");
                return;
            }
        };
        let surface = IOSurface::create(1280, 720, 0x42475241, 4).unwrap();
        let held = crate::vtenc::held::HeldSurface::new(&surface);
        for n in 0..30i64 {
            let ask = n > 0 && n % 7 == 0;
            if ask {
                assert!(enc.request_keyframe());
            }
            let vf = enc
                .encode_to_message(EncodeInput::Surface(held.surface()), n * 33)
                .unwrap();
            let f = match codec {
                CodecKind::H264 => &vf.h264s().frames[0],
                CodecKind::H265 => &vf.h265s().frames[0],
            };
            assert_eq!(f.key, ask || n == 0, "frame {n}");
            if f.key {
                // The VPS (SPS for H.264) comes first, so a decoder can start here.
                assert_eq!(&f.data[..4], &[0, 0, 0, 1]);
                match codec {
                    CodecKind::H264 => assert_eq!(f.data[4] & 31, 7),
                    CodecKind::H265 => assert_eq!((f.data[4] >> 1) & 63, 32),
                }
            }
        }
    }

    /// The three numbers of the colour description in an SPS of the High profile, if it is there.
    fn colour_in_sps(nal: &[u8]) -> Option<(u32, u32, u32)> {
        // Without the bytes put in to keep start codes unique.
        let mut raw = vec![];
        for b in nal {
            if !(*b == 3 && raw.ends_with(&[0, 0])) {
                raw.push(*b);
            }
        }
        let mut at = 8 + 24; // the NAL header, then profile, constraints and level
        let mut bits = |n: u32| {
            (0..n).fold(0u32, |v, _| {
                let b = raw[at / 8] >> (7 - at % 8) & 1;
                at += 1;
                v << 1 | b as u32
            })
        };
        fn ue(bits: &mut impl FnMut(u32) -> u32) -> u32 {
            let mut n = 0;
            while bits(1) == 0 {
                n += 1;
            }
            (1 << n) - 1 + bits(n)
        }
        ue(&mut bits); // id
        for _ in 0..3 {
            ue(&mut bits); // chroma format, two bit depths
        }
        assert_eq!(bits(2), 0, "no lossless mode, no scaling matrix");
        ue(&mut bits); // frame number
        match ue(&mut bits) {
            0 => drop(ue(&mut bits)),
            2 => {}
            n => panic!("picture order count type {n}"),
        }
        ue(&mut bits); // reference frames
        bits(1);
        ue(&mut bits); // width and height
        ue(&mut bits);
        if bits(1) == 0 {
            bits(1);
        }
        bits(1);
        if bits(1) == 1 {
            for _ in 0..4 {
                ue(&mut bits); // cropping
            }
        }
        if bits(1) == 0 {
            return None;
        }
        if bits(1) == 1 && bits(8) == 255 {
            bits(32); // aspect ratio
        }
        if bits(1) == 1 {
            bits(1); // overscan
        }
        if bits(1) == 0 {
            return None;
        }
        bits(4); // video format and range
        (bits(1) == 1).then(|| (bits(8), bits(8), bits(8)))
    }

    #[test]
    fn qrd_h264_names_the_colours_the_capture_has() {
        if !crate::vtenc::h264::usable() {
            eprintln!("no hardware H.264 encoder here; skipped");
            return;
        }
        let cfg = VtEncoderConfig {
            codec: CodecKind::H264,
            width: 1920,
            height: 1080,
            quality: 0.5,
            keyframe_interval: None,
        };
        let mut enc = VtEncoder::new(EncoderCfg::VTENC(cfg), false).unwrap();
        let surface = IOSurface::create(1920, 1080, 0x42475241, 4).unwrap();
        let (data, key) = enc.encode_surface(&surface, 0).unwrap();
        assert!(key && data[4] & 31 == 7);
        let end = data[4..]
            .windows(4)
            .position(|w| w == [0, 0, 0, 1])
            .unwrap();
        // BT.709 primaries, the sRGB curve, the BT.601 matrix (ITU-T H.264, table E-3 to E-5).
        assert_eq!(colour_in_sps(&data[4..4 + end]), Some((1, 13, 6)));
    }

    #[test]
    fn qrd_a_broken_session_is_replaced_once_in_a_while() {
        let cfg = VtEncoderConfig {
            codec: CodecKind::H265,
            width: 1280,
            height: 720,
            quality: 0.5,
            keyframe_interval: None,
        };
        let Ok(mut enc) = VtEncoder::new(EncoderCfg::VTENC(cfg), false) else {
            eprintln!("no VideoToolbox encoder here; skipped");
            return;
        };
        let t0 = Instant::now();
        assert!(enc.may_renew(t0));
        assert!(!enc.may_renew(t0 + Duration::from_secs(9)));
        assert!(enc.may_renew(t0 + Duration::from_secs(10)));
        enc.renewed = None;

        let surface = IOSurface::create(1280, 720, 0x42475241, 4).unwrap();
        let mut encode = |enc: &mut VtEncoder, ms| {
            enc.encode_to_message(EncodeInput::Surface(&surface), ms)
                .map(|vf| vf.h265s().frames[0].key)
        };
        assert!(encode(&mut enc, 0).unwrap());
        assert!(!encode(&mut enc, 33).unwrap());
        // SAFETY: a valid session; afterwards every call on it reports an error.
        unsafe { VTCompressionSessionInvalidate(raw(&enc.session)) };
        assert!(encode(&mut enc, 66).unwrap(), "a key frame of a new one");
        assert!(!encode(&mut enc, 99).unwrap());
        // SAFETY: as above.
        unsafe { VTCompressionSessionInvalidate(raw(&enc.session)) };
        assert!(encode(&mut enc, 132).is_err(), "too soon to try again");
    }

    /// The crate keeps the session to itself and shows it only when printed.
    fn raw(session: &CompressionSession) -> *mut std::ffi::c_void {
        let s = format!("{session:?}");
        let hex: String = s
            .split_once("session: 0x")
            .unwrap()
            .1
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .collect();
        usize::from_str_radix(&hex, 16).unwrap() as _
    }

    #[link(name = "VideoToolbox", kind = "framework")]
    extern "C" {
        fn VTCompressionSessionInvalidate(session: *mut std::ffi::c_void);
    }

    #[test]
    fn qrd_waiting_for_the_encoder_ends() {
        let t = Instant::now();
        assert!(wait_for(std::future::pending::<()>(), Duration::from_millis(50)).is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(wait_for(std::future::ready(7), Duration::ZERO), Some(7));
    }
}
