//! ScreenCaptureKit capture backend for macOS.
//!
//! Replaces the `quartz` backend's `CGDisplayStream`, which Apple deprecated in
//! macOS 14.0. Only the *stream* is replaced: `quartz::Display` stays as-is because
//! it is built on `CGDisplayPixelsWide`/`CGGetOnlineDisplayList`/`CGDisplayBounds`,
//! which are current API and give the display geometry ScreenCaptureKit does not.
//!
//! The public shape deliberately mirrors `quartz::Capturer` and `quartz::Frame` so
//! `common/macos.rs` reads almost identically to the old `common/quartz.rs`.
//!
//! An NV12 frame hands out its IOSurface, with a use count so that the system does not draw the
//! next frame into it; the pixels are copied to memory only when somebody asks for them (the
//! software encoders and screenshots do, the zero-copy encoder does not). A BGRA frame is copied
//! inside the stream callback. No `CVPixelBuffer` lock is held across threads either way.
//!
//! macOS 的 ScreenCaptureKit 采集后端，只替换已被弃用的 `CGDisplayStream`；显示器的几何信息仍用
//! `quartz::Display`。对外形状与 `quartz::Capturer`、`quartz::Frame` 一致。NV12 帧直接交出
//! IOSurface，并加使用计数，系统就不会把下一帧写进去；只有需要像素时才复制到内存（软件编码、截屏
//! 需要，零拷贝编码不需要）。BGRA 帧在流的回调里就复制。两种都不跨线程持有 `CVPixelBuffer` 的锁。

pub mod audio;
mod stop;

pub use stop::{denied, judge_user_stop, StopReason};
use stop::StopFlag;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::{
    ops,
    os::raw::c_void,
    time::{Duration, Instant},
};

use objc::{msg_send, runtime::Object, sel, sel_impl};
use screencapturekit::cm::CMTime;
use screencapturekit::cv::CVPixelBufferLockFlags;
use screencapturekit::prelude::*;
use screencapturekit::stream::configuration::{
    PixelFormat as SckPixelFormat, SCStreamConfiguration,
};
use screencapturekit::stream::delegate_trait::StreamCallbacks;

// `PixelFormat` here is the quartz backend's, kept because it appears in the
// public `Capturer` signature. The ScreenCaptureKit one is aliased above.
use super::quartz::{CGError, Config, Display, PixelFormat};
use crate::vtenc::held::HeldSurface;

/// How many times to re-query shareable content when the wanted display is absent.
///
/// Around a display reconfiguration (sleep/wake, resolution change, monitor attach)
/// ScreenCaptureKit briefly reports an empty or stale display list to an already
/// running process, even though CoreGraphics still sees the screen. Taking the first
/// answer as truth turns a transient blip into a permanent capture failure.
const SHAREABLE_CONTENT_RETRIES: u32 = 5;
const SHAREABLE_CONTENT_RETRY_DELAY: Duration = Duration::from_millis(400);

/// A captured frame.
///
/// Either packed BGRA (one plane) or biplanar NV12 (Y plane followed by an
/// interleaved CbCr plane), depending on what the stream was configured for.
/// NV12 is the cheaper path by a wide margin: ScreenCaptureKit does the colour
/// conversion on the GPU, and the buffer we copy out is 12 bits per pixel instead
/// of 32.
pub struct Frame {
    /// The pixels in memory. An NV12 frame fills this from `surface` on first use: at 5K and 60
    /// frames that copy is 1.3 GB/s, and the zero-copy encoder never looks at it.
    data: OnceLock<Vec<u8>>,
    /// One entry for BGRA, two for NV12 (Y stride, then CbCr stride).
    strides: Vec<usize>,
    /// Byte offset of the CbCr plane inside `data`. Zero when not planar.
    uv_offset: usize,
    pixfmt: crate::Pixfmt,
    /// The surface the pixels actually live in, in use for the lifetime of this
    /// frame. Present only on the NV12 path, where it can go straight to
    /// VTCompressionSession with no CPU copy at all. `io_surface()` returns an
    /// owned reference (verified in examples/vtenc_surface_probe.rs), so holding
    /// it here is balanced.
    surface: Option<HeldSurface>,
    /// Pixel rows of this frame. After `Capturer::renew` a few frames of
    /// the old size can still arrive; the caller drops those by this.
    rows: usize,
    /// When the stream delivered this frame.
    arrived: Instant,
}

impl Frame {
    pub fn arrived(&self) -> Instant {
        self.arrived
    }

    /// Pixel rows (the frame's height).
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// The pixels in memory, copied out of the surface on first use. Empty when that failed.
    pub fn inner(&self) -> &[u8] {
        self.data.get_or_init(|| {
            self.surface
                .as_ref()
                .and_then(|s| copy_nv12(s.surface()))
                .unwrap_or_default()
        })
    }

    /// Whether there is a picture, without copying it.
    pub fn is_empty(&self) -> bool {
        self.surface.is_none() && self.inner().is_empty()
    }

    /// Stride of the first (or only) plane.
    #[inline]
    pub fn stride(&self) -> usize {
        self.strides.first().copied().unwrap_or(0)
    }

    #[inline]
    pub fn strides(&self) -> &[usize] {
        &self.strides
    }

    #[inline]
    pub fn uv_offset(&self) -> usize {
        self.uv_offset
    }

    #[inline]
    pub fn pixfmt(&self) -> crate::Pixfmt {
        self.pixfmt
    }

    #[inline]
    pub fn surface(&self) -> Option<&apple_cf::iosurface::IOSurface> {
        self.surface.as_ref().map(HeldSurface::surface)
    }

    /// Kept for API compatibility with the quartz backend, where this performed the
    /// IOSurface -> BGRA copy. The SCK path has already done it.
    #[inline]
    pub fn surface_to_bgra(&mut self, _h: usize) {}
}

impl ops::Deref for Frame {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.inner()
    }
}

/// The Y plane followed by the CbCr plane, as the rest of the pipeline expects them: one slice plus
/// offsets. `None` if the surface cannot be read.
fn copy_nv12(surface: &apple_cf::iosurface::IOSurface) -> Option<Vec<u8>> {
    let guard = surface.lock_read_only().ok()?;
    let (y, uv) = (guard.plane_data(0)?, guard.plane_data(1)?);
    let mut data = Vec::with_capacity(y.len() + uv.len());
    data.extend_from_slice(y);
    data.extend_from_slice(uv);
    Some(data)
}

/// Bridge the surface from `screencapturekit`'s IOSurface type to `apple-cf`'s.
///
/// Both crates wrap the same `IOSurfaceRef` but in distinct Rust types, so the
/// hand-off goes through the raw pointer. Each wrapper releases on drop, so the
/// pointer is retained once on the way across -- otherwise the two Drops would
/// release a single reference twice.
///
/// (`CVPixelBuffer::io_surface()` itself is balanced; verified empirically in
/// examples/vtenc_surface_probe.rs.)
fn bridge_surface(
    pb: &screencapturekit::cv::CVPixelBuffer,
) -> Option<apple_cf::iosurface::IOSurface> {
    let sck_surface = pb.io_surface()?;
    let ptr = sck_surface.as_ptr();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is a live IOSurfaceRef owned by `sck_surface`; retaining gives
    // the apple-cf wrapper its own reference to release.
    let retained = unsafe { apple_cf::ffi::io_surface_retain(ptr) };
    apple_cf::iosurface::IOSurface::from_raw(retained)
}

struct Output<F: Fn(Frame) + Send + Sync + 'static> {
    handler: F,
    stopped: Arc<StopFlag>,
    /// See `Capturer::take_blanked`.
    blanked: Arc<AtomicBool>,
}

impl<F: Fn(Frame) + Send + Sync + 'static> SCStreamOutputTrait for Output<F> {
    fn did_output_sample_buffer(&self, sample: CMSampleBuffer, of_type: SCStreamOutputType) {
        use screencapturekit::cm::SCFrameStatus;

        if of_type != SCStreamOutputType::Screen {
            return;
        }
        let arrived = Instant::now();

        match sample.frame_status() {
            // Idle: the desktop is unchanged and carries no pixels. Blank/Suspended
            // are equally undisplayable. Dropping them here is what the old backend
            // achieved with its whole-frame memcmp, only cheaper.
            Some(SCFrameStatus::Idle) => return,
            Some(SCFrameStatus::Blank) | Some(SCFrameStatus::Suspended) => {
                self.blanked.store(true, Ordering::SeqCst);
                return;
            }
            Some(SCFrameStatus::Stopped) => {
                self.stopped.sample();
                return;
            }
            _ => {}
        }

        let Some(pixel_buffer) = sample.image_buffer() else {
            return;
        };
        // There is a current picture again.
        self.blanked.store(false, Ordering::SeqCst);

        // Biplanar NV12: hand out the surface, copy nothing yet (see `Frame::data`).
        if let Some(surface) = bridge_surface(&pixel_buffer).filter(|s| s.plane_count() >= 2) {
            let strides = vec![
                surface.bytes_per_row_of_plane(0),
                surface.bytes_per_row_of_plane(1),
            ];
            let rows = surface.height_of_plane(0);
            if rows > 0 && surface.height_of_plane(1) > 0 && !strides.contains(&0) {
                (self.handler)(Frame {
                    data: OnceLock::new(),
                    uv_offset: strides[0] * rows,
                    strides,
                    pixfmt: crate::Pixfmt::NV12,
                    surface: Some(HeldSurface::new(&surface)),
                    rows,
                    arrived,
                });
            }
            return;
        }

        let Ok(guard) = pixel_buffer.lock(CVPixelBufferLockFlags::READ_ONLY) else {
            return;
        };

        let height = guard.height() as usize;
        let stride = guard.bytes_per_row();
        let pixels = guard.as_slice();
        if height == 0 || stride == 0 || pixels.is_empty() {
            return;
        }

        // Copy only the rows we will actually read. `as_slice` can cover a larger
        // allocation than stride*height.
        //
        // Do NOT use `vec![0u8; wanted]` here: it memsets the whole buffer before we
        // immediately overwrite it. On a 5K display that is a wasted 59 MB write per
        // frame — at 23 fps, 1.4 GB/s of pure overhead. `with_capacity` +
        // `extend_from_slice` writes each byte once; the `resize` only does work in
        // the short-read case, where it zero-pads the tail we could not fill.
        let wanted = stride.saturating_mul(height);
        let take = wanted.min(pixels.len());
        let mut data = Vec::with_capacity(wanted);
        data.extend_from_slice(&pixels[..take]);
        data.resize(wanted, 0);

        (self.handler)(Frame {
            data: data.into(),
            strides: vec![stride],
            uv_offset: 0,
            pixfmt: crate::Pixfmt::BGRA,
            // BGRA is the fallback path; the zero-copy encoder wants YUV.
            surface: None,
            rows: height,
            arrived,
        });
    }
}

pub struct Capturer {
    /// Released by `Drop`, late (see there).
    stream: std::mem::ManuallyDrop<SCStream>,
    width: usize,
    height: usize,
    format: PixelFormat,
    display: Display,
    stopped: Arc<StopFlag>,
    blanked: Arc<AtomicBool>,
    /// Generation of EXCLUDED_WINDOWS this capturer's filter was built from.
    excluded_gen: u64,
    /// Our output handler's id, removed before the stream is let go.
    handler_id: Option<usize>,
    /// What the stream configuration was built from, for `renew`.
    shows_cursor: bool,
    scales_to_fit: bool,
    fps: i32,
    queue_depth: u32,
    sck_fmt: SckPixelFormat,
}

impl Capturer {
    pub fn new<F: Fn(Frame) + Send + Sync + 'static>(
        display: Display,
        width: usize,
        height: usize,
        format: PixelFormat,
        config: Config,
        handler: F,
    ) -> Result<Capturer, CGError> {
        let sc_display = find_display(display.id()).ok_or(CGError::Failure)?;

        let stopped = Arc::new(StopFlag::default());
        let blanked = Arc::new(AtomicBool::new(false));

        // `Config` maps onto SCStreamConfiguration one for one:
        //   cursor       -> shows_cursor
        //   letterbox    -> scales_to_fit (preserve aspect ratio, pad the remainder)
        //   throttle     -> minimum_frame_interval
        //   queue_length -> queue_depth
        let fps = if config.throttle > 0.0 {
            (1.0 / config.throttle).round().max(1.0) as i32
        } else {
            60
        };
        // Ask ScreenCaptureKit for NV12 rather than BGRA.
        //
        // The encoders downstream want YUV: the hardware HEVC path takes NV12
        // (hwcodec's DEFAULT_PIXFMT) and the software VP9 fallback takes I420. With a
        // BGRA capture, every single frame goes through libyuv's ARGBToNV12 on the
        // CPU — on a 5120x2880 display that is 14.7 million pixels of colour-space
        // maths per frame, and it dominated the capture cost. ScreenCaptureKit can
        // hand us YUV directly, converted on the GPU for free, and the buffer we copy
        // out shrinks from 32 bpp to 12 bpp (59 MB -> 22 MB per frame).
        //
        // 420v, not 420f: libyuv's ARGBToNV12 produces BT.601 *video* range, so that
        // is what the rest of the pipeline and the encoders are calibrated for.
        // Picking the full-range variant would shift every colour.
        //
        // Escape hatch: RUSTDESK_SCK_BGRA=1 forces the old packed-BGRA capture, in
        // case a display or codec combination misbehaves. The frame carries its own
        // pixfmt, so everything downstream adapts without a rebuild.
        let want_bgra = std::env::var("RUSTDESK_SCK_BGRA")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let sck_fmt = if want_bgra {
            SckPixelFormat::BGRA
        } else {
            SckPixelFormat::YCbCr_420v
        };
        // Two more than the stream needs: the video service keeps the last surface for a key frame
        // on a still screen (vtenc::held), and the frame waiting to be taken is in use as well.
        let queue_depth = config.queue_length.max(3) as u32 + 2;
        let stream_config = stream_configuration(
            width,
            height,
            config.cursor,
            config.letterbox,
            fps,
            queue_depth,
            sck_fmt,
        );

        // legacy 1.6.0: windows the remote must not see (the privacy-screen
        // notice). A capturer built from an older list reports itself stale
        // (excluded_changed) and is rebuilt, so this read is always current.
        let (excluded_gen, excluded_ids) = {
            let e = EXCLUDED_WINDOWS.lock().unwrap();
            (e.0, e.1.clone())
        };
        let excluded: Vec<SCWindow> = if excluded_ids.is_empty() {
            Vec::new()
        } else {
            SCShareableContent::get()
                .map(|c| {
                    c.windows()
                        .into_iter()
                        .filter(|w| excluded_ids.contains(&w.window_id()))
                        .collect()
                })
                .unwrap_or_default()
        };
        if excluded.len() != excluded_ids.len() {
            hbb_common::log::warn!(
                "sck: {} of {} excluded windows found",
                excluded.len(),
                excluded_ids.len()
            );
        }
        let excluded_refs: Vec<&SCWindow> = excluded.iter().collect();
        let filter = SCContentFilter::create()
            .with_display(&sc_display)
            .with_excluding_windows(&excluded_refs)
            .build();

        let on_error = stopped.clone();
        let mut stream = SCStream::new_with_delegate(
            &filter,
            &stream_config,
            StreamCallbacks::new().on_error(move |e| {
                hbb_common::log::warn!("sck: the picture stream stopped: {e}");
                on_error.error(&e);
            }),
        );
        let handler_id = stream.add_output_handler(
            Output {
                handler,
                stopped: stopped.clone(),
                blanked: blanked.clone(),
            },
            SCStreamOutputType::Screen,
        );

        if let Err(e) = stream.start_capture() {
            hbb_common::log::warn!("sck: the stream did not start: {e}");
            // It may have started all the same, and a callback may be on its way.
            // 它可能其实已经启动，回调可能正在路上。
            stopped.ours();
            retire(stream, handler_id, SCStreamOutputType::Screen);
            return Err(CGError::Failure);
        }
        stop::allowed();

        Ok(Capturer {
            stream: std::mem::ManuallyDrop::new(stream),
            width,
            height,
            format,
            display,
            stopped,
            blanked,
            excluded_gen,
            handler_id,
            shows_cursor: config.cursor,
            scales_to_fit: config.letterbox,
            fps,
            queue_depth,
            sck_fmt,
        })
    }

    /// Continue the running stream for another run, at `width` x `height` (QRDesk b27, 07 §4 item
    /// 10). `updateConfiguration` keeps the stream running, so a link driven resolution change does
    /// not stop and restart the capture -- the restart was the black flash between the two sizes.
    ///
    /// A picture comes soon even if the screen is still. The system sends one only for a configuration that differs from the last
    /// (measured: 30 to 42 ms; the same one again: 572 ms or never), so the frame rate moves by
    /// one. The next `set_fps` puts it right.
    ///
    /// 让运行中的流接着用于下一轮，不停止采集，避免两种尺寸之间黑屏一闪。画面静止时也要很快来一帧：
    /// 只有配置确实变了系统才会送，所以顺带把帧率加一，随后由 `set_fps` 调回。
    pub fn renew(&mut self, width: usize, height: usize) -> Result<(), CGError> {
        self.update(width, height, self.fps + 1)
    }

    /// Change the frame rate of the running stream (design 63, item 1), also without a restart.
    /// Measured: the call takes 20 to 30 ms and leaves a gap of at most 60 ms.
    pub fn set_fps(&mut self, fps: u32) -> Result<(), CGError> {
        let fps = fps.max(1) as i32;
        if fps == self.fps {
            return Ok(());
        }
        self.update(self.width, self.height, fps)
    }

    fn update(&mut self, width: usize, height: usize, fps: i32) -> Result<(), CGError> {
        let cfg = stream_configuration(
            width,
            height,
            self.shows_cursor,
            self.scales_to_fit,
            fps,
            self.queue_depth,
            self.sck_fmt,
        );
        self.stream
            .update_configuration(&cfg)
            .map_err(|_| CGError::Failure)?;
        self.width = width;
        self.height = height;
        self.fps = fps;
        Ok(())
    }

    pub fn width(&self) -> usize {
        self.width
    }
    pub fn height(&self) -> usize {
        self.height
    }
    pub fn format(&self) -> PixelFormat {
        self.format
    }
    pub fn display(&self) -> Display {
        self.display
    }
    /// Set once the system ended the stream.
    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stopped.get()
    }

    /// Whether a Blank or Suspended frame arrived since the last call.
    pub fn take_blanked(&self) -> bool {
        self.blanked.swap(false, Ordering::SeqCst)
    }

    /// legacy 1.6.0: the excluded-window list changed after this capturer
    /// was built, so its filter is stale and it must be rebuilt. Needed because
    /// switching privacy mode from black to notice keeps the same privacy conn
    /// id, which is the only other thing that recreates the capturer -- the
    /// notice window was being captured and covered the remote picture.
    pub fn excluded_changed(&self) -> bool {
        EXCLUDED_WINDOWS
            .lock()
            .map(|e| e.0 != self.excluded_gen)
            .unwrap_or(false)
    }
}

fn stream_configuration(
    width: usize,
    height: usize,
    cursor: bool,
    letterbox: bool,
    fps: i32,
    queue_depth: u32,
    fmt: SckPixelFormat,
) -> SCStreamConfiguration {
    let cfg = SCStreamConfiguration::new()
        .with_width(width as u32)
        .with_height(height as u32)
        .with_shows_cursor(cursor)
        .with_scales_to_fit(letterbox)
        .with_minimum_frame_interval(&CMTime::new(1, fps))
        .with_queue_depth(queue_depth)
        .with_pixel_format(fmt);
    set_colours(&cfg);
    cfg
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    static kCGColorSpaceSRGB: *const c_void;
}
#[link(name = "CoreVideo", kind = "framework")]
extern "C" {
    // CoreGraphics no longer declares its own name (`kCGDisplayStreamYCbCrMatrix_ITU_R_601_4`); the
    // value is the same.
    static kCVImageBufferYCbCrMatrix_ITU_R_601_4: *const c_void;
}

/// What the pictures are in, whatever the display is: BT.601 as the encoders expect, and sRGB. Left
/// out, the system takes the display's own colour space, so a P3 display would send P3 numbers.
/// `vtenc::encoder::set_colour` says the same in the stream.
///
/// Never through `with_color_matrix` and `with_color_space_name` of the crate, nor its
/// `with_background_color`: these properties are declared `assign`, so the configuration does not
/// keep the object alive, and the crate gives them a temporary one. `SCStream` then copied a freed
/// string, and the capture crashed at every connection (builds 76 and 77). Only the constants of
/// the system may go here.
///
/// 画面固定为 BT.601 矩阵和 sRGB，与编码器一致；不设的话系统会用显示器自己的色彩空间。
/// 绝不能用库里的 `with_color_matrix`、`with_color_space_name`，也不能用 `with_background_color`：这些
/// 属性声明为 `assign`，配置对象不会保留所给的对象，而库给的是临时对象。`SCStream` 随后复制到已释放的
/// 字符串，每次连接都崩溃（build 76、77）。这里只能给系统的常量。
#[allow(unexpected_cfgs)] // the macros of `objc` ask for an old one
fn set_colours(cfg: &SCStreamConfiguration) {
    // SAFETY: `SCStreamConfiguration` is a transparent wrapper of the pointer to the live object
    // (the crate does not give it out; its version is fixed in Cargo.toml for this reason, and the
    // size is checked below). The properties are not retained, so the values have to outlive every
    // configuration and every copy: both are constants of the system, valid for the life of the
    // process.
    // SAFETY：`SCStreamConfiguration` 只是对象指针的透明包装（库不提供取指针的方法，所以在 Cargo.toml
    // 里固定了版本，下面也核对大小）。这两个属性不保留所给的值，值必须比所有配置及其副本活得更久：两者
    // 都是系统常量，进程存在期间一直有效。
    unsafe {
        let cfg: *mut Object = *(cfg as *const SCStreamConfiguration).cast();
        let _: () = msg_send![cfg, setColorMatrix: kCVImageBufferYCbCrMatrix_ITU_R_601_4];
        let _: () = msg_send![cfg, setColorSpaceName: kCGColorSpaceSRGB];
    }
}
const _: () =
    assert!(std::mem::size_of::<SCStreamConfiguration>() == std::mem::size_of::<*mut Object>());

/// How long a stopped stream is kept before it is released.
///
/// 停止后的流还要保留这么久才释放：系统可能还有排队的回调，提前释放会访问已释放的内存。
const STREAM_RELEASE_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

impl Drop for Capturer {
    fn drop(&mut self) {
        // SAFETY: `self.stream` is not touched again after this.
        let stream = unsafe { std::mem::ManuallyDrop::take(&mut self.stream) };
        self.stopped.ours();
        retire(stream, self.handler_id.take(), SCStreamOutputType::Screen);
    }
}

/// Stop a stream and release it safely.
///
/// QRDesk 1.0 build 6: the crate frees the stream's callback context (and our handler with it) the
/// moment `SCStream` is dropped, but ScreenCaptureKit can still have a sample callback queued on
/// its output queue, which then runs on freed memory: SIGBUS/SIGSEGV on
/// com.screencapturekit.output, seen whenever the capturer was rebuilt (view-size/scale switch)
/// while frames were flowing. Unhook our handler first -- it takes the same lock the callback
/// holds, so once it returns no callback is inside our code -- and release the stream only after
/// its queue has drained.
fn retire(mut stream: SCStream, handler_id: Option<usize>, of_type: SCStreamOutputType) {
    let _ = stream.stop_capture();
    if let Some(id) = handler_id {
        stream.remove_output_handler(id, of_type);
    }
    let _ = std::thread::Builder::new()
        .name("sck-release".into())
        .spawn(move || {
            std::thread::sleep(STREAM_RELEASE_DELAY);
            drop(stream);
        });
}

lazy_static::lazy_static! {
    /// (generation, CGWindowIDs). The generation lets running capturers notice
    /// the list changed (Capturer::excluded_changed).
    static ref EXCLUDED_WINDOWS: Mutex<(u64, Vec<u32>)> = Default::default();
}

/// legacy 1.6.0: CGWindowIDs to leave out of the capture. Capturers built
/// before the change report themselves stale and get rebuilt with the new list.
///
/// 不进入采集画面的窗口（隐私模式的提示窗口）。已在运行的采集器会发现名单变了，并按新名单重建。
pub fn set_excluded_windows(ids: Vec<u32>) {
    let mut e = EXCLUDED_WINDOWS.lock().unwrap();
    if e.1 != ids {
        e.0 += 1;
        e.1 = ids;
    }
}

/// Find the `SCDisplay` matching a CoreGraphics display id.
///
/// Insists on that exact id rather than settling for whatever else is listed: a
/// stale entry has been observed that ScreenCaptureKit then refuses to capture
/// ("No capture source provided"), which is a permanent black screen. Failing here
/// instead lets the caller retry or fall back.
fn find_display(id: u32) -> Option<SCDisplay> {
    for attempt in 0..SHAREABLE_CONTENT_RETRIES {
        match SCShareableContent::get() {
            Ok(content) => {
                if let Some(d) = content
                    .displays()
                    .into_iter()
                    .find(|d| d.display_id() == id)
                {
                    return Some(d);
                }
            }
            Err(e) => hbb_common::log::debug!("sck: no list of displays: {e}"),
        }
        if attempt + 1 < SHAREABLE_CONTENT_RETRIES {
            std::thread::sleep(SHAREABLE_CONTENT_RETRY_DELAY);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc::rc::autoreleasepool;
    use std::{ffi::CStr, os::raw::c_char};

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringGetCString(s: *const c_void, b: *mut c_char, n: isize, enc: u32) -> u8;
    }

    /// # Safety
    /// `s` must be a live `CFStringRef`.
    unsafe fn text(s: *const c_void) -> String {
        let mut b = [0 as c_char; 64];
        // 0x0800_0100 is UTF-8; the call ends the text with NUL when it succeeds.
        assert!(
            !s.is_null()
                && CFStringGetCString(s, b.as_mut_ptr(), b.len() as isize, 0x0800_0100) != 0
        );
        CStr::from_ptr(b.as_ptr()).to_str().unwrap().to_owned()
    }

    /// `SCStream` copies the configuration, some time after it was made, and the copy reads both
    /// strings. Builds 76 and 77 left pointers to freed strings there, and every capture crashed.
    /// No permission is needed for this. Against such a mistake it ends the test program.
    ///
    /// `SCStream` 会在配置建好之后复制它，复制时读取这两个字符串。build 76、77 在这里留下了指向已释放
    /// 字符串的指针，每次采集都崩溃。本测试不需要任何权限；若再犯同样的错误，测试程序会直接崩溃。
    #[test]
    #[allow(unexpected_cfgs)]
    fn qrd_a_copied_configuration_still_has_its_colours() {
        for n in 0..500 {
            // What was only autoreleased is gone after this.
            let (cfg, sound) = autoreleasepool(|| {
                let fmt = SckPixelFormat::YCbCr_420v;
                (
                    stream_configuration(640, 480, n % 2 == 0, true, 30, 5, fmt),
                    audio::configuration(48_000, 2),
                )
            });
            // Something else takes the freed memory, as in a busy program.
            let junk: Vec<Vec<u8>> = (0..256).map(|i| vec![0u8; 16 * (1 + i % 8)]).collect();
            let junk = std::hint::black_box(junk);
            // SAFETY: the wrapper holds nothing but the pointer to the live object (see
            // `set_colours`); `copy` returns an object that is ours to release, once; its strings
            // are read before that.
            let (matrix, space) = autoreleasepool(|| unsafe {
                let object = |c: &SCStreamConfiguration| -> *mut Object {
                    *(c as *const SCStreamConfiguration).cast()
                };
                let copy: *mut Object = msg_send![object(&sound), copy];
                let _: () = msg_send![copy, release];
                let copy: *mut Object = msg_send![object(&cfg), copy];
                let matrix: *const c_void = msg_send![copy, colorMatrix];
                let space: *const c_void = msg_send![copy, colorSpaceName];
                let r = (text(matrix), text(space));
                let _: () = msg_send![copy, release];
                r
            });
            drop(junk);
            assert_eq!(matrix, "ITU_R_601_4", "round {n}");
            assert_eq!(space, "kCGColorSpaceSRGB", "round {n}");
        }
    }

    /// Streams of the main display, started, changed and stopped again and again. Counts pictures,
    /// keeps none. By hand, since it needs the screen recording permission:
    /// `cargo test --lib -- --ignored --nocapture qrd_real_capture`. Never asks for it.
    #[test]
    #[ignore]
    fn qrd_real_capture_starts_changes_and_stops() {
        use std::sync::mpsc::{channel, Receiver};
        #[link(name = "CoreGraphics", kind = "framework")]
        extern "C" {
            fn CGPreflightScreenCaptureAccess() -> bool;
        }
        // SAFETY: a question without arguments, which shows nothing.
        assert!(
            unsafe { CGPreflightScreenCaptureAccess() },
            "this terminal may not record the screen"
        );
        // The number of pictures up to the first one with `rows` rows.
        fn until(rx: &Receiver<usize>, rows: usize) -> usize {
            let mut n = 1;
            while rx.recv_timeout(Duration::from_secs(5)).expect("a picture") != rows {
                n += 1;
            }
            n
        }
        let mut pictures = 0;
        for _ in 0..40 {
            let (tx, rx) = channel();
            let mut c = Capturer::new(
                Display::primary(),
                1280,
                720,
                PixelFormat::YCbCr420Video,
                Config::default(),
                move |f| {
                    let _ = tx.send(f.rows());
                },
            )
            .ok()
            .expect("the stream starts");
            pictures += until(&rx, 720);
            c.set_fps(60).ok().expect("another rate");
            c.renew(960, 540).ok().expect("another size");
            pictures += until(&rx, 540);
            assert!(c.stop_reason().is_none());
        }
        // The streams are released late.
        std::thread::sleep(STREAM_RELEASE_DELAY + Duration::from_secs(1));
        println!("{pictures} pictures from 40 streams");
    }

    /// Two planes in one slice, and only when somebody asks.
    #[test]
    fn qrd_nv12_pixels_are_copied_on_demand() {
        use apple_cf::iosurface::{IOSurface, PlaneProperties};
        const W: usize = 64;
        const H: usize = 32;
        let plane = |height, offset| PlaneProperties {
            width: W,
            height,
            bytes_per_row: W,
            bytes_per_element: 1,
            offset,
            size: W * height,
        };
        let s = IOSurface::create_with_properties(
            W,
            H,
            0x34323076, // '420v'
            1,
            W,
            W * H * 3 / 2,
            Some(&[plane(H, 0), plane(H / 2, W * H)]),
        )
        .unwrap();
        {
            let mut g = s.lock_read_write().unwrap();
            for (n, v) in [(0, 7u8), (1, 9u8)] {
                let len = if n == 0 { W * H } else { W * H / 2 };
                let p = g.base_address_of_plane_mut(n).unwrap();
                // SAFETY: the plane has `len` bytes and the surface is locked for writing.
                unsafe { std::ptr::write_bytes(p, v, len) };
            }
        }
        let f = Frame {
            data: OnceLock::new(),
            strides: vec![W, W],
            uv_offset: W * H,
            pixfmt: crate::Pixfmt::NV12,
            surface: Some(HeldSurface::new(&s)),
            rows: H,
            arrived: Instant::now(),
        };
        assert!(!f.is_empty());
        assert!(f.data.get().is_none(), "nothing is copied before use");
        assert!(s.is_in_use());
        assert_eq!(f.inner().len(), W * H * 3 / 2);
        assert!(f[..W * H].iter().all(|b| *b == 7));
        assert!(f[f.uv_offset()..].iter().all(|b| *b == 9));
        drop(f);
        assert!(!s.is_in_use());
    }
}
