//! macOS capture adapter.
//!
//! Frames come from the ScreenCaptureKit backend (`crate::sck`); display
//! enumeration stays on CoreGraphics (`crate::quartz::Display`), which is current
//! API and exposes geometry ScreenCaptureKit does not.
use crate::{quartz, sck, Frame, Pixfmt};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, TryLockError};
use std::{io, mem};

pub struct Capturer {
    inner: Option<sck::Capturer>,
    frame: Arc<Mutex<Option<sck::Frame>>>,
    display_id: u32,
    last_frame_at: Option<std::time::Instant>,
    /// Not to be parked: see `TraitCapturer::discard`.
    discard: bool,
}

/// QRDesk b27 (07 §4 item 10): a capturer dropped for a rebuild is parked
/// here for a moment, still running. If the next capturer is for the same
/// display, it takes the parked stream and only changes its output size
/// (`sck::Capturer::renew`) instead of starting a new stream -- the
/// stop/start was the black flash on every link-driven scale change.
///
/// 因重建而丢弃的采集器先在这里停放片刻，流仍在运行。下一个采集器若是同一个显示器，就接过来
/// 只改输出尺寸，不再停止、重启，避免每次调整缩放时黑屏一闪。
struct Parked {
    display_id: u32,
    seq: u64,
    inner: sck::Capturer,
    frame: Arc<Mutex<Option<sck::Frame>>>,
}

/// What `take_over` needs of a stream; a trait only so that a test can stand in for the system.
trait Running {
    /// Still running, and with the current list of excluded windows.
    fn usable(&self) -> bool;
    fn renew(&mut self, width: usize, height: usize) -> bool;
}

impl Running for sck::Capturer {
    fn usable(&self) -> bool {
        self.stop_reason().is_none() && !self.excluded_changed()
    }

    fn renew(&mut self, width: usize, height: usize) -> bool {
        sck::Capturer::renew(self, width, height).is_ok()
    }
}

/// Continue a parked stream for a new run. False: start another one.
///
/// The slot is emptied first, never afterwards: the picture the change brings may be there before
/// `renew` returns, and on a still screen no other one follows. What was in the slot belongs to
/// the run before (another privacy mode, perhaps) and must not be shown.
///
/// 接着用停放的流。先清空画面槽再改配置，不能反过来：改配置带来的那一帧可能在 `renew` 返回之前就到，
/// 画面静止时不会再有下一帧。槽里原有的画面属于上一轮（隐私模式可能不同），不能拿出来用。
fn take_over<S: Running, F>(
    stream: &mut S,
    slot: &Mutex<Option<F>>,
    width: usize,
    height: usize,
) -> bool {
    if !stream.usable() {
        return false;
    }
    match slot.lock() {
        Ok(mut f) => *f = None,
        Err(_) => return false,
    }
    stream.renew(width, height)
}

// SAFETY: the stream is only touched under the PARKED lock or by its single owner.
// SAFETY：流只在持有 PARKED 锁时、或由唯一的所有者访问。
unsafe impl Send for Parked {}

static PARKED: Mutex<Option<Parked>> = Mutex::new(None);
static PARK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const PARK_FOR: std::time::Duration = std::time::Duration::from_millis(1500);

impl Drop for Capturer {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        // A stream that stopped on its own, or one built for an outdated
        // exclusion list, is no use to anyone.
        if self.discard || !inner.usable() {
            return;
        }
        let seq = PARK_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let old = PARKED.lock().ok().and_then(|mut p| {
            p.replace(Parked {
                display_id: self.display_id,
                seq,
                inner,
                frame: self.frame.clone(),
            })
        });
        drop(old);
        std::thread::spawn(move || {
            std::thread::sleep(PARK_FOR);
            let stale = PARKED
                .lock()
                .ok()
                .and_then(|mut p| match p.as_ref() {
                    Some(x) if x.seq == seq => p.take(),
                    _ => None,
                });
            drop(stale);
        });
    }
}

impl Capturer {
    pub fn new(display: Display) -> io::Result<Capturer> {
        let (w, h) = (display.width(), display.height());
        Self::new_with_size(display, w, h)
    }

    /// LOCAL FORK (fast.6): capture at `width` x `height` instead of the
    /// display's native size. ScreenCaptureKit scales on the GPU, so the frames
    /// (and the IOSurfaces the zero-copy encoder takes) simply come out smaller;
    /// nothing downstream converts or copies more. Used for P1-c downscale.
    pub fn new_with_size(display: Display, width: usize, height: usize) -> io::Result<Capturer> {
        let display_id = display.0.id();
        let parked = PARKED.lock().ok().and_then(|mut p| match p.as_ref() {
            Some(x) if x.display_id == display_id => p.take(),
            _ => None,
        });
        if let Some(mut p) = parked {
            if take_over(&mut p.inner, &p.frame, width, height) {
                hbb_common::log::info!("sck: reused the running stream at {width}x{height}");
                return Ok(Capturer {
                    inner: Some(p.inner),
                    frame: p.frame,
                    display_id,
                    last_frame_at: None,
                    discard: false,
                });
            }
        }
        let frame = Arc::new(Mutex::new(None));

        let f = frame.clone();
        let inner = sck::Capturer::new(
            display.0,
            width,
            height,
            quartz::PixelFormat::Argb8888,
            Default::default(),
            move |inner| {
                if let Ok(mut f) = f.lock() {
                    *f = Some(inner);
                }
            },
        )
        .map_err(|_| io::Error::from(io::ErrorKind::Other))?;

        Ok(Capturer {
            inner: Some(inner),
            frame,
            display_id,
            last_frame_at: None,
            discard: false,
        })
    }

    fn sck(&self) -> &sck::Capturer {
        self.inner.as_ref().expect("capturer used after drop")
    }

    pub fn width(&self) -> usize {
        self.sck().width()
    }

    pub fn height(&self) -> usize {
        self.sck().height()
    }
}

impl crate::TraitCapturer for Capturer {
    fn frame<'a>(&'a mut self, _timeout_ms: std::time::Duration) -> io::Result<Frame<'a>> {
        // legacy 1.6.0: the privacy notice window was added to (or removed
        // from) the exclusion list after this stream started. Report it like a
        // stopped stream so the caller rebuilds the capturer with the new filter;
        // otherwise a black -> notice switch kept capturing the notice window.
        if self.sck().excluded_changed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "excluded windows changed",
            ));
        }
        match self.frame.try_lock() {
            Ok(mut handle) => {
                let mut frame = None;
                mem::swap(&mut frame, &mut handle);

                match frame {
                    // No `would_block_if_equal` here, unlike the CGDisplayStream
                    // backend this replaced. That helper does a whole-frame memcmp
                    // and then a whole-frame copy into a scratch buffer -- on a 5K
                    // display, 59 MB compared plus 59 MB copied for every frame, to
                    // discover the screen did not change.
                    //
                    // ScreenCaptureKit already answers that question for free:
                    // unchanged desktops arrive as SCFrameStatus::Idle and are
                    // dropped in the stream callback, so nothing identical reaches
                    // this point. The slot is also emptied by the `mem::swap` above,
                    // so each captured frame is handed out exactly once.
                    // Queued before a `renew`: the old size. Skip it.
                    Some(frame) if frame.rows() != self.height() => {
                        Err(io::ErrorKind::WouldBlock.into())
                    }
                    Some(mut frame) => {
                        frame.surface_to_bgra(self.height());
                        self.last_frame_at = Some(frame.arrived());
                        Ok(Frame::PixelBuffer(PixelBuffer {
                            frame,
                            data: PhantomData,
                            width: self.width(),
                            height: self.height(),
                        }))
                    }

                    // No frame this round. Distinguish "nothing yet" from "the stream
                    // is gone": ScreenCaptureKit stops the stream on display
                    // reconfiguration or a revoked permission and then simply never
                    // calls back. Reporting WouldBlock forever would leave the session
                    // frozen on its last frame, so surface a real error -- the caller
                    // treats that as a reason to re-check the display and rebuild the
                    // capturer.
                    None if self.sck().stop_reason().is_some() => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "ScreenCaptureKit stream stopped",
                    )),
                    None => Err(io::ErrorKind::WouldBlock.into()),
                }
            }

            Err(TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),

            Err(TryLockError::Poisoned(..)) => Err(io::ErrorKind::Other.into()),
        }
    }

    fn last_frame_at(&self) -> Option<std::time::Instant> {
        self.last_frame_at
    }

    fn backend(&self) -> crate::CaptureBackend {
        crate::CaptureBackend::Sck
    }

    fn set_max_fps(&mut self, fps: u32) -> bool {
        match self.inner.as_mut().map(|c| c.set_fps(fps)) {
            Some(Ok(())) => {
                hbb_common::log::debug!("sck: capture at most {fps} fps");
                true
            }
            _ => {
                hbb_common::log::warn!("sck: the frame rate could not be changed to {fps}");
                false
            }
        }
    }

    fn take_blanked(&mut self) -> bool {
        self.sck().take_blanked()
    }

    fn discard(&mut self) {
        self.discard = true;
    }

    fn stop_reason(&self) -> Option<sck::StopReason> {
        self.sck().stop_reason()
    }

    fn asleep(&self) -> bool {
        self.sck().display().is_asleep()
    }
}

pub struct PixelBuffer<'a> {
    frame: sck::Frame,
    data: PhantomData<&'a [u8]>,
    width: usize,
    height: usize,
}

impl<'a> crate::TraitPixelBuffer for PixelBuffer<'a> {
    fn data(&self) -> &[u8] {
        &*self.frame
    }

    fn is_empty(&self) -> bool {
        self.frame.is_empty()
    }

    fn width(&self) -> usize {
        self.width
    }

    fn height(&self) -> usize {
        self.height
    }

    /// One stride for BGRA, two for NV12 (Y then CbCr). Reported from the frame
    /// itself rather than assumed, because the stream can deliver either.
    fn stride(&self) -> Vec<usize> {
        self.frame.strides().to_vec()
    }

    fn pixfmt(&self) -> Pixfmt {
        self.frame.pixfmt()
    }
}

impl<'a> PixelBuffer<'a> {
    /// Byte offset of the CbCr plane within `data()`. Meaningful only for NV12.
    #[inline]
    pub fn uv_offset(&self) -> usize {
        self.frame.uv_offset()
    }

    /// The IOSurface the pixels live in, when the capture produced one. This is
    /// what makes the zero-copy encode possible: it goes straight to
    /// VTCompressionSession without the bytes in `data()` being touched.
    #[inline]
    pub fn surface(&self) -> Option<&apple_cf::iosurface::IOSurface> {
        self.frame.surface()
    }
}

pub struct Display(quartz::Display);

impl Display {
    pub fn primary() -> io::Result<Display> {
        Ok(Display(quartz::Display::primary()))
    }

    pub fn all() -> io::Result<Vec<Display>> {
        Ok(quartz::Display::online()
            .map_err(|_| io::Error::from(io::ErrorKind::Other))?
            .into_iter()
            .map(Display)
            .collect())
    }

    pub fn width(&self) -> usize {
        self.0.width()
    }

    pub fn height(&self) -> usize {
        self.0.height()
    }

    pub fn scale(&self) -> f64 {
        self.0.scale()
    }

    pub fn name(&self) -> String {
        self.0.id().to_string()
    }

    pub fn is_online(&self) -> bool {
        self.0.is_online()
    }

    pub fn origin(&self) -> (i32, i32) {
        let o = self.0.bounds().origin;
        (o.x as _, o.y as _)
    }

    pub fn is_primary(&self) -> bool {
        self.0.is_primary()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A still screen as measured: a picture comes for a configuration that differs from the last
    /// one, and for nothing else. It is in the slot before the call returns.
    struct Still {
        slot: Arc<Mutex<Option<&'static str>>>,
        config: (usize, usize, u32),
        stopped: bool,
    }

    impl Still {
        fn update(&mut self, config: (usize, usize, u32)) {
            if config != self.config {
                self.config = config;
                *self.slot.lock().unwrap() = Some("now");
            }
        }
    }

    impl Running for Still {
        fn usable(&self) -> bool {
            !self.stopped
        }

        fn renew(&mut self, width: usize, height: usize) -> bool {
            self.update((width, height, self.config.2 + 1));
            true
        }
    }

    #[test]
    fn qrd_a_stream_taken_over_on_a_still_screen_brings_a_new_picture() {
        let slot = Arc::new(Mutex::new(Some("of the run before")));
        let mut s = Still {
            slot: slot.clone(),
            config: (3840, 2160, 33),
            stopped: false,
        };
        // What it did before b76: the size is the same, so nothing comes.
        *slot.lock().unwrap() = None;
        s.update((3840, 2160, 33));
        assert_eq!(slot.lock().unwrap().take(), None);

        // Several restarts in a row, same size or not.
        for (w, h) in [(3840, 2160), (3840, 2160), (1920, 1080)] {
            *slot.lock().unwrap() = Some("of the run before");
            assert!(take_over(&mut s, &slot, w, h));
            assert_eq!(slot.lock().unwrap().take(), Some("now"));
        }
    }

    #[test]
    fn qrd_a_stream_the_system_ended_is_not_taken_over() {
        let slot = Arc::new(Mutex::new(None));
        let mut s = Still {
            slot: slot.clone(),
            config: (3840, 2160, 33),
            stopped: true,
        };
        assert!(!take_over(&mut s, &slot, 3840, 2160));
    }
}
