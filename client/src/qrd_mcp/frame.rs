//! The remote picture for the AI (doc 38 B.6): taken from the decoded frames on their way to
//! the window, only while an AI operates the session.

use super::{tools::Format, Fail};
use hbb_common::tokio::sync::Notify;
use image::{imageops, DynamicImage, RgbImage};
use scrap::{ImageFormat, ImageRgb};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Converting a frame costs time in the decoder thread, so not every one is copied.
const COPY_EVERY: Duration = Duration::from_millis(250);
/// Base64 of a picture; the IPC message around it stays below 8 MB.
const MAX_ENCODED: usize = 6 * 1024 * 1024;

/// A decoded frame.
pub struct Picture {
    /// Number of the frame on its display.
    pub seq: u64,
    pub at: Instant,
    pub image: RgbImage,
}

#[derive(Default)]
struct PerDisplay {
    seq: u64,
    last: Option<Instant>,
    copied: Option<Instant>,
    picture: Option<Arc<Picture>>,
    /// Frames that stay in the GPU (Windows `vram`) cannot be copied here.
    gpu: bool,
}

/// Sits in the session's frame path.
#[derive(Default)]
pub struct Tap {
    on: AtomicBool,
    /// Somebody waits: copy the next frame whatever the pace.
    wanted: AtomicBool,
    displays: Mutex<HashMap<usize, PerDisplay>>,
    pub changed: Notify,
}

/// What is known of a display's picture.
pub struct Status {
    pub seq: u64,
    pub last: Option<Instant>,
    pub picture: Option<Arc<Picture>>,
    pub gpu: bool,
}

impl Status {
    /// The copy is the newest frame, so it is what the remote screen shows.
    pub fn current(&self) -> Option<Arc<Picture>> {
        self.picture.clone().filter(|p| p.seq == self.seq)
    }
}

impl Tap {
    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
        self.forget();
    }

    /// Pictures of an earlier connection do not count.
    pub fn forget(&self) {
        self.displays.lock().unwrap().clear();
        self.wanted.store(false, Ordering::SeqCst);
    }

    pub fn want(&self) {
        self.wanted.store(true, Ordering::SeqCst);
    }

    pub fn status(&self, display: usize) -> Status {
        let d = self.displays.lock().unwrap();
        match d.get(&display) {
            Some(d) => Status {
                seq: d.seq,
                last: d.last,
                picture: d.picture.clone(),
                gpu: d.gpu,
            },
            None => Status {
                seq: 0,
                last: None,
                picture: None,
                gpu: false,
            },
        }
    }

    /// Every frame passes here, on the video thread.
    #[inline]
    pub fn offer(&self, display: usize, rgb: &ImageRgb) {
        if self.on.load(Ordering::Relaxed) {
            self.take(display, rgb);
        }
    }

    /// Called with every decoded frame; counts it, and copies it when a copy is due.
    fn take(&self, display: usize, rgb: &ImageRgb) {
        let now = Instant::now();
        let seq = {
            let mut displays = self.displays.lock().unwrap();
            let d = displays.entry(display).or_default();
            d.seq += 1;
            d.last = Some(now);
            d.gpu = false;
            let due = d.copied.map_or(true, |t| now - t >= COPY_EVERY);
            if !due && !self.wanted.swap(false, Ordering::SeqCst) {
                return;
            }
            d.copied = Some(now);
            d.seq
        };
        // Outside the lock: several ms at 4K.
        let Some(image) = to_rgb(rgb) else { return };
        self.put(
            display,
            Picture {
                seq,
                at: now,
                image,
            },
        );
    }

    /// A frame that went to the window as a GPU texture.
    #[inline]
    pub fn offer_gpu(&self, display: usize) {
        if !self.on.load(Ordering::Relaxed) {
            return;
        }
        let mut displays = self.displays.lock().unwrap();
        let d = displays.entry(display).or_default();
        d.seq += 1;
        d.last = Some(Instant::now());
        d.gpu = true;
    }

    /// The host's answer to a screenshot request, for GPU frames. Takes a while at 4K.
    pub fn put_png(&self, display: usize, png: &[u8]) {
        if !self.on.load(Ordering::Relaxed) {
            return;
        }
        let mut r =
            image::io::Reader::with_format(std::io::Cursor::new(png), image::ImageFormat::Png);
        let mut limits = image::io::Limits::default();
        limits.max_image_width = Some(16384);
        limits.max_image_height = Some(16384);
        limits.max_alloc = Some(256 * 1024 * 1024);
        r.limits(limits);
        let Ok(image) = r.decode() else {
            return;
        };
        let seq = self.status(display).seq;
        let at = Instant::now();
        self.put(
            display,
            Picture {
                seq,
                at,
                image: image.to_rgb8(),
            },
        );
    }

    fn put(&self, display: usize, p: Picture) {
        // Switched off, or a new connection, while the frame was converted.
        if let Some(d) = self.displays.lock().unwrap().get_mut(&display) {
            if p.seq <= d.seq {
                d.picture = Some(Arc::new(p));
            }
        }
        self.changed.notify_waiters();
    }
}

fn to_rgb(rgb: &ImageRgb) -> Option<RgbImage> {
    let (w, h) = (rgb.w, rgb.h);
    if w == 0 || h == 0 {
        return None;
    }
    let align = rgb.align().max(1);
    let stride = (w * 4 + align - 1) / align * align;
    // Byte order in memory: ABGR is R, G, B, A; ARGB is B, G, R, A.
    let (r, b) = match rgb.fmt {
        ImageFormat::ABGR => (0, 2),
        ImageFormat::ARGB => (2, 0),
        ImageFormat::Raw => return None,
    };
    if rgb.raw.len() < stride * (h - 1) + w * 4 {
        return None;
    }
    let mut out = Vec::with_capacity(w * h * 3);
    for row in rgb.raw.chunks(stride).take(h) {
        for px in row[..w * 4].chunks_exact(4) {
            out.extend_from_slice(&[px[r], px[1], px[b]]);
        }
    }
    RgbImage::from_raw(w as u32, h as u32, out)
}

pub struct Encoded {
    pub base64: String,
    pub mime: &'static str,
    pub w: u32,
    pub h: u32,
}

/// At most `max_width` wide, and smaller when the IPC could not carry it.
pub fn encode(p: &Picture, max_width: u32, format: Format, quality: u8) -> Result<Encoded, Fail> {
    let (w0, h0) = p.image.dimensions();
    let mut w = w0.min(max_width);
    let mut quality = quality;
    for _ in 0..8 {
        let h = ((h0 as u64 * w as u64 + w0 as u64 / 2) / w0 as u64).max(1) as u32;
        let img = if w == w0 {
            p.image.clone()
        } else {
            imageops::thumbnail(&p.image, w, h)
        };
        let mut out = std::io::Cursor::new(Vec::new());
        let img = DynamicImage::ImageRgb8(img);
        let (mime, r) = match format {
            Format::Png => (
                "image/png",
                img.write_to(&mut out, image::ImageOutputFormat::Png),
            ),
            Format::Jpeg => (
                "image/jpeg",
                img.write_to(&mut out, image::ImageOutputFormat::Jpeg(quality)),
            ),
        };
        r.map_err(|e| Fail::new("no_frame", format!("Encoding the picture failed: {e}.")))?;
        let out = out.into_inner();
        if out.len() / 3 * 4 <= MAX_ENCODED {
            return Ok(Encoded {
                base64: crate::encode64(&out),
                mime,
                w,
                h,
            });
        }
        if format == Format::Jpeg && quality > 50 {
            quality = 50;
        } else {
            w = w * 3 / 4;
        }
    }
    Err(Fail::new("no_frame", "The picture is too large."))
}

const THUMB: (u32, u32) = (64, 36);

/// A small grey copy, to tell whether the picture changed.
pub fn thumb(p: &Picture) -> Vec<u8> {
    let small = imageops::thumbnail(&p.image, THUMB.0, THUMB.1);
    DynamicImage::ImageRgb8(small).to_luma8().into_raw()
}

/// Share of the cells that differ visibly.
pub fn difference(a: &[u8], b: &[u8]) -> f64 {
    let n = a.iter().zip(b).filter(|(a, b)| a.abs_diff(**b) > 6).count();
    n as f64 / a.len().max(1) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(w: usize, h: usize, fmt: ImageFormat, align: usize, px: [u8; 4]) -> ImageRgb {
        let mut f = ImageRgb::new(fmt, align);
        let stride = (w * 4 + align - 1) / align * align;
        f.w = w;
        f.h = h;
        f.raw = vec![0; stride * h];
        for row in f.raw.chunks_mut(stride) {
            for p in row[..w * 4].chunks_exact_mut(4) {
                p.copy_from_slice(&px);
            }
        }
        f
    }

    #[test]
    fn qrd_mcp_frame_bytes() {
        // Red in both orders; the second with padded rows.
        for f in [
            frame(5, 3, ImageFormat::ABGR, 1, [255, 1, 2, 255]),
            frame(5, 3, ImageFormat::ARGB, 64, [2, 1, 255, 255]),
        ] {
            let i = to_rgb(&f).unwrap();
            assert_eq!(i.dimensions(), (5, 3));
            assert!(i.pixels().all(|p| p.0 == [255, 1, 2]));
        }
        let mut short = frame(5, 3, ImageFormat::ABGR, 1, [0; 4]);
        short.raw.truncate(50);
        assert!(to_rgb(&short).is_none());
    }

    #[test]
    fn qrd_mcp_frame_copies_are_paced() {
        let t = Tap::default();
        let f = frame(4, 4, ImageFormat::ABGR, 1, [0; 4]);
        t.offer(0, &f);
        assert_eq!(t.status(0).seq, 0, "off");
        t.set_on(true);
        t.offer(0, &f);
        assert!(t.status(0).current().is_some());
        // Too soon for another copy: the one there is is behind.
        t.offer(0, &f);
        let s = t.status(0);
        assert!(s.seq == 2 && s.current().is_none() && s.picture.is_some());
        t.want();
        t.offer(0, &f);
        assert_eq!(t.status(0).current().unwrap().seq, 3);
        t.offer_gpu(0);
        let s = t.status(0);
        assert!(s.gpu && s.current().is_none());
        t.set_on(false);
        assert!(t.status(0).picture.is_none());
    }

    #[test]
    fn qrd_mcp_frame_encoding() {
        let p = Picture {
            seq: 1,
            at: Instant::now(),
            image: RgbImage::from_fn(640, 400, |x, y| image::Rgb([x as u8, y as u8, 9])),
        };
        let e = encode(&p, 320, Format::Jpeg, 75).unwrap();
        assert_eq!((e.w, e.h, e.mime), (320, 200, "image/jpeg"));
        let e = encode(&p, 1280, Format::Png, 75).unwrap();
        assert_eq!((e.w, e.h), (640, 400));
        let back = image::load_from_memory(&crate::decode64(&e.base64).unwrap()).unwrap();
        assert_eq!(back.to_rgb8(), p.image);
    }

    #[test]
    fn qrd_mcp_frame_difference() {
        let pic = |dark: u32| Picture {
            seq: 1,
            at: Instant::now(),
            image: RgbImage::from_fn(640, 360, |x, _| {
                image::Rgb([if x < dark { 0 } else { 255 }; 3])
            }),
        };
        let (a, b) = (thumb(&pic(0)), thumb(&pic(64)));
        assert_eq!(difference(&a, &a), 0.0);
        assert!(
            (difference(&a, &b) - 0.1).abs() < 0.02,
            "{}",
            difference(&a, &b)
        );
    }
}
