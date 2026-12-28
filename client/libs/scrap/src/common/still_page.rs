//! A made-up page of text and what is left of it after encoding, for the tests of doc 89d and
//! `examples/still_bench.rs`.

use hbb_common::message_proto::{video_frame::Union, VideoFrame};

/// `lines` lines of pixels with rows of made-up letters, `width` wide. Only brightness; always the
/// same.
pub fn text(width: usize, lines: usize, ink: u8) -> Vec<u8> {
    let mut x = 0x2545f4914f6cdd1du64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    // An alphabet of strokes: 6 x 10 pixels, three down and three across.
    let mut letters = vec![[false; 60]; 60];
    for letter in &mut letters {
        for _ in 0..3 {
            let (down, across) = (next() as usize % 6, next() as usize % 10);
            let (from, to) = (next() as usize % 5, 5 + next() as usize % 5);
            (from..=to).for_each(|row| letter[row * 6 + down] = true);
            (0..=from).for_each(|col| letter[across * 6 + col] = true);
        }
    }
    let mut page = vec![235u8; width * lines];
    for row in (4..lines - 12).step_by(20) {
        for col in (8..width - 16).step_by(8) {
            let n = next() as usize;
            if n % 6 == 0 {
                continue;
            }
            for (bit, _) in letters[n / 6 % 60].iter().enumerate().filter(|x| *x.1) {
                page[(row + bit / 6) * width + col + bit % 6] = ink;
            }
        }
    }
    page
}

/// PSNR of brightness. Whoever converted the colours may have used the full range or not, so the
/// straight line that fits best is taken out first.
pub fn psnr(got: &[u8], want: &[u8]) -> f64 {
    assert_eq!(got.len(), want.len());
    let n = got.len() as f64;
    let (mut a, mut b, mut ab, mut bb) = (0f64, 0f64, 0f64, 0f64);
    for (g, w) in got.iter().zip(want) {
        let (g, w) = (*g as f64, *w as f64);
        a += g;
        b += w;
        ab += g * w;
        bb += w * w;
    }
    let slope = (n * ab - a * b) / (n * bb - b * b);
    let base = (a - slope * b) / n;
    let error: f64 = got
        .iter()
        .zip(want)
        .map(|(g, w)| (*g as f64 - base - slope * *w as f64).powi(2))
        .sum();
    10.0 * (65025.0 * n / error).log10()
}

/// The bytes of a message, and whether there is a key frame in it.
#[allow(dead_code)]
pub fn size(vf: &VideoFrame) -> (usize, bool) {
    let frames = match &vf.union {
        Some(Union::Vp9s(f)) | Some(Union::H264s(f)) | Some(Union::H265s(f)) => &f.frames,
        _ => panic!("no picture"),
    };
    (
        frames.iter().map(|f| f.data.len()).sum(),
        frames.iter().any(|f| f.key),
    )
}

#[cfg(all(
    test,
    feature = "hwcodec",
    any(target_os = "linux", target_os = "windows")
))]
pub use nvenc::*;

#[cfg(all(
    test,
    feature = "hwcodec",
    any(target_os = "linux", target_os = "windows")
))]
mod nvenc {
    use super::*;
    use crate::still::StillCost;
    use hwcodec::ffmpeg_ram::{
        decode::{DecodeContext, Decoder},
        CodecInfo,
    };

    /// As far as the pages of `Test` go beyond the screen.
    pub const BEYOND: usize = 1600;
    /// Quality of the stream.
    pub const QUALITY: f32 = 0.67;

    /// Encodes the lines from `top` on, or once more the picture before (`None`).
    pub type Encode<'a> = &'a mut dyn FnMut(Option<usize>) -> VideoFrame;

    pub struct Test<'a> {
        pub name: &'a str,
        pub page: &'a [u8],
        pub size: (usize, usize),
        pub cost: StillCost,
        /// What was on the screen, 33 ms each.
        pub tops: Vec<usize>,
    }

    pub struct Refined {
        /// dB
        pub before: f64,
        pub after: f64,
        pub key: bool,
    }

    impl Test<'_> {
        /// Show `tops` and then refine the last one, as `qrd_static_refine` does.
        pub fn run(&self, encode: Encode) -> Refined {
            let (w, h) = self.size;
            let StillCost::SmallSteps { series, after_page } = self.cost else {
                panic!("{:?}", self.cost);
            };
            // In software, so that it depends on nothing else.
            let info = CodecInfo::soft().h265.unwrap();
            let mut decoder = Decoder::new(DecodeContext {
                name: info.name,
                device_type: info.hwdevice,
                thread_count: 1,
            })
            .unwrap();
            let mut picture = vec![];
            let mut see = |vf: VideoFrame| {
                let size = size(&vf);
                let Some(Union::H265s(f)) = &vf.union else {
                    panic!("not H.265");
                };
                for f in &f.frames {
                    for d in decoder.decode(&f.data).unwrap() {
                        picture.clear();
                        for l in d.data[0].chunks(d.linesize[0] as usize).take(h) {
                            picture.extend_from_slice(&l[..w]);
                        }
                    }
                }
                assert_eq!(picture.len(), w * h, "each picture comes out at once");
                (size, picture.clone())
            };
            let top = *self.tops.last().unwrap();
            let want = &self.page[top * w..][..w * h];
            let mut limit = w * h / series;
            let mut shown = vec![];
            for (n, top) in self.tops.iter().enumerate() {
                let ((bytes, _), p) = see(encode(Some(*top)));
                if bytes >= w * h / 32 && n + 60 >= self.tops.len() {
                    limit = w * h / after_page;
                }
                shown = p;
            }
            let before = psnr(&shown, want);
            let (mut n, mut sum, mut largest, mut key) = (0, 0, 0, false);
            while n < 60 && sum < limit {
                let ((bytes, k), p) = see(encode(None));
                n += 1;
                sum += bytes;
                largest = largest.max(bytes);
                key |= k;
                shown = p;
            }
            let after = psnr(&shown, want);
            println!(
                "{}: {before:.1} -> {after:.1} dB, {n} pictures, {sum} bytes, the largest {largest}",
                self.name
            );
            Refined { before, after, key }
        }
    }

    impl Refined {
        pub fn check(&self) {
            assert!(!self.key, "a key frame among the extra pictures");
            assert!(self.after >= self.before + 2.0);
        }
    }
}
