#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(improper_ctypes)]
#![allow(dead_code)]

include!(concat!(env!("OUT_DIR"), "/yuv_ffi.rs"));

#[cfg(not(target_os = "ios"))]
use crate::PixelBuffer;
use crate::{generate_call_macro, EncodeYuvFormat, TraitPixelBuffer};
use hbb_common::{bail, log, ResultType};

generate_call_macro!(call_yuv, false);

#[cfg(not(target_os = "ios"))]
pub fn convert_to_yuv(
    captured: &PixelBuffer,
    dst_fmt: EncodeYuvFormat,
    dst: &mut Vec<u8>,
    mid_data: &mut Vec<u8>,
) -> ResultType<()> {
    let src = captured.data();
    let src_stride = captured.stride();
    let src_pixfmt = captured.pixfmt();
    let src_width = captured.width();
    let src_height = captured.height();
    if src_width > dst_fmt.w || src_height > dst_fmt.h {
        bail!(
            "src rect > dst rect: ({src_width}, {src_height}) > ({},{})",
            dst_fmt.w,
            dst_fmt.h
        );
    }
    if src_pixfmt == crate::Pixfmt::BGRA
        || src_pixfmt == crate::Pixfmt::RGBA
        || src_pixfmt == crate::Pixfmt::RGB565LE
    {
        // stride is calculated, not real, so we need to check it
        if src_stride[0] < src_width * src_pixfmt.bytes_per_pixel() {
            bail!(
                "src_stride too small: {} < {}",
                src_stride[0],
                src_width * src_pixfmt.bytes_per_pixel()
            );
        }
        if src.len() < src_stride[0] * src_height {
            bail!(
                "wrong src len, {} < {} * {}",
                src.len(),
                src_stride[0],
                src_height
            );
        }
    }
    let align = |x: usize| (x + 63) / 64 * 64;
    let unsupported = format!(
        "unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}",
        dst_fmt.pixfmt
    );

    match (src_pixfmt, dst_fmt.pixfmt) {
        (crate::Pixfmt::BGRA, crate::Pixfmt::I420)
        | (crate::Pixfmt::RGBA, crate::Pixfmt::I420)
        | (crate::Pixfmt::RGB565LE, crate::Pixfmt::I420) => {
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_uv = dst_fmt.stride[1];
            dst.resize(dst_fmt.h * dst_stride_y * 2, 0); // waste some memory to ensure memory safety
            let dst_y = dst.as_mut_ptr();
            let dst_u = dst[dst_fmt.u..].as_mut_ptr();
            let dst_v = dst[dst_fmt.v..].as_mut_ptr();
            let f = match src_pixfmt {
                crate::Pixfmt::BGRA => ARGBToI420,
                crate::Pixfmt::RGBA => ABGRToI420,
                crate::Pixfmt::RGB565LE => RGB565ToI420,
                _ => bail!(unsupported),
            };
            call_yuv!(f(
                src.as_ptr(),
                src_stride[0] as _,
                dst_y,
                dst_stride_y as _,
                dst_u,
                dst_stride_uv as _,
                dst_v,
                dst_stride_uv as _,
                src_width as _,
                src_height as _,
            ));
        }
        (crate::Pixfmt::BGRA, crate::Pixfmt::NV12)
        | (crate::Pixfmt::RGBA, crate::Pixfmt::NV12)
        | (crate::Pixfmt::RGB565LE, crate::Pixfmt::NV12) => {
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_uv = dst_fmt.stride[1];
            dst.resize(
                align(dst_fmt.h) * (align(dst_stride_y) + align(dst_stride_uv / 2)),
                0,
            );
            let dst_y = dst.as_mut_ptr();
            let dst_uv = dst[dst_fmt.u..].as_mut_ptr();
            let (input, input_stride) = match src_pixfmt {
                crate::Pixfmt::BGRA => (src.as_ptr(), src_stride[0]),
                crate::Pixfmt::RGBA => (src.as_ptr(), src_stride[0]),
                crate::Pixfmt::RGB565LE => {
                    let mid_stride = src_width * 4;
                    mid_data.resize(mid_stride * src_height, 0);
                    call_yuv!(RGB565ToARGB(
                        src.as_ptr(),
                        src_stride[0] as _,
                        mid_data.as_mut_ptr(),
                        mid_stride as _,
                        src_width as _,
                        src_height as _,
                    ));
                    (mid_data.as_ptr(), mid_stride)
                }
                _ => bail!(unsupported),
            };
            let f = match src_pixfmt {
                crate::Pixfmt::BGRA => ARGBToNV12,
                crate::Pixfmt::RGBA => ABGRToNV12,
                crate::Pixfmt::RGB565LE => ARGBToNV12,
                _ => bail!(unsupported),
            };
            call_yuv!(f(
                input,
                input_stride as _,
                dst_y,
                dst_stride_y as _,
                dst_uv,
                dst_stride_uv as _,
                src_width as _,
                src_height as _,
            ));
        }
        (crate::Pixfmt::BGRA, crate::Pixfmt::I444)
        | (crate::Pixfmt::RGBA, crate::Pixfmt::I444)
        | (crate::Pixfmt::RGB565LE, crate::Pixfmt::I444) => {
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_u = dst_fmt.stride[1];
            let dst_stride_v = dst_fmt.stride[2];
            dst.resize(
                align(dst_fmt.h)
                    * (align(dst_stride_y) + align(dst_stride_u) + align(dst_stride_v)),
                0,
            );
            let dst_y = dst.as_mut_ptr();
            let dst_u = dst[dst_fmt.u..].as_mut_ptr();
            let dst_v = dst[dst_fmt.v..].as_mut_ptr();
            let (input, input_stride) = match src_pixfmt {
                crate::Pixfmt::BGRA => (src.as_ptr(), src_stride[0]),
                crate::Pixfmt::RGBA => {
                    mid_data.resize(src.len(), 0);
                    call_yuv!(ABGRToARGB(
                        src.as_ptr(),
                        src_stride[0] as _,
                        mid_data.as_mut_ptr(),
                        src_stride[0] as _,
                        src_width as _,
                        src_height as _,
                    ));
                    (mid_data.as_ptr(), src_stride[0])
                }
                crate::Pixfmt::RGB565LE => {
                    let mid_stride = src_width * 4;
                    mid_data.resize(mid_stride * src_height, 0);
                    call_yuv!(RGB565ToARGB(
                        src.as_ptr(),
                        src_stride[0] as _,
                        mid_data.as_mut_ptr(),
                        mid_stride as _,
                        src_width as _,
                        src_height as _,
                    ));
                    (mid_data.as_ptr(), mid_stride)
                }
                _ => bail!(unsupported),
            };

            call_yuv!(ARGBToI444(
                input,
                input_stride as _,
                dst_y,
                dst_stride_y as _,
                dst_u,
                dst_stride_u as _,
                dst_v,
                dst_stride_v as _,
                src_width as _,
                src_height as _,
            ));
        }
        // Source is already YUV. This is the macOS ScreenCaptureKit path, where the
        // GPU hands us NV12 directly and there is no colour-space maths left to do --
        // only a re-lay-out into the stride/offset layout the encoder asked for.
        //
        // `src_stride` is [y_stride, uv_stride] and the CbCr plane starts at
        // `src_uv_offset` inside `src` (the capturer concatenated the two planes).
        (crate::Pixfmt::NV12, crate::Pixfmt::NV12) => {
            if src_stride.len() < 2 {
                bail!("NV12 source needs two strides, got {}", src_stride.len());
            }
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_uv = dst_fmt.stride[1];
            dst.resize(
                align(dst_fmt.h) * (align(dst_stride_y) + align(dst_stride_uv / 2)),
                0,
            );
            let uv_h = (src_height + 1) / 2;
            let src_uv_offset = src_stride[0] * src_height;
            if src.len() < src_uv_offset + src_stride[1] * uv_h {
                bail!(
                    "NV12 src too small: {} < {}",
                    src.len(),
                    src_uv_offset + src_stride[1] * uv_h
                );
            }
            let dst_y = dst.as_mut_ptr();
            let dst_uv = dst[dst_fmt.u..].as_mut_ptr();
            call_yuv!(NV12Copy(
                src.as_ptr(),
                src_stride[0] as _,
                src[src_uv_offset..].as_ptr(),
                src_stride[1] as _,
                dst_y,
                dst_stride_y as _,
                dst_uv,
                dst_stride_uv as _,
                src_width as _,
                src_height as _,
            ));
        }
        // Software fallback (VP9/AV1) wants I420. Deinterleaving CbCr is far cheaper
        // than the ARGBToI420 this replaces -- no colour conversion, just a plane
        // split -- so the YUV capture stays a win even when hardware H265 is not
        // negotiated.
        (crate::Pixfmt::NV12, crate::Pixfmt::I420) => {
            if src_stride.len() < 2 {
                bail!("NV12 source needs two strides, got {}", src_stride.len());
            }
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_uv = dst_fmt.stride[1];
            dst.resize(dst_fmt.h * dst_stride_y * 2, 0);
            let uv_h = (src_height + 1) / 2;
            let src_uv_offset = src_stride[0] * src_height;
            if src.len() < src_uv_offset + src_stride[1] * uv_h {
                bail!(
                    "NV12 src too small: {} < {}",
                    src.len(),
                    src_uv_offset + src_stride[1] * uv_h
                );
            }
            let dst_y = dst.as_mut_ptr();
            let dst_u = dst[dst_fmt.u..].as_mut_ptr();
            let dst_v = dst[dst_fmt.v..].as_mut_ptr();
            call_yuv!(NV12ToI420(
                src.as_ptr(),
                src_stride[0] as _,
                src[src_uv_offset..].as_ptr(),
                src_stride[1] as _,
                dst_y,
                dst_stride_y as _,
                dst_u,
                dst_stride_uv as _,
                dst_v,
                dst_stride_uv as _,
                src_width as _,
                src_height as _,
            ));
        }
        _ => {
            bail!(unsupported);
        }
    }
    Ok(())
}

/// A captured picture as packed RGBA, for a screenshot.
///
/// Every source format needs a branch of its own: read as BGRA, an NV12 picture is not refused, it
/// comes out as a wrong picture. A format not listed is an error.
///
/// 把采集到的画面转成紧密排列的 RGBA，供截屏使用。每种像素格式都要有自己的分支：把 NV12 当 BGRA
/// 读不会报错，只会得到一张错图。没有列出的格式一律报错。
#[cfg(not(target_os = "ios"))]
pub fn to_rgba(captured: &PixelBuffer) -> ResultType<Vec<u8>> {
    raw_to_rgba(
        captured.data(),
        &captured.stride(),
        captured.pixfmt(),
        captured.width(),
        captured.height(),
    )
}

/// [`to_rgba`] on the bytes. `stride` holds one number per plane, padding included; the CbCr plane
/// of NV12 follows its Y plane. The last row of RGBA and BGRA may come without its padding.
#[cfg(not(target_os = "ios"))]
fn raw_to_rgba(
    src: &[u8],
    stride: &[usize],
    pixfmt: crate::Pixfmt,
    w: usize,
    h: usize,
) -> ResultType<Vec<u8>> {
    if w == 0 || h == 0 || src.is_empty() {
        bail!("the picture is empty");
    }
    // libyuv takes the sizes as C integers.
    if stride.iter().chain([&w, &h]).any(|x| *x > 1 << 20) {
        bail!("the picture is too large: {w}x{h}, strides {stride:?}");
    }
    let plane = |i: usize, row: usize, rows: usize| -> ResultType<usize> {
        match stride.get(i) {
            Some(s) if *s >= row => Ok(s * rows),
            s => bail!("{pixfmt:?} {w}x{h}: stride {i} is {s:?}, need {row}"),
        }
    };
    let enough = |need: usize| -> ResultType<()> {
        if src.len() < need {
            bail!("{pixfmt:?} {w}x{h}: {} bytes, need {need}", src.len());
        }
        Ok(())
    };
    let row = w * 4;
    let mut dst = match pixfmt {
        crate::Pixfmt::RGBA => {
            enough(plane(0, row, h - 1)? + row)?;
            let mut dst = Vec::with_capacity(row * h);
            for line in src.chunks(stride[0]).take(h) {
                dst.extend_from_slice(&line[..row]);
            }
            dst
        }
        crate::Pixfmt::BGRA => {
            enough(plane(0, row, h - 1)? + row)?;
            let mut dst = vec![0; row * h];
            // The checks above keep every read and write inside the two buffers.
            call_yuv!(ABGRToARGB(
                src.as_ptr(),
                stride[0] as _,
                dst.as_mut_ptr(),
                row as _,
                w as _,
                h as _,
            ));
            dst
        }
        crate::Pixfmt::NV12 => {
            let uv = plane(0, w, h)?;
            enough(uv + plane(1, w.div_ceil(2) * 2, h.div_ceil(2))?)?;
            let mut dst = vec![0; row * h];
            // BT.601, limited range: what ScreenCaptureKit is asked for. libyuv's ABGR is
            // R, G, B, A in memory.
            call_yuv!(NV12ToABGR(
                src.as_ptr(),
                stride[0] as _,
                src[uv..].as_ptr(),
                stride[1] as _,
                dst.as_mut_ptr(),
                row as _,
                w as _,
                h as _,
            ));
            dst
        }
        _ => bail!("no screenshot from {pixfmt:?}"),
    };
    // A screen is opaque. Some sources leave anything in the fourth byte.
    // 屏幕没有透明的地方；有些来源的第四个字节是随意的值。
    dst.iter_mut().skip(3).step_by(4).for_each(|a| *a = 255);
    Ok(dst)
}

#[cfg(all(test, not(target_os = "ios")))]
mod qrd_rgba_tests {
    use super::*;
    use crate::Pixfmt;

    type Rgb = [u8; 3];
    const RED: Rgb = [230, 30, 40];
    const GREEN: Rgb = [20, 200, 60];
    const BLUE: Rgb = [30, 60, 220];
    const YELLOW: Rgb = [240, 220, 30];
    const GREY: Rgb = [128, 128, 128];

    /// Corners of four colours on grey; in the middle a block of black and white strokes, two
    /// pixels wide like the parts of a letter.
    fn pattern(w: usize, h: usize) -> Vec<Rgb> {
        let mut v = Vec::with_capacity(w * h);
        for y in 0..h {
            for x in 0..w {
                let (l, r) = (x < w / 4 / 2 * 2, x >= w * 3 / 4 / 2 * 2);
                let (t, b) = (y < h / 4 / 2 * 2, y >= h * 3 / 4 / 2 * 2);
                let middle = (w * 3 / 8..w * 5 / 8).contains(&x) && (h * 3 / 8..h * 5 / 8).contains(&y);
                v.push(match (l, r, t, b) {
                    (true, _, true, _) => RED,
                    (_, true, true, _) => GREEN,
                    (true, _, _, true) => BLUE,
                    (_, true, _, true) => YELLOW,
                    _ if middle && (x / 2 + y / 2) % 2 == 0 => [0, 0, 0],
                    _ if middle => [255, 255, 255],
                    _ => GREY,
                });
            }
        }
        v
    }

    /// BT.601 limited range, written out from its definition and not with libyuv.
    fn nv12(px: &[Rgb], w: usize, h: usize, ys: usize, uvs: usize) -> Vec<u8> {
        let ycc = |c: Rgb| {
            let [r, g, b] = c.map(|x| x as f64 / 255.0);
            let y = 0.299 * r + 0.587 * g + 0.114 * b;
            [
                16.0 + 219.0 * y,
                128.0 + 224.0 * (b - y) / 1.772,
                128.0 + 224.0 * (r - y) / 1.402,
            ]
        };
        // Padding of a colour that shows when it is read.
        let mut out = vec![0xee; ys * h + uvs * h.div_ceil(2)];
        for y in 0..h {
            for x in 0..w {
                out[y * ys + x] = ycc(px[y * w + x])[0].round() as u8;
            }
        }
        for y in 0..h.div_ceil(2) {
            for x in 0..w.div_ceil(2) {
                let c = ycc(px[y * 2 * w + x * 2]);
                out[ys * h + y * uvs + x * 2] = c[1].round() as u8;
                out[ys * h + y * uvs + x * 2 + 1] = c[2].round() as u8;
            }
        }
        out
    }

    fn check(got: &[u8], want: &[Rgb], w: usize, tolerance: u8) {
        assert_eq!(got.len(), want.len() * 4);
        for (i, (g, c)) in got.chunks(4).zip(want).enumerate() {
            let near = (0..3).all(|k| g[k].abs_diff(c[k]) <= tolerance);
            assert!(near && g[3] == 255, "({}, {}): {g:?}, want {c:?}", i % w, i / w);
        }
    }

    #[test]
    fn qrd_a_screenshot_of_nv12_shows_the_picture() {
        // Even and odd sizes, rows with and without padding, the two planes padded differently.
        for (w, h) in [(64, 48), (65, 48), (64, 49), (67, 51), (1, 1), (1917, 1079)] {
            let px = pattern(w, h);
            let even = w.div_ceil(2) * 2;
            for (ys, uvs) in [(w, even), (w.div_ceil(64) * 64, w.div_ceil(64) * 64), (w + 13, even + 6)] {
                let src = nv12(&px, w, h, ys, uvs);
                let got = raw_to_rgba(&src, &[ys, uvs], Pixfmt::NV12, w, h).unwrap();
                check(&got, &px, w, 4);
            }
        }
    }

    #[test]
    fn qrd_a_screenshot_of_rgb_keeps_its_colours() {
        for (w, h) in [(64, 48), (67, 51)] {
            let px = pattern(w, h);
            for stride in [w * 4, w * 4 + 52] {
                for (fmt, order) in [(Pixfmt::RGBA, [0, 1, 2]), (Pixfmt::BGRA, [2, 1, 0])] {
                    let mut src = vec![0xee; stride * h];
                    for (i, c) in px.iter().enumerate() {
                        let at = i / w * stride + i % w * 4;
                        for k in 0..3 {
                            src[at + k] = c[order[k]];
                        }
                        src[at + 3] = i as u8;
                    }
                    let got = raw_to_rgba(&src, &[stride], fmt, w, h).unwrap();
                    check(&got, &px, w, 0);
                    let unpadded = &src[..stride * (h - 1) + w * 4];
                    assert_eq!(raw_to_rgba(unpadded, &[stride], fmt, w, h).unwrap(), got);
                    let short = &unpadded[..unpadded.len() - 1];
                    assert!(raw_to_rgba(short, &[stride], fmt, w, h).is_err());
                    assert!(raw_to_rgba(&src[..w * 4 * (h - 1)], &[stride], fmt, w, h).is_err());
                }
            }
        }
    }

    #[test]
    fn qrd_a_screenshot_is_refused_rather_than_wrong() {
        let src = vec![0; 64 * 64 * 4];
        for fmt in [Pixfmt::RGB565LE, Pixfmt::I420, Pixfmt::I444] {
            assert!(raw_to_rgba(&src, &[256, 128, 128], fmt, 64, 64).is_err());
        }
        // A missing or impossible stride, no data, a chroma plane cut short.
        assert!(raw_to_rgba(&src, &[64], Pixfmt::NV12, 64, 64).is_err());
        assert!(raw_to_rgba(&src, &[63, 64], Pixfmt::NV12, 64, 64).is_err());
        assert!(raw_to_rgba(&src, &[65, 65], Pixfmt::NV12, 65, 64).is_err());
        assert!(raw_to_rgba(&src, &[255], Pixfmt::BGRA, 64, 64).is_err());
        assert!(raw_to_rgba(&src[..64 * 96 - 1], &[64, 64], Pixfmt::NV12, 64, 64).is_err());
        assert!(raw_to_rgba(&src[..64 * 96], &[64, 64], Pixfmt::NV12, 64, 64).is_ok());
        assert!(raw_to_rgba(&[], &[], Pixfmt::NV12, 64, 64).is_err());
        assert!(raw_to_rgba(&src, &[256], Pixfmt::BGRA, 0, 64).is_err());
        assert!(raw_to_rgba(&src, &[usize::MAX, 64], Pixfmt::NV12, 64, 64).is_err());
    }

    /// Printed with `--nocapture`, no limit: how long it takes says as much about the computer.
    #[test]
    fn qrd_a_screenshot_is_converted_quickly() {
        for (w, h) in [(1920, 1080), (3840, 2160)] {
            let src = nv12(&pattern(w, h), w, h, w, w);
            let t = std::time::Instant::now();
            let got = raw_to_rgba(&src, &[w, w], Pixfmt::NV12, w, h).unwrap();
            let took = t.elapsed();
            println!("NV12 {w}x{h} to RGBA: {took:?}");
            assert_eq!(got.len(), w * h * 4);
        }
    }
}
