//! What encoding the last picture of a still screen again is worth, for each encoder (doc 89d).
//!
//! Only those that were measured are listed; any other gets nothing extra.
//!
//! 画面静止后把最后一帧再编几次值不值得，由各编码器自己回答（文档 89d）。只列出量过的，其余一律不补。

/// How the extra pictures of a still screen come out of this encoder.
///
/// 这个编码器对静止画面补编时的表现。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StillCost {
    /// One of the pictures is large, about pixels / `per_byte` bytes, and ends the series.
    ///
    /// 其中一张很大，约为像素数 ÷ `per_byte` 字节，出现后本轮结束。
    OneLarge { per_byte: usize, may_be_first: bool },
    /// Many small steps, each one held until the last has arrived. A series ends at
    /// pixels / `series` bytes, or / `after_page` when a large picture went just before.
    ///
    /// 小步多次，前一张确认收到才发下一张。一轮到像素数 ÷ `series` 字节为止；刚发过大画面时到
    /// 像素数 ÷ `after_page` 为止。
    SmallSteps { series: usize, after_page: usize },
}

const FULL_HD: usize = 1920 * 1200;
#[cfg(any(feature = "hwcodec", test))]
const UHD: usize = 3840 * 2160;
/// 2560 * 1440 once `examples/still_bench.rs` shows 150 ms or less a picture there (doc 89d §9).
///
/// `examples/still_bench.rs` 量出 1440p 每张不超过 150 毫秒后，才改成 2560 * 1440（文档 89d §9）。
const VP9_I420_MAX: usize = FULL_HD;
const VP9_I444_MAX: usize = FULL_HD;

/// Measured on two NVIDIA cards, up to 4K. A page that comes right after a series is larger than
/// without it, the more so the longer the series was: hence the limits.
///
/// 在两块 NVIDIA 显卡上量过，最大到 4K。补完紧接着换页，新页会比不补时大；补得越多越大，所以要有上限。
#[cfg(any(feature = "hwcodec", test))]
fn nvenc(h265: bool, w: usize, h: usize) -> Option<StillCost> {
    let after_page = match (h265, w * h) {
        (true, 0..=FULL_HD) => 8,
        (true, 0..=UHD) | (false, 0..=FULL_HD) => 12,
        _ => return None,
    };
    Some(StillCost::SmallSteps {
        series: 16,
        after_page,
    })
}

/// An encoder of FFmpeg that takes pictures from memory. VAAPI could not do it at all: its bitrate
/// stays what it was at the start.
///
/// FFmpeg 的内存输入编码器。VAAPI 根本做不到：它的码率中途改不了。
#[cfg(any(feature = "hwcodec", test))]
pub(crate) fn of_ram(name: &str, h265: bool, w: usize, h: usize) -> Option<StillCost> {
    name.contains("nvenc").then(|| nvenc(h265, w, h)).flatten()
}

/// An encoder that takes textures.
///
/// 显存输入的编码器。
#[cfg(any(feature = "vram", test))]
pub(crate) fn of_vram(
    ffmpeg: bool,
    nvidia: bool,
    h265: bool,
    w: usize,
    h: usize,
) -> Option<StillCost> {
    (ffmpeg && nvidia).then(|| nvenc(h265, w, h)).flatten()
}

pub(crate) fn of_vp9(i444: bool, w: usize, h: usize) -> Option<StillCost> {
    let max = if i444 { VP9_I444_MAX } else { VP9_I420_MAX };
    (w * h <= max).then_some(StillCost::OneLarge {
        per_byte: 5,
        may_be_first: true,
    })
}

/// Some AMD encoders get stuck after a while: every packet is as short as the last one and the
/// picture stands still. The extra pictures of a still screen are not for this: NVENC gives many
/// short ones of the same length among them, and works.
///
/// 有些 AMD 编码器用一阵会卡住：每个包都一样短，画面不动。静止画面补的那些不能算进来：NVENC 补的时候
/// 本来就会连续给出很多同样长度的短包，并没有坏。
#[cfg(any(feature = "vram", test))]
#[derive(Default)]
pub(crate) struct SameLength {
    last: usize,
    times: usize,
}

#[cfg(any(feature = "vram", test))]
impl SameLength {
    const BAD_LEN: usize = 100;
    const MAX_TIMES: usize = 30;

    /// Whether the encoder is stuck, after a packet of `len` bytes; `extra`: of an extra picture.
    pub fn stuck(&mut self, len: usize, extra: bool) -> bool {
        if extra {
            return false;
        }
        if len < Self::BAD_LEN && len == self.last {
            self.times += 1;
            if self.times >= Self::MAX_TIMES {
                return true;
            }
        } else {
            self.times = 0;
        }
        self.last = len;
        false
    }

    pub fn times(&self) -> usize {
        self.times
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aom::AomEncoderConfig,
        codec::{Encoder, EncoderCfg},
        VpxEncoderConfig, VpxVideoCodecId,
    };

    fn steps(after_page: usize) -> Option<StillCost> {
        Some(StillCost::SmallSteps {
            series: 16,
            after_page,
        })
    }

    #[test]
    fn qrd_only_what_was_measured_gets_extra_pictures() {
        for (w, h) in [(1280, 720), (1920, 1080), (1200, 1920)] {
            assert_eq!(of_ram("hevc_nvenc", true, w, h), steps(8));
            assert_eq!(of_ram("h264_nvenc", false, w, h), steps(12));
            assert_eq!(of_vram(true, true, true, w, h), steps(8));
            assert_eq!(of_vram(true, true, false, w, h), steps(12));
        }
        for (w, h) in [(2560, 1440), (3840, 2160)] {
            assert_eq!(of_ram("hevc_nvenc", true, w, h), steps(12));
            assert_eq!(of_vram(true, true, true, w, h), steps(12));
            assert_eq!(of_ram("h264_nvenc", false, w, h), None);
            assert_eq!(of_vram(true, true, false, w, h), None);
        }
        assert_eq!(of_ram("hevc_nvenc", true, 5120, 2880), None);
        // Not FFmpeg, or not NVIDIA.
        for (ffmpeg, nvidia) in [(false, true), (true, false), (false, false)] {
            assert_eq!(of_vram(ffmpeg, nvidia, true, 1920, 1080), None);
        }
        for kind in ["qsv", "amf", "vaapi", "videotoolbox", "mediacodec", "mf"] {
            assert_eq!(of_ram(&format!("hevc_{kind}"), true, 1920, 1080), None);
            assert_eq!(of_ram(&format!("h264_{kind}"), false, 1920, 1080), None);
        }
        assert_eq!(of_ram("libx264", false, 1920, 1080), None);
    }

    #[test]
    fn qrd_software_encoders_say_what_they_gain() {
        let vpx = |codec, (width, height), i444| {
            let cfg = EncoderCfg::VPX(VpxEncoderConfig {
                width,
                height,
                quality: 0.5,
                codec,
                keyframe_interval: None,
            });
            Encoder::new(cfg, i444).unwrap().still_cost()
        };
        let large = Some(StillCost::OneLarge {
            per_byte: 5,
            may_be_first: true,
        });
        for i444 in [false, true] {
            assert_eq!(vpx(VpxVideoCodecId::VP9, (1920, 1080), i444), large);
            assert_eq!(vpx(VpxVideoCodecId::VP9, (3840, 2160), i444), None);
        }
        assert_eq!(vpx(VpxVideoCodecId::VP8, (1920, 1080), false), None);
        let av1 = EncoderCfg::AOM(AomEncoderConfig {
            width: 1920,
            height: 1080,
            quality: 0.5,
            keyframe_interval: None,
        });
        assert_eq!(Encoder::new(av1, false).unwrap().still_cost(), None);
    }

    #[test]
    fn qrd_extra_pictures_do_not_look_like_a_stuck_encoder() {
        // Measured with NVENC: short packets of the same length, dozens in a row.
        let mut s = SameLength::default();
        assert!(!(0..200).any(|_| s.stuck(47, true)));
        assert_eq!(s.times(), 0);
        // Real pictures: the 31st in a row, whatever extra ones are between them.
        for n in 0..=30 {
            assert_eq!(s.stuck(47, false), n == 30, "{n}");
            assert!(!s.stuck(47, true) && !s.stuck(3000, true));
        }
        // Other lengths, and long pictures of one length, are fine.
        let mut s = SameLength::default();
        assert!(!(0..200).any(|n| s.stuck(40 + n % 2, false)));
        assert!(!(0..200).any(|_| s.stuck(100, false)));
    }
}
