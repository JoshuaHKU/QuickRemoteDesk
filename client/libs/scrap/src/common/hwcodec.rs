use crate::{
    codec::{base_bitrate, codec_thread_num, enable_hwcodec_option, EncoderApi, EncoderCfg},
    convert::*,
    qrd_hwcodec_check::CheckScope,
    still::{self, StillCost},
    CodecFormat, EncodeInput, ImageFormat, ImageRgb, Pixfmt, HW_STRIDE_ALIGN,
};
use hbb_common::{
    anyhow::{anyhow, bail, Context},
    bytes::Bytes,
    log,
    message_proto::{EncodedVideoFrame, EncodedVideoFrames, VideoFrame},
    serde_derive::{Deserialize, Serialize},
    serde_json, ResultType,
};
use hwcodec::{
    common::{
        DataFormat, HwcodecErrno,
        Quality::{self, *},
        RateControl::{self, *},
    },
    ffmpeg::AVPixelFormat,
    ffmpeg_ram::{
        decode::{DecodeContext, DecodeFrame, Decoder},
        encode::{EncodeContext, EncodeFrame, Encoder},
        ffmpeg_linesize_offset_length, CodecInfo,
    },
};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::qrd_hwcodec_check::{self, CheckEnd, CheckRuns, CHECK_ARG, CHECK_LIMIT};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};

/// How many results this process was given. A run counts as delivered when this changed while
/// it ran, whoever sent it.
///
/// 本进程收到过几个结果。一次检测期间它变了，就算这次交付了结果。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
static RESULTS: AtomicUsize = AtomicUsize::new(0);

const DEFAULT_PIXFMT: AVPixelFormat = AVPixelFormat::AV_PIX_FMT_NV12;
pub const DEFAULT_FPS: i32 = 30;
const DEFAULT_GOP: i32 = i32::MAX;
const DEFAULT_HW_QUALITY: Quality = Quality_Default;
pub const ERR_HEVC_POC: i32 = HwcodecErrno::HWCODEC_ERR_HEVC_COULD_NOT_FIND_POC as i32;

crate::generate_call_macro!(call_yuv, false);

#[cfg(not(target_os = "android"))]
lazy_static::lazy_static! {
    static ref CONFIG: std::sync::Arc<std::sync::Mutex<Option<HwCodecConfig>>> = Default::default();
    static ref CONFIG_SET_BY_IPC: std::sync::Arc<std::sync::Mutex<bool>> = Default::default();
}

#[derive(Debug, Clone)]
pub struct HwRamEncoderConfig {
    pub name: String,
    pub mc_name: Option<String>,
    pub width: usize,
    pub height: usize,
    pub quality: f32,
    pub keyframe_interval: Option<usize>,
}

pub struct HwRamEncoder {
    encoder: Encoder,
    pub format: DataFormat,
    pub pixfmt: AVPixelFormat,
    bitrate: u32, //kbs
    config: HwRamEncoderConfig,
}

impl EncoderApi for HwRamEncoder {
    fn new(cfg: EncoderCfg, _i444: bool) -> ResultType<Self>
    where
        Self: Sized,
    {
        match cfg {
            EncoderCfg::HWRAM(config) => {
                let rc = Self::rate_control(&config);
                let mut bitrate =
                    Self::bitrate(&config.name, config.width, config.height, config.quality);
                bitrate = Self::check_bitrate_range(&config, bitrate);
                let gop = config.keyframe_interval.unwrap_or(DEFAULT_GOP as _) as i32;
                let ctx = EncodeContext {
                    name: config.name.clone(),
                    mc_name: config.mc_name.clone(),
                    width: config.width as _,
                    height: config.height as _,
                    pixfmt: DEFAULT_PIXFMT,
                    align: HW_STRIDE_ALIGN as _,
                    kbs: bitrate as i32,
                    fps: DEFAULT_FPS,
                    gop,
                    quality: DEFAULT_HW_QUALITY,
                    rc,
                    q: -1,
                    thread_count: codec_thread_num(16) as _, // ffmpeg's thread_count is used for cpu
                };
                let format = match Encoder::format_from_name(config.name.clone()) {
                    Ok(format) => format,
                    Err(_) => {
                        return Err(anyhow!(format!(
                            "failed to get format from name:{}",
                            config.name
                        )))
                    }
                };
                match Encoder::new(ctx.clone()) {
                    Ok(encoder) => Ok(HwRamEncoder {
                        encoder,
                        format,
                        pixfmt: ctx.pixfmt,
                        bitrate,
                        config,
                    }),
                    Err(_) => Err(anyhow!(format!("Failed to create encoder"))),
                }
            }
            _ => Err(anyhow!("encoder type mismatch")),
        }
    }

    fn encode_to_message(&mut self, input: EncodeInput, ms: i64) -> ResultType<VideoFrame> {
        let mut vf = VideoFrame::new();
        let mut frames = Vec::new();
        for frame in self
            .encode(input.yuv()?, ms)
            .with_context(|| "Failed to encode")?
        {
            frames.push(EncodedVideoFrame {
                data: Bytes::from(frame.data),
                pts: frame.pts,
                key: frame.key == 1,
                ..Default::default()
            });
        }
        if frames.len() > 0 {
            let frames = EncodedVideoFrames {
                frames: frames.into(),
                ..Default::default()
            };
            match self.format {
                DataFormat::H264 => vf.set_h264s(frames),
                DataFormat::H265 => vf.set_h265s(frames),
                _ => bail!("unsupported format: {:?}", self.format),
            }
            Ok(vf)
        } else {
            Err(anyhow!("no valid frame"))
        }
    }

    fn yuvfmt(&self) -> crate::EncodeYuvFormat {
        let pixfmt = if self.pixfmt == AVPixelFormat::AV_PIX_FMT_NV12 {
            Pixfmt::NV12
        } else {
            Pixfmt::I420
        };
        let stride = self
            .encoder
            .linesize
            .clone()
            .drain(..)
            .map(|i| i as usize)
            .collect();
        crate::EncodeYuvFormat {
            pixfmt,
            w: self.encoder.ctx.width as _,
            h: self.encoder.ctx.height as _,
            stride,
            u: self.encoder.offset[0] as _,
            v: if pixfmt == Pixfmt::NV12 {
                0
            } else {
                self.encoder.offset[1] as _
            },
        }
    }

    #[cfg(feature = "vram")]
    fn input_texture(&self) -> bool {
        false
    }

    fn set_quality(&mut self, ratio: f32) -> ResultType<()> {
        let mut bitrate = Self::bitrate(
            &self.config.name,
            self.config.width,
            self.config.height,
            ratio,
        );
        if bitrate > 0 {
            bitrate = Self::check_bitrate_range(&self.config, bitrate);
            self.encoder.set_bitrate(bitrate as _).ok();
            self.bitrate = bitrate;
        }
        self.config.quality = ratio;
        Ok(())
    }

    fn bitrate(&self) -> u32 {
        self.bitrate
    }

    fn support_changing_quality(&self) -> bool {
        ["vaapi"].iter().all(|&x| !self.config.name.contains(x))
    }

    fn latency_free(&self) -> bool {
        ["mediacodec", "videotoolbox"]
            .iter()
            .all(|&x| !self.config.name.contains(x))
    }

    fn is_hardware(&self) -> bool {
        true
    }

    fn disable(&self) {
        HwCodecConfig::clear(false, true);
    }

    fn still_cost(&self) -> Option<StillCost> {
        let (w, h) = (self.config.width, self.config.height);
        still::of_ram(&self.config.name, self.format == DataFormat::H265, w, h)
    }
}

impl HwRamEncoder {
    pub fn try_get(format: CodecFormat) -> Option<CodecInfo> {
        let mut info = None;
        let best = CodecInfo::prioritized(HwCodecConfig::get().ram_encode);
        match format {
            CodecFormat::H264 => {
                if let Some(v) = best.h264 {
                    info = Some(v);
                }
            }
            CodecFormat::H265 => {
                if let Some(v) = best.h265 {
                    info = Some(v);
                }
            }
            _ => {}
        }
        info
    }

    pub fn encode(&mut self, yuv: &[u8], ms: i64) -> ResultType<Vec<EncodeFrame>> {
        match self.encoder.encode(yuv, ms) {
            Ok(v) => {
                let mut data = Vec::<EncodeFrame>::new();
                data.append(v);
                Ok(data)
            }
            Err(_) => Ok(Vec::<EncodeFrame>::new()),
        }
    }

    fn rate_control(_config: &HwRamEncoderConfig) -> RateControl {
        #[cfg(target_os = "android")]
        if _config.name.contains("mediacodec") {
            return RC_VBR;
        }
        RC_CBR
    }

    pub fn bitrate(name: &str, width: usize, height: usize, ratio: f32) -> u32 {
        Self::calc_bitrate(width, height, ratio, name.contains("h264"))
    }

    pub fn calc_bitrate(width: usize, height: usize, ratio: f32, h264: bool) -> u32 {
        let base = base_bitrate(width as _, height as _) as f32 * ratio;
        let threshold = 2000.0;
        let decay_rate = 0.001; // 1000 * 0.001 = 1
        let factor: f32 = if cfg!(target_os = "android") {
            // https://stackoverflow.com/questions/26110337/what-are-valid-bit-rates-to-set-for-mediacodec?rq=3
            if base > threshold {
                1.0 + 4.0 / (1.0 + (base - threshold) * decay_rate)
            } else {
                5.0
            }
        } else if h264 {
            if base > threshold {
                1.0 + 1.0 / (1.0 + (base - threshold) * decay_rate)
            } else {
                2.0
            }
        } else {
            if base > threshold {
                1.0 + 0.5 / (1.0 + (base - threshold) * decay_rate)
            } else {
                1.5
            }
        };
        (base * factor) as u32
    }

    pub fn check_bitrate_range(_config: &HwRamEncoderConfig, bitrate: u32) -> u32 {
        #[cfg(target_os = "android")]
        if _config.name.contains("mediacodec") {
            let info = crate::android::ffi::get_codec_info();
            if let Some(info) = info {
                if let Some(codec) = info
                    .codecs
                    .iter()
                    .find(|c| Some(c.name.clone()) == _config.mc_name && c.is_encoder)
                {
                    if codec.max_bitrate > codec.min_bitrate {
                        if bitrate > codec.max_bitrate {
                            return codec.max_bitrate;
                        }
                        if bitrate < codec.min_bitrate {
                            return codec.min_bitrate;
                        }
                    }
                }
            }
        }
        bitrate
    }
}

pub struct HwRamDecoder {
    decoder: Decoder,
    pub info: CodecInfo,
}

impl HwRamDecoder {
    pub fn try_get(format: CodecFormat) -> Option<CodecInfo> {
        let mut info = None;
        let soft = CodecInfo::soft();
        match format {
            CodecFormat::H264 => {
                if let Some(v) = soft.h264 {
                    info = Some(v);
                }
            }
            CodecFormat::H265 => {
                if let Some(v) = soft.h265 {
                    info = Some(v);
                }
            }
            _ => {}
        }
        if enable_hwcodec_option() {
            let best = CodecInfo::prioritized(HwCodecConfig::get().ram_decode);
            match format {
                CodecFormat::H264 => {
                    if let Some(v) = best.h264 {
                        info = Some(v);
                    }
                }
                CodecFormat::H265 => {
                    if let Some(v) = best.h265 {
                        info = Some(v);
                    }
                }
                _ => {}
            }
        }
        info
    }

    pub fn new(format: CodecFormat) -> ResultType<Self> {
        let info = HwRamDecoder::try_get(format);
        log::info!("try create {info:?} ram decoder");
        let Some(info) = info else {
            bail!("unsupported format: {:?}", format);
        };
        let ctx = DecodeContext {
            name: info.name.clone(),
            device_type: info.hwdevice.clone(),
            thread_count: codec_thread_num(16) as _,
        };
        match Decoder::new(ctx) {
            Ok(decoder) => Ok(HwRamDecoder { decoder, info }),
            Err(_) => {
                HwCodecConfig::clear(false, false);
                Err(anyhow!(format!("Failed to create decoder")))
            }
        }
    }
    pub fn decode<'a>(&'a mut self, data: &[u8]) -> ResultType<Vec<HwRamDecoderImage<'a>>> {
        match self.decoder.decode(data) {
            Ok(v) => Ok(v.iter().map(|f| HwRamDecoderImage { frame: f }).collect()),
            Err(e) => Err(anyhow!(e)),
        }
    }
}

pub struct HwRamDecoderImage<'a> {
    frame: &'a DecodeFrame,
}

impl HwRamDecoderImage<'_> {
    // rgb [in/out] fmt and stride must be set in ImageRgb
    pub fn to_fmt(&self, rgb: &mut ImageRgb, i420: &mut Vec<u8>) -> ResultType<()> {
        let frame = self.frame;
        let width = frame.width;
        let height = frame.height;
        rgb.w = width as _;
        rgb.h = height as _;
        let dst_align = rgb.align();
        let bytes_per_row = (rgb.w * 4 + dst_align - 1) & !(dst_align - 1);
        rgb.raw.resize(rgb.h * bytes_per_row, 0);
        match frame.pixfmt {
            AVPixelFormat::AV_PIX_FMT_NV12 => {
                // I420ToARGB is much faster than NV12ToARGB in tests on Windows
                if cfg!(windows) {
                    let Ok((linesize_i420, offset_i420, len_i420)) = ffmpeg_linesize_offset_length(
                        AVPixelFormat::AV_PIX_FMT_YUV420P,
                        width as _,
                        height as _,
                        HW_STRIDE_ALIGN,
                    ) else {
                        bail!("failed to get i420 linesize, offset, length");
                    };
                    i420.resize(len_i420 as _, 0);
                    let i420_offset_y = unsafe { i420.as_ptr().add(0) as _ };
                    let i420_offset_u = unsafe { i420.as_ptr().add(offset_i420[0] as _) as _ };
                    let i420_offset_v = unsafe { i420.as_ptr().add(offset_i420[1] as _) as _ };
                    call_yuv!(NV12ToI420(
                        frame.data[0].as_ptr(),
                        frame.linesize[0],
                        frame.data[1].as_ptr(),
                        frame.linesize[1],
                        i420_offset_y,
                        linesize_i420[0],
                        i420_offset_u,
                        linesize_i420[1],
                        i420_offset_v,
                        linesize_i420[2],
                        width,
                        height,
                    ));
                    let f = match rgb.fmt() {
                        ImageFormat::ARGB => I420ToARGB,
                        ImageFormat::ABGR => I420ToABGR,
                        _ => bail!("unsupported format: {:?} -> {:?}", frame.pixfmt, rgb.fmt()),
                    };
                    call_yuv!(f(
                        i420_offset_y,
                        linesize_i420[0],
                        i420_offset_u,
                        linesize_i420[1],
                        i420_offset_v,
                        linesize_i420[2],
                        rgb.raw.as_mut_ptr(),
                        bytes_per_row as _,
                        width,
                        height,
                    ));
                } else {
                    let f = match rgb.fmt() {
                        ImageFormat::ARGB => NV12ToARGB,
                        ImageFormat::ABGR => NV12ToABGR,
                        _ => bail!("unsupported format: {:?} -> {:?}", frame.pixfmt, rgb.fmt()),
                    };
                    call_yuv!(f(
                        frame.data[0].as_ptr(),
                        frame.linesize[0],
                        frame.data[1].as_ptr(),
                        frame.linesize[1],
                        rgb.raw.as_mut_ptr(),
                        bytes_per_row as _,
                        width,
                        height,
                    ));
                }
            }
            AVPixelFormat::AV_PIX_FMT_YUV420P => {
                let f = match rgb.fmt() {
                    ImageFormat::ARGB => I420ToARGB,
                    ImageFormat::ABGR => I420ToABGR,
                    _ => bail!("unsupported format: {:?} -> {:?}", frame.pixfmt, rgb.fmt()),
                };
                call_yuv!(f(
                    frame.data[0].as_ptr(),
                    frame.linesize[0],
                    frame.data[1].as_ptr(),
                    frame.linesize[1],
                    frame.data[2].as_ptr(),
                    frame.linesize[2],
                    rgb.raw.as_mut_ptr(),
                    bytes_per_row as _,
                    width,
                    height,
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "android")]
fn get_mime_type(codec: DataFormat) -> &'static str {
    match codec {
        DataFormat::VP8 => "video/x-vnd.on2.vp8",
        DataFormat::VP9 => "video/x-vnd.on2.vp9",
        DataFormat::AV1 => "video/av01",
        DataFormat::H264 => "video/avc",
        DataFormat::H265 => "video/hevc",
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct HwCodecConfig {
    #[serde(default)]
    pub signature: u64,
    #[serde(default)]
    pub ram_encode: Vec<CodecInfo>,
    #[serde(default)]
    pub ram_decode: Vec<CodecInfo>,
    #[cfg(feature = "vram")]
    #[serde(default)]
    pub vram_encode: Vec<hwcodec::vram::FeatureContext>,
    #[cfg(feature = "vram")]
    #[serde(default)]
    pub vram_decode: Vec<hwcodec::vram::DecodeContext>,
}

// HwCodecConfig2 is used to store the config in json format,
// confy can't serde HwCodecConfig successfully if the non-first struct Vec is empty due to old toml version.
// struct T { a: Vec<A>, b: Vec<String>} will fail if b is empty, but struct T { a: Vec<String>, b: Vec<String>} is ok.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
struct HwCodecConfig2 {
    #[serde(default)]
    pub config: String,
}

// ipc server process start check process once, other process get from ipc server once
// install: --server start check process, check process send to --server,  ui get from --server
// portable: ui start check process, check process send to ui
// sciter and unilink: get from ipc server
impl HwCodecConfig {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn set(config: String) {
        let config = serde_json::from_str(&config).unwrap_or_default();
        log::info!("set hwcodec config");
        log::debug!("{config:?}");
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        hbb_common::config::common_store(
            &HwCodecConfig2 {
                config: serde_json::to_string_pretty(&config).unwrap_or_default(),
            },
            "_hwcodec",
        );
        *CONFIG.lock().unwrap() = Some(config);
        *CONFIG_SET_BY_IPC.lock().unwrap() = true;
        RESULTS.fetch_add(1, Ordering::SeqCst);
    }

    pub fn get() -> HwCodecConfig {
        #[cfg(target_os = "android")]
        {
            let info = crate::android::ffi::get_codec_info();
            log::info!("all codec info: {info:?}");
            struct T {
                name_prefix: &'static str,
                data_format: DataFormat,
            }
            let ts = vec![
                T {
                    name_prefix: "h264",
                    data_format: DataFormat::H264,
                },
                T {
                    name_prefix: "hevc",
                    data_format: DataFormat::H265,
                },
            ];
            let mut e = vec![];
            if let Some(info) = info {
                ts.iter().for_each(|t| {
                    let codecs: Vec<_> = info
                        .codecs
                        .iter()
                        .filter(|c| {
                            c.is_encoder
                                && c.mime_type.as_str() == get_mime_type(t.data_format)
                                && c.nv12
                                && c.hw == Some(true) //only use hardware codec
                        })
                        .collect();
                    let screen_wh = std::cmp::max(info.w, info.h);
                    let mut best = None;
                    if let Some(codec) = codecs
                        .iter()
                        .find(|c| c.max_width >= screen_wh && c.max_height >= screen_wh)
                    {
                        best = Some(codec.name.clone());
                    } else {
                        // find the max resolution
                        let mut max_area = 0;
                        for codec in codecs.iter() {
                            if codec.max_width * codec.max_height > max_area {
                                best = Some(codec.name.clone());
                                max_area = codec.max_width * codec.max_height;
                            }
                        }
                    }
                    if let Some(best) = best {
                        e.push(CodecInfo {
                            name: format!("{}_mediacodec", t.name_prefix),
                            mc_name: Some(best),
                            format: t.data_format,
                            hwdevice: hwcodec::ffmpeg::AVHWDeviceType::AV_HWDEVICE_TYPE_NONE,
                            priority: 0,
                        });
                    }
                });
            }
            log::debug!("e: {e:?}");
            HwCodecConfig {
                ram_encode: e,
                ..Default::default()
            }
        }
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            let config = CONFIG.lock().unwrap().clone();
            match config {
                Some(c) => c,
                None => {
                    log::info!("try load cached hwcodec config");
                    let c = hbb_common::config::common_load::<HwCodecConfig2>("_hwcodec");
                    let c: HwCodecConfig = serde_json::from_str(&c.config).unwrap_or_default();
                    let new_signature = gpu_signature();
                    // QRDesk (doc 36 §6.5): Linux had no cache (hwcodec's signature is 0 there).
                    if c.signature == new_signature && c.signature != 0 {
                        log::debug!("load cached hwcodec config: {c:?}");
                        *CONFIG.lock().unwrap() = Some(c.clone());
                        c
                    } else {
                        log::info!(
                            "gpu signature changed, {} -> {}",
                            c.signature,
                            new_signature
                        );
                        HwCodecConfig::default()
                    }
                }
            }
        }
        #[cfg(target_os = "ios")]
        {
            HwCodecConfig::default()
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn get_set_value() -> Option<HwCodecConfig> {
        let set = CONFIG_SET_BY_IPC.lock().unwrap().clone();
        if set {
            CONFIG.lock().unwrap().clone()
        } else {
            None
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn already_set() -> bool {
        CONFIG_SET_BY_IPC.lock().unwrap().clone()
    }

    pub fn clear(vram: bool, encode: bool) {
        log::info!("clear hwcodec config, vram: {vram}, encode: {encode}");
        #[cfg(target_os = "android")]
        crate::android::ffi::clear_codec_info();
        #[cfg(not(target_os = "android"))]
        {
            let mut c = CONFIG.lock().unwrap();
            if let Some(c) = c.as_mut() {
                if vram {
                    #[cfg(feature = "vram")]
                    if encode {
                        c.vram_encode = vec![];
                    } else {
                        c.vram_decode = vec![];
                    }
                } else {
                    if encode {
                        c.ram_encode = vec![];
                    } else {
                        c.ram_decode = vec![];
                    }
                }
            }
        }
        crate::codec::Encoder::update(crate::codec::EncodingUpdate::Check);
    }
}

/// One part of the check, with a line in the log before and after it: when a driver crashes or hangs, the
/// last line shows where. The single items (which codec, which driver) are logged by hwcodec itself, at
/// the debug level, which `init_log` turns on for the check process.
///
/// 检测的一个阶段，前后各写一行日志：驱动崩溃或卡住时，最后一行就是出事的地方。每一项（哪种编解码、哪个驱动）
/// 由 hwcodec 自己按 debug 级别写，`init_log` 只在检测进程里打开这一级别。
fn check_part<T>(name: &str, f: impl FnOnce() -> T) -> T {
    log::info!("hwcodec check: {name} ...");
    let start = std::time::Instant::now();
    let r = f();
    log::info!("hwcodec check: {name} done in {:?}", start.elapsed());
    r
}

pub fn check_available_hwcodec() -> String {
    check_available_hwcodec_in(CheckScope::Full)
}

/// What `scope` leaves out is empty in the result, as if the computer did not have it.
/// 不在 `scope` 里的部分，结果里为空，等于这台电脑没有。
pub fn check_available_hwcodec_in(scope: CheckScope) -> String {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    hwcodec::common::setup_parent_death_signal();
    log::info!("hwcodec check: {scope:?}");
    #[cfg(windows)]
    check_part("graphics cards", || {
        for a in crate::dxgi::adapters() {
            log::info!("hwcodec check: {a}");
        }
    });
    let ctx = EncodeContext {
        name: String::from(""),
        mc_name: None,
        width: 1280,
        height: 720,
        pixfmt: DEFAULT_PIXFMT,
        align: HW_STRIDE_ALIGN as _,
        kbs: 1000,
        fps: DEFAULT_FPS,
        gop: DEFAULT_GOP,
        quality: DEFAULT_HW_QUALITY,
        rc: RC_CBR,
        q: -1,
        thread_count: 4,
    };
    #[cfg(feature = "vram")]
    let vram_encode = if scope.texture_encoders() {
        check_part("texture encoders", crate::vram::check_encoders)
    } else {
        vec![]
    };
    #[cfg(feature = "vram")]
    let vram_decode = if scope.texture_decoders() {
        check_part("texture decoders", crate::vram::check_decoders)
    } else {
        vec![]
    };
    let ram_encode = if scope.ram_encoders() {
        // hwcodec leaves out every encoder whose card and format have no texture encoder in this list
        // (all but hevc_amf). If the texture encoders were not checked, the list says nothing: the
        // empty text makes hwcodec try all, an empty list would leave only hevc_amf.
        // hwcodec 会跳过在这个列表里没有对应纹理编码器（同一厂商、同一格式）的编码器，只有 hevc_amf 例外。没有测
        // 纹理编码器时，列表说明不了什么：给空文本，hwcodec 就全部都试；给空列表，就只剩 hevc_amf。
        #[cfg(feature = "vram")]
        let vram_string = if scope.texture_encoders() {
            crate::vram::available_string(&vram_encode, &vram_decode)
        } else {
            "".to_owned()
        };
        #[cfg(not(feature = "vram"))]
        let vram_string = "".to_owned();
        check_part("encoders", || {
            #[allow(unused_mut)]
            let mut ram_encode = Encoder::available_encoders(ctx.clone(), Some(vram_string));
            // QRDesk (doc 36 §6.3): hwcodec leaves hevc_vaapi out; try it on Intel/AMD.
            #[cfg(target_os = "linux")]
            if !ram_encode.iter().any(|c| c.format == DataFormat::H265) {
                if let Some(c) = qrd_linux::probe_hevc_vaapi(&ctx) {
                    ram_encode.push(c);
                }
            }
            ram_encode
        })
    } else {
        vec![]
    };
    let c = HwCodecConfig {
        ram_encode,
        ram_decode: check_part("decoders", Decoder::available_decoders),
        #[cfg(feature = "vram")]
        vram_encode,
        #[cfg(feature = "vram")]
        vram_decode,
        signature: gpu_signature(),
    };
    log::debug!("{c:?}");
    serde_json::to_string(&c).unwrap_or_default()
}

/// Starts the check unless it is running, there is a result, or it was tried often enough. Returns at
/// once; the result comes by IPC (`HwCodecConfig::set`).
///
/// 开始检测；正在检测、已有结果或试够次数时不做。立即返回，结果经 IPC 送来（`HwCodecConfig::set`）。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn start_check_process() {
    if !enable_hwcodec_option() || HwCodecConfig::already_set() {
        return;
    }
    static RUNS: Mutex<CheckRuns> = Mutex::new(CheckRuns::new());
    std::thread::spawn(|| {
        qrd_hwcodec_check::check(
            &RUNS,
            run_check,
            std::thread::sleep,
            enable_hwcodec_option,
            || RESULTS.load(Ordering::SeqCst),
        );
    });
}

/// One run in a process of its own, so that a driver that crashes or hangs takes only that one
/// with it.
///
/// 在单独的进程里跑一次检测：驱动崩溃或卡住，只连累那个进程。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn run_check(scope: CheckScope) -> CheckEnd {
    let results = RESULTS.load(Ordering::SeqCst);
    let child = std::env::current_exe().and_then(|exe| {
        std::process::Command::new(exe)
            .arg(CHECK_ARG)
            .args(scope.arg())
            .spawn()
    });
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            log::error!("hwcodec check ({scope:?}): cannot start the process: {e}");
            return CheckEnd::NotStarted;
        }
    };
    #[cfg(windows)]
    hwcodec::common::child_exit_when_parent_exit(child.id());
    qrd_hwcodec_check::watch(&mut child, scope, CHECK_LIMIT, || {
        RESULTS.load(Ordering::SeqCst) != results
    })
}

/// The signature the cached probe result is checked against.
// Compiled wherever its caller (check_available_hwcodec) is, Android included.
fn gpu_signature() -> u64 {
    #[cfg(target_os = "linux")]
    {
        qrd_linux::gpu_signature()
    }
    #[cfg(not(target_os = "linux"))]
    {
        hwcodec::common::get_gpu_signature()
    }
}

/// QRDesk (doc 36 §6.3, §6.5): Linux pieces hwcodec does not have.
#[cfg(target_os = "linux")]
pub(crate) mod qrd_linux {
    use super::*;
    use std::hash::{Hash, Hasher};

    /// Local option: `Y` tries hevc_vaapi on any VA-API GPU, `N` never, empty: by driver list.
    pub const OPTION_HEVC_VAAPI: &str = "qrd-linux-hevc-vaapi";
    /// Kernel drivers whose VA-API HEVC encoders (iHD, radeonsi) are known good.
    const VAAPI_HEVC_DRIVERS: [&str; 3] = ["i915", "xe", "amdgpu"];
    const NVENC_LIBS: [&str; 2] = [
        "/usr/lib/x86_64-linux-gnu/libnvidia-encode.so.1",
        "/usr/lib64/libnvidia-encode.so.1",
    ];

    /// Kernel driver of each render node, e.g. `["nvidia"]`.
    pub fn render_drivers() -> Vec<String> {
        let mut v = vec![];
        if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
            let mut names: Vec<_> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("renderD"))
                .collect();
            names.sort();
            for n in names {
                if let Ok(t) = std::fs::read_link(format!("/sys/class/drm/{n}/device/driver")) {
                    if let Some(d) = t.file_name() {
                        v.push(d.to_string_lossy().to_string());
                    }
                }
            }
        }
        v
    }

    pub fn vaapi_allowed(option: &str, drivers: &[String]) -> bool {
        match option.trim() {
            "Y" => true,
            "N" => false,
            _ => drivers
                .iter()
                .any(|d| VAAPI_HEVC_DRIVERS.contains(&d.as_str())),
        }
    }

    /// Changes when a GPU, its driver or the NVENC library changes, or when the
    /// hevc_vaapi option does: then the probe runs again instead of using the cache.
    ///
    /// 显卡、驱动、NVENC 库或 hevc_vaapi 选项变化时它也变，编码器会重新探测，不再用缓存的结果。
    pub fn gpu_signature() -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
            let mut cards: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .map(|n| {
                            let n = n.to_string_lossy();
                            n.starts_with("card") && !n.contains('-')
                        })
                        .unwrap_or(false)
                })
                .collect();
            cards.sort();
            for c in cards {
                for f in ["vendor", "device"] {
                    std::fs::read_to_string(c.join("device").join(f))
                        .unwrap_or_default()
                        .hash(&mut h);
                }
            }
        }
        render_drivers().hash(&mut h);
        std::fs::read_to_string("/proc/driver/nvidia/version")
            .unwrap_or_default()
            .hash(&mut h);
        for lib in NVENC_LIBS {
            if let Ok(m) = std::fs::metadata(lib) {
                m.len().hash(&mut h);
                m.modified().ok().hash(&mut h);
            }
        }
        hbb_common::config::Config::get_option(OPTION_HEVC_VAAPI).hash(&mut h);
        // 0 means "no signature" to the cache check.
        h.finish().max(1)
    }

    /// The same test hwcodec runs on its own list: one frame, a key frame, in time.
    pub fn probe_hevc_vaapi(ctx: &EncodeContext) -> Option<CodecInfo> {
        let option = hbb_common::config::Config::get_option(OPTION_HEVC_VAAPI);
        let drivers = render_drivers();
        if !vaapi_allowed(&option, &drivers) {
            log::info!("hevc_vaapi not tried (drivers {drivers:?}, option {option:?})");
            return None;
        }
        let c = EncodeContext {
            name: "hevc_vaapi".to_owned(),
            mc_name: None,
            ..ctx.clone()
        };
        let (_, _, len) =
            ffmpeg_linesize_offset_length(c.pixfmt, c.width as _, c.height as _, c.align as _)
                .ok()?;
        let yuv = vec![0u8; len as usize];
        let mut e = Encoder::new(c).ok()?;
        let start = std::time::Instant::now();
        let ok = match e.encode(&yuv, 0) {
            Ok(frames) => {
                frames.len() == 1 && frames[0].key == 1 && start.elapsed().as_millis() < 1000
            }
            Err(_) => false,
        };
        log::info!(
            "hevc_vaapi probe (drivers {drivers:?}): {}",
            if ok { "ok" } else { "failed" }
        );
        ok.then(|| CodecInfo {
            name: "hevc_vaapi".to_owned(),
            format: DataFormat::H265,
            priority: hwcodec::ffmpeg_ram::Priority::Good as _,
            ..Default::default()
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn vaapi_driver_list() {
            let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
            assert!(!vaapi_allowed("", &s(&["nvidia"])));
            assert!(vaapi_allowed("", &s(&["nvidia", "amdgpu"])));
            assert!(vaapi_allowed("", &s(&["i915"])));
            assert!(vaapi_allowed("Y", &s(&["nouveau"])));
            assert!(!vaapi_allowed("N", &s(&["i915"])));
            assert!(!vaapi_allowed("", &[]));
        }

        #[test]
        fn signature_is_stable_and_nonzero() {
            let a = gpu_signature();
            assert_ne!(a, 0);
            assert_eq!(a, gpu_signature());
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod qrd_nvenc_tests {
    use super::*;
    use crate::{
        codec::Encoder,
        common::still_page::{text, Test, BEYOND, QUALITY},
    };

    /// Doc 89d H1, by hand before each release: `cargo test -p scrap --lib --features hwcodec --
    /// --ignored --nocapture qrd_real_nvenc_ram`. It fails without NVENC.
    #[test]
    #[ignore = "needs an NVIDIA card"]
    fn qrd_real_nvenc_ram_makes_a_still_picture_clearer() {
        let (w, h) = (1920, 1080);
        let page = text(w, h + BEYOND, 20);
        for (name, tops) in [
            ("scrolled", (0..75).map(|n| n * 20).collect()),
            ("still from the beginning", vec![300]),
        ] {
            let config = HwRamEncoderConfig {
                name: "hevc_nvenc".to_owned(),
                mc_name: None,
                width: w,
                height: h,
                quality: QUALITY,
                keyframe_interval: None,
            };
            let mut enc = Encoder::new(EncoderCfg::HWRAM(config), false).expect("no NVENC here");
            let fmt = enc.yuvfmt();
            let mut yuv = vec![128u8; fmt.u + fmt.stride[1] * h];
            let mut ms = 0;
            let test = Test {
                name,
                page: &page,
                size: (w, h),
                cost: enc.still_cost().unwrap(),
                tops,
            };
            test.run(&mut |top| {
                let Some(top) = top else {
                    ms += 100;
                    enc.set_quality(QUALITY * 2.0).unwrap();
                    let vf = enc.encode_extra(EncodeInput::YUV(&yuv), ms).unwrap();
                    enc.set_quality(QUALITY).unwrap();
                    return vf;
                };
                ms += 33;
                for l in 0..h {
                    yuv[l * fmt.stride[0]..][..w].copy_from_slice(&page[(top + l) * w..][..w]);
                }
                enc.encode_to_message(EncodeInput::YUV(&yuv), ms).unwrap()
            })
            .check();
        }
    }
}
