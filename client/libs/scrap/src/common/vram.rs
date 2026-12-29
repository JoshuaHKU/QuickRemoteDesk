use std::{
    collections::{HashMap, HashSet},
    ffi::c_void,
    sync::{Arc, Mutex},
};

use crate::{
    codec::{enable_vram_option, EncoderApi, EncoderCfg},
    common::qrd_fit_encoder,
    dxgi::qrd_scaler::{Scaler, Scaling},
    hwcodec::HwCodecConfig,
    still::{self, SameLength, StillCost},
    AdapterDevice, CodecFormat, EncodeInput, EncodeYuvFormat, Pixfmt,
};
use hbb_common::{
    anyhow::{anyhow, bail, Context},
    bytes::Bytes,
    log,
    message_proto::{EncodedVideoFrame, EncodedVideoFrames, VideoFrame},
    ResultType,
};
use hwcodec::{
    common::{DataFormat, Driver, MAX_GOP},
    vram::{
        decode::{self, DecodeFrame, Decoder},
        encode::{self, EncodeFrame, Encoder},
        Available, DecodeContext, DynamicContext, EncodeContext, FeatureContext,
    },
};

// https://www.reddit.com/r/buildapc/comments/d2m4ny/two_graphics_cards_two_monitors/
// https://www.reddit.com/r/techsupport/comments/t2v9u6/dual_monitor_setup_with_dual_gpu/
// https://cybersided.com/two-monitors-two-gpus/
// https://learn.microsoft.com/en-us/windows/win32/api/d3d12/nf-d3d12-id3d12device-getadapterluid#remarks
lazy_static::lazy_static! {
    static ref ENOCDE_NOT_USE: Arc<Mutex<HashMap<String, bool>>> = Default::default();
    static ref FALLBACK_GDI_DISPLAYS: Arc<Mutex<HashSet<String>>> = Default::default();
}

#[derive(Debug, Clone)]
pub struct VRamEncoderConfig {
    pub device: AdapterDevice,
    pub width: usize,
    pub height: usize,
    pub quality: f32,
    pub feature: FeatureContext,
    pub keyframe_interval: Option<usize>,
}

pub struct VRamEncoder {
    encoder: Encoder,
    /// The encoder does not take the size of the screen, so `ctx` has a smaller one.
    /// 编码器不收屏幕那么大的画面，`ctx` 里是缩小后的尺寸。
    scaler: Option<Scaler>,
    pub format: DataFormat,
    ctx: EncodeContext,
    bitrate: u32,
    same_length: SameLength,
    /// An extra picture of a still screen is being encoded.
    extra: bool,
}

impl EncoderApi for VRamEncoder {
    fn new(cfg: EncoderCfg, _i444: bool) -> ResultType<Self>
    where
        Self: Sized,
    {
        match cfg {
            EncoderCfg::VRAM(config) => {
                let gop = config.keyframe_interval.unwrap_or(MAX_GOP as _) as i32;
                let size = (config.width, config.height);
                let ((encoder, ctx, bitrate), encoded) =
                    qrd_fit_encoder::create(size, |(width, height)| {
                        let bitrate = Self::bitrate(
                            config.feature.data_format,
                            width,
                            height,
                            config.quality,
                        );
                        let ctx = EncodeContext {
                            f: config.feature.clone(),
                            d: DynamicContext {
                                device: Some(config.device.device),
                                width: width as _,
                                height: height as _,
                                kbitrate: bitrate as _,
                                framerate: 30,
                                gop,
                            },
                        };
                        match Encoder::new(ctx.clone()) {
                            Ok(encoder) => Ok((encoder, ctx, bitrate)),
                            Err(_) => Err(anyhow!("Failed to create encoder")),
                        }
                    })?;
                let scaler = if encoded == size {
                    None
                } else {
                    // SAFETY: the device of the capturer, which lives while the encoder is made; the
                    // encoder was given the same one.
                    // SAFETY：这是采集器的设备，建编码器期间一直有效；编码器用的也是它。
                    Some(unsafe {
                        Scaler::new(config.device.device, size, encoded, None, Scaling::Normal)?
                    })
                };
                Ok(VRamEncoder {
                    encoder,
                    scaler,
                    ctx,
                    format: config.feature.data_format,
                    bitrate,
                    same_length: Default::default(),
                    extra: false,
                })
            }
            _ => Err(anyhow!("encoder type mismatch")),
        }
    }

    fn encode_to_message(
        &mut self,
        frame: EncodeInput,
        ms: i64,
    ) -> ResultType<hbb_common::message_proto::VideoFrame> {
        let (texture, rotation) = frame.texture()?;
        if rotation != 0 {
            // to-do: support rotation
            // Both the encoder and display(w,h) information need to be changed.
            bail!("rotation not supported");
        }
        let texture = match &mut self.scaler {
            // SAFETY: the picture the capturer gave out last or keeps, of its device, on the thread
            // that captures.
            // SAFETY：采集器刚给出或留住的画面，属于它的设备；这里就是采集所在的线程。
            Some(scaler) => unsafe { scaler.scale(texture)? },
            None => texture,
        };
        let mut vf = VideoFrame::new();
        let mut frames = Vec::new();
        for frame in self
            .encode(texture, ms)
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
            // This kind of problem is occurred after a period of time when using AMD encoding,
            // the encoding length is fixed at about 40, and the picture is still
            let len = frames[0].data.len();
            if self.same_length.stuck(len, self.extra) {
                log::info!(
                    "{} times encoding len is {len}, switch",
                    self.same_length.times()
                );
                bail!(crate::codec::ENCODE_NEED_SWITCH);
            }
            let frames = EncodedVideoFrames {
                frames: frames.into(),
                ..Default::default()
            };
            match self.format {
                DataFormat::H264 => vf.set_h264s(frames),
                DataFormat::H265 => vf.set_h265s(frames),
                _ => bail!("{:?} not supported", self.format),
            }
            Ok(vf)
        } else {
            Err(anyhow!("no valid frame"))
        }
    }

    fn yuvfmt(&self) -> EncodeYuvFormat {
        // useless
        EncodeYuvFormat {
            pixfmt: Pixfmt::BGRA,
            w: self.ctx.d.width as _,
            h: self.ctx.d.height as _,
            stride: Vec::new(),
            u: 0,
            v: 0,
        }
    }

    fn reduced_size(&self) -> Option<(usize, usize)> {
        self.scaler
            .as_ref()
            .map(|_| (self.ctx.d.width as _, self.ctx.d.height as _))
    }

    #[cfg(feature = "vram")]
    fn input_texture(&self) -> bool {
        true
    }

    fn set_quality(&mut self, ratio: f32) -> ResultType<()> {
        let bitrate = Self::bitrate(
            self.ctx.f.data_format,
            self.ctx.d.width as _,
            self.ctx.d.height as _,
            ratio,
        );
        if bitrate > 0 {
            if self.encoder.set_bitrate((bitrate) as _).is_ok() {
                self.bitrate = bitrate;
            }
        }
        Ok(())
    }

    fn bitrate(&self) -> u32 {
        self.bitrate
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
        HwCodecConfig::clear(true, true);
    }

    fn encode_extra(&mut self, frame: EncodeInput, ms: i64) -> ResultType<VideoFrame> {
        self.extra = true;
        let vf = self.encode_to_message(frame, ms);
        self.extra = false;
        vf
    }

    fn still_cost(&self) -> Option<StillCost> {
        still::of_vram(
            self.ctx.f.driver == Driver::FFMPEG,
            self.ctx.f.vendor == Driver::NV,
            self.format == DataFormat::H265,
            self.ctx.d.width as _,
            self.ctx.d.height as _,
        )
    }
}

impl VRamEncoder {
    pub fn try_get(device: &AdapterDevice, format: CodecFormat) -> Option<FeatureContext> {
        let v: Vec<_> = Self::available(format)
            .drain(..)
            .filter(|e| e.luid == device.luid)
            .collect();
        if v.len() > 0 {
            // prefer ffmpeg
            if let Some(ctx) = v.iter().find(|c| c.driver == Driver::FFMPEG) {
                return Some(ctx.clone());
            }
            Some(v[0].clone())
        } else {
            None
        }
    }

    pub fn available(format: CodecFormat) -> Vec<FeatureContext> {
        let fallbacks = FALLBACK_GDI_DISPLAYS.lock().unwrap().clone();
        if !fallbacks.is_empty() {
            log::info!("fallback gdi displays not empty: {fallbacks:?}");
            return vec![];
        }
        let not_use = ENOCDE_NOT_USE.lock().unwrap().clone();
        if not_use.values().any(|not_use| *not_use) {
            log::info!("currently not use vram encoders: {not_use:?}");
            return vec![];
        }
        let data_format = match format {
            CodecFormat::H264 => DataFormat::H264,
            CodecFormat::H265 => DataFormat::H265,
            _ => return vec![],
        };
        let v: Vec<_> = crate::hwcodec::HwCodecConfig::get()
            .vram_encode
            .drain(..)
            .filter(|c| c.data_format == data_format)
            .collect();
        if crate::hwcodec::HwRamEncoder::try_get(format).is_some() {
            // has fallback, no need to require all adapters support
            v
        } else {
            let Ok(displays) = crate::Display::all() else {
                log::error!("failed to get displays");
                return vec![];
            };
            if displays.is_empty() {
                log::error!("no display found");
                return vec![];
            }
            let luids = displays
                .iter()
                .map(|d| d.adapter_luid())
                .collect::<Vec<_>>();
            if luids
                .iter()
                .all(|luid| v.iter().any(|f| Some(f.luid) == *luid))
            {
                v
            } else {
                log::info!("not all adapters support {data_format:?}, luids = {luids:?}");
                vec![]
            }
        }
    }

    pub fn encode(&mut self, texture: *mut c_void, ms: i64) -> ResultType<Vec<EncodeFrame>> {
        match self.encoder.encode(texture, ms) {
            Ok(v) => {
                let mut data = Vec::<EncodeFrame>::new();
                data.append(v);
                Ok(data)
            }
            Err(_) => Ok(Vec::<EncodeFrame>::new()),
        }
    }

    pub fn bitrate(fmt: DataFormat, width: usize, height: usize, ratio: f32) -> u32 {
        crate::hwcodec::HwRamEncoder::calc_bitrate(width, height, ratio, fmt == DataFormat::H264)
    }

    pub fn set_not_use(video_service_name: String, not_use: bool) {
        log::info!("set {video_service_name} not use vram encode to {not_use}");
        ENOCDE_NOT_USE
            .lock()
            .unwrap()
            .insert(video_service_name, not_use);
    }

    pub fn set_fallback_gdi(video_service_name: String, fallback: bool) {
        if fallback {
            FALLBACK_GDI_DISPLAYS
                .lock()
                .unwrap()
                .insert(video_service_name);
        } else {
            FALLBACK_GDI_DISPLAYS
                .lock()
                .unwrap()
                .remove(&video_service_name);
        }
    }
}

pub struct VRamDecoder {
    decoder: Decoder,
}

impl VRamDecoder {
    pub fn try_get(format: CodecFormat, luid: Option<i64>) -> Option<DecodeContext> {
        let v: Vec<_> = Self::available(format, luid);
        if v.len() > 0 {
            // prefer ffmpeg
            if let Some(ctx) = v.iter().find(|c| c.driver == Driver::FFMPEG) {
                return Some(ctx.clone());
            }
            Some(v[0].clone())
        } else {
            None
        }
    }

    pub fn available(format: CodecFormat, luid: Option<i64>) -> Vec<DecodeContext> {
        let luid = luid.unwrap_or_default();
        let data_format = match format {
            CodecFormat::H264 => DataFormat::H264,
            CodecFormat::H265 => DataFormat::H265,
            _ => return vec![],
        };
        crate::hwcodec::HwCodecConfig::get()
            .vram_decode
            .drain(..)
            .filter(|c| c.data_format == data_format && c.luid == luid && luid != 0)
            .collect()
    }

    pub fn possible_available_without_check() -> (bool, bool) {
        if !enable_vram_option(false) {
            return (false, false);
        }
        let v = crate::hwcodec::HwCodecConfig::get().vram_decode;
        (
            v.iter().any(|d| d.data_format == DataFormat::H264),
            v.iter().any(|d| d.data_format == DataFormat::H265),
        )
    }

    pub fn new(format: CodecFormat, luid: Option<i64>) -> ResultType<Self> {
        let ctx = Self::try_get(format, luid).ok_or(anyhow!("Failed to get decode context"))?;
        log::info!("try create vram decoder: {ctx:?}");
        match Decoder::new(ctx) {
            Ok(decoder) => Ok(Self { decoder }),
            Err(_) => {
                HwCodecConfig::clear(true, false);
                Err(anyhow!(format!(
                    "Failed to create decoder, format: {:?}",
                    format
                )))
            }
        }
    }
    pub fn decode<'a>(&'a mut self, data: &[u8]) -> ResultType<Vec<VRamDecoderImage<'a>>> {
        match self.decoder.decode(data) {
            Ok(v) => Ok(v.iter().map(|f| VRamDecoderImage { frame: f }).collect()),
            Err(e) => Err(anyhow!(e)),
        }
    }
}

pub struct VRamDecoderImage<'a> {
    pub frame: &'a DecodeFrame,
}

impl VRamDecoderImage<'_> {}

pub(crate) fn check_encoders() -> Vec<FeatureContext> {
    encode::available(DynamicContext {
        device: None,
        width: 1280,
        height: 720,
        kbitrate: 5000,
        framerate: 60,
        gop: MAX_GOP as _,
    })
}

pub(crate) fn check_decoders() -> Vec<DecodeContext> {
    decode::available()
}

/// What the check of the other encoders is told about these.
pub(crate) fn available_string(e: &[FeatureContext], d: &[DecodeContext]) -> String {
    let available = Available {
        e: e.to_vec(),
        d: d.to_vec(),
    };
    available.serialize().unwrap_or_default()
}

#[cfg(test)]
mod qrd_nvenc_tests {
    use super::*;
    use crate::{
        codec::Encoder,
        common::still_page::{psnr, text, Refined, Test, BEYOND, QUALITY},
        dxgi::Kept,
    };
    use std::{mem, ptr};
    use winapi::{
        shared::{dxgi::*, dxgiformat::DXGI_FORMAT_B8G8R8A8_UNORM, dxgitype::DXGI_SAMPLE_DESC},
        um::{d3d11::*, d3dcommon::D3D_DRIVER_TYPE_UNKNOWN},
        Interface,
    };

    /// The NVIDIA card, and a texture that stands for the one Windows gives out. Nothing of the
    /// screen is read. It lives as long as the test program.
    struct Card {
        adapter: AdapterDevice,
        device: *mut ID3D11Device,
        context: *mut ID3D11DeviceContext,
        given: *mut ID3D11Texture2D,
        width: usize,
        height: usize,
    }

    impl Card {
        fn new(width: usize, height: usize) -> Self {
            // SAFETY: every out pointer is a live local, and what is used was checked before.
            // SAFETY：输出指针都是有效的局部变量，用到的对象都先检查过。
            unsafe {
                let mut factory: *mut IDXGIFactory1 = ptr::null_mut();
                let res = CreateDXGIFactory1(
                    &IDXGIFactory1::uuidof(),
                    &mut factory as *mut *mut _ as *mut _,
                );
                assert!(res == 0 && !factory.is_null());
                for n in 0.. {
                    let mut adapter: *mut IDXGIAdapter1 = ptr::null_mut();
                    if (*factory).EnumAdapters1(n, &mut adapter) != 0 {
                        break;
                    }
                    let mut desc: DXGI_ADAPTER_DESC1 = mem::zeroed();
                    (*adapter).GetDesc1(&mut desc);
                    if desc.VendorId != 0x10de {
                        continue;
                    }
                    let mut device = ptr::null_mut();
                    let mut context = ptr::null_mut();
                    let res = D3D11CreateDevice(
                        adapter as *mut _,
                        D3D_DRIVER_TYPE_UNKNOWN,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        0,
                        D3D11_SDK_VERSION,
                        &mut device,
                        ptr::null_mut(),
                        &mut context,
                    );
                    assert!(res == 0, "{:x}", res);
                    let texture = D3D11_TEXTURE2D_DESC {
                        Width: width as _,
                        Height: height as _,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_DEFAULT,
                        BindFlags: D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE,
                        CPUAccessFlags: 0,
                        MiscFlags: 0,
                    };
                    let mut given = ptr::null_mut();
                    let res = (*device).CreateTexture2D(&texture, ptr::null(), &mut given);
                    assert!(res == 0, "{:x}", res);
                    let luid = desc.AdapterLuid;
                    return Self {
                        adapter: AdapterDevice {
                            device: device as _,
                            vendor_id: desc.VendorId,
                            luid: (luid.HighPart as i64) << 32 | luid.LowPart as i64,
                        },
                        device,
                        context,
                        given,
                        width,
                        height,
                    };
                }
            }
            panic!("no NVIDIA card here");
        }

        fn paint(&self, page: &[u8], top: usize) {
            let bgra: Vec<u8> = page[top * self.width..][..self.width * self.height]
                .iter()
                .flat_map(|y| [*y, *y, *y, 255])
                .collect();
            // SAFETY: `bgra` has `height` lines of `width` pixels, as the texture has.
            // SAFETY：`bgra` 与纹理一样大：`height` 行，每行 `width` 个像素。
            unsafe {
                (*self.context).UpdateSubresource(
                    self.given as *mut _,
                    0,
                    ptr::null(),
                    bgra.as_ptr() as *const _,
                    (self.width * 4) as _,
                    0,
                );
            }
        }

        fn encoder(&self) -> Encoder {
            let config = VRamEncoderConfig {
                device: self.adapter.clone(),
                width: self.width,
                height: self.height,
                quality: QUALITY,
                feature: FeatureContext {
                    driver: Driver::FFMPEG,
                    vendor: Driver::NV,
                    luid: self.adapter.luid,
                    data_format: DataFormat::H265,
                },
                keyframe_interval: None,
            };
            Encoder::new(EncoderCfg::VRAM(config), false).expect("no NVENC here")
        }

        /// Encodes as the product does: each picture is kept, and the extra ones come from there.
        fn run(&self, name: &str, page: &[u8], tops: Vec<usize>) -> Refined {
            let mut enc = self.encoder();
            let mut kept = Kept::new(true);
            let mut ms = 0;
            let test = Test {
                name,
                page,
                size: (self.width, self.height),
                cost: enc.still_cost().unwrap(),
                tops,
            };
            test.run(&mut |top| {
                let Some(top) = top else {
                    ms += 100;
                    // Windows has taken the other one back and drawn something else there.
                    // 原来那张已被 Windows 收回，画上了别的东西。
                    self.paint(page, 777);
                    enc.set_quality(QUALITY * 2.0).unwrap();
                    let input = EncodeInput::Texture((kept.get().unwrap(), 0));
                    let vf = enc.encode_extra(input, ms).unwrap();
                    enc.set_quality(QUALITY).unwrap();
                    return vf;
                };
                ms += 33;
                self.paint(page, top);
                // SAFETY: all three are live and of the same device.
                // SAFETY：三者都有效，且属于同一个设备。
                unsafe { kept.copy(self.device, self.context, self.given, 0) };
                enc.encode_to_message(EncodeInput::Texture((self.given as _, 0)), ms)
                    .unwrap()
            })
        }
    }

    const PAGES: [usize; 6] = [0, 1507, 300, 1207, 80, 1400];

    /// Half a second each.
    fn five_pages() -> Vec<usize> {
        PAGES.iter().flat_map(|top| [*top; 15]).collect()
    }

    /// Doc 89d H2, by hand before each release: `cargo test -p scrap --lib --features hwcodec,vram
    /// -- --ignored --nocapture qrd_real_nvenc_vram`. It fails without NVENC.
    #[test]
    #[ignore = "needs an NVIDIA card"]
    fn qrd_real_nvenc_vram_makes_the_last_picture_clearer() {
        let card = Card::new(1920, 1080);
        let page = text(card.width, card.height + BEYOND, 20);
        card.run("scrolled", &page, (0..75).map(|n| n * 20).collect())
            .check();
        card.run("still from the beginning", &page, vec![300])
            .check();
        // Compared with the last page: an earlier one would come out near 10 dB.
        // 与最后一页比较：如果补的是更早的一页，只会有 10 dB 上下。
        let pages = card.run("five new pages", &page, five_pages());
        pages.check();
        let at = |top: usize| &page[top * card.width..][..card.width * card.height];
        let other = psnr(at(PAGES[4]), at(PAGES[5]));
        assert!(pages.after > other + 5.0, "{} {other}", pages.after);
    }

    /// 4K after five new pages, which was not measured before (doc 89d §0.1). Only printed.
    #[test]
    #[ignore = "needs an NVIDIA card"]
    fn qrd_real_nvenc_vram_4k_is_measured() {
        let card = Card::new(3840, 2160);
        let page = text(card.width, card.height + BEYOND, 20);
        card.run("4K, five new pages", &page, five_pages());
    }
}
