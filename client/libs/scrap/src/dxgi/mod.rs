use std::{io, mem, ptr, slice};
pub mod gdi;
pub use gdi::CapturerGDI;
pub mod mag;
pub mod qrd_scaler;

use winapi::{
    shared::{
        dxgi::*,
        dxgi1_2::*,
        dxgitype::*,
        minwindef::{DWORD, FALSE, TRUE, UINT},
        ntdef::LONG,
        windef::{HMONITOR, RECT},
        winerror::*,
        // dxgiformat::{DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_420_OPAQUE},
    },
    um::{
        d3d11::*, d3dcommon::D3D_DRIVER_TYPE_UNKNOWN, unknwnbase::IUnknown, wingdi::*,
        winnt::HRESULT, winuser::*,
    },
};

use crate::RotationMode::*;

use crate::{common::qrd_output_size, AdapterDevice, Frame, PixelBuffer};
use hbb_common::log;
use qrd_scaler::{Scaler, Scaling, Small, Tried};
use std::{ffi::c_void, time::Instant};

// What Windows fills in begins as all-zero here (`mem::zeroed`), never as
// `MaybeUninit::uninit().assume_init()`: that is undefined, and the compiler may put a trap in
// place of all that follows. It did for DXGI_MAPPED_RECT (b72, b81), only in optimised builds.
//
// 交给 Windows 填写的结构一律先清零，绝不用 `MaybeUninit::uninit().assume_init()`：那是未定义行为，
// 编译器可以把后面的代码整段换成一条陷阱指令。b72、b81 的 DXGI_MAPPED_RECT 就是这样，而且只在优化构建里。

pub struct ComPtr<T>(pub(crate) *mut T);
impl<T> ComPtr<T> {
    pub(crate) fn is_null(&self) -> bool {
        self.0.is_null()
    }
}
impl<T> Drop for ComPtr<T> {
    fn drop(&mut self) {
        unsafe {
            if !self.is_null() {
                (*(self.0 as *mut IUnknown)).Release();
            }
        }
    }
}

/// `LastPresentTime` (a QueryPerformanceCounter value) as an `Instant`.
fn present_instant(qpc: i64) -> Option<std::time::Instant> {
    use winapi::um::profileapi::{QueryPerformanceCounter, QueryPerformanceFrequency};
    // SAFETY: both out pointers are live locals, and all-zero is valid for them.
    // SAFETY：两个输出指针都是有效的局部变量，全零对它们是合法的值。
    let now = unsafe {
        let mut now = mem::zeroed();
        let mut freq = mem::zeroed();
        QueryPerformanceCounter(&mut now);
        QueryPerformanceFrequency(&mut freq);
        crate::frame_time::qpc_age(qpc, *now.QuadPart(), *freq.QuadPart())
    }?;
    std::time::Instant::now().checked_sub(now)
}

pub struct Capturer {
    device: ComPtr<ID3D11Device>,
    display: Display,
    context: ComPtr<ID3D11DeviceContext>,
    duplication: ComPtr<IDXGIOutputDuplication>,
    fastlane: bool,
    surface: ComPtr<IDXGISurface>,
    texture: ComPtr<ID3D11Texture2D>,
    width: usize,
    height: usize,
    rotated: Vec<u8>,
    gdi_capturer: Option<CapturerGDI>,
    gdi_buffer: Vec<u8>,
    saved_raw_data: Vec<u8>, // for faster compare and copy
    output_texture: bool,
    last_frame_at: Option<std::time::Instant>,
    adapter_desc1: DXGI_ADAPTER_DESC1,
    rotate: Rotate,
    /// The display has another size than when this was made, see `check_size`.
    outdated: bool,
    /// The pictures of the duplication are made smaller, see `set_output_size`. GDI knows nothing of it.
    /// 桌面复制的画面要先缩小，见 `set_output_size`；GDI 不管这个。
    small: Option<Small>,
    scaling: Scaling,
    #[cfg(feature = "vram")]
    kept: Kept,
}

/// A copy of the last texture given out. That one belongs to Windows, which takes it back with the
/// next frame, so the extra pictures of a still screen are made from this (doc 89d §3.3). It ends
/// with the `Capturer`: another display, privacy mode and another way of capturing all begin anew.
///
/// 最近给出的那张纹理的副本。原来那张属于 Windows，取下一帧时就收回，所以静止画面补编用的是这一份（文档
/// 89d §3.3）。它随 `Capturer` 一起消失：换显示器、隐私模式、换采集方式都会重建。
#[cfg(feature = "vram")]
pub(crate) struct Kept {
    wanted: bool,
    texture: ComPtr<ID3D11Texture2D>,
    /// `texture` holds the last picture.
    valid: bool,
}

#[cfg(feature = "vram")]
impl Kept {
    pub(crate) fn new(wanted: bool) -> Self {
        Self {
            wanted,
            texture: ComPtr(ptr::null_mut()),
            valid: false,
        }
    }

    pub(crate) fn get(&self) -> Option<*mut c_void> {
        self.valid.then(|| self.texture.0 as *mut c_void)
    }

    /// Copy the texture that is given out now. An encoder does not take one that is still turned
    /// (`rotation`), so there is nothing to keep.
    ///
    /// 复制这次给出的纹理。还没有转正的（`rotation`）编码器不收，不用留。
    ///
    /// # Safety
    /// Each pointer is null or live; `texture` and `context` belong to `device`.
    ///
    /// 安全性：调用者保证各指针要么为空、要么在调用期间指向存活的 D3D11 对象，且 `texture` 与 `context`
    /// 都属于传入的 `device`；违反此约定时底层 D3D11 调用行为未定义。
    pub(crate) unsafe fn copy(
        &mut self,
        device: *mut ID3D11Device,
        context: *mut ID3D11DeviceContext,
        texture: *mut ID3D11Texture2D,
        rotation: usize,
    ) {
        self.valid = false;
        if !self.wanted
            || rotation != 0
            || texture.is_null()
            || device.is_null()
            || context.is_null()
        {
            return;
        }
        let mut desc: D3D11_TEXTURE2D_DESC = mem::zeroed();
        (*texture).GetDesc(&mut desc);
        if !self.texture.is_null() {
            let mut old: D3D11_TEXTURE2D_DESC = mem::zeroed();
            (*self.texture.0).GetDesc(&mut old);
            // A copy between unlike textures does nothing, and says nothing: the picture before
            // would stay and be sent again.
            // 两张纹理规格不同时，复制不起作用也不报错，留下的就会是更早的画面，之后又被发出去。
            if (old.Width, old.Height, old.Format) != (desc.Width, desc.Height, desc.Format) {
                self.texture = ComPtr(ptr::null_mut());
            }
        }
        if self.texture.is_null() {
            // Of its own, not shared, and one that the encoder can read.
            // 自己单独的一张，不共享，编码器能读。
            desc.Usage = D3D11_USAGE_DEFAULT;
            desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
            desc.CPUAccessFlags = 0;
            desc.MiscFlags = 0;
            let mut copy: *mut ID3D11Texture2D = ptr::null_mut();
            let res = wrap_hresult((*device).CreateTexture2D(&desc, ptr::null(), &mut copy));
            self.texture = ComPtr(copy);
            if res.is_err() || self.texture.is_null() {
                // Not tried again with every frame.
                // 不再每帧都试。
                self.wanted = false;
                println!("the last picture cannot be kept: {res:?}");
                return;
            }
        }
        (*context).CopyResource(self.texture.0 as *mut _, texture as *mut _);
        self.valid = true;
    }
}

impl Capturer {
    pub fn new(display: Display) -> io::Result<Capturer> {
        let mut device = ptr::null_mut();
        let mut context = ptr::null_mut();
        let mut duplication = ptr::null_mut();
        // SAFETY: plain structs of numbers, for which all-zero is valid. With GDI they stay so.
        // SAFETY：只含数字的普通结构，全零是合法的值；用 GDI 时保持全零。
        let mut desc: DXGI_OUTDUPL_DESC = unsafe { mem::zeroed() };
        let mut adapter_desc1: DXGI_ADAPTER_DESC1 = unsafe { mem::zeroed() };
        let mut gdi_capturer = None;

        let mut res = if display.gdi {
            wrap_hresult(1)
        } else {
            let res = wrap_hresult(unsafe {
                D3D11CreateDevice(
                    display.adapter.0 as *mut _,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    ptr::null_mut(), // No software rasterizer.
                    0,               // No device flags.
                    ptr::null_mut(), // Feature levels.
                    0,               // Feature levels' length.
                    D3D11_SDK_VERSION,
                    &mut device,
                    ptr::null_mut(),
                    &mut context,
                )
            });
            if res.is_ok() {
                wrap_hresult(unsafe { (*display.adapter.0).GetDesc1(&mut adapter_desc1) })
            } else {
                res
            }
        };
        let device = ComPtr(device);
        let context = ComPtr(context);

        if res.is_err() {
            gdi_capturer = display.create_gdi();
            println!("Fallback to GDI");
            if gdi_capturer.is_some() {
                res = Ok(());
            }
        } else {
            res = wrap_hresult(unsafe {
                let hres = (*display.inner.0).DuplicateOutput(device.0 as *mut _, &mut duplication);
                if hres != S_OK {
                    gdi_capturer = display.create_gdi();
                    println!("Fallback to GDI");
                    if gdi_capturer.is_some() {
                        S_OK
                    } else {
                        hres
                    }
                } else {
                    hres
                }

                // NVFBC(NVIDIA Capture SDK) which xpra used already deprecated, https://developer.nvidia.com/capture-sdk

                // also try high version DXGI for better performance, e.g.
                // https://docs.microsoft.com/zh-cn/windows/win32/direct3ddxgi/dxgi-1-2-improvements
                // dxgi-1-6 may too high, only support win10 (2018)
                // https://docs.microsoft.com/zh-cn/windows/win32/api/dxgiformat/ne-dxgiformat-dxgi_format
                // DXGI_FORMAT_420_OPAQUE
                // IDXGIOutputDuplication::GetFrameDirtyRects and IDXGIOutputDuplication::GetFrameMoveRects
                // can help us update screen incrementally

                /* // not supported on my PC, try in the future
                use winapi::shared::dxgiformat::DXGI_FORMAT_B8G8R8A8_UNORM;

                let format : Vec<DXGI_FORMAT> = vec![DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_420_OPAQUE];
                (*display.inner).DuplicateOutput1(
                    device as *mut _,
                    0 as UINT,
                    2 as UINT,
                    format.as_ptr(),
                    &mut duplication
                )
                */

                // if above not work, I think below should not work either, try later
                // https://developer.nvidia.com/capture-sdk deprecated
                // examples using directx + nvideo sdk for GPU-accelerated video encoding/decoding
                // https://github.com/NVIDIA/video-sdk-samples
            });
        }

        res?;

        if !duplication.is_null() {
            unsafe {
                (*duplication).GetDesc(&mut desc);
            }
        }
        let rotate = Self::create_rotations(device.0, context.0, &display);

        Ok(Capturer {
            device,
            context,
            duplication: ComPtr(duplication),
            fastlane: desc.DesktopImageInSystemMemory == TRUE,
            surface: ComPtr(ptr::null_mut()),
            texture: ComPtr(ptr::null_mut()),
            width: display.width() as usize,
            height: display.height() as usize,
            display,
            rotated: Vec::new(),
            gdi_capturer,
            gdi_buffer: Vec::new(),
            saved_raw_data: Vec::new(),
            output_texture: false,
            last_frame_at: None,
            adapter_desc1,
            rotate,
            outdated: false,
            small: None,
            scaling: Scaling::Quality,
            #[cfg(feature = "vram")]
            kept: Kept::new(false),
        })
    }

    fn create_rotations(
        device: *mut ID3D11Device,
        context: *mut ID3D11DeviceContext,
        display: &Display,
    ) -> Rotate {
        let mut video_context: *mut ID3D11VideoContext = ptr::null_mut();
        let mut video_device: *mut ID3D11VideoDevice = ptr::null_mut();
        let mut video_processor_enum: *mut ID3D11VideoProcessorEnumerator = ptr::null_mut();
        let mut video_processor: *mut ID3D11VideoProcessor = ptr::null_mut();
        if let Some(processor_rotation) = processor_rotation(display) {
            println!("create rotations");
            if !device.is_null() && !context.is_null() {
                unsafe {
                    (*context).QueryInterface(
                        &IID_ID3D11VideoContext,
                        &mut video_context as *mut *mut _ as *mut *mut _,
                    );
                    if !video_context.is_null() {
                        (*device).QueryInterface(
                            &IID_ID3D11VideoDevice,
                            &mut video_device as *mut *mut _ as *mut *mut _,
                        );
                        if !video_device.is_null() {
                            let (input_width, input_height) = match display.rotation() {
                                DXGI_MODE_ROTATION_ROTATE90 | DXGI_MODE_ROTATION_ROTATE270 => {
                                    (display.height(), display.width())
                                }
                                _ => (display.width(), display.height()),
                            };
                            let (output_width, output_height) = (display.width(), display.height());
                            let content_desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                                InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                                InputFrameRate: DXGI_RATIONAL {
                                    Numerator: 30,
                                    Denominator: 1,
                                },
                                InputWidth: input_width as _,
                                InputHeight: input_height as _,
                                OutputFrameRate: DXGI_RATIONAL {
                                    Numerator: 30,
                                    Denominator: 1,
                                },
                                OutputWidth: output_width as _,
                                OutputHeight: output_height as _,
                                Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
                            };
                            (*video_device).CreateVideoProcessorEnumerator(
                                &content_desc,
                                &mut video_processor_enum,
                            );
                            if !video_processor_enum.is_null() {
                                let mut caps: D3D11_VIDEO_PROCESSOR_CAPS = mem::zeroed();
                                if S_OK == (*video_processor_enum).GetVideoProcessorCaps(&mut caps)
                                {
                                    if caps.FeatureCaps
                                        & D3D11_VIDEO_PROCESSOR_FEATURE_CAPS_ROTATION
                                        != 0
                                    {
                                        (*video_device).CreateVideoProcessor(
                                            video_processor_enum,
                                            0,
                                            &mut video_processor,
                                        );
                                        if !video_processor.is_null() {
                                            (*video_context).VideoProcessorSetStreamRotation(
                                                video_processor,
                                                0,
                                                TRUE,
                                                processor_rotation,
                                            );
                                            (*video_context)
                                                .VideoProcessorSetStreamAutoProcessingMode(
                                                    video_processor,
                                                    0,
                                                    FALSE,
                                                );
                                            (*video_context).VideoProcessorSetStreamFrameFormat(
                                                video_processor,
                                                0,
                                                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                                            );
                                            (*video_context).VideoProcessorSetStreamSourceRect(
                                                video_processor,
                                                0,
                                                TRUE,
                                                &RECT {
                                                    left: 0,
                                                    top: 0,
                                                    right: input_width as _,
                                                    bottom: input_height as _,
                                                },
                                            );
                                            (*video_context).VideoProcessorSetStreamDestRect(
                                                video_processor,
                                                0,
                                                TRUE,
                                                &RECT {
                                                    left: 0,
                                                    top: 0,
                                                    right: output_width as _,
                                                    bottom: output_height as _,
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let video_context = ComPtr(video_context);
        let video_device = ComPtr(video_device);
        let video_processor_enum = ComPtr(video_processor_enum);
        let video_processor = ComPtr(video_processor);
        let rotated_texture = ComPtr(ptr::null_mut());
        Rotate {
            video_context,
            video_device,
            video_processor_enum,
            video_processor,
            texture: (rotated_texture, false),
        }
    }

    /// When the frame returned last was presented (doc 38 A.3.2); unknown with GDI.
    pub fn last_frame_at(&self) -> Option<std::time::Instant> {
        self.last_frame_at.filter(|_| !self.is_gdi())
    }

    pub fn is_gdi(&self) -> bool {
        self.gdi_capturer.is_some()
    }

    /// False when GDI cannot be used; what captured until now goes on then.
    ///
    /// The host then begins anew if the pictures were to be smaller. So if none ever came at that size,
    /// it counts as a failure of the card, or it would go on like that without end. So does a card that
    /// hung (`hung`), also after good pictures.
    ///
    /// 不能用 GDI 时返回 false，原来的采集方式继续。
    ///
    /// 如果本来要的是小画面，被控端随后会重新开始。所以那个尺寸一张都没给出来时，要给显卡记一次失败，否则会没完
    /// 没了地循环。显卡卡死（`hung`）也要记，哪怕之前有过正常画面。
    pub fn set_gdi(&mut self) -> bool {
        let failed = match self.small.as_ref().map(|s| s.tried) {
            Some(Tried::NoPicture) => Some("no picture came"),
            Some(Tried::Worked) if hung(self.removed()) => Some("the card hung"),
            _ => None,
        };
        if let Some(why) = failed {
            self.tried(Tried::Counted);
            self.count_failure(why);
        }
        if let Some(gdi) = self.display.create_gdi() {
            self.gdi_capturer = Some(gdi);
        }
        self.is_gdi()
    }

    pub fn cancel_gdi(&mut self) {
        self.gdi_buffer = Vec::new();
        self.gdi_capturer.take();
    }

    /// See `common::dxgi::Capturer::set_scaling`.
    /// 见 `common::dxgi::Capturer::set_scaling`。
    pub fn set_scaling(&mut self, scaling: Scaling) {
        self.scaling = scaling;
    }

    /// See `TraitCapturer::output_size`. It depends on GDI being used now and on nothing else, so it is
    /// right as well after `cancel_gdi`.
    ///
    /// 见 `TraitCapturer::output_size`。只取决于现在是不是在用 GDI，所以 `cancel_gdi` 之后也是对的。
    pub fn output_size(&self) -> Option<(usize, usize)> {
        self.small
            .as_ref()
            .filter(|_| !self.is_gdi())
            .map(|s| s.size())
    }

    /// See `TraitCapturer::set_output_size`. A graphics card that fails is left alone for a while, see
    /// `qrd_output_size::Failures`.
    ///
    /// 见 `TraitCapturer::set_output_size`。屡次失败的显卡会停用一段时间，见 `qrd_output_size::Failures`。
    pub fn set_output_size(&mut self, size: Option<(usize, usize)>) -> bool {
        if size.is_none() && self.small.is_none() {
            return true;
        }
        self.unmap();
        self.surface = ComPtr(ptr::null_mut());
        self.small = None;
        #[cfg(feature = "vram")]
        {
            self.kept = Kept::new(self.kept.wanted);
        }
        let Some(size) = size else {
            return true;
        };
        let display = (self.width, self.height);
        if size == display {
            return true;
        }
        if self.is_gdi() || self.duplication.is_null() || self.device.is_null() {
            return false;
        }
        if !qrd_output_size::possible(size, display) {
            log::warn!("pictures of {size:?} are not possible for a display of {display:?}");
            return false;
        }
        if self.scaling_paused() {
            return false;
        }
        // SAFETY: `device` is held by `self`, and not null.
        // SAFETY：`device` 由 `self` 持有，且不为空。
        let scaler = unsafe {
            Scaler::new(
                self.device.0 as _,
                self.native_size(),
                size,
                processor_rotation(&self.display),
                self.scaling,
            )
        };
        match scaler {
            Ok(scaler) => {
                self.small = Some(Small::new(scaler));
                log::info!("pictures of {display:?} are given out as {size:?}");
                true
            }
            Err(e) => {
                self.count_failure(&e.to_string());
                false
            }
        }
    }

    /// See `common::dxgi::Capturer::scaling_paused`.
    /// 见 `common::dxgi::Capturer::scaling_paused`。
    pub fn scaling_paused(&self) -> bool {
        !qrd_output_size::failures().may_try(self.device().luid, Instant::now())
    }

    /// Why the device is gone; `S_OK` if it is not.
    /// 设备消失的原因；没有消失时是 `S_OK`。
    fn removed(&self) -> HRESULT {
        if self.device.is_null() {
            return S_OK;
        }
        // SAFETY: held by `self`, and not null.
        // SAFETY：由 `self` 持有，且不为空。
        unsafe { (*self.device.0).GetDeviceRemovedReason() }
    }

    /// Counts that the card gave no smaller pictures. Not when the device is gone for another reason, as
    /// when the driver is updated: then nothing works, at whatever size.
    ///
    /// 给显卡记一次“没给出小画面”。设备因别的原因消失的不算，例如正在更新驱动：那时什么尺寸都不行。
    fn count_failure(&self, why: &str) {
        let removed = self.removed();
        if removed != S_OK && !hung(removed) {
            return;
        }
        let say = qrd_output_size::failures().failed(self.device().luid, Instant::now());
        match say {
            qrd_output_size::Say::First => {
                log::warn!("the graphics card gives no smaller pictures: {why}")
            }
            qrd_output_size::Say::Paused => log::warn!(
                "the graphics card is not asked for smaller pictures for a while, it failed too often: \
                 {why}"
            ),
            qrd_output_size::Say::Nothing => {}
        }
    }

    /// The result of making a picture smaller. A failure is counted here, so `set_gdi` does not do it.
    /// 缩小一张画面的结果。失败在这里记，`set_gdi` 就不再记。
    fn scaled<T>(&mut self, res: hbb_common::ResultType<T>) -> io::Result<T> {
        res.map_err(|e| {
            self.count_failure(&e.to_string());
            self.tried(Tried::Counted);
            io::Error::new(io::ErrorKind::Other, e.to_string())
        })
    }

    /// Notes how far the smaller pictures have come. It never goes back.
    /// 记下小画面进展到哪一步，只进不退。
    fn tried(&mut self, now: Tried) {
        if let Some(small) = &mut self.small {
            small.tried = small.tried.max(now);
        }
    }

    #[cfg(feature = "vram")]
    pub fn set_output_texture(&mut self, texture: bool) {
        self.output_texture = texture;
    }

    /// See `TraitCapturer::keep_texture`.
    #[cfg(feature = "vram")]
    pub fn keep_texture(&mut self, keep: bool) {
        self.kept = Kept::new(keep);
    }

    #[cfg(feature = "vram")]
    pub fn kept_texture(&self) -> Option<*mut c_void> {
        self.kept.get()
    }

    /// There is none when only GDI could be used: then this is an error, and whoever captures
    /// begins anew.
    ///
    /// 只能用 GDI 时没有桌面复制对象：这里返回错误，由上层重建采集。
    fn duplication(&self) -> io::Result<*mut IDXGIOutputDuplication> {
        if self.duplication.is_null() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(self.duplication.0)
    }

    /// The size of the picture as Windows hands it over, which is not turned with the display.
    fn native_size(&self) -> (usize, usize) {
        match self.display.rotation() {
            DXGI_MODE_ROTATION_ROTATE90 | DXGI_MODE_ROTATION_ROTATE270 => (self.height, self.width),
            _ => (self.width, self.height),
        }
    }

    /// The resolution may have changed after the displays were listed. As many lines are read as there
    /// were then, so with fewer of them now that would go beyond the memory. From then on every frame is
    /// this error at once, as when Windows ends the duplication, and whoever captures begins anew.
    ///
    /// 列出显示器之后，分辨率可能已经改变。读取的行数是当时记下的，现在的画面行数更少时就会读到内存之外。发现
    /// 不一致后，每次取帧都立即返回这个错误，与 Windows 终止桌面复制时一样，由上层重建采集。
    fn check_size(&mut self, now: &D3D11_TEXTURE2D_DESC) -> io::Result<()> {
        let then = self.native_size();
        if (now.Width as usize, now.Height as usize) == then {
            return Ok(());
        }
        self.outdated = true;
        println!(
            "the picture is {}x{} and not {}x{}",
            now.Width, now.Height, then.0, then.1
        );
        Err(other_size())
    }

    /// # Safety
    /// The memory may be read until the next call of `unmap`. It holds a picture of `native_size`, or the
    /// smaller one, which is turned already, if the lines are long enough.
    ///
    /// 安全性：返回的内存只能读到下次调用 `unmap` 为止。每行够长时，里面是一张 `native_size` 的画面，或已经转正的
    /// 小画面。
    unsafe fn load_frame(&mut self, timeout: UINT) -> io::Result<(*const u8, i32)> {
        let duplication = self.duplication()?;
        if self.outdated {
            return Err(other_size());
        }
        let mut frame = ptr::null_mut();
        let mut info: DXGI_OUTDUPL_FRAME_INFO = mem::zeroed();

        wrap_hresult((*duplication).AcquireNextFrame(timeout, &mut info, &mut frame))?;
        let frame = ComPtr(frame);

        if *info.LastPresentTime.QuadPart() == 0 {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.last_frame_at = present_instant(*info.LastPresentTime.QuadPart());

        if frame.is_null() {
            return Err(missing("frame"));
        }
        let mut texture: *mut ID3D11Texture2D = ptr::null_mut();
        (*frame.0).QueryInterface(
            &IID_ID3D11Texture2D,
            &mut texture as *mut *mut _ as *mut *mut _,
        );
        let texture = ComPtr(texture);
        if texture.is_null() {
            return Err(missing("texture"));
        }
        let mut texture_desc: D3D11_TEXTURE2D_DESC = mem::zeroed();
        (*texture.0).GetDesc(&mut texture_desc);
        // Whichever way it gets into memory below.
        // 下面两条读进内存的途径都要先核对。
        self.check_size(&texture_desc)?;

        if let Some(small) = &mut self.small {
            let res = if self.context.is_null() {
                Err(hbb_common::anyhow::anyhow!("no context"))
            } else {
                small.read(self.device.0, self.context.0, texture.0 as _)
            };
            return self.scaled(res);
        }
        let mut rect: DXGI_MAPPED_RECT = mem::zeroed();
        if self.fastlane {
            wrap_hresult((*duplication).MapDesktopSurface(&mut rect))?;
        } else {
            self.surface = ComPtr(self.ohgodwhat(&texture, texture_desc)?);
            wrap_hresult((*self.surface.0).Map(&mut rect, DXGI_MAP_READ))?;
        }
        if rect.pBits.is_null() {
            return Err(missing("frame in memory"));
        }
        Ok((rect.pBits, rect.Pitch))
    }

    // copy from GPU memory to system memory; never null
    unsafe fn ohgodwhat(
        &mut self,
        texture: &ComPtr<ID3D11Texture2D>,
        mut texture_desc: D3D11_TEXTURE2D_DESC,
    ) -> io::Result<*mut IDXGISurface> {
        if self.device.is_null() || self.context.is_null() {
            return Err(missing("device"));
        }

        texture_desc.Usage = D3D11_USAGE_STAGING;
        texture_desc.BindFlags = 0;
        texture_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        texture_desc.MiscFlags = 0;

        let mut readable = ptr::null_mut();
        wrap_hresult((*self.device.0).CreateTexture2D(
            &mut texture_desc,
            ptr::null(),
            &mut readable,
        ))?;
        let readable = ComPtr(readable);
        if readable.is_null() {
            return Err(missing("readable texture"));
        }
        (*readable.0).SetEvictionPriority(DXGI_RESOURCE_PRIORITY_MAXIMUM);

        let mut surface: *mut IDXGISurface = ptr::null_mut();
        (*readable.0).QueryInterface(
            &IID_IDXGISurface,
            &mut surface as *mut *mut _ as *mut *mut _,
        );
        if surface.is_null() {
            return Err(missing("surface"));
        }

        (*self.context.0).CopyResource(readable.0 as *mut _, texture.0 as *mut _);

        Ok(surface)
    }

    pub fn frame<'a>(&'a mut self, timeout: UINT) -> io::Result<Frame<'a>> {
        if self.output_texture {
            Ok(Frame::Texture(self.get_texture(timeout)?))
        } else {
            let (width, height) = self.output_size().unwrap_or((self.width, self.height));
            Ok(Frame::PixelBuffer(PixelBuffer::with_BGRA(
                self.get_pixelbuffer(timeout)?,
                width,
                height,
            )))
        }
    }

    fn get_pixelbuffer<'a>(&'a mut self, timeout: UINT) -> io::Result<&'a [u8]> {
        unsafe {
            // Release last frame.
            // No error checking needed because we don't care.
            // None of the errors crash anyway.
            let result = {
                if let Some(gdi_capturer) = &self.gdi_capturer {
                    match gdi_capturer.frame(&mut self.gdi_buffer) {
                        Ok(_) => {
                            crate::would_block_if_equal(
                                &mut self.saved_raw_data,
                                &self.gdi_buffer,
                            )?;
                            &self.gdi_buffer
                        }
                        Err(err) => {
                            return Err(io::Error::new(io::ErrorKind::Other, err.to_string()));
                        }
                    }
                } else {
                    self.unmap();
                    self.tried(Tried::NoPicture);
                    let r = self.load_frame(timeout)?;
                    if let Some(small) = &self.small {
                        let (w, h) = small.size();
                        if !crate::frame_time::holds(r.1, w, h) {
                            return Err(missing("whole line of the smaller frame"));
                        }
                        self.tried(Tried::Worked);
                        return Ok(slice::from_raw_parts(r.0, r.1 as usize * h));
                    }
                    let rotate = match self.display.rotation() {
                        DXGI_MODE_ROTATION_IDENTITY | DXGI_MODE_ROTATION_UNSPECIFIED => kRotate0,
                        DXGI_MODE_ROTATION_ROTATE90 => kRotate90,
                        DXGI_MODE_ROTATION_ROTATE180 => kRotate180,
                        DXGI_MODE_ROTATION_ROTATE270 => kRotate270,
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::Other,
                                "Unknown rotation".to_string(),
                            ));
                        }
                    };
                    // As many bytes as are read below. That there are as many lines is known already.
                    let (w, h) = self.native_size();
                    if !crate::frame_time::holds(r.1, w, h) {
                        return Err(missing("whole line of the frame"));
                    }
                    if rotate == kRotate0 {
                        slice::from_raw_parts(r.0, r.1 as usize * self.height)
                    } else {
                        self.rotated.resize(self.width * self.height * 4, 0);
                        crate::common::ARGBRotate(
                            r.0,
                            r.1,
                            self.rotated.as_mut_ptr(),
                            4 * self.width as i32,
                            if rotate == kRotate180 {
                                self.width
                            } else {
                                self.height
                            } as _,
                            if rotate != kRotate180 {
                                self.width
                            } else {
                                self.height
                            } as _,
                            rotate,
                        );
                        &self.rotated[..]
                    }
                }
            };
            Ok(result)
        }
    }

    fn get_texture(&mut self, timeout: UINT) -> io::Result<(*mut c_void, usize)> {
        self.tried(Tried::NoPicture);
        unsafe {
            let duplication = self.duplication()?;
            (*duplication).ReleaseFrame();
            let mut frame = ptr::null_mut();
            let mut info: DXGI_OUTDUPL_FRAME_INFO = mem::zeroed();

            wrap_hresult((*duplication).AcquireNextFrame(timeout, &mut info, &mut frame))?;
            let frame = ComPtr(frame);

            if info.AccumulatedFrames == 0 || *info.LastPresentTime.QuadPart() == 0 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            self.last_frame_at = present_instant(*info.LastPresentTime.QuadPart());

            if frame.is_null() {
                return Err(missing("frame"));
            }
            let mut texture: *mut ID3D11Texture2D = ptr::null_mut();
            (*frame.0).QueryInterface(
                &IID_ID3D11Texture2D,
                &mut texture as *mut *mut _ as *mut *mut _,
            );
            if texture.is_null() {
                return Err(missing("texture"));
            }
            self.texture = ComPtr(texture);

            if self.small.is_some() {
                let mut desc: D3D11_TEXTURE2D_DESC = mem::zeroed();
                (*self.texture.0).GetDesc(&mut desc);
                self.check_size(&desc)?;
            }
            if let Some(small) = &mut self.small {
                let res = small.texture(self.texture.0 as _);
                let texture = self.scaled(res)?;
                self.tried(Tried::Worked);
                #[cfg(feature = "vram")]
                // SAFETY: the texture of `small`, which is held by `self` and of its device.
                // SAFETY：`small` 的那张纹理，由 `self` 持有，也在它的设备上。
                self.kept
                    .copy(self.device.0, self.context.0, texture as *mut _, 0);
                return Ok((texture, 0));
            }

            let mut final_texture = self.texture.0 as *mut c_void;
            let mut rotation = match self.display.rotation() {
                DXGI_MODE_ROTATION_ROTATE90 => 90,
                DXGI_MODE_ROTATION_ROTATE180 => 180,
                DXGI_MODE_ROTATION_ROTATE270 => 270,
                _ => 0,
            };
            if rotation != 0
                && !self.rotate.video_context.is_null()
                && !self.rotate.video_device.is_null()
                && !self.rotate.video_processor_enum.is_null()
                && !self.rotate.video_processor.is_null()
            {
                let mut desc: D3D11_TEXTURE2D_DESC = mem::zeroed();
                (*self.texture.0).GetDesc(&mut desc);
                if rotation == 90 || rotation == 270 {
                    let tmp = desc.Width;
                    desc.Width = desc.Height;
                    desc.Height = tmp;
                }
                if !self.rotate.texture.1 {
                    self.rotate.texture.1 = true;
                    let mut rotated_texture: *mut ID3D11Texture2D = ptr::null_mut();
                    desc.MiscFlags = D3D11_RESOURCE_MISC_SHARED;
                    (*self.device.0).CreateTexture2D(&desc, ptr::null(), &mut rotated_texture);
                    self.rotate.texture.0 = ComPtr(rotated_texture);
                }
                if !self.rotate.texture.0.is_null()
                    && desc.Width == self.width as u32
                    && desc.Height == self.height as u32
                {
                    let input_view_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                        FourCC: 0,
                        ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                        Texture2D: D3D11_TEX2D_VPIV {
                            ArraySlice: 0,
                            MipSlice: 0,
                        },
                    };
                    let mut input_view = ptr::null_mut();
                    (*self.rotate.video_device.0).CreateVideoProcessorInputView(
                        self.texture.0 as *mut _,
                        self.rotate.video_processor_enum.0 as *mut _,
                        &input_view_desc,
                        &mut input_view,
                    );
                    if !input_view.is_null() {
                        let input_view = ComPtr(input_view);
                        let mut output_view_desc: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC =
                            mem::zeroed();
                        output_view_desc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
                        output_view_desc.u.Texture2D_mut().MipSlice = 0;
                        let mut output_view = ptr::null_mut();
                        (*self.rotate.video_device.0).CreateVideoProcessorOutputView(
                            self.rotate.texture.0 .0 as *mut _,
                            self.rotate.video_processor_enum.0 as *mut _,
                            &output_view_desc,
                            &mut output_view,
                        );
                        if !output_view.is_null() {
                            let output_view = ComPtr(output_view);
                            let mut stream_data: D3D11_VIDEO_PROCESSOR_STREAM = mem::zeroed();
                            stream_data.Enable = TRUE;
                            stream_data.pInputSurface = input_view.0;
                            (*self.rotate.video_context.0).VideoProcessorBlt(
                                self.rotate.video_processor.0,
                                output_view.0,
                                0,
                                1,
                                &stream_data,
                            );
                            final_texture = self.rotate.texture.0 .0 as *mut c_void;
                            rotation = 0;
                        }
                    }
                }
            }
            #[cfg(feature = "vram")]
            // SAFETY: it is `self.texture` or the turned one, both held by `self` and of its device.
            // SAFETY：就是 `self.texture` 或转正后的那张，都由 `self` 持有，也都在它的设备上。
            self.kept.copy(
                self.device.0,
                self.context.0,
                final_texture as *mut _,
                rotation,
            );
            Ok((final_texture, rotation))
        }
    }

    fn unmap(&mut self) {
        if let Some(small) = &mut self.small {
            // SAFETY: what is mapped was mapped with this context, which `self` holds.
            // SAFETY：映射时用的就是这个上下文，由 `self` 持有。
            unsafe { small.unmap(self.context.0) };
        }
        let Ok(duplication) = self.duplication() else {
            return;
        };
        unsafe {
            (*duplication).ReleaseFrame();
            if self.small.is_some() {
                return;
            }
            if self.fastlane {
                (*duplication).UnMapDesktopSurface();
            } else {
                if !self.surface.is_null() {
                    (*self.surface.0).Unmap();
                }
            }
        }
    }

    pub fn device(&self) -> AdapterDevice {
        AdapterDevice {
            device: self.device.0 as _,
            vendor_id: self.adapter_desc1.VendorId,
            luid: ((self.adapter_desc1.AdapterLuid.HighPart as i64) << 32)
                | self.adapter_desc1.AdapterLuid.LowPart as i64,
        }
    }
}

impl Drop for Capturer {
    fn drop(&mut self) {
        self.unmap();
    }
}

pub struct Displays {
    factory: ComPtr<IDXGIFactory1>,
    adapter: ComPtr<IDXGIAdapter1>,
    /// Index of the CURRENT adapter.
    nadapter: UINT,
    /// Index of the NEXT display to fetch.
    ndisplay: UINT,
}

/// The graphics cards, one line each, for the log of the hwcodec check.
/// 各块显卡，每块一行，写进硬件编解码检测的日志。
pub fn adapters() -> Vec<String> {
    let mut all = vec![];
    // SAFETY: the pointers are checked before use and released by ComPtr; all-zero is valid for the
    // description, which GetDesc1 fills in.
    // SAFETY：指针用前都检查过，由 ComPtr 释放；描述结构全零合法，由 GetDesc1 填写。
    unsafe {
        let mut factory = ptr::null_mut();
        if CreateDXGIFactory1(&IID_IDXGIFactory1, &mut factory) != S_OK || factory.is_null() {
            return all;
        }
        let factory = ComPtr(factory as *mut IDXGIFactory1);
        for i in 0..16 {
            let mut adapter: *mut IDXGIAdapter1 = ptr::null_mut();
            if (*factory.0).EnumAdapters1(i, &mut adapter) != S_OK || adapter.is_null() {
                break;
            }
            let adapter = ComPtr(adapter);
            let mut desc: DXGI_ADAPTER_DESC1 = mem::zeroed();
            if (*adapter.0).GetDesc1(&mut desc) != S_OK {
                continue;
            }
            let name = String::from_utf16_lossy(&desc.Description);
            all.push(format!(
                "card {i}: {}, vendor {:#x}, device {:#x}",
                name.trim_end_matches('\0'),
                desc.VendorId,
                desc.DeviceId
            ));
        }
    }
    all
}

impl Displays {
    pub fn new() -> io::Result<Displays> {
        let mut factory = ptr::null_mut();
        wrap_hresult(unsafe { CreateDXGIFactory1(&IID_IDXGIFactory1, &mut factory) })?;

        let factory = factory as *mut IDXGIFactory1;
        let mut adapter = ptr::null_mut();
        unsafe {
            // On error, our adapter is null, so it's fine.
            (*factory).EnumAdapters1(0, &mut adapter);
        };

        Ok(Displays {
            factory: ComPtr(factory),
            adapter: ComPtr(adapter),
            nadapter: 0,
            ndisplay: 0,
        })
    }

    pub fn get_from_gdi() -> Vec<Display> {
        let mut all = Vec::new();
        let mut i: DWORD = 0;
        loop {
            // SAFETY: a plain struct, for which all-zero is valid.
            let mut d: DISPLAY_DEVICEW = unsafe { mem::zeroed() };
            d.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as _;
            let ok = unsafe { EnumDisplayDevicesW(std::ptr::null(), i, &mut d as _, 0) };
            if ok == FALSE {
                break;
            }
            i += 1;
            if 0 == (d.StateFlags & DISPLAY_DEVICE_ACTIVE)
                || (d.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) > 0
            {
                continue;
            }
            // let is_primary = (d.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) > 0;
            let mut disp = Display {
                inner: ComPtr(std::ptr::null_mut()),
                adapter: ComPtr(std::ptr::null_mut()),
                desc: unsafe { std::mem::zeroed() },
                gdi: true,
            };
            disp.desc.DeviceName = d.DeviceName;
            // SAFETY: a plain struct, for which all-zero is valid.
            let mut m: DEVMODEW = unsafe { mem::zeroed() };
            m.dmSize = std::mem::size_of::<DEVMODEW>() as _;
            m.dmDriverExtra = 0;
            let ok = unsafe {
                EnumDisplaySettingsExW(
                    disp.desc.DeviceName.as_ptr(),
                    ENUM_CURRENT_SETTINGS,
                    &mut m as _,
                    0,
                )
            };
            if ok == FALSE {
                continue;
            }
            disp.desc.DesktopCoordinates.left = unsafe { m.u1.s2().dmPosition.x };
            disp.desc.DesktopCoordinates.top = unsafe { m.u1.s2().dmPosition.y };
            disp.desc.DesktopCoordinates.right =
                disp.desc.DesktopCoordinates.left + m.dmPelsWidth as i32;
            disp.desc.DesktopCoordinates.bottom =
                disp.desc.DesktopCoordinates.top + m.dmPelsHeight as i32;
            disp.desc.AttachedToDesktop = 1;
            all.push(disp);
        }
        all
    }

    // No Adapter => Some(None)
    // Non-Empty Adapter => Some(Some(OUTPUT))
    // End of Adapter => None
    fn read_and_invalidate(&mut self) -> Option<Option<Display>> {
        // If there is no adapter, there is nothing left for us to do.

        if self.adapter.is_null() {
            return Some(None);
        }

        // Otherwise, we get the next output of the current adapter.

        let output = unsafe {
            let mut output = ptr::null_mut();
            (*self.adapter.0).EnumOutputs(self.ndisplay, &mut output);
            ComPtr(output)
        };

        // If the current adapter is done, we free it.
        // We return None so the caller gets the next adapter and tries again.

        if output.is_null() {
            self.adapter = ComPtr(ptr::null_mut());
            return None;
        }

        // Advance to the next display.

        self.ndisplay += 1;

        // We get the display's details.

        let desc = unsafe {
            let mut desc: DXGI_OUTPUT_DESC = mem::zeroed();
            (*output.0).GetDesc(&mut desc);
            desc
        };

        // We cast it up to the version needed for desktop duplication.

        let mut inner: *mut IDXGIOutput1 = ptr::null_mut();
        unsafe {
            (*output.0).QueryInterface(&IID_IDXGIOutput1, &mut inner as *mut *mut _ as *mut *mut _);
        }

        // If it's null, we have an error.
        // So we act like the adapter is done.

        if inner.is_null() {
            self.adapter = ComPtr(ptr::null_mut());
            return None;
        }

        unsafe {
            (*self.adapter.0).AddRef();
        }

        Some(Some(Display {
            inner: ComPtr(inner),
            adapter: ComPtr(self.adapter.0),
            desc,
            gdi: false,
        }))
    }
}

impl Iterator for Displays {
    type Item = Display;
    fn next(&mut self) -> Option<Display> {
        if let Some(res) = self.read_and_invalidate() {
            res
        } else {
            // We need to replace the adapter.

            self.ndisplay = 0;
            self.nadapter += 1;

            self.adapter = unsafe {
                let mut adapter = ptr::null_mut();
                (*self.factory.0).EnumAdapters1(self.nadapter, &mut adapter);
                ComPtr(adapter)
            };

            if let Some(res) = self.read_and_invalidate() {
                res
            } else {
                // All subsequent adapters will also be empty.
                None
            }
        }
    }
}

/// Whether a device is gone for what it was told to do, which may have been the scaling. Without counting
/// that, each new capturer could hang the card again.
///
/// 设备是不是因为自己执行的命令而消失，其中可能就有缩放。不记下来，每个新的采集器都可能再次让显卡卡死。
fn hung(removed: HRESULT) -> bool {
    matches!(
        removed,
        DXGI_ERROR_DEVICE_HUNG | DXGI_ERROR_DRIVER_INTERNAL_ERROR
    )
}

/// How a picture has to be turned to be as the user sees it.
/// 画面要怎样旋转，才是用户看到的样子。
fn processor_rotation(display: &Display) -> Option<D3D11_VIDEO_PROCESSOR_ROTATION> {
    match display.rotation() {
        DXGI_MODE_ROTATION_ROTATE90 => Some(D3D11_VIDEO_PROCESSOR_ROTATION_90),
        DXGI_MODE_ROTATION_ROTATE180 => Some(D3D11_VIDEO_PROCESSOR_ROTATION_180),
        DXGI_MODE_ROTATION_ROTATE270 => Some(D3D11_VIDEO_PROCESSOR_ROTATION_270),
        _ => None,
    }
}

pub struct Display {
    inner: ComPtr<IDXGIOutput1>,
    adapter: ComPtr<IDXGIAdapter1>,
    desc: DXGI_OUTPUT_DESC,
    gdi: bool,
}

// optimized for updated region
// https://github.com/dchapyshev/aspia/blob/master/source/base/desktop/win/dxgi_output_duplicator.cc
// rotation
// https://github.com/bryal/dxgcap-rs/blob/master/src/lib.rs

impl Display {
    pub fn width(&self) -> LONG {
        self.desc.DesktopCoordinates.right - self.desc.DesktopCoordinates.left
    }

    pub fn height(&self) -> LONG {
        self.desc.DesktopCoordinates.bottom - self.desc.DesktopCoordinates.top
    }

    pub fn attached_to_desktop(&self) -> bool {
        self.desc.AttachedToDesktop != 0
    }

    pub fn rotation(&self) -> DXGI_MODE_ROTATION {
        self.desc.Rotation
    }

    fn create_gdi(&self) -> Option<CapturerGDI> {
        if let Ok(res) = CapturerGDI::new(self.name(), self.width(), self.height()) {
            Some(res)
        } else {
            None
        }
    }

    pub fn hmonitor(&self) -> HMONITOR {
        self.desc.Monitor
    }

    pub fn name(&self) -> &[u16] {
        let s = &self.desc.DeviceName;
        let i = s.iter().position(|&x| x == 0).unwrap_or(s.len());
        &s[..i]
    }

    pub fn is_online(&self) -> bool {
        self.desc.AttachedToDesktop != 0
    }

    pub fn origin(&self) -> (LONG, LONG) {
        (
            self.desc.DesktopCoordinates.left,
            self.desc.DesktopCoordinates.top,
        )
    }

    #[cfg(feature = "vram")]
    pub fn adapter_luid(&self) -> Option<i64> {
        unsafe {
            if !self.adapter.is_null() {
                let mut adapter_desc1: DXGI_ADAPTER_DESC1 = mem::zeroed();
                if wrap_hresult((*self.adapter.0).GetDesc1(&mut adapter_desc1)).is_ok() {
                    let luid = ((adapter_desc1.AdapterLuid.HighPart as i64) << 32)
                        | adapter_desc1.AdapterLuid.LowPart as i64;
                    return Some(luid);
                }
            }
            None
        }
    }
}

/// Windows said that all went well, but did not give what it should.
fn missing(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("No {what}"))
}

/// The kind is that of `DXGI_ERROR_ACCESS_LOST`, which Windows says in most such cases by itself.
fn other_size() -> io::Error {
    let why = "The display has another size than when its capture began";
    io::Error::new(io::ErrorKind::ConnectionReset, why)
}

fn wrap_hresult(x: HRESULT) -> io::Result<()> {
    use std::io::ErrorKind::*;
    Err((match x {
        S_OK => return Ok(()),
        DXGI_ERROR_ACCESS_LOST => ConnectionReset,
        DXGI_ERROR_WAIT_TIMEOUT => TimedOut,
        DXGI_ERROR_INVALID_CALL => InvalidData,
        E_ACCESSDENIED => PermissionDenied,
        DXGI_ERROR_UNSUPPORTED => ConnectionRefused,
        DXGI_ERROR_NOT_CURRENTLY_AVAILABLE => Interrupted,
        DXGI_ERROR_SESSION_DISCONNECTED => ConnectionAborted,
        E_INVALIDARG => InvalidInput,
        _ => {
            // 0x8000ffff https://www.auslogics.com/en/articles/windows-10-update-error-0x8000ffff-fixed/
            return Err(io::Error::new(Other, format!("Error code: {:#X}", x)));
        }
    })
    .into())
}

struct Rotate {
    video_context: ComPtr<ID3D11VideoContext>,
    video_device: ComPtr<ID3D11VideoDevice>,
    video_processor_enum: ComPtr<ID3D11VideoProcessorEnumerator>,
    video_processor: ComPtr<ID3D11VideoProcessor>,
    texture: (ComPtr<ID3D11Texture2D>, bool),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A screen of 4 x 2 in a system without a graphics card: an object of COM is a pointer to a
    /// table of functions, so one that answers as a real one does can be made here.
    #[repr(C)]
    pub(super) struct Fake {
        table: *const Table,
        acquired: HRESULT,
        presented: i64,
        /// What it hands out: the frame, a new texture, another interface of itself.
        frame: *mut IDXGIResource,
        mapped: DXGI_MAPPED_RECT,
        /// Of a texture.
        size: (UINT, UINT),
        calls: Vec<&'static str>,
    }

    type Table = [usize; 48];

    const PITCH: usize = 4 * 4 + 8;

    unsafe extern "system" fn unexpected() -> HRESULT {
        eprintln!("a function nobody should call");
        std::process::abort()
    }

    unsafe extern "system" fn release(this: *mut Fake) -> u32 {
        (*this).calls.push("release");
        0
    }

    unsafe extern "system" fn interface(
        this: *mut Fake,
        _: *const c_void,
        out: *mut *mut c_void,
    ) -> HRESULT {
        if (*this).frame.is_null() {
            return E_NOINTERFACE;
        }
        *out = (*this).frame as _;
        S_OK
    }

    unsafe extern "system" fn describe(this: *mut Fake, desc: *mut D3D11_TEXTURE2D_DESC) {
        ((*desc).Width, (*desc).Height) = (*this).size;
        (*desc).BindFlags = D3D11_BIND_RENDER_TARGET;
    }

    unsafe extern "system" fn create_texture(
        this: *mut Fake,
        desc: *const D3D11_TEXTURE2D_DESC,
        _: *const c_void,
        out: *mut *mut ID3D11Texture2D,
    ) -> HRESULT {
        let d = &*desc;
        assert_eq!(((d.Width, d.Height), d.BindFlags), ((*this).size, 0));
        assert_eq!((d.Usage, d.MiscFlags), (D3D11_USAGE_STAGING, 0));
        (*this).calls.push("create");
        *out = (*this).frame as _;
        S_OK
    }

    unsafe extern "system" fn keep(_: *mut Fake, _: UINT) {}

    /// The surface of the texture `to` shows nothing before.
    unsafe extern "system" fn copy(this: *mut Fake, to: *mut Fake, from: *mut Fake) {
        (*this).calls.push("copy");
        (*((*to).frame as *mut Fake)).mapped = (*from).mapped;
    }

    unsafe extern "system" fn map_surface(
        this: *mut Fake,
        rect: *mut DXGI_MAPPED_RECT,
        flags: UINT,
    ) -> HRESULT {
        assert_eq!(flags, DXGI_MAP_READ);
        map(this, rect)
    }

    unsafe extern "system" fn acquire(
        this: *mut Fake,
        _: UINT,
        info: *mut DXGI_OUTDUPL_FRAME_INFO,
        frame: *mut *mut IDXGIResource,
    ) -> HRESULT {
        let this = &mut *this;
        this.calls.push("acquire");
        if this.acquired == S_OK {
            *(*info).LastPresentTime.QuadPart_mut() = this.presented;
            (*info).AccumulatedFrames = 1;
            *frame = this.frame;
        }
        this.acquired
    }

    unsafe extern "system" fn map(this: *mut Fake, rect: *mut DXGI_MAPPED_RECT) -> HRESULT {
        (*this).calls.push("map");
        *rect = (*this).mapped;
        S_OK
    }

    unsafe extern "system" fn unmap(this: *mut Fake) -> HRESULT {
        (*this).calls.push("unmap");
        S_OK
    }

    unsafe extern "system" fn release_frame(this: *mut Fake) -> HRESULT {
        (*this).calls.push("release frame");
        S_OK
    }

    fn fake(pixels: &[u8]) -> Box<Fake> {
        // The order of IDXGIOutputDuplication.
        let duplication = [
            (8, acquire as usize),
            (12, map as usize),
            (13, unmap as usize),
            (14, release_frame as usize),
        ];
        object(pixels, &duplication)
    }

    /// `functions`: their places in the table of the interface.
    fn object(pixels: &[u8], functions: &[(usize, usize)]) -> Box<Fake> {
        let mut table: Table = [unexpected as usize; 48];
        // The order of IUnknown.
        table[0] = interface as usize;
        table[2] = release as usize;
        for (at, f) in functions {
            table[*at] = *f;
        }
        Box::new(Fake {
            table: Box::leak(Box::new(table)),
            acquired: S_OK,
            presented: 1,
            frame: ptr::null_mut(),
            mapped: DXGI_MAPPED_RECT {
                Pitch: PITCH as _,
                pBits: pixels.as_ptr() as _,
            },
            size: (4, 2),
            calls: Vec::new(),
        })
    }

    /// A frame of the duplication, which is its own texture. It is never freed.
    fn texture(pixels: &[u8], size: (UINT, UINT)) -> *mut Fake {
        let functions = [(8, keep as usize), (10, describe as usize)];
        let res = Box::into_raw(object(pixels, &functions));
        // SAFETY: just made, and nobody else has it.
        unsafe { ((*res).frame, (*res).size) = (res as _, size) };
        res
    }

    fn calls(of: *mut Fake) -> Vec<&'static str> {
        // SAFETY: of `texture`; whoever calls it is on this thread and done with it.
        unsafe { (*of).calls.clone() }
    }

    /// `frame` has to be there as long as the capturer.
    pub(super) fn capturer(duplication: *mut Fake, in_system_memory: bool) -> Capturer {
        // SAFETY: all-zero is valid for this plain struct of Windows.
        let mut desc: DXGI_OUTPUT_DESC = unsafe { mem::zeroed() };
        desc.DesktopCoordinates.right = 4;
        desc.DesktopCoordinates.bottom = 2;
        // No name: GDI cannot open it, as on a desktop that this process may not see.
        let display = Display {
            inner: ComPtr(ptr::null_mut()),
            adapter: ComPtr(ptr::null_mut()),
            desc,
            gdi: true,
        };
        Capturer {
            device: ComPtr(ptr::null_mut()),
            context: ComPtr(ptr::null_mut()),
            duplication: ComPtr(duplication as *mut _),
            fastlane: in_system_memory,
            surface: ComPtr(ptr::null_mut()),
            texture: ComPtr(ptr::null_mut()),
            width: 4,
            height: 2,
            rotated: Vec::new(),
            gdi_capturer: None,
            gdi_buffer: Vec::new(),
            saved_raw_data: Vec::new(),
            output_texture: false,
            last_frame_at: None,
            // SAFETY: as above.
            adapter_desc1: unsafe { mem::zeroed() },
            rotate: Capturer::create_rotations(ptr::null_mut(), ptr::null_mut(), &display),
            outdated: false,
            small: None,
            scaling: Scaling::Quality,
            #[cfg(feature = "vram")]
            kept: Kept::new(false),
            display,
        }
    }

    /// The crash of b72 and b81: every frame that was copied to memory ended the process. Only
    /// an optimised build (`--release`) shows it.
    ///
    /// b72、b81 的崩溃：只要取到一帧并读进内存，进程就退出。只有优化过的构建才会重现。
    #[test]
    fn qrd_a_new_frame_gets_into_memory() {
        let pixels: Vec<u8> = (0..PITCH as u8 * 2).collect();
        let (mut dup, res) = (fake(&pixels), texture(&[], (4, 2)));
        dup.frame = res as _;
        let mut c = capturer(&mut *dup, true);
        assert_eq!(c.get_pixelbuffer(1).unwrap(), &pixels[..]);
        assert_eq!(dup.calls, ["release frame", "unmap", "acquire", "map"]);
        // The frame and its texture.
        assert_eq!(calls(res), ["release"; 2]);
        // Only the mouse moved.
        dup.presented = 0;
        let e = c.get_pixelbuffer(1).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        // What it is asked for is not there although it says so.
        dup.presented = 1;
        dup.mapped.Pitch = 4;
        assert!(c.get_pixelbuffer(1).is_err());
        dup.mapped.pBits = ptr::null_mut();
        assert!(c.get_pixelbuffer(1).is_err());
        // Another desktop came to the front.
        dup.acquired = DXGI_ERROR_ACCESS_LOST;
        let e = c.get_pixelbuffer(1).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    }

    /// The usual way: the frame is on the graphics card, and is copied from there.
    ///
    /// 通常的途径：画面在显卡里，要先从那里复制出来。
    #[test]
    fn qrd_a_new_frame_is_copied_from_the_card() {
        let pixels: Vec<u8> = (0..PITCH as u8 * 2).collect();
        let mut surface = object(&[], &[(9, map_surface as usize), (10, unmap as usize)]);
        surface.mapped.pBits = ptr::null_mut();
        let readable = texture(&[], (4, 2));
        // SAFETY: of `texture`, and not in use yet.
        unsafe { (*readable).frame = &mut *surface as *mut Fake as _ };
        let res = texture(&pixels, (4, 2));
        let mut dup = fake(&[]);
        dup.frame = res as _;
        let mut device = object(&[], &[(5, create_texture as usize)]);
        device.frame = readable as _;
        let mut context = object(&[], &[(47, copy as usize)]);
        let mut c = capturer(&mut *dup, false);
        c.device = ComPtr(&mut *device as *mut Fake as _);
        c.context = ComPtr(&mut *context as *mut Fake as _);
        for _ in 0..2 {
            assert_eq!(c.get_pixelbuffer(1).unwrap(), &pixels[..]);
        }
        assert_eq!(device.calls, ["create", "create"]);
        assert_eq!(context.calls, ["copy", "copy"]);
        // The frame and its texture, twice.
        assert_eq!(calls(res), ["release"; 4]);
        assert_eq!(surface.calls, ["map", "unmap", "release", "map"]);
        drop(c);
        assert_eq!(surface.calls.last(), Some(&"release"));
    }

    /// The display was 4 x 2 when it was listed. With another size now, nothing is read, and it is an
    /// error at once from then on, so that whoever captures begins anew. Both ways into memory, and
    /// a turned display, whose picture is not turned.
    ///
    /// 列出时显示器是 4 x 2。现在尺寸不同，就什么都不读，并且从此每次都立即报错，由上层重建采集。两条读进内存
    /// 的途径，以及旋转的显示器（画面本身没有旋转）都要检查。
    #[test]
    fn qrd_a_picture_of_another_size_is_not_read() {
        // Whether the picture lies on its side.
        const ROTATIONS: [(DXGI_MODE_ROTATION, bool); 5] = [
            (DXGI_MODE_ROTATION_UNSPECIFIED, false),
            (DXGI_MODE_ROTATION_IDENTITY, false),
            (DXGI_MODE_ROTATION_ROTATE90, true),
            (DXGI_MODE_ROTATION_ROTATE180, false),
            (DXGI_MODE_ROTATION_ROTATE270, true),
        ];
        let pixels = [7u8; PITCH * 4];
        for &(rotation, turned) in &ROTATIONS {
            let right = if turned { (2, 4) } else { (4, 2) };
            let (w, h) = right;
            for &size in &[right, (h, w), (w, 1), (w, 3), (3, h), (5, h)] {
                for &in_system_memory in &[true, false] {
                    let what = format!("{rotation}: {size:?} {in_system_memory}");
                    let mut surface =
                        object(&pixels, &[(9, map_surface as usize), (10, unmap as usize)]);
                    let readable = texture(&pixels, size);
                    // SAFETY: of `texture`, and not in use yet.
                    unsafe { (*readable).frame = &mut *surface as *mut Fake as _ };
                    let res = texture(&pixels, size);
                    let mut dup = fake(&pixels);
                    dup.frame = res as _;
                    let mut device = object(&[], &[(5, create_texture as usize)]);
                    (device.frame, device.size) = (readable as _, size);
                    let mut context = object(&[], &[(47, copy as usize)]);
                    let mut c = capturer(&mut *dup, in_system_memory);
                    c.display.desc.Rotation = rotation;
                    c.device = ComPtr(&mut *device as *mut Fake as _);
                    c.context = ComPtr(&mut *context as *mut Fake as _);
                    if size == right {
                        assert!(c.get_pixelbuffer(1).is_ok(), "{}", what);
                        continue;
                    }
                    for _ in 0..3 {
                        let e = c.get_pixelbuffer(1).unwrap_err();
                        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset, "{what}");
                    }
                    // Asked for a frame once only, so it does not wait for one either.
                    let asked = dup.calls.iter().filter(|c| **c == "acquire").count();
                    assert_eq!(asked, 1, "{what}");
                    assert!(!dup.calls.contains(&"map"), "{}", what);
                    assert!(device.calls.is_empty() && surface.calls.is_empty(), "{}", what);
                }
            }
        }
    }

    /// Only GDI, and that is gone, too: an error each time, for whoever captures to begin anew.
    #[test]
    fn qrd_without_a_duplication_it_is_an_error() {
        let mut c = capturer(ptr::null_mut(), false);
        let kind = |r: io::Result<Frame>| r.err().map(|e| e.kind());
        let none = Some(io::ErrorKind::AddrNotAvailable);
        assert_eq!(kind(c.frame(1)), none);
        // GDI cannot be had again.
        assert!(!c.set_gdi());
        assert_eq!(kind(c.frame(1)), none);
        c.cancel_gdi();
        assert_eq!(kind(c.frame(1)), none);
        c.output_texture = true;
        assert_eq!(kind(c.frame(1)), none);
        let d = c.device();
        assert!(d.device.is_null() && d.luid == 0 && d.vendor_id == 0);
    }

    /// What captured until now goes on when GDI cannot be had.
    #[test]
    fn qrd_without_gdi_the_duplication_goes_on() {
        let pixels = [7; PITCH * 2];
        let (mut dup, res) = (fake(&pixels), texture(&[], (4, 2)));
        dup.frame = res as _;
        let mut c = capturer(&mut *dup, true);
        assert!(!c.set_gdi());
        assert_eq!(c.get_pixelbuffer(1).unwrap(), pixels);
    }

    /// A frame is announced and is not there, or is no texture.
    #[test]
    fn qrd_a_frame_that_is_not_there_is_an_error() {
        for texture in [false, true] {
            let (mut dup, mut res, mut dev) = (fake(&[]), fake(&[]), fake(&[]));
            for there in [false, true] {
                if there {
                    dup.frame = &mut *res as *mut Fake as _;
                }
                let mut c = capturer(&mut *dup, false);
                c.device = ComPtr(&mut *dev as *mut Fake as _);
                c.context = ComPtr(&mut *dev as *mut Fake as _);
                c.output_texture = texture;
                let e = c.frame(1).err().unwrap();
                assert_eq!(e.kind(), io::ErrorKind::Other, "{texture} {there}");
            }
        }
    }

    /// With the screen of this computer; run it on the desktop, not over SSH, and optimised:
    /// `cargo test -p scrap --release --lib qrd_real_capture -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn qrd_real_capture_into_memory() {
        let rounds = std::env::var("QRD_ROUNDS").ok();
        let rounds = rounds.and_then(|s| s.parse().ok()).unwrap_or(50);
        let (mut frames, mut dxgi, mut gdi, mut refused) = (0, 0, 0, 0);
        for round in 0..rounds {
            for display in Displays::new().unwrap() {
                let Ok(mut c) = Capturer::new(display) else {
                    refused += 1;
                    continue;
                };
                // As a session does: duplication, GDI, back again.
                for step in 0..3 {
                    for _ in 0..10 {
                        match c.frame(50) {
                            Ok(_) => {
                                frames += 1;
                                *(if c.is_gdi() { &mut gdi } else { &mut dxgi }) += 1;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                            Err(e) => println!("round {round}, step {step}: {e}"),
                        }
                    }
                    if step == 0 {
                        c.set_gdi();
                    } else {
                        c.cancel_gdi();
                    }
                }
            }
        }
        println!("{frames} frames: {dxgi} duplicated, {gdi} by GDI; {refused} not opened");
        assert!(dxgi > 0, "nothing was duplicated: this says nothing");
    }

    /// Makes the texture that is asked for, or fails with `acquired`.
    #[cfg(feature = "vram")]
    unsafe extern "system" fn create_kept(
        this: *mut Fake,
        desc: *const D3D11_TEXTURE2D_DESC,
        _: *const c_void,
        out: *mut *mut ID3D11Texture2D,
    ) -> HRESULT {
        let (this, d) = (&mut *this, &*desc);
        assert_eq!((d.Usage, d.CPUAccessFlags), (D3D11_USAGE_DEFAULT, 0));
        assert_eq!(
            (d.BindFlags, d.MiscFlags),
            (D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0)
        );
        this.calls.push("create");
        if this.acquired == S_OK {
            *out = texture(&[], (d.Width, d.Height)) as _;
        }
        this.acquired
    }

    /// Between textures of different sizes nothing is copied, and nothing is said, as in Windows.
    #[cfg(feature = "vram")]
    unsafe extern "system" fn copy_texture(this: *mut Fake, to: *mut Fake, from: *mut Fake) {
        (*this).calls.push("copy");
        if (*to).size == (*from).size {
            (*to).mapped = (*from).mapped;
        }
    }

    /// The picture that a texture of `texture` shows.
    #[cfg(feature = "vram")]
    fn shown(texture: *mut c_void) -> *const u8 {
        // SAFETY: of `texture`, which is never freed.
        unsafe { (*(texture as *mut Fake)).mapped.pBits }
    }

    /// Doc 89d §3.3. The extra pictures of a still screen are made from this copy: it has to be of
    /// the last picture or not to be there.
    ///
    /// 文档 89d §3.3：静止画面补编用这份副本。它要么是最后一张画面，要么没有，不能是更早的。
    #[cfg(feature = "vram")]
    #[test]
    fn qrd_the_kept_texture_is_the_last_picture_or_none() {
        let mut device = object(&[], &[(5, create_kept as usize)]);
        let mut context = object(&[], &[(47, copy_texture as usize)]);
        let (d, c): (*mut Fake, *mut Fake) = (&mut *device, &mut *context);
        // SAFETY: all are fakes that live as long as this test.
        let keep = move |kept: &mut Kept, t: *mut Fake, rotation| unsafe {
            kept.copy(d as _, c as _, t as _, rotation)
        };
        let (a, b) = ([1u8; 4], [2u8; 4]);
        let (first, second) = (texture(&a, (4, 2)), texture(&b, (4, 2)));

        let mut off = Kept::new(false);
        keep(&mut off, first, 0);
        assert!(off.get().is_none());
        assert!(calls(d).is_empty() && calls(c).is_empty());

        let mut kept = Kept::new(true);
        assert!(kept.get().is_none());
        keep(&mut kept, first, 0);
        let copy = kept.get().unwrap();
        assert!(copy != first as _ && shown(copy) == a.as_ptr());
        keep(&mut kept, second, 0);
        assert_eq!(kept.get(), Some(copy));
        assert_eq!(shown(copy), b.as_ptr());
        assert_eq!(calls(d), ["create"]);
        assert_eq!(calls(c), ["copy", "copy"]);

        // Another size.
        let wide = texture(&a, (6, 2));
        keep(&mut kept, wide, 0);
        assert_eq!(shown(kept.get().unwrap()), a.as_ptr());
        assert_eq!(calls(d), ["create", "create"]);
        assert_eq!(calls(copy as _), ["release"]);

        // One that is still turned, and one that is not there: not the picture before either.
        for (t, rotation) in [(wide, 90), (ptr::null_mut(), 0)] {
            keep(&mut kept, wide, 0);
            assert!(kept.get().is_some());
            keep(&mut kept, t, rotation);
            assert!(kept.get().is_none());
        }

        // The card has no memory left: asked once, not with each frame.
        // SAFETY: a fake of this test.
        unsafe {
            (*d).acquired = E_OUTOFMEMORY;
            (*d).calls.clear();
        }
        let mut kept = Kept::new(true);
        for _ in 0..3 {
            keep(&mut kept, first, 0);
            assert!(kept.get().is_none());
        }
        assert_eq!(calls(d), ["create"]);
    }

    /// The same through the capturer, which keeps each texture that it gives out.
    #[cfg(feature = "vram")]
    #[test]
    fn qrd_the_capturer_keeps_what_it_gives_out() {
        let pixels = [1u8; PITCH * 2];
        let res = texture(&pixels, (4, 2));
        let mut dup = fake(&[]);
        dup.frame = res as _;
        let mut device = object(&[], &[(5, create_kept as usize)]);
        let mut context = object(&[], &[(47, copy_texture as usize)]);
        let mut c = capturer(&mut *dup, false);
        c.device = ComPtr(&mut *device as *mut Fake as _);
        c.context = ComPtr(&mut *context as *mut Fake as _);
        assert_eq!(c.get_texture(1).unwrap(), (res as _, 0));
        assert!(c.kept_texture().is_none());
        c.keep_texture(true);
        assert!(c.kept_texture().is_none());
        c.get_texture(1).unwrap();
        assert_eq!(shown(c.kept_texture().unwrap()), pixels.as_ptr());
        // Only the mouse moved: the picture is still the last one.
        dup.presented = 0;
        assert!(c.get_texture(1).is_err());
        assert!(c.kept_texture().is_some());
        // The screen was blanked in between.
        c.keep_texture(true);
        assert!(c.kept_texture().is_none());
        // Nothing here can turn a picture.
        dup.presented = 1;
        c.display.desc.Rotation = DXGI_MODE_ROTATION_ROTATE90;
        assert_eq!(c.get_texture(1).unwrap().1, 90);
        assert!(c.kept_texture().is_none());
    }
}
