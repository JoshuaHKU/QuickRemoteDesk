//! QRDesk (doc 97 P3, doc 98): pictures of the screen made smaller, and turned if the screen is, by the
//! graphics card that captures them: for the texture encoder that does not take the full size
//! (`common::qrd_fit_encoder`), and in the capturer itself (`Small`).
//!
//! 由采集所用的显卡把屏幕画面缩小，屏幕旋转过的同时转正：用于纹理编码器不收原尺寸的时候
//! （`common::qrd_fit_encoder`），以及采集器本身（`Small`）。

use super::ComPtr;
use hbb_common::{bail, ResultType};
use std::{ffi::c_void, mem, ptr};
use winapi::{
    shared::{
        dxgiformat::DXGI_FORMAT_B8G8R8A8_UNORM,
        dxgitype::{DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, DXGI_RATIONAL, DXGI_SAMPLE_DESC},
        minwindef::{FALSE, TRUE},
        windef::RECT,
        winerror::FAILED,
    },
    um::{d3d11::*, d3d11_1::ID3D11VideoContext1, unknwnbase::IUnknown, winnt::HRESULT},
    Interface,
};

/// What the driver is asked to look after (`D3D11_VIDEO_USAGE`). It is a hint: how much it changes, if
/// anything, is up to the driver. `qrd_capture_size` (examples) shows both.
///
/// 告诉驱动偏重什么（`D3D11_VIDEO_USAGE`）。这只是提示，有没有差别、差多少由驱动决定；用示例程序
/// `qrd_capture_size` 可以对比。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scaling {
    /// For films: in motion nobody sees a coarse filter.
    /// 为播放影片设的：画面在动，滤波粗糙也看不出来。
    Normal,
    /// For what is looked at for long and has fine lines, as the text on a screen.
    /// 为长时间细看、有细线条的画面设的，例如屏幕上的文字。
    Quality,
}

/// Makes the captured texture smaller with the video processor of the capture device.
///
/// It uses the immediate context of that device, and so does hwcodec (`InitFromDevice`), on the
/// thread that captures and encodes: what is drawn here is done before the encoder reads it, with
/// nothing to wait for. Every member has a reference of its own, and Direct3D keeps the device as
/// long as one of its objects lives, so the capturer, the encoder and this may end in any order.
///
/// 用采集设备的视频处理器把采集到的纹理缩小。
///
/// 用的是该设备的立即上下文，hwcodec 用的也是它（`InitFromDevice`），且采集、编码在同一线程：这里画完才轮
/// 到编码器读，不需要等待。每个成员各持一个引用，设备在它的对象全部释放之前不会消失，所以采集器、编码器
/// 与本对象谁先结束都可以。
pub(crate) struct Scaler {
    /// Of `texture`, which is ours and stays the same, so it is made once.
    /// 属于 `texture`；那张纹理是自己的、一直不变，所以只建一次。
    output: ComPtr<ID3D11VideoProcessorOutputView>,
    texture: ComPtr<ID3D11Texture2D>,
    processor: ComPtr<ID3D11VideoProcessor>,
    enumerator: ComPtr<ID3D11VideoProcessorEnumerator>,
    context: ComPtr<ID3D11VideoContext1>,
    device: ComPtr<ID3D11VideoDevice>,
    from: (usize, usize),
    pub(super) to: (usize, usize),
}

impl Scaler {
    /// Pictures of `from` come out as `to`. With `turn` they are turned as well, and `to` is the size
    /// after that. Both in one go: that is what the video of a phone goes through in a player.
    ///
    /// 把 `from` 大小的画面变成 `to`。给了 `turn` 就同时旋转，`to` 是转过之后的尺寸。两件事一次做完：播放器
    /// 放手机竖拍的影片就是这样。
    ///
    /// # Safety
    /// `device` is null or a live `ID3D11Device`.
    ///
    /// 安全性：`device` 为空，或指向存活的 `ID3D11Device`。
    pub unsafe fn new(
        device: *mut c_void,
        from: (usize, usize),
        to: (usize, usize),
        turn: Option<D3D11_VIDEO_PROCESSOR_ROTATION>,
        scaling: Scaling,
    ) -> ResultType<Self> {
        let d3d = device as *mut ID3D11Device;
        if d3d.is_null() {
            bail!("no device to make the picture smaller");
        }
        let mut context: *mut ID3D11DeviceContext = ptr::null_mut();
        (*d3d).GetImmediateContext(&mut context);
        let context = made(0, context, "the context")?;
        let context: ComPtr<ID3D11VideoContext1> = query(context.0 as _, "the video context")?;
        let device: ComPtr<ID3D11VideoDevice> = query(d3d as _, "the video device")?;

        let rate = DXGI_RATIONAL {
            Numerator: 30,
            Denominator: 1,
        };
        let content = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
            InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            InputFrameRate: rate,
            InputWidth: from.0 as _,
            InputHeight: from.1 as _,
            OutputFrameRate: rate,
            OutputWidth: to.0 as _,
            OutputHeight: to.1 as _,
            Usage: match scaling {
                Scaling::Normal => D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
                Scaling::Quality => D3D11_VIDEO_USAGE_OPTIMAL_QUALITY,
            },
        };
        let mut enumerator = ptr::null_mut();
        let hr = (*device.0).CreateVideoProcessorEnumerator(&content, &mut enumerator);
        let enumerator = made(hr, enumerator, "the video processor enumerator")?;
        let mut flags = 0;
        let hr = (*enumerator.0).CheckVideoProcessorFormat(DXGI_FORMAT_B8G8R8A8_UNORM, &mut flags);
        let both = D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_INPUT
            | D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_OUTPUT;
        if FAILED(hr) || flags & both != both {
            bail!("the video processor does not take BGRA: {hr:#x}, {flags:#x}");
        }
        if turn.is_some() {
            let mut caps: D3D11_VIDEO_PROCESSOR_CAPS = mem::zeroed();
            let hr = (*enumerator.0).GetVideoProcessorCaps(&mut caps);
            if FAILED(hr) || caps.FeatureCaps & D3D11_VIDEO_PROCESSOR_FEATURE_CAPS_ROTATION == 0 {
                bail!("the video processor does not turn pictures: {hr:#x}");
            }
        }
        let mut processor = ptr::null_mut();
        let hr = (*device.0).CreateVideoProcessor(enumerator.0, 0, &mut processor);
        let processor = made(hr, processor, "the video processor")?;

        // As the textures that hwcodec makes for itself, which can be read as well as drawn to.
        // 与 hwcodec 自己建的纹理一样，既能画也能读。
        let desc = D3D11_TEXTURE2D_DESC {
            Width: to.0 as _,
            Height: to.1 as _,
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
        let mut texture = ptr::null_mut();
        let hr = (*d3d).CreateTexture2D(&desc, ptr::null(), &mut texture);
        let texture = made(hr, texture, "the smaller texture")?;
        let mut view: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC = mem::zeroed();
        view.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
        view.u.Texture2D_mut().MipSlice = 0;
        let mut output = ptr::null_mut();
        let hr = (*device.0).CreateVideoProcessorOutputView(
            texture.0 as *mut _,
            enumerator.0,
            &view,
            &mut output,
        );
        let output = made(hr, output, "the output view")?;

        // These belong to the processor and stay. RGB of the full range on both sides, and nothing
        // "improved" by the driver: the colours come out as they went in.
        // 以下设置属于处理器本身，设一次即可。两边都是全范围 RGB，也不让驱动自动“改善”：颜色原样不变。
        let (vc, vp) = (context.0, processor.0);
        (*vc).VideoProcessorSetStreamAutoProcessingMode(vp, 0, FALSE);
        (*vc).VideoProcessorSetStreamFrameFormat(vp, 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
        let rgb = DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709;
        (*vc).VideoProcessorSetStreamColorSpace1(vp, 0, rgb);
        (*vc).VideoProcessorSetOutputColorSpace1(vp, rgb);
        (*vc).VideoProcessorSetStreamSourceRect(vp, 0, TRUE, &rect(from));
        (*vc).VideoProcessorSetStreamDestRect(vp, 0, TRUE, &rect(to));
        if let Some(turn) = turn {
            let hr = (*vc).VideoProcessorSetStreamRotation(vp, 0, TRUE, turn);
            if FAILED(hr) {
                bail!("the picture cannot be turned: {hr:#x}");
            }
        }
        Ok(Self {
            output,
            texture,
            processor,
            enumerator,
            context,
            device,
            from,
            to,
        })
    }

    /// The smaller picture of `texture`. It is good until the next call.
    ///
    /// A larger texture is cut off, as hwcodec does. The view of the input is made for each
    /// picture, as hwcodec does too: it is small, the texture is another one each time and belongs
    /// to Windows, and a view that is kept would keep that texture as well.
    ///
    /// 返回 `texture` 缩小后的画面，到下次调用为止有效。
    ///
    /// 纹理更大时只取左上部分，与 hwcodec 相同。输入视图每帧新建，也与 hwcodec 相同：它很小，而纹理属于
    /// Windows，每次可能是另一张，留着视图就等于占住那张纹理。
    ///
    /// # Safety
    /// `texture` is null or a live `ID3D11Texture2D` of the device of `new`, whose immediate
    /// context nobody else uses meanwhile.
    ///
    /// 安全性：`texture` 为空，或是 `new` 所用设备上存活的 `ID3D11Texture2D`；调用期间没有别人使用该设备的
    /// 立即上下文。
    pub unsafe fn scale(&mut self, texture: *mut c_void) -> ResultType<*mut c_void> {
        let texture = texture as *mut ID3D11Texture2D;
        if texture.is_null() {
            bail!("no picture to make smaller");
        }
        let mut desc: D3D11_TEXTURE2D_DESC = mem::zeroed();
        (*texture).GetDesc(&mut desc);
        if (desc.Width as usize) < self.from.0 || (desc.Height as usize) < self.from.1 {
            bail!(
                "the picture is {}x{} and not {:?}",
                desc.Width,
                desc.Height,
                self.from
            );
        }
        // Desktop duplication gives no other, also with HDR; its colours would come out wrong.
        // 桌面复制只给这一种，开了 HDR 也一样；换成别的格式，颜色会错。
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            bail!("the picture is not BGRA but of format {}", desc.Format);
        }
        let view = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
            FourCC: 0,
            ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            Texture2D: D3D11_TEX2D_VPIV {
                MipSlice: 0,
                ArraySlice: 0,
            },
        };
        let mut input = ptr::null_mut();
        let hr = (*self.device.0).CreateVideoProcessorInputView(
            texture as *mut _,
            self.enumerator.0,
            &view,
            &mut input,
        );
        let input = made(hr, input, "the input view")?;
        let mut stream: D3D11_VIDEO_PROCESSOR_STREAM = mem::zeroed();
        stream.Enable = TRUE;
        stream.pInputSurface = input.0;
        let hr =
            (*self.context.0).VideoProcessorBlt(self.processor.0, self.output.0, 0, 1, &stream);
        if FAILED(hr) {
            bail!("the picture could not be made smaller: {hr:#x}");
        }
        Ok(self.texture.0 as *mut c_void)
    }
}

/// The pictures of a `Capturer` that gives smaller ones than its display has.
///
/// `Capturer` 给出比显示器小的画面时用。
pub(super) struct Small {
    scaler: Scaler,
    /// The last picture where the processor can read it, made when it is first wanted there.
    /// 处理器能读的那一份，第一次需要时才建。
    readable: ComPtr<ID3D11Texture2D>,
    mapped: bool,
    pub tried: Tried,
}

/// How far a capturer of smaller pictures has come, for `Capturer::set_gdi`.
/// 要小画面的采集器进展到哪一步，供 `Capturer::set_gdi` 判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Tried {
    /// No picture was asked for: if GDI comes now, that is what the host wants, and not a failure.
    /// 还没要过画面：这时改用 GDI 是被控端自己的选择，不是失败。
    NotYet,
    /// Asked for, and none came until now.
    /// 要过，但一张都还没有给出来。
    NoPicture,
    /// There was a picture.
    /// 已经给出过画面。
    Worked,
    /// A failure of this capturer is counted already.
    /// 这个采集器的失败已经记过。
    Counted,
}

impl Small {
    pub fn new(scaler: Scaler) -> Self {
        Self {
            scaler,
            readable: ComPtr(ptr::null_mut()),
            mapped: false,
            tried: Tried::NotYet,
        }
    }

    /// Of the pictures given out, turned if the display is.
    /// 给出的画面的尺寸；显示器旋转过的，按转正之后算。
    pub fn size(&self) -> (usize, usize) {
        self.scaler.to
    }

    /// The smaller picture on the graphics card, see `Scaler::scale`.
    ///
    /// 留在显卡上的小画面，见 `Scaler::scale`。
    ///
    /// # Safety
    /// As `Scaler::scale`.
    ///
    /// 安全性：同 `Scaler::scale`。
    pub unsafe fn texture(&mut self, picture: *mut c_void) -> ResultType<*mut c_void> {
        self.scaler.scale(picture)
    }

    /// The smaller picture of `picture` in memory, and how long its lines are; `size` lines of them. It
    /// may be read until the next call of this or of `unmap`. Only the smaller one is copied from the
    /// graphics card, always into the same texture.
    ///
    /// 把 `picture` 缩小后读进内存，返回地址和每行的字节数，行数见 `size`；到下次调用本函数或 `unmap` 为止可
    /// 读。只有缩小后的画面从显卡复制出来，而且总是用同一张纹理。
    ///
    /// # Safety
    /// As `Scaler::scale`; `device` and `context` are live, and the scaler is of this device.
    ///
    /// 安全性：同 `Scaler::scale`；`device`、`context` 存活，且缩放器就建在这个设备上。
    pub unsafe fn read(
        &mut self,
        device: *mut ID3D11Device,
        context: *mut ID3D11DeviceContext,
        picture: *mut c_void,
    ) -> ResultType<(*const u8, i32)> {
        self.unmap(context);
        let picture = self.scaler.scale(picture)? as *mut ID3D11Texture2D;
        if self.readable.is_null() {
            let mut desc: D3D11_TEXTURE2D_DESC = mem::zeroed();
            (*picture).GetDesc(&mut desc);
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            desc.MiscFlags = 0;
            let mut readable = ptr::null_mut();
            let hr = (*device).CreateTexture2D(&desc, ptr::null(), &mut readable);
            self.readable = made(hr, readable, "the readable texture")?;
        }
        let readable = self.readable.0 as *mut ID3D11Resource;
        (*context).CopyResource(readable, picture as *mut _);
        let mut memory: D3D11_MAPPED_SUBRESOURCE = mem::zeroed();
        let hr = (*context).Map(readable, 0, D3D11_MAP_READ, 0, &mut memory);
        if FAILED(hr) {
            bail!("the smaller picture cannot be read: {hr:#x}");
        }
        self.mapped = true;
        if memory.pData.is_null() {
            bail!("the smaller picture is not in memory");
        }
        Ok((memory.pData as *const u8, memory.RowPitch as i32))
    }

    /// What `read` returned may not be read any more. Does nothing if there is nothing.
    ///
    /// 之后不能再读 `read` 返回的内存；没有映射时什么也不做。
    ///
    /// # Safety
    /// `context` is the one given to `read`, live.
    ///
    /// 安全性：`context` 就是给 `read` 的那个，并且存活。
    pub unsafe fn unmap(&mut self, context: *mut ID3D11DeviceContext) {
        if mem::take(&mut self.mapped) {
            (*context).Unmap(self.readable.0 as *mut _, 0);
        }
    }
}

fn rect(size: (usize, usize)) -> RECT {
    RECT {
        left: 0,
        top: 0,
        right: size.0 as _,
        bottom: size.1 as _,
    }
}

/// Takes over the reference that a call gave out, which had the result `hr`.
/// 接管某次调用给出的引用，`hr` 是那次调用的结果。
fn made<T>(hr: HRESULT, object: *mut T, what: &str) -> ResultType<ComPtr<T>> {
    let object = ComPtr(object);
    if FAILED(hr) || object.is_null() {
        bail!("cannot get {what}: {hr:#x}");
    }
    Ok(object)
}

/// # Safety
/// `object` is live.
///
/// 安全性：`object` 必须存活。
unsafe fn query<T: Interface>(object: *mut IUnknown, what: &str) -> ResultType<ComPtr<T>> {
    let mut out: *mut T = ptr::null_mut();
    let hr = (*object).QueryInterface(&T::uuidof(), &mut out as *mut *mut T as *mut *mut _);
    made(hr, out, what)
}

#[cfg(test)]
mod tests {
    use super::super::{tests::capturer, Capturer, CapturerGDI};
    use super::*;
    use crate::{common::qrd_output_size, Frame, TraitPixelBuffer};
    use std::{
        cell::{Cell, RefCell},
        time::Instant,
    };
    use winapi::shared::{
        dxgi::IDXGIResource,
        dxgi1_2::DXGI_OUTDUPL_FRAME_INFO,
        guiddef::GUID,
        minwindef::UINT,
        winerror::{
            DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_DEVICE_HUNG, DXGI_ERROR_DEVICE_REMOVED,
            DXGI_ERROR_DEVICE_RESET, DXGI_ERROR_DRIVER_INTERNAL_ERROR, DXGI_ERROR_WAIT_TIMEOUT,
            E_FAIL, E_NOINTERFACE, S_OK,
        },
    };

    type Table = [usize; 80];
    const PITCH: usize = 32;

    /// A graphics card for tests: it counts the objects that are alive, writes down what it is told, and
    /// fails when asked to.
    ///
    /// 测试用的假显卡：数还活着的对象，记下每次调用，并可指定第几次调用失败。
    struct Card {
        live: Cell<i32>,
        did: RefCell<Vec<String>>,
        /// So many calls that can fail until one does.
        fail_in: Cell<Option<usize>>,
        turns: Cell<bool>,
        /// What the duplication says instead of giving a picture.
        no_picture: Cell<HRESULT>,
        /// `GetDeviceRemovedReason`.
        removed: Cell<HRESULT>,
        pixels: [u8; PITCH * 4],
    }

    #[repr(C)]
    struct Object {
        table: *const Table,
        card: *const Card,
        refs: i32,
        size: (UINT, UINT),
        staging: bool,
        mapped: bool,
        /// Of the duplication.
        frame: *mut Object,
    }

    impl Card {
        fn new() -> Box<Card> {
            Box::new(Card {
                live: Cell::new(0),
                did: Default::default(),
                fail_in: Cell::new(None),
                turns: Cell::new(true),
                no_picture: Cell::new(S_OK),
                removed: Cell::new(S_OK),
                pixels: [7; PITCH * 4],
            })
        }

        fn object(&self, functions: &[(usize, usize)]) -> *mut Object {
            let mut table: Table = [unexpected as usize; 80];
            table[..3].copy_from_slice(&[interface as usize, add as usize, release as usize]);
            for (at, f) in functions {
                table[*at] = *f;
            }
            self.live.set(self.live.get() + 1);
            Box::into_raw(Box::new(Object {
                table: Box::leak(Box::new(table)),
                card: self,
                refs: 1,
                size: (0, 0),
                staging: false,
                mapped: false,
                frame: ptr::null_mut(),
            }))
        }

        // The numbers are the places of the functions in the interfaces of Windows.
        // 数字是各函数在 Windows 接口里的位置。
        fn device(&self) -> *mut Object {
            self.object(&[
                (5, create_texture as usize),
                (39, removed as usize),
                (40, give_context as usize),
            ])
        }

        fn context(&self) -> *mut Object {
            self.object(&[
                (14, map as usize),
                (15, unmap as usize),
                (47, copy as usize),
            ])
        }

        fn texture(&self, size: (UINT, UINT)) -> *mut Object {
            let res = self.object(&[(10, describe as usize)]);
            // SAFETY: just made.
            unsafe { (*res).size = size };
            res
        }

        fn duplication(&self, frame: *mut Object) -> *mut Object {
            let res = self.object(&[
                (8, acquire as usize),
                (12, map_surface as usize),
                (13, end as usize),
                (14, end as usize),
            ]);
            // SAFETY: just made.
            unsafe { (*res).frame = frame };
            res
        }

        fn note(&self, what: impl ToString) {
            self.did.borrow_mut().push(what.to_string());
        }

        fn may_fail(&self, what: &str) -> HRESULT {
            self.note(what);
            match self.fail_in.get() {
                Some(0) => {
                    self.note("failed");
                    E_FAIL
                }
                Some(n) => {
                    self.fail_in.set(Some(n - 1));
                    S_OK
                }
                None => S_OK,
            }
        }

        fn take(&self) -> Vec<String> {
            self.did.take()
        }

        fn count(&self, what: &str) -> usize {
            self.did.borrow().iter().filter(|d| *d == what).count()
        }
    }

    // SAFETY, for all below: they are only called through the tables above, with objects of `Card::object`
    // whose card is alive.
    // SAFETY（以下各函数）：只会经上面的函数表调用，对象都由 `Card::object` 建立，显卡还活着。
    unsafe extern "system" fn unexpected() -> HRESULT {
        eprintln!("a function nobody should call");
        std::process::abort()
    }

    unsafe extern "system" fn add(this: *mut Object) -> u32 {
        (*this).refs += 1;
        (*this).refs as _
    }

    unsafe extern "system" fn release(this: *mut Object) -> u32 {
        assert!((*this).refs > 0);
        (*this).refs -= 1;
        let left = (*this).refs;
        if left == 0 {
            let live = &(*(*this).card).live;
            live.set(live.get() - 1);
            drop(Box::from_raw(this));
        }
        left as _
    }

    unsafe extern "system" fn interface(
        this: *mut Object,
        id: *const GUID,
        out: *mut *mut Object,
    ) -> HRESULT {
        let card = &*(*this).card;
        let is = |other: GUID| {
            (*id).Data1 == other.Data1 && (*id).Data2 == other.Data2 && (*id).Data4 == other.Data4
        };
        let (what, functions): (_, Vec<(usize, usize)>) = if is(ID3D11Texture2D::uuidof()) {
            add(this);
            *out = this;
            return S_OK;
        } else if is(ID3D11VideoDevice::uuidof()) {
            (
                "video device",
                vec![
                    (4, create_processor as usize),
                    (8, create_input as usize),
                    (9, create_output as usize),
                    (10, create_enumerator as usize),
                ],
            )
        } else if is(ID3D11VideoContext1::uuidof()) {
            (
                "video context",
                vec![
                    (27, format_or_auto as usize),
                    (30, source as usize),
                    (31, dest as usize),
                    (37, format_or_auto as usize),
                    (53, blt as usize),
                    (63, rotate as usize),
                    (70, output_colours as usize),
                    (74, stream_colours as usize),
                ],
            )
        } else {
            return E_NOINTERFACE;
        };
        let hr = card.may_fail(what);
        if hr == S_OK {
            *out = card.object(&functions);
        }
        hr
    }

    unsafe extern "system" fn removed(this: *mut Object) -> HRESULT {
        (*(*this).card).removed.get()
    }

    unsafe extern "system" fn give_context(this: *mut Object, out: *mut *mut Object) {
        *out = (*(*this).card).context();
    }

    unsafe fn give(
        this: *mut Object,
        out: *mut *mut Object,
        what: &str,
        functions: &[(usize, usize)],
    ) -> HRESULT {
        let card = &*(*this).card;
        let hr = card.may_fail(what);
        if hr == S_OK {
            *out = card.object(functions);
        }
        hr
    }

    unsafe extern "system" fn create_enumerator(
        this: *mut Object,
        desc: *const D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
        out: *mut *mut Object,
    ) -> HRESULT {
        let d = &*desc;
        let sizes = (d.InputWidth, d.InputHeight, d.OutputWidth, d.OutputHeight);
        (*(*this).card).note(format!("{sizes:?} usage {}", d.Usage));
        let functions = [(8, check_format as usize), (9, caps as usize)];
        give(this, out, "enumerator", &functions)
    }

    unsafe extern "system" fn check_format(this: *mut Object, _: UINT, f: *mut UINT) -> HRESULT {
        *f = 3;
        (*(*this).card).may_fail("check format")
    }

    unsafe extern "system" fn caps(
        this: *mut Object,
        caps: *mut D3D11_VIDEO_PROCESSOR_CAPS,
    ) -> HRESULT {
        if (*(*this).card).turns.get() {
            (*caps).FeatureCaps = D3D11_VIDEO_PROCESSOR_FEATURE_CAPS_ROTATION;
        }
        (*(*this).card).may_fail("caps")
    }

    unsafe extern "system" fn create_processor(
        this: *mut Object,
        _: *mut Object,
        _: UINT,
        out: *mut *mut Object,
    ) -> HRESULT {
        give(this, out, "processor", &[])
    }

    unsafe extern "system" fn create_input(
        this: *mut Object,
        _: *mut Object,
        _: *mut Object,
        _: *const c_void,
        out: *mut *mut Object,
    ) -> HRESULT {
        give(this, out, "input view", &[])
    }

    unsafe extern "system" fn create_output(
        this: *mut Object,
        _: *mut Object,
        _: *mut Object,
        _: *const c_void,
        out: *mut *mut Object,
    ) -> HRESULT {
        give(this, out, "output view", &[])
    }

    unsafe extern "system" fn create_texture(
        this: *mut Object,
        desc: *const D3D11_TEXTURE2D_DESC,
        _: *const c_void,
        out: *mut *mut Object,
    ) -> HRESULT {
        let (card, d) = (&*(*this).card, &*desc);
        let staging = d.Usage == D3D11_USAGE_STAGING;
        if staging {
            assert_eq!((d.BindFlags, d.CPUAccessFlags), (0, D3D11_CPU_ACCESS_READ));
        }
        let hr = card.may_fail(if staging { "staging" } else { "texture" });
        if hr == S_OK {
            *out = card.texture((d.Width, d.Height));
            (**out).staging = staging;
        }
        hr
    }

    unsafe extern "system" fn describe(this: *mut Object, desc: *mut D3D11_TEXTURE2D_DESC) {
        ((*desc).Width, (*desc).Height) = (*this).size;
        (*desc).Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    }

    unsafe extern "system" fn format_or_auto(_: *mut Object, _: *mut Object, _: UINT, _: UINT) {}

    unsafe extern "system" fn stream_colours(_: *mut Object, _: *mut Object, _: UINT, c: UINT) {
        assert_eq!(c, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709);
    }

    unsafe extern "system" fn output_colours(_: *mut Object, _: *mut Object, c: UINT) {
        assert_eq!(c, DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709);
    }

    unsafe extern "system" fn source(
        this: *mut Object,
        _: *mut Object,
        _: UINT,
        _: i32,
        r: *const RECT,
    ) {
        (*(*this).card).note(format!("source {}x{}", (*r).right, (*r).bottom));
    }

    unsafe extern "system" fn dest(
        this: *mut Object,
        _: *mut Object,
        _: UINT,
        _: i32,
        r: *const RECT,
    ) {
        (*(*this).card).note(format!("dest {}x{}", (*r).right, (*r).bottom));
    }

    unsafe extern "system" fn rotate(
        this: *mut Object,
        _: *mut Object,
        _: UINT,
        _: i32,
        turn: UINT,
    ) -> HRESULT {
        (*(*this).card).may_fail(&format!("turn {turn}"))
    }

    unsafe extern "system" fn blt(
        this: *mut Object,
        _: *mut Object,
        _: *mut Object,
        _: UINT,
        streams: UINT,
        stream: *const D3D11_VIDEO_PROCESSOR_STREAM,
    ) -> HRESULT {
        assert!(streams == 1 && !(*stream).pInputSurface.is_null());
        (*(*this).card).may_fail("blt")
    }

    unsafe extern "system" fn copy(this: *mut Object, to: *mut Object, from: *mut Object) {
        assert_eq!((*to).size, (*from).size);
        assert!(!(*to).mapped);
        (*(*this).card).note("copy");
    }

    unsafe extern "system" fn map(
        this: *mut Object,
        texture: *mut Object,
        _: UINT,
        how: UINT,
        _: UINT,
        out: *mut D3D11_MAPPED_SUBRESOURCE,
    ) -> HRESULT {
        assert!((*texture).staging && !(*texture).mapped && how == D3D11_MAP_READ);
        let card = &*(*this).card;
        let hr = card.may_fail("map");
        if hr == S_OK {
            (*texture).mapped = true;
            (*out).pData = card.pixels.as_ptr() as _;
            (*out).RowPitch = PITCH as _;
        }
        hr
    }

    unsafe extern "system" fn unmap(this: *mut Object, texture: *mut Object, _: UINT) {
        assert!((*texture).mapped);
        (*texture).mapped = false;
        (*(*this).card).note("unmap");
    }

    unsafe extern "system" fn acquire(
        this: *mut Object,
        _: UINT,
        info: *mut DXGI_OUTDUPL_FRAME_INFO,
        out: *mut *mut IDXGIResource,
    ) -> HRESULT {
        let no_picture = (*(*this).card).no_picture.get();
        if no_picture != S_OK {
            return no_picture;
        }
        *(*info).LastPresentTime.QuadPart_mut() = 1;
        (*info).AccumulatedFrames = 1;
        add((*this).frame);
        *out = (*this).frame as _;
        S_OK
    }

    unsafe extern "system" fn map_surface(
        this: *mut Object,
        rect: *mut winapi::shared::dxgi::DXGI_MAPPED_RECT,
    ) -> HRESULT {
        let card = &*(*this).card;
        card.note("full size");
        (*rect).Pitch = PITCH as _;
        (*rect).pBits = card.pixels.as_ptr() as _;
        S_OK
    }

    unsafe extern "system" fn end(_: *mut Object) -> HRESULT {
        S_OK
    }

    /// A capturer of a display of 4 x 2 on `card`, whose memory of failures nobody else has.
    /// The pictures have `size`.
    fn capture(card: &Card, size: (UINT, UINT), id: u32) -> Capturer {
        let frame = card.texture(size);
        // It keeps the reference that `texture` gave out: it is alive until the end of the test.
        let mut c = capturer(card.duplication(frame) as *mut _, true);
        c.device = ComPtr(card.device() as *mut _);
        c.context = ComPtr(card.context() as *mut _);
        c.adapter_desc1.AdapterLuid.LowPart = id;
        c
    }

    fn pixels(c: &mut Capturer) -> (usize, usize, Vec<usize>, usize) {
        match c.frame(1).unwrap() {
            Frame::PixelBuffer(b) => (b.width(), b.height(), b.stride(), b.data().len()),
            Frame::Texture(_) => panic!("a texture"),
        }
    }

    const FULL: (usize, usize, usize, usize) = (4, 2, PITCH, PITCH * 2);

    fn is_full(p: (usize, usize, Vec<usize>, usize)) -> bool {
        (p.0, p.1, p.2[0], p.3) == FULL
    }

    #[test]
    fn qrd_small_pictures_in_memory() {
        let card = Card::new();
        let mut c = capture(&card, (4, 2), 101);
        assert_eq!(c.output_size(), None);
        assert!(is_full(pixels(&mut c)));
        assert!(c.set_output_size(Some((2, 2))));
        assert_eq!(c.output_size(), Some((2, 2)));
        card.take();
        for _ in 0..3 {
            assert_eq!(pixels(&mut c), (2, 2, vec![PITCH], PITCH * 2));
        }
        // Per picture nothing is made but the view of the input.
        // 每张画面只新建输入视图。
        assert_eq!(card.count("staging"), 1);
        assert_eq!(card.count("texture") + card.count("output view"), 0);
        assert_eq!(card.count("input view"), 3);
        assert_eq!((card.count("map"), card.count("unmap")), (3, 2));
        assert_eq!(card.count("full size"), 0);
        // Back to the full size, and to it by name.
        assert!(c.set_output_size(None));
        assert_eq!(card.count("unmap"), 3);
        assert_eq!(c.output_size(), None);
        assert!(is_full(pixels(&mut c)));
        assert!(c.set_output_size(Some((4, 2))));
        assert_eq!(c.output_size(), None);
        assert!(is_full(pixels(&mut c)));
        c.set_output_size(Some((2, 2)));
        pixels(&mut c);
        drop(c);
        // The picture on the screen.
        assert_eq!(card.live.get(), 1);
    }

    #[cfg(feature = "vram")]
    #[test]
    fn qrd_small_pictures_as_texture() {
        let card = Card::new();
        let mut c = capture(&card, (4, 2), 102);
        c.set_output_texture(true);
        c.keep_texture(true);
        let texture = |c: &mut Capturer| match c.frame(1).unwrap() {
            // SAFETY: all textures here are of `Card::texture`, and alive.
            Frame::Texture((t, 0)) => (t, unsafe { (*(t as *mut Object)).size }),
            _ => panic!("not that"),
        };
        assert_eq!(texture(&mut c).1, (4, 2));
        assert!(c.kept_texture().is_some());
        assert!(c.set_output_size(Some((2, 2))));
        // That one has the old size.
        assert!(c.kept_texture().is_none());
        card.take();
        let first = texture(&mut c);
        assert_eq!(first.1, (2, 2));
        assert_eq!(texture(&mut c), first);
        let kept = c.kept_texture().unwrap();
        // SAFETY: as above.
        assert_eq!(unsafe { (*(kept as *mut Object)).size }, (2, 2));
        assert_ne!(kept, first.0);
        // The one to keep, once.
        assert_eq!((card.count("texture"), card.count("staging")), (1, 0));
        // From one kind to the other and back.
        c.set_output_texture(false);
        assert_eq!(pixels(&mut c).0, 2);
        c.set_output_texture(true);
        assert_eq!(texture(&mut c), first);
        c.set_output_texture(false);
        assert_eq!(pixels(&mut c).0, 2);
        drop(c);
        assert_eq!(card.live.get(), 1);
    }

    /// The display stands: Windows gives 2 x 4, the user sees 4 x 2.
    #[test]
    fn qrd_small_pictures_are_turned() {
        for (rotation, turn) in [(2, 1), (4, 3)] {
            let card = Card::new();
            let mut c = capture(&card, (2, 4), 103);
            c.display.desc.Rotation = rotation;
            card.take();
            assert!(c.set_output_size(Some((4, 2))));
            assert_eq!(c.output_size(), None);
            assert!(c.set_output_size(Some((2, 2))));
            let did = card.take();
            let has = |what: String| assert!(did.contains(&what), "{}: {:?}", what, did);
            has("(2, 4, 2, 2) usage 2".to_owned());
            has("source 2x4".to_owned());
            has("dest 2x2".to_owned());
            has(format!("turn {turn}"));
            assert_eq!(pixels(&mut c), (2, 2, vec![PITCH], PITCH * 2));
            // A card that cannot do it.
            card.turns.set(false);
            assert!(!c.set_output_size(Some((2, 2))));
            assert_eq!(c.output_size(), None);
        }
    }

    #[test]
    fn qrd_small_pictures_are_refused() {
        let card = Card::new();
        let mut c = capture(&card, (4, 2), 104);
        for size in [(0, 0), (0, 2), (2, 1), (3, 2), (6, 2), (4, 4)] {
            assert!(c.set_output_size(Some((2, 2))));
            // It does not stay at the size before.
            assert!(!c.set_output_size(Some(size)), "{:?}", size);
            assert_eq!(c.output_size(), None);
            assert!(is_full(pixels(&mut c)));
        }
        drop(c);
        // No duplication, no device.
        let mut c = capturer(ptr::null_mut(), true);
        assert!(!c.set_output_size(Some((2, 2))));
        assert!(c.set_output_size(None));
    }

    /// GDI gives the full size, and says so; without it the pictures are small again.
    #[test]
    fn qrd_small_pictures_and_gdi() {
        let card = Card::new();
        let mut c = capture(&card, (4, 2), 105);
        assert!(c.set_output_size(Some((2, 2))));
        c.gdi_capturer = Some(CapturerGDI::nothing(4, 2));
        assert_eq!(c.output_size(), None);
        c.cancel_gdi();
        assert_eq!(c.output_size(), Some((2, 2)));
        assert_eq!(pixels(&mut c).0, 2);
        c.gdi_capturer = Some(CapturerGDI::nothing(4, 2));
        assert!(!c.set_output_size(Some((2, 2))));
        // GDI gives these.
        assert!(c.set_output_size(Some((4, 2))));
        assert_eq!(c.output_size(), None);
        c.cancel_gdi();
        assert_eq!(c.output_size(), None);
        assert!(is_full(pixels(&mut c)));
    }

    /// Whatever fails, nothing is left over, and the pictures are as large as the display.
    ///
    /// 不管哪一步失败，都不留下没释放的对象，画面仍是显示器尺寸。
    #[test]
    fn qrd_small_pictures_that_cannot_be_made() {
        let (card, mut id) = (Card::new(), 1000);
        let mut works = 0;
        while works == 0 {
            let mut c = capture(&card, (2, 4), id);
            c.display.desc.Rotation = 2;
            let before = card.live.get();
            card.fail_in.set(Some(id as usize - 1000));
            if c.set_output_size(Some((2, 2))) {
                works = id - 1000;
            } else {
                assert_eq!(card.live.get(), before, "{:?}", card.did.borrow());
                assert_eq!(c.output_size(), None);
            }
            card.fail_in.set(None);
            card.take();
            id += 1;
        }
        // The two interfaces, the enumerator, the format, the caps, the processor, the texture, its
        // view and the turning.
        assert_eq!(works, 9);
    }

    /// A picture that fails is an error and not one of another size. Too many of them, and the card is
    /// not used for this for a while, also by the next capturer.
    ///
    /// 失败的那一张要报错，不能给出别的尺寸。失败太多次，这块显卡就停用一段时间，对下一个采集器也一样。
    #[test]
    fn qrd_small_pictures_that_fail() {
        let card = Card::new();
        // The input view and the processor; the texture to read and the mapping.
        for fails_at in 0..4 {
            let id = 200 + fails_at as u32;
            let mut c = capture(&card, (4, 2), id);
            assert!(c.set_output_size(Some((2, 2))));
            let before = card.live.get();
            card.fail_in.set(Some(fails_at));
            for _ in 0..3 {
                let e = c.frame(1).err().unwrap();
                assert_eq!(e.kind(), std::io::ErrorKind::Other);
            }
            card.fail_in.set(None);
            // The texture to read stays once it is there.
            let kept = (fails_at == 3) as i32;
            assert_eq!(card.live.get(), before + kept);
            // This one may go on.
            assert_eq!(pixels(&mut c).0, 2);
            let mut c = capture(&card, (4, 2), id);
            assert!(!c.set_output_size(Some((2, 2))));
            assert!(is_full(pixels(&mut c)));
            assert!(!qrd_output_size::failures().may_try(id as _, Instant::now()));
        }
    }

    /// The duplication opens and gives no picture, so the host uses GDI, sees the full size and begins
    /// anew: not for ever. Nor does it count what is no failure of the smaller size.
    ///
    /// 桌面复制能打开却不给画面，被控端改用 GDI，发现是原尺寸又重新开始：不能没完没了。与缩小无关的不能算进去。
    #[test]
    fn qrd_small_pictures_that_never_come() {
        let may_try = |id| qrd_output_size::failures().may_try(id as _, Instant::now());
        let begin = |card: &Card, id| {
            let mut c = capture(card, (4, 2), id);
            assert!(c.set_output_size(Some((2, 2))));
            c
        };
        let none = [DXGI_ERROR_WAIT_TIMEOUT, DXGI_ERROR_ACCESS_LOST];
        for (texture, id) in [(false, 300), (true, 301)] {
            let card = Card::new();
            // Good pictures before it, or none asked for: as often as you like.
            // 之前有过正常画面，或者根本没要过画面：多少次都不算。
            for n in 0..10 {
                let mut c = begin(&card, id);
                c.output_texture = texture;
                if n % 2 == 0 {
                    c.frame(1).unwrap();
                    card.no_picture.set(DXGI_ERROR_ACCESS_LOST);
                    assert!(c.frame(1).is_err());
                    card.no_picture.set(S_OK);
                }
                c.set_gdi();
            }
            for n in 0..3 {
                assert!(may_try(id));
                let mut c = begin(&card, id);
                c.output_texture = texture;
                card.no_picture.set(none[n % 2]);
                for _ in 0..5 {
                    assert!(c.frame(1).is_err());
                }
                // Counted once, however often it is said.
                // 说多少次都只算一次。
                c.set_gdi();
                c.set_gdi();
                card.no_picture.set(S_OK);
            }
            assert!(!may_try(id));
            let mut c = capture(&card, (4, 2), id);
            assert!(c.scaling_paused());
            assert!(!c.set_output_size(Some((2, 2))));
            assert!(is_full(pixels(&mut c)));
        }
    }

    /// One failure is one, although GDI is used because of it.
    /// 一次失败只算一次，尽管随后改用了 GDI。
    #[test]
    fn qrd_small_pictures_count_a_failure_once() {
        let (card, id) = (Card::new(), 302);
        for n in 1..=3 {
            let mut c = capture(&card, (4, 2), id);
            assert!(c.set_output_size(Some((2, 2))));
            card.fail_in.set(Some(0));
            assert!(c.frame(1).is_err());
            card.fail_in.set(None);
            c.set_gdi();
            assert_eq!(c.scaling_paused(), n == 3);
        }
    }

    /// The device is gone, as when the driver is updated: that says nothing about the smaller size.
    /// 设备没了，例如正在更新驱动：这与缩小画面无关。
    #[test]
    fn qrd_small_pictures_and_a_device_that_is_gone() {
        let (card, id) = (Card::new(), 303);
        for n in 0..12 {
            let mut c = capture(&card, (4, 2), id);
            if n % 3 == 0 {
                card.removed.set(DXGI_ERROR_DEVICE_REMOVED);
                card.fail_in.set(Some(0));
                assert!(!c.set_output_size(Some((2, 2))));
            } else {
                assert!(c.set_output_size(Some((2, 2))));
                card.removed.set(DXGI_ERROR_DEVICE_REMOVED);
                if n % 3 == 1 {
                    card.fail_in.set(Some(0));
                } else {
                    card.no_picture.set(DXGI_ERROR_DEVICE_REMOVED);
                }
                assert!(c.frame(1).is_err());
                c.set_gdi();
            }
            assert!(!c.scaling_paused());
            card.removed.set(S_OK);
            card.fail_in.set(None);
            card.no_picture.set(S_OK);
        }
    }

    /// Commands that hang the card or its driver do count, also when Windows says so only with a later
    /// picture; other reasons for a device that is gone do not.
    ///
    /// 让显卡或驱动卡死的要算，哪怕系统到后面取画面时才报出来；设备消失的其他原因不算。
    #[test]
    fn qrd_small_pictures_that_hang_the_card() {
        let reasons = [
            (DXGI_ERROR_DEVICE_HUNG, true),
            (DXGI_ERROR_DRIVER_INTERNAL_ERROR, true),
            (DXGI_ERROR_DEVICE_REMOVED, false),
            (DXGI_ERROR_DEVICE_RESET, false),
        ];
        let mut id = 310;
        for &(reason, counts) in &reasons {
            for &in_scaler in &[true, false] {
                let card = Card::new();
                id += 1;
                for n in 1..=3 {
                    let mut c = capture(&card, (4, 2), id);
                    assert!(c.set_output_size(Some((2, 2))));
                    c.frame(1).unwrap();
                    card.removed.set(reason);
                    if in_scaler {
                        card.fail_in.set(Some(0));
                    } else {
                        card.no_picture.set(DXGI_ERROR_ACCESS_LOST);
                    }
                    assert!(c.frame(1).is_err());
                    c.set_gdi();
                    c.set_gdi();
                    let what = format!("{reason:#x} {in_scaler} {n}");
                    assert_eq!(c.scaling_paused(), counts && n == 3, "{what}");
                    card.removed.set(S_OK);
                    card.fail_in.set(None);
                    card.no_picture.set(S_OK);
                }
            }
        }
    }

    /// The resolution changed: as with the full size, see `check_size`.
    #[test]
    fn qrd_small_pictures_of_another_display_size() {
        let card = Card::new();
        for texture in [false, true] {
            let mut c = capture(&card, (6, 4), 106);
            assert!(c.set_output_size(Some((2, 2))));
            c.output_texture = texture;
            card.take();
            for _ in 0..4 {
                let e = c.frame(1).err().unwrap();
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
            }
            assert_eq!(card.count("blt"), 0);
            // That is not the fault of the card.
            assert!(c.set_output_size(Some((2, 2))));
        }
    }
}
