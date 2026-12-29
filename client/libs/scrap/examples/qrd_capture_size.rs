//! QRDesk (doc 98): the screen of this computer captured at several sizes, by hand and on Windows only.
//!
//! `cargo run --release -p scrap --example qrd_capture_size --features hwcodec,vram -- [display=<n>]
//! [pictures=<n>] [<w>x<h> ...] [folder=<path>]`: which display (0 is the first), how many pictures of each
//! kind, which sizes (otherwise 3/4, 2/3, 1/2 and 1/3 of the display). Run it on the desktop, not over SSH.
//!
//! Each size is captured as a texture and into memory, with both ways of scaling (`Scaling`), and the full
//! size first, to compare. There is a pause before each picture, in which the graphics card may slow down:
//! the times compare with each other, they do not predict those of a session. A small square in the corner of the display changes its colour meanwhile, so
//! that there are new pictures. With `folder=` the last picture of each kind goes there (.ppm): THAT IS
//! WHAT IS ON THE SCREEN. Nothing else is written, and the settings of QRDesk, its other processes and the
//! network are not touched.
//!
//! 手工运行，只在 Windows 上有用：用几种尺寸采集本机屏幕，分别取纹理和内存画面，两种缩放方式都试，并先采原尺寸
//! 作对比。每张画面之前有停顿，显卡可能降频：各项用时可以互相比较，不代表实际控制时的用时。要在桌面上运行，不能经 SSH。可以指定显示器、每种采几张、哪些尺寸。运行时屏幕角上有个小方块不断变色，
//! 好让系统有新画面。给了 `folder=` 才把每种的最后一张存成 .ppm：里面就是屏幕上的内容。此外不写任何东西，不碰
//! QRDesk 的设置、其他进程和网络。

#[cfg(all(windows, feature = "vram"))]
fn main() -> hbb_common::ResultType<()> {
    sizes::run()
}

#[cfg(not(all(windows, feature = "vram")))]
fn main() {
    println!("Only on Windows, built with --features hwcodec,vram");
}

#[cfg(all(windows, feature = "vram"))]
mod sizes {
    use hbb_common::{
        anyhow::{anyhow, Context},
        bail,
        env_logger::{Builder, Env},
        ResultType,
    };
    use scrap::{
        dxgi::qrd_scaler::Scaling, Capturer, Display, Frame, TraitCapturer, TraitPixelBuffer,
    };
    use std::{
        ffi::c_void,
        fs::File,
        io::{BufWriter, ErrorKind, Write},
        mem,
        path::{Path, PathBuf},
        ptr,
        time::{Duration, Instant},
    };
    use winapi::{
        shared::{
            windef::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, HWND, RECT},
            winerror::{FAILED, S_OK},
        },
        um::{d3d11::*, unknwnbase::IUnknown, wingdi::*, winuser::*},
    };

    type Size = (usize, usize);

    const USAGE: &str =
        "usage: qrd_capture_size [display=<n>] [pictures=<n>] [<w>x<h> ...] [folder=<path>]\n\
         With folder= the pictures of the screen are saved there.";

    pub fn run() -> ResultType<()> {
        Builder::from_env(Env::default().default_filter_or("info")).init();
        let (mut number, mut pictures, mut sizes, mut folder) = (0, 30, vec![], None);
        for arg in std::env::args().skip(1) {
            let size = arg
                .split_once('x')
                .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
            if let Some(size) = size {
                sizes.push(size);
            } else if let Some(n) = arg.strip_prefix("display=") {
                number = n.parse().with_context(|| "which display")?;
            } else if let Some(n) = arg.strip_prefix("pictures=") {
                pictures = n.parse().with_context(|| "how many pictures")?;
            } else if let Some(path) = arg.strip_prefix("folder=").filter(|p| !p.is_empty()) {
                folder = Some(PathBuf::from(path));
            } else {
                bail!("unknown argument {arg:?}\n{USAGE}");
            }
        }
        if let Some(folder) = &folder {
            std::fs::create_dir_all(folder)?;
        }
        // Otherwise Windows tells this program other coordinates than those of the pictures.
        // 否则 Windows 给本程序的坐标与画面的像素对不上。
        // For each display by itself: they may have different scales. Windows before 1703 has only the other.
        // 按每个显示器分别计算，它们的缩放比例可能不同。1703 之前的 Windows 只有后一种。
        // SAFETY: a constant of Windows that is no real pointer.
        // SAFETY：参数是系统定义的常量，不是真的指针。
        unsafe {
            if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
                SetProcessDPIAware();
            }
        }
        let d = display(number)?;
        let (w, h) = (d.width(), d.height());
        println!("display {number}: {w}x{h} at {:?}", d.origin());
        if sizes.is_empty() {
            let part = |a, b| (w * a / b / 2 * 2, h * a / b / 2 * 2);
            sizes = vec![part(3, 4), part(2, 3), part(1, 2), part(1, 3)];
        }
        let square = Square::new(d.origin())?;
        let kinds = [Scaling::Normal, Scaling::Quality];
        for size in std::iter::once(None).chain(sizes.into_iter().map(Some)) {
            for &scaling in kinds.iter().take(1 + size.is_some() as usize) {
                for texture in [true, false] {
                    let c = Case {
                        size,
                        scaling,
                        texture,
                    };
                    if let Err(e) = c.run(number, pictures, &square, folder.as_deref()) {
                        println!("{}: FAILED: {e:?}", c.name());
                        if Capturer::new(display(number)?)?.scaling_paused() {
                            println!(
                                "STOPPED: the graphics card failed too often and is not asked for \
                                 smaller pictures for a while; run this again to try the rest"
                            );
                            return Ok(());
                        }
                    }
                }
            }
        }
        gdi(number, (w / 4 * 2, h / 4 * 2), &square)
    }

    fn display(number: usize) -> ResultType<Display> {
        let all = Display::all()?;
        let there = all.len();
        all.into_iter()
            .nth(number)
            .ok_or_else(|| anyhow!("no display {number}, there are {there}"))
    }

    /// GDI in between, as the host does it: the full size, which is said, and small again afterwards.
    /// 中途改用 GDI，与被控端的做法相同：应给出原尺寸并如实报告，之后恢复成小的。
    fn gdi(number: usize, size: Size, square: &Square) -> ResultType<()> {
        let mut c = Capturer::new(display(number)?)?;
        let works = c.set_output_size(Some(size));
        for step in ["duplication", "GDI", "duplication again"] {
            match step {
                "GDI" => println!("GDI can be used: {}", c.set_gdi()),
                "duplication again" => c.cancel_gdi(),
                _ => {}
            }
            let says = c.output_size();
            square.change();
            let (_, given) = next(&mut c, square)?;
            println!("asked for {size:?} ({works}), {step}: says {says:?}, gives {given:?}");
        }
        Ok(())
    }

    /// The next picture: how long it took to get, and its size. A texture is only announced then, so wait
    /// for the graphics card with `Case::run`.
    fn next(c: &mut Capturer, square: &Square) -> ResultType<(Duration, Size)> {
        let begin = Instant::now();
        loop {
            let start = Instant::now();
            match c.frame(Duration::from_millis(100)) {
                Ok(Frame::PixelBuffer(b)) => return Ok((start.elapsed(), (b.width(), b.height()))),
                Ok(Frame::Texture((t, rotation))) => {
                    if rotation != 0 {
                        bail!("the texture is still turned by {rotation}");
                    }
                    // SAFETY: just given out by the capturer, which is not used meanwhile.
                    // SAFETY：采集器刚给出的纹理，这期间没有人用采集器。
                    let desc = unsafe { describe(t) };
                    return Ok((start.elapsed(), (desc.Width as _, desc.Height as _)));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if begin.elapsed() > Duration::from_secs(5) {
                        bail!("no picture");
                    }
                    square.change();
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    struct Case {
        size: Option<Size>,
        scaling: Scaling,
        texture: bool,
    }

    impl Case {
        fn name(&self) -> String {
            let kind = if self.texture { "texture" } else { "memory" };
            match self.size {
                Some((w, h)) => format!("{w}x{h}-{:?}-{kind}", self.scaling).to_lowercase(),
                None => format!("full-{kind}"),
            }
        }

        fn run(
            &self,
            number: usize,
            pictures: usize,
            square: &Square,
            folder: Option<&Path>,
        ) -> ResultType<()> {
            let mut c = Capturer::new(display(number)?)?;
            if c.is_gdi() {
                bail!("only GDI can be used here");
            }
            c.set_scaling(self.scaling);
            let start = Instant::now();
            if !c.set_output_size(self.size) {
                bail!("the capturer does not give this size");
            }
            let making = start.elapsed();
            c.set_output_texture(self.texture);
            let card = Card::new(c.device().device)?;
            let (mut took, mut first, mut size) = (vec![], None, (0, 0));
            for _ in 0..=pictures {
                square.change();
                // Time for Windows to draw it: what is measured is not the waiting for a picture.
                // 给系统留出画出来的时间：要量的不是等画面的时间。
                std::thread::sleep(Duration::from_millis(40));
                let (time, given) = next(&mut c, square)?;
                size = given;
                // A picture in memory is there. The work on a texture has only been handed in.
                // 内存里的画面已经就绪；纹理的活只是刚交给显卡。
                let start = Instant::now();
                if self.texture {
                    card.wait()?;
                }
                let time = time + start.elapsed();
                if first.is_none() {
                    first = Some(time);
                } else {
                    took.push(time);
                }
            }
            let average = took.iter().sum::<Duration>() / took.len().max(1) as u32;
            println!(
                "{:28} gives {size:?}, says {:?}; made in {making:.1?}, first {:.1?}, average \
                 {average:.2?}, longest {:.1?}",
                self.name(),
                c.output_size(),
                first.unwrap_or_default(),
                took.iter().max().unwrap_or(&average),
            );
            if let Some(folder) = folder {
                square.change();
                self.save(
                    &mut c,
                    &card,
                    &folder.join(format!("{}.ppm", self.name())),
                    square,
                )?;
            }
            Ok(())
        }

        fn save(
            &self,
            c: &mut Capturer,
            card: &Card,
            file: &Path,
            square: &Square,
        ) -> ResultType<()> {
            let begin = Instant::now();
            loop {
                match c.frame(Duration::from_millis(100)) {
                    Ok(Frame::PixelBuffer(b)) => {
                        return write(file, b.data(), b.stride()[0], b.width(), b.height());
                    }
                    // SAFETY: just given out by the capturer, of its device, and not used meanwhile.
                    // SAFETY：采集器刚给出的纹理，属于它的设备，这期间没有人用采集器。
                    Ok(Frame::Texture((t, _))) => return unsafe { card.save(t, file) },
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if begin.elapsed() > Duration::from_secs(5) {
                            bail!("no picture to save");
                        }
                        square.change();
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }

    fn write(file: &Path, bgra: &[u8], stride: usize, w: usize, h: usize) -> ResultType<()> {
        let mut out = BufWriter::new(File::create(file)?);
        write!(out, "P6\n{w} {h}\n255\n")?;
        for line in bgra.chunks(stride).take(h) {
            for p in line[..w * 4].chunks_exact(4) {
                out.write_all(&[p[2], p[1], p[0]])?;
            }
        }
        Ok(out.flush()?)
    }

    /// # Safety
    /// `texture` is a live `ID3D11Texture2D`.
    ///
    /// 安全性：`texture` 是存活的 `ID3D11Texture2D`。
    unsafe fn describe(texture: *mut c_void) -> D3D11_TEXTURE2D_DESC {
        let mut desc = mem::zeroed();
        (*(texture as *mut ID3D11Texture2D)).GetDesc(&mut desc);
        desc
    }

    struct Com<T>(*mut T);

    impl<T> Drop for Com<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a live COM object, of which one reference is ours.
                // SAFETY：存活的 COM 对象，我们持有其中一个引用。
                unsafe { (*(self.0 as *mut IUnknown)).Release() };
            }
        }
    }

    /// The device of a capturer.
    struct Card {
        device: *mut ID3D11Device,
        context: Com<ID3D11DeviceContext>,
        query: Com<ID3D11Query>,
    }

    impl Card {
        /// It must not outlive the capturer.
        fn new(device: *mut c_void) -> ResultType<Self> {
            let device = device as *mut ID3D11Device;
            if device.is_null() {
                bail!("the capturer has no device");
            }
            // SAFETY: the device of a capturer that is alive; the out pointers are live locals.
            // SAFETY：采集器还在，设备有效；输出指针都是有效的局部变量。
            unsafe {
                let mut context = Com(ptr::null_mut());
                (*device).GetImmediateContext(&mut context.0);
                let event = D3D11_QUERY_DESC {
                    Query: D3D11_QUERY_EVENT,
                    MiscFlags: 0,
                };
                let mut query = Com(ptr::null_mut());
                let hr = (*device).CreateQuery(&event, &mut query.0);
                if FAILED(hr) || query.0.is_null() || context.0.is_null() {
                    bail!("cannot get the query: {hr:#x}");
                }
                Ok(Self {
                    device,
                    context,
                    query,
                })
            }
        }

        /// Until all that was handed in is done.
        fn wait(&self) -> ResultType<()> {
            let start = Instant::now();
            // SAFETY: both are live and of one device.
            // SAFETY：两者都有效且属于同一设备。
            unsafe {
                let query = self.query.0 as *mut ID3D11Asynchronous;
                (*self.context.0).End(query);
                loop {
                    let hr = (*self.context.0).GetData(query, ptr::null_mut(), 0, 0);
                    if hr == S_OK {
                        return Ok(());
                    }
                    if FAILED(hr) || start.elapsed() > Duration::from_secs(5) {
                        bail!("the graphics card does not answer: {hr:#x}");
                    }
                    std::thread::yield_now();
                }
            }
        }

        /// # Safety
        /// `texture` is a live `ID3D11Texture2D` of this device.
        ///
        /// 安全性：`texture` 是本设备上存活的 `ID3D11Texture2D`。
        unsafe fn save(&self, texture: *mut c_void, file: &Path) -> ResultType<()> {
            let mut desc = describe(texture);
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            desc.MiscFlags = 0;
            let mut copy = Com(ptr::null_mut());
            let hr = (*self.device).CreateTexture2D(&desc, ptr::null(), &mut copy.0);
            if FAILED(hr) || copy.0.is_null() {
                bail!("cannot get a texture to read: {hr:#x}");
            }
            let to = copy.0 as *mut ID3D11Resource;
            (*self.context.0).CopyResource(to, texture as *mut _);
            let mut memory: D3D11_MAPPED_SUBRESOURCE = mem::zeroed();
            let hr = (*self.context.0).Map(to, 0, D3D11_MAP_READ, 0, &mut memory);
            if FAILED(hr) || memory.pData.is_null() {
                bail!("cannot read the texture: {hr:#x}");
            }
            let (stride, w, h) = (memory.RowPitch as usize, desc.Width, desc.Height);
            let data = std::slice::from_raw_parts(memory.pData as *const u8, stride * h as usize);
            let res = write(file, data, stride, w as _, h as _);
            (*self.context.0).Unmap(to, 0);
            res
        }
    }

    /// A window of 16 x 16 in the corner of the display that changes its colour: without a change Windows
    /// has no new picture to give.
    struct Square(HWND, std::cell::Cell<bool>);

    impl Square {
        fn new((x, y): (i32, i32)) -> ResultType<Self> {
            let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            // SAFETY: a class that Windows has, and nothing but its name is a pointer.
            // SAFETY：用的是系统自带的窗口类，除了类名没有别的指针。
            let window = unsafe {
                CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                    class.as_ptr(),
                    ptr::null(),
                    WS_POPUP | WS_VISIBLE,
                    x,
                    y,
                    16,
                    16,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if window.is_null() {
                bail!("cannot make a window; is this the desktop of a user?");
            }
            Ok(Self(window, Default::default()))
        }

        fn change(&self) {
            self.1.set(!self.1.get());
            let grey = if self.1.get() { 255 } else { 0 };
            // SAFETY: our own window, on the thread that made it; the brush is not used by anything else.
            // SAFETY：自己的窗口，且就在创建它的线程上；画刷没有别处使用。
            unsafe {
                let mut message: MSG = mem::zeroed();
                while PeekMessageW(&mut message, ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    DispatchMessageW(&message);
                }
                let dc = GetDC(self.0);
                let brush = CreateSolidBrush(RGB(grey, grey, grey));
                let all = RECT {
                    left: 0,
                    top: 0,
                    right: 16,
                    bottom: 16,
                };
                FillRect(dc, &all, brush);
                DeleteObject(brush as _);
                ReleaseDC(self.0, dc);
                GdiFlush();
            }
        }
    }

    impl Drop for Square {
        fn drop(&mut self) {
            // SAFETY: our own window, on the thread that made it.
            // SAFETY：自己的窗口，且就在创建它的线程上。
            unsafe { DestroyWindow(self.0) };
        }
    }
}
