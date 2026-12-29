//! QRDesk (doc 97): what the texture encoders of this computer do, by hand and on Windows only.
//!
//! `cargo run --release -p scrap --example qrd_encoder_bench --features hwcodec,vram -- <folder>
//! [pictures] [h264 | h265]`: how many pictures of each size, and only the encoders of one codec.
//!
//! It runs the full check of the hardware codecs, and then lets each texture encoder that was found
//! encode moving pictures of several sizes, through the same `VRamEncoder` as the product, so one that is
//! too large for the encoder is made smaller first. The streams go to <folder>, and with each of them
//! the last picture as it was before (.ppm), to compare. Nothing of the screen is read. It does not
//! touch the settings of QRDesk, its other processes or the network. A driver that crashes takes this
//! program with it; the last line then says where.
//!
//! 手工运行，只在 Windows 上有用：先完整检测一遍硬件编解码，再让每个查到的纹理编码器编几种尺寸的活动画面。
//! 可以指定每种尺寸编几张、只测哪种编码。
//! 走的是产品里的 `VRamEncoder`，超过编码器上限的画面会先缩小。码流写到 <folder>，每条旁边还有编码前的最后一
//! 张画面（.ppm），供比较。不读屏幕，不碰 QRDesk 的设置、其他进程和网络。驱动崩溃时本程序也会随之退出，最后
//! 一行就是出事的地方。

#[cfg(all(windows, feature = "vram"))]
#[path = "../src/common/still_page.rs"]
#[allow(dead_code)]
mod still_page;

#[cfg(all(windows, feature = "vram"))]
fn main() -> hbb_common::ResultType<()> {
    bench::run()
}

#[cfg(not(all(windows, feature = "vram")))]
fn main() {
    println!("Only on Windows, built with --features hwcodec,vram");
}

#[cfg(all(windows, feature = "vram"))]
mod bench {
    use crate::still_page;
    use hbb_common::{
        anyhow::Context,
        bail,
        env_logger::{Builder, Env},
        message_proto::video_frame::Union,
        serde_json, ResultType,
    };
    use hwcodec::{common::DataFormat, vram::FeatureContext};
    use scrap::{
        codec::{EncoderApi, EncoderCfg},
        hwcodec::{check_available_hwcodec, HwCodecConfig},
        vram::{VRamEncoder, VRamEncoderConfig},
        AdapterDevice, EncodeInput,
    };
    use std::{
        ffi::c_void,
        fs::File,
        io::{BufWriter, Write},
        mem,
        path::Path,
        ptr,
        time::{Duration, Instant},
    };
    use winapi::{
        shared::{
            dxgi::*,
            dxgiformat::DXGI_FORMAT_B8G8R8A8_UNORM,
            dxgitype::DXGI_SAMPLE_DESC,
            winerror::{FAILED, S_OK},
        },
        um::{d3d11::*, d3dcommon::D3D_DRIVER_TYPE_UNKNOWN, unknwnbase::IUnknown, winnt::HRESULT},
        Interface,
    };

    const SIZES: [(usize, usize); 5] = [
        (1920, 1080),
        (2560, 1440),
        (3840, 2160),
        (5120, 2880),
        (2880, 5120),
    ];
    const PICTURES: usize = 30;
    /// Lines of text that go by with each picture.
    const STEP: usize = 20;
    /// The top of the picture does not move: these colours, side by side, each a known value.
    const COLOURS: [(&str, [u8; 3]); 8] = [
        ("white", [255, 255, 255]),
        ("black", [0, 0, 0]),
        ("grey", [128, 128, 128]),
        ("red", [255, 0, 0]),
        ("green", [0, 255, 0]),
        ("blue", [0, 0, 255]),
        ("yellow", [255, 255, 0]),
        ("skin", [224, 172, 105]),
    ];

    pub fn run() -> ResultType<()> {
        // To the console: `init_log` would write where QRDesk has its logs.
        // 只输出到控制台：`init_log` 会写进 QRDesk 的日志目录。
        // The times show how long an attempt at the full size took before it failed.
        // 时间精确到毫秒，可以看出按原尺寸尝试失败之前用了多久。
        Builder::from_env(Env::default().default_filter_or("info,hwcodec=debug"))
            .format_timestamp_millis()
            .init();
        let mut args = std::env::args().skip(1);
        let Some(folder) = args.next() else {
            bail!("usage: qrd_encoder_bench <folder> [pictures] [h264 | h265]");
        };
        let (mut pictures, mut only) = (PICTURES, None);
        for arg in args {
            match arg.as_str() {
                "h264" => only = Some(DataFormat::H264),
                "h265" => only = Some(DataFormat::H265),
                n => pictures = n.parse().with_context(|| "how many pictures")?,
            }
        }
        if pictures == 0 {
            bail!("no pictures");
        }
        let folder = Path::new(&folder);
        std::fs::create_dir_all(folder)?;

        let start = Instant::now();
        let found = check_available_hwcodec();
        println!("the full check took {:?}:\n{found}", start.elapsed());
        let found: HwCodecConfig = serde_json::from_str(&found)?;
        println!("texture encoders found: {}", found.vram_encode.len());
        for feature in &found.vram_encode {
            println!("  {feature:?}");
        }
        // All of it is out before an encoder is tried, which may crash.
        // 下面试编码器时可能崩溃，先把结果全部输出。
        std::io::stdout().flush()?;
        let colours: Vec<_> = COLOURS
            .iter()
            .map(|(name, [r, g, b])| format!("{name} {r},{g},{b}"))
            .collect();
        println!(
            "colours at the top, from the left (RGB): {}",
            colours.join("; ")
        );
        for feature in &found.vram_encode {
            if only.map_or(false, |only| only != feature.data_format) {
                continue;
            }
            for size in SIZES {
                if let Err(e) = encode(feature, size, pictures, folder) {
                    println!("{feature:?} {size:?}: FAILED: {e:?}");
                }
            }
        }
        Ok(())
    }

    fn encode(
        feature: &FeatureContext,
        (width, height): (usize, usize),
        pictures: usize,
        folder: &Path,
    ) -> ResultType<()> {
        println!("{feature:?} {width}x{height} ...");
        let screen = Screen::new(feature.luid, width, height, pictures)?;
        let start = Instant::now();
        let made = VRamEncoder::new(
            EncoderCfg::VRAM(VRamEncoderConfig {
                device: screen.adapter,
                width,
                height,
                quality: 0.67,
                feature: feature.clone(),
                keyframe_interval: None,
            }),
            false,
        );
        // With the attempt at the full size, if that failed and a smaller one was tried.
        // 按原尺寸失败、又按小尺寸试过的，两次都算在内。
        println!("VRamEncoder::new took {:.1?}", start.elapsed());
        let mut encoder = made?;
        let (w, h) = encoder.reduced_size().unwrap_or((width, height));
        let kind = match feature.data_format {
            DataFormat::H264 => "h264",
            DataFormat::H265 => "h265",
            _ => bail!("not a format of the texture encoders"),
        };
        let name = format!(
            "{:?}-{:?}-{:x}-{width}x{height}.{kind}",
            feature.driver, feature.vendor, feature.luid
        );
        let mut stream = BufWriter::new(File::create(folder.join(&name))?);
        let (mut took, mut bytes, mut keys, mut failed) = (vec![], 0, 0, 0);
        for n in 0..pictures {
            screen.show(n)?;
            let start = Instant::now();
            let vf = encoder.encode_to_message(
                EncodeInput::Texture((screen.given.0 as *mut c_void, 0)),
                n as i64 * 33,
            );
            took.push(start.elapsed());
            match vf.map(|vf| vf.union) {
                Ok(Some(Union::H264s(f))) | Ok(Some(Union::H265s(f))) => {
                    for f in &f.frames {
                        stream.write_all(&f.data)?;
                        bytes += f.data.len();
                        keys += f.key as usize;
                    }
                }
                Ok(_) => bail!("picture {n}: something else came out"),
                Err(e) => {
                    println!("picture {n} failed: {e:?}");
                    failed += 1;
                    // Each may take a second. The product gives up at once if the very first picture
                    // fails, and otherwise after three failures in a row (`handle_one_frame`). Here
                    // the first may fail too, to see whether the next ones work.
                    // 每次失败可能要等一秒。产品里第一张就失败会立即放弃，否则连续三次才放弃
                    // （`handle_one_frame`）。这里第一张失败也继续，看后面的行不行。
                    if failed >= 3 {
                        break;
                    }
                }
            }
        }
        stream.flush()?;
        screen.save(took.len() - 1, &folder.join(format!("{name}.last.ppm")))?;
        let average = took.iter().sum::<Duration>() / took.len() as u32;
        println!(
            "{name}: encoded as {w}x{h}, {} pictures, {failed} failed, {keys} key; \
             average {average:.1?}, longest {:.1?}, first {:.1?}; {bytes} bytes",
            took.len(),
            took.iter().max().unwrap_or(&average),
            took[0],
        );
        Ok(())
    }

    struct Com<T>(*mut T);

    impl<T> Drop for Com<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: one reference of ours to a live COM object, see `made`.
                // SAFETY：存活的 COM 对象，我们持有其中一个引用，见 `made`。
                unsafe { (*(self.0 as *mut IUnknown)).Release() };
            }
        }
    }

    fn made<T>(hr: HRESULT, object: *mut T, what: &str) -> ResultType<Com<T>> {
        let object = Com(object);
        if FAILED(hr) || object.0.is_null() {
            bail!("cannot get {what}: {hr:#x}");
        }
        Ok(object)
    }

    /// What stands for the screen: a texture like the one Windows gives out, and a long page that
    /// moves through it. The page is on the graphics card, so that `show` costs no time later.
    struct Screen {
        /// What is shown. Of `COLOURS` first, then of the page.
        given: Com<ID3D11Texture2D>,
        all: Com<ID3D11Texture2D>,
        query: Com<ID3D11Query>,
        context: Com<ID3D11DeviceContext>,
        /// It has the pointer of this in it.
        adapter: AdapterDevice,
        _device: Com<ID3D11Device>,
        width: usize,
        height: usize,
        /// The lines of `COLOURS`, and with the page below them the pixels of `all`.
        /// `COLOURS` 占的行数；它们加上下面的长页就是 `all` 的像素。
        top: usize,
        bgra: Vec<u8>,
    }

    impl Screen {
        fn new(luid: i64, width: usize, height: usize, pictures: usize) -> ResultType<Self> {
            let top = height / 10;
            // As long as a texture may be; from there on it goes back to the beginning.
            // 纹理最多这么高；页面走到头就从头再来。
            let lines = (height + pictures * STEP).min(D3D11_REQ_TEXTURE2D_U_OR_V_DIMENSION as _);
            let mut bgra = vec![255u8; width * lines * 4];
            for (n, p) in bgra[..width * top * 4].chunks_exact_mut(4).enumerate() {
                let [r, g, b] = COLOURS[n % width * COLOURS.len() / width].1;
                p[..3].copy_from_slice(&[b, g, r]);
            }
            let page = still_page::text(width, lines - top, 20);
            for (p, y) in bgra[width * top * 4..].chunks_exact_mut(4).zip(&page) {
                p[..3].fill(*y);
            }
            let adapter = adapter(luid)?;
            // SAFETY: all out pointers are live locals, `made` has checked what is used afterwards, and
            // `bgra` has the `lines` lines of `width` pixels that the texture is filled with.
            // SAFETY：输出指针都是有效的局部变量，之后用到的对象都经 `made` 检查过；`bgra` 有 `lines` 行、每行
            // `width` 个像素，正好填满纹理。
            unsafe {
                let mut desc: DXGI_ADAPTER_DESC1 = mem::zeroed();
                (*adapter.0).GetDesc1(&mut desc);
                // As the capturer makes its device.
                // 与采集器建设备的方式相同。
                let (mut device, mut context) = (ptr::null_mut(), ptr::null_mut());
                let hr = D3D11CreateDevice(
                    adapter.0 as *mut _,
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
                let (device, context) = (Com(device), Com(context));
                if FAILED(hr) || device.0.is_null() || context.0.is_null() {
                    bail!("cannot get a device: {hr:#x}");
                }
                let mut desc_all = D3D11_TEXTURE2D_DESC {
                    Width: width as _,
                    Height: lines as _,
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
                let data = D3D11_SUBRESOURCE_DATA {
                    pSysMem: bgra.as_ptr() as *const _,
                    SysMemPitch: (width * 4) as _,
                    SysMemSlicePitch: 0,
                };
                let mut all = ptr::null_mut();
                let hr = (*device.0).CreateTexture2D(&desc_all, &data, &mut all);
                let all = made(hr, all, "the page")?;
                desc_all.Height = height as _;
                let mut given = ptr::null_mut();
                let hr = (*device.0).CreateTexture2D(&desc_all, ptr::null(), &mut given);
                let given = made(hr, given, "the texture")?;
                let event = D3D11_QUERY_DESC {
                    Query: D3D11_QUERY_EVENT,
                    MiscFlags: 0,
                };
                let mut query = ptr::null_mut();
                let hr = (*device.0).CreateQuery(&event, &mut query);
                let query = made(hr, query, "the query")?;
                Ok(Self {
                    given,
                    all,
                    query,
                    context,
                    adapter: AdapterDevice {
                        device: device.0 as *mut _,
                        vendor_id: desc.VendorId,
                        luid,
                    },
                    _device: device,
                    width,
                    height,
                    top,
                    bgra,
                })
            }
        }

        /// The first line of the page that picture `n` shows.
        fn line(&self, n: usize) -> usize {
            let lines = self.bgra.len() / 4 / self.width;
            self.top + n * STEP % (lines - self.height + 1)
        }

        /// Puts picture `n` into `given`, and waits until the graphics card has done so: that is not
        /// the time of the encoder.
        ///
        /// 把第 `n` 张画面放进 `given`，并等显卡做完：这段时间不能算在编码器头上。
        fn show(&self, n: usize) -> ResultType<()> {
            let (top, line) = (self.top, self.line(n));
            let part = |from: usize, lines: usize| D3D11_BOX {
                left: 0,
                top: from as _,
                front: 0,
                right: self.width as _,
                bottom: (from + lines) as _,
                back: 1,
            };
            // SAFETY: all objects are live and of one device, and the parts are within both textures.
            // SAFETY：各对象都有效且属于同一设备，复制的区域都在两张纹理之内。
            unsafe {
                let (given, all) = (self.given.0 as *mut _, self.all.0 as *mut _);
                for (to, part) in [(0, part(0, top)), (top, part(line, self.height - top))] {
                    (*self.context.0).CopySubresourceRegion(given, 0, 0, to as _, 0, all, 0, &part);
                }
                let query = self.query.0 as *mut ID3D11Asynchronous;
                (*self.context.0).End(query);
                let start = Instant::now();
                loop {
                    // Without a flag this also sends off what is waiting.
                    // 不带标志时，也会把排队的命令发出去。
                    let hr = (*self.context.0).GetData(query, ptr::null_mut(), 0, 0);
                    if hr == S_OK {
                        return Ok(());
                    }
                    if FAILED(hr) || start.elapsed() > Duration::from_secs(5) {
                        bail!("the graphics card does not answer: {hr:#x}");
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }

        /// Picture `n` at its full size.
        fn save(&self, n: usize, file: &Path) -> ResultType<()> {
            let mut out = BufWriter::new(File::create(file)?);
            write!(out, "P6\n{} {}\n255\n", self.width, self.height)?;
            let pixels = |from: usize, lines: usize| {
                self.bgra[from * self.width * 4..][..lines * self.width * 4].chunks_exact(4)
            };
            for p in pixels(0, self.top).chain(pixels(self.line(n), self.height - self.top)) {
                out.write_all(&[p[2], p[1], p[0]])?;
            }
            Ok(out.flush()?)
        }
    }

    /// The graphics card with this LUID, as the check has named it.
    fn adapter(luid: i64) -> ResultType<Com<IDXGIAdapter1>> {
        // SAFETY: the out pointers are live locals, what is used was checked, and all-zero is valid
        // for the description.
        // SAFETY：输出指针都是有效的局部变量，用到的对象都检查过，描述结构全零合法。
        unsafe {
            let mut factory: *mut IDXGIFactory1 = ptr::null_mut();
            let hr = CreateDXGIFactory1(
                &IDXGIFactory1::uuidof(),
                &mut factory as *mut *mut _ as *mut *mut _,
            );
            let factory = made(hr, factory, "the factory")?;
            for n in 0.. {
                let mut found = ptr::null_mut();
                let hr = (*factory.0).EnumAdapters1(n, &mut found);
                let found = made(hr, found, "the graphics card of the encoder")?;
                let mut desc: DXGI_ADAPTER_DESC1 = mem::zeroed();
                (*found.0).GetDesc1(&mut desc);
                let id = desc.AdapterLuid;
                if (id.HighPart as i64) << 32 | id.LowPart as i64 == luid {
                    return Ok(found);
                }
            }
        }
        bail!("no graphics card {luid:x}")
    }
}
