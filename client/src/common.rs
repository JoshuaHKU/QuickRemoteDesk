use std::{
    collections::HashMap,
    future::Future,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex, RwLock},
    task::Poll,
};

use serde_json::{json, Map, Value};

#[cfg(not(target_os = "ios"))]
use hbb_common::whoami;
use hbb_common::{
    allow_err,
    anyhow::anyhow,
    async_recursion::async_recursion,
    bail, base64,
    bytes::Bytes,
    config::{self, keys, Config, LocalConfig, CONNECT_TIMEOUT, READ_TIMEOUT, RENDEZVOUS_PORT},
    futures::future::join_all,
    futures_util::future::poll_fn,
    get_version_number, log,
    message_proto::*,
    protobuf::{Enum, Message as _},
    rendezvous_proto::*,
    socket_client,
    sodiumoxide::crypto::{box_, secretbox, sign},
    tcp, timeout,
    tls::{get_cached_tls_accept_invalid_cert, get_cached_tls_type, upsert_tls_cache, TlsType},
    tokio::{
        self,
        net::UdpSocket,
        time::{Duration, Instant, Interval},
    },
    ResultType, Stream,
};

use crate::{
    hbbs_http::{create_http_client_async, get_url_for_tls},
    ui_interface::{get_api_server as ui_get_api_server, get_option, is_installed, set_option},
};

#[derive(Debug, Eq, PartialEq)]
pub enum GrabState {
    Ready,
    Run,
    Wait,
    Exit,
}

pub type NotifyMessageBox = fn(String, String, String, String) -> dyn Future<Output = ()>;

// the executable name of the portable version
pub const PORTABLE_APPNAME_RUNTIME_ENV_KEY: &str = "RUSTDESK_APPNAME";

pub const PLATFORM_WINDOWS: &str = "Windows";
pub const PLATFORM_LINUX: &str = "Linux";
pub const PLATFORM_MACOS: &str = "Mac OS";
pub const PLATFORM_ANDROID: &str = "Android";

/// LOCAL FORK: this machine's platform, as one of the constants above.
///
/// The codebase had the constants but no accessor -- every site that needed the
/// value cfg'd its own. Added for the device list, which reports it at
/// registration so the server can show a platform icon per device.
#[inline]
pub fn whoami_platform() -> String {
    #[cfg(target_os = "windows")]
    return PLATFORM_WINDOWS.to_owned();
    #[cfg(target_os = "macos")]
    return PLATFORM_MACOS.to_owned();
    #[cfg(target_os = "android")]
    return PLATFORM_ANDROID.to_owned();
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "android")))]
    return PLATFORM_LINUX.to_owned();
}

pub const TIMER_OUT: Duration = Duration::from_secs(1);
pub const DEFAULT_KEEP_ALIVE: i32 = 60_000;

const MIN_VER_MULTI_UI_SESSION: &str = "1.2.4";

pub mod input {
    pub const MOUSE_TYPE_MOVE: i32 = 0;
    pub const MOUSE_TYPE_DOWN: i32 = 1;
    pub const MOUSE_TYPE_UP: i32 = 2;
    pub const MOUSE_TYPE_WHEEL: i32 = 3;
    pub const MOUSE_TYPE_TRACKPAD: i32 = 4;
    /// Relative mouse movement type for gaming/3D applications.
    /// This type sends delta (dx, dy) values instead of absolute coordinates.
    /// NOTE: This is only supported by the Flutter client. The Sciter client (deprecated)
    /// does not support relative mouse mode due to:
    /// 1. Fixed send_mouse() function signature that doesn't allow type differentiation
    /// 2. Lack of pointer lock API in Sciter/TIS
    /// 3. No OS cursor control (hide/show/clip) FFI bindings in Sciter UI
    pub const MOUSE_TYPE_MOVE_RELATIVE: i32 = 5;

    /// Mask to extract the mouse event type from the mask field.
    /// The lower 3 bits contain the event type (MOUSE_TYPE_*), giving a valid range of 0-7.
    /// Currently defined types use values 0-5; values 6 and 7 are reserved for future use.
    pub const MOUSE_TYPE_MASK: i32 = 0x7;

    pub const MOUSE_BUTTON_LEFT: i32 = 0x01;
    pub const MOUSE_BUTTON_RIGHT: i32 = 0x02;
    pub const MOUSE_BUTTON_WHEEL: i32 = 0x04;
    pub const MOUSE_BUTTON_BACK: i32 = 0x08;
    pub const MOUSE_BUTTON_FORWARD: i32 = 0x10;
}

lazy_static::lazy_static! {
    pub static ref SOFTWARE_UPDATE_URL: Arc<Mutex<String>> = Default::default();
    pub static ref DEVICE_ID: Arc<Mutex<String>> = Default::default();
    pub static ref DEVICE_NAME: Arc<Mutex<String>> = Default::default();
    static ref PUBLIC_IPV6_ADDR: Arc<Mutex<(Option<SocketAddr>, Option<Instant>)>> = Default::default();
}

lazy_static::lazy_static! {
    // Is server process, with "--server" args
    static ref IS_SERVER: bool = std::env::args().nth(1) == Some("--server".to_owned());
    // Is server logic running. The server code can invoked to run by the main process if --server is not running.
    static ref SERVER_RUNNING: Arc<RwLock<bool>> = Default::default();
    static ref IS_MAIN: bool = std::env::args().nth(1).map_or(true, |arg| !arg.starts_with("--"));
    static ref IS_CM: bool = std::env::args().nth(1) == Some("--cm".to_owned()) || std::env::args().nth(1) == Some("--cm-no-ui".to_owned());
}

pub struct SimpleCallOnReturn {
    pub b: bool,
    pub f: Box<dyn Fn() + Send + 'static>,
}

impl Drop for SimpleCallOnReturn {
    fn drop(&mut self) {
        if self.b {
            (self.f)();
        }
    }
}

pub fn global_init() -> bool {
    #[cfg(target_os = "linux")]
    {
        if !crate::platform::linux::is_x11() {
            crate::server::wayland::init();
        }
    }
    true
}

pub fn global_clean() {}

#[inline]
pub fn set_server_running(b: bool) {
    *SERVER_RUNNING.write().unwrap() = b;
}

#[inline]
pub fn is_support_multi_ui_session(ver: &str) -> bool {
    is_support_multi_ui_session_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_multi_ui_session_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number(MIN_VER_MULTI_UI_SESSION)
}

/// QRD: the version this app claims in the peer protocol (LoginRequest and
/// PeerInfo `version`). The code ported from upstream turns features on or off
/// by the peer's version -- privacy mode >= 1.2.0, keyboard modes >= 1.2.0,
/// screenshot >= 1.4.0, relative mouse >= 1.4.5 and some 40 more -- and
/// QRDesk restarted its own numbering at 1.0.0, which failed every one of
/// those checks and silently turned the features off (QRDesk 1.0 b13).
/// This stays at the legacy app's 1.9.0, above every upstream threshold
/// (`protocol_version_covers_every_version_gate` checks that). QRDesk's own
/// version (`crate::VERSION`) is still what the rendezvous server, the
/// updater and the UI see.
///
/// 本应用在对端协议中声明的版本（LoginRequest 和 PeerInfo 的 `version`）。从上游移植的代码按对
/// 端版本开关约 40 项功能；QRDesk 自己的版本从 1.0.0 重新编号，会让这些判断全部不通过、功能悄悄
/// 消失。因此固定为高于上游所有门槛的 1.9.0（有测试核对）。服务端、更新程序和界面看到的仍是
/// `crate::VERSION`。
pub const PROTOCOL_VERSION: &str = "1.9.0";

#[inline]
#[cfg(feature = "unix-file-copy-paste")]
pub fn is_support_file_copy_paste(ver: &str) -> bool {
    is_support_file_copy_paste_num(hbb_common::get_version_number(ver))
}

#[inline]
#[cfg(feature = "unix-file-copy-paste")]
pub fn is_support_file_copy_paste_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number("1.3.8")
}

pub fn is_support_remote_print(ver: &str) -> bool {
    hbb_common::get_version_number(ver) >= hbb_common::get_version_number("1.3.9")
}

pub fn is_support_file_paste_if_macos(ver: &str) -> bool {
    hbb_common::get_version_number(ver) >= hbb_common::get_version_number("1.3.9")
}

#[inline]
pub fn is_support_screenshot(ver: &str) -> bool {
    is_support_multi_ui_session_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_screenshot_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number("1.4.0")
}

#[inline]
pub fn is_support_file_transfer_resume(ver: &str) -> bool {
    is_support_file_transfer_resume_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_file_transfer_resume_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number("1.4.2")
}

/// Minimum server version required for relative mouse mode support.
/// This constant must mirror Flutter's `kMinVersionForRelativeMouseMode` in `consts.dart`.
const MIN_VERSION_RELATIVE_MOUSE_MODE: &str = "1.4.5";

#[inline]
pub fn is_support_relative_mouse_mode(ver: &str) -> bool {
    is_support_relative_mouse_mode_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_relative_mouse_mode_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number(MIN_VERSION_RELATIVE_MOUSE_MODE)
}

// is server process, with "--server" args
#[inline]
pub fn is_server() -> bool {
    *IS_SERVER
}

#[inline]
pub fn need_fs_cm_send_files() -> bool {
    #[cfg(windows)]
    {
        is_server()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[inline]
pub fn is_main() -> bool {
    *IS_MAIN
}

#[inline]
pub fn is_cm() -> bool {
    *IS_CM
}

// Is server logic running.
#[inline]
pub fn is_server_running() -> bool {
    *SERVER_RUNNING.read().unwrap()
}

#[inline]
pub fn valid_for_numlock(evt: &KeyEvent) -> bool {
    if let Some(key_event::Union::ControlKey(ck)) = evt.union {
        let v = ck.value();
        (v >= ControlKey::Numpad0.value() && v <= ControlKey::Numpad9.value())
            || v == ControlKey::Decimal.value()
    } else {
        false
    }
}

/// Set sound input device.
pub fn set_sound_input(device: String) {
    let prior_device = get_option("audio-input".to_owned());
    if prior_device != device {
        log::info!("switch to another audio input device");
        std::thread::spawn(move || {
            set_option("audio-input".to_owned(), device);
        });
    } else {
        log::info!("this audio input is already set");
    }
}

/// Get system's default sound input device name.
#[inline]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get_default_sound_input() -> Option<String> {
    #[cfg(not(target_os = "linux"))]
    {
        use cpal::traits::{DeviceTrait, HostTrait};
        let host = cpal::default_host();
        let dev = host.default_input_device();
        return if let Some(dev) = dev {
            match dev.name() {
                Ok(name) => Some(name),
                Err(_) => None,
            }
        } else {
            None
        };
    }
    #[cfg(target_os = "linux")]
    {
        let input = crate::platform::linux::get_default_pa_source();
        return if let Some(input) = input {
            Some(input.1)
        } else {
            None
        };
    }
}

#[inline]
#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn get_default_sound_input() -> Option<String> {
    None
}

#[cfg(feature = "use_rubato")]
pub fn resample_channels(
    data: &[f32],
    sample_rate0: u32,
    sample_rate: u32,
    channels: u16,
) -> Vec<f32> {
    use rubato::{
        InterpolationParameters, InterpolationType, Resampler, SincFixedIn, WindowFunction,
    };
    let params = InterpolationParameters {
        sinc_len: 256,
        f_cutoff: 0.95,
        interpolation: InterpolationType::Nearest,
        oversampling_factor: 160,
        window: WindowFunction::BlackmanHarris2,
    };
    let mut resampler = SincFixedIn::<f64>::new(
        sample_rate as f64 / sample_rate0 as f64,
        params,
        data.len() / (channels as usize),
        channels as _,
    );
    let mut waves_in = Vec::new();
    if channels == 2 {
        waves_in.push(
            data.iter()
                .step_by(2)
                .map(|x| *x as f64)
                .collect::<Vec<_>>(),
        );
        waves_in.push(
            data.iter()
                .skip(1)
                .step_by(2)
                .map(|x| *x as f64)
                .collect::<Vec<_>>(),
        );
    } else {
        waves_in.push(data.iter().map(|x| *x as f64).collect::<Vec<_>>());
    }
    if let Ok(x) = resampler.process(&waves_in) {
        if x.is_empty() {
            Vec::new()
        } else if x.len() == 2 {
            x[0].chunks(1)
                .zip(x[1].chunks(1))
                .flat_map(|(a, b)| a.into_iter().chain(b))
                .map(|x| *x as f32)
                .collect()
        } else {
            x[0].iter().map(|x| *x as f32).collect()
        }
    } else {
        Vec::new()
    }
}

#[cfg(feature = "use_dasp")]
pub fn audio_resample(
    data: &[f32],
    sample_rate0: u32,
    sample_rate: u32,
    channels: u16,
) -> Vec<f32> {
    use dasp::{interpolate::linear::Linear, signal, Signal};
    let n = data.len() / (channels as usize);
    let n = n * sample_rate as usize / sample_rate0 as usize;
    if channels == 2 {
        let mut source = signal::from_interleaved_samples_iter::<_, [_; 2]>(data.iter().cloned());
        let a = source.next();
        let b = source.next();
        let interp = Linear::new(a, b);
        let mut data = Vec::with_capacity(n << 1);
        for x in source
            .from_hz_to_hz(interp, sample_rate0 as _, sample_rate as _)
            .take(n)
        {
            data.push(x[0]);
            data.push(x[1]);
        }
        data
    } else {
        let mut source = signal::from_iter(data.iter().cloned());
        let a = source.next();
        let b = source.next();
        let interp = Linear::new(a, b);
        source
            .from_hz_to_hz(interp, sample_rate0 as _, sample_rate as _)
            .take(n)
            .collect()
    }
}

#[cfg(feature = "use_samplerate")]
pub fn audio_resample(
    data: &[f32],
    sample_rate0: u32,
    sample_rate: u32,
    channels: u16,
) -> Vec<f32> {
    use samplerate::{convert, ConverterType};
    convert(
        sample_rate0 as _,
        sample_rate as _,
        channels as _,
        ConverterType::SincBestQuality,
        data,
    )
    .unwrap_or_default()
}

pub fn audio_rechannel(
    input: Vec<f32>,
    in_hz: u32,
    out_hz: u32,
    in_chan: u16,
    output_chan: u16,
) -> Vec<f32> {
    if in_chan == output_chan {
        return input;
    }
    let mut input = input;
    input.truncate(input.len() / in_chan as usize * in_chan as usize);
    match (in_chan, output_chan) {
        (1, 2) => audio_rechannel_1_2(&input, in_hz, out_hz),
        (1, 3) => audio_rechannel_1_3(&input, in_hz, out_hz),
        (1, 4) => audio_rechannel_1_4(&input, in_hz, out_hz),
        (1, 5) => audio_rechannel_1_5(&input, in_hz, out_hz),
        (1, 6) => audio_rechannel_1_6(&input, in_hz, out_hz),
        (1, 7) => audio_rechannel_1_7(&input, in_hz, out_hz),
        (1, 8) => audio_rechannel_1_8(&input, in_hz, out_hz),
        (2, 1) => audio_rechannel_2_1(&input, in_hz, out_hz),
        (2, 3) => audio_rechannel_2_3(&input, in_hz, out_hz),
        (2, 4) => audio_rechannel_2_4(&input, in_hz, out_hz),
        (2, 5) => audio_rechannel_2_5(&input, in_hz, out_hz),
        (2, 6) => audio_rechannel_2_6(&input, in_hz, out_hz),
        (2, 7) => audio_rechannel_2_7(&input, in_hz, out_hz),
        (2, 8) => audio_rechannel_2_8(&input, in_hz, out_hz),
        (3, 1) => audio_rechannel_3_1(&input, in_hz, out_hz),
        (3, 2) => audio_rechannel_3_2(&input, in_hz, out_hz),
        (3, 4) => audio_rechannel_3_4(&input, in_hz, out_hz),
        (3, 5) => audio_rechannel_3_5(&input, in_hz, out_hz),
        (3, 6) => audio_rechannel_3_6(&input, in_hz, out_hz),
        (3, 7) => audio_rechannel_3_7(&input, in_hz, out_hz),
        (3, 8) => audio_rechannel_3_8(&input, in_hz, out_hz),
        (4, 1) => audio_rechannel_4_1(&input, in_hz, out_hz),
        (4, 2) => audio_rechannel_4_2(&input, in_hz, out_hz),
        (4, 3) => audio_rechannel_4_3(&input, in_hz, out_hz),
        (4, 5) => audio_rechannel_4_5(&input, in_hz, out_hz),
        (4, 6) => audio_rechannel_4_6(&input, in_hz, out_hz),
        (4, 7) => audio_rechannel_4_7(&input, in_hz, out_hz),
        (4, 8) => audio_rechannel_4_8(&input, in_hz, out_hz),
        (5, 1) => audio_rechannel_5_1(&input, in_hz, out_hz),
        (5, 2) => audio_rechannel_5_2(&input, in_hz, out_hz),
        (5, 3) => audio_rechannel_5_3(&input, in_hz, out_hz),
        (5, 4) => audio_rechannel_5_4(&input, in_hz, out_hz),
        (5, 6) => audio_rechannel_5_6(&input, in_hz, out_hz),
        (5, 7) => audio_rechannel_5_7(&input, in_hz, out_hz),
        (5, 8) => audio_rechannel_5_8(&input, in_hz, out_hz),
        (6, 1) => audio_rechannel_6_1(&input, in_hz, out_hz),
        (6, 2) => audio_rechannel_6_2(&input, in_hz, out_hz),
        (6, 3) => audio_rechannel_6_3(&input, in_hz, out_hz),
        (6, 4) => audio_rechannel_6_4(&input, in_hz, out_hz),
        (6, 5) => audio_rechannel_6_5(&input, in_hz, out_hz),
        (6, 7) => audio_rechannel_6_7(&input, in_hz, out_hz),
        (6, 8) => audio_rechannel_6_8(&input, in_hz, out_hz),
        (7, 1) => audio_rechannel_7_1(&input, in_hz, out_hz),
        (7, 2) => audio_rechannel_7_2(&input, in_hz, out_hz),
        (7, 3) => audio_rechannel_7_3(&input, in_hz, out_hz),
        (7, 4) => audio_rechannel_7_4(&input, in_hz, out_hz),
        (7, 5) => audio_rechannel_7_5(&input, in_hz, out_hz),
        (7, 6) => audio_rechannel_7_6(&input, in_hz, out_hz),
        (7, 8) => audio_rechannel_7_8(&input, in_hz, out_hz),
        (8, 1) => audio_rechannel_8_1(&input, in_hz, out_hz),
        (8, 2) => audio_rechannel_8_2(&input, in_hz, out_hz),
        (8, 3) => audio_rechannel_8_3(&input, in_hz, out_hz),
        (8, 4) => audio_rechannel_8_4(&input, in_hz, out_hz),
        (8, 5) => audio_rechannel_8_5(&input, in_hz, out_hz),
        (8, 6) => audio_rechannel_8_6(&input, in_hz, out_hz),
        (8, 7) => audio_rechannel_8_7(&input, in_hz, out_hz),
        _ => input,
    }
}

macro_rules! audio_rechannel {
    ($name:ident, $in_channels:expr, $out_channels:expr) => {
        fn $name(input: &[f32], in_hz: u32, out_hz: u32) -> Vec<f32> {
            use fon::{chan::Ch32, Audio, Frame};
            let mut in_audio =
                Audio::<Ch32, $in_channels>::with_silence(in_hz, input.len() / $in_channels);
            for (x, y) in input.chunks_exact($in_channels).zip(in_audio.iter_mut()) {
                let mut f = Frame::<Ch32, $in_channels>::default();
                let mut i = 0;
                for c in f.channels_mut() {
                    *c = x[i].into();
                    i += 1;
                }
                *y = f;
            }
            Audio::<Ch32, $out_channels>::with_audio(out_hz, &in_audio)
                .as_f32_slice()
                .to_owned()
        }
    };
}

audio_rechannel!(audio_rechannel_1_2, 1, 2);
audio_rechannel!(audio_rechannel_1_3, 1, 3);
audio_rechannel!(audio_rechannel_1_4, 1, 4);
audio_rechannel!(audio_rechannel_1_5, 1, 5);
audio_rechannel!(audio_rechannel_1_6, 1, 6);
audio_rechannel!(audio_rechannel_1_7, 1, 7);
audio_rechannel!(audio_rechannel_1_8, 1, 8);
audio_rechannel!(audio_rechannel_2_1, 2, 1);
audio_rechannel!(audio_rechannel_2_3, 2, 3);
audio_rechannel!(audio_rechannel_2_4, 2, 4);
audio_rechannel!(audio_rechannel_2_5, 2, 5);
audio_rechannel!(audio_rechannel_2_6, 2, 6);
audio_rechannel!(audio_rechannel_2_7, 2, 7);
audio_rechannel!(audio_rechannel_2_8, 2, 8);
audio_rechannel!(audio_rechannel_3_1, 3, 1);
audio_rechannel!(audio_rechannel_3_2, 3, 2);
audio_rechannel!(audio_rechannel_3_4, 3, 4);
audio_rechannel!(audio_rechannel_3_5, 3, 5);
audio_rechannel!(audio_rechannel_3_6, 3, 6);
audio_rechannel!(audio_rechannel_3_7, 3, 7);
audio_rechannel!(audio_rechannel_3_8, 3, 8);
audio_rechannel!(audio_rechannel_4_1, 4, 1);
audio_rechannel!(audio_rechannel_4_2, 4, 2);
audio_rechannel!(audio_rechannel_4_3, 4, 3);
audio_rechannel!(audio_rechannel_4_5, 4, 5);
audio_rechannel!(audio_rechannel_4_6, 4, 6);
audio_rechannel!(audio_rechannel_4_7, 4, 7);
audio_rechannel!(audio_rechannel_4_8, 4, 8);
audio_rechannel!(audio_rechannel_5_1, 5, 1);
audio_rechannel!(audio_rechannel_5_2, 5, 2);
audio_rechannel!(audio_rechannel_5_3, 5, 3);
audio_rechannel!(audio_rechannel_5_4, 5, 4);
audio_rechannel!(audio_rechannel_5_6, 5, 6);
audio_rechannel!(audio_rechannel_5_7, 5, 7);
audio_rechannel!(audio_rechannel_5_8, 5, 8);
audio_rechannel!(audio_rechannel_6_1, 6, 1);
audio_rechannel!(audio_rechannel_6_2, 6, 2);
audio_rechannel!(audio_rechannel_6_3, 6, 3);
audio_rechannel!(audio_rechannel_6_4, 6, 4);
audio_rechannel!(audio_rechannel_6_5, 6, 5);
audio_rechannel!(audio_rechannel_6_7, 6, 7);
audio_rechannel!(audio_rechannel_6_8, 6, 8);
audio_rechannel!(audio_rechannel_7_1, 7, 1);
audio_rechannel!(audio_rechannel_7_2, 7, 2);
audio_rechannel!(audio_rechannel_7_3, 7, 3);
audio_rechannel!(audio_rechannel_7_4, 7, 4);
audio_rechannel!(audio_rechannel_7_5, 7, 5);
audio_rechannel!(audio_rechannel_7_6, 7, 6);
audio_rechannel!(audio_rechannel_7_8, 7, 8);
audio_rechannel!(audio_rechannel_8_1, 8, 1);
audio_rechannel!(audio_rechannel_8_2, 8, 2);
audio_rechannel!(audio_rechannel_8_3, 8, 3);
audio_rechannel!(audio_rechannel_8_4, 8, 4);
audio_rechannel!(audio_rechannel_8_5, 8, 5);
audio_rechannel!(audio_rechannel_8_6, 8, 6);
audio_rechannel!(audio_rechannel_8_7, 8, 7);

pub struct CheckTestNatType {
    is_direct: bool,
}

impl CheckTestNatType {
    pub fn new() -> Self {
        Self {
            is_direct: Config::get_socks().is_none() && !config::use_ws(),
        }
    }
}

impl Drop for CheckTestNatType {
    fn drop(&mut self) {
        let is_direct = Config::get_socks().is_none() && !config::use_ws();
        if self.is_direct != is_direct {
            test_nat_type();
        }
    }
}

pub fn test_nat_type() {
    // b29: first interface listing off the connection path (Windows ARP).
    crate::qrd_ifaces::prime();
    test_ipv6_sync();
    use std::sync::atomic::{AtomicBool, Ordering};
    std::thread::spawn(move || {
        static IS_RUNNING: AtomicBool = AtomicBool::new(false);
        if IS_RUNNING.load(Ordering::SeqCst) {
            return;
        }
        IS_RUNNING.store(true, Ordering::SeqCst);

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        crate::ipc::get_socks_ws();
        let is_direct = Config::get_socks().is_none() && !config::use_ws();
        if !is_direct {
            Config::set_nat_type(NatType::SYMMETRIC as _);
            IS_RUNNING.store(false, Ordering::SeqCst);
            return;
        }

        let mut i = 0;
        loop {
            match test_nat_type_() {
                Ok(true) => break,
                Err(err) => {
                    log::error!("test nat: {}", err);
                }
                _ => {}
            }
            if Config::get_nat_type() != 0 {
                break;
            }
            i = i * 2 + 1;
            if i > 300 {
                i = 300;
            }
            std::thread::sleep(std::time::Duration::from_secs(i));
        }

        IS_RUNNING.store(false, Ordering::SeqCst);
    });
}

#[tokio::main(flavor = "current_thread")]
pub(crate) async fn test_nat_type_() -> ResultType<bool> {
    let server1 = Config::get_rendezvous_server();
    // QRDesk has no built-in server: with none configured there is nobody to
    // ask (11 #8). Not done: the caller's back-off retries, so the test runs
    // once a server is set.
    if server1.is_empty() {
        return Ok(false);
    }
    log::info!("Testing nat ...");
    let start = std::time::Instant::now();
    let server2 = crate::increase_port(&server1, -1);
    let mut msg_out = RendezvousMessage::new();
    let serial = Config::get_serial();
    msg_out.set_test_nat_request(TestNatRequest {
        serial,
        ..Default::default()
    });
    let mut port1 = 0;
    let mut port2 = 0;
    let mut local_addr = None;
    for i in 0..2 {
        let server = if i == 0 { &*server1 } else { &*server2 };
        let mut socket =
            socket_client::connect_tcp_local(server, local_addr, CONNECT_TIMEOUT).await?;
        if i == 0 {
            // reuse the local addr is required for nat test
            local_addr = Some(socket.local_addr());
            Config::set_option(
                "local-ip-addr".to_owned(),
                socket.local_addr().ip().to_string(),
            );
        }
        socket.send(&msg_out).await?;
        if let Some(msg_in) = get_next_nonkeyexchange_msg(&mut socket, None).await {
            if let Some(rendezvous_message::Union::TestNatResponse(tnr)) = msg_in.union {
                log::debug!("Got nat response from {}: port={}", server, tnr.port);
                if i == 0 {
                    port1 = tnr.port;
                } else {
                    port2 = tnr.port;
                }
                if let Some(cu) = tnr.cu.as_ref() {
                    Config::set_option(
                        "rendezvous-servers".to_owned(),
                        cu.rendezvous_servers.join(","),
                    );
                    Config::set_serial(cu.serial);
                }
            }
        } else {
            break;
        }
    }
    let ok = port1 > 0 && port2 > 0;
    if ok {
        let t = if port1 == port2 {
            NatType::ASYMMETRIC
        } else {
            NatType::SYMMETRIC
        };
        Config::set_nat_type(t as _);
        log::info!("Tested nat type: {:?} in {:?}", t, start.elapsed());
        // Doc 60: that was TCP; the same question for UDP, which is what punching uses.
        crate::qrd_nat::refresh().await;
    }
    Ok(ok)
}

pub async fn get_rendezvous_server(ms_timeout: u64) -> (String, Vec<String>, bool) {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let (mut a, mut b) = get_rendezvous_server_(ms_timeout);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let (mut a, mut b) = get_rendezvous_server_(ms_timeout).await;
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::get_license_from_exe_name() {
        if !lic.host.is_empty() {
            a = lic.host;
        }
    }
    let mut b: Vec<String> = b
        .drain(..)
        .map(|x| socket_client::check_port(x, config::RENDEZVOUS_PORT))
        .collect();
    let c = if b.contains(&a) {
        b = b.drain(..).filter(|x| x != &a).collect();
        true
    } else {
        a = b.pop().unwrap_or(a);
        false
    };
    (a, b, c)
}

#[inline]
#[cfg(any(target_os = "android", target_os = "ios"))]
fn get_rendezvous_server_(_ms_timeout: u64) -> (String, Vec<String>) {
    (
        Config::get_rendezvous_server(),
        Config::get_rendezvous_servers(),
    )
}

#[inline]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn get_rendezvous_server_(ms_timeout: u64) -> (String, Vec<String>) {
    crate::ipc::get_rendezvous_server(ms_timeout).await
}

#[inline]
#[cfg(any(target_os = "android", target_os = "ios"))]
pub async fn get_nat_type(_ms_timeout: u64) -> i32 {
    Config::get_nat_type()
}

#[inline]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn get_nat_type(ms_timeout: u64) -> i32 {
    // The tests must not ask the QRDesk that is installed here, nor keep its answer.
    if cfg!(test) {
        return Config::get_nat_type();
    }
    crate::ipc::get_nat_type(ms_timeout).await
}

// used for client to test which server is faster in case stop-servic=Y
#[tokio::main(flavor = "current_thread")]
pub(crate) async fn test_rendezvous_server_() {
    let servers = Config::get_rendezvous_servers();
    if servers.len() <= 1 {
        return;
    }
    let mut futs = Vec::new();
    for host in servers {
        futs.push(tokio::spawn(async move {
            let tm = std::time::Instant::now();
            if socket_client::connect_tcp(
                crate::check_port(&host, RENDEZVOUS_PORT),
                CONNECT_TIMEOUT,
            )
            .await
            .is_ok()
            {
                let elapsed = tm.elapsed().as_micros();
                Config::update_latency(&host, elapsed as _);
            } else {
                Config::update_latency(&host, -1);
            }
        }));
    }
    join_all(futs).await;
    Config::reset_online();
}

pub fn test_rendezvous_server() {
    std::thread::spawn(test_rendezvous_server_);
}

pub fn refresh_rendezvous_server() {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    test_rendezvous_server();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    std::thread::spawn(|| {
        if crate::ipc::test_rendezvous_server().is_err() {
            test_rendezvous_server();
        }
    });
}

pub fn run_me<T: AsRef<std::ffi::OsStr>>(args: Vec<T>) -> std::io::Result<std::process::Child> {
    // That would be the test program itself (doc 89c C3). Never so in a release build.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if hbb_common::config::qrd_is_test_run() {
        return Err(std::io::Error::other("a test run starts no QRDesk"));
    }
    #[cfg(target_os = "linux")]
    if let Ok(appdir) = std::env::var("APPDIR") {
        let appimage_cmd = std::path::Path::new(&appdir).join("AppRun");
        if appimage_cmd.exists() {
            log::info!("path: {:?}", appimage_cmd);
            return std::process::Command::new(appimage_cmd).args(&args).spawn();
        }
    }
    let cmd = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(cmd);
    #[cfg(windows)]
    let mut force_foreground = false;
    #[cfg(windows)]
    {
        let arg_strs = args
            .iter()
            .map(|x| x.as_ref().to_string_lossy())
            .collect::<Vec<_>>();
        if arg_strs == vec!["--install"] || arg_strs == &["--noinstall"] {
            cmd.env(crate::platform::SET_FOREGROUND_WINDOW, "1");
            force_foreground = true;
        }
    }
    let result = cmd.args(&args).spawn();
    match result.as_ref() {
        Ok(_child) =>
        {
            #[cfg(windows)]
            if force_foreground {
                unsafe { winapi::um::winuser::AllowSetForegroundWindow(_child.id() as u32) };
            }
        }
        Err(err) => log::error!("run_me: {err:?}"),
    }
    result
}

#[inline]
pub fn username() -> String {
    // fix bug of whoami
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    return whoami::username().trim_end_matches('\0').to_owned();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return DEVICE_NAME.lock().unwrap().clone();
}

// Exactly the implementation of "whoami::hostname()".
// This wrapper is to suppress warnings.
#[inline(always)]
#[cfg(not(target_os = "ios"))]
pub fn whoami_hostname() -> String {
    let mut hostname = whoami::fallible::hostname().unwrap_or_else(|_| "localhost".to_string());
    hostname.make_ascii_lowercase();
    hostname
}

/// 110: the option holding the name the user gave this device in Settings ->
/// General. Our own key on purpose: upstream's `preset-device-name` belongs to
/// preset (custom-client) configuration and already has other readers.
pub const OPTION_QRD_DEVICE_NAME: &str = "qrd-device-name";
/// Longest device name kept; legacy server 1.9.3 applies the same limit.
pub const QRD_DEVICE_NAME_MAX: usize = 32;

/// 110: a device name as stored, sent and shown: control characters dropped,
/// trimmed, at most [`QRD_DEVICE_NAME_MAX`] characters.
pub fn clean_qrd_device_name(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    s.trim()
        .chars()
        .take(QRD_DEVICE_NAME_MAX)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// 110: the name this device reports to the server, or "" for "use the hostname".
pub fn qrd_device_name() -> String {
    clean_qrd_device_name(&Config::get_option(OPTION_QRD_DEVICE_NAME))
}

#[inline]
pub fn hostname() -> String {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        #[allow(unused_mut)]
        let mut name = whoami_hostname();
        // some time, there is .local, some time not, so remove it for osx
        #[cfg(target_os = "macos")]
        if name.ends_with(".local") {
            name = name.trim_end_matches(".local").to_owned();
        }
        name
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return DEVICE_NAME.lock().unwrap().clone();
}

#[inline]
pub fn get_sysinfo() -> serde_json::Value {
    use hbb_common::sysinfo::System;
    let mut system = System::new();
    system.refresh_memory();
    system.refresh_cpu();
    let memory = system.total_memory();
    let memory = (memory as f64 / 1024. / 1024. / 1024. * 100.).round() / 100.;
    let cpus = system.cpus();
    let cpu_name = cpus.first().map(|x| x.brand()).unwrap_or_default();
    let cpu_name = cpu_name.trim_end();
    let cpu_freq = cpus.first().map(|x| x.frequency()).unwrap_or_default();
    let cpu_freq = (cpu_freq as f64 / 1024. * 100.).round() / 100.;
    let cpu = if cpu_freq > 0. {
        format!("{}, {}GHz, ", cpu_name, cpu_freq)
    } else {
        "".to_owned() // android
    };
    let num_cpus = num_cpus::get();
    let num_pcpus = num_cpus::get_physical();
    let mut os = system.distribution_id();
    os = format!("{} / {}", os, system.long_os_version().unwrap_or_default());
    #[cfg(windows)]
    {
        os = format!("{os} - {}", system.os_version().unwrap_or_default());
    }
    let hostname = hostname(); // sys.hostname() return localhost on android in my test
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let out;
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let mut out;
    out = json!({
        "cpu": format!("{cpu}{num_cpus}/{num_pcpus} cores"),
        "memory": format!("{memory}GB"),
        "os": os,
        "hostname": hostname,
    });
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let username = crate::platform::get_active_username();
        if !username.is_empty() && (!cfg!(windows) || username != "SYSTEM") {
            out["username"] = json!(username);
        }
    }
    out
}

#[inline]
pub fn check_port<T: std::string::ToString>(host: T, port: i32) -> String {
    hbb_common::socket_client::check_port(host, port)
}

#[inline]
pub fn increase_port<T: std::string::ToString>(host: T, offset: i32) -> String {
    hbb_common::socket_client::increase_port(host, offset)
}

pub const POSTFIX_SERVICE: &'static str = "_service";

#[inline]
pub fn is_control_key(evt: &KeyEvent, key: &ControlKey) -> bool {
    if let Some(key_event::Union::ControlKey(ck)) = evt.union {
        ck.value() == key.value()
    } else {
        false
    }
}

#[inline]
pub fn is_modifier(evt: &KeyEvent) -> bool {
    if let Some(key_event::Union::ControlKey(ck)) = evt.union {
        let v = ck.value();
        v == ControlKey::Alt.value()
            || v == ControlKey::Shift.value()
            || v == ControlKey::Control.value()
            || v == ControlKey::Meta.value()
            || v == ControlKey::RAlt.value()
            || v == ControlKey::RShift.value()
            || v == ControlKey::RControl.value()
            || v == ControlKey::RWin.value()
    } else {
        false
    }
}

pub fn check_software_update() {
    // LOCAL FORK: never check. `do_check_software_update` below already returns
    // before it makes a request, so this is belt-and-braces: it stops the
    // thread from being spawned and keeps the Sciter UI's call (src/ui.rs) just
    // as dead as the Flutter one. `if true` rather than a bare `return` so the
    // original body stays warning-free and easy to restore.
    if true {
        return;
    }
    if is_custom_client() {
        return;
    }
    let opt = LocalConfig::get_option(keys::OPTION_ENABLE_CHECK_UPDATE);
    if config::option2bool(keys::OPTION_ENABLE_CHECK_UPDATE, &opt) {
        std::thread::spawn(move || allow_err!(do_check_software_update()));
    }
}

#[tokio::main(flavor = "current_thread")]
pub async fn do_check_software_update() -> hbb_common::ResultType<()> {
    // LOCAL FORK: the update check is disabled outright.
    //
    // Every path that can offer an update funnels through here -- the startup
    // banner (`check_software_update`), the auto-update scheduler
    // (`updater::check_update`) and the macOS root service
    // (`updater::check_update_as_root`) -- so one early return covers all of
    // them. The latter two call this function *directly*, bypassing the
    // `enable-check-update` option, which is why unticking "Check for software
    // update on startup" in Settings was not enough on its own.
    //
    // Two reasons, both specific to a fork:
    //
    //   1. What it offers cannot be installed. It compares upstream's latest
    //      release against `crate::VERSION`, which this fork keeps at its
    //      upstream base. Any newer upstream release therefore shows as an
    //      update forever, and it is not one: the download is stock RustDesk,
    //      and on macOS `check_update_as_root` would install that .dmg **as
    //      root**, replacing this build and everything in it. Only
    //      `allow-auto-update` (default off) stands between that and the disk.
    //
    //   2. It phones home. The request goes to `api.rustdesk.com/version/latest`
    //      on every start, which defeats the point of running your own server.
    //
    // To re-enable, delete this block. The `enable-check-update` option still
    // works and still gates the banner path, so nothing else had to change.
    *SOFTWARE_UPDATE_URL.lock().unwrap() = "".to_string();
    return Ok(());

    #[allow(unreachable_code)]
    let (request, url) =
        hbb_common::version_check_request(hbb_common::VER_TYPE_RUSTDESK_CLIENT.to_string());
    let proxy_conf = Config::get_socks();
    let tls_url = get_url_for_tls(&url, &proxy_conf);
    let tls_type = get_cached_tls_type(tls_url);
    let is_tls_not_cached = tls_type.is_none();
    let tls_type = tls_type.unwrap_or(TlsType::Rustls);
    let client = create_http_client_async(tls_type, false);
    let latest_release_response = match client.post(&url).json(&request).send().await {
        Ok(resp) => {
            upsert_tls_cache(tls_url, tls_type, false);
            resp
        }
        Err(err) => {
            if is_tls_not_cached && err.is_request() {
                let tls_type = TlsType::NativeTls;
                let client = create_http_client_async(tls_type, false);
                let resp = client.post(&url).json(&request).send().await?;
                upsert_tls_cache(tls_url, tls_type, false);
                resp
            } else {
                return Err(err.into());
            }
        }
    };
    let bytes = latest_release_response.bytes().await?;
    let resp: hbb_common::VersionCheckResponse = serde_json::from_slice(&bytes)?;
    let response_url = resp.url;
    let latest_release_version = response_url.rsplit('/').next().unwrap_or_default();

    if get_version_number(&latest_release_version) > get_version_number(crate::VERSION) {
        #[cfg(feature = "flutter")]
        {
            let mut m = HashMap::new();
            m.insert("name", "check_software_update_finish");
            m.insert("url", &response_url);
            if let Ok(data) = serde_json::to_string(&m) {
                let _ = crate::flutter::push_global_event(crate::flutter::APP_TYPE_MAIN, data);
            }
        }
        *SOFTWARE_UPDATE_URL.lock().unwrap() = response_url;
    } else {
        *SOFTWARE_UPDATE_URL.lock().unwrap() = "".to_string();
    }
    Ok(())
}

#[inline]
pub fn get_app_name() -> String {
    hbb_common::config::APP_NAME.read().unwrap().clone()
}

#[inline]
pub fn get_uri_prefix() -> String {
    format!("{}://", get_app_name().to_lowercase())
}

#[cfg(target_os = "macos")]
pub fn get_full_name() -> String {
    format!(
        "{}.{}",
        hbb_common::config::ORG.read().unwrap(),
        hbb_common::config::APP_NAME.read().unwrap(),
    )
}

pub fn is_setup(name: &str) -> bool {
    !config::is_disable_installation() && name.to_lowercase().ends_with("install.exe")
}

pub fn get_custom_rendezvous_server(custom: String) -> String {
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::windows::get_license_from_exe_name() {
        if !lic.host.is_empty() {
            return lic.host.clone();
        }
    }
    if !custom.is_empty() {
        return custom;
    }
    if !config::PROD_RENDEZVOUS_SERVER.read().unwrap().is_empty() {
        return config::PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
    }
    "".to_owned()
}

#[inline]
pub fn get_api_server(api: String, custom: String) -> String {
    if Config::no_register_device() {
        return "".to_owned();
    }
    let mut res = get_api_server_(api, custom);
    if res.ends_with('/') {
        res.pop();
    }
    if res.starts_with("https")
        && res.ends_with(":21114")
        && get_builtin_option(keys::OPTION_ALLOW_HTTPS_21114) != "Y"
    {
        return res.replace(":21114", "");
    }
    res
}

fn get_api_server_(api: String, custom: String) -> String {
    let s0 = get_custom_rendezvous_server(custom);
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::windows::get_license_from_exe_name() {
        if !lic.api.is_empty() && !is_old_plain_api_default(&lic.api, &s0) {
            return lic.api.clone();
        }
    }
    if !api.is_empty() && !is_old_plain_api_default(&api, &s0) {
        return api.to_owned();
    }
    if !s0.is_empty() {
        return derive_api_server(&s0);
    }
    // No ID server configured, so there is no API server either.
    "".to_owned()
}

/// legacy 1.8: HTTPS API on rendezvous port + 4.
fn derive_api_server(rendezvous: &str) -> String {
    let s = crate::increase_port(rendezvous, 4);
    if s == rendezvous {
        format!("https://{}:{}", s, config::RENDEZVOUS_PORT + 4)
    } else {
        format!("https://{}", s)
    }
}

/// The plain-HTTP API address older versions derived (port - 2). Some installers
/// wrote it back as an explicit `api-server`; it must not pin a device to plain
/// HTTP (the server's plain API port is off by default).
fn old_plain_api_default(rendezvous: &str) -> String {
    let s = crate::increase_port(rendezvous, -2);
    if s == rendezvous {
        format!("http://{}:{}", s, config::RENDEZVOUS_PORT - 2)
    } else {
        format!("http://{}", s)
    }
}

/// Whether `api` is just [`old_plain_api_default`] for `rendezvous` (case and
/// trailing slash ignored), i.e. not a real choice of the user.
///
/// `api` 是否只是 [`old_plain_api_default`]（忽略大小写和末尾斜杠），而不是用户真正的选择。旧安
/// 装包曾把明文 HTTP 的默认地址写成显式设置，不能因此把设备锁在明文上。
fn is_old_plain_api_default(api: &str, rendezvous: &str) -> bool {
    if rendezvous.is_empty() {
        return false;
    }
    let old = api
        .trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(&old_plain_api_default(rendezvous));
    if old {
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| {
            log::info!("explicit api-server is the old plain-HTTP default, using HTTPS instead")
        });
    }
    old
}

/// Compares parsed scheme, host and port, then whole path segments, never plain text: a host
/// that merely starts like ours must not pass.
///
/// 比较解析后的协议、主机和端口，再按完整的路径段比较，绝不做纯文本前缀匹配：只是开头像我们服务
/// 器的主机名不能通过。
fn same_origin_prefix(url: &str, base: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    let (Ok(u), Ok(b)) = (url::Url::parse(url), url::Url::parse(base)) else {
        return false;
    };
    u.scheme() == b.scheme()
        && u.host_str().map(|h| h.to_ascii_lowercase())
            == b.host_str().map(|h| h.to_ascii_lowercase())
        && u.port_or_known_default() == b.port_or_known_default()
        && {
            // Path-boundary match: base "/sub" covers "/sub" and "/sub/x", not "/subway".
            let bp = b.path().trim_end_matches('/');
            let up = u.path();
            up == bp || up.starts_with(&format!("{bp}/"))
        }
}

/// legacy 1.8: is `url` under the account API base? Such requests
/// go through `hbbs_http::create_api_client_async` only: verified TLS, no
/// downgrade, no TCP-proxy fallback. Checks both the service-side and the UI-side
/// view of the options, since only one of them is populated per process.
///
/// `url` 是否在账号 API 之下。这类请求只能走 `hbbs_http::create_api_client_async`：校验 TLS，不
/// 降级，不走 TCP 代理兜底。
pub fn is_api_url(url: &str) -> bool {
    let mut bases = vec![
        get_api_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
        ),
        ui_get_api_server(),
    ];
    // S6b: the backup ID servers' APIs get the same strict client.
    bases.extend(crate::qrd_id_servers::backup_api_bases());
    bases
        .iter()
        .any(|b| !is_public(b) && same_origin_prefix(url, b))
}

#[inline]
pub fn is_public(url: &str) -> bool {
    let url = url.to_ascii_lowercase();
    url.contains("rustdesk.com/") || url.ends_with("rustdesk.com")
}

pub fn get_udp_punch_enabled() -> bool {
    config::option2bool(
        keys::OPTION_ENABLE_UDP_PUNCH,
        &get_local_option(keys::OPTION_ENABLE_UDP_PUNCH),
    )
}

pub fn get_ipv6_punch_enabled() -> bool {
    config::option2bool(
        keys::OPTION_ENABLE_IPV6_PUNCH,
        &get_local_option(keys::OPTION_ENABLE_IPV6_PUNCH),
    )
}

pub fn get_local_option(key: &str) -> String {
    let v = LocalConfig::get_option(key);
    if key == keys::OPTION_ENABLE_UDP_PUNCH || key == keys::OPTION_ENABLE_IPV6_PUNCH {
        if v.is_empty() {
            // QRDesk: IPv6 P2P is on by default when the configured
            // QRDeskServer forwards IPv6 addresses (its signed caps say so).
            // UDP punching keeps the upstream default (off for a self-hosted
            // server) until it has been field-tested.
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if key == keys::OPTION_ENABLE_IPV6_PUNCH {
                return if crate::hbbs_http::qrd_api::server_p2p("ipv6") {
                    "Y"
                } else {
                    "N"
                }
                .to_owned();
            }
            if !is_public(&Config::get_rendezvous_server()) {
                return "N".to_owned();
            }
        }
    }
    v
}

pub fn get_audit_server(api: String, custom: String, typ: String) -> String {
    let url = get_api_server(api, custom);
    if url.is_empty() || is_public(&url) {
        return "".to_owned();
    }
    format!("{}/api/audit/{}", url, typ)
}

/// Whether API calls go over the raw TCP proxy instead of HTTPS: never in QRDesk.
#[inline]
fn should_use_raw_tcp_for_api(_url: &str) -> bool {
    // QRDesk: off. QRDeskServer has no `HttpProxyRequest` handler, and the channel is plain
    // TCP (`secure_tcp`), so the request, bearer token included, would go out unencrypted
    // and never be answered. Upstream also waited 18 s here before failing.
    // QRDesk：关闭。QRDeskServer 不处理 `HttpProxyRequest`，这条通道又是明文 TCP
    // （见 `secure_tcp`），请求连同 bearer 令牌会以明文发出且得不到回答。上游在这里还会
    // 先白等 18 秒再失败。
    false
}

/// Whether a failed HTTPS API call is retried over the raw TCP proxy: never in QRDesk.
#[inline]
fn can_fallback_to_raw_tcp(_url: &str) -> bool {
    // QRDesk: off, for the reasons at `should_use_raw_tcp_for_api`.
    // QRDesk：关闭，原因见 `should_use_raw_tcp_for_api`。
    false
}

// Upstream's target check, unused while the TCP fallback is off; its test still runs.
// 上游的目标判断；TCP 回退关闭期间不用，测试照常跑。
#[allow(dead_code)]
#[inline]
fn should_use_tcp_proxy_for_api_url(url: &str, api_url: &str) -> bool {
    if api_url.is_empty() || is_public(api_url) {
        return false;
    }

    let target_host = url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_ascii_lowercase()));
    let api_host = url::Url::parse(api_url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_ascii_lowercase()));

    matches!((target_host, api_host), (Some(target), Some(api)) if target == api)
}

fn tcp_proxy_log_target(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .map(|parsed| {
            let mut redacted = format!("{}://", parsed.scheme());
            let Some(host) = parsed.host() else {
                return "<invalid-url>".to_owned();
            };
            redacted.push_str(&host.to_string());
            if let Some(port) = parsed.port() {
                redacted.push(':');
                redacted.push_str(&port.to_string());
            }
            redacted.push_str(parsed.path());
            redacted
        })
        .unwrap_or_else(|| "<invalid-url>".to_owned())
}

#[inline]
fn get_tcp_proxy_addr() -> String {
    check_port(Config::get_rendezvous_server(), RENDEZVOUS_PORT)
}

/// Send an HTTP request via the rendezvous server's TCP proxy using protobuf.
/// Connects with `connect_tcp` + `secure_tcp`, sends `HttpProxyRequest`,
/// receives `HttpProxyResponse`.
///
/// The entire operation (connect + handshake + send + receive) is wrapped in
/// an overall timeout of `CONNECT_TIMEOUT + READ_TIMEOUT` so that a stall at
/// any stage cannot block the caller indefinitely.
async fn tcp_proxy_request(
    method: &str,
    url: &str,
    body: &[u8],
    headers: Vec<HeaderEntry>,
) -> ResultType<HttpProxyResponse> {
    let tcp_addr = get_tcp_proxy_addr();
    if tcp_addr.is_empty() {
        bail!("No rendezvous server configured for TCP proxy");
    }

    let parsed = url::Url::parse(url)?;
    let path = if let Some(query) = parsed.query() {
        format!("{}?{}", parsed.path(), query)
    } else {
        parsed.path().to_string()
    };

    log::debug!(
        "Sending {} {} via TCP proxy to {}",
        method,
        parsed.path(),
        tcp_addr
    );

    let overall_timeout = CONNECT_TIMEOUT + READ_TIMEOUT;
    timeout(overall_timeout, async {
        let mut conn = socket_client::connect_tcp(&*tcp_addr, CONNECT_TIMEOUT).await?;
        let key = crate::get_key(true).await;
        secure_tcp(&mut conn, &key).await?;

        let mut req = HttpProxyRequest::new();
        req.method = method.to_uppercase();
        req.path = path;
        req.headers = headers.into();
        req.body = Bytes::from(body.to_vec());

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_http_proxy_request(req);
        conn.send(&msg_out).await?;

        match conn.next().await {
            Some(Ok(bytes)) => {
                let msg_in = RendezvousMessage::parse_from_bytes(&bytes)?;
                match msg_in.union {
                    Some(rendezvous_message::Union::HttpProxyResponse(resp)) => Ok(resp),
                    _ => bail!("Unexpected response from TCP proxy"),
                }
            }
            Some(Err(e)) => bail!("TCP proxy read error: {}", e),
            None => bail!("TCP proxy connection closed without response"),
        }
    })
    .await?
}

/// Build HeaderEntry list from "Key: Value" style header string (used by post_request).
/// If the caller supplies a Content-Type header it overrides the default `application/json`.
fn parse_simple_header(header: &str) -> Vec<HeaderEntry> {
    let mut entries = Vec::new();
    let mut has_content_type = false;
    if !header.is_empty() {
        let tmp: Vec<&str> = header.splitn(2, ": ").collect();
        if tmp.len() == 2 {
            if tmp[0].eq_ignore_ascii_case("Content-Type") {
                has_content_type = true;
            }
            entries.push(HeaderEntry {
                name: tmp[0].into(),
                value: tmp[1].into(),
                ..Default::default()
            });
        }
    }
    if !has_content_type {
        entries.insert(
            0,
            HeaderEntry {
                name: "Content-Type".into(),
                value: "application/json".into(),
                ..Default::default()
            },
        );
    }
    entries
}

/// POST request via TCP proxy.
async fn post_request_via_tcp_proxy(url: &str, body: &str, header: &str) -> ResultType<String> {
    let headers = parse_simple_header(header);
    let resp = tcp_proxy_request("POST", url, body.as_bytes(), headers).await?;
    if !resp.error.is_empty() {
        bail!("TCP proxy error: {}", resp.error);
    }
    Ok(String::from_utf8_lossy(&resp.body).to_string())
}

fn http_proxy_response_to_json(resp: HttpProxyResponse) -> ResultType<String> {
    if !resp.error.is_empty() {
        bail!("TCP proxy error: {}", resp.error);
    }

    let mut response_headers = Map::new();
    for entry in resp.headers.iter() {
        response_headers.insert(entry.name.to_lowercase(), json!(entry.value));
    }

    let mut result = Map::new();
    result.insert("status_code".to_string(), json!(resp.status));
    result.insert("headers".to_string(), Value::Object(response_headers));
    result.insert(
        "body".to_string(),
        json!(String::from_utf8_lossy(&resp.body)),
    );

    serde_json::to_string(&result).map_err(|e| anyhow!("Failed to serialize response: {}", e))
}

fn parse_json_header_entries(header: &str) -> ResultType<Vec<HeaderEntry>> {
    let v: Value = serde_json::from_str(header)?;
    if let Value::Object(obj) = v {
        Ok(obj
            .iter()
            .map(|(key, value)| HeaderEntry {
                name: key.clone(),
                value: value.as_str().unwrap_or_default().into(),
                ..Default::default()
            })
            .collect())
    } else {
        Err(anyhow!("HTTP header information parsing failed!"))
    }
}

/// Returns (status_code, body_text). Separating status so the wrapper can decide on fallback.
async fn post_request_http(url: &str, body: &str, header: &str) -> ResultType<(u16, String)> {
    let proxy_conf = Config::get_socks();
    let tls_url = get_url_for_tls(url, &proxy_conf);
    let tls_type = get_cached_tls_type(tls_url);
    let danger_accept_invalid_cert = get_cached_tls_accept_invalid_cert(tls_url);
    let response = post_request_(
        url,
        tls_url,
        body.to_owned(),
        header,
        tls_type,
        danger_accept_invalid_cert,
        danger_accept_invalid_cert,
    )
    .await?;
    let status = response.status().as_u16();
    let text = response.text().await?;
    Ok((status, text))
}

/// Try `http_fn` first; on connection failure or 5xx, fall back to `tcp_fn`
/// if the URL is eligible. 4xx responses are returned as-is.
async fn with_tcp_proxy_fallback<HttpFut, TcpFut>(
    url: &str,
    method: &str,
    http_fn: HttpFut,
    tcp_fn: TcpFut,
) -> ResultType<String>
where
    HttpFut: Future<Output = ResultType<(u16, String)>>,
    TcpFut: Future<Output = ResultType<String>>,
{
    if should_use_raw_tcp_for_api(url) {
        return tcp_fn.await;
    }

    let http_result = http_fn.await;
    let should_fallback = match &http_result {
        Err(_) => true,
        Ok((status, _)) => *status >= 500,
    };

    if should_fallback && can_fallback_to_raw_tcp(url) {
        log::warn!(
            "HTTP {} to {} failed or 5xx (result: {:?}), trying TCP proxy fallback",
            method,
            tcp_proxy_log_target(url),
            http_result
                .as_ref()
                .map(|(s, _)| *s)
                .map_err(|e| e.to_string()),
        );
        match tcp_fn.await {
            Ok(resp) => return Ok(resp),
            Err(tcp_err) => {
                log::warn!("TCP proxy fallback also failed: {:?}", tcp_err);
            }
        }
    }

    http_result.map(|(_status, text)| text)
}

/// POST request with raw TCP proxy support.
/// - If `USE_RAW_TCP_FOR_API` is "Y" and WS is off, goes directly through TCP proxy.
/// - Otherwise tries HTTP first; on connection failure or 5xx status,
///   falls back to TCP proxy if WS is off.
/// - 4xx responses are returned as-is (server is reachable, business logic error).
/// - If fallback also fails, returns the original HTTP result (text or error).
pub async fn post_request(url: String, body: String, header: &str) -> ResultType<String> {
    if is_api_url(&url) {
        return post_request_api(&url, body, header).await.map(|(_, t)| t);
    }
    with_tcp_proxy_fallback(
        &url,
        "POST",
        post_request_http(&url, &body, header),
        post_request_via_tcp_proxy(&url, &body, header),
    )
    .await
}

/// POST request via TCP proxy, preserving the HTTP status code.
async fn post_request_via_tcp_proxy_status(
    url: &str,
    body: &str,
    header: &str,
) -> ResultType<(u16, String)> {
    let headers = parse_simple_header(header);
    let resp = tcp_proxy_request("POST", url, body.as_bytes(), headers).await?;
    if !resp.error.is_empty() {
        bail!("TCP proxy error: {}", resp.error);
    }
    Ok((
        resp.status as u16,
        String::from_utf8_lossy(&resp.body).to_string(),
    ))
}

/// Like `post_request`, but returns the HTTP status code so callers can tell
/// a server-side failure from success. Same fallback rules: on connection
/// failure or 5xx, retry once through the raw TCP proxy when eligible.
pub async fn post_request_with_status(
    url: String,
    body: String,
    header: &str,
) -> ResultType<(u16, String)> {
    if is_api_url(&url) {
        return post_request_api(&url, body, header).await;
    }
    if should_use_raw_tcp_for_api(&url) {
        return post_request_via_tcp_proxy_status(&url, &body, header).await;
    }
    let http_result = post_request_http(&url, &body, header).await;
    let should_fallback = match &http_result {
        Err(_) => true,
        Ok((status, _)) => *status >= 500,
    };
    if should_fallback && can_fallback_to_raw_tcp(&url) {
        log::warn!(
            "HTTP POST to {} failed or 5xx (result: {:?}), trying TCP proxy fallback",
            tcp_proxy_log_target(&url),
            http_result
                .as_ref()
                .map(|(s, _)| *s)
                .map_err(|e| e.to_string()),
        );
        match post_request_via_tcp_proxy_status(&url, &body, header).await {
            Ok(resp) => return Ok(resp),
            Err(tcp_err) => {
                log::warn!("TCP proxy fallback also failed: {:?}", tcp_err);
            }
        }
    }
    http_result
}

#[async_recursion]
async fn post_request_(
    url: &str,
    tls_url: &str,
    body: String,
    header: &str,
    tls_type: Option<TlsType>,
    danger_accept_invalid_cert: Option<bool>,
    original_danger_accept_invalid_cert: Option<bool>,
) -> ResultType<reqwest::Response> {
    let mut req = create_http_client_async(
        tls_type.unwrap_or(TlsType::Rustls),
        danger_accept_invalid_cert.unwrap_or(false),
    )
    .post(url);
    if !header.is_empty() {
        let tmp: Vec<&str> = header.split(": ").collect();
        if tmp.len() == 2 {
            req = req.header(tmp[0], tmp[1]);
        }
    }
    req = req.header("Content-Type", "application/json");
    let to = std::time::Duration::from_secs(12);
    if tls_type.is_some() && danger_accept_invalid_cert.is_some() {
        // This branch is used to reduce a `clone()` when both `tls_type` and
        // `danger_accept_invalid_cert` are cached.
        match req.body(body.clone()).timeout(to).send().await {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => Err(anyhow!("{:?}", e)),
        }
    } else {
        match req.body(body.clone()).timeout(to).send().await {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => {
                if (tls_type.is_none() || danger_accept_invalid_cert.is_none()) && e.is_request() {
                    if danger_accept_invalid_cert.is_none() {
                        log::warn!(
                            "HTTP request failed: {:?}, try again, danger accept invalid cert",
                            e
                        );
                        post_request_(
                            url,
                            tls_url,
                            body,
                            header,
                            tls_type,
                            Some(true),
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    } else {
                        log::warn!("HTTP request failed: {:?}, try again with native-tls", e);
                        post_request_(
                            url,
                            tls_url,
                            body,
                            header,
                            Some(TlsType::NativeTls),
                            original_danger_accept_invalid_cert,
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    }
                } else {
                    Err(anyhow!("{:?}", e))
                }
            }
        }
    }
}

/// legacy 1.8: POST to the account API over the strict client only.
///
/// 向账号 API 发 POST，只走严格的客户端；令牌绝不经明文 HTTP 发出。
async fn post_request_api(url: &str, body: String, header: &str) -> ResultType<(u16, String)> {
    let mut req = crate::hbbs_http::create_api_client_async(url)?.post(url);
    let mut has_content_type = false;
    if let Some((k, v)) = header.split_once(": ") {
        has_content_type = k.eq_ignore_ascii_case("Content-Type");
        // QRDesk b33: no token over plain HTTP.
        if k.eq_ignore_ascii_case("Authorization") && !crate::hbbs_http::api_url_is_secure(url) {
            bail!("the API server does not use https");
        }
        req = req.header(k, v);
    }
    if !has_content_type {
        req = req.header("Content-Type", "application/json");
    }
    let resp = req
        .body(body)
        .timeout(std::time::Duration::from_secs(12))
        .send()
        .await
        .map_err(|e| {
            crate::qrd_id_servers::note_api_failure(url);
            e
        })?;
    let status = resp.status().as_u16();
    if crate::qrd_id_servers::is_server_failure(Some(status)) {
        crate::qrd_id_servers::note_api_failure(url);
    }
    Ok((status, resp.text().await?))
}

/// legacy 1.8: `mainHttpRequest` for the account API, strict client only. Same JSON
/// shape as `http_request_http`.
///
/// 供界面访问账号 API，只走严格的客户端；令牌绝不经明文 HTTP 发出。
async fn http_request_api(
    url: &str,
    method: &str,
    body: Option<String>,
    header: &str,
) -> ResultType<String> {
    let client = crate::hbbs_http::create_api_client_async(url)?;
    let mut req = match method.to_ascii_lowercase().as_str() {
        "get" => client.get(url),
        "post" => client.post(url),
        "put" => client.put(url),
        "delete" => client.delete(url),
        _ => bail!("The HTTP request method is not supported!"),
    };
    for entry in parse_json_header_entries(header)? {
        // QRDesk b33: no token over plain HTTP.
        if entry.name.eq_ignore_ascii_case("Authorization")
            && !crate::hbbs_http::api_url_is_secure(url)
        {
            bail!("the API server does not use https");
        }
        req = req.header(entry.name, entry.value);
    }
    if let Some(b) = body {
        req = req.body(b);
    }
    let response = req
        .timeout(std::time::Duration::from_secs(12))
        .send()
        .await
        .map_err(|e| {
            crate::qrd_id_servers::note_api_failure(url);
            e
        })?;
    if crate::qrd_id_servers::is_server_failure(Some(response.status().as_u16())) {
        crate::qrd_id_servers::note_api_failure(url);
    }
    let mut response_headers = Map::new();
    for (key, value) in response.headers() {
        response_headers.insert(key.to_string(), json!(value.to_str().unwrap_or("")));
    }
    let status_code = response.status().as_u16();
    let response_body = response.text().await?;
    let mut result = Map::new();
    result.insert("status_code".to_string(), json!(status_code));
    result.insert("headers".to_string(), Value::Object(response_headers));
    result.insert("body".to_string(), json!(response_body));
    serde_json::to_string(&result).map_err(|e| anyhow!("Failed to serialize response: {}", e))
}

#[tokio::main(flavor = "current_thread")]
pub async fn post_request_sync(url: String, body: String, header: &str) -> ResultType<String> {
    post_request(url, body, header).await
}

#[async_recursion]
async fn get_http_response_async(
    url: &str,
    tls_url: &str,
    method: &str,
    body: Option<String>,
    header: &str,
    tls_type: Option<TlsType>,
    danger_accept_invalid_cert: Option<bool>,
    original_danger_accept_invalid_cert: Option<bool>,
) -> ResultType<reqwest::Response> {
    let http_client = create_http_client_async(
        tls_type.unwrap_or(TlsType::Rustls),
        danger_accept_invalid_cert.unwrap_or(false),
    );
    let normalized_method = method.to_ascii_lowercase();
    let mut http_client = match normalized_method.as_str() {
        "get" => http_client.get(url),
        "post" => http_client.post(url),
        "put" => http_client.put(url),
        "delete" => http_client.delete(url),
        _ => return Err(anyhow!("The HTTP request method is not supported!")),
    };
    for entry in parse_json_header_entries(header)? {
        http_client = http_client.header(entry.name, entry.value);
    }

    if tls_type.is_some() && danger_accept_invalid_cert.is_some() {
        if let Some(b) = body {
            http_client = http_client.body(b);
        }
        match http_client
            .timeout(std::time::Duration::from_secs(12))
            .send()
            .await
        {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => Err(anyhow!("{:?}", e)),
        }
    } else {
        if let Some(b) = body.clone() {
            http_client = http_client.body(b);
        }

        match http_client
            .timeout(std::time::Duration::from_secs(12))
            .send()
            .await
        {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => {
                if (tls_type.is_none() || danger_accept_invalid_cert.is_none()) && e.is_request() {
                    if danger_accept_invalid_cert.is_none() {
                        log::warn!(
                            "HTTP request failed: {:?}, try again, danger accept invalid cert",
                            e
                        );
                        get_http_response_async(
                            url,
                            tls_url,
                            method,
                            body,
                            header,
                            tls_type,
                            Some(true),
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    } else {
                        log::warn!("HTTP request failed: {:?}, try again with native-tls", e);
                        get_http_response_async(
                            url,
                            tls_url,
                            method,
                            body,
                            header,
                            Some(TlsType::NativeTls),
                            original_danger_accept_invalid_cert,
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    }
                } else {
                    Err(anyhow!("{:?}", e))
                }
            }
        }
    }
}

/// Returns (status_code, json_string) so the caller can inspect the status
/// without re-parsing the serialized JSON.
async fn http_request_http(
    url: &str,
    method: &str,
    body: Option<String>,
    header: &str,
) -> ResultType<(u16, String)> {
    let proxy_conf = Config::get_socks();
    let tls_url = get_url_for_tls(url, &proxy_conf);
    let tls_type = get_cached_tls_type(tls_url);
    let danger_accept_invalid_cert = get_cached_tls_accept_invalid_cert(tls_url);
    let response = get_http_response_async(
        url,
        tls_url,
        method,
        body,
        header,
        tls_type,
        danger_accept_invalid_cert,
        danger_accept_invalid_cert,
    )
    .await?;
    // Serialize response headers
    let mut response_headers = Map::new();
    for (key, value) in response.headers() {
        response_headers.insert(key.to_string(), json!(value.to_str().unwrap_or("")));
    }

    let status_code = response.status().as_u16();
    let response_body = response.text().await?;

    // Construct the JSON object
    let mut result = Map::new();
    result.insert("status_code".to_string(), json!(status_code));
    result.insert("headers".to_string(), Value::Object(response_headers));
    result.insert("body".to_string(), json!(response_body));

    // Convert map to JSON string
    let json_str = serde_json::to_string(&result)
        .map_err(|e| anyhow!("Failed to serialize response: {}", e))?;
    Ok((status_code, json_str))
}

/// HTTP request with raw TCP proxy support.
#[tokio::main(flavor = "current_thread")]
pub async fn http_request_sync(
    url: String,
    method: String,
    body: Option<String>,
    header: String,
) -> ResultType<String> {
    if is_api_url(&url) {
        return http_request_api(&url, &method, body, &header).await;
    }
    with_tcp_proxy_fallback(
        &url,
        &method,
        http_request_http(&url, &method, body.clone(), &header),
        http_request_via_tcp_proxy(&url, &method, body.as_deref(), &header),
    )
    .await
}

/// General HTTP request via TCP proxy. Header is a JSON string (used by http_request_sync).
/// Returns a JSON string with status_code, headers, body (same format as http_request_sync).
async fn http_request_via_tcp_proxy(
    url: &str,
    method: &str,
    body: Option<&str>,
    header: &str,
) -> ResultType<String> {
    let headers = parse_json_header_entries(header)?;
    let body_bytes = body.unwrap_or("").as_bytes();

    let resp = tcp_proxy_request(method, url, body_bytes, headers).await?;
    http_proxy_response_to_json(resp)
}

#[inline]
pub fn make_privacy_mode_msg_with_details(
    state: back_notification::PrivacyModeState,
    details: String,
    impl_key: String,
) -> Message {
    let mut misc = Misc::new();
    let mut back_notification = BackNotification {
        details,
        impl_key,
        ..Default::default()
    };
    back_notification.set_privacy_mode_state(state);
    misc.set_back_notification(back_notification);
    let mut msg_out = Message::new();
    msg_out.set_misc(misc);
    msg_out
}

#[inline]
pub fn make_privacy_mode_msg(
    state: back_notification::PrivacyModeState,
    impl_key: String,
) -> Message {
    make_privacy_mode_msg_with_details(state, "".to_owned(), impl_key)
}

pub fn is_keyboard_mode_supported(
    keyboard_mode: &KeyboardMode,
    version_number: i64,
    peer_platform: &str,
) -> bool {
    match keyboard_mode {
        KeyboardMode::Legacy => true,
        KeyboardMode::Map => {
            if peer_platform.to_lowercase() == crate::PLATFORM_ANDROID.to_lowercase() {
                false
            } else {
                version_number >= hbb_common::get_version_number("1.2.0")
            }
        }
        KeyboardMode::Translate => version_number >= hbb_common::get_version_number("1.2.0"),
        KeyboardMode::Auto => version_number >= hbb_common::get_version_number("1.2.0"),
    }
}

pub fn get_supported_keyboard_modes(version: i64, peer_platform: &str) -> Vec<KeyboardMode> {
    KeyboardMode::iter()
        .filter(|&mode| is_keyboard_mode_supported(mode, version, peer_platform))
        .map(|&mode| mode)
        .collect::<Vec<_>>()
}

pub fn make_fd_to_json(id: i32, path: String, entries: &Vec<FileEntry>) -> String {
    let fd_json = _make_fd_to_json(id, path, entries);
    serde_json::to_string(&fd_json).unwrap_or("".into())
}

pub fn _make_fd_to_json(id: i32, path: String, entries: &Vec<FileEntry>) -> Map<String, Value> {
    let mut fd_json = serde_json::Map::new();
    fd_json.insert("id".into(), json!(id));
    fd_json.insert("path".into(), json!(path));

    let mut entries_out = vec![];
    for entry in entries {
        let mut entry_map = serde_json::Map::new();
        entry_map.insert("entry_type".into(), json!(entry.entry_type.value()));
        entry_map.insert("name".into(), json!(entry.name));
        entry_map.insert("size".into(), json!(entry.size));
        entry_map.insert("modified_time".into(), json!(entry.modified_time));
        entries_out.push(entry_map);
    }
    fd_json.insert("entries".into(), json!(entries_out));
    fd_json
}

pub fn make_vec_fd_to_json(fds: &[FileDirectory]) -> String {
    let mut fd_jsons = vec![];

    for fd in fds.iter() {
        let fd_json = _make_fd_to_json(fd.id, fd.path.clone(), &fd.entries);
        fd_jsons.push(fd_json);
    }

    serde_json::to_string(&fd_jsons).unwrap_or("".into())
}

pub fn make_empty_dirs_response_to_json(res: &ReadEmptyDirsResponse) -> String {
    let mut map: Map<String, Value> = serde_json::Map::new();
    map.insert("path".into(), json!(res.path));

    let mut fd_jsons = vec![];

    for fd in res.empty_dirs.iter() {
        let fd_json = _make_fd_to_json(fd.id, fd.path.clone(), &fd.entries);
        fd_jsons.push(fd_json);
    }
    map.insert("empty_dirs".into(), fd_jsons.into());

    serde_json::to_string(&map).unwrap_or("".into())
}

/// The function to handle the url scheme sent by the system.
///
/// 1. Try to send the url scheme from ipc.
/// 2. If failed to send the url scheme, we open a new main window to handle this url scheme.
pub fn handle_url_scheme(url: String) {
    #[cfg(not(target_os = "ios"))]
    if let Err(err) = crate::ipc::send_url_scheme(url.clone()) {
        log::debug!("Send the url to the existing flutter process failed, {}. Let's open a new program to handle this.", err);
        let _ = crate::run_me(vec![url]);
    }
}

#[inline]
pub fn encode64<T: AsRef<[u8]>>(input: T) -> String {
    #[allow(deprecated)]
    base64::encode(input)
}

#[inline]
pub fn decode64<T: AsRef<[u8]>>(input: T) -> Result<Vec<u8>, base64::DecodeError> {
    #[allow(deprecated)]
    base64::decode(input)
}

pub async fn get_key(sync: bool) -> String {
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::windows::get_license_from_exe_name() {
        if !lic.key.is_empty() {
            return lic.key;
        }
    }
    #[cfg(target_os = "ios")]
    let mut key = Config::get_option("key");
    #[cfg(not(target_os = "ios"))]
    let mut key = if sync {
        Config::get_option("key")
    } else {
        let mut options = crate::ipc::get_options_async().await;
        options.remove("key").unwrap_or_default()
    };
    if key.is_empty() {
        key = config::RS_PUB_KEY.to_owned();
    }
    key
}

pub fn pk_to_fingerprint(pk: Vec<u8>) -> String {
    let s: String = pk.iter().map(|u| format!("{:02x}", u)).collect();
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if i > 0 && i % 4 == 0 {
                format!(" {}", c)
            } else {
                format!("{}", c)
            }
        })
        .collect()
}

#[inline]
pub async fn get_next_nonkeyexchange_msg(
    conn: &mut Stream,
    timeout: Option<u64>,
) -> Option<RendezvousMessage> {
    let timeout = timeout.unwrap_or(READ_TIMEOUT);
    for _ in 0..2 {
        if let Some(Ok(bytes)) = conn.next_timeout(timeout).await {
            if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                match &msg_in.union {
                    Some(rendezvous_message::Union::KeyExchange(_)) => {
                        continue;
                    }
                    _ => {
                        return Some(msg_in);
                    }
                }
            }
        }
        break;
    }
    None
}

#[cfg(all(target_os = "windows", not(target_pointer_width = "64")))]
pub fn check_process(arg: &str, same_session_id: bool) -> bool {
    let mut path = std::env::current_exe().unwrap_or_default();
    if let Ok(linked) = path.read_link() {
        path = linked;
    }
    let Some(filename) = path.file_name() else {
        return false;
    };
    let filename = filename.to_string_lossy().to_string();
    match crate::platform::windows::get_pids_with_first_arg_check_session(
        &filename,
        arg,
        same_session_id,
    ) {
        Ok(pids) => {
            let self_pid = hbb_common::sysinfo::Pid::from_u32(std::process::id());
            pids.into_iter().filter(|pid| *pid != self_pid).count() > 0
        }
        Err(e) => {
            log::error!("Failed to check process with arg: \"{}\", {}", arg, e);
            false
        }
    }
}

#[allow(unused_mut)]
#[cfg(not(all(target_os = "windows", not(target_pointer_width = "64"))))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn check_process(arg: &str, mut same_uid: bool) -> bool {
    #[cfg(target_os = "macos")]
    if !crate::platform::is_root() && !same_uid {
        log::warn!("Can not get other process's command line arguments on macos without root");
        same_uid = true;
    }
    use hbb_common::sysinfo::System;
    let mut sys = System::new();
    sys.refresh_processes();
    let mut path = std::env::current_exe().unwrap_or_default();
    if let Ok(linked) = path.read_link() {
        path = linked;
    }
    let path = path.to_string_lossy().to_lowercase();
    let my_uid = sys
        .process((std::process::id() as usize).into())
        .map(|x| x.user_id())
        .unwrap_or_default();
    for (_, p) in sys.processes().iter() {
        let mut cur_path = p.exe().to_path_buf();
        if let Ok(linked) = cur_path.read_link() {
            cur_path = linked;
        }
        if cur_path.to_string_lossy().to_lowercase() != path {
            continue;
        }
        if p.pid().to_string() == std::process::id().to_string() {
            continue;
        }
        if !crate::platform::is_own_process(p.pid().as_u32()) {
            continue;
        }
        if same_uid && p.user_id() != my_uid {
            continue;
        }
        // on mac, p.cmd() get "/Applications/RustDesk.app/Contents/MacOS/RustDesk", "XPC_SERVICE_NAME=com.carriez.RustDesk_server"
        let parg = if p.cmd().len() <= 1 { "" } else { &p.cmd()[1] };
        if arg.is_empty() {
            if !parg.starts_with("--") {
                return true;
            }
        } else if arg == parg {
            return true;
        }
    }
    false
}

/// Kept for the call sites upstream has, and does nothing: QRDeskServer never offers a
/// `KeyExchange`, so the connection to the ID server stays plain TCP (or WSS, which is
/// encrypted already). Upstream waited up to `READ_TIMEOUT` (18 s) for the server to speak
/// first and then failed with "deadline has elapsed"; that broke the reverse connection of
/// "switch sides" and the TCP registration (measured against the real server, doc 75 B.1).
/// Nothing secret may be sent on these connections: the API fallback over this channel is
/// off for that reason (`should_use_raw_tcp_for_api`).
///
/// 保留上游的调用点，但什么也不做：QRDeskServer 从不发 `KeyExchange`，到 ID 服务器的连接
/// 一直是明文 TCP（WSS 本身已加密）。上游会等服务器先发言，最多 `READ_TIMEOUT`（18 秒），
/// 然后以 "deadline has elapsed" 失败，“切换控制方向”的反向连接和 TCP 注册因此都失败
/// （已对真实服务端实测，文档 75 B.1）。这些连接上不能发送机密：经这条通道的 API 回退
/// 为此关闭（`should_use_raw_tcp_for_api`）。
pub async fn secure_tcp(_conn: &mut Stream, _key: &str) -> ResultType<()> {
    Ok(())
}

#[inline]
fn get_pk(pk: &[u8]) -> Option<[u8; 32]> {
    if pk.len() == 32 {
        let mut tmp = [0u8; 32];
        tmp[..].copy_from_slice(&pk);
        Some(tmp)
    } else {
        None
    }
}

#[inline]
pub fn get_rs_pk(str_base64: &str) -> Option<sign::PublicKey> {
    if let Ok(pk) = crate::decode64(str_base64) {
        get_pk(&pk).map(|x| sign::PublicKey(x))
    } else {
        None
    }
}

pub fn decode_id_pk(signed: &[u8], key: &sign::PublicKey) -> ResultType<(String, [u8; 32])> {
    decode_id_pk_enc(signed, key).map(|(id, pk, _)| (id, pk))
}

/// [`decode_id_pk`] with the session encryption version the device offers.
///
/// 与 [`decode_id_pk`] 相同，另外返回设备声明支持的会话加密版本。
pub fn decode_id_pk_enc(
    signed: &[u8],
    key: &sign::PublicKey,
) -> ResultType<(String, [u8; 32], u32)> {
    let res = IdPk::parse_from_bytes(
        &sign::verify(signed, key).map_err(|_| anyhow!("Signature mismatch"))?,
    )?;
    if let Some(pk) = get_pk(&res.pk) {
        Ok((res.id, pk, res.qrd_enc))
    } else {
        bail!("Wrong their public length");
    }
}

/// Doc 44, the controller's half: makes the session key for the device that sent
/// `signed_id` (verified; `their_pk` and `offered` come from it). Send the
/// message as it is, then use the encryption.
///
/// 控制端的一半：为发来 `signed_id` 的设备生成会话密钥。`signed_id` 必须已验过签，`their_pk` 和
/// `offered` 取自其中。返回的消息要原样发出，之后才启用加密。v2 把双方的握手消息都绑进密钥，中
/// 间人改掉版本号只会让会话无法解密，不会悄悄降级。
pub fn qrd_session_key(
    signed_id: &[u8],
    their_pk: [u8; 32],
    offered: u32,
) -> ResultType<(PublicKey, tcp::Encrypt)> {
    let (asymmetric_value, symmetric_value, key) = create_symmetric_key_msg(their_pk);
    let v2 = offered >= tcp::QRD_ENC_VERSION;
    let enc = if v2 {
        tcp::Encrypt::new_v2(key, &[signed_id, &asymmetric_value, &symmetric_value], true)?
    } else {
        tcp::Encrypt::new(key)
    };
    Ok((
        PublicKey {
            asymmetric_value,
            symmetric_value,
            qrd_enc: if v2 { tcp::QRD_ENC_VERSION } else { 0 },
            ..Default::default()
        },
        enc,
    ))
}

/// The controlled side's half: `signed_id` is what it sent, `answer` came back.
///
/// 被控端的一半：`signed_id` 是本机发出的内容，`answer` 是收到的应答；两者必须与线上传输的字节
/// 完全一致，否则双方密钥不同。
pub fn qrd_accept_session_key(
    signed_id: &[u8],
    answer: &PublicKey,
    our_sk: &box_::SecretKey,
) -> ResultType<tcp::Encrypt> {
    let (asym, sym) = (&answer.asymmetric_value, &answer.symmetric_value);
    let key = tcp::Encrypt::decode(sym, asym, our_sk)?;
    if answer.qrd_enc >= tcp::QRD_ENC_VERSION {
        tcp::Encrypt::new_v2(key, &[signed_id, asym, sym], false)
    } else {
        Ok(tcp::Encrypt::new(key))
    }
}

/// Seals a new session key to `their_pk_b`. The all-zero nonce is safe only because the key
/// pair is made here and used for this one message.
///
/// 把新的会话密钥封装给 `their_pk_b`。全零随机数之所以安全，只因为密钥对在此生成、只用于这一条
/// 消息。
pub fn create_symmetric_key_msg(their_pk_b: [u8; 32]) -> (Bytes, Bytes, secretbox::Key) {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let (our_pk_b, out_sk_b) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sealed_key = box_::seal(&key.0, &nonce, &their_pk_b, &out_sk_b);
    (Vec::from(our_pk_b.0).into(), sealed_key.into(), key)
}

#[inline]
pub fn using_public_server() -> bool {
    crate::get_custom_rendezvous_server(get_option("custom-rendezvous-server")).is_empty()
}

pub struct ThrottledInterval {
    interval: Interval,
    next_tick: Instant,
    min_interval: Duration,
}

impl ThrottledInterval {
    pub fn new(i: Interval) -> ThrottledInterval {
        let period = i.period();
        ThrottledInterval {
            interval: i,
            next_tick: Instant::now(),
            min_interval: Duration::from_secs_f64(period.as_secs_f64() * 0.9),
        }
    }

    pub async fn tick(&mut self) -> Instant {
        let instant = poll_fn(|cx| self.poll_tick(cx));
        instant.await
    }

    pub fn poll_tick(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Instant> {
        match self.interval.poll_tick(cx) {
            Poll::Ready(instant) => {
                let now = Instant::now();
                if self.next_tick <= now {
                    self.next_tick = now + self.min_interval;
                    Poll::Ready(instant)
                } else {
                    // This call is required since tokio 1.27
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub type RustDeskInterval = ThrottledInterval;

#[inline]
pub fn rustdesk_interval(i: Interval) -> ThrottledInterval {
    ThrottledInterval::new(i)
}

pub fn load_custom_client() {
    #[cfg(debug_assertions)]
    if let Ok(data) = std::fs::read_to_string("./custom.txt") {
        read_custom_client(data.trim());
        return;
    }
    let Some(path) = std::env::current_exe().map_or(None, |x| x.parent().map(|x| x.to_path_buf()))
    else {
        return;
    };
    #[cfg(target_os = "macos")]
    let path = path.join("../Resources");
    let path = path.join("custom.txt");
    if path.is_file() {
        let Ok(data) = std::fs::read_to_string(&path) else {
            log::error!("Failed to read custom client config");
            return;
        };
        read_custom_client(&data.trim());
    }
}

fn read_custom_client_advanced_settings(
    settings: serde_json::Value,
    map_display_settings: &HashMap<String, &&str>,
    map_local_settings: &HashMap<String, &&str>,
    map_settings: &HashMap<String, &&str>,
    map_buildin_settings: &HashMap<String, &&str>,
    is_override: bool,
) {
    let mut display_settings = if is_override {
        config::OVERWRITE_DISPLAY_SETTINGS.write().unwrap()
    } else {
        config::DEFAULT_DISPLAY_SETTINGS.write().unwrap()
    };
    let mut local_settings = if is_override {
        config::OVERWRITE_LOCAL_SETTINGS.write().unwrap()
    } else {
        config::DEFAULT_LOCAL_SETTINGS.write().unwrap()
    };
    let mut server_settings = if is_override {
        config::OVERWRITE_SETTINGS.write().unwrap()
    } else {
        config::DEFAULT_SETTINGS.write().unwrap()
    };
    let mut buildin_settings = config::BUILTIN_SETTINGS.write().unwrap();

    if let Some(settings) = settings.as_object() {
        for (k, v) in settings {
            let Some(v) = v.as_str() else {
                continue;
            };
            if let Some(k2) = map_display_settings.get(k) {
                display_settings.insert(k2.to_string(), v.to_owned());
            } else if let Some(k2) = map_local_settings.get(k) {
                local_settings.insert(k2.to_string(), v.to_owned());
            } else if let Some(k2) = map_settings.get(k) {
                server_settings.insert(k2.to_string(), v.to_owned());
            } else if let Some(k2) = map_buildin_settings.get(k) {
                buildin_settings.insert(k2.to_string(), v.to_owned());
            } else {
                let k2 = k.replace("_", "-");
                let k = k2.replace("-", "_");
                // display
                display_settings.insert(k.clone(), v.to_owned());
                display_settings.insert(k2.clone(), v.to_owned());
                // local
                local_settings.insert(k.clone(), v.to_owned());
                local_settings.insert(k2.clone(), v.to_owned());
                // server
                server_settings.insert(k.clone(), v.to_owned());
                server_settings.insert(k2.clone(), v.to_owned());
                // buildin
                buildin_settings.insert(k.clone(), v.to_owned());
                buildin_settings.insert(k2.clone(), v.to_owned());
            }
        }
    }
}

#[inline]
#[cfg(target_os = "macos")]
pub fn get_dst_align_rgba() -> usize {
    // https://developer.apple.com/forums/thread/712709
    // Memory alignment should be multiple of 64.
    if crate::ui_interface::use_texture_render() {
        64
    } else {
        1
    }
}

#[inline]
#[cfg(not(target_os = "macos"))]
pub fn get_dst_align_rgba() -> usize {
    1
}

/// QRDesk (doc 29, 29a §2.6): upstream's "custom client" configuration is
/// not accepted. It was verified with upstream RustDesk's signing key, so a
/// `custom.txt` signed by upstream, put next to the program, could change
/// QRDesk's server or even its name. QRDesk is configured by its own setup
/// wizard and installer options instead.
///
/// 不接受上游的“自定义客户端”配置。它用上游的签名密钥校验，因此放在程序旁边、由上游签名的
/// `custom.txt` 就能改掉服务器甚至程序名称。QRDesk 只由自己的向导和安装参数配置。
pub fn read_custom_client(config: &str) {
    if !config.trim().is_empty() {
        log::warn!("custom client configuration ignored: not supported by QRDesk");
    }
}

#[allow(dead_code)]
fn read_custom_client_upstream(config: &str) {
    let Ok(data) = decode64(config) else {
        log::error!("Failed to decode custom client config");
        return;
    };
    const KEY: &str = "5Qbwsde3unUcJBtrx9ZkvUmwFNoExHzpryHuPUdqlWM=";
    let Some(pk) = get_rs_pk(KEY) else {
        log::error!("Failed to parse public key of custom client");
        return;
    };
    let Ok(data) = sign::verify(&data, &pk) else {
        log::error!("Failed to dec custom client config");
        return;
    };
    let Ok(mut data) =
        serde_json::from_slice::<std::collections::HashMap<String, serde_json::Value>>(&data)
    else {
        log::error!("Failed to parse custom client config");
        return;
    };

    if let Some(app_name) = data.remove("app-name") {
        if let Some(app_name) = app_name.as_str() {
            *config::APP_NAME.write().unwrap() = app_name.to_owned();
        }
    }

    let mut map_display_settings = HashMap::new();
    for s in keys::KEYS_DISPLAY_SETTINGS {
        map_display_settings.insert(s.replace("_", "-"), s);
    }
    let mut map_local_settings = HashMap::new();
    for s in keys::KEYS_LOCAL_SETTINGS {
        map_local_settings.insert(s.replace("_", "-"), s);
    }
    let mut map_settings = HashMap::new();
    for s in keys::KEYS_SETTINGS {
        map_settings.insert(s.replace("_", "-"), s);
    }
    let mut buildin_settings = HashMap::new();
    for s in keys::KEYS_BUILDIN_SETTINGS {
        buildin_settings.insert(s.replace("_", "-"), s);
    }
    if let Some(default_settings) = data.remove("default-settings") {
        read_custom_client_advanced_settings(
            default_settings,
            &map_display_settings,
            &map_local_settings,
            &map_settings,
            &buildin_settings,
            false,
        );
    }
    if let Some(overwrite_settings) = data.remove("override-settings") {
        read_custom_client_advanced_settings(
            overwrite_settings,
            &map_display_settings,
            &map_local_settings,
            &map_settings,
            &buildin_settings,
            true,
        );
    }
    for (k, v) in data {
        if let Some(v) = v.as_str() {
            config::HARD_SETTINGS
                .write()
                .unwrap()
                .insert(k, v.to_owned());
        };
    }
}

/// Doc 43 FL-03: a random code in this user's local settings. The command line
/// puts it in the `qrdesk://` link it hands to the running window; a web page
/// does not know it, so the window asks before it opens a link without it.
/// `create`: make one if there is none (the main window does, whose settings
/// are the ones compared).
///
/// 存在本用户本地设置里的随机码。命令行把它放进交给主窗口的 `qrdesk://` 链接；网页不知道它，所
/// 以没有它的链接要先经用户确认。`create`：没有时生成一个（由主窗口生成，比对的就是主窗口的设
/// 置）。
pub fn qrd_link_code(create: bool) -> String {
    const KEY: &str = "qrd-link-code";
    let code = LocalConfig::get_option(KEY);
    if !code.is_empty() || !create {
        return code;
    }
    let code = uuid::Uuid::new_v4().simple().to_string();
    LocalConfig::set_option(KEY.to_owned(), code.clone());
    code
}

#[inline]
pub fn is_empty_uni_link(arg: &str) -> bool {
    let prefix = crate::get_uri_prefix();
    if !arg.starts_with(&prefix) {
        return false;
    }
    arg[prefix.len()..].chars().all(|c| c == '/')
}

pub fn get_hwid() -> Bytes {
    use hbb_common::sha2::{Digest, Sha256};

    let uuid = hbb_common::get_uuid();
    let mut hasher = Sha256::new();
    hasher.update(&uuid);
    Bytes::from(hasher.finalize().to_vec())
}

#[inline]
pub fn get_builtin_option(key: &str) -> String {
    config::BUILTIN_SETTINGS
        .read()
        .unwrap()
        .get(key)
        .cloned()
        .unwrap_or_default()
}

#[inline]
pub fn is_custom_client() -> bool {
    get_app_name() != "QRDesk"
}

pub fn verify_login(_raw: &str, _id: &str) -> bool {
    true
    /*
    if is_custom_client() {
        return true;
    }
    #[cfg(debug_assertions)]
    return true;
    let Ok(pk) = crate::decode64("IycjQd4TmWvjjLnYd796Rd+XkK+KG+7GU1Ia7u4+vSw=") else {
        return false;
    };
    let Some(key) = get_pk(&pk).map(|x| sign::PublicKey(x)) else {
        return false;
    };
    let Ok(v) = crate::decode64(raw) else {
        return false;
    };
    let raw = sign::verify(&v, &key).unwrap_or_default();
    let v_str = std::str::from_utf8(&raw)
        .unwrap_or_default()
        .split(":")
        .next()
        .unwrap_or_default();
    v_str == id
    */
}

#[inline]
pub fn is_udp_disabled() -> bool {
    Config::get_option(keys::OPTION_DISABLE_UDP) == "Y"
}

// QRDesk: no public STUN servers. Upstream asked stun.l.google.com,
// stun.cloudflare.com and stun.nextcloud.com for the public address; a
// self-hosted deployment should not talk to third parties on every connect.
// IPv4: QRDeskServer answers `TestNatRequest` over UDP itself.
// IPv6: home and office IPv6 is almost never translated, so the address the
// kernel would use as the source of an outgoing packet *is* the public one.
// `connect` on a UDP socket only does a route lookup -- nothing is sent.

/// The external IPv4 address as a public STUN server sees it. Disabled in
/// QRDesk (see above); the UDP NAT test against our own server is used instead.
pub async fn test_nat_ipv4() -> ResultType<(SocketAddr, String)> {
    bail!("public STUN servers are not used")
}

/// Where to point the route lookup for the IPv6 source address: the
/// rendezvous server if it has an IPv6 address, else any global address (a
/// public DNS resolver; no packet is sent to it).
fn ipv6_route_probe_target() -> SocketAddr {
    const FALLBACK: &str = "[2001:4860:4860::8888]:53";
    let host = crate::check_port(Config::get_rendezvous_server(), RENDEZVOUS_PORT);
    host.to_socket_addrs()
        .ok()
        .and_then(|mut it| it.find(|a| a.is_ipv6()))
        .unwrap_or_else(|| FALLBACK.parse().unwrap())
}

/// The local IPv6 address the kernel picks for outgoing traffic, if any.
async fn test_bind_ipv6() -> ResultType<SocketAddr> {
    let local_addr = SocketAddr::from(([0u16; 8], 0)); // [::]:0
    let socket = UdpSocket::bind(local_addr).await?;
    let target = tokio::task::spawn_blocking(ipv6_route_probe_target).await?;
    socket.connect(target).await?;
    Ok(socket.local_addr()?)
}

/// Whether `ip` can be offered to a peer for IPv6 P2P: global unicast only.
///
/// 能否把 `ip` 提供给对端做 IPv6 直连：仅限全球单播地址。
pub fn is_usable_ipv6(ip: &std::net::Ipv6Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && (ip.segments()[0] & 0xe000) == 0x2000
        && ip.segments()[..2] != [0x2001, 0x0db8]
}

/// Refresh the public IPv6 address (at most once a minute). Returns `None`:
/// the lookup is local and finishes before this returns (the upstream
/// signature returned a STUN job to await).
pub async fn test_ipv6() -> Option<tokio::task::JoinHandle<()>> {
    if PUBLIC_IPV6_ADDR
        .lock()
        .unwrap()
        .1
        .map(|x| x.elapsed().as_secs() < 60)
        .unwrap_or(false)
    {
        return None;
    }
    PUBLIC_IPV6_ADDR.lock().unwrap().1 = Some(Instant::now());
    let found = match test_bind_ipv6().await {
        Ok(mut addr) => match addr.ip() {
            std::net::IpAddr::V6(ip) if is_usable_ipv6(&ip) => {
                addr.set_port(0);
                Some(addr)
            }
            _ => None,
        },
        Err(e) => {
            log::debug!("no IPv6 route: {}", e);
            None
        }
    };
    let mut g = PUBLIC_IPV6_ADDR.lock().unwrap();
    if g.0 != found {
        match found {
            Some(a) => log::info!("IPv6 P2P address: {}", a.ip()),
            None => log::info!("IPv6 P2P: no global IPv6 address"),
        }
    }
    g.0 = found;
    None
}

/// The plain UDP punch: empty datagrams until one comes back (`listen`: until the first real one,
/// which is returned). Used for connection setup and by peers without authenticated punches.
///
/// 普通 UDP 打洞：不断发空包直到有回音（`listen` 时等第一个有内容的包并返回）。用于建立连接，以
/// 及不支持带验证打洞的旧版。
pub async fn punch_udp(
    socket: Arc<UdpSocket>,
    listen: bool,
) -> ResultType<Option<bytes::BytesMut>> {
    let mut retry_interval = Duration::from_millis(20);
    const MAX_INTERVAL: Duration = Duration::from_millis(200);
    const MAX_TIME: Duration = Duration::from_secs(20);
    let mut packets_sent = 0;
    socket.send(&[]).await.ok();
    packets_sent += 1;
    let mut last_send_time = Instant::now();
    let tm = Instant::now();
    let mut data = [0u8; 1500];
    let mut resets = 0u32;

    loop {
        tokio::select! {
            _ = hbb_common::sleep(retry_interval.as_secs_f32()) => {
                if tm.elapsed() > MAX_TIME {
                    bail!("UDP punch is timed out, stop sending packets after {:?} packets", packets_sent);
                }
                let elapsed = last_send_time.elapsed();

                if elapsed >= retry_interval {
                    socket.send(&[]).await.ok();
                    packets_sent += 1;

                    // Exponentially increase interval to reduce network pressure
                    retry_interval = std::cmp::min(
                        Duration::from_millis((retry_interval.as_millis() as f64 * 1.5) as u64),
                        MAX_INTERVAL
                    );
                    last_send_time = Instant::now();
                }
            }
            res = socket.recv(&mut data) => match res {
                // b28: an ICMP "unreachable" for one of our packets (the
                // peer's firewall before its own first packet has opened it)
                // surfaces on Windows as WSAECONNRESET / refused on the next
                // recv. That is normal while punching: keep going.
                Err(e) if hbb_common::udp::is_about_one_datagram(&e)
                    && tm.elapsed() <= MAX_TIME => {
                    resets += 1;
                    if resets == 1 {
                        log::debug!("UDP punch: {e} after {packets_sent} packets, continuing");
                    }
                    // Avoid spinning if the error repeats immediately.
                    hbb_common::sleep(0.005).await;
                    continue;
                }
                Err(e) => bail!("UDP punch failed, {packets_sent} packets sent: {e}"),
                Ok(n) => {
                    // log::debug!("UDP punch succeeded after sending {} packets after {:?}", packets_sent, tm.elapsed());
                    if listen {
                        if n == 0 {
                            continue;
                        }
                        return Ok(Some(bytes::BytesMut::from(&data[..n])));
                    }
                    return Ok(None);
                }
            }
        }
    }
}

fn test_ipv6_sync() {
    #[tokio::main(flavor = "current_thread")]
    async fn func() {
        if let Some(job) = test_ipv6().await {
            job.await.ok();
        }
    }
    std::thread::spawn(func);
}

pub async fn get_ipv6_socket() -> Option<(Arc<UdpSocket>, bytes::Bytes)> {
    let Some(addr) = PUBLIC_IPV6_ADDR.lock().unwrap().0 else {
        return None;
    };

    match UdpSocket::bind(addr).await {
        Err(err) => {
            log::warn!("Failed to create UDP socket for IPv6: {err}");
        }
        Ok(socket) => {
            if let Ok(local_addr_v6) = socket.local_addr() {
                return Some((
                    Arc::new(socket),
                    hbb_common::AddrMangle::encode(local_addr_v6).into(),
                ));
            }
        }
    }
    None
}

// The color is the same to `str2color()` in flutter.
pub fn str2color(s: &str, alpha: u8) -> u32 {
    let bytes = s.as_bytes();
    // dart code `160 << 16 + 114 << 8 + 91` results `0`.
    let mut hash: u32 = 0;
    for &byte in bytes {
        let code = byte as u32;
        hash = code.wrapping_add((hash << 5).wrapping_sub(hash));
    }

    hash = hash % 16777216;
    let rgb = hash & 0xFF7FFF;

    (alpha as u32) << 24 | rgb
}

/// Check control permission state from a u64 bitmap.
/// Each permission uses 2 bits: 0 = not set, 1 = disable, 2 = enable, 3 = invalid (treated as not set)
/// Returns: Some(true) = enabled, Some(false) = disabled, None = not set or invalid
pub fn get_control_permission(
    permissions: u64,
    permission: hbb_common::rendezvous_proto::control_permissions::Permission,
) -> Option<bool> {
    use hbb_common::protobuf::Enum;
    let index = permission.value();
    if index >= 0 && index < 32 {
        let shift = index * 2;
        let value = (permissions >> shift) & 0b11;
        match value {
            1 => Some(false), // disable
            2 => Some(true),  // enable
            _ => None,        // 0 = not set, 3 = invalid
        }
    } else {
        None
    }
}

pub fn is_direct_ip_access(peer: &str) -> bool {
    hbb_common::is_ip_str(peer) || hbb_common::is_domain_port_str(peer)
}

// Align the maximum length of the peer id to the maximum length of the peer id in the server.
const MAX_UNTRUSTED_PEER_ID_LEN: usize = 253;
const UNTRUSTED_PEER_ID_FORBIDDEN_CHARS: &[char] = &['"', '<', '>', '/', '\\', '|', '?', '*'];

// Shared validation for peer/connect ids that cross untrusted boundaries before
// they are stored or written into command/script contexts.
pub fn is_valid_untrusted_peer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_UNTRUSTED_PEER_ID_LEN
        && !id.chars().any(|ch| {
            ch.is_control() || ch.is_whitespace() || UNTRUSTED_PEER_ID_FORBIDDEN_CHARS.contains(&ch)
        })
}

/// A port of this machine that nobody listens on, and that stays so until the test itself does.
///
/// Not one the system gave out and that was closed again: it gives the same one to the next test
/// that asks, a program another test is just starting holds a copy of the socket for a moment, and
/// a connection to it can even get it as its own port and reach itself. The system gives out none
/// from below 32768 on any of our systems.
///
/// 本机上没有人监听、并且在测试自己用它之前一直如此的端口。不能向系统要一个再关掉：系统会把它给下一个
/// 来要端口的测试；别的测试正在启动的程序会短暂持有这个套接字的副本；连接它的一方甚至可能分到同一个端口，
/// 连到自己。在我们支持的系统上，系统不会分配 32768 以下的端口。
#[cfg(test)]
pub(crate) fn qrd_unused_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    const FIRST: u32 = 22_000;
    const COUNT: u32 = 10_000;
    for _ in 0..COUNT {
        // Another run of the tests at the same time starts elsewhere.
        let n = std::process::id() * 40 + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = (FIRST + n % COUNT) as u16;
        // Not a bind: that would be a socket to copy. On Windows there are no copies, and a refused
        // connection takes two seconds.
        let free = if cfg!(windows) {
            std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        } else {
            std::net::TcpStream::connect(("127.0.0.1", port)).is_err()
        };
        if free {
            return port;
        }
    }
    panic!("no unused port");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Manual probe against a real ID server, not part of run-tests.sh: `QRD_PROBE_SERVER`
    /// is `host:port` of its TCP port, `QRD_PROBE_KEY` its public key. Does what the
    /// relay request and the TCP registration do first (`connect_tcp` + `secure_tcp`), then
    /// sends one `TestNatRequest`, which the server answers without storing anything.
    ///
    /// 手工探测真实 ID 服务器，不在 run-tests.sh 里：`QRD_PROBE_SERVER` 是它 TCP 端口的
    /// `host:port`，`QRD_PROBE_KEY` 是它的公钥。先做中继申请和 TCP 注册开头的两步
    /// （`connect_tcp` + `secure_tcp`），再发一条服务端不留记录的 `TestNatRequest`。
    #[tokio::test]
    #[ignore]
    async fn qrd_probe_secure_tcp() {
        let (Ok(server), Ok(key)) = (
            std::env::var("QRD_PROBE_SERVER"),
            std::env::var("QRD_PROBE_KEY"),
        ) else {
            panic!("set QRD_PROBE_SERVER and QRD_PROBE_KEY");
        };
        let mut conn = socket_client::connect_tcp(&*server, CONNECT_TIMEOUT)
            .await
            .expect("connect");
        let t = std::time::Instant::now();
        let res = secure_tcp(&mut conn, &key).await;
        eprintln!(
            "probe: secure_tcp took {} ms, result {:?}",
            t.elapsed().as_millis(),
            res
        );
        res.expect("secure_tcp");
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_test_nat_request(TestNatRequest::default());
        conn.send(&msg_out).await.expect("send");
        let msg_in = get_next_nonkeyexchange_msg(&mut conn, None).await;
        let ok = matches!(
            msg_in.and_then(|m| m.union),
            Some(rendezvous_message::Union::TestNatResponse(_))
        );
        eprintln!("probe: TestNatResponse received: {}", ok);
        assert!(ok);
    }

    /// Manual probe of TCP registration (doc 76), not part of run-tests.sh: needs a
    /// QRDeskServer at `QRD_PROBE_SERVER` (`host:port` of its signalling port) with key
    /// `QRD_PROBE_KEY`, and takes about a minute. Registers the way
    /// `RendezvousMediator::start_tcp` does (same stream, `secure_tcp`, `RegisterPk`, echoed
    /// heartbeats), stays online past `REG_TIMEOUT`, gets a relay-only PunchHole, and goes
    /// offline as soon as the connection closes.
    ///
    /// 手工探测 TCP 注册（文档 76），不在 run-tests.sh 里：需要 `QRD_PROBE_SERVER`（信令端口的
    /// `host:port`）上的 QRDeskServer 及其公钥 `QRD_PROBE_KEY`，约需一分钟。按
    /// `RendezvousMediator::start_tcp` 的做法注册（同样的流、`secure_tcp`、`RegisterPk`、回送
    /// 心跳），在线超过 `REG_TIMEOUT`，收到只许中继的 PunchHole，连接一关立即离线。
    #[tokio::test]
    #[ignore]
    async fn qrd_probe_tcp_registration() {
        use hbb_common::sodiumoxide::randombytes::randombytes;
        let (Ok(server), Ok(key)) = (
            std::env::var("QRD_PROBE_SERVER"),
            std::env::var("QRD_PROBE_KEY"),
        ) else {
            panic!("set QRD_PROBE_SERVER and QRD_PROBE_KEY");
        };
        let id = format!("3102{:05}", hbb_common::rand::random::<u16>());
        async fn online(server: &str, id: &str) -> bool {
            let q = std::env::var("QRD_PROBE_ONLINE").unwrap_or(increase_port(server, -1));
            let mut c = socket_client::connect_tcp(&*q, CONNECT_TIMEOUT)
                .await
                .unwrap();
            let mut m = RendezvousMessage::new();
            m.set_online_request(OnlineRequest {
                id: "310099999".to_owned(),
                peers: vec![id.to_owned()],
                ..Default::default()
            });
            c.send(&m).await.unwrap();
            let b = c.next_timeout(3000).await.unwrap().unwrap();
            match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
                Some(rendezvous_message::Union::OnlineResponse(r)) => r.states[0] & 0x80 != 0,
                other => panic!("unexpected {other:?}"),
            }
        }

        // The device: what start_tcp does.
        let mut t = socket_client::connect_tcp(&*server, CONNECT_TIMEOUT)
            .await
            .unwrap();
        secure_tcp(&mut t, &key).await.unwrap();
        let nonce = randombytes(16);
        let mut m = RendezvousMessage::new();
        m.set_register_pk(RegisterPk {
            id: id.clone(),
            uuid: randombytes(16).into(),
            pk: randombytes(32).into(),
            hostname: "probe".to_owned(),
            qrd_nonce: nonce.clone().into(),
            ..Default::default()
        });
        t.send(&m).await.unwrap();
        loop {
            let b = t.next_timeout(3000).await.unwrap().unwrap();
            if b.is_empty() {
                t.send_bytes(Bytes::new()).await.unwrap();
                continue;
            }
            match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
                Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                    assert_eq!(r.result.enum_value(), Ok(register_pk_response::Result::OK));
                    assert_eq!(r.qrd_nonce, nonce);
                    eprintln!("probe: registered {id}, keep_alive {}", r.keep_alive);
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let (stop_tx, mut stop_rx) = hbb_common::tokio::sync::oneshot::channel::<()>();
        let device = hbb_common::tokio::spawn(async move {
            let (mut beats, mut got) = (0, Vec::new());
            loop {
                hbb_common::tokio::select! {
                    _ = &mut stop_rx => break,
                    r = t.next() => match r {
                        Some(Ok(b)) if b.is_empty() => {
                            beats += 1;
                            t.send_bytes(Bytes::new()).await.unwrap();
                        }
                        Some(Ok(b)) => got.push(RendezvousMessage::parse_from_bytes(&b).unwrap()),
                        _ => panic!("server closed the registered connection"),
                    }
                }
            }
            (beats, got, t)
        });

        // Online well past REG_TIMEOUT (30 s), on the heartbeat alone.
        hbb_common::tokio::time::sleep(std::time::Duration::from_secs(45)).await;
        let on = online(&server, &id).await;
        eprintln!("probe: online after 45 s: {on}");
        assert!(on);

        // A controller asks to connect: the device gets a relay-only PunchHole on its connection.
        // From another address (`QRD_PROBE_CTL`, e.g. `[::1]:port`), or the server sees one
        // LAN and sends FetchLocalAddr instead.
        let ctl = std::env::var("QRD_PROBE_CTL").unwrap_or(server.clone());
        let mut c = socket_client::connect_tcp(&*ctl, CONNECT_TIMEOUT)
            .await
            .unwrap();
        let mut m = RendezvousMessage::new();
        m.set_punch_hole_request(PunchHoleRequest {
            id: id.clone(),
            licence_key: key.clone(),
            udp_port: 4000,
            version: crate::VERSION.to_owned(),
            ..Default::default()
        });
        c.send(&m).await.unwrap();
        hbb_common::tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        stop_tx.send(()).unwrap();
        let (beats, got, t) = device.await.unwrap();
        let punch = got.iter().find_map(|m| match &m.union {
            Some(rendezvous_message::Union::PunchHole(ph)) => Some(ph.clone()),
            _ => None,
        });
        eprintln!(
            "probe: delivered {:?}",
            got.iter()
                .map(|m| format!("{:?}", m.union)
                    .chars()
                    .take(40)
                    .collect::<String>())
                .collect::<Vec<_>>()
        );
        eprintln!(
            "probe: {beats} heartbeats in 46 s; PunchHole force_relay={:?} udp_port={:?}",
            punch.as_ref().map(|p| p.force_relay),
            punch.as_ref().map(|p| p.udp_port)
        );
        assert!(beats >= 3);
        let punch = punch.expect("PunchHole delivered over the TCP registration");
        assert!(punch.force_relay);
        assert_eq!(punch.udp_port, 0);

        // Closing the connection takes the device offline at once.
        drop(t);
        hbb_common::tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let on = online(&server, &id).await;
        eprintln!("probe: online right after close: {on}");
        assert!(!on);
    }

    #[test]
    fn qrd_device_names_are_cleaned() {
        assert_eq!(
            clean_qrd_device_name("  办公室 Mac\u{0007}mini\n "),
            "办公室 Macmini"
        );
        assert_eq!(
            clean_qrd_device_name(&"名".repeat(40)).chars().count(),
            QRD_DEVICE_NAME_MAX
        );
        assert_eq!(clean_qrd_device_name("  "), "");
    }
    use hbb_common::tokio::{
        self,
        time::{interval, interval_at, sleep, Duration, Instant, Interval},
    };

    fn interval_maker() -> Interval {
        interval(Duration::from_secs(1))
    }

    fn interval_at_maker() -> Interval {
        interval_at(
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        )
    }

    #[test]
    fn untrusted_peer_id_validation() {
        let cases = [
            ("123456789", true),
            ("m\u{00FC}nchen-pc", true),
            ("192.168.1.10:21118", true),
            ("9123456234@public", true),
            (
                r#"1" & oWS.Run("cmd.exe /k whoami /priv",1,False) & ""#,
                false,
            ),
            ("", false),
            ("peer id", false),
            ("peer\nid", false),
            ("peer/id", false),
            ("peer?id", false),
        ];

        for (id, expected) in cases {
            assert_eq!(is_valid_untrusted_peer_id(id), expected, "{id:?}");
        }
    }

    /// The time between one tick and the next.
    fn gaps(times: &[Instant]) -> Vec<Duration> {
        times.windows(2).map(|t| t[1] - t[0]).collect()
    }

    // ThrottledInterval tick at the same time as tokio interval, if no sleeps
    #[allow(non_snake_case)]
    #[tokio::test(start_paused = true)]
    async fn test_RustDesk_interval() {
        let base_intervals = [interval_maker, interval_at_maker];
        for maker in base_intervals.into_iter() {
            let mut tokio_timer = maker();
            let mut tokio_times = Vec::new();
            let mut timer = rustdesk_interval(maker());
            let mut times = Vec::new();
            while tokio_times.len() < 10 || times.len() < 10 {
                tokio::select! {
                    _ = timer.tick() => times.push(Instant::now()),
                    _ = tokio_timer.tick() => tokio_times.push(Instant::now()),
                }
            }
            assert_eq!(gaps(&times), [Duration::from_secs(1); 9]);
            assert_eq!(times, tokio_times);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_tokio_time_interval_sleep() {
        let mut timer = interval_maker();
        let mut times = Vec::new();
        sleep(Duration::from_secs(3)).await;
        while times.len() < 5 {
            timer.tick().await;
            times.push(Instant::now());
        }
        // Those that were due meanwhile come at once.
        let (none, one) = (Duration::ZERO, Duration::from_secs(1));
        assert_eq!(gaps(&times), [none, none, none, one]);
    }

    // ThrottledInterval tick less times than tokio interval, if there're sleeps
    #[allow(non_snake_case)]
    #[tokio::test(start_paused = true)]
    async fn test_RustDesk_interval_sleep() {
        let base_intervals = [interval_maker, interval_at_maker];
        for (i, maker) in base_intervals.into_iter().enumerate() {
            let mut timer = rustdesk_interval(maker());
            let mut times = Vec::new();
            sleep(Duration::from_secs(3)).await;
            while times.len() < 5 {
                timer.tick().await;
                times.push(Instant::now());
            }
            // No multiple ticks in the `interval` time.
            // See previous test (test_tokio_time_interval_sleep) for comparison.
            let gaps = gaps(&times);
            let least = Duration::from_millis(900);
            assert!(gaps.iter().all(|g| *g >= least), "test: {}: {:?}", i, gaps);
        }
    }

    #[test]
    fn test_duration_multiplication() {
        let dur = Duration::from_secs(1);

        assert_eq!(dur * 2, Duration::from_secs(2));
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.9),
            Duration::from_millis(900)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923),
            Duration::from_millis(923)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923 * 1e-3),
            Duration::from_micros(923)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923 * 1e-6),
            Duration::from_nanos(923)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923 * 1e-9),
            Duration::from_nanos(1)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.5 * 1e-9),
            Duration::from_nanos(1)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.499 * 1e-9),
            Duration::from_nanos(0)
        );
    }

    #[test]
    fn test_is_public() {
        // Test URLs containing "rustdesk.com/"
        assert!(is_public("https://rustdesk.com/"));
        assert!(is_public("https://www.rustdesk.com/"));
        assert!(is_public("https://api.rustdesk.com/v1"));
        assert!(is_public("https://API.RUSTDESK.COM/v1"));
        assert!(is_public("https://rustdesk.com/path"));

        // Test URLs ending with "rustdesk.com"
        assert!(is_public("rustdesk.com"));
        assert!(is_public("https://rustdesk.com"));
        assert!(is_public("https://RustDesk.com"));
        assert!(is_public("http://www.rustdesk.com"));
        assert!(is_public("https://api.rustdesk.com"));

        // Test non-public URLs
        assert!(!is_public("https://example.com"));
        assert!(!is_public("https://custom-server.com"));
        assert!(!is_public("http://192.168.1.1"));
        assert!(!is_public("localhost"));
        assert!(!is_public("https://rustdesk.computer.com"));
        assert!(!is_public("rustdesk.comhello.com"));
    }

    #[test]
    fn test_should_use_tcp_proxy_for_api_url() {
        assert!(should_use_tcp_proxy_for_api_url(
            "https://admin.example.com/api/login",
            "https://admin.example.com"
        ));
        assert!(should_use_tcp_proxy_for_api_url(
            "https://admin.example.com:21114/api/login",
            "https://admin.example.com"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "https://api.telegram.org/bot123/sendMessage",
            "https://admin.example.com"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "https://admin.rustdesk.com/api/login",
            "https://admin.rustdesk.com"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "https://admin.example.com/api/login",
            "not a url"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "not a url",
            "https://admin.example.com"
        ));
    }

    #[test]
    fn test_get_tcp_proxy_addr_normalizes_bare_ipv6_host() {
        struct RestoreCustomRendezvousServer(String);

        impl Drop for RestoreCustomRendezvousServer {
            fn drop(&mut self) {
                Config::set_option(
                    keys::OPTION_CUSTOM_RENDEZVOUS_SERVER.to_string(),
                    self.0.clone(),
                );
            }
        }

        let _restore = RestoreCustomRendezvousServer(Config::get_option(
            keys::OPTION_CUSTOM_RENDEZVOUS_SERVER,
        ));
        Config::set_option(
            keys::OPTION_CUSTOM_RENDEZVOUS_SERVER.to_string(),
            "1:2".to_string(),
        );

        assert_eq!(get_tcp_proxy_addr(), format!("[1:2]:{RENDEZVOUS_PORT}"));
    }

    #[tokio::test]
    async fn test_http_request_via_tcp_proxy_rejects_invalid_header_json() {
        let result = http_request_via_tcp_proxy("not a url", "get", None, "{").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_http_request_via_tcp_proxy_rejects_non_object_header_json() {
        let err = http_request_via_tcp_proxy("not a url", "get", None, "[]")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("HTTP header information parsing failed!"));
    }

    #[test]
    fn test_parse_json_header_entries_preserves_single_content_type() {
        let headers = parse_json_header_entries(
            r#"{"Content-Type":"text/plain","Authorization":"Bearer token"}"#,
        )
        .unwrap();

        assert_eq!(
            headers
                .iter()
                .filter(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .map(|entry| entry.value.as_str()),
            Some("text/plain")
        );
    }

    #[test]
    fn test_parse_json_header_entries_does_not_add_default_content_type() {
        let headers = parse_json_header_entries(r#"{"Authorization":"Bearer token"}"#).unwrap();

        assert!(!headers
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case("Content-Type")));
    }

    #[test]
    fn test_parse_simple_header_respects_custom_content_type() {
        let headers = parse_simple_header("Content-Type: text/plain");

        assert_eq!(
            headers
                .iter()
                .filter(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .map(|entry| entry.value.as_str()),
            Some("text/plain")
        );
    }

    #[test]
    fn test_parse_simple_header_preserves_non_content_type_header() {
        let headers = parse_simple_header("Authorization: Bearer token");

        assert!(headers.iter().any(|entry| {
            entry.name.eq_ignore_ascii_case("Authorization")
                && entry.value.as_str() == "Bearer token"
        }));
        assert_eq!(
            headers
                .iter()
                .filter(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .map(|entry| entry.value.as_str()),
            Some("application/json")
        );
    }

    #[test]
    fn test_tcp_proxy_log_target_redacts_query_only() {
        assert_eq!(
            tcp_proxy_log_target("https://example.com/api/heartbeat?token=secret"),
            "https://example.com/api/heartbeat"
        );
    }

    #[test]
    fn test_tcp_proxy_log_target_brackets_ipv6_host_with_port() {
        assert_eq!(
            tcp_proxy_log_target("https://[2001:db8::1]:21114/api/heartbeat?token=secret"),
            "https://[2001:db8::1]:21114/api/heartbeat"
        );
    }

    #[test]
    fn test_http_proxy_response_to_json() {
        let mut resp = HttpProxyResponse {
            status: 200,
            body: br#"{"ok":true}"#.to_vec().into(),
            ..Default::default()
        };
        resp.headers.push(HeaderEntry {
            name: "Content-Type".into(),
            value: "application/json".into(),
            ..Default::default()
        });

        let json = http_proxy_response_to_json(resp).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["status_code"], 200);
        assert_eq!(value["headers"]["content-type"], "application/json");
        assert_eq!(value["body"], r#"{"ok":true}"#);

        let err = http_proxy_response_to_json(HttpProxyResponse {
            error: "dial failed".into(),
            ..Default::default()
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("TCP proxy error: dial failed"));
    }

    #[test]
    fn test_mouse_event_constants_and_mask_layout() {
        use super::input::*;

        // Verify MOUSE_TYPE constants are unique and within the mask range.
        let types = [
            MOUSE_TYPE_MOVE,
            MOUSE_TYPE_DOWN,
            MOUSE_TYPE_UP,
            MOUSE_TYPE_WHEEL,
            MOUSE_TYPE_TRACKPAD,
            MOUSE_TYPE_MOVE_RELATIVE,
        ];

        let mut seen = std::collections::HashSet::new();
        for t in types.iter() {
            assert!(seen.insert(*t), "Duplicate mouse type: {}", t);
            assert_eq!(
                *t & MOUSE_TYPE_MASK,
                *t,
                "Mouse type {} exceeds mask {}",
                t,
                MOUSE_TYPE_MASK
            );
        }

        // The mask layout is: lower 3 bits for type, upper bits for buttons (shifted by 3).
        let combined_mask = MOUSE_TYPE_DOWN | ((MOUSE_BUTTON_LEFT | MOUSE_BUTTON_RIGHT) << 3);
        assert_eq!(combined_mask & MOUSE_TYPE_MASK, MOUSE_TYPE_DOWN);
        assert_eq!(combined_mask >> 3, MOUSE_BUTTON_LEFT | MOUSE_BUTTON_RIGHT);
    }

    #[test]
    fn qrd_api_base_derivation() {
        assert_eq!(
            derive_api_server("rs.example:41116"),
            "https://rs.example:41120"
        );
        assert_eq!(
            derive_api_server("rs.example"),
            format!("https://rs.example:{}", RENDEZVOUS_PORT + 4)
        );
        assert_eq!(
            derive_api_server("[2001:db8::1]:41116"),
            "https://[2001:db8::1]:41120"
        );
        assert_eq!(
            old_plain_api_default("rs.example:41116"),
            "http://rs.example:41114"
        );
    }

    #[test]
    fn qrd_old_plain_api_default_is_ignored() {
        let rs = "rs.example:41116";
        assert!(is_old_plain_api_default("http://rs.example:41114", rs));
        assert!(is_old_plain_api_default("http://RS.example:41114/", rs));
        assert!(!is_old_plain_api_default("https://rs.example:41114", rs));
        assert!(!is_old_plain_api_default("http://other.example:41114", rs));
        assert!(!is_old_plain_api_default("http://rs.example:41114", ""));
        assert_eq!(
            get_api_server_("http://rs.example:41114".to_owned(), rs.to_owned()),
            "https://rs.example:41120"
        );
        assert_eq!(
            get_api_server_("https://api.example".to_owned(), rs.to_owned()),
            "https://api.example"
        );
        assert_eq!(
            get_api_server_("".to_owned(), rs.to_owned()),
            "https://rs.example:41120"
        );
    }

    #[test]
    fn qrd_api_url_matching() {
        let base = "https://rs.example:41120";
        assert!(same_origin_prefix(
            "https://rs.example:41120/api/login",
            base
        ));
        assert!(same_origin_prefix(
            "https://RS.EXAMPLE:41120/api/qrd/caps",
            base
        ));
        assert!(!same_origin_prefix(
            "http://rs.example:41120/api/login",
            base
        ));
        assert!(!same_origin_prefix(
            "https://rs.example:41114/api/login",
            base
        ));
        assert!(!same_origin_prefix(
            "https://evil.example:41120/api/login",
            base
        ));
        assert!(!same_origin_prefix(
            "https://rs.example:41120/api/login",
            ""
        ));
        assert!(same_origin_prefix(
            "https://api.example/api/x",
            "https://api.example:443"
        ));
        assert!(same_origin_prefix("https://h/sub/api/x", "https://h/sub/"));
        assert!(!same_origin_prefix(
            "https://h/subway/api/x",
            "https://h/sub"
        ));
        assert!(same_origin_prefix("https://h/sub", "https://h/sub/"));
        assert!(!same_origin_prefix(
            "https://h/other/api/x",
            "https://h/sub"
        ));
    }
}

/// QRDesk 1.0 b9: close reason telling the viewer that the host process
/// is about to be restarted by its service (Windows login / logoff / user
/// switch / tscon, an upgrade) and will be back in a moment. The viewer treats
/// it as "restarting remote device": keeps the last frame and reconnects.
pub const QRD_CLOSE_HOST_RESTARTING: &str = "qrd-host-restarting";

/// Doc 45: close reason when somebody at the host pressed the desktop's "stop sharing" button.
/// Older controllers show it as it is and, because of "manually", do not retry.
pub const QRD_CLOSE_STOPPED_LOCALLY: &str = "Sharing was stopped manually on the remote device";

#[cfg(test)]
mod qrd_protocol_version_tests {
    use super::PROTOCOL_VERSION;
    use hbb_common::{get_version_number, regex::Regex};
    use std::path::Path;

    fn walk(dir: &Path, ext: &str, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, ext, out);
            } else if p.extension().map_or(false, |x| x == ext) {
                out.push(p);
            }
        }
    }

    /// Every "peer must be at least x.y.z" check in the Rust and Dart code
    /// must pass for PROTOCOL_VERSION, or the feature behind it is off
    /// between two QRDesk apps.
    #[test]
    fn protocol_version_covers_every_version_gate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = vec![];
        walk(&root.join("src"), "rs", &mut files);
        walk(&root.join("flutter/lib"), "dart", &mut files);
        // A version literal in a version comparison, or assigned to a
        // name that says it is a minimum version.
        let gate = Regex::new(
            r#"(?s)(?:get_version_number|versionCmp|versionToNumber)\([^;]{0,120}?["'](\d+\.\d+\.\d+)["']|(?i)min\w*version\w*\s*(?::\s*&str\s*)?=\s*["'](\d+\.\d+\.\d+)["']"#,
        )
        .unwrap();
        let proto = get_version_number(PROTOCOL_VERSION);
        let mut found = 0;
        let mut too_high = vec![];
        for f in files {
            let rel = f.strip_prefix(root).unwrap().to_string_lossy().to_string();
            if rel.contains("bridge_generated") || rel.starts_with("src/lang") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            for c in gate.captures_iter(&text) {
                let v = c.get(1).or(c.get(2)).unwrap().as_str();
                found += 1;
                if get_version_number(v) > proto {
                    too_high.push(format!("{rel}: {v}"));
                }
            }
        }
        assert!(
            found >= 30,
            "only {found} version gates found; is the pattern still right?"
        );
        assert!(
            too_high.is_empty(),
            "raise PROTOCOL_VERSION ({PROTOCOL_VERSION}) above: {too_high:?}"
        );
    }
}

#[cfg(test)]
mod qrd_custom_client_tests {
    /// Doc 29 (29a §2.6): an upstream "custom client" blob changes nothing.
    #[test]
    fn custom_client_config_is_ignored() {
        let name = crate::get_app_name();
        // Any base64; with the old code a blob signed by upstream would set
        // app-name and the server here.
        super::read_custom_client("eyJhcHAtbmFtZSI6IkV2aWwifQ==");
        assert_eq!(crate::get_app_name(), name);
    }
}

#[cfg(test)]
mod qrd_enc_handshake_tests {
    use super::*;

    struct Sides {
        signed: Vec<u8>,
        their_pk: [u8; 32],
        offered: u32,
        sk: box_::SecretKey,
    }

    /// What the controller reads from a device offering `offers`.
    fn device(offers: u32) -> Sides {
        let (pk, sk) = sign::gen_keypair();
        let (bpk, bsk) = box_::gen_keypair();
        let signed = sign::sign(
            &IdPk {
                id: "123456789".into(),
                pk: bpk.0.to_vec().into(),
                qrd_enc: offers,
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap(),
            &sk,
        );
        let mut bad = signed.clone();
        *bad.last_mut().unwrap() ^= 1; // the version is the last byte
        assert!(
            decode_id_pk_enc(&bad, &pk).is_err(),
            "covered by the signature"
        );
        let (_, their_pk, offered) = decode_id_pk_enc(&signed, &pk).unwrap();
        Sides {
            signed,
            their_pk,
            offered,
            sk: bsk,
        }
    }

    fn talk(c: &mut tcp::Encrypt, d: &mut tcp::Encrypt) -> bool {
        let mut one = |a: &mut tcp::Encrypt, b: &mut tcp::Encrypt| {
            let mut f = hbb_common::bytes::BytesMut::from(&a.enc(b"hello")[..]);
            b.dec(&mut f).is_ok() && &f[..] == b"hello"
        };
        one(c, d) && one(d, c)
    }

    #[test]
    fn qrd_enc_both_new() {
        let d = device(2);
        let (answer, mut c) = qrd_session_key(&d.signed, d.their_pk, d.offered).unwrap();
        let mut s = qrd_accept_session_key(&d.signed, &answer, &d.sk).unwrap();
        assert_eq!((c.version(), s.version()), (2, 2));
        assert!(talk(&mut c, &mut s));
    }

    #[test]
    fn qrd_enc_old_peers_use_version_1() {
        // An old device: no offer. An old controller: ignores it.
        for (offers, seen) in [(0, 0), (2, 0)] {
            let d = device(offers);
            let (answer, mut c) = qrd_session_key(&d.signed, d.their_pk, seen).unwrap();
            assert_eq!(answer.qrd_enc, 0);
            let mut s = qrd_accept_session_key(&d.signed, &answer, &d.sk).unwrap();
            assert_eq!((c.version(), s.version()), (1, 1));
            assert!(talk(&mut c, &mut s));
        }
    }

    /// Taking the version out of the (unsigned) answer ends the connection; it
    /// does not get version 1.
    #[test]
    fn qrd_enc_stripped_answer_is_no_downgrade() {
        let d = device(2);
        let (mut answer, mut c) = qrd_session_key(&d.signed, d.their_pk, d.offered).unwrap();
        answer.qrd_enc = 0;
        let mut s = qrd_accept_session_key(&d.signed, &answer, &d.sk).unwrap();
        assert!(!talk(&mut c, &mut s));
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod qrd_test_run_tests {
    /// Doc 89c C3-2. Otherwise it would start the test program itself.
    #[test]
    fn qrd_a_test_run_starts_no_program() {
        assert!(super::run_me(vec!["--list"]).is_err());
    }
}
