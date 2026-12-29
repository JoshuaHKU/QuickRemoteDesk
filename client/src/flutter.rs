use crate::{
    client::*,
    flutter_ffi::{EventToUI, SessionID},
    ui_session_interface::{io_loop, InvokeUiSession, Session},
};
use flutter_rust_bridge::StreamSink;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use hbb_common::dlopen::{
    symbor::{Library, Symbol},
    Error as LibError,
};
use hbb_common::{
    anyhow::anyhow, bail, config::LocalConfig, get_version_number, log, message_proto::*,
    rendezvous_proto::ConnType, ResultType,
};
use serde::Serialize;
use serde_json::json;
#[cfg(target_os = "windows")]
use std::io::{Error as IoError, ErrorKind as IoErrorKind};
use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    os::raw::{c_char, c_int, c_void},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, RwLock,
    },
};

/// tag "main" for [Desktop Main Page] and [Mobile (Client and Server)] (the mobile don't need multiple windows, only one global event stream is needed)
/// tag "cm" only for [Desktop CM Page]
pub(crate) const APP_TYPE_MAIN: &str = "main";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) const APP_TYPE_CM: &str = "cm";
#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) const APP_TYPE_CM: &str = "main";

// Do not remove the following constants.
// Uncomment them when they are used.
// pub(crate) const APP_TYPE_DESKTOP_REMOTE: &str = "remote";
// pub(crate) const APP_TYPE_DESKTOP_FILE_TRANSFER: &str = "file transfer";
// pub(crate) const APP_TYPE_DESKTOP_PORT_FORWARD: &str = "port forward";

pub type FlutterSession = Arc<Session<FlutterHandler>>;

lazy_static::lazy_static! {
    pub(crate) static ref CUR_SESSION_ID: RwLock<SessionID> = Default::default(); // For desktop only
    static ref GLOBAL_EVENT_STREAM: RwLock<HashMap<String, StreamSink<String>>> = Default::default(); // rust to dart event channel
}

#[cfg(target_os = "windows")]
lazy_static::lazy_static! {
    pub static ref TEXTURE_RGBA_RENDERER_PLUGIN: Result<Library, LibError> = load_plugin_in_app_path("texture_rgba_renderer_plugin.dll");
}

#[cfg(target_os = "linux")]
lazy_static::lazy_static! {
    pub static ref TEXTURE_RGBA_RENDERER_PLUGIN: Result<Library, LibError> = Library::open("libtexture_rgba_renderer_plugin.so");
}

#[cfg(target_os = "macos")]
lazy_static::lazy_static! {
    pub static ref TEXTURE_RGBA_RENDERER_PLUGIN: Result<Library, LibError> = Library::open_self();
}

#[cfg(target_os = "windows")]
lazy_static::lazy_static! {
    pub static ref TEXTURE_GPU_RENDERER_PLUGIN: Result<Library, LibError> = load_plugin_in_app_path("flutter_gpu_texture_renderer_plugin.dll");
}

// Move this function into `src/platform/windows.rs` if there're more calls to load plugins.
// Load dll with full path.
#[cfg(target_os = "windows")]
fn load_plugin_in_app_path(dll_name: &str) -> Result<Library, LibError> {
    match std::env::current_exe() {
        Ok(exe_file) => {
            if let Some(cur_dir) = exe_file.parent() {
                let full_path = cur_dir.join(dll_name);
                if !full_path.exists() {
                    Err(LibError::OpeningLibraryError(IoError::new(
                        IoErrorKind::NotFound,
                        format!("{} not found", dll_name),
                    )))
                } else {
                    Library::open(full_path)
                }
            } else {
                Err(LibError::OpeningLibraryError(IoError::new(
                    IoErrorKind::Other,
                    format!(
                        "Invalid exe parent for {}",
                        exe_file.to_string_lossy().as_ref()
                    ),
                )))
            }
        }
        Err(e) => Err(LibError::OpeningLibraryError(e)),
    }
}

/// FFI for rustdesk core's main entry.
/// Return true if the app should continue running with UI(possibly Flutter), false if the app should exit.
#[cfg(not(windows))]
#[no_mangle]
pub extern "C" fn rustdesk_core_main() -> bool {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if crate::core_main::core_main().is_some() {
        return true;
    } else {
        #[cfg(target_os = "macos")]
        std::process::exit(0);
    }
    #[cfg(not(target_os = "macos"))]
    false
}

#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn handle_applicationShouldOpenUntitledFile() {
    crate::platform::macos::handle_application_should_open_untitled_file();
}

#[cfg(windows)]
#[no_mangle]
pub extern "C" fn rustdesk_core_main_args(args_len: *mut c_int) -> *mut *mut c_char {
    unsafe { std::ptr::write(args_len, 0) };
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        if let Some(args) = crate::core_main::core_main() {
            return rust_args_to_c_args(args, args_len);
        }
        return std::ptr::null_mut() as _;
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return std::ptr::null_mut() as _;
}

#[cfg(windows)]
#[no_mangle]
pub extern "C" fn rustdesk_is_disable_installation() -> c_int {
    hbb_common::config::is_disable_installation() as c_int
}

// https://gist.github.com/iskakaushik/1c5b8aa75c77479c33c4320913eebef6
#[cfg(windows)]
fn rust_args_to_c_args(args: Vec<String>, outlen: *mut c_int) -> *mut *mut c_char {
    let mut v = vec![];

    // Let's fill a vector with null-terminated strings
    for s in args {
        match CString::new(s) {
            Ok(s) => v.push(s),
            Err(_) => return std::ptr::null_mut() as _,
        }
    }

    // Turning each null-terminated string into a pointer.
    // `into_raw` takes ownershop, gives us the pointer and does NOT drop the data.
    let mut out = v.into_iter().map(|s| s.into_raw()).collect::<Vec<_>>();

    // Make sure we're not wasting space.
    out.shrink_to_fit();
    debug_assert!(out.len() == out.capacity());

    // Get the pointer to our vector.
    let len = out.len();
    let ptr = out.as_mut_ptr();
    std::mem::forget(out);

    // Let's write back the length the caller can expect
    unsafe { std::ptr::write(outlen, len as c_int) };

    // Finally return the data
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn free_c_args(ptr: *mut *mut c_char, len: c_int) {
    let len = len as usize;

    // Get back our vector.
    // Previously we shrank to fit, so capacity == length.
    let v = Vec::from_raw_parts(ptr, len, len);

    // Now drop one string at a time.
    for elem in v {
        let s = CString::from_raw(elem);
        std::mem::drop(s);
    }

    // Afterwards the vector will be dropped and thus freed.
}

#[cfg(windows)]
#[no_mangle]
pub unsafe extern "C" fn get_rustdesk_app_name(buffer: *mut u16, length: i32) -> i32 {
    let name = crate::platform::wide_string(&crate::get_app_name());
    if length > name.len() as i32 {
        std::ptr::copy_nonoverlapping(name.as_ptr(), buffer, name.len());
        return 0;
    }
    -1
}

#[derive(Default)]
struct SessionHandler {
    event_stream: Option<StreamSink<EventToUI>>,
    // displays of current session.
    // We need this variable to check if the display is in use before pushing rgba to flutter.
    displays: Vec<usize>,
    renderer: VideoRenderer,
    /// Doc 70 §5: since when nobody can see this window; `None` while it is seen.
    hidden_since: Option<std::time::Instant>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum RenderType {
    PixelBuffer,
    #[cfg(feature = "vram")]
    Texture,
}

#[derive(Clone)]
pub struct FlutterHandler {
    // ui session id -> display handler data
    session_handlers: Arc<RwLock<HashMap<SessionID, SessionHandler>>>,
    display_rgbas: Arc<RwLock<HashMap<usize, RgbaData>>>,
    peer_info: Arc<RwLock<PeerInfo>>,
    use_texture_render: Arc<AtomicBool>,
    /// Doc 38 B: copies frames for the AI that operates the session.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub qrd_tap: Arc<crate::qrd_mcp::frame::Tap>,
    qrd_pause: Arc<crate::qrd_pause::Shared>,
}

/// What the AI tools need to know of the host.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct QrdPeer {
    pub hostname: String,
    pub platform: String,
    pub displays: Vec<DisplayInfo>,
    /// The display shown in the window.
    pub current: usize,
}

impl Default for FlutterHandler {
    fn default() -> Self {
        Self {
            session_handlers: Default::default(),
            display_rgbas: Default::default(),
            peer_info: Default::default(),
            use_texture_render: Arc::new(
                AtomicBool::new(crate::ui_interface::use_texture_render()),
            ),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            qrd_tap: Default::default(),
            qrd_pause: Default::default(),
        }
    }
}

#[derive(Default, Clone)]
struct RgbaData {
    // SAFETY: [rgba] is guarded by [rgba_valid], and it's safe to reach [rgba] with `rgba_valid == true`.
    // We must check the `rgba_valid` before reading [rgba].
    data: Vec<u8>,
    valid: bool,
    // LOCAL FORK (1.9 b106): the frame's own size. With the peer's capture
    // downscale (smaller capture on the host) it is smaller than the display, and the soft renderer
    // must stretch it instead of decoding it at the display size.
    w: usize,
    h: usize,
}

/// LOCAL FORK (1.9 b106): a frame the peer captured smaller than the display
/// (downscaled capture) has the display's aspect ratio. Allow the rounding to even
/// sizes; anything else is a stale or wrong frame.
fn is_downscaled_frame(display: (usize, usize), frame: (usize, usize)) -> bool {
    let ((dw, dh), (fw, fh)) = (display, frame);
    if fw == 0 || fh == 0 || fw >= dw || fh >= dh {
        return false;
    }
    let sx = fw as f64 / dw as f64;
    let sy = fh as f64 / dh as f64;
    // QRDesk 1.0 b12: the host rounds each side to an even number, so each
    // can be off by up to 1 px: |sx - sy| <= 1/dw + 1/dh. The old bound,
    // 2 px measured on the longer side, is tighter than that: 6144x3456 at
    // 0.55 is 3380x1900 (2.2 px), and every frame of it was dropped -- the
    // picture froze, and input looked dead. Twice the rounding bound here.
    (sx - sy).abs() <= 2.0 / dw as f64 + 2.0 / dh as f64
}

pub type FlutterRgbaRendererPluginOnRgba = unsafe extern "C" fn(
    texture_rgba: *mut c_void,
    buffer: *const u8,
    len: c_int,
    width: c_int,
    height: c_int,
    dst_rgba_stride: c_int,
);

#[cfg(feature = "vram")]
pub type FlutterGpuTextureRendererPluginCApiSetTexture =
    unsafe extern "C" fn(output: *mut c_void, texture: *mut c_void);

#[cfg(feature = "vram")]
pub type FlutterGpuTextureRendererPluginCApiGetAdapterLuid = unsafe extern "C" fn() -> i64;

pub(super) type TextureRgbaPtr = usize;

struct DisplaySessionInfo {
    // TextureRgba pointer in flutter native.
    texture_rgba_ptr: TextureRgbaPtr,
    size: (usize, usize),
    #[cfg(feature = "vram")]
    gpu_output_ptr: usize,
    notify_render_type: Option<RenderType>,
    // QRD: (display size, frame size) last logged by on_rgba, so a
    // size mismatch is logged once per change instead of every frame.
    mismatch_logged: Option<((usize, usize), (usize, usize))>,
}

// Video Texture Renderer in Flutter
#[derive(Clone)]
struct VideoRenderer {
    is_support_multi_ui_session: bool,
    map_display_sessions: Arc<RwLock<HashMap<usize, DisplaySessionInfo>>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    on_rgba_func: Option<Symbol<'static, FlutterRgbaRendererPluginOnRgba>>,
    #[cfg(feature = "vram")]
    on_texture_func: Option<Symbol<'static, FlutterGpuTextureRendererPluginCApiSetTexture>>,
}

impl Default for VideoRenderer {
    fn default() -> Self {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let on_rgba_func = match &*TEXTURE_RGBA_RENDERER_PLUGIN {
            Ok(lib) => {
                let find_sym_res = unsafe {
                    lib.symbol::<FlutterRgbaRendererPluginOnRgba>("FlutterRgbaRendererPluginOnRgba")
                };
                match find_sym_res {
                    Ok(sym) => Some(sym),
                    Err(e) => {
                        log::error!("Failed to find symbol FlutterRgbaRendererPluginOnRgba, {e}");
                        None
                    }
                }
            }
            Err(e) => {
                log::error!("Failed to load texture rgba renderer plugin, {e}");
                None
            }
        };
        #[cfg(feature = "vram")]
        let on_texture_func = match &*TEXTURE_GPU_RENDERER_PLUGIN {
            Ok(lib) => {
                let find_sym_res = unsafe {
                    lib.symbol::<FlutterGpuTextureRendererPluginCApiSetTexture>(
                        "FlutterGpuTextureRendererPluginCApiSetTexture",
                    )
                };
                match find_sym_res {
                    Ok(sym) => Some(sym),
                    Err(e) => {
                        log::error!("Failed to find symbol FlutterGpuTextureRendererPluginCApiSetTexture, {e}");
                        None
                    }
                }
            }
            Err(e) => {
                log::error!("Failed to load texture gpu renderer plugin, {e}");
                None
            }
        };

        Self {
            map_display_sessions: Default::default(),
            is_support_multi_ui_session: false,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            on_rgba_func,
            #[cfg(feature = "vram")]
            on_texture_func,
        }
    }
}

impl VideoRenderer {
    #[inline]
    fn set_size(&mut self, display: usize, width: usize, height: usize) {
        let mut sessions_lock = self.map_display_sessions.write().unwrap();
        if let Some(info) = sessions_lock.get_mut(&display) {
            info.size = (width, height);
            info.notify_render_type = None;
        } else {
            sessions_lock.insert(
                display,
                DisplaySessionInfo {
                    texture_rgba_ptr: usize::default(),
                    size: (width, height),
                    #[cfg(feature = "vram")]
                    gpu_output_ptr: usize::default(),
                    notify_render_type: None,
                    mismatch_logged: None,
                },
            );
        }
    }

    fn register_pixelbuffer_texture(&self, display: usize, ptr: usize) {
        let mut sessions_lock = self.map_display_sessions.write().unwrap();
        if ptr == 0 {
            if let Some(info) = sessions_lock.get_mut(&display) {
                if info.texture_rgba_ptr != usize::default() {
                    info.texture_rgba_ptr = usize::default();
                }
                #[cfg(feature = "vram")]
                if info.gpu_output_ptr != usize::default() {
                    return;
                }
            }
            sessions_lock.remove(&display);
        } else {
            if let Some(info) = sessions_lock.get_mut(&display) {
                if info.texture_rgba_ptr != usize::default()
                    && info.texture_rgba_ptr != ptr as TextureRgbaPtr
                {
                    log::warn!(
                        "texture_rgba_ptr is not null and not equal to ptr, replace {} to {}",
                        info.texture_rgba_ptr,
                        ptr
                    );
                }
                info.texture_rgba_ptr = ptr as _;
                info.notify_render_type = None;
            } else {
                if ptr != 0 {
                    sessions_lock.insert(
                        display,
                        DisplaySessionInfo {
                            texture_rgba_ptr: ptr as _,
                            size: (0, 0),
                            #[cfg(feature = "vram")]
                            gpu_output_ptr: usize::default(),
                            notify_render_type: None,
                            mismatch_logged: None,
                        },
                    );
                }
            }
        }
    }

    #[cfg(feature = "vram")]
    pub fn register_gpu_output(&self, display: usize, ptr: usize) {
        let mut sessions_lock = self.map_display_sessions.write().unwrap();
        if ptr == 0 {
            if let Some(info) = sessions_lock.get_mut(&display) {
                if info.gpu_output_ptr != usize::default() {
                    info.gpu_output_ptr = usize::default();
                }
                if info.texture_rgba_ptr != usize::default() {
                    return;
                }
            }
            sessions_lock.remove(&display);
        } else {
            if let Some(info) = sessions_lock.get_mut(&display) {
                if info.gpu_output_ptr != usize::default() && info.gpu_output_ptr != ptr {
                    log::error!(
                        "gpu_output_ptr is not null and not equal to ptr, relace {} to {}",
                        info.gpu_output_ptr,
                        ptr
                    );
                }
                info.gpu_output_ptr = ptr as _;
                info.notify_render_type = None;
            } else {
                if ptr != usize::default() {
                    sessions_lock.insert(
                        display,
                        DisplaySessionInfo {
                            texture_rgba_ptr: usize::default(),
                            size: (0, 0),
                            gpu_output_ptr: ptr,
                            notify_render_type: None,
                            mismatch_logged: None,
                        },
                    );
                }
            }
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn on_rgba(&self, display: usize, rgba: &scrap::ImageRgb) -> bool {
        let mut write_lock = self.map_display_sessions.write().unwrap();
        let opt_info = if !self.is_support_multi_ui_session {
            write_lock.values_mut().next()
        } else {
            write_lock.get_mut(&display)
        };
        let Some(info) = opt_info else {
            return false;
        };
        if info.texture_rgba_ptr == usize::default() {
            return false;
        }

        if info.size.0 != rgba.w || info.size.1 != rgba.h {
            // Peer info's handling is async and may be late than video frame's handling
            // Allow peer info not set, but not allow wrong width/height for correct local cursor position
            // LOCAL FORK (1.9 b106): a downscaled capture is fine; the Texture
            // widget is laid out at the display size and stretches it, and the
            // cursor keeps mapping in display coordinates.
            let downscaled = is_downscaled_frame(info.size, (rgba.w, rgba.h));
            // QRD: log once per size change, not every frame; a
            // downscaled frame is expected and not an error.
            let pair = (info.size, (rgba.w, rgba.h));
            if info.mismatch_logged != Some(pair) {
                info.mismatch_logged = Some(pair);
                if downscaled {
                    log::debug!(
                        "downscaled frame: display ({},{}), frame ({},{})",
                        info.size.0,
                        info.size.1,
                        rgba.w,
                        rgba.h
                    );
                } else {
                    log::warn!(
                        "width/height mismatch: ({},{}) != ({},{})",
                        info.size.0,
                        info.size.1,
                        rgba.w,
                        rgba.h
                    );
                }
            }
            if info.size != (0, 0) && !downscaled {
                return false;
            }
        }
        if let Some(func) = &self.on_rgba_func {
            unsafe {
                func(
                    info.texture_rgba_ptr as _,
                    rgba.raw.as_ptr() as _,
                    rgba.raw.len() as _,
                    rgba.w as _,
                    rgba.h as _,
                    rgba.align() as _,
                )
            };
        }
        if info.notify_render_type != Some(RenderType::PixelBuffer) {
            info.notify_render_type = Some(RenderType::PixelBuffer);
            true
        } else {
            false
        }
    }

    #[cfg(feature = "vram")]
    pub fn on_texture(&self, display: usize, texture: *mut c_void) -> bool {
        let mut write_lock = self.map_display_sessions.write().unwrap();
        let opt_info = if !self.is_support_multi_ui_session {
            write_lock.values_mut().next()
        } else {
            write_lock.get_mut(&display)
        };
        let Some(info) = opt_info else {
            return false;
        };
        if info.gpu_output_ptr == usize::default() {
            return false;
        }
        if let Some(func) = &self.on_texture_func {
            unsafe { func(info.gpu_output_ptr as _, texture) };
        }
        if info.notify_render_type != Some(RenderType::Texture) {
            info.notify_render_type = Some(RenderType::Texture);
            true
        } else {
            false
        }
    }

    pub fn reset_all_display_render_type(&self) {
        let mut write_lock = self.map_display_sessions.write().unwrap();
        write_lock
            .values_mut()
            .map(|v| v.notify_render_type = None)
            .count();
    }
}

impl SessionHandler {
    pub fn on_waiting_for_image_dialog_show(&self) {
        self.renderer.reset_all_display_render_type();
        // rgba array render will notify every frame
    }
}

impl FlutterHandler {
    /// Push an event to all the event queues.
    /// An event is stored as json in the event queues.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the event.
    /// * `event` - Fields of the event content.
    pub fn push_event<V>(&self, name: &str, event: &[(&str, V)], excludes: &[&SessionID])
    where
        V: Sized + Serialize + Clone,
    {
        self.push_event_(name, event, &[], excludes);
    }

    pub fn push_event_to<V>(&self, name: &str, event: &[(&str, V)], include: &[&SessionID])
    where
        V: Sized + Serialize + Clone,
    {
        self.push_event_(name, event, include, &[]);
    }

    pub fn push_event_<V>(
        &self,
        name: &str,
        event: &[(&str, V)],
        includes: &[&SessionID],
        excludes: &[&SessionID],
    ) where
        V: Sized + Serialize + Clone,
    {
        let mut h: HashMap<&str, serde_json::Value> =
            event.iter().map(|(k, v)| (*k, json!(*v))).collect();
        debug_assert!(h.get("name").is_none());
        h.insert("name", json!(name));
        let out = serde_json::ser::to_string(&h).unwrap_or("".to_owned());
        for (sid, session) in self.session_handlers.read().unwrap().iter() {
            let mut push = false;
            if includes.is_empty() {
                if !excludes.contains(&sid) {
                    push = true;
                }
            } else {
                if includes.contains(&sid) {
                    push = true;
                }
            }
            if push {
                if let Some(stream) = &session.event_stream {
                    stream.add(EventToUI::Event(out.clone()));
                }
            }
        }
    }

    pub(crate) fn close_event_stream(&self, session_id: SessionID) {
        // to-do: Make sure the following logic is correct.
        // No need to remove the display handler, because it will be removed when the connection is closed.
        if let Some(session) = self.session_handlers.write().unwrap().get_mut(&session_id) {
            try_send_close_event(&session.event_stream);
        }
    }

    fn make_displays_msg(displays: &Vec<DisplayInfo>) -> String {
        let mut msg_vec = Vec::new();
        for ref d in displays.iter() {
            let mut h: HashMap<&str, i32> = Default::default();
            h.insert("x", d.x);
            h.insert("y", d.y);
            h.insert("width", d.width);
            h.insert("height", d.height);
            h.insert("cursor_embedded", if d.cursor_embedded { 1 } else { 0 });
            if let Some(original_resolution) = d.original_resolution.as_ref() {
                h.insert("original_width", original_resolution.width);
                h.insert("original_height", original_resolution.height);
            }
            // Don't convert scale (x 100) to i32 directly.
            // (d.scale * 100.0f64) as i32 may produces inaccuracies.
            //
            // Example: GNOME Wayland with Fractional Scaling enabled:
            // - Physical resolution: 2560x1600
            // - Logical resolution: 1074x1065
            // - Scale factor: 150%
            // Passing physical dimensions and scale factor prevents accurate logical resolution calculation
            // since 2560/1.5 = 1706.666... (rounded to 1706.67) and 1600/1.5 = 1066.666... (rounded to 1066.67)
            // h.insert("scale", (d.scale * 100.0f64) as i32);

            // Send scaled_width for accurate logical scale calculation.
            if d.scale > 0.0 {
                let scaled_width = (d.width as f64 / d.scale).round() as i32;
                h.insert("scaled_width", scaled_width);
            }
            msg_vec.push(h);
        }
        serde_json::ser::to_string(&msg_vec).unwrap_or("".to_owned())
    }

    pub fn update_use_texture_render(&self) {
        self.use_texture_render
            .store(crate::ui_interface::use_texture_render(), Ordering::Relaxed);
        self.display_rgbas.write().unwrap().clear();
    }
}

impl InvokeUiSession for FlutterHandler {
    fn set_cursor_data(&self, cd: CursorData) {
        let colors = hbb_common::compress::decompress(&cd.colors);
        self.push_event(
            "cursor_data",
            &[
                ("id", &cd.id.to_string()),
                ("hotx", &cd.hotx.to_string()),
                ("hoty", &cd.hoty.to_string()),
                ("width", &cd.width.to_string()),
                ("height", &cd.height.to_string()),
                (
                    "colors",
                    &serde_json::ser::to_string(&colors).unwrap_or("".to_owned()),
                ),
            ],
            &[],
        );
    }

    fn set_cursor_id(&self, id: String) {
        self.push_event("cursor_id", &[("id", &id.to_string())], &[]);
    }

    fn set_cursor_position(&self, cp: CursorPosition) {
        self.push_event(
            "cursor_position",
            &[("x", &cp.x.to_string()), ("y", &cp.y.to_string())],
            &[],
        );
    }

    /// unused in flutter, use switch_display or set_peer_info
    fn set_display(&self, _x: i32, _y: i32, _w: i32, _h: i32, _cursor_embedded: bool, _scale: f64) {
    }

    fn update_privacy_mode(&self) {
        self.push_event::<&str>("update_privacy_mode", &[], &[]);
    }

    fn set_permission(&self, name: &str, value: bool) {
        self.push_event("permission", &[(name, &value.to_string())], &[]);
    }

    // unused in flutter
    fn close_success(&self) {}

    fn update_quality_status(&self, status: QualityStatus) {
        // LOCAL FORK: one line of instrumentation.
        //
        // These six numbers are the only in-session measurement this client
        // produces, and until now they existed *only* as a UI overlay that the
        // user has to switch on per peer and read off the screen. That makes a
        // measurement on a slow link impossible to do honestly: there the whole
        // question is how `delay` behaves **over time**, and a screenshot is one
        // sample. Logging them gives a time series that `grep` turns into
        // min/median/p95, and it records `chroma` and `codec_format` as the
        // session actually negotiated them rather than as configured.
        //
        // DEBUG level, and only when something is present -- `update_quality_status`
        // is also called with an all-empty struct, and an idle session should stay
        // quiet.
        if status.delay.is_some() || status.speed.is_some() || !status.fps.is_empty() {
            log::debug!(
                "quality: delay={:?} speed={:?} fps={:?} target_bitrate={:?} codec={:?} chroma={:?}",
                status.delay,
                status.speed,
                status.fps,
                status.target_bitrate,
                status.codec_format,
                status.chroma,
            );
        }
        const NULL: String = String::new();
        self.push_event(
            "update_quality_status",
            &[
                ("speed", &status.speed.map_or(NULL, |it| it)),
                (
                    "fps",
                    &serde_json::ser::to_string(&status.fps).unwrap_or(NULL.to_owned()),
                ),
                ("delay", &status.delay.map_or(NULL, |it| it.to_string())),
                (
                    "target_bitrate",
                    &status.target_bitrate.map_or(NULL, |it| it.to_string()),
                ),
                (
                    "codec_format",
                    &status.codec_format.map_or(NULL, |it| it.to_string()),
                ),
                ("chroma", &status.chroma.map_or(NULL, |it| it.to_string())),
                ("frame_size", &status.frame_size.map_or(NULL, |it| it)),
                ("decode_ms", &status.decode_ms.map_or(NULL, |it| it)),
                ("encode_ms", &status.encode_ms.map_or(NULL, |it| it)),
                ("host_event", &status.host_event.map_or(NULL, |it| it)),
                ("card_sizes", &status.card_sizes.map_or(NULL, |it| it)),
                ("ttff_ms", &status.ttff_ms.map_or(NULL, |it| it.to_string())),
            ],
            &[],
        );
    }

    fn set_connection_type(&self, is_secured: bool, direct: bool, stream_type: &str) {
        self.push_event(
            "connection_ready",
            &[
                ("secure", &is_secured.to_string()),
                ("direct", &direct.to_string()),
                ("stream_type", &stream_type.to_string()),
            ],
            &[],
        );
    }

    fn qrd_path_changed(&self, kind: &str, path: &str) {
        self.push_event("qrd_path_changed", &[("kind", kind), ("path", path)], &[]);
    }

    fn qrd_encryption(&self, state: &str) {
        self.push_event("qrd_encryption", &[("v", state)], &[]);
    }

    fn qrd_os_password_result(&self, result: &str, by_hand: bool) {
        self.push_event(
            "qrd_os_password_result",
            &[("result", result), ("by_hand", &by_hand.to_string())],
            &[],
        );
    }

    fn set_fingerprint(&self, fingerprint: String) {
        self.push_event("fingerprint", &[("fingerprint", &fingerprint)], &[]);
    }

    fn job_error(&self, id: i32, err: String, file_num: i32) {
        self.push_event(
            "job_error",
            &[
                ("id", &id.to_string()),
                ("err", &err),
                ("file_num", &file_num.to_string()),
            ],
            &[],
        );
    }

    fn job_done(&self, id: i32, file_num: i32) {
        self.push_event(
            "job_done",
            &[("id", &id.to_string()), ("file_num", &file_num.to_string())],
            &[],
        );
    }

    // unused in flutter
    fn clear_all_jobs(&self) {}

    fn load_last_job(&self, _cnt: i32, job_json: &str, _auto_start: bool) {
        self.push_event("load_last_job", &[("value", job_json)], &[]);
    }

    fn qrd_drop_dir(&self, path: &str, entries: &[FileEntry], downloads: Option<&str>) {
        let of_type = |dir: bool| -> Vec<&str> {
            let is_dir = |e: &&FileEntry| e.entry_type == FileType::Dir.into();
            let entries = entries.iter().filter(|e| is_dir(e) == dir);
            entries.map(|e| e.name.as_str()).collect()
        };
        self.push_event(
            "qrd_drop_dir",
            &[
                ("path", path),
                ("dirs", &json!(of_type(true)).to_string()),
                ("others", &json!(of_type(false)).to_string()),
                ("downloads", if downloads.is_some() { "Y" } else { "" }),
                ("error", downloads.unwrap_or_default()),
            ],
            &[],
        );
    }

    fn qrd_files_skipped(&self, id: i32, skipped: &hbb_common::fs::SkippedEntries) {
        self.push_event(
            "qrd_files_skipped",
            &[
                ("id", &id.to_string()),
                ("links", &skipped.links.to_string()),
                ("specials", &skipped.specials.to_string()),
                ("unreadable", &skipped.unreadable.to_string()),
            ],
            &[],
        );
    }

    fn qrd_file_renamed(&self, id: i32, name: &str) {
        self.push_event(
            "qrd_file_renamed",
            &[("id", &id.to_string()), ("file", &name.to_string())],
            &[],
        );
    }

    fn update_folder_files(
        &self,
        id: i32,
        entries: &Vec<FileEntry>,
        path: String,
        #[allow(unused_variables)] is_local: bool,
        only_count: bool,
    ) {
        // TODO opt
        if only_count {
            self.push_event(
                "update_folder_files",
                &[("info", &make_fd_flutter(id, entries, only_count))],
                &[],
            );
        } else {
            self.push_event(
                "file_dir",
                &[
                    ("is_local", "false"),
                    ("value", &crate::common::make_fd_to_json(id, path, entries)),
                ],
                &[],
            );
        }
    }

    fn update_empty_dirs(&self, res: ReadEmptyDirsResponse) {
        self.push_event(
            "empty_dirs",
            &[
                ("is_local", "false"),
                (
                    "value",
                    &crate::common::make_empty_dirs_response_to_json(&res),
                ),
            ],
            &[],
        );
    }

    // unused in flutter
    fn update_transfer_list(&self) {}

    // unused in flutter // TEST flutter
    fn confirm_delete_files(&self, _id: i32, _i: i32, _name: String) {}

    fn override_file_confirm(
        &self,
        id: i32,
        file_num: i32,
        to: String,
        is_upload: bool,
        is_identical: bool,
    ) {
        self.push_event(
            "override_file_confirm",
            &[
                ("id", &id.to_string()),
                ("file_num", &file_num.to_string()),
                ("read_path", &to),
                ("is_upload", &is_upload.to_string()),
                ("is_identical", &is_identical.to_string()),
            ],
            &[],
        );
    }

    fn job_progress(&self, id: i32, file_num: i32, speed: f64, finished_size: f64) {
        self.push_event(
            "job_progress",
            &[
                ("id", &id.to_string()),
                ("file_num", &file_num.to_string()),
                ("speed", &speed.to_string()),
                ("finished_size", &finished_size.to_string()),
            ],
            &[],
        );
    }

    // unused in flutter
    fn adapt_size(&self) {}

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn on_rgba(&self, display: usize, rgba: &mut scrap::ImageRgb) {
        // First: the renderers below may swap the buffer away or skip the frame.
        self.qrd_tap.offer(display, rgba);
        self.qrd_pause.picture(display);
        let use_texture_render = self.use_texture_render.load(Ordering::Relaxed);
        self.on_rgba_flutter_texture_render(use_texture_render, display, rgba);
        if !use_texture_render {
            self.on_rgba_soft_render(display, rgba);
        }
    }

    #[inline]
    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn on_rgba(&self, display: usize, rgba: &mut scrap::ImageRgb) {
        self.qrd_pause.picture(display);
        self.on_rgba_soft_render(display, rgba);
    }

    #[inline]
    #[cfg(feature = "vram")]
    fn on_texture(&self, display: usize, texture: *mut c_void) {
        self.qrd_tap.offer_gpu(display);
        self.qrd_pause.picture(display);
        if !self.use_texture_render.load(Ordering::Relaxed) {
            return;
        }
        for (_, session) in self.session_handlers.read().unwrap().iter() {
            if session.renderer.on_texture(display, texture) {
                if let Some(stream) = &session.event_stream {
                    stream.add(EventToUI::Texture(display, true));
                }
            }
        }
    }

    fn set_peer_info(&self, pi: &PeerInfo) {
        let displays = Self::make_displays_msg(&pi.displays);
        let mut features: HashMap<&str, bool> = Default::default();
        for ref f in pi.features.iter() {
            features.insert("privacy_mode", f.privacy_mode);
        }
        // compatible with 1.1.9
        if get_version_number(&pi.version) < get_version_number("1.2.0") {
            features.insert("privacy_mode", false);
        }
        let features = serde_json::ser::to_string(&features).unwrap_or("".to_owned());
        let resolutions = serialize_resolutions(&pi.resolutions.resolutions);
        *self.peer_info.write().unwrap() = pi.clone();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let is_support_multi_ui_session = crate::common::is_support_multi_ui_session(&pi.version);
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let is_support_multi_ui_session = false;
        {
            let mut handlers = self.session_handlers.write().unwrap();
            // A single window goes back to the display that the host starts with, and need not say
            // so (`sessionSetSize` is only called for another size).
            let only = handlers.len() == 1;
            for h in handlers.values_mut() {
                h.renderer.is_support_multi_ui_session = is_support_multi_ui_session;
                if only {
                    h.displays = vec![pi.current_display.max(0) as usize];
                }
            }
        }
        // After the displays, which the next step sends to the host.
        self.qrd_pause.login(&pi.platform_additions);
        self.push_event(
            "peer_info",
            &[
                ("username", &pi.username),
                ("hostname", &pi.hostname),
                ("platform", &pi.platform),
                ("sas_enabled", &pi.sas_enabled.to_string()),
                ("displays", &displays),
                ("version", &pi.version),
                ("features", &features),
                ("current_display", &pi.current_display.to_string()),
                ("resolutions", &resolutions),
                ("platform_additions", &pi.platform_additions),
            ],
            &[],
        );
    }

    fn set_displays(&self, displays: &Vec<DisplayInfo>) {
        self.qrd_pause.changed();
        self.peer_info.write().unwrap().displays = displays.clone();
        self.push_event(
            "sync_peer_info",
            &[("displays", &Self::make_displays_msg(displays))],
            &[],
        );
    }

    fn set_platform_additions(&self, data: &str) {
        self.qrd_pause.additions(data);
        self.push_event(
            "sync_platform_additions",
            &[("platform_additions", &data)],
            &[],
        )
    }

    fn set_multiple_windows_session(&self, sessions: Vec<WindowsSession>) {
        let mut msg_vec = Vec::new();
        let mut sessions = sessions;
        for d in sessions.drain(..) {
            let mut h: HashMap<&str, String> = Default::default();
            h.insert("sid", d.sid.to_string());
            h.insert("name", d.name);
            msg_vec.push(h);
        }
        self.push_event(
            "set_multiple_windows_session",
            &[(
                "windows_sessions",
                &serde_json::ser::to_string(&msg_vec).unwrap_or("".to_owned()),
            )],
            &[],
        );
    }

    fn is_multi_ui_session(&self) -> bool {
        self.session_handlers.read().unwrap().len() > 1
    }

    fn set_current_display(&self, disp_idx: i32) {
        if self.is_multi_ui_session() {
            return;
        }
        self.push_event(
            "follow_current_display",
            &[("display_idx", &disp_idx.to_string())],
            &[],
        );
    }

    fn on_connected(&self, _conn_type: ConnType) {}

    fn msgbox(&self, msgtype: &str, title: &str, text: &str, link: &str, retry: bool) {
        let has_retry = if retry { "true" } else { "" };
        self.push_event(
            "msgbox",
            &[
                ("type", msgtype),
                ("title", title),
                ("text", text),
                ("link", link),
                ("hasRetry", has_retry),
            ],
            &[],
        );
    }

    fn cancel_msgbox(&self, tag: &str) {
        self.push_event("cancel_msgbox", &[("tag", tag)], &[]);
    }

    fn new_message(&self, msg: String) {
        self.push_event("chat_client_mode", &[("text", &msg)], &[]);
    }

    fn switch_display(&self, display: &SwitchDisplay) {
        self.qrd_pause.changed();
        let resolutions = serialize_resolutions(&display.resolutions.resolutions);
        self.push_event(
            "switch_display",
            &[
                ("display", &display.display.to_string()),
                ("x", &display.x.to_string()),
                ("y", &display.y.to_string()),
                ("width", &display.width.to_string()),
                ("height", &display.height.to_string()),
                (
                    "cursor_embedded",
                    &{
                        if display.cursor_embedded {
                            1
                        } else {
                            0
                        }
                    }
                    .to_string(),
                ),
                ("resolutions", &resolutions),
                (
                    "original_width",
                    &display.original_resolution.width.to_string(),
                ),
                (
                    "original_height",
                    &display.original_resolution.height.to_string(),
                ),
            ],
            &[],
        );
    }

    fn update_block_input_state(&self, on: bool) {
        self.push_event(
            "update_block_input_state",
            &[("input_state", if on { "on" } else { "off" })],
            &[],
        );
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn clipboard(&self, content: String) {
        self.push_event("clipboard", &[("content", &content)], &[]);
    }

    fn switch_back(&self, peer_id: &str) {
        self.push_event("switch_back", &[("peer_id", peer_id)], &[]);
    }

    fn portable_service_running(&self, running: bool) {
        self.push_event(
            "portable_service_running",
            &[("running", running.to_string().as_str())],
            &[],
        );
    }

    fn on_voice_call_started(&self) {
        self.push_event::<&str>("on_voice_call_started", &[], &[]);
    }

    fn on_voice_call_closed(&self, reason: &str) {
        let _res = self.push_event("on_voice_call_closed", &[("reason", reason)], &[]);
    }

    fn on_voice_call_waiting(&self) {
        self.push_event::<&str>("on_voice_call_waiting", &[], &[]);
    }

    fn on_voice_call_incoming(&self) {
        self.push_event::<&str>("on_voice_call_incoming", &[], &[]);
    }

    #[inline]
    fn get_rgba(&self, _display: usize) -> *const u8 {
        if let Some(rgba_data) = self.display_rgbas.read().unwrap().get(&_display) {
            if rgba_data.valid {
                return rgba_data.data.as_ptr();
            }
        }
        std::ptr::null_mut()
    }

    #[inline]
    fn next_rgba(&self, _display: usize) {
        if let Some(rgba_data) = self.display_rgbas.write().unwrap().get_mut(&_display) {
            rgba_data.valid = false;
        }
    }

    fn update_record_status(&self, start: bool) {
        self.push_event("record_status", &[("start", &start.to_string())], &[]);
    }

    fn printer_request(&self, id: i32, path: String) {
        self.push_event(
            "printer_request",
            &[("id", json!(id)), ("path", json!(path))],
            &[],
        );
    }

    fn handle_screenshot_resp(&self, sid: String, msg: String) {
        match SessionID::from_str(&sid) {
            Ok(sid) => self.push_event_to("screenshot", &[("msg", json!(msg))], &[&sid]),
            Err(e) => {
                // Unreachable!
                log::error!("Failed to parse sid \"{}\", {}", sid, e);
            }
        }
    }

    fn handle_terminal_response(&self, response: TerminalResponse) {
        use hbb_common::message_proto::terminal_response::Union;

        match response.union {
            Some(Union::Opened(opened)) => {
                let mut event_data: Vec<(&str, serde_json::Value)> = vec![
                    ("type", json!("opened")),
                    ("terminal_id", json!(opened.terminal_id)),
                    ("success", json!(opened.success)),
                    ("message", json!(&opened.message)),
                    ("pid", json!(opened.pid)),
                    ("service_id", json!(&opened.service_id)),
                    (
                        "replay_terminal_output",
                        json!(opened.replay_terminal_output),
                    ),
                ];
                if !opened.persistent_sessions.is_empty() {
                    event_data.push(("persistent_sessions", json!(opened.persistent_sessions)));
                }
                self.push_event_("terminal_response", &event_data, &[], &[]);
            }
            Some(Union::Data(data)) => {
                // Decompress data if needed
                let output_data = if data.compressed {
                    hbb_common::compress::decompress(&data.data)
                } else {
                    data.data.to_vec()
                };

                let encoded = crate::encode64(&output_data);
                let event_data: Vec<(&str, serde_json::Value)> = vec![
                    ("type", json!("data")),
                    ("terminal_id", json!(data.terminal_id)),
                    ("data", json!(&encoded)),
                ];
                self.push_event_("terminal_response", &event_data, &[], &[]);
            }
            Some(Union::Closed(closed)) => {
                let event_data: Vec<(&str, serde_json::Value)> = vec![
                    ("type", json!("closed")),
                    ("terminal_id", json!(closed.terminal_id)),
                    ("exit_code", json!(closed.exit_code)),
                ];
                self.push_event_("terminal_response", &event_data, &[], &[]);
            }
            Some(Union::Error(error)) => {
                let event_data: Vec<(&str, serde_json::Value)> = vec![
                    ("type", json!("error")),
                    ("terminal_id", json!(error.terminal_id)),
                    ("message", json!(&error.message)),
                ];
                self.push_event_("terminal_response", &event_data, &[], &[]);
            }
            None => {}
            Some(_) => {
                log::warn!("Unhandled terminal response type");
            }
        }
    }
}

impl FlutterHandler {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn qrd_peer(&self) -> QrdPeer {
        let shown = self
            .session_handlers
            .read()
            .unwrap()
            .values()
            .find_map(|h| h.displays.first().copied());
        let p = self.peer_info.read().unwrap();
        QrdPeer {
            hostname: p.hostname.clone(),
            platform: p.platform.clone(),
            displays: p.displays.clone(),
            current: shown.unwrap_or(p.current_display.max(0) as usize),
        }
    }

    #[inline]
    fn on_rgba_soft_render(&self, display: usize, rgba: &mut scrap::ImageRgb) {
        // If the current rgba is not fetched by flutter, i.e., is valid.
        // We give up sending a new event to flutter.
        let mut rgba_write_lock = self.display_rgbas.write().unwrap();
        if let Some(rgba_data) = rgba_write_lock.get_mut(&display) {
            if rgba_data.valid {
                return;
            } else {
                rgba_data.valid = true;
            }
            // Return the rgba buffer to the video handler for reusing allocated rgba buffer.
            std::mem::swap::<Vec<u8>>(&mut rgba.raw, &mut rgba_data.data);
            (rgba_data.w, rgba_data.h) = (rgba.w, rgba.h);
        } else {
            let mut rgba_data = RgbaData::default();
            std::mem::swap::<Vec<u8>>(&mut rgba.raw, &mut rgba_data.data);
            (rgba_data.w, rgba_data.h) = (rgba.w, rgba.h);
            rgba_data.valid = true;
            rgba_write_lock.insert(display, rgba_data);
        }
        drop(rgba_write_lock);

        let mut is_sent = false;
        let is_multi_sessions = self.is_multi_ui_session();
        for h in self.session_handlers.read().unwrap().values() {
            // The soft renderer does not support multi-displays session for now.
            if h.displays.len() > 1 {
                continue;
            }
            // If there're multiple ui sessions, we only notify the ui session that has the display.
            if is_multi_sessions {
                if !h.displays.contains(&display) {
                    continue;
                }
            }
            if let Some(stream) = &h.event_stream {
                stream.add(EventToUI::Rgba(display));
                is_sent = true;
            }
        }
        // We need `is_sent` here. Because we use texture render for multi-displays session.
        //
        // Eg. We have two windows, one is display 1, the other is displays 0&1.
        // When image of display 0 is received, we will not send the event.
        //
        // 1. "display 1" will not send the event.
        // 2. "displays 0&1" will not send the event. Because it uses texutre render for now.
        if !is_sent {
            if let Some(rgba_data) = self.display_rgbas.write().unwrap().get_mut(&display) {
                rgba_data.valid = false;
            }
        }
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn on_rgba_flutter_texture_render(
        &self,
        use_texture_render: bool,
        display: usize,
        rgba: &mut scrap::ImageRgb,
    ) {
        for (_, session) in self.session_handlers.read().unwrap().iter() {
            if use_texture_render || session.displays.len() > 1 {
                if session.renderer.on_rgba(display, rgba) {
                    if let Some(stream) = &session.event_stream {
                        stream.add(EventToUI::Texture(display, false));
                    }
                }
            }
        }
    }
}

// This function is only used for the default connection session.
pub fn session_add_existed(
    peer_id: String,
    session_id: SessionID,
    displays: Vec<i32>,
    is_view_camera: bool,
) -> ResultType<()> {
    let conn_type = if is_view_camera {
        ConnType::VIEW_CAMERA
    } else {
        ConnType::DEFAULT_CONN
    };
    sessions::insert_peer_session_id(peer_id, conn_type, session_id, displays);
    Ok(())
}

/// Create a new remote session with the given id.
///
/// # Arguments
///
/// * `id` - The identifier of the remote session with prefix. Regex: [\w]*[\_]*[\d]+
/// * `is_file_transfer` - If the session is used for file transfer.
/// * `is_view_camera` - If the session is used for view camera.
/// * `is_port_forward` - If the session is used for port forward.
/// Whether `peer` (spaces, `@server` and a `/r` relay suffix ignored) is
/// `mine`. An empty id is never ours.
pub fn is_self_id(peer: &str, mine: &str) -> bool {
    let mut p: String = peer.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(at) = p.find('@') {
        p.truncate(at);
    }
    if let Some(stripped) = p.strip_suffix("/r") {
        p = stripped.to_owned();
    }
    let mine = mine.trim();
    !p.is_empty() && !mine.is_empty() && p == mine
}

#[cfg(test)]
mod qrd_self_id_tests {
    #[test]
    fn self_id_ignores_spaces_server_and_relay_suffix() {
        assert!(super::is_self_id("265 489 011", "265489011"));
        assert!(super::is_self_id("265489011@example.org", "265489011"));
        assert!(super::is_self_id("265489011/r", "265489011"));
        assert!(!super::is_self_id("123456789", "265489011"));
        assert!(!super::is_self_id("", ""));
        assert!(!super::is_self_id("265489011", ""));
    }
}

pub fn session_add(
    session_id: &SessionID,
    id: &str,
    is_file_transfer: bool,
    is_view_camera: bool,
    is_port_forward: bool,
    is_rdp: bool,
    is_terminal: bool,
    switch_uuid: &str,
    force_relay: bool,
    password: String,
    is_shared_password: bool,
    conn_token: Option<String>,
    qrd_drop: bool,
) -> ResultType<FlutterSession> {
    let conn_type = if is_file_transfer {
        ConnType::FILE_TRANSFER
    } else if is_view_camera {
        ConnType::VIEW_CAMERA
    } else if is_terminal {
        ConnType::TERMINAL
    } else if is_port_forward {
        if is_rdp {
            ConnType::RDP
        } else {
            ConnType::PORT_FORWARD
        }
    } else {
        ConnType::DEFAULT_CONN
    };

    // Never start a session to this device itself (the window would
    // capture itself and keep opening windows). The Flutter side refuses it in
    // `newSession` already; this catches any path that does not go there.
    {
        let mine = hbb_common::config::Config::get_id();
        if is_self_id(id, &mine) {
            log::warn!("refused a session to this device's own id {id} (type {conn_type:?})");
            bail!(
                "{}",
                crate::lang::translate("qrd_err_self_connect".to_owned())
            );
        }
    }

    // to-do: check the same id session.
    if let Some(session) = sessions::get_session_by_session_id(&session_id) {
        if session.lc.read().unwrap().conn_type != conn_type {
            bail!("same session id is found with different conn type?");
        }
        // The same session is added before?
        bail!("same session id is found");
    }

    LocalConfig::set_remote_id(&id);

    let mut preset_password = password.clone();
    let shared_password = if is_shared_password {
        // To achieve a flexible password application order, we don't treat shared password as a preset password.
        preset_password = Default::default();
        Some(password)
    } else {
        None
    };

    let session: Session<FlutterHandler> = Session {
        password: preset_password,
        server_keyboard_enabled: Arc::new(RwLock::new(true)),
        server_file_transfer_enabled: Arc::new(RwLock::new(true)),
        server_clipboard_enabled: Arc::new(RwLock::new(true)),
        reconnect_count: Arc::new(AtomicUsize::new(0)),
        ..Default::default()
    };

    let switch_uuid = if switch_uuid.is_empty() {
        None
    } else {
        Some(switch_uuid.to_string())
    };

    session.lc.write().unwrap().initialize(
        id.to_owned(),
        conn_type,
        switch_uuid,
        force_relay,
        get_adapter_luid(),
        shared_password,
        conn_token,
    );
    if qrd_drop {
        session.lc.write().unwrap().qrd_set_drop();
    }

    let session = Arc::new(session.clone());
    sessions::insert_session(session_id.to_owned(), conn_type, session.clone());

    Ok(session)
}

/// start a session with the given id.
///
/// # Arguments
///
/// * `id` - The identifier of the remote session with prefix. Regex: [\w]*[\_]*[\d]+
/// * `events2ui` - The events channel to ui.
pub fn session_start_(
    session_id: &SessionID,
    id: &str,
    event_stream: StreamSink<EventToUI>,
) -> ResultType<()> {
    // is_connected is used to indicate whether to start a peer connection. For two cases:
    // 1. "Move tab to new window"
    // 2. multi ui session within the same peer connection.
    let mut is_connected = false;
    let mut is_found = false;
    for s in sessions::get_sessions() {
        if let Some(h) = s.session_handlers.write().unwrap().get_mut(session_id) {
            is_connected = h.event_stream.is_some();
            try_send_close_event(&h.event_stream);
            h.event_stream = Some(event_stream);
            // Doc 70 §5: a tab moved to a window of its own is seen there.
            h.hidden_since = None;
            is_found = true;
            break;
        }
    }
    if !is_found {
        bail!(
            "No session with peer id {}, session id: {}",
            id,
            session_id.to_string()
        );
    }

    if let Some(session) = sessions::get_session_by_session_id(session_id) {
        let is_first_ui_session = session.session_handlers.read().unwrap().len() == 1;
        if !is_connected && is_first_ui_session {
            log::info!(
                "Session {} start, use texture render: {}",
                id,
                session.use_texture_render.load(Ordering::Relaxed)
            );
            let session = (*session).clone();
            std::thread::spawn(move || {
                let round = session.connection_round_state.lock().unwrap().new_round();
                io_loop(session, round);
            });
        }
        Ok(())
    } else {
        bail!("No session with peer id {}", id)
    }
}

#[inline]
fn try_send_close_event(event_stream: &Option<StreamSink<EventToUI>>) {
    if let Some(stream) = &event_stream {
        stream.add(EventToUI::Event("close".to_owned()));
    }
}

#[cfg(not(target_os = "ios"))]
pub fn update_text_clipboard_required() {
    let is_required = sessions::get_sessions()
        .iter()
        .any(|s| s.is_default() && s.is_text_clipboard_required());
    #[cfg(target_os = "android")]
    let _ = scrap::android::ffi::call_clipboard_manager_enable_client_clipboard(is_required);
    Client::set_is_text_clipboard_required(is_required);
    // Off and on again in between two changes would not be noticed later.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    sessions::clipboard_takers();
}

#[cfg(feature = "unix-file-copy-paste")]
pub fn update_file_clipboard_required() {
    let is_required = sessions::get_sessions()
        .iter()
        .any(|s| s.is_default() && s.is_file_clipboard_required());
    Client::set_is_file_clipboard_required(is_required);
}

#[cfg(not(target_os = "ios"))]
pub fn send_clipboard_msg(msg: Message, _is_file: bool) {
    send_clipboard_msg_except(msg, _is_file, None);
}

/// Local option that lets one remote session's clipboard
/// reach the other sessions of this controller (default on).
pub const QRD_CLIPBOARD_RELAY: &str = "qrd-clipboard-relay";

/// Whether clipboard forwarding between remote sessions is on (`QRD_CLIPBOARD_RELAY`).
pub fn qrd_clipboard_relay_enabled() -> bool {
    hbb_common::config::LocalConfig::get_option(QRD_CLIPBOARD_RELAY) != "N"
}

/// Largest clipboard item, as sent (compressed or not), that is
/// forwarded to other sessions. Applies to text and images alike.
pub const QRD_CLIPBOARD_RELAY_MAX_ITEM: usize = 8 * 1024 * 1024;

/// Why a remote device's clipboard was not forwarded; one bit each, so a
/// session logs every reason at most once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardRelaySkip {
    NotSignedIn = 1,
    TooLarge = 2,
    NoAccountRoster = 4,
    SourceNotInAccount = 8,
    TargetNotInAccount = 16,
}

impl ClipboardRelaySkip {
    /// This reason's bit in a session's logged-reasons mask.
    pub fn bit(self) -> u8 {
        self as u8
    }

    /// Log text for this reason.
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotSignedIn => "not signed in to an account",
            Self::TooLarge => "item larger than 8 MB",
            Self::NoAccountRoster => "no device list of the signed-in account yet",
            Self::SourceNotInAccount => "source is not a device of this account",
            Self::TargetNotInAccount => "target is not a device of this account",
        }
    }
}

/// The account's devices, from the last ListPeers answer the server
/// marked `account_scoped`, tagged with the credentials it was asked with.
struct AccountRoster {
    fp: [u8; 32],
    ids: HashSet<String>,
}

lazy_static::lazy_static! {
    static ref ACCOUNT_ROSTER: std::sync::Mutex<Option<AccountRoster>> = Default::default();
}

/// Identifies the signed-in credentials (`None` = not signed in), so a roster
/// fetched under another sign-in is never used.
pub fn qrd_account_fingerprint() -> Option<[u8; 32]> {
    use crate::hbbs_http::qrd_auth::{OPT_ACCESS_TOKEN, OPT_RDV_TOKEN};
    use hbb_common::sodiumoxide::crypto::hash::sha256;
    let api = LocalConfig::get_option(OPT_ACCESS_TOKEN);
    if api.is_empty() {
        return None;
    }
    let rdv = LocalConfig::get_option(OPT_RDV_TOKEN);
    Some(sha256::hash(format!("{api}\n{rdv}").as_bytes()).0)
}

/// Records a ListPeers answer. `fp` is `qrd_account_fingerprint()` taken
/// before the request; an answer not scoped to the account clears the roster.
pub fn qrd_note_account_roster<'a>(
    fp: Option<[u8; 32]>,
    account_scoped: bool,
    ids: impl IntoIterator<Item = &'a str>,
) {
    *ACCOUNT_ROSTER.lock().unwrap() = account_roster(fp, account_scoped, ids);
}

/// The roster to keep for a ListPeers answer: only an account-scoped answer
/// fetched while signed in yields one.
fn account_roster<'a>(
    fp: Option<[u8; 32]>,
    account_scoped: bool,
    ids: impl IntoIterator<Item = &'a str>,
) -> Option<AccountRoster> {
    match fp {
        Some(fp) if account_scoped => Some(AccountRoster {
            fp,
            ids: ids.into_iter().map(str::to_owned).collect(),
        }),
        _ => None,
    }
}

/// The account's device ids, if the roster belongs to the current sign-in.
fn account_roster_check(
    roster: Option<&AccountRoster>,
    fp_now: Option<[u8; 32]>,
) -> Result<&HashSet<String>, ClipboardRelaySkip> {
    let Some(fp_now) = fp_now else {
        return Err(ClipboardRelaySkip::NotSignedIn);
    };
    match roster {
        Some(r) if r.fp == fp_now && !r.ids.is_empty() => Ok(&r.ids),
        _ => Err(ClipboardRelaySkip::NoAccountRoster),
    }
}

/// Forwarding from `source` is allowed only between devices of the account
/// this controller is signed in to; answers the account's device ids.
pub fn qrd_relay_account_devices(source: &str) -> Result<HashSet<String>, ClipboardRelaySkip> {
    let fp_now = qrd_account_fingerprint();
    let guard = ACCOUNT_ROSTER.lock().unwrap();
    let ids = account_roster_check(guard.as_ref(), fp_now)?;
    if !ids.contains(source) {
        return Err(ClipboardRelaySkip::SourceNotInAccount);
    }
    Ok(ids.clone())
}

/// Whether one item is within [`QRD_CLIPBOARD_RELAY_MAX_ITEM`].
fn clipboard_item_fits(cb: &Clipboard) -> bool {
    cb.content.len() <= QRD_CLIPBOARD_RELAY_MAX_ITEM
}

/// What of `union` may be forwarded: items over `QRD_CLIPBOARD_RELAY_MAX_ITEM`
/// are dropped (`None` if nothing is left); the flag says whether any was.
pub fn clipboard_relay_payload(union: message::Union) -> (Option<message::Union>, bool) {
    match union {
        message::Union::Clipboard(cb) => {
            if clipboard_item_fits(&cb) {
                (Some(message::Union::Clipboard(cb)), false)
            } else {
                (None, true)
            }
        }
        message::Union::MultiClipboards(mut mcb) => {
            let before = mcb.clipboards.len();
            mcb.clipboards.retain(clipboard_item_fits);
            let dropped = mcb.clipboards.len() != before;
            if mcb.clipboards.is_empty() {
                (None, dropped)
            } else {
                (Some(message::Union::MultiClipboards(mcb)), dropped)
            }
        }
        other => (Some(other), false),
    }
}

/// `send_clipboard_msg` to every session but the one with peer id `except`
/// (forwarding what one remote device copied to the others; the
/// same per-session checks apply -- clipboard disabled, view only, the
/// host's clipboard permission, multi-format support).
pub fn send_clipboard_msg_except(msg: Message, _is_file: bool, except: Option<&str>) {
    send_clipboard_msg_to(msg, _is_file, except, None);
}

/// `send_clipboard_msg_except`, limited to peers in `allowed` when given
/// (the account's devices). Answers the sessions skipped for that reason.
pub fn send_clipboard_msg_to(
    msg: Message,
    _is_file: bool,
    except: Option<&str>,
    allowed: Option<&HashSet<String>>,
) -> Vec<String> {
    let mut skipped = Vec::new();
    for s in sessions::get_sessions() {
        let id = s.get_id();
        if !clipboard_forward_candidate(s.is_default(), &id, except) {
            continue;
        }
        if !clipboard_forward_allowed_target(&id, allowed) {
            skipped.push(id);
            continue;
        }
        send_clipboard_msg_to_session(&s, &msg, _is_file);
    }
    skipped
}

/// To those sessions only that have one of these numbers, see `sessions::clipboard_takers`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn send_clipboard_msg_to_takers(msg: Message, is_file: bool, numbers: &HashSet<u64>) {
    for (number, s) in sessions::clipboard_takers() {
        if numbers.contains(&number) {
            send_clipboard_msg_to_session(&s, &msg, is_file);
        }
    }
}

fn send_clipboard_msg_to_session(s: &FlutterSession, msg: &Message, _is_file: bool) {
    #[cfg(feature = "unix-file-copy-paste")]
    if _is_file {
        if crate::is_support_file_copy_paste_num(s.lc.read().unwrap().version)
            && s.is_file_clipboard_required()
        {
            s.send(Data::Message(msg.clone()));
        }
        return;
    }
    if s.is_text_clipboard_required() {
        // Check if the client supports multi clipboards
        if let Some(message::Union::MultiClipboards(multi_clipboards)) = &msg.union {
            let version = s.ui_handler.peer_info.read().unwrap().version.clone();
            let platform = s.ui_handler.peer_info.read().unwrap().platform.clone();
            if let Some(msg_out) = crate::clipboard::get_msg_if_not_support_multi_clip(
                &version,
                &platform,
                multi_clipboards,
            ) {
                s.send(Data::Message(msg_out));
                return;
            }
        }
        s.send(Data::Message(msg.clone()));
    }
}

/// Whether session `id` may receive a forwarded clipboard: any session when
/// `allowed` is None, else only listed devices.
fn clipboard_forward_allowed_target(id: &str, allowed: Option<&HashSet<String>>) -> bool {
    allowed.map_or(true, |a| a.contains(id))
}

/// Sessions `send_clipboard_msg_except` looks at: remote-control sessions
/// other than `except`, the one the clipboard came from.
fn clipboard_forward_candidate(is_default: bool, id: &str, except: Option<&str>) -> bool {
    is_default && except.map_or(true, |e| id != e)
}

#[cfg(test)]
mod clipboard_forward_tests {
    use super::{
        account_roster, account_roster_check, clipboard_forward_allowed_target,
        clipboard_forward_candidate, clipboard_relay_payload, ClipboardRelaySkip,
        QRD_CLIPBOARD_RELAY_MAX_ITEM,
    };
    use crate::ui_session_interface::text_clipboard_allowed;
    use hbb_common::message_proto::{message, Clipboard, ClipboardFormat, MultiClipboards};
    use std::collections::HashSet;

    /// The text/image decision of `send_clipboard_msg_except` for one session.
    fn forwarded(
        is_default: bool,
        id: &str,
        except: Option<&str>,
        server_clipboard: bool,
        view_only: bool,
        disable_clipboard: bool,
    ) -> bool {
        clipboard_forward_candidate(is_default, id, except)
            && text_clipboard_allowed(server_clipboard, true, disable_clipboard, view_only)
    }

    #[test]
    fn clipboard_forward_reaches_an_eligible_session() {
        assert!(forwarded(true, "222", Some("111"), true, false, false));
        // A local copy (no originating session) goes to every eligible session.
        assert!(forwarded(true, "111", None, true, false, false));
    }

    #[test]
    fn clipboard_forward_skips_the_originating_session() {
        assert!(!forwarded(true, "111", Some("111"), true, false, false));
        assert!(!clipboard_forward_candidate(true, "111", Some("111")));
        assert!(clipboard_forward_candidate(true, "1110", Some("111")));
    }

    #[test]
    fn clipboard_forward_skips_view_only_sessions() {
        assert!(!forwarded(true, "222", Some("111"), true, true, false));
    }

    #[test]
    fn clipboard_forward_skips_sessions_without_clipboard_permission() {
        // The host turned clipboard off for this session.
        assert!(!forwarded(true, "222", Some("111"), false, false, false));
        // The controller disabled the clipboard for this session.
        assert!(!forwarded(true, "222", Some("111"), true, false, true));
        // No keyboard permission means no clipboard either.
        assert!(!text_clipboard_allowed(true, false, false, false));
    }

    #[test]
    fn clipboard_forward_skips_non_control_sessions() {
        // File transfer, port forward, camera, terminal sessions.
        assert!(!forwarded(false, "222", Some("111"), true, false, false));
    }

    fn item(format: ClipboardFormat, len: usize) -> Clipboard {
        Clipboard {
            content: vec![0u8; len].into(),
            format: format.into(),
            ..Default::default()
        }
    }

    #[test]
    fn clipboard_forward_size_cap_single_item() {
        let max = QRD_CLIPBOARD_RELAY_MAX_ITEM;
        for format in [ClipboardFormat::Text, ClipboardFormat::ImagePng] {
            let (out, dropped) =
                clipboard_relay_payload(message::Union::Clipboard(item(format, max)));
            assert!(out.is_some() && !dropped);
            let (out, dropped) =
                clipboard_relay_payload(message::Union::Clipboard(item(format, max + 1)));
            assert!(out.is_none() && dropped);
        }
    }

    #[test]
    fn clipboard_forward_size_cap_drops_only_large_items() {
        let max = QRD_CLIPBOARD_RELAY_MAX_ITEM;
        let mcb = MultiClipboards {
            clipboards: vec![
                item(ClipboardFormat::Text, 10),
                item(ClipboardFormat::ImageRgba, max + 1),
            ],
            ..Default::default()
        };
        let (out, dropped) = clipboard_relay_payload(message::Union::MultiClipboards(mcb));
        assert!(dropped);
        match out {
            Some(message::Union::MultiClipboards(m)) => {
                assert_eq!(m.clipboards.len(), 1);
                assert_eq!(
                    m.clipboards[0].format.enum_value(),
                    Ok(ClipboardFormat::Text)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        // Everything too large: nothing to send.
        let mcb = MultiClipboards {
            clipboards: vec![item(ClipboardFormat::ImagePng, max + 1)],
            ..Default::default()
        };
        let (out, dropped) = clipboard_relay_payload(message::Union::MultiClipboards(mcb));
        assert!(out.is_none() && dropped);
    }

    #[test]
    fn clipboard_forward_skip_bits_are_distinct() {
        use ClipboardRelaySkip::*;
        let all = [
            NotSignedIn,
            TooLarge,
            NoAccountRoster,
            SourceNotInAccount,
            TargetNotInAccount,
        ];
        let mut seen = 0u8;
        for w in all {
            assert_eq!(w.bit().count_ones(), 1);
            assert_eq!(seen & w.bit(), 0);
            seen |= w.bit();
        }
    }

    const FP_A: [u8; 32] = [1; 32];
    const FP_B: [u8; 32] = [2; 32];

    /// Source and target checks of the same-account forwarding rule.
    fn same_account(
        roster: Option<&super::AccountRoster>,
        fp_now: Option<[u8; 32]>,
        source: &str,
        target: &str,
    ) -> Result<(), ClipboardRelaySkip> {
        let ids = account_roster_check(roster, fp_now)?;
        if !ids.contains(source) {
            return Err(ClipboardRelaySkip::SourceNotInAccount);
        }
        if !clipboard_forward_allowed_target(target, Some(ids)) {
            return Err(ClipboardRelaySkip::TargetNotInAccount);
        }
        Ok(())
    }

    #[test]
    fn clipboard_forward_same_account_allows_account_devices() {
        let r = account_roster(Some(FP_A), true, ["111", "222"]);
        assert_eq!(same_account(r.as_ref(), Some(FP_A), "111", "222"), Ok(()));
    }

    #[test]
    fn clipboard_forward_same_account_needs_both_ends() {
        let r = account_roster(Some(FP_A), true, ["111", "222"]);
        assert_eq!(
            same_account(r.as_ref(), Some(FP_A), "333", "222"),
            Err(ClipboardRelaySkip::SourceNotInAccount)
        );
        assert_eq!(
            same_account(r.as_ref(), Some(FP_A), "111", "333"),
            Err(ClipboardRelaySkip::TargetNotInAccount)
        );
    }

    #[test]
    fn clipboard_forward_same_account_fails_closed() {
        // Not signed in.
        let r = account_roster(Some(FP_A), true, ["111", "222"]);
        assert_eq!(
            same_account(r.as_ref(), None, "111", "222"),
            Err(ClipboardRelaySkip::NotSignedIn)
        );
        // Signed in again since (or as someone else): roster not trusted.
        assert_eq!(
            same_account(r.as_ref(), Some(FP_B), "111", "222"),
            Err(ClipboardRelaySkip::NoAccountRoster)
        );
        // Never fetched, fetched while signed out, or not scoped to the account.
        for r in [
            None,
            account_roster(None, true, ["111", "222"]),
            account_roster(Some(FP_A), false, ["111", "222"]),
        ] {
            assert!(r.is_none());
            assert_eq!(
                same_account(r.as_ref(), Some(FP_A), "111", "222"),
                Err(ClipboardRelaySkip::NoAccountRoster)
            );
        }
        // Empty roster.
        let r = account_roster(Some(FP_A), true, std::iter::empty());
        assert_eq!(
            same_account(r.as_ref(), Some(FP_A), "111", "222"),
            Err(ClipboardRelaySkip::NoAccountRoster)
        );
    }

    #[test]
    fn clipboard_forward_target_filter_only_when_limited() {
        let ids: HashSet<String> = ["222".to_owned()].into();
        assert!(clipboard_forward_allowed_target("333", None));
        assert!(clipboard_forward_allowed_target("222", Some(&ids)));
        assert!(!clipboard_forward_allowed_target("333", Some(&ids)));
    }

    #[test]
    fn text_clipboard_allowed_truth_table() {
        for bits in 0..16u8 {
            let (c, k, d, v) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            assert_eq!(
                text_clipboard_allowed(c, k, d, v),
                c && k && !d && !v,
                "{bits:04b}"
            );
        }
    }
}

// Server Side
#[cfg(not(any(target_os = "ios")))]
pub mod connection_manager {
    use std::collections::HashMap;

    #[cfg(any(target_os = "android"))]
    use hbb_common::log;
    #[cfg(any(target_os = "android"))]
    use scrap::android::call_main_service_set_by_name;
    use serde_json::json;

    use crate::ui_cm_interface::InvokeUiCM;

    use super::GLOBAL_EVENT_STREAM;

    #[derive(Clone)]
    struct FlutterHandler {}

    impl InvokeUiCM for FlutterHandler {
        //TODO port_forward
        fn add_connection(&self, client: &crate::ui_cm_interface::Client) {
            let client_json = serde_json::to_string(&client).unwrap_or("".into());
            // send to Android service, active notification no matter UI is shown or not.
            #[cfg(target_os = "android")]
            if let Err(e) =
                call_main_service_set_by_name("add_connection", Some(&client_json), None)
            {
                log::debug!("call_main_service_set_by_name fail,{}", e);
            }
            // send to UI, refresh widget
            self.push_event("add_connection", &[("client", &client_json)]);
        }

        fn remove_connection(&self, id: i32, close: bool) {
            self.push_event(
                "on_client_remove",
                &[("id", &id.to_string()), ("close", &close.to_string())],
            );
        }

        fn new_message(&self, id: i32, text: String) {
            self.push_event(
                "chat_server_mode",
                &[("id", &id.to_string()), ("text", &text)],
            );
        }

        fn change_theme(&self, dark: String) {
            self.push_event("theme", &[("dark", &dark)]);
        }

        fn change_language(&self) {
            self.push_event::<&str>("language", &[]);
        }

        fn show_elevation(&self, show: bool) {
            self.push_event("show_elevation", &[("show", &show.to_string())]);
        }

        fn update_voice_call_state(&self, client: &crate::ui_cm_interface::Client) {
            let client_json = serde_json::to_string(&client).unwrap_or("".into());
            // send to Android service, active notification no matter UI is shown or not.
            #[cfg(target_os = "android")]
            if let Err(e) =
                call_main_service_set_by_name("update_voice_call_state", Some(&client_json), None)
            {
                log::debug!("call_main_service_set_by_name fail,{}", e);
            }
            self.push_event("update_voice_call_state", &[("client", &client_json)]);
        }

        fn file_transfer_log(&self, action: &str, log: &str) {
            self.push_event("cm_file_transfer_log", &[(action, log)]);
        }

        fn qrd_input_activity(&self, id: i32, kinds: u8) {
            self.push_event(
                "qrd_input_activity",
                &[("id", &id.to_string()), ("kinds", &kinds.to_string())],
            );
        }

        fn qrd_show(&self, id: i32, at: Option<(i32, i32)>) {
            let (x, y) = at.map_or(Default::default(), |(x, y)| (x.to_string(), y.to_string()));
            self.push_event(
                "qrd_cm_show",
                &[("id", &id.to_string()), ("x", &x), ("y", &y)],
            );
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        fn qrd_power(&self, notice: &str) {
            self.push_event("qrd_power_notice", &[("notice", notice)]);
        }
    }

    impl FlutterHandler {
        fn push_event<V>(&self, name: &str, event: &[(&str, V)])
        where
            V: Sized + serde::Serialize + Clone,
        {
            let mut h: HashMap<&str, serde_json::Value> =
                event.iter().map(|(k, v)| (*k, json!(*v))).collect();
            debug_assert!(h.get("name").is_none());
            // Doc 58: the window is another process.
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if crate::qrd_cm_split::on_event(name, &h) {
                return;
            }
            h.insert("name", json!(name));

            if let Some(s) = GLOBAL_EVENT_STREAM.read().unwrap().get(super::APP_TYPE_CM) {
                s.add(serde_json::ser::to_string(&h).unwrap_or("".to_owned()));
            } else {
                println!(
                    "Push event {} failed. No {} event stream found.",
                    name,
                    super::APP_TYPE_CM
                );
            };
        }
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn start_cm_no_ui() {
        crate::qrd_cm_split::start_backend();
        start_listen_ipc(false);
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn start_listen_ipc_thread() {
        start_listen_ipc(true);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn start_listen_ipc(new_thread: bool) {
        use crate::ui_cm_interface::{start_ipc, ConnectionManager};

        #[cfg(target_os = "linux")]
        std::thread::spawn(crate::ipc::start_pa);

        let cm = ConnectionManager {
            ui_handler: FlutterHandler {},
        };
        if new_thread {
            std::thread::spawn(move || start_ipc(cm));
        } else {
            start_ipc(cm);
        }
    }

    #[inline]
    pub fn cm_init() {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if crate::qrd_cm_split::is_window() {
            crate::qrd_cm_split::start_window();
        } else {
            start_listen_ipc_thread();
        }
    }

    #[cfg(target_os = "android")]
    use hbb_common::tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

    #[cfg(target_os = "android")]
    pub fn start_channel(
        rx: UnboundedReceiver<crate::ipc::Data>,
        tx: UnboundedSender<crate::ipc::Data>,
    ) {
        use crate::ui_cm_interface::start_listen;
        let cm = crate::ui_cm_interface::ConnectionManager {
            ui_handler: FlutterHandler {},
        };
        std::thread::spawn(move || start_listen(cm, rx, tx));
    }
}

pub fn make_fd_flutter(id: i32, entries: &Vec<FileEntry>, only_count: bool) -> String {
    let mut m = serde_json::Map::new();
    m.insert("id".into(), json!(id));
    let mut a = vec![];
    let mut n: u64 = 0;
    for entry in entries {
        n += entry.size;
        if only_count {
            continue;
        }
        let mut e = serde_json::Map::new();
        e.insert("name".into(), json!(entry.name.to_owned()));
        let tmp = entry.entry_type.value();
        e.insert("type".into(), json!(if tmp == 0 { 1 } else { tmp }));
        e.insert("time".into(), json!(entry.modified_time as f64));
        e.insert("size".into(), json!(entry.size as f64));
        a.push(e);
    }
    if only_count {
        m.insert("num_entries".into(), json!(entries.len() as i32));
    } else {
        m.insert("entries".into(), json!(a));
    }
    m.insert("total_size".into(), json!(n as f64));
    serde_json::to_string(&m).unwrap_or("".into())
}

pub fn get_cur_session_id() -> SessionID {
    CUR_SESSION_ID.read().unwrap().clone()
}

pub fn get_cur_peer_id() -> String {
    sessions::get_peer_id_by_session_id(&get_cur_session_id(), ConnType::DEFAULT_CONN)
        .unwrap_or("".to_string())
}

pub fn set_cur_session_id(session_id: SessionID) {
    if get_cur_session_id() != session_id {
        *CUR_SESSION_ID.write().unwrap() = session_id;
    }
}

#[inline]
fn serialize_resolutions(resolutions: &Vec<Resolution>) -> String {
    #[derive(Debug, serde::Serialize)]
    struct ResolutionSerde {
        width: i32,
        height: i32,
    }

    let mut v = vec![];
    resolutions
        .iter()
        .map(|r| {
            v.push(ResolutionSerde {
                width: r.width,
                height: r.height,
            })
        })
        .count();
    serde_json::ser::to_string(&v).unwrap_or("".to_string())
}

fn char_to_session_id(c: *const char) -> ResultType<SessionID> {
    if c.is_null() {
        bail!("Session id ptr is null");
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(c as _) };
    let str = cstr.to_str()?;
    SessionID::from_str(str).map_err(|e| anyhow!("{:?}", e))
}

pub fn session_get_rgba_size(session_id: SessionID, display: usize) -> usize {
    if let Some(session) = sessions::get_session_by_session_id(&session_id) {
        return session
            .display_rgbas
            .read()
            .unwrap()
            .get(&display)
            .map_or(0, |rgba| rgba.data.len());
    }
    0
}

#[no_mangle]
pub extern "C" fn session_get_rgba(session_uuid_str: *const char, display: usize) -> *const u8 {
    if let Ok(session_id) = char_to_session_id(session_uuid_str) {
        if let Some(s) = sessions::get_session_by_session_id(&session_id) {
            return s.ui_handler.get_rgba(display);
        }
    }

    std::ptr::null()
}

/// LOCAL FORK (1.9 b106): the size of the frame `session_get_rgba` hands out,
/// `width << 32 | height`, 0 when there is none. Read by the soft renderer to
/// draw a downscaled capture at the display size.
#[no_mangle]
pub extern "C" fn session_get_rgba_dims(session_uuid_str: *const char, display: usize) -> u64 {
    if let Ok(session_id) = char_to_session_id(session_uuid_str) {
        if let Some(s) = sessions::get_session_by_session_id(&session_id) {
            if let Some(d) = s.display_rgbas.read().unwrap().get(&display) {
                return ((d.w as u64) << 32) | (d.h as u64 & 0xffff_ffff);
            }
        }
    }
    0
}

pub fn session_next_rgba(session_id: SessionID, display: usize) {
    if let Some(s) = sessions::get_session_by_session_id(&session_id) {
        return s.ui_handler.next_rgba(display);
    }
}

#[inline]
pub fn session_set_size(session_id: SessionID, display: usize, width: usize, height: usize) {
    for s in sessions::get_sessions() {
        if let Some(h) = s
            .ui_handler
            .session_handlers
            .write()
            .unwrap()
            .get_mut(&session_id)
        {
            // If the session is the first connection, displays is not set yet.
            // `displays`` is set while switching displays or adding a new session.
            if !h.displays.contains(&display) {
                h.displays.push(display);
            }
            h.renderer.set_size(display, width, height);
            break;
        }
    }
}

#[inline]
pub fn session_register_pixelbuffer_texture(session_id: SessionID, display: usize, ptr: usize) {
    for s in sessions::get_sessions() {
        if let Some(h) = s
            .ui_handler
            .session_handlers
            .read()
            .unwrap()
            .get(&session_id)
        {
            h.renderer.register_pixelbuffer_texture(display, ptr);
            break;
        }
    }
}

#[inline]
pub fn session_register_gpu_texture(_session_id: SessionID, _display: usize, _output_ptr: usize) {
    #[cfg(feature = "vram")]
    for s in sessions::get_sessions() {
        if let Some(h) = s
            .ui_handler
            .session_handlers
            .read()
            .unwrap()
            .get(&_session_id)
        {
            h.renderer.register_gpu_output(_display, _output_ptr);
            break;
        }
    }
}

#[inline]
#[cfg(not(feature = "vram"))]
pub fn get_adapter_luid() -> Option<i64> {
    None
}

#[cfg(feature = "vram")]
pub fn get_adapter_luid() -> Option<i64> {
    if !crate::ui_interface::use_texture_render() {
        return None;
    }
    let get_adapter_luid_func = match &*TEXTURE_GPU_RENDERER_PLUGIN {
        Ok(lib) => {
            let find_sym_res = unsafe {
                lib.symbol::<FlutterGpuTextureRendererPluginCApiGetAdapterLuid>(
                    "FlutterGpuTextureRendererPluginCApiGetAdapterLuid",
                )
            };
            match find_sym_res {
                Ok(sym) => Some(sym),
                Err(e) => {
                    log::error!("Failed to find symbol FlutterGpuTextureRendererPluginCApiGetAdapterLuid, {e}");
                    None
                }
            }
        }
        Err(e) => {
            log::error!("Failed to load texture gpu renderer plugin, {e}");
            None
        }
    };
    let adapter_luid = match get_adapter_luid_func {
        Some(get_adapter_luid_func) => unsafe { Some(get_adapter_luid_func()) },
        None => Default::default(),
    };
    return adapter_luid;
}

#[inline]
pub fn push_session_event(session_id: &SessionID, name: &str, event: Vec<(&str, &str)>) {
    if let Some(s) = sessions::get_session_by_session_id(session_id) {
        s.push_event(name, &event, &[]);
    }
}

#[inline]
pub fn push_global_event(channel: &str, event: String) -> Option<bool> {
    Some(GLOBAL_EVENT_STREAM.read().unwrap().get(channel)?.add(event))
}

#[inline]
pub fn get_global_event_channels() -> Vec<String> {
    GLOBAL_EVENT_STREAM
        .read()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

pub fn start_global_event_stream(s: StreamSink<String>, app_type: String) -> ResultType<()> {
    let app_type_values = app_type.split(",").collect::<Vec<&str>>();
    let mut lock = GLOBAL_EVENT_STREAM.write().unwrap();
    if !lock.contains_key(app_type_values[0]) {
        lock.insert(app_type_values[0].to_string(), s);
    } else {
        if let Some(_) = lock.insert(app_type.clone(), s) {
            log::warn!(
                "Global event stream of type {} is started before, but now removed",
                app_type
            );
        }
    }
    Ok(())
}

pub fn stop_global_event_stream(app_type: String) {
    let _ = GLOBAL_EVENT_STREAM.write().unwrap().remove(&app_type);
}

#[inline]
fn session_send_touch_scale(
    session_id: SessionID,
    v: &serde_json::Value,
    alt: bool,
    ctrl: bool,
    shift: bool,
    command: bool,
) {
    match v.get("v").and_then(|s| s.as_i64()) {
        Some(scale) => {
            if let Some(session) = sessions::get_session_by_session_id(&session_id) {
                session.send_touch_scale(scale as _, alt, ctrl, shift, command);
            }
        }
        None => {}
    }
}

#[inline]
fn session_send_touch_pan(
    session_id: SessionID,
    v: &serde_json::Value,
    pan_event: &str,
    alt: bool,
    ctrl: bool,
    shift: bool,
    command: bool,
) {
    match v.get("v") {
        Some(v) => match (
            v.get("x").and_then(|x| x.as_i64()),
            v.get("y").and_then(|y| y.as_i64()),
        ) {
            (Some(x), Some(y)) => {
                if let Some(session) = sessions::get_session_by_session_id(&session_id) {
                    session
                        .send_touch_pan_event(pan_event, x as _, y as _, alt, ctrl, shift, command);
                }
            }
            _ => {}
        },
        _ => {}
    }
}

fn session_send_touch_event(
    session_id: SessionID,
    v: &serde_json::Value,
    alt: bool,
    ctrl: bool,
    shift: bool,
    command: bool,
) {
    match v.get("t").and_then(|t| t.as_str()) {
        Some("scale") => session_send_touch_scale(session_id, v, alt, ctrl, shift, command),
        Some(pan_event) => {
            session_send_touch_pan(session_id, v, pan_event, alt, ctrl, shift, command)
        }
        _ => {}
    }
}

pub fn session_send_pointer(session_id: SessionID, msg: String) {
    if let Ok(m) = serde_json::from_str::<HashMap<String, serde_json::Value>>(&msg) {
        let alt = m.get("alt").is_some();
        let ctrl = m.get("ctrl").is_some();
        let shift = m.get("shift").is_some();
        let command = m.get("command").is_some();
        match (m.get("k"), m.get("v")) {
            (Some(k), Some(v)) => match k.as_str() {
                Some("touch") => session_send_touch_event(session_id, v, alt, ctrl, shift, command),
                _ => {}
            },
            _ => {}
        }
    }
}

#[inline]
pub fn session_on_waiting_for_image_dialog_show(session_id: SessionID) {
    for s in sessions::get_sessions() {
        if let Some(h) = s.session_handlers.write().unwrap().get_mut(&session_id) {
            h.on_waiting_for_image_dialog_show();
        }
    }
}

/// Doc 38 B: takes the answer to a screenshot that the AI tools asked for; false if it is
/// another one. One with our mark that we did not ask for is dropped (doc 46 MCP-02).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn qrd_agent_screenshot(peer: &str, sid: &str, png: &bytes::Bytes) -> bool {
    if !crate::qrd_mcp::is_screenshot_sid(sid) {
        return false;
    }
    if let Some(s) = sessions::get_session_by_peer_id(peer.to_owned(), ConnType::DEFAULT_CONN) {
        s.ui_handler.qrd_tap.take_png(sid, png.clone());
    }
    true
}

#[inline]
pub fn get_cur_session() -> Option<FlutterSession> {
    sessions::get_session_by_session_id(&*CUR_SESSION_ID.read().unwrap())
}

#[inline]
pub fn try_sync_peer_option(
    session: &FlutterSession,
    cur_id: &SessionID,
    key: &str,
    _value: Option<serde_json::Value>,
) {
    let mut event = Vec::new();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if key == "view-only" {
        event = vec![
            ("k", json!(key.to_string())),
            ("v", json!(session.lc.read().unwrap().qrd_view_only())),
        ];
    }
    if ["keyboard_mode", "input_source"].contains(&key) {
        event = vec![("k", json!(key.to_string())), ("v", json!(""))];
    }
    if !event.is_empty() {
        session.push_event("sync_peer_option", &event, &[cur_id]);
    }
}

pub(super) fn session_update_virtual_display(session: &FlutterSession, index: i32, on: bool) {
    let virtual_display_key = "virtual-display";
    let displays = session.get_option(virtual_display_key.to_owned());
    if !on {
        if index == -1 {
            if !displays.is_empty() {
                session.set_option(virtual_display_key.to_owned(), "".to_owned());
            }
        } else {
            let mut vdisplays = displays.split(',').collect::<Vec<_>>();
            let len = vdisplays.len();
            if index == 0 {
                // 0 means we can't toggle the virtual display by index.
                vdisplays.remove(vdisplays.len() - 1);
            } else {
                if let Some(i) = vdisplays.iter().position(|&x| x == index.to_string()) {
                    vdisplays.remove(i);
                }
            }
            if vdisplays.len() != len {
                session.set_option(
                    virtual_display_key.to_owned(),
                    vdisplays.join(",").to_owned(),
                );
            }
        }
    } else {
        let mut vdisplays = displays
            .split(',')
            .map(|x| x.to_string())
            .collect::<Vec<_>>();
        let len = vdisplays.len();
        if index == 0 {
            vdisplays.push(index.to_string());
        } else {
            if !vdisplays.iter().any(|x| *x == index.to_string()) {
                vdisplays.push(index.to_string());
            }
        }
        if vdisplays.len() != len {
            session.set_option(
                virtual_display_key.to_owned(),
                vdisplays.join(",").to_owned(),
            );
        }
    }
}

// sessions mod is used to avoid the big lock of sessions' map.
pub mod sessions {

    use super::*;
    use crate::qrd_pause::{Capture, Facts, Why, Window};
    use hbb_common::config::LocalConfig;
    use std::time::{Duration, Instant};

    pub(super) type PeerKey = (String, ConnType);

    lazy_static::lazy_static! {
        // peer -> peer session, peer session -> ui sessions
        static ref SESSIONS: RwLock<HashMap<PeerKey, FlutterSession>> = Default::default();
    }

    #[inline]
    pub fn get_session_count(peer_id: String, conn_type: ConnType) -> usize {
        SESSIONS
            .read()
            .unwrap()
            .get(&(peer_id, conn_type))
            .map(|s| s.ui_handler.session_handlers.read().unwrap().len())
            .unwrap_or(0)
    }

    #[inline]
    pub fn get_peer_id_by_session_id(id: &SessionID, conn_type: ConnType) -> Option<String> {
        SESSIONS
            .read()
            .unwrap()
            .iter()
            .find_map(|((peer_id, t), s)| {
                if *t == conn_type
                    && s.ui_handler
                        .session_handlers
                        .read()
                        .unwrap()
                        .contains_key(id)
                {
                    Some(peer_id.clone())
                } else {
                    None
                }
            })
    }

    #[inline]
    pub fn get_session_by_session_id(id: &SessionID) -> Option<FlutterSession> {
        SESSIONS
            .read()
            .unwrap()
            .values()
            .find(|s| {
                s.ui_handler
                    .session_handlers
                    .read()
                    .unwrap()
                    .contains_key(id)
            })
            .cloned()
    }

    #[inline]
    pub fn get_session_by_peer_id(peer_id: String, conn_type: ConnType) -> Option<FlutterSession> {
        SESSIONS.read().unwrap().get(&(peer_id, conn_type)).cloned()
    }

    #[inline]
    pub fn remove_session_by_session_id(id: &SessionID) -> Option<FlutterSession> {
        let mut remove_peer_key = None;
        for (peer_key, s) in SESSIONS.write().unwrap().iter_mut() {
            let last = {
                let mut write_lock = s.ui_handler.session_handlers.write().unwrap();
                if write_lock.remove(id).is_none() {
                    continue;
                }
                write_lock.is_empty()
            };
            if last {
                remove_peer_key = Some(peer_key.clone());
            } else {
                s.qrd_view_closed(id);
                qrd_update_capture(s, Why::Removed);
            }
            break;
        }
        let s = SESSIONS.write().unwrap().remove(&remove_peer_key?);
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        update_session_count_to_server();
        s
    }

    /// Close every client session, returning how many peer sessions were closed.
    ///
    /// Used when the UI is gone but the process keeps running, e.g. the Android
    /// task is swiped away from recents while a foreground service keeps the
    /// process alive. The orphaned `io_loop` would otherwise keep answering
    /// `TestDelay`, so the peer never hits its inactivity timeout and the
    /// session stays established with no way to close it.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn close_all_sessions() -> usize {
        // Release held keys before draining: the release path sends through
        // `get_cur_session()`, which resolves against SESSIONS, so draining
        // first would take TO_RELEASE and then silently drop every key-up,
        // leaving the key stuck on the controlled side. A no-op when nothing
        // is held.
        crate::keyboard::release_remote_keys("map");
        // Drain so the map lock is released before closing each session.
        let sessions: Vec<FlutterSession> = SESSIONS
            .write()
            .unwrap()
            .drain()
            .map(|(_, session)| session)
            .collect();
        for session in sessions.iter() {
            let session_ids: Vec<SessionID> = session
                .ui_handler
                .session_handlers
                .read()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            for session_id in session_ids {
                session.close_event_stream(session_id);
            }
            session.close();
        }
        sessions.len()
    }

    /// Check if removing a session by session_id would result in removing the entire peer.
    ///
    /// Returns:
    /// - `true`: The session exists and removing it would leave the peer with no other sessions,
    ///           so the entire peer would be removed (equivalent to `remove_session_by_session_id` returning `Some`)
    /// - `false`: The session doesn't exist, or it exists but the peer has other sessions,
    ///            so the peer would not be removed (equivalent to `remove_session_by_session_id` returning `None`)
    #[inline]
    pub fn would_remove_peer_by_session_id(id: &SessionID) -> bool {
        for (_peer_key, s) in SESSIONS.read().unwrap().iter() {
            let read_lock = s.ui_handler.session_handlers.read().unwrap();
            if read_lock.contains_key(id) {
                // Found the session, check if it's the only one for this peer
                return read_lock.len() == 1;
            }
        }
        // Session not found
        false
    }

    /// The only place that tells the host which displays to send (doc 70 §5): all windows of the
    /// connection count, and the entries that change what one of them shows end here. Returns the
    /// displays that are asked for.
    ///
    /// Must not be called with `session_handlers` locked for writing.
    ///
    /// 只有这里告诉被控端该传哪些显示器（文档 70 §5）：同一连接的所有窗口一起算，凡是改变窗口所看
    /// 显示器的入口最后都到这里。返回需要的显示器。调用时不能持有 `session_handlers` 的写锁。
    pub fn qrd_update_capture(session: &FlutterSession, why: Why) -> Vec<i32> {
        let (round, connected) = {
            let r = session.connection_round_state.lock().unwrap();
            (r.round(), r.is_connected())
        };
        let facts = {
            let lc = session.lc.read().unwrap();
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let agent = lc.qrd_agent.is_on() || lc.qrd_agent.asking();
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let agent = false;
            Facts {
                round,
                live: connected && lc.peer_info.is_some(),
                wanted: lc.conn_type == ConnType::DEFAULT_CONN
                    && LocalConfig::get_option(crate::qrd_pause::OPTION) != "N",
                recording: lc.record_state,
                agent,
                ..Default::default()
            }
        };
        let (state, windows, todo) =
            session
                .ui_handler
                .qrd_pause
                .step(why, || qrd_windows(session), facts);
        match todo.capture {
            Some(Capture::Set(d)) => {
                log::debug!("capture displays: {:?}", d);
                session.capture_displays(vec![], vec![], d)
            }
            Some(Capture::Add(d)) => session.capture_displays(d, vec![], vec![]),
            None => {}
        }
        for d in todo.refresh {
            session.refresh_video(d);
        }
        let needed = state.needed(&windows);
        drop(state);
        for (id, state) in todo.tell {
            session
                .ui_handler
                .push_event_to("qrd_picture", &[("state", state)], &[&id]);
        }
        needed
    }

    fn qrd_windows(session: &FlutterSession) -> Vec<Window> {
        session
            .ui_handler
            .session_handlers
            .read()
            .unwrap()
            .iter()
            .map(|(id, h)| Window {
                id: *id,
                hidden_since: h.hidden_since,
                displays: h.displays.clone(),
            })
            .collect()
    }

    /// The window of `session_id` came into view, or nobody can see it any more.
    ///
    /// 该会话窗口变为看得见，或没人看得见了。
    pub fn qrd_set_visible(session_id: &SessionID, visible: bool) {
        let Some(s) = get_session_by_session_id(session_id) else {
            return;
        };
        {
            let mut handlers = s.ui_handler.session_handlers.write().unwrap();
            let Some(h) = handlers.get_mut(session_id) else {
                return;
            };
            if visible {
                h.hidden_since = None;
            } else if h.hidden_since.is_none() {
                h.hidden_since = Some(Instant::now());
            }
        }
        qrd_update_capture(&s, Why::Look);
        qrd_keep_looking();
    }

    /// Recording and AI assistants need the picture before their own state says so.
    ///
    /// 开始录像或 AI 助手开始操作之前先恢复画面，此时它们自己的状态还没更新。
    pub fn qrd_wake_picture(session: &FlutterSession) {
        qrd_update_capture(session, Why::Wake);
        qrd_keep_looking();
    }

    lazy_static::lazy_static! {
        static ref LOOKING: std::sync::Mutex<bool> = Default::default();
    }

    /// Looks twice a second for as long as a window is hidden or waits for its picture.
    fn qrd_keep_looking() {
        let mut looking = LOOKING.lock().unwrap();
        if *looking {
            return;
        }
        *looking = true;
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_millis(500));
            let sessions = get_sessions();
            for s in &sessions {
                qrd_update_capture(s, Why::Look);
            }
            // Under the lock: who hides a window after this finds that nobody looks any more.
            let mut looking = LOOKING.lock().unwrap();
            if !get_sessions()
                .iter()
                .any(|s| s.ui_handler.qrd_pause.busy(|| qrd_windows(s)))
            {
                *looking = false;
                return;
            }
        });
    }

    pub fn session_switch_display(_is_desktop: bool, session_id: SessionID, value: Vec<i32>) {
        let Some(s) = get_session_by_session_id(&session_id) else {
            return;
        };
        if let Some(h) = s
            .ui_handler
            .session_handlers
            .write()
            .unwrap()
            .get_mut(&session_id)
        {
            h.displays = value.iter().map(|x| *x as usize).collect::<_>();
        }
        if value.len() == 1 {
            // Switch display.
            // This operation will also cause the peer to send a switch display message.
            // The switch display message will contain `SupportedResolutions`, which is useful when changing resolutions.
            s.switch_display(value[0]);
            // Reset the valid flag of the display.
            s.next_rgba(value[0] as usize);
        }
        let shown = value.iter().map(|x| *x as usize).collect();
        let needed = qrd_update_capture(&s, Why::Switched(shown));
        // When switching display, we also need to send "Refresh display" message.
        // On the controlled side:
        // 1. If this display is not currently captured -> Refresh -> Message "Refresh display" is not required.
        // One more key frame (first frame) will be sent because the refresh message.
        // 2. If this display is currently captured -> Not refresh -> Message "Refresh display" is required.
        // Without the message, the control side cannot see the latest display image.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let is_support_multi_ui_session = crate::common::is_support_multi_ui_session(
                &s.ui_handler.peer_info.read().unwrap().version,
            );
            if is_support_multi_ui_session {
                for display in value.iter().filter(|d| needed.contains(d)) {
                    s.refresh_video(*display);
                }
            }
        }
    }

    /// Windows of the same device and type share a connection. A session of dropped files (doc
    /// 89e §2.2) shares with nobody: it has the panel of one window. No device id has a newline.
    pub(super) fn qrd_key(id: String, conn_type: ConnType, drop: Option<&SessionID>) -> PeerKey {
        match drop {
            Some(session_id) => (format!("{id}\n{session_id}"), conn_type),
            None => (id, conn_type),
        }
    }

    #[inline]
    pub fn insert_session(session_id: SessionID, conn_type: ConnType, session: FlutterSession) {
        let drop = session.lc.read().unwrap().qrd_is_drop();
        let key = qrd_key(session.get_id(), conn_type, drop.then_some(&session_id));
        SESSIONS
            .write()
            .unwrap()
            .entry(key)
            .or_insert(session)
            .ui_handler
            .session_handlers
            .write()
            .unwrap()
            .insert(session_id, Default::default());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        update_session_count_to_server();
    }

    #[inline]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn update_session_count_to_server() {
        crate::ipc::update_controlling_session_count(SESSIONS.read().unwrap().len()).ok();
    }

    #[inline]
    pub fn insert_peer_session_id(
        peer_id: String,
        conn_type: ConnType,
        session_id: SessionID,
        displays: Vec<i32>,
    ) -> bool {
        if let Some(s) = SESSIONS.read().unwrap().get(&(peer_id, conn_type)) {
            let mut h = SessionHandler::default();
            h.displays = displays.iter().map(|x| *x as usize).collect::<_>();
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let is_support_multi_ui_session = crate::common::is_support_multi_ui_session(
                &s.ui_handler.peer_info.read().unwrap().version,
            );
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let is_support_multi_ui_session = false;
            h.renderer.is_support_multi_ui_session = is_support_multi_ui_session;
            let _ = s
                .ui_handler
                .session_handlers
                .write()
                .unwrap()
                .insert(session_id, h);
            // If the session is a single display session, it may be a software rgba rendered display.
            // If this is the second time the display is opened, the old valid flag may be true.
            if displays.len() == 1 {
                s.ui_handler.next_rgba(displays[0] as usize);
            }
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn get_sessions() -> Vec<FlutterSession> {
        SESSIONS.read().unwrap().values().cloned().collect()
    }

    #[inline]
    #[cfg(not(target_os = "ios"))]
    pub fn has_sessions_running(conn_type: ConnType) -> bool {
        SESSIONS.read().unwrap().iter().any(|((_, r#type), s)| {
            *r#type == conn_type && s.session_handlers.read().unwrap().len() != 0
        })
    }

    /// The remote control sessions that are logged in, each with its number: another one after it
    /// connected anew, its window was closed and opened again, or its clipboard was switched off or
    /// on. What was copied while it was off is not for it, whenever it is read. Connected is not
    /// enough: the password may not even have been typed yet.
    ///
    /// 已登录的远程控制会话，各带一个编号：重新连接、窗口关掉再开、剪贴板关掉或打开，都会换一个。关着时复制的内容
    /// 与它无关，不管什么时候读到。只连上不算：密码可能还没有输入。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn clipboard_takers() -> Vec<(u64, FlutterSession)> {
        // Before the sessions are looked at: of two looks the later one has the last word.
        let mut takers = CLIPBOARD_TAKERS.lock().unwrap();
        let now: Vec<_> = get_sessions()
            .into_iter()
            .filter(|s| s.is_default() && s.lc.read().unwrap().peer_info.is_some())
            .filter_map(|s| {
                let round = {
                    let state = s.connection_round_state.lock().unwrap();
                    state.is_connected().then(|| state.round())
                };
                let is_on = s.is_text_clipboard_required();
                round.map(|round| (s, (round, is_on)))
            })
            .collect();
        let numbers = takers.look(
            now.iter()
                .map(|(s, state)| (s.connection_round_state.clone(), *state)),
        );
        numbers
            .into_iter()
            .zip(now)
            .map(|(number, (s, _))| (number, s))
            .collect()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    static CLIPBOARD_TAKERS: std::sync::Mutex<
        crate::qrd_clip_read::Takers<
            std::sync::Mutex<crate::ui_session_interface::ConnectionRoundState>,
            (u32, bool),
        >,
    > = std::sync::Mutex::new(crate::qrd_clip_read::Takers::new());

    /// Doc 89f B6-3: sessions this device has open to others that count as in use (connected, or
    /// lost less than two minutes ago). A session left behind by a page that never closed it does
    /// not hold back an update for ever.
    /// 文档 89f B6-3：本机向别人开着的、算在用的会话数（已连接，或断开不到 2 分钟）。页面没关掉而
    /// 留下的会话不会一直推迟更新。
    pub fn qrd_sessions_in_use() -> usize {
        let now = std::time::Instant::now();
        SESSIONS
            .read()
            .unwrap()
            .values()
            .filter(|s| s.connection_round_state.lock().unwrap().qrd_in_use(now))
            .count()
    }

    #[inline]
    #[cfg(not(target_os = "ios"))]
    pub fn has_connected_sessions_running(conn_type: ConnType) -> bool {
        SESSIONS.read().unwrap().iter().any(|((_, r#type), s)| {
            *r#type == conn_type
                && s.session_handlers.read().unwrap().len() != 0
                && s.connection_round_state.lock().unwrap().is_connected()
        })
    }
}

pub(super) mod async_tasks {
    use hbb_common::{bail, tokio, ResultType};
    use std::{
        collections::HashMap,
        sync::{
            mpsc::{sync_channel, SyncSender},
            Arc, Mutex,
        },
    };

    type TxQueryOnlines = SyncSender<Vec<String>>;
    lazy_static::lazy_static! {
        static ref TX_QUERY_ONLINES: Arc<Mutex<Option<TxQueryOnlines>>> = Default::default();
    }

    #[inline]
    pub fn start_flutter_async_runner() {
        std::thread::spawn(start_flutter_async_runner_);
    }

    #[allow(dead_code)]
    pub fn stop_flutter_async_runner() {
        let _ = TX_QUERY_ONLINES.lock().unwrap().take();
    }

    #[tokio::main(flavor = "current_thread")]
    async fn start_flutter_async_runner_() {
        // Only one task is allowed to run at the same time.
        let (tx_onlines, rx_onlines) = sync_channel::<Vec<String>>(1);
        TX_QUERY_ONLINES.lock().unwrap().replace(tx_onlines);

        loop {
            match rx_onlines.recv() {
                Ok(ids) => {
                    crate::client::peer_online::query_online_states(ids, handle_query_onlines).await
                }
                _ => {
                    // unreachable!
                    break;
                }
            }
        }
    }

    pub fn query_onlines(ids: Vec<String>) -> ResultType<()> {
        if let Some(tx) = TX_QUERY_ONLINES.lock().unwrap().as_ref() {
            // Ignore if the channel is full.
            let _ = tx.try_send(ids)?;
        } else {
            bail!("No tx_query_onlines");
        }
        Ok(())
    }

    fn handle_query_onlines(onlines: Vec<String>, offlines: Vec<String>, failed: bool) {
        let data = online_event(onlines, offlines, failed);
        let _res = super::push_global_event(
            super::APP_TYPE_MAIN,
            serde_json::ser::to_string(&data).unwrap_or("".to_owned()),
        );
    }

    pub(super) fn online_event(
        onlines: Vec<String>,
        offlines: Vec<String>,
        failed: bool,
    ) -> HashMap<&'static str, String> {
        HashMap::from([
            // The server said nothing; `offlines` is only a guess then.
            ("name", "callback_query_onlines".to_owned()),
            ("onlines", onlines.join(",")),
            ("offlines", offlines.join(",")),
            ("failed", if failed { "Y" } else { "" }.to_owned()),
        ])
    }
}

#[cfg(test)]
mod qrd_window_tests {
    use super::*;

    fn login(displays: &[&[usize]], current_display: i32) -> Vec<Vec<usize>> {
        let h = FlutterHandler::default();
        for d in displays {
            h.session_handlers.write().unwrap().insert(
                SessionID::new_v4(),
                SessionHandler {
                    displays: d.to_vec(),
                    ..Default::default()
                },
            );
        }
        h.set_peer_info(&PeerInfo {
            current_display,
            ..Default::default()
        });
        let handlers = h.session_handlers.read().unwrap();
        let mut out: Vec<_> = handlers.values().map(|h| h.displays.clone()).collect();
        out.sort();
        out
    }

    /// Doc 89e T8: dropping files neither joins a file transfer window nor another drop.
    #[test]
    fn qrd_dropped_files_have_a_connection_of_their_own() {
        use sessions::qrd_key;
        let (id, files) = ("111111111".to_owned(), ConnType::FILE_TRANSFER);
        let window = qrd_key(id.clone(), files, None);
        assert_eq!(window, (id.clone(), files));
        let (a, b) = (SessionID::new_v4(), SessionID::new_v4());
        let drop = |s| qrd_key(id.clone(), files, Some(s));
        assert_ne!(drop(&a), window);
        assert_ne!(drop(&a), drop(&b));
        assert_eq!(drop(&a), drop(&a));
    }

    /// Review S11: the sessions themselves, not only their key; and cancelling reaches the list that
    /// is restored after a lost connection.
    #[test]
    fn qrd_dropped_files_share_no_session_and_stay_cancelled() {
        let id = "qrd-test-drop";
        let add = |drop: bool| {
            let (session, sid) = (FlutterSession::default(), SessionID::new_v4());
            {
                let mut lc = session.lc.write().unwrap();
                lc.initialize(
                    id.to_owned(),
                    ConnType::FILE_TRANSFER,
                    None,
                    false,
                    None,
                    None,
                    None,
                );
                if drop {
                    lc.qrd_set_drop();
                }
            }
            sessions::insert_session(sid, ConnType::FILE_TRANSFER, session);
            sid
        };
        let all = [add(false), add(true), add(true)];
        let of = |sid: &SessionID| sessions::get_session_by_session_id(sid).unwrap();
        for sid in &all {
            assert_eq!(of(sid).session_handlers.read().unwrap().len(), 1);
        }
        let dropped = of(&all[1]);
        let jobs = hbb_common::config::TransferSerde {
            read_jobs: vec![r#"{"id":7,"file_num":0}"#.to_owned()],
            ..Default::default()
        };
        dropped.lc.write().unwrap().qrd_save_transfers(jobs);
        assert_eq!(
            dropped.lc.read().unwrap().qrd_transfers().read_jobs.len(),
            1
        );
        crate::flutter_ffi::session_cancel_job(all[1], 7);
        assert!(dropped
            .lc
            .read()
            .unwrap()
            .qrd_transfers()
            .read_jobs
            .is_empty());
        for sid in &all {
            sessions::remove_session_by_session_id(sid);
        }
    }

    #[test]
    fn qrd_login_leaves_no_window_without_displays() {
        // `on_rgba_soft_render` and the list for the host both go by them.
        assert_eq!(login(&[&[]], 0), [[0]]);
        assert_eq!(login(&[&[1]], 0), [[0]]);
        assert_eq!(login(&[&[0, 1]], 2), [[2]]);
        assert_eq!(login(&[&[0]], -1), [[0]]);
        // Several windows ask for their own again.
        assert_eq!(login(&[&[0], &[1]], 0), [[0], [1]]);
    }

    #[test]
    fn qrd_online_event_says_when_nobody_was_asked() {
        let e = async_tasks::online_event(vec!["1".into()], vec!["2".into(), "3".into()], false);
        assert_eq!((&*e["onlines"], &*e["offlines"]), ("1", "2,3"));
        assert_eq!(e["failed"], "");
        assert_eq!(
            async_tasks::online_event(vec![], vec![], true)["failed"],
            "Y"
        );
    }
}

#[cfg(test)]
mod qrd_downscale_tests {
    use super::is_downscaled_frame;

    #[test]
    fn qrd_downscaled_frame_check() {
        // Downscaled capture sizes: even-rounded halves and other scales of common displays.
        assert!(is_downscaled_frame((3840, 2160), (1920, 1080)));
        assert!(is_downscaled_frame((3840, 2160), (2688, 1512)));
        assert!(is_downscaled_frame((3024, 1964), (1512, 982)));
        assert!(is_downscaled_frame((2560, 1440), (1792, 1008)));
        // QRDesk 1.0 b12: the 6144x3456 virtual display at 0.55, as an older
        // host rounds it (each side to even); was rejected, picture froze.
        assert!(is_downscaled_frame((6144, 3456), (3380, 1900)));
        // Every 1/20 step a host may pick, both rounding styles.
        for (dw, dh) in [
            (6144, 3456),
            (5120, 2880),
            (3840, 2160),
            (3024, 1964),
            (2560, 1600),
        ] {
            for i in 5..20 {
                let s = i as f64 / 20.0;
                let even = |v: f64| ((v / 2.0).round() as usize) * 2;
                let w = even(dw as f64 * s);
                assert!(
                    is_downscaled_frame((dw, dh), (w, even(dh as f64 * s))),
                    "{dw}x{dh} at {s}"
                );
                assert!(
                    is_downscaled_frame((dw, dh), (w, even(w as f64 * dh as f64 / dw as f64))),
                    "{dw}x{dh} at {s}"
                );
            }
        }
        // Same size, larger, empty, or another shape is not a downscale.
        assert!(!is_downscaled_frame((1920, 1080), (1920, 1080)));
        assert!(!is_downscaled_frame((1920, 1080), (3840, 2160)));
        assert!(!is_downscaled_frame((1920, 1080), (0, 0)));
        assert!(!is_downscaled_frame((3840, 2160), (1920, 1200)));
        assert!(!is_downscaled_frame((3840, 2160), (1080, 1920)));
    }
}
