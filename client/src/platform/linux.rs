use super::{
    gtk_sudo,
    qrd_linux_pace::{restart_due, Env, Kind, Proof, Restart, Watch, LOGIND},
    qrd_relock::{Owed, Relock, Screen},
    CursorData, ResultType,
};
use desktop::Desktop;
pub use hbb_common::platform::linux::*;
use hbb_common::{
    allow_err,
    anyhow::anyhow,
    bail,
    config::{keys::OPTION_ALLOW_LINUX_HEADLESS, Config},
    libc::{c_char, c_int, c_long, c_uint, c_ulong, c_void},
    log,
    message_proto::{DisplayInfo, Resolution},
    qrd_linux_procs,
    regex::{Captures, Regex},
    users::{get_user_by_name, os::unix::UserExt},
};
use libxdo_sys::{self, xdo_t, Window};
use std::{
    cell::RefCell,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::{Child, Command},
    string::String,
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
    time::{Duration, Instant},
};
use terminfo::{capability as cap, Database};
use wallpaper;

pub const PA_SAMPLE_RATE: u32 = 48000;
static mut UNMODIFIED: bool = true;

#[derive(Clone, Debug)]
struct ActiveUserLookupCache {
    uid: String,
    username: String,
    proof: Proof,
}

impl ActiveUserLookupCache {
    /// `None` too while the user is only assumed to be still there: what goes by this, as the local
    /// channels do, then asks by itself.
    ///
    /// 只是假定用户还在时，也返回 `None`：据此放行的地方（例如本机通道）这时会自己去问。
    fn of(desktop: &Desktop, watch: &Watch) -> Option<Self> {
        if desktop.uid.is_empty() || desktop.username.is_empty() {
            return None;
        }
        Some(Self {
            uid: desktop.uid.clone(),
            username: desktop.username.clone(),
            proof: watch.proof(&desktop.sid)?,
        })
    }

    fn id_name(&self) -> Option<(String, String)> {
        let holds = self.proof.holds(Instant::now());
        holds.then(|| (self.uid.clone(), self.username.clone()))
    }
}

const INVALID_TERM_VALUES: [&str; 3] = ["", "unknown", "dumb"];
const SHELL_PROCESSES: [&str; 4] = ["bash", "zsh", "fish", "sh"];

// Terminal type constants
const TERM_XTERM_256COLOR: &str = "xterm-256color";
const TERM_SCREEN_256COLOR: &str = "screen-256color";
const TERM_XTERM: &str = "xterm";

lazy_static::lazy_static! {
    pub static ref IS_X11: bool = hbb_common::platform::linux::is_x11_or_headless();
    // Cache for TERM value - once TERM_XTERM_256COLOR is found, reuse it directly
    static ref CACHED_TERM: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    static ref DATABASE_XTERM_256COLOR: Option<Database> = {
        match Database::from_name(TERM_XTERM_256COLOR) {
            Ok(database) => Some(database),
            Err(err) => {
                log::error!("Failed to initialize {} database: {}", TERM_XTERM_256COLOR, err);
                None
            }
        }
    };
    static ref ACTIVE_USER_LOOKUP_CACHE: std::sync::Mutex<Option<ActiveUserLookupCache>> =
        std::sync::Mutex::new(None);
    // https://github.com/rustdesk/rustdesk/issues/13705
    // Check if `sudo -E` actually preserves environment.
    //
    // This flag is only used by `run_as_user()` (root service -> user session). If the current process is not
    // running as `root`, this check is meaningless (and `sudo -n` may fail), so we return `false` directly.
    //
    // On Ubuntu 25.10, `sudo -E` may still succeed but effectively ignores `-E`. Some versions print a warning
    // to stderr (wording may vary by locale), so we verify behavior instead:
    // - Inject a sentinel environment variable into the `sudo` process
    // - Run `sudo -n -E env` and check whether the sentinel is present in stdout
    static ref SUDO_E_PRESERVES_ENV: bool = {
        if !is_root() {
            log::warn!("Not running as root, SUDO_E_PRESERVES_ENV check skipped");
            false
        } else {
            let key = format!("__RUSTDESK_SUDO_E_TEST_{}", std::process::id());
            let val = "1";
            let expected = format!("{key}={val}");
            Command::new("sudo")
                // -n for non-interactive to avoid password prompt
                .env(&key, val)
                .args(["-n", "-E", "env"])
                .output()
                .map(|o| {
                    o.status.success()
                        && String::from_utf8_lossy(&o.stdout).contains(expected.as_str())
                })
                .unwrap_or(false)
        }
    };
}

#[inline]
fn update_active_user_lookup_cache(desktop: &Desktop, watch: &Watch) {
    if let Ok(mut cache) = ACTIVE_USER_LOOKUP_CACHE.lock() {
        *cache = ActiveUserLookupCache::of(desktop, watch);
    }
}

#[inline]
fn get_active_user_id_name_from_cache() -> Option<(String, String)> {
    let cache = ACTIVE_USER_LOOKUP_CACHE.lock().ok()?;
    cache.as_ref()?.id_name()
}

thread_local! {
    // XDO context - created via libxdo-sys (which uses dynamic loading stub).
    // If libxdo is not available, xdo will be null and xdo-based functions become no-ops.
    static XDO: RefCell<*mut xdo_t> = RefCell::new({
        let xdo = unsafe { libxdo_sys::xdo_new(std::ptr::null()) };
        if xdo.is_null() {
            log::warn!("Failed to create xdo context, xdo functions will be disabled");
        } else {
            log::info!("xdo context created successfully");
        }
        xdo
    });
    static DISPLAY: RefCell<*mut c_void> = RefCell::new(unsafe { XOpenDisplay(std::ptr::null())});
}

// X11 error event structure for the custom error handler.
// See: https://www.x.org/releases/current/doc/libX11/libX11/libX11.html#Using-the-Default-Error-Handlers
#[repr(C)]
struct XErrorEvent {
    type_: c_int,
    display: *mut c_void, // Display*
    resourceid: c_ulong,  // XID
    serial: c_ulong,
    error_code: u8,
    request_code: u8,
    minor_code: u8,
}

type XErrorHandler = unsafe extern "C" fn(*mut c_void, *mut XErrorEvent) -> c_int;

const X11_BAD_WINDOW: u8 = 3;
const XDO_SUCCESS: c_int = 0;
const XDO_ERROR: c_int = 1;

/// Atomic flag set by the custom X error handler when a BadWindow error occurs.
static X_BAD_WINDOW_DETECTED: AtomicBool = AtomicBool::new(false);
static X_UNEXPECTED_ERROR_DETECTED: AtomicBool = AtomicBool::new(false);

/// Custom X error handler that catches BadWindow errors (error_code == 3) instead of
/// letting the default handler terminate the process.
/// See issue: https://github.com/rustdesk/rustdesk/issues/9003
unsafe extern "C" fn handle_x_error(_display: *mut c_void, event: *mut XErrorEvent) -> c_int {
    if !event.is_null() && (*event).error_code == X11_BAD_WINDOW {
        X_BAD_WINDOW_DETECTED.store(true, Ordering::SeqCst);
        log::debug!("Caught X11 BadWindow error (suppressed), window was likely destroyed");
        return 0;
    }
    X_UNEXPECTED_ERROR_DETECTED.store(true, Ordering::SeqCst);
    if !event.is_null() {
        log::warn!(
            "X11 error: error_code={}, request_code={}, minor_code={}",
            (*event).error_code,
            (*event).request_code,
            (*event).minor_code,
        );
    }
    0
}

#[link(name = "X11")]
extern "C" {
    fn XOpenDisplay(display_name: *const c_char) -> *mut c_void;
    // fn XCloseDisplay(d: *mut c_void) -> c_int;
    fn XSetErrorHandler(handler: Option<XErrorHandler>) -> Option<XErrorHandler>;
}

#[link(name = "Xfixes")]
extern "C" {
    // fn XFixesQueryExtension(dpy: *mut c_void, event: *mut c_int, error: *mut c_int) -> c_int;
    fn XFixesGetCursorImage(dpy: *mut c_void) -> *const xcb_xfixes_get_cursor_image;
    fn XFree(data: *mut c_void);
}

// /usr/include/X11/extensions/Xfixes.h
#[repr(C)]
pub struct xcb_xfixes_get_cursor_image {
    pub x: i16,
    pub y: i16,
    pub width: u16,
    pub height: u16,
    pub xhot: u16,
    pub yhot: u16,
    pub cursor_serial: c_long,
    pub pixels: *const c_long,
}

#[inline]
pub fn is_headless_allowed() -> bool {
    Config::get_option(OPTION_ALLOW_LINUX_HEADLESS) == "Y"
}

#[inline]
pub fn is_login_screen_wayland() -> bool {
    let values = get_values_of_seat0_with_gdm_wayland(&[0, 2]);
    is_gdm_user(&values[1])
        && get_display_server_of_session(&values[0]) == DISPLAY_SERVER_WAYLAND
        // QRDesk (doc 36 A.13): with seat0 at the greeter, a logged-in user's seatless session
        // (GNOME Remote Login) is what `Desktop::refresh` serves, so this is not a login screen.
        && get_values_of_seatless_user_session(&[0])[0].is_empty()
}

#[inline]
fn sleep_millis(millis: u64) {
    std::thread::sleep(Duration::from_millis(millis));
}

pub fn get_cursor_pos() -> Option<(i32, i32)> {
    let mut res = None;
    XDO.with(|xdo| {
        if let Ok(xdo) = xdo.try_borrow() {
            if xdo.is_null() {
                return;
            }
            let mut x: c_int = 0;
            let mut y: c_int = 0;
            unsafe {
                libxdo_sys::xdo_get_mouse_location(
                    *xdo as *const _,
                    &mut x as _,
                    &mut y as _,
                    std::ptr::null_mut(),
                );
            }
            res = Some((x, y));
        }
    });
    res
}

pub fn set_cursor_pos(x: i32, y: i32) -> bool {
    let mut res = false;
    XDO.with(|xdo| {
        match xdo.try_borrow() {
            Ok(xdo) => {
                if xdo.is_null() {
                    log::debug!("set_cursor_pos: xdo is null");
                    return;
                }
                unsafe {
                    let ret = libxdo_sys::xdo_move_mouse(*xdo as *const _, x, y, 0);
                    if ret != 0 {
                        log::debug!(
                            "set_cursor_pos: xdo_move_mouse failed with code {} for coordinates ({}, {})",
                            ret, x, y
                        );
                    }
                    res = ret == 0;
                }
            }
            Err(_) => {
                log::debug!("set_cursor_pos: failed to borrow xdo");
            }
        }
    });
    res
}

/// Clip cursor - Linux implementation is a no-op.
///
/// On X11, there's no direct equivalent to Windows ClipCursor. XGrabPointer
/// can confine the pointer but requires a window handle and has side effects.
///
/// On Wayland, pointer constraints require the zwp_pointer_constraints_v1
/// protocol which is compositor-dependent.
///
/// For relative mouse mode on Linux, the Flutter side uses pointer warping
/// (set_cursor_pos) to re-center the cursor after each movement, which achieves
/// a similar effect without requiring cursor clipping.
///
/// Returns true (always succeeds as no-op).
pub fn clip_cursor(_rect: Option<(i32, i32, i32, i32)>) -> bool {
    // Log only once per process to avoid flooding logs when called frequently.
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        log::debug!("clip_cursor called (no-op on Linux, this message is logged only once)");
    }
    true
}

pub fn reset_input_cache() {}

pub fn get_focused_display(displays: Vec<DisplayInfo>) -> Option<usize> {
    let mut res = None;
    XDO.with(|xdo| {
        if let Ok(xdo) = xdo.try_borrow() {
            if xdo.is_null() {
                return;
            }
            let mut x: c_int = 0;
            let mut y: c_int = 0;
            let mut width: c_uint = 0;
            let mut height: c_uint = 0;
            let mut window: Window = 0;

            unsafe {
                if libxdo_sys::xdo_get_active_window(*xdo as *const _, &mut window) != 0 {
                    return;
                }

                // XSetErrorHandler is process-global, not scoped to this Display/thread.
                // This path is currently called by the single window_focus service thread.
                // While installed, this handler can still observe unrelated X11 errors from
                // other threads; unexpected errors make this geometry query fail.
                X_BAD_WINDOW_DETECTED.store(false, Ordering::SeqCst);
                X_UNEXPECTED_ERROR_DETECTED.store(false, Ordering::SeqCst);
                let prev_handler = XSetErrorHandler(Some(handle_x_error));

                let loc_ret = libxdo_sys::xdo_get_window_location(
                    *xdo as *const _,
                    window,
                    &mut x as _,
                    &mut y as _,
                    std::ptr::null_mut(),
                );
                let size_ret = if loc_ret == XDO_SUCCESS {
                    libxdo_sys::xdo_get_window_size(
                        *xdo as *const _,
                        window,
                        &mut width,
                        &mut height,
                    )
                } else {
                    XDO_ERROR
                };

                // Do not call XSync(DISPLAY) here: DISPLAY is a separate
                // XOpenDisplay() connection, while libxdo owns the Display*
                // used by these geometry queries. These libxdo calls are
                // synchronous XGetWindowAttributes-based queries, so the target
                // BadWindow is expected to be delivered before the calls return.
                XSetErrorHandler(prev_handler);
                if X_BAD_WINDOW_DETECTED.load(Ordering::SeqCst)
                    || X_UNEXPECTED_ERROR_DETECTED.load(Ordering::SeqCst)
                    || loc_ret != XDO_SUCCESS
                    || size_ret != XDO_SUCCESS
                {
                    return;
                }

                let center_x = x + (width / 2) as c_int;
                let center_y = y + (height / 2) as c_int;
                res = displays.iter().position(|d| {
                    center_x >= d.x
                        && center_x < d.x + d.width
                        && center_y >= d.y
                        && center_y < d.y + d.height
                });
            }
        }
    });
    res
}

pub fn get_cursor() -> ResultType<Option<u64>> {
    // DRM/KMS capture: the hardware cursor arrives over the `_drm` stream, not from XFixes.
    //
    // The MEMOISED `is_x11()` here, deliberately, unlike the capture-path callers that take the
    // unmemoised `scrap::is_x11()` because this one latches on first use. The tradeoff is the other
    // way round at cursor cadence: the unmemoised form forks `loginctl` per call, and this runs on
    // every cursor poll. A latch that guessed wrong costs a cursor served by the wrong source until
    // the process restarts, not a capture that cannot start -- and by the time a cursor is being
    // polled there is a live session, which is the case the latch reads correctly.
    #[cfg(feature = "drm")]
    if !is_x11() {
        if let Some(id) = crate::server::drm_capturer::drm_cursor_id() {
            // In a mixed DRM + PipeWire session the DRM streams only cover the DRM-backed displays;
            // when the pointer sits on a PipeWire-served display every DRM stream reports the hidden
            // sentinel. Returning that sentinel here would hide the cursor globally, including on the
            // PipeWire display where it is still visible, so only report a hidden DRM cursor when it
            // is authoritative -- a pure-DRM session. A visible DRM cursor is always authoritative;
            // otherwise fall through to the normal cursor path.
            if id != scrap::drm_reader::HIDDEN_CURSOR_ID
                || !crate::server::display_service::has_non_drm_backed_display()
            {
                return Ok(Some(id));
            }
        }
    }
    // QRDesk (doc 36 A.19): XFixes does not see the shapes native Wayland windows set; Mutter
    // sends them. Until the first one is there, or if it cannot be read, XFixes' arrow serves.
    if !is_x11() && scrap::wayland::mutter::is_available() {
        if let Some(id) = scrap::wayland::mutter_cursor::current_id() {
            return Ok(Some(id));
        }
    }
    let mut res = None;
    DISPLAY.with(|conn| {
        if let Ok(d) = conn.try_borrow_mut() {
            if !d.is_null() {
                unsafe {
                    let img = XFixesGetCursorImage(*d);
                    if !img.is_null() {
                        res = Some((*img).cursor_serial as u64);
                        XFree(img as _);
                    }
                }
            }
        }
    });
    Ok(res)
}

pub fn get_cursor_data(hcursor: u64) -> ResultType<CursorData> {
    // DRM/KMS capture: return the latest hardware-cursor snapshot from the `_drm` stream. Its id may
    // have advanced past `hcursor` between get_cursor() and here, so return the latest rather than
    // bailing (which would trigger a MouseCursorService backoff).
    //
    // Memoised `is_x11()` on purpose, for the reason spelled out in `get_cursor()`; the two must
    // agree anyway, since a caller that took the DRM branch there has to take it here.
    #[cfg(feature = "drm")]
    if !is_x11() {
        if let Some(c) = crate::server::drm_capturer::drm_cursor() {
            // See get_cursor(): a hidden DRM sentinel is authoritative only in a pure-DRM session. In
            // a mixed DRM + PipeWire session fall through so the PipeWire display's cursor is served
            // by the normal path instead of being hidden everywhere.
            if c.id != scrap::drm_reader::HIDDEN_CURSOR_ID
                || !crate::server::display_service::has_non_drm_backed_display()
            {
                let mut cd: CursorData = Default::default();
                cd.id = c.id;
                cd.width = c.width;
                cd.height = c.height;
                cd.hotx = c.hotx;
                cd.hoty = c.hoty;
                cd.colors = c.colors.into();
                return Ok(cd);
            }
        }
    }
    if !is_x11() {
        if let Some(s) = scrap::wayland::mutter_cursor::shape(hcursor) {
            return Ok(CursorData {
                id: s.id,
                width: s.width as _,
                height: s.height as _,
                hotx: s.hotx,
                hoty: s.hoty,
                colors: s.rgba.clone().into(),
                ..Default::default()
            });
        }
    }
    let mut res = None;
    DISPLAY.with(|conn| {
        if let Ok(ref mut d) = conn.try_borrow_mut() {
            if !d.is_null() {
                unsafe {
                    let img = XFixesGetCursorImage(**d);
                    if !img.is_null() && hcursor == (*img).cursor_serial as u64 {
                        let mut cd: CursorData = Default::default();
                        cd.hotx = (*img).xhot as _;
                        cd.hoty = (*img).yhot as _;
                        cd.width = (*img).width as _;
                        cd.height = (*img).height as _;
                        // to-do: how about if it is 0
                        cd.id = (*img).cursor_serial as _;
                        let pixels =
                            std::slice::from_raw_parts((*img).pixels, (cd.width * cd.height) as _);
                        // cd.colors.resize(pixels.len() * 4, 0);
                        let mut cd_colors = vec![0_u8; pixels.len() * 4];
                        for y in 0..cd.height {
                            for x in 0..cd.width {
                                let pos = (y * cd.width + x) as usize;
                                let p = pixels[pos];
                                let a = (p >> 24) & 0xff;
                                let r = (p >> 16) & 0xff;
                                let g = (p >> 8) & 0xff;
                                let b = (p >> 0) & 0xff;
                                if a == 0 {
                                    continue;
                                }
                                let pos = pos * 4;
                                cd_colors[pos] = r as _;
                                cd_colors[pos + 1] = g as _;
                                cd_colors[pos + 2] = b as _;
                                cd_colors[pos + 3] = a as _;
                            }
                        }
                        cd.colors = cd_colors.into();
                        res = Some(cd);
                    }
                    if !img.is_null() {
                        XFree(img as _);
                    }
                }
            }
        }
    });
    match res {
        Some(x) => Ok(x),
        _ => bail!("Failed to get cursor image of {}", hcursor),
    }
}

fn start_uinput_service() {
    use crate::server::uinput::service;
    std::thread::spawn(|| {
        service::start_service_control();
    });
    std::thread::spawn(|| {
        service::start_service_keyboard();
    });
    std::thread::spawn(|| {
        service::start_service_mouse();
    });
}

/// Suggests the best terminal type based on the environment.
///
/// The function prioritizes terminal types in the following order:
/// 1. `screen-256color`: Preferred when running inside `tmux` or `screen` sessions,
///    as these multiplexers often support advanced terminal features.
/// 2. `xterm-256color`: Selected if the terminal supports 256 colors, which is
///    suitable for modern terminal applications.
/// 3. `xterm`: Used as a fallback for basic terminal compatibility.
///
/// Terminals like `linux` and `vt100` are excluded because they lack support for
/// modern features required by many applications.
fn suggest_best_term() -> String {
    if is_running_in_tmux() || is_running_in_screen() {
        return TERM_SCREEN_256COLOR.to_string();
    }
    if term_supports_256_colors(TERM_XTERM_256COLOR) {
        return TERM_XTERM_256COLOR.to_string();
    }
    TERM_XTERM.to_string()
}

fn is_running_in_tmux() -> bool {
    std::env::var("TMUX").is_ok()
}

fn is_running_in_screen() -> bool {
    std::env::var("STY").is_ok()
}

fn supports_256_colors(db: &Database) -> bool {
    db.get::<cap::MaxColors>().map_or(false, |n| n.0 >= 256)
}

fn term_supports_256_colors(term: &str) -> bool {
    match term {
        TERM_XTERM_256COLOR => DATABASE_XTERM_256COLOR
            .as_ref()
            .map_or(false, |db| supports_256_colors(db)),
        _ => Database::from_name(term).map_or(false, |db| supports_256_colors(&db)),
    }
}

fn get_cur_term(uid: &str) -> Option<String> {
    // Check cache first - if TERM_XTERM_256COLOR was found before, reuse it
    if let Ok(cache) = CACHED_TERM.lock() {
        if let Some(ref cached) = *cache {
            if cached == TERM_XTERM_256COLOR {
                return Some(cached.clone());
            }
        }
    }

    if uid.is_empty() {
        return None;
    }

    // Check current process environment
    if let Ok(term) = std::env::var("TERM") {
        if term == TERM_XTERM_256COLOR {
            if let Ok(mut cache) = CACHED_TERM.lock() {
                *cache = Some(term.clone());
            }
            return Some(term);
        }
    }

    // Collect all TERM values from shell processes, looking for TERM_XTERM_256COLOR
    let terms = get_all_term_values(uid);

    // Prefer TERM_XTERM_256COLOR
    if terms.iter().any(|t| t == TERM_XTERM_256COLOR) {
        if let Ok(mut cache) = CACHED_TERM.lock() {
            *cache = Some(TERM_XTERM_256COLOR.to_string());
        }
        return Some(TERM_XTERM_256COLOR.to_string());
    }

    // Return first valid TERM if no TERM_XTERM_256COLOR found
    let fallback = terms.into_iter().next();
    if let Some(ref term) = fallback {
        log::debug!(
            "TERM_XTERM_256COLOR not found, using fallback TERM: {}",
            term
        );
    }
    fallback
}

/// Get all TERM values from shell processes (bash, zsh, fish, sh).
/// Returns a Vec of unique, valid TERM values.
fn get_all_term_values(uid: &str) -> Vec<String> {
    let Ok(uid_num) = uid.parse::<u32>() else {
        return Vec::new();
    };

    // Build regex pattern to match shell processes using only argv[0] (the executable path)
    // Pattern: match process name at start or after '/', followed by space or end
    // e.g., "bash", "/bin/bash", "/usr/bin/zsh"
    let shell_pattern = SHELL_PROCESSES
        .iter()
        .map(|p| format!(r"(^|/){p}(\s|$)"))
        .collect::<Vec<_>>()
        .join("|");
    let Ok(re) = Regex::new(&shell_pattern) else {
        return Vec::new();
    };

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };

    let mut terms = Vec::new();

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let proc_path = entry.path();

        // Check if process belongs to the specified uid
        if let Ok(meta) = std::fs::metadata(&proc_path) {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != uid_num {
                continue;
            }
        } else {
            continue;
        }

        // Check cmdline matches process pattern
        // /proc/<pid>/cmdline is a sequence of null-terminated strings; the first
        // one (argv[0]) is the executable path. Match the regex only against that
        // to avoid false positives from arguments (e.g., "python /path/to/bash-script.py").
        let cmdline_path = proc_path.join("cmdline");
        let Ok(cmdline) = std::fs::read(&cmdline_path) else {
            continue;
        };
        let exe_end = cmdline
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(cmdline.len());
        let exe_str = String::from_utf8_lossy(&cmdline[..exe_end]);
        if !re.is_match(&exe_str) {
            continue;
        }

        if !qrd_linux_procs::is_own(Path::new(qrd_linux_procs::PROC), pid_str) {
            continue;
        }

        // Read environ and extract TERM
        let environ_path = proc_path.join("environ");
        let Ok(environ) = std::fs::read(&environ_path) else {
            continue;
        };

        for part in environ.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            if let Some(eq) = part.iter().position(|&b| b == b'=') {
                let key_bytes = &part[..eq];
                if key_bytes == b"TERM" {
                    let val_bytes = &part[eq + 1..];
                    let term = String::from_utf8_lossy(val_bytes).into_owned();
                    if !INVALID_TERM_VALUES.contains(&term.as_str()) && !terms.contains(&term) {
                        // Early return if we found the preferred term
                        if term == TERM_XTERM_256COLOR {
                            return vec![term];
                        }
                        terms.push(term);
                    }
                    break;
                }
            }
        }
    }

    terms
}

#[inline]
fn try_start_server_(desktop: Option<&Desktop>) -> ResultType<Option<Child>> {
    match desktop {
        Some(desktop) => {
            let mut envs = vec![];
            if !desktop.display.is_empty() {
                envs.push(("DISPLAY", desktop.display.clone()));
            }
            if !desktop.xauth.is_empty() {
                envs.push(("XAUTHORITY", desktop.xauth.clone()));
            }
            if !desktop.wl_display.is_empty() {
                envs.push(("WAYLAND_DISPLAY", desktop.wl_display.clone()));
            }
            if !desktop.home.is_empty() {
                envs.push(("HOME", desktop.home.clone()));
            }
            if !desktop.dbus.is_empty() {
                envs.push(("DBUS_SESSION_BUS_ADDRESS", desktop.dbus.clone()));
            }
            // QRDesk (doc 36 A.15): `get_display_server` skips a GDM Wayland greeter on seat0,
            // finds no session, and falls back to XDG_SESSION_TYPE, then "x11": the greeter
            // `--server` would capture through X11 ("connection refused").
            if desktop.is_login_wayland() {
                envs.push(("XDG_SESSION_TYPE", "wayland".to_owned()));
            }
            if let Ok(forced_display_server) = std::env::var("RUSTDESK_FORCED_DISPLAY_SERVER") {
                if !forced_display_server.is_empty() {
                    envs.push(("RUSTDESK_FORCED_DISPLAY_SERVER", forced_display_server));
                }
            }
            envs.push((
                "TERM",
                get_cur_term(&desktop.uid).unwrap_or_else(|| suggest_best_term()),
            ));
            run_as_user(
                vec!["--server"],
                Some((desktop.uid.clone(), desktop.username.clone())),
                envs,
            )
        }
        None => Ok(Some(crate::run_me(vec!["--server"])?)),
    }
}

#[inline]
fn start_server(desktop: Option<&Desktop>, server: &mut Option<Child>) {
    match try_start_server_(desktop) {
        Ok(ps) => {
            if ps.is_some() {
                crate::qrd_host_exits::launched();
            }
            *server = ps;
        }
        Err(err) => {
            log::error!("Failed to start server: {}", err);
        }
    }
}

/// Whether a just-spawned `--server` is still running after a short grace period, taking ownership of
/// the corpse (clearing `server`) when it is not. `start_server` reports only whether the SPAWN
/// succeeded, which is not the same question: a child that execs and exits immediately still leaves
/// `Some(child)` behind.
///
/// A child that exits is detected as soon as it does; a healthy one costs the full grace, once per
/// start. A server that dies LATER than this is a different (transient) failure, and the restart
/// throttle in `should_start_server` already bounds that case.
fn server_survived_grace(server: &mut Option<Child>) -> bool {
    const GRACE: Duration = Duration::from_millis(1000);
    const STEP_MS: u64 = 100;
    let Some(ps) = server.as_mut() else {
        return false; // spawn itself failed
    };
    let deadline = Instant::now() + GRACE;
    while Instant::now() < deadline {
        match ps.try_wait() {
            Ok(Some(status)) => {
                log::warn!("--server exited {status} within {GRACE:?} of starting");
                crate::qrd_host_exits::ended(status.into());
                *server = None;
                return false;
            }
            Ok(None) => sleep_millis(STEP_MS),
            // We cannot tell; treat it as alive rather than tearing down a possibly healthy child.
            Err(err) => {
                log::error!("error waiting on the just-started --server: {err}");
                return true;
            }
        }
    }
    true
}

/// Doc 36 A.17: lets running `--server`s tell their connections the host is restarting, so
/// the controller reconnects at once (to the session served next) instead of waiting out a
/// dead path. Only when one runs; a no-op otherwise.
///
/// 重启前先让各个 `--server` 告诉控制端，控制端可以马上重连，不用等旧连接超时。
fn close_servers_for_restart(server: &Option<Child>) {
    if server.is_some() {
        let n = crate::ipc::qrd_close_servers_for_restart();
        if n > 0 {
            log::info!("asked {n} --server(s) to tell their connections before stopping");
        }
    }
}

/// Doc 74 A6: `--server` is about to be ended on purpose; one that is gone already ended by itself.
///
/// 文档 74 A6：即将有意结束 `--server`；已经不在的那个是自己结束的。
fn note_server_stop(server: &mut Option<Child>) {
    if let Some(ps) = server.as_mut() {
        if matches!(ps.try_wait(), Ok(None)) {
            crate::qrd_host_exits::expect(crate::qrd_host_exits::Kind::Restarted);
        }
    }
}

fn stop_server(server: &mut Option<Child>) {
    note_server_stop(server);
    close_servers_for_restart(server);
    if let Some(mut ps) = server.take() {
        allow_err!(ps.kill());
        sleep_millis(30);
        match ps.try_wait() {
            Ok(Some(status)) => crate::qrd_host_exits::ended(status.into()),
            Ok(None) => {
                if let Ok(status) = ps.wait() {
                    crate::qrd_host_exits::ended(status.into());
                }
            }
            Err(e) => log::error!("error attempting to wait: {e}"),
        }
    }
}

fn set_x11_env(desktop: &Desktop) {
    log::info!("DISPLAY: {}", desktop.display);
    log::info!("XAUTHORITY: {}", desktop.xauth);
    if !desktop.display.is_empty() {
        std::env::set_var("DISPLAY", &desktop.display);
    }
    if !desktop.xauth.is_empty() {
        std::env::set_var("XAUTHORITY", &desktop.xauth);
    }
}

/// Sends `signal` to every process of ours (not of a container, see `qrd_linux_procs`) whose command
/// line fits `pat`.
///
/// 向命令行符合 `pat` 的所有自己的进程（不含容器里的，见 `qrd_linux_procs`）发送 `signal`。
fn signal_own(pat: &str, signal: c_int) {
    let Ok(re) = Regex::new(pat) else {
        return;
    };
    for p in qrd_linux_procs::own(Path::new(qrd_linux_procs::PROC), |p| re.is_match(&p.line())) {
        // SAFETY: `kill` only takes numbers; `pid` is a positive one read from /proc.
        unsafe { hbb_common::libc::kill(p.pid, signal) };
    }
}

#[inline]
fn stop_rustdesk_servers() {
    signal_own(&server_pattern(), hbb_common::libc::SIGKILL);
}

fn server_pattern() -> String {
    format!("{} +--server", crate::get_app_name().to_lowercase())
}

/// The new `--server` starts its own tray.
pub fn stop_trays() {
    let app = crate::get_app_name().to_lowercase();
    signal_own(&format!("{app} --tray"), hbb_common::libc::SIGTERM);
}

#[inline]
fn stop_subprocess() {
    let app = crate::get_app_name().to_lowercase();
    for pat in [
        format!("/etc/{app}/xorg.conf"),
        format!("{app} +--cm-no-ui"),
    ] {
        signal_own(&pat, hbb_common::libc::SIGKILL);
    }
}

fn should_start_server(
    try_x11: bool,
    is_display_changed: bool,
    uid: &mut String,
    desktop: &Desktop,
    watch: &mut Watch,
    cm0: &mut bool,
    last_restart: &mut Instant,
    server: &mut Option<Child>,
) -> bool {
    let mut cm = get_cm(watch);
    let mut start_new = false;
    let mut should_kill = false;

    if desktop.is_headless() {
        if !uid.is_empty() {
            // From having a monitor to not having a monitor.
            *uid = "".to_owned();
            should_kill = true;
        }
    } else if is_display_changed || desktop.uid != *uid && !desktop.uid.is_empty() {
        *uid = desktop.uid.clone();
        if try_x11 {
            set_x11_env(&desktop);
        }
        should_kill = true;
    }

    if !should_kill && !cm {
        let terminals = || crate::ipc::get_terminal_session_count().unwrap_or(0);
        let since = last_restart.elapsed();
        match restart_due(*cm0, since, terminals, || {
            watch.look_again(Instant::now());
            get_cm(watch)
        }) {
            // There are terminal sessions, so we don't restart the server.
            // We also need to keep `cm0` unchanged, so that we can reach this branch the next time.
            Restart::Terminals => return false,
            Restart::Connected => cm = true,
            Restart::No => {}
            Restart::Yes => {
                // restart server if new connections all closed, or every one hour,
                // as a workaround to resolve "SpotUdp" (dns resolve)
                // and x server get displays failure issue
                should_kill = true;
                log::info!("restart server");
            }
        }
    }

    if should_kill {
        note_server_stop(server);
        close_servers_for_restart(server);
        if let Some(ps) = server.as_mut() {
            allow_err!(ps.kill());
            sleep_millis(30);
            *last_restart = Instant::now();
        }
    }

    if let Some(ps) = server.as_mut() {
        match ps.try_wait() {
            Ok(Some(status)) => {
                crate::qrd_host_exits::ended(status.into());
                *server = None;
                start_new = true;
            }
            _ => {}
        }
    } else {
        start_new = true;
    }
    *cm0 = cm;
    start_new
}

// to-do: stop_server(&mut user_server); may not stop child correctly
// stop_rustdesk_servers() is just a temp solution here.
fn force_stop_server() {
    stop_rustdesk_servers();
    sleep_millis(super::SERVICE_INTERVAL);
}

pub fn start_os_service() {
    check_if_stop_service();
    stop_rustdesk_servers();
    stop_subprocess();
    start_uinput_service();
    crate::qrd_stay_awake::start_in_service();
    crate::qrd_host_exits::service_started();

    std::thread::spawn(|| {
        allow_err!(crate::ipc::start(crate::POSTFIX_SERVICE));
    });

    // DRM/KMS capture producer (opt-in `drm` feature): a dedicated thread + runtime that streams
    // scanout frames to the user `--server` over the `_drm` service-scoped channel. Runs here
    // because this process is the root service that already holds CAP_SYS_ADMIN for the in-process
    // (direct-mode) libdrmtap read.
    //
    // Builder, like every other thread this feature starts: `thread::spawn` PANICS if the thread
    // cannot be created (EAGAIN under a thread-count or memory limit), and here that panic would
    // unwind out of `start_os_service` -- taking down the root service itself, for a feature whose
    // failure should only cost DRM capture. Losing the producer leaves the consumer to fall back to
    // PipeWire/X11, which is the same path a host without the feature takes.
    #[cfg(feature = "drm")]
    if let Err(err) = std::thread::Builder::new()
        .name("drm-producer".into())
        .spawn(|| {
            crate::ipc::start_drm();
        })
    {
        log::warn!(
            "failed to spawn the drm capture producer thread: {err}; DRM capture is off for \
             this boot and the consumer falls back to PipeWire/X11"
        );
    }

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    let (mut display, mut xauth): (String, String) = ("".to_owned(), "".to_owned());
    let mut desktop = Desktop::default();
    let mut watch = Watch::new(Path::new(qrd_linux_procs::PROC), Path::new(LOGIND));
    let server_re = Regex::new(&server_pattern()).ok();
    let mut sid = "".to_owned();
    let mut uid = "".to_owned();
    let mut server: Option<Child> = None;
    let mut user_server: Option<Child> = None;
    if let Err(err) = ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
    }) {
        println!("Failed to set Ctrl-C handler: {}", err);
    }

    let mut cm0 = false;
    let mut last_restart = Instant::now();
    // Doc 36 A.16: keeps a single-use headless GDM greeter for remote login; checked before
    // `refresh`, which serves it through `pick_session`.
    let mut headless_greeter = crate::qrd_gdm_greeter::Manager::new();
    while running.load(Ordering::SeqCst) {
        headless_greeter.tick();
        desktop.refresh(&mut watch);
        update_active_user_lookup_cache(&desktop, &watch);

        // Duplicate logic here with should_start_server
        // Login wayland will try to start a headless --server.
        if desktop.username == "root" || desktop.is_login_wayland() {
            // try kill subprocess "--server"
            stop_server(&mut user_server);
            // try start subprocess "--server"
            // No need to check is_display_changed here.
            if should_start_server(
                true,
                false,
                &mut uid,
                &desktop,
                &mut watch,
                &mut cm0,
                &mut last_restart,
                &mut server,
            ) {
                stop_subprocess();
                force_stop_server();
                // Run the login-screen --server as the active seat0 session user (the greeter
                // account) rather than root, so the DRM capture GPU/EGL convert never loads the
                // vendor GPU userspace in a privileged process. is_login_wayland() matches a GDM or
                // SDDM Wayland greeter (is_gdm_user covers both), and desktop.uid is that greeter's
                // uid, so this drops to whichever greeter owns seat0. A greeter is_gdm_user does not
                // recognize (e.g. LightDM) never reaches this branch -- it takes the unprivileged
                // else-branch below already. A genuine root graphical session (username=="root")
                // has no lower uid to drop to, so it stays root. The whole branch is gated on the drm
                // feature, so the drm-off build is upstream's single `start_server(None, ..)` line.
                // QRDesk (doc 36 A.15): a GNOME Wayland greeter is served like a user session,
                // through Mutter, by a `--server` running as the greeter account with that
                // session's bus. If it does not stay up, the root `--server` below answers
                // instead (and reports the login screen as unsupported).
                #[cfg(not(feature = "drm"))]
                if desktop.username != "root" && !desktop.uid.is_empty() && !desktop.dbus.is_empty()
                {
                    log::info!(
                        "greeter: starting --server as uid {} for the login screen",
                        desktop.uid
                    );
                    start_server(Some(&desktop), &mut server);
                    if !server_survived_grace(&mut server) {
                        log::warn!(
                            "greeter --server did not stay up; falling back to a root --server"
                        );
                        start_server(None, &mut server);
                    }
                } else {
                    start_server(None, &mut server);
                }
                #[cfg(feature = "drm")]
                if desktop.username != "root" && !desktop.uid.is_empty() {
                    start_server(Some(&desktop), &mut server);
                    // If dropping to the greeter uid did not produce a RUNNING server, fall back to a
                    // root --server so the login screen stays remotable instead of looping on a
                    // failing greeter spawn. This pays the GPU-in-root tradeoff only on that failure
                    // path, never in the normal greeter case. Liveness, not just spawn success: a
                    // greeter account that cannot actually run it (a nologin shell, a hardened home,
                    // no writable config dir) leaves a child that exits at once, and the loop above
                    // notices only that the child is gone and respawns it, forever, without ever
                    // reaching this fallback -- so the login screen becomes permanently un-remotable
                    // on a host where it used to work.
                    if !server_survived_grace(&mut server) {
                        log::warn!(
                            "greeter --server did not stay up; falling back to a root --server"
                        );
                        start_server(None, &mut server);
                    }
                } else {
                    start_server(None, &mut server);
                }
            }
        } else if desktop.username != "" {
            // try kill subprocess "--server"
            stop_server(&mut server);

            let is_display_changed = desktop.display != display || desktop.xauth != xauth;
            display = desktop.display.clone();
            xauth = desktop.xauth.clone();

            // try start subprocess "--server"
            if should_start_server(
                !desktop.is_wayland(),
                is_display_changed,
                &mut uid,
                &desktop,
                &mut watch,
                &mut cm0,
                &mut last_restart,
                &mut user_server,
            ) {
                stop_subprocess();
                force_stop_server();
                start_server(Some(&desktop), &mut user_server);
            }
        } else {
            note_server_stop(&mut user_server);
            note_server_stop(&mut server);
            // Nothing is served: usually there is no `--server`, and no need to look for one twice a
            // second.
            let is_server = |p: &qrd_linux_procs::Proc| {
                server_re.as_ref().map_or(true, |re| re.is_match(&p.line()))
            };
            if watch.look().own(is_server).is_empty() {
                sleep_millis(super::SERVICE_INTERVAL);
            } else {
                force_stop_server();
            }
            stop_server(&mut user_server);
            stop_server(&mut server);
        }

        let keeps_headless = sid.is_empty() && desktop.is_headless();
        let keeps_session = sid == desktop.sid;
        if keeps_headless || keeps_session {
            // for fixing https://github.com/rustdesk/rustdesk/issues/3129 to avoid too much dbus calling,
            sleep_millis(500);
        } else {
            sleep_millis(super::SERVICE_INTERVAL);
        }
        if !desktop.is_headless() {
            sid = desktop.sid.clone();
        }
    }

    for mut ps in user_server.take().into_iter().chain(server.take()) {
        // Doc 74 A6: unless it ended by itself just now.
        if let Ok(Some(status)) = ps.try_wait() {
            crate::qrd_host_exits::ended(status.into());
            continue;
        }
        crate::qrd_host_exits::expect(crate::qrd_host_exits::Kind::Stopped);
        allow_err!(ps.kill());
        if let Ok(status) = ps.wait() {
            crate::qrd_host_exits::ended(status.into());
        }
    }
    headless_greeter.shutdown();
    log::info!("Exit");
}

#[inline]
/// Returns the cached active `(uid, username)` snapshot when available.
/// Callers that require a fresh seat0 lookup should call `get_values_of_seat0` directly.
pub fn get_active_user_id_name() -> (String, String) {
    if let Some(id_name) = get_active_user_id_name_from_cache() {
        return id_name;
    }
    let vec_id_name = get_values_of_seat0(&[1, 2]);
    (vec_id_name[0].clone(), vec_id_name[1].clone())
}

#[inline]
/// Returns the cached active uid when available.
/// Callers that require a fresh seat0 lookup should call `get_values_of_seat0` directly.
pub fn get_active_userid() -> String {
    if let Some((uid, _)) = get_active_user_id_name_from_cache() {
        return uid;
    }
    get_values_of_seat0(&[1])[0].clone()
}

#[inline]
/// Returns the active uid from a fresh seat0 lookup, bypassing the service-loop cache.
pub fn get_active_userid_fresh() -> String {
    get_values_of_seat0(&[1])[0].clone()
}

#[inline]
/// The cached active uid as a number, or `None` when the cache is empty. Unlike `get_active_userid`
/// this NEVER falls back to a blocking `loginctl` seat0 lookup, so it is safe to call on an async
/// runtime thread and on a hot path (e.g. per-frame re-auth): a cache miss returns `None` for the
/// caller to treat as "active session momentarily unknown" rather than stalling on a subprocess.
pub fn get_active_userid_cached() -> Option<u32> {
    get_active_user_id_name_from_cache().and_then(|(uid, _)| uid.parse::<u32>().ok())
}

fn get_cm(watch: &Watch) -> bool {
    let exe = std::env::current_exe().unwrap_or_default();
    watch.look().has_cm(exe)
}

pub fn is_login_wayland() -> bool {
    let files = ["/etc/gdm3/custom.conf", "/etc/gdm/custom.conf"];
    match (
        Regex::new(r"# *WaylandEnable *= *false"),
        Regex::new(r"WaylandEnable *= *true"),
    ) {
        (Ok(pat1), Ok(pat2)) => {
            for file in files {
                if let Ok(contents) = std::fs::read_to_string(file) {
                    return pat1.is_match(&contents) || pat2.is_match(&contents);
                }
            }
        }
        _ => {}
    }
    false
}

#[inline]
pub fn current_is_wayland() -> bool {
    return is_desktop_wayland() && unsafe { UNMODIFIED };
}

// to-do: test the other display manager
fn _get_display_manager() -> String {
    if let Ok(x) = std::fs::read_to_string("/etc/X11/default-display-manager") {
        if let Some(x) = x.split("/").last() {
            return x.to_owned();
        }
    }
    "gdm3".to_owned()
}

#[inline]
/// Returns the cached active username when available.
/// Callers that require a fresh seat0 lookup should call `get_values_of_seat0` directly.
pub fn get_active_username() -> String {
    if let Some((_, username)) = get_active_user_id_name_from_cache() {
        return username;
    }
    get_values_of_seat0(&[2])[0].clone()
}

pub fn get_user_home_by_name(username: &str) -> Option<PathBuf> {
    return match get_user_by_name(username) {
        None => None,
        Some(user) => {
            let home = user.home_dir();
            if Path::is_dir(home) {
                Some(PathBuf::from(home))
            } else {
                None
            }
        }
    };
}

pub fn get_active_user_home() -> Option<PathBuf> {
    let username = get_active_username();
    if !username.is_empty() {
        match get_user_home_by_name(&username) {
            None => {
                // fallback to most common default pattern
                let home = PathBuf::from(format!("/home/{}", username));
                if home.exists() {
                    return Some(home);
                }
            }
            Some(home) => {
                return Some(home);
            }
        }
    }
    None
}

pub fn get_env_var(k: &str) -> String {
    match std::env::var(k) {
        Ok(v) => v,
        Err(_e) => "".to_owned(),
    }
}

fn is_flatpak() -> bool {
    std::path::PathBuf::from("/.flatpak-info").exists()
}

// Headless is enabled, always return true.
pub fn is_prelogin() -> bool {
    if is_flatpak() {
        return false;
    }
    let name = get_active_username();
    if let Ok(res) = run_cmds(&format!("getent passwd {}", name)) {
        return res.contains("/bin/false") || res.contains("/usr/sbin/nologin");
    }
    false
}

// Check "Lock".
// "Switch user" can't be checked, because `get_values_of_seat0(&[0])` does not return the session.
// The logged in session is "online" not "active".
// And the "Switch user" screen is usually Wayland login session, which we do not support.
pub fn is_locked() -> bool {
    if is_prelogin() {
        return false;
    }

    let values = get_values_of_seat0(&[0]);
    // Though the values can't be empty, we still add check here for safety.
    // Because we cannot guarantee whether the internal implementation will change in the future.
    // https://github.com/rustdesk/hbb_common/blob/ebb4d4a48cf7ed6ca62e93f8ed124065c6408536/src/platform/linux.rs#L119
    if values.is_empty() {
        log::debug!("Failed to check is locked, values vector is empty.");
        return false;
    }
    let session = &values[0];
    if session.is_empty() {
        log::debug!("Failed to check is locked, session is empty.");
        return false;
    }
    is_session_locked(session)
}

pub fn is_root() -> bool {
    crate::username() == "root"
}

fn is_opensuse() -> bool {
    if let Ok(res) = run_cmds("cat /etc/os-release | grep opensuse") {
        if !res.is_empty() {
            return true;
        }
    }
    false
}

pub fn run_as_user<I, K, V>(
    arg: Vec<&str>,
    user: Option<(String, String)>,
    envs: I,
) -> ResultType<Option<Child>>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let (uid, username) = match user {
        Some(id_name) => id_name,
        None => get_active_user_id_name(),
    };
    let cmd = std::env::current_exe()?;
    if uid.is_empty() {
        bail!("No valid uid");
    }

    let xdg = &format!("XDG_RUNTIME_DIR=/run/user/{uid}");
    if *SUDO_E_PRESERVES_ENV {
        // Original logic: use sudo -E to preserve environment
        let mut args = vec![xdg, "-u", &username, cmd.to_str().unwrap_or("")];
        args.append(&mut arg.clone());
        // -E is required to preserve env
        args.insert(0, "-E");
        let task = Command::new("sudo").envs(envs).args(args).spawn()?;
        Ok(Some(task))
    } else {
        // Fallback: sudo -u username env VAR=VALUE ... cmd args
        // For systems where sudo -E is not supported (e.g., Ubuntu 25.10+)
        //
        // SECURITY: No shell is involved here (we use execve-style argv).
        // Environment is passed via `env` arguments,
        // so there is no shell injection vector.
        //
        // Only accept portable env var names (POSIX portable character set for shells).
        // Most legitimate env vars follow [A-Za-z_][A-Za-z0-9_]* convention.
        // Variables with dots (e.g., "java.home") are Java system properties, not env vars.
        // Being restrictive here is intentional for security in this sudo context.
        fn is_valid_env_key(key: &str) -> bool {
            let mut it = key.chars();
            match it.next() {
                Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
                _ => return false,
            }
            it.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }

        let mut sudo = Command::new("sudo");
        sudo.arg("-u").arg(&username).arg("--").arg("env").arg(xdg);

        for (k, v) in envs {
            let key = k.as_ref().to_string_lossy();
            if !is_valid_env_key(&key) {
                log::warn!("Skipping environment variable with invalid key: '{}'. Only [A-Za-z_][A-Za-z0-9_]* are allowed in sudo context.", key);
                continue;
            }
            // IMPORTANT: do NOT add shell quotes here; `Command` does not invoke a shell.
            // Passing KEY=VALUE as a single argv element is safe and preserves spaces.
            let mut arg = OsString::from(&*key);
            arg.push("=");
            arg.push(v.as_ref());
            sudo.arg(arg);
        }

        sudo.arg(cmd).args(arg);
        let task = sudo.spawn()?;
        Ok(Some(task))
    }
}

pub fn get_pa_monitor() -> String {
    get_pa_sources()
        .drain(..)
        .map(|x| x.0)
        .filter(|x| x.contains("monitor"))
        .next()
        .unwrap_or("".to_owned())
}

pub fn get_pa_source_name(desc: &str) -> String {
    get_pa_sources()
        .drain(..)
        .filter(|x| x.1 == desc)
        .map(|x| x.0)
        .next()
        .unwrap_or("".to_owned())
}

pub fn get_pa_sources() -> Vec<(String, String)> {
    use pulsectl::controllers::*;
    let mut out = Vec::new();
    match SourceController::create() {
        Ok(mut handler) => {
            if let Ok(devices) = handler.list_devices() {
                for dev in devices.clone() {
                    out.push((
                        dev.name.unwrap_or("".to_owned()),
                        dev.description.unwrap_or("".to_owned()),
                    ));
                }
            }
        }
        Err(err) => {
            log::error!("Failed to get_pa_sources: {:?}", err);
        }
    }
    out
}

pub fn get_default_pa_source() -> Option<(String, String)> {
    use pulsectl::controllers::*;
    match SourceController::create() {
        Ok(mut handler) => {
            if let Ok(dev) = handler.get_default_device() {
                return Some((
                    dev.name.unwrap_or("".to_owned()),
                    dev.description.unwrap_or("".to_owned()),
                ));
            }
        }
        Err(err) => {
            log::error!("Failed to get_pa_source: {:?}", err);
        }
    }
    None
}

/// QRDesk (doc 36 §5.3): what the Linux setup page shows, as JSON:
/// `service` (qrdesk.service active), `capture` ("mutter" | "portal" | "x11"),
/// `hwenc` (hardware H.265/H.264 encoder names; `null` until the first probe ran).
pub fn qrd_status_json() -> String {
    let service = Command::new("systemctl")
        .args(["is-active", "--quiet", "qrdesk"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let capture = if is_x11() {
        "x11"
    } else if scrap::wayland::mutter::is_available() {
        "mutter"
    } else {
        "portal"
    };
    use hbb_common::serde_json;
    #[cfg(feature = "hwcodec")]
    let hwenc = {
        let hw = scrap::hwcodec::HwCodecConfig::get();
        if hw.ram_encode.is_empty() && hw.ram_decode.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(hw
                .ram_encode
                .iter()
                .map(|c| c.name.clone())
                .collect::<Vec<_>>())
        }
    };
    #[cfg(not(feature = "hwcodec"))]
    let hwenc = serde_json::json!([]);
    serde_json::json!({ "service": service, "capture": capture, "hwenc": hwenc }).to_string()
}

/// QRDesk (doc 36 A.10): the logind session this process serves: the session `Desktop::refresh`
/// picks (seat0's, or GNOME Remote Login's seatless one), if it belongs to this process's user.
/// A `--server` started by the root service is in no session of its own, so a bare
/// `loginctl lock-session` from it would not lock the screen it shows.
///
/// 本进程所服务的登录会话。根服务启动的 `--server` 自己不属于任何会话，锁屏、解锁都必须
/// 指明这个编号。
pub fn served_session_id() -> Option<String> {
    // SAFETY: `getuid` takes no arguments and cannot fail.
    let uid = unsafe { hbb_common::libc::getuid() }.to_string();
    let seat0 = get_values_of_seat0_with_gdm_wayland(&[0, 1]);
    if !seat0[0].is_empty() && seat0[1] == uid {
        return Some(seat0[0].clone());
    }
    let remote = get_values_of_seatless_user_session(&[0, 1]);
    if !remote[0].is_empty() && remote[1] == uid {
        return Some(remote[0].clone());
    }
    None
}

lazy_static::lazy_static! {
    static ref RELOCK: Relock = Default::default();
}

struct LogindScreen {
    marker: PathBuf,
}

impl LogindScreen {
    fn new() -> Self {
        Self {
            marker: relock_marker(),
        }
    }
}

impl Screen for LogindScreen {
    fn session(&self) -> Option<String> {
        // Once for as long as there is none: it is asked again and again after a logout.
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let sid = served_session_id();
        let said = SAID.swap(sid.is_none(), std::sync::atomic::Ordering::SeqCst);
        if sid.is_none() && !said {
            log::info!(
                "remote session: no served session of this user; nothing to unlock; sessions: {}",
                run_cmds("loginctl list-sessions --no-legend | awk '{print $1, $2, $4, $5}'; for s in $(loginctl list-sessions --no-legend | awk '{print $1}'); do echo \"$s: $(loginctl show-session $s -p State -p LockedHint -p Seat -p Type --value | tr '\\n' ' ')\"; done")
                    .unwrap_or_default()
                    .replace('\n', " | ")
            );
        }
        sid
    }
    fn is_locked(&self, session: &str) -> Option<bool> {
        crate::server::qrd_lock_state::session_is_locked(session)
    }
    #[cfg(not(test))]
    fn lock(&self, session: &str) -> bool {
        loginctl("lock-session", session)
    }
    /// A test must never lock the screen of the computer it runs on.
    #[cfg(test)]
    fn lock(&self, _: &str) -> bool {
        false
    }
    #[cfg(not(test))]
    fn unlock(&self, session: &str) -> bool {
        loginctl("unlock-session", session)
    }
    #[cfg(test)]
    fn unlock(&self, _: &str) -> bool {
        false
    }
    fn is_controlled(&self) -> bool {
        crate::server::has_remote_connection()
    }
    fn marker(&self) -> &Path {
        &self.marker
    }
    fn wait(&self, ms: u64) {
        sleep_millis(ms);
    }
}

#[cfg(not(test))]
fn loginctl(what: &str, session: &str) -> bool {
    Command::new("loginctl")
        .args([what, session])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The session to lock again, on disk in the user's own runtime directory: a `--server` that was
/// killed leaves it to the next one (`adopt_relock_session`).
///
/// 把“结束后要重新锁屏”的会话写到用户自己的运行时目录：`--server` 被强行结束时，由下一个
/// 进程接着处理，不会一直停在解锁状态。
fn relock_marker() -> std::path::PathBuf {
    // SAFETY: `getuid` takes no arguments and cannot fail.
    let uid = unsafe { hbb_common::libc::getuid() };
    std::path::PathBuf::from(format!("/run/user/{uid}/qrdesk-relock"))
}

/// At the start of `--server`: a session the previous one unlocked and could not lock again.
/// It is locked when the next remote session ends, or soon when nobody reconnects.
///
/// 接管上一个进程解了锁却没来得及锁回去的会话：下一个远程会话结束时锁上；60 秒内没有人
/// 连回来就直接锁上。
///
/// If it was told to lock while it was being unlocked, that is checked first, see
/// `Relock::check_adopted`.
///
/// 如果锁屏命令是在桌面正被解锁时发出的，先核对是否已锁上，见 `Relock::check_adopted`。
pub fn adopt_relock_session() {
    let Ok(text) = std::fs::read_to_string(relock_marker()) else {
        return;
    };
    // A session that is not ours any more (logged out since) needs nothing.
    let ours = served_session_id();
    let Some(owed) = Owed::read(&text).filter(|o| ours.as_deref() == Some(o.session())) else {
        std::fs::remove_file(relock_marker()).ok();
        return;
    };
    let sid = owed.session().to_owned();
    let settled = owed.is_settled();
    RELOCK.adopt(owed);
    if !settled {
        log::info!(
            "remote session: the previous process could not see whether session {sid} locked"
        );
        std::thread::spawn(|| RELOCK.check_adopted(&LogindScreen::new()));
        return;
    }
    log::info!("remote session: session {sid} was left unlocked by the previous process");
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(60));
        relock_after_remote_sessions();
    });
}

/// `--server` is about to exit (restart, upgrade, service stopped): lock again what was
/// unlocked and put the monitor modes back. The connections come back to a locked session
/// and unlock it again. Bounded, the caller exits right after.
///
/// 退出前把解过锁的会话重新锁上，并恢复显示器分辨率。最多等 1 秒，调用方随后就会退出。
pub fn end_remote_sessions_before_exit() {
    let end = std::time::Instant::now() + std::time::Duration::from_millis(1000);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let closed = tx.clone();
        RELOCK.exit(&LogindScreen::new(), move || {
            // Beside each other: closing the capture may get stuck, and the lock is looked after meanwhile.
            // 同时进行：关闭采集可能卡住，期间仍要核对锁屏。
            std::thread::spawn(move || {
                if crate::server::has_remote_connection() {
                    scrap::wayland::pipewire::try_close_session();
                    crate::server::display_service::restore_resolutions();
                }
                closed.send(()).ok();
            });
        });
        tx.send(()).ok();
    });
    for _ in 0..2 {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if rx.recv_timeout(left).is_err() {
            break;
        }
    }
}

/// systemd ends the whole control group with SIGTERM, `--server` included. Must be called
/// within a tokio runtime that lives as long as the process.
///
/// 收到 SIGTERM 时先收尾再退出。必须在与进程同寿命的 tokio 运行时里调用。
pub fn exit_cleanly_on_sigterm() {
    use hbb_common::tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            hbb_common::tokio::spawn(async move {
                term.recv().await;
                log::info!("SIGTERM");
                // An upgrade of the package, or the service is restarted. If sharing was stopped,
                // the sessions know that already.
                // 软件包升级，或服务被重启。如果是停止共享，各会话此前已经知道。
                let limit = crate::server::QRD_RESTART_LIMIT;
                crate::server::qrd_end_sessions_for_restart(limit).await;
                let _ = hbb_common::tokio::task::spawn_blocking(|| {
                    end_remote_sessions_before_exit();
                    crate::server::input_service::fix_key_down_timeout_at_exit();
                })
                .await;
                std::process::exit(0);
            });
        }
        Err(e) => log::error!("cannot handle SIGTERM: {e}"),
    }
}

/// QRDesk (doc 36 A.10, user decision 2026-12-14): a remote session that has passed
/// authentication (password or same-account grant) finds the served session locked: unlock it,
/// so that capture (Mutter refuses sessions while locked) and input work, and remember to lock
/// it again when the last remote session ends. The host's prompt window stays as always.
/// Blocking (up to ~3.5 s); returns whether it unlocked.
///
/// Only to be called once the connection is authenticated.
///
/// 远程会话通过认证后，如果本机会话锁着就解锁（用户 2026-12-14 决定），否则采集和输入都
/// 用不了；最后一个远程会话结束时再锁回去。只能在认证成功之后调用，否则等于替陌生人
/// 解锁。会阻塞，最长约 3.5 秒；返回是否真的解了锁。
pub fn unlock_for_remote_session() -> bool {
    RELOCK.unlock(&LogindScreen::new())
}

/// Lock again a session `unlock_for_remote_session` unlocked (the last remote session ended).
///
/// 最后一个远程会话结束后，把由我们解锁的会话重新锁上；期间又有人连上时留给那个会话。
pub fn relock_after_remote_sessions() {
    RELOCK.after_sessions(&LogindScreen::new());
}

/// Lock the current graphical session.
///
/// QRDesk (doc 36 §5.2): `loginctl lock-session` asks logind, which works on GNOME
/// Wayland where `xdg-screensaver` (X11 screensaver protocol) may do nothing.
/// Falls back to `xdg-screensaver` only when logind refuses or is absent.
#[cfg(not(test))]
pub fn lock_screen() {
    let mut cmd = Command::new("loginctl");
    cmd.arg("lock-session");
    if let Some(sid) = served_session_id() {
        cmd.arg(sid);
    }
    let locked = cmd.status().map(|s| s.success()).unwrap_or(false);
    if !locked {
        log::info!("loginctl lock-session failed; falling back to xdg-screensaver");
        Command::new("xdg-screensaver").arg("lock").spawn().ok();
    }
}

pub fn toggle_blank_screen(_v: bool) {
    // https://unix.stackexchange.com/questions/17170/disable-keyboard-mouse-input-on-unix-under-x
}

/// QRDesk (doc 36 §8.4): local input blocking is not implemented on Linux yet.
///
/// Upstream returned `(true, "")` here, i.e. it told the controller the local
/// keyboard and mouse were blocked while nothing was blocked at all. Report the
/// truth instead: turning blocking on fails, turning it off (nothing held)
/// succeeds.
///
/// Linux 上还不能拦截本地输入，如实报告失败。上游在这里报告成功，控制端会误以为本地
/// 键鼠已被锁住。
pub fn block_input(v: bool) -> (bool, String) {
    block_input_result(v)
}

fn block_input_result(v: bool) -> (bool, String) {
    if v {
        (
            false,
            "Blocking local input is not supported on Linux yet".to_owned(),
        )
    } else {
        (true, String::new())
    }
}

pub fn is_installed() -> bool {
    if let Ok(p) = std::env::current_exe() {
        p.to_str().unwrap_or_default().starts_with("/usr")
            || p.to_str().unwrap_or_default().starts_with("/nix/store")
    } else {
        false
    }
}

/// Looks at all processes anew; what the service loop asks for in every round comes from its `Watch`.
///
/// # Arguments
/// * `name` - Environment variable name to retrieve
/// * `uid` - User ID to filter processes
/// * `process` - Process name pattern to match
///
/// # Returns
/// The environment variable value, or empty string if not found
#[inline]
fn get_env(name: &str, uid: &str, process: &str) -> String {
    let (Ok(uid), Ok(re)) = (uid.parse(), Regex::new(process)) else {
        return String::new();
    };
    let proc = Path::new(qrd_linux_procs::PROC);
    qrd_linux_procs::env_of_last(proc, name, uid, |line| {
        re.is_match(line) && !line.contains("grep")
    })
}

#[inline]
fn get_env_from_pid(name: &str, pid: &str) -> String {
    let cmd = format!("cat /proc/{}/environ 2>/dev/null | tr '\\0' '\\n' | grep '^{}=' | tail -1 | sed 's/{}=//g'", pid, name, name);
    if let Ok(x) = run_cmds(&cmd) {
        x.trim_end().to_string()
    } else {
        "".to_owned()
    }
}

#[link(name = "gtk-3")]
extern "C" {
    fn gtk_main_quit();
}

pub fn quit_gui() {
    unsafe { gtk_main_quit() };
}

/// Ends a process that has a Flutter window, from any thread.
///
/// QRDesk (doc 36 A.18, A.23): `_exit`, not `exit`. `exit` runs the libraries' exit handlers
/// (EGL driver, Skia's ICU) while Flutter's threads still draw, and the process aborts with
/// "check(fUnicode)" or "Couldn't find current GLX or EGL context".
pub fn exit_gui(code: i32) -> ! {
    log::logger().flush();
    // SAFETY: only a number is passed and it does not return. No exit handler or destructor runs;
    // the log was flushed above.
    // SAFETY：只传一个数值，且不会返回。不执行任何退出处理和析构；日志已在上面写完。
    unsafe { hbb_common::libc::_exit(code) }
}

/*
pub fn exec_privileged(args: &[&str]) -> ResultType<Child> {
    Ok(Command::new("pkexec").args(args).spawn()?)
}
*/

pub fn check_super_user_permission() -> ResultType<bool> {
    gtk_sudo::run(vec!["echo"])?;
    Ok(true)
}

/*
pub fn elevate(args: Vec<&str>) -> ResultType<bool> {
    let cmd = std::env::current_exe()?;
    match cmd.to_str() {
        Some(cmd) => {
            let mut args_with_exe = vec![cmd];
            args_with_exe.append(&mut args.clone());
            // -E required for opensuse
            if is_opensuse() {
                args_with_exe.insert(0, "-E");
            }
            let res = match exec_privileged(&args_with_exe)?.wait() {
                Ok(status) => {
                    if status.success() {
                        true
                    } else {
                        log::error!(
                            "Failed to wait install process, process status: {:?}",
                            status
                        );
                        false
                    }
                }
                Err(e) => {
                    log::error!("Failed to wait install process, error: {}", e);
                    false
                }
            };
            Ok(res)
        }
        None => {
            hbb_common::bail!("Failed to get current exe as str");
        }
    }
}
*/

type GtkSettingsPtr = *mut c_void;
type GObjectPtr = *mut c_void;
#[link(name = "gtk-3")]
extern "C" {
    // fn gtk_init(argc: *mut c_int, argv: *mut *mut c_char);
    fn gtk_settings_get_default() -> GtkSettingsPtr;
}

#[link(name = "gobject-2.0")]
extern "C" {
    fn g_object_get(object: GObjectPtr, first_property_name: *const c_char, ...);
}

pub fn get_double_click_time() -> u32 {
    // GtkSettings *settings = gtk_settings_get_default ();
    // g_object_get (settings, "gtk-double-click-time", &double_click_time, NULL);
    unsafe {
        let mut double_click_time = 0u32;
        let Ok(property) = std::ffi::CString::new("gtk-double-click-time") else {
            return 0;
        };
        let settings = gtk_settings_get_default();
        g_object_get(
            settings,
            property.as_ptr(),
            &mut double_click_time as *mut u32,
            0 as *const c_void,
        );
        double_click_time
    }
}

#[inline]
fn get_width_height_from_captures<'t>(caps: &Captures<'t>) -> Option<(i32, i32)> {
    match (caps.name("width"), caps.name("height")) {
        (Some(width), Some(height)) => {
            match (
                width.as_str().parse::<i32>(),
                height.as_str().parse::<i32>(),
            ) {
                (Ok(width), Ok(height)) => {
                    return Some((width, height));
                }
                _ => {}
            }
        }
        _ => {}
    }
    None
}

#[inline]
fn get_xrandr_conn_pat(name: &str) -> String {
    format!(
        r"{}\s+connected.+?(?P<width>\d+)x(?P<height>\d+)\+(?P<x>\d+)\+(?P<y>\d+).*?\n",
        name
    )
}

pub fn resolutions(name: &str) -> Vec<Resolution> {
    // QRDesk (doc 36 A.12 item 3): our Mutter virtual monitor takes any size; xrandr would
    // only see Xwayland's current mode, and the menu would shrink to it after a resize.
    if !is_x11() && scrap::wayland::mutter::is_virtual_active() {
        return scrap::wayland::mutter::virtual_resolutions()
            .into_iter()
            .map(|(w, h)| Resolution {
                width: w as _,
                height: h as _,
                ..Default::default()
            })
            .collect();
    }
    // QRDesk (doc 36 A.21): xrandr sees Xwayland there, which lists nothing above the current
    // mode and cannot change the monitor's.
    if !is_x11() && scrap::wayland::mutter::is_available() {
        return scrap::wayland::mutter::resolutions(name)
            .into_iter()
            .map(|(w, h)| Resolution {
                width: w as _,
                height: h as _,
                ..Default::default()
            })
            .collect();
    }
    let resolutions_pat = r"(?P<resolutions>(\s*\d+x\d+\s+\d+.*\n)+)";
    let connected_pat = get_xrandr_conn_pat(name);
    let mut v = vec![];
    if let Ok(re) = Regex::new(&format!("{}{}", connected_pat, resolutions_pat)) {
        match run_cmds("xrandr --query | tr -s ' '") {
            Ok(xrandr_output) => {
                // There'are different kinds of xrandr output.
                /*
                1.
                Screen 0: minimum 320 x 175, current 1920 x 1080, maximum 1920 x 1080
                default connected 1920x1080+0+0 0mm x 0mm
                 1920x1080 10.00*
                 1280x720 25.00
                 1680x1050 60.00
                Virtual2 disconnected (normal left inverted right x axis y axis)
                Virtual3 disconnected (normal left inverted right x axis y axis)

                Screen 0: minimum 320 x 200, current 1920 x 1080, maximum 16384 x 16384
                eDP-1 connected primary 1920x1080+0+0 (normal left inverted right x axis y axis) 344mm x 193mm
                1920x1080     60.01*+  60.01    59.97    59.96    59.93
                1680x1050     59.95    59.88
                1600x1024     60.17

                XWAYLAND0 connected primary 1920x984+0+0 (normal left inverted right x axis y axis) 0mm x 0mm
                Virtual1 connected primary 1920x984+0+0 (normal left inverted right x axis y axis) 0mm x 0mm
                HDMI-0 connected (normal left inverted right x axis y axis)

                rdp0 connected primary 1920x1080+0+0 0mm x 0mm
                    */
                if let Some(caps) = re.captures(&xrandr_output) {
                    if let Some(resolutions) = caps.name("resolutions") {
                        let resolution_pat =
                            r"\s*(?P<width>\d+)x(?P<height>\d+)\s+(?P<rates>(\d+\.\d+\D*)+)\s*\n";
                        let Ok(resolution_re) = Regex::new(&format!(r"{}", resolution_pat)) else {
                            log::error!("Regex new failed");
                            return vec![];
                        };
                        for resolution_caps in resolution_re.captures_iter(resolutions.as_str()) {
                            if let Some((width, height)) =
                                get_width_height_from_captures(&resolution_caps)
                            {
                                let resolution = Resolution {
                                    width,
                                    height,
                                    ..Default::default()
                                };
                                if !v.contains(&resolution) {
                                    v.push(resolution);
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => log::error!("Failed to run xrandr query, {}", e),
        }
    }

    v
}

pub fn current_resolution(name: &str) -> ResultType<Resolution> {
    let xrandr_output = run_cmds("xrandr --query | tr -s ' '")?;
    let re = Regex::new(&get_xrandr_conn_pat(name))?;
    if let Some(caps) = re.captures(&xrandr_output) {
        if let Some((width, height)) = get_width_height_from_captures(&caps) {
            return Ok(Resolution {
                width,
                height,
                ..Default::default()
            });
        }
    }
    bail!("Failed to find current resolution for {}", name);
}

pub fn change_resolution_directly(name: &str, width: usize, height: usize) -> ResultType<()> {
    Command::new("xrandr")
        .args(vec![
            "--output",
            name,
            "--mode",
            &format!("{}x{}", width, height),
        ])
        .spawn()?;
    Ok(())
}

#[inline]
pub fn is_xwayland_running() -> bool {
    !xwaylands().is_empty()
}

/// Our Xwayland servers, the oldest first in general.
pub fn xwaylands() -> Vec<qrd_linux_procs::Proc> {
    qrd_linux_procs::named(Path::new(qrd_linux_procs::PROC), "Xwayland")
}

/// Whether `pid` is a process of ours and not of a container, see `qrd_linux_procs`.
pub fn is_own_process(pid: u32) -> bool {
    qrd_linux_procs::is_own(Path::new(qrd_linux_procs::PROC), &pid.to_string())
}

mod desktop {
    use super::*;

    pub const XFCE4_PANEL: &str = "xfce4-panel";
    pub const SDDM_GREETER: &str = "sddm-greeter";

    const XWAYLAND: &str = "Xwayland";
    const IBUS_DAEMON: &str = "ibus-daemon";
    const PLASMA_KDED: &str = "kded[0-9]+";
    const GNOME_GOA_DAEMON: &str = "goa-daemon";

    const ENV_KEY_DISPLAY: &str = "DISPLAY";

    #[derive(Debug, Clone, Default)]
    pub struct Desktop {
        pub sid: String,
        pub username: String,
        pub uid: String,
        pub protocol: String,
        pub display: String,
        pub xauth: String,
        pub home: String,
        pub dbus: String,
        pub is_rustdesk_subprocess: bool,
        pub wl_display: String,
    }

    impl Desktop {
        #[inline]
        pub fn is_wayland(&self) -> bool {
            self.protocol == DISPLAY_SERVER_WAYLAND
        }

        #[inline]
        pub fn is_login_wayland(&self) -> bool {
            super::is_gdm_user(&self.username) && self.protocol == DISPLAY_SERVER_WAYLAND
        }

        #[inline]
        pub fn is_headless(&self) -> bool {
            self.sid.is_empty() || self.is_rustdesk_subprocess
        }

        fn env(&self) -> Env {
            Env {
                display: self.display.clone(),
                xauth: self.xauth.clone(),
                wl_display: self.wl_display.clone(),
                dbus: self.dbus.clone(),
            }
        }

        fn set_env(&mut self, env: Env) {
            self.display = env.display;
            self.xauth = env.xauth;
            self.wl_display = env.wl_display;
            self.dbus = env.dbus;
        }

        /// What of the running session is looked up again and again, `None` if nothing is.
        fn kind(&self, watch: &Watch) -> Option<Kind> {
            // No portal runs in a greeter session: the lookup of the others would blank the bus the
            // greeter `--server` needs (doc 36 A.15).
            if self.is_login_wayland() {
                return cfg!(not(feature = "drm")).then_some(Kind::Greeter);
            }
            if !watch.look().named(XWAYLAND).is_empty() {
                return Some(Kind::Xwayland);
            }
            self.is_wayland().then_some(Kind::Wayland)
        }

        fn tray() -> String {
            format!("{} +--tray", crate::get_app_name().to_lowercase())
        }

        /// The variables of a session that has just begun. They may not be available in a short time
        /// after login, so they are waited for, 3 s at most.
        ///
        /// 刚开始的会话的变量。登录后短时间内可能还没有，所以会等，最多 3 秒。
        fn wait_for_env(&mut self, watch: &mut Watch, kind: Kind) {
            let tray = Self::tray();
            for n in 0..10 {
                if n > 0 {
                    sleep_millis(300);
                    watch.look_again(Instant::now());
                }
                let (env, complete) = watch.read(Instant::now(), kind, &self.uid, &tray);
                self.set_env(env);
                if complete || kind == Kind::Greeter {
                    return;
                }
            }
        }

        fn get_display_x11(&mut self) {
            for _ in 1..=10 {
                let display_proc = vec![
                    XWAYLAND,
                    IBUS_DAEMON,
                    GNOME_GOA_DAEMON,
                    PLASMA_KDED,
                    XFCE4_PANEL,
                    SDDM_GREETER,
                ];
                for proc in display_proc {
                    self.display = get_env(ENV_KEY_DISPLAY, &self.uid, proc);
                    if !self.display.is_empty() {
                        break;
                    }
                }
                if !self.display.is_empty() {
                    break;
                }
                sleep_millis(300);
            }

            if self.display.is_empty() {
                self.display = Self::get_display_by_user(&self.username);
            }
            if self.display.is_empty() {
                self.display = ":0".to_owned();
            }
            self.display = self
                .display
                .replace(&hbb_common::whoami::hostname(), "")
                .replace("localhost", "");
        }

        fn get_home(&mut self) {
            self.home = "".to_string();

            let cmd = format!(
                "getent passwd '{}' | awk -F':' '{{print $6}}'",
                &self.username
            );
            self.home = run_cmds_trim_newline(&cmd).unwrap_or(format!("/home/{}", &self.username));
        }

        fn get_xauth_from_xorg(&mut self) {
            let Ok(uid) = self.uid.parse::<u32>() else {
                return;
            };
            let proc = Path::new(qrd_linux_procs::PROC);
            let servers = qrd_linux_procs::own(proc, |p| {
                p.uid == uid && p.line().contains("Xorg") && !p.line().contains("grep")
            });
            for server in servers {
                let line = server.line();
                let mut args = line.split_whitespace();
                let Some(auth) = args.find(|a| *a == "-auth").and_then(|_| args.next()) else {
                    continue;
                };
                if Path::new(auth).is_absolute() && Path::new(auth).exists() {
                    self.xauth = auth.to_owned();
                } else {
                    let mut base_dir = String::from("/home"); // default pattern
                    let home_dir = get_env_from_pid("HOME", &server.pid.to_string());
                    if !home_dir.is_empty() {
                        base_dir = home_dir;
                    } else if let Some(home) = get_user_home_by_name(&self.username) {
                        base_dir = home.to_string_lossy().to_string();
                    }
                    if Path::new(&base_dir).exists() {
                        self.xauth = format!("{base_dir}/{auth}");
                    }
                }
                return;
            }
        }

        fn get_xauth_x11(&mut self) {
            // try by direct access to window manager process by name
            let tray = Self::tray();
            for _ in 1..=10 {
                let display_proc = vec![
                    XWAYLAND,
                    IBUS_DAEMON,
                    GNOME_GOA_DAEMON,
                    PLASMA_KDED,
                    XFCE4_PANEL,
                    SDDM_GREETER,
                    tray.as_str(),
                ];
                for proc in display_proc {
                    self.xauth = get_env("XAUTHORITY", &self.uid, proc);
                    if !self.xauth.is_empty() {
                        break;
                    }
                }
                if !self.xauth.is_empty() {
                    break;
                }
                sleep_millis(300);
            }

            // get from Xorg process, parameter and environment
            if self.xauth.is_empty() {
                self.get_xauth_from_xorg();
            }

            // fallback to default file name
            if self.xauth.is_empty() {
                let gdm = format!("/run/user/{}/gdm/Xauthority", self.uid);
                self.xauth = if std::path::Path::new(&gdm).exists() {
                    gdm
                } else {
                    let username = &self.username;
                    match get_user_home_by_name(username) {
                        None => {
                            if username == "root" {
                                format!("/{}/.Xauthority", username)
                            } else {
                                let tmp = format!("/home/{}/.Xauthority", username);
                                if std::path::Path::new(&tmp).exists() {
                                    tmp
                                } else {
                                    format!("/var/lib/{}/.Xauthority", username)
                                }
                            }
                        }
                        Some(home) => {
                            format!(
                                "{}/.Xauthority",
                                home.as_path().to_string_lossy().to_string()
                            )
                        }
                    }
                };
            }
        }

        fn get_display_by_user(user: &str) -> String {
            // log::debug!("w {}", &user);
            if let Ok(output) = std::process::Command::new("w").arg(&user).output() {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    let mut iter = line.split_whitespace();
                    let b = iter.nth(2);
                    if let Some(b) = b {
                        if b.starts_with(":") {
                            return b.to_owned();
                        }
                    }
                }
            }
            // above not work for gdm user
            //log::debug!("ls -l /tmp/.X11-unix/");
            let mut last = "".to_owned();
            if let Ok(output) = std::process::Command::new("ls")
                .args(vec!["-l", "/tmp/.X11-unix/"])
                .output()
            {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    let mut iter = line.split_whitespace();
                    let user_field = iter.nth(2);
                    if let Some(x) = iter.last() {
                        if x.starts_with("X") {
                            last = x.replace("X", ":").to_owned();
                            if user_field == Some(&user) {
                                return last;
                            }
                        }
                    }
                }
            }
            last
        }

        fn set_is_subprocess(&mut self) {
            let conf = format!("{}/xorg.conf", crate::get_app_name().to_lowercase());
            let proc = Path::new(qrd_linux_procs::PROC);
            self.is_rustdesk_subprocess =
                !qrd_linux_procs::own(proc, |p| p.line().contains(&conf)).is_empty();
        }

        /// QRDesk (doc 36 A.13): the session to serve. seat0's active session as upstream,
        /// except that when seat0 only shows a greeter (or nothing) and a logged-in user has a
        /// seatless graphical session -- GNOME Remote Login's headless session for an RDP
        /// client -- that session is served instead.
        ///
        /// 要服务的会话：与上游一样取 seat0 的活动会话；seat0 只有登录界面、而已登录用户有远程登录
        /// 产生的无座位图形会话时，改为服务那个会话。
        fn pick_session() -> Vec<String> {
            let seat0 = get_values_of_seat0_with_gdm_wayland(&[0, 1, 2]);
            if seat0[0].is_empty() || is_gdm_user(&seat0[2]) {
                let remote = get_values_of_seatless_user_session(&[0, 1, 2]);
                if !remote[0].is_empty() {
                    return remote;
                }
                // Doc 36 A.16: then our headless greeter, as the service last decided.
                let greeter = crate::qrd_gdm_greeter::greeter_values();
                if !greeter[0].is_empty() {
                    return greeter;
                }
                // Doc 36 A.17: one is coming up; a `--server` on seat0's greeter would only
                // offer the peer a screen-share prompt (GNOME refuses capture there).
                if !seat0[0].is_empty() && crate::qrd_gdm_greeter::waiting() {
                    return vec![String::new(); 3];
                }
            }
            seat0
        }

        /// Whether the session already picked is still the one `pick_session` would pick.
        fn still_current(&self) -> bool {
            if self.sid.is_empty() {
                return false;
            }
            if is_active_and_seat0(&self.sid) && !is_gdm_user(&self.username) {
                return true;
            }
            Self::pick_session()[0] == self.sid
        }

        /// The session to serve, its display server and whether it has a seat, `None` if it is the one
        /// already picked.
        fn other_session(&self) -> Option<(Vec<String>, String, bool)> {
            if self.still_current() {
                return None;
            }
            let values = Self::pick_session();
            let (protocol, seated) = if values[0].is_empty() {
                (String::new(), false)
            } else {
                let sid = &values[0];
                (get_display_server_of_session(sid), is_active_and_seat0(sid))
            };
            Some((values, protocol, seated))
        }

        /// One round of the service loop. How much is asked again is up to `watch` (doc 89b §1).
        ///
        /// 服务循环的一轮。要重问多少由 `watch` 决定（文档 89b §1）。
        pub fn refresh(&mut self, watch: &mut Watch) {
            let greeter = (
                crate::qrd_gdm_greeter::greeter_values().swap_remove(0),
                crate::qrd_gdm_greeter::waiting(),
            );
            let need = watch.round(Instant::now(), greeter, &self.xauth);
            let other = need.sessions.then(|| {
                let answer = asking_logind(|| self.other_session());
                let nobody = || (vec![String::new(); 3], String::new(), false);
                watch.answered(answer, Instant::now(), &self.sid, nobody)
            });
            let Some((seat0_values, protocol, seated)) = other.flatten() else {
                if self.sid.is_empty() {
                    return;
                }
                if !need.look {
                    return;
                }
                match self.kind(watch) {
                    Some(kind) => {
                        let (now, tray) = (Instant::now(), Self::tray());
                        let env = watch.env(now, kind, &self.uid, &tray, &self.env());
                        self.set_env(env);
                        if kind == Kind::Xwayland {
                            self.is_rustdesk_subprocess = false;
                        }
                    }
                    None => watch.nothing_missing(),
                }
                return;
            };

            if seat0_values[0].is_empty() {
                if !self.sid.is_empty() {
                    watch.session_changed(Instant::now(), seated);
                }
                *self = Self::default();
                self.is_rustdesk_subprocess = false;
                return;
            }

            watch.session_changed(Instant::now(), seated);
            self.sid = seat0_values[0].clone();
            self.uid = seat0_values[1].clone();
            self.username = seat0_values[2].clone();
            self.protocol = protocol;
            if self.is_login_wayland() {
                self.display = "".to_owned();
                self.xauth = "".to_owned();
                self.is_rustdesk_subprocess = false;
                // Resolve HOME even on this path. Upstream returned without it because nothing then
                // consumed a login-Wayland Desktop, but the drm build starts a `--server` as the
                // greeter uid here, and a child with no HOME has nowhere to put its config. The
                // compositor variables (WAYLAND_DISPLAY, DBUS, DISPLAY, XAUTHORITY) are left blank
                // on purpose and are NOT an oversight: the drm capture path talks to the root
                // service over `_drm` and to a render node, never to the compositor or the portal,
                // which is the entire reason it works at a login screen. `try_start_server_` skips
                // empty entries, so the greeter child simply does not get them.
                //
                // `is_login_wayland` needs `is_gdm_user(username)`, and a current GDM runs its
                // greeter as `gdm-greeter`, which that helper does not match -- measured on the
                // test host, where the greeter server therefore takes the branch below and gets a
                // fully populated environment. This is for the display managers whose greeter user
                // does match.
                #[cfg(feature = "drm")]
                self.get_home();
                // QRDesk (doc 36 A.15): the greeter `--server` talks to the greeter's Mutter over
                // its session bus, so it needs that bus, its Wayland socket and a HOME.
                #[cfg(not(feature = "drm"))]
                {
                    self.get_home();
                    self.wait_for_env(watch, Kind::Greeter);
                }
                return;
            }

            self.get_home();
            if self.is_wayland() {
                if let Some(kind) = self.kind(watch) {
                    self.wait_for_env(watch, kind);
                }
                self.is_rustdesk_subprocess = false;
            } else {
                self.get_display_x11();
                self.get_xauth_x11();
                self.set_is_subprocess();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::platform::qrd_linux_pace::tests::Fake;

        #[test]
        fn qrd_pace_a_failing_loginctl_and_a_switched_user() {
            let f = Fake::new("refresh");
            let script = r#"
                cd "$0"
                [ -e hang ] && exec sleep 60
                [ -e fail ] && exit 1
                for a; do case $a in [0-9]*) sid=$a;; esac; done
                case "$*" in
                "") cat list;;
                *Type*) echo Type=wayland;;
                *) [ "$sid" = "$(cat active)" ] && s=active || s=online
                   printf 'Id=%s\nSeat=seat0\nState=%s\n' "$sid" $s;;
                esac"#;
            let fake = ["sh", "-c", script, f.0.to_str().unwrap()].map(str::to_owned);
            use_fake_loginctl(fake.to_vec(), f.0.join("run/sessions"));
            let put = |name: &str, text: &str| std::fs::write(f.0.join(name), text).unwrap();
            let uid = f.uid();
            let list =
                format!("SESSION UID USER SEAT TTY\n2 {uid} dev seat0 -\n3 {uid} eve seat0 -\n");
            put("list", &list);
            // As logind does it: the session of the one before goes on.
            let show = |sid: &str| {
                put("active", sid);
                f.session("2", "");
                f.session("3", "");
                f.seat(sid);
            };
            let env = "WAYLAND_DISPLAY=wayland-0\0DBUS_SESSION_BUS_ADDRESS=unix:b\0";
            f.process(9, &["/usr/libexec/xdg-desktop-portal"], env);
            let (mut d, mut w) = (Desktop::default(), f.watch());
            let user = |d: &Desktop, w: &Watch| {
                let cache = ActiveUserLookupCache::of(d, w);
                cache.and_then(|c| c.id_name()).map(|c| c.1)
            };
            show("2");
            d.refresh(&mut w);
            assert_eq!((&*d.sid, &*d.dbus), ("2", "unix:b"));
            assert_eq!(user(&d, &w).as_deref(), Some("dev"));

            // It fails, and nothing has changed.
            put("fail", "");
            f.session("5", "");
            let start = Instant::now();
            while start.elapsed().as_secs() < 5 {
                d.refresh(&mut w);
                assert_eq!(d.sid, "2", "{:?}", start.elapsed());
                assert_eq!(user(&d, &w).as_deref(), Some("dev"));
                sleep_millis(500);
            }

            // It still fails, and another user is switched to.
            let cache = ActiveUserLookupCache::of(&d, &w).unwrap();
            show("3");
            sleep_millis(600);
            assert!(cache.id_name().is_none(), "without the service loop too");
            let start = Instant::now();
            while !d.sid.is_empty() {
                d.refresh(&mut w);
                assert_eq!(user(&d, &w), None);
                assert!(
                    start.elapsed().as_secs() < 5,
                    "the one before is still served"
                );
                sleep_millis(500);
            }

            // It answers again.
            std::fs::remove_file(f.0.join("fail")).unwrap();
            d.refresh(&mut w);
            assert_eq!(d.sid, "3");
            assert_eq!(user(&d, &w).as_deref(), Some("eve"));

            // It hangs once, just when the seat or the lock has changed.
            for seat in [true, false] {
                if seat {
                    f.seat("3");
                }
                f.session("3", "LOCKED=1");
                put("hang", "");
                let start = Instant::now();
                d.refresh(&mut w);
                assert!(start.elapsed().as_secs() < 10, "it is waited for");
                assert_eq!(d.sid, "3", "one slow answer");
                assert_eq!(user(&d, &w).is_none(), seat);
                std::fs::remove_file(f.0.join("hang")).unwrap();
                d.refresh(&mut w);
                assert_eq!(d.sid, "3");
                assert_eq!(user(&d, &w).as_deref(), Some("eve"));
            }
        }

        #[test]
        fn test_desktop_env() {
            let mut d = Desktop::default();
            d.refresh(&mut Watch::new(
                Path::new(qrd_linux_procs::PROC),
                Path::new(LOGIND),
            ));
            if d.username == "root" {
                assert_eq!(d.home, "/root");
            } else {
                if !d.username.is_empty() {
                    let home = super::super::get_env_var("HOME");
                    if !home.is_empty() {
                        assert_eq!(d.home, home);
                    } else {
                        //
                    }
                }
            }
        }
    }
}

/// A session-bus idle-inhibit interface, tried in order; the first that answers wins.
/// `org.freedesktop.ScreenSaver` is absent on purpose: that is the one `keepawake` already tried.
struct SessionInhibitTarget {
    dest: &'static str,
    path: &'static str,
    iface: &'static str,
    /// GNOME takes `(app_id, xid, reason, flags)`; PowerManagement takes `(app, reason)`.
    gnome_shape: bool,
    uninhibit: &'static str,
}

/// `org.gnome.SessionManager.Inhibit` flag 8 = idle only; logout/switch-user/suspend would take
/// away actions the person at the machine should keep.
const GNOME_INHIBIT_IDLE: u32 = 8;

const SESSION_INHIBIT_TARGETS: &[SessionInhibitTarget] = &[
    // Measured on a GDM greeter: output held 129.9 s with the inhibit, 30.3 s without.
    SessionInhibitTarget {
        dest: "org.gnome.SessionManager",
        path: "/org/gnome/SessionManager",
        iface: "org.gnome.SessionManager",
        gnome_shape: true,
        uninhibit: "Uninhibit",
    },
    // What powerdevil and xfce4-power-manager implement. NOT tested here; costs one failed call
    // where absent, and the log below names every interface tried.
    SessionInhibitTarget {
        dest: "org.freedesktop.PowerManagement",
        path: "/org/freedesktop/PowerManagement/Inhibit",
        iface: "org.freedesktop.PowerManagement.Inhibit",
        gnome_shape: false,
        uninhibit: "UnInhibit",
    },
];

/// Idle inhibit for the case `keepawake` cannot serve: it inhibits `org.freedesktop.ScreenSaver`,
/// which a GDM greeter bus neither provides nor can activate, so its `create()` fails outright.
/// The connection is kept because the inhibit is bound to it: dropping it releases the inhibit.
struct SessionIdleInhibit {
    conn: dbus::blocking::Connection,
    target: &'static SessionInhibitTarget,
    cookie: u32,
}

impl SessionIdleInhibit {
    fn new(reason: &str) -> Option<Self> {
        let conn = match dbus::blocking::Connection::new_session() {
            Ok(conn) => conn,
            Err(err) => {
                log::info!("wakelock: no session bus for the idle inhibit fallback ({err})");
                return None;
            }
        };
        let app = crate::get_app_name();
        let mut refused = Vec::new();
        for target in SESSION_INHIBIT_TARGETS {
            let res: Result<(u32,), dbus::Error> = {
                let proxy =
                    conn.with_proxy(target.dest, target.path, std::time::Duration::from_secs(3));
                if target.gnome_shape {
                    // Inhibit(s app_id, u xid, s reason, u flags) -> u cookie; xid 0 = no window.
                    proxy.method_call(
                        target.iface,
                        "Inhibit",
                        (app.clone(), 0u32, reason.to_owned(), GNOME_INHIBIT_IDLE),
                    )
                } else {
                    proxy.method_call(target.iface, "Inhibit", (app.clone(), reason.to_owned()))
                }
            };
            match res {
                Ok((cookie,)) => {
                    log::info!(
                        "wakelock: holding a {} idle inhibit (cookie {cookie})",
                        target.dest
                    );
                    return Some(Self {
                        conn,
                        target,
                        cookie,
                    });
                }
                Err(err) => refused.push(format!("{}: {err}", target.dest)),
            }
        }
        // Name every interface tried and why it failed: on an untested desktop this log is what
        // turns "the screen still blanks" into a report naming the missing interface.
        log::info!(
            "wakelock: no session idle inhibitor answered, so the compositor may still blank this \
             screen ({})",
            refused.join("; ")
        );
        None
    }
}

impl Drop for SessionIdleInhibit {
    fn drop(&mut self) {
        let proxy = self.conn.with_proxy(
            self.target.dest,
            self.target.path,
            std::time::Duration::from_secs(3),
        );
        // Best effort: the session manager ties the inhibit to the caller's bus name, so dropping
        // `conn` below releases it even if this call does not get through.
        let res: Result<(), dbus::Error> =
            proxy.method_call(self.target.iface, self.target.uninhibit, (self.cookie,));
        if let Err(err) = res {
            log::debug!("wakelock: releasing the idle inhibit by closing the bus instead ({err})");
        }
    }
}

pub struct WakeLock(
    Option<keepawake::AwakeHandle>,
    Option<SessionIdleInhibit>,
    Option<crate::qrd_reboot_linux::SleepBlock>,
);

impl WakeLock {
    pub fn new(display: bool, idle: bool, sleep: bool) -> Self {
        match keepawake::Builder::new()
            .display(display)
            .idle(idle)
            .sleep(sleep)
            .create()
        {
            Ok(handle) => WakeLock(Some(handle), None, root_sleep_block()),
            Err(err) => {
                // Not `.ok()`: a discarded error is how a login screen ran with no inhibitor at
                // all and nobody noticed.
                log::info!("wakelock: keepawake could not take the inhibit ({err})");
                // keepawake asks for the ScreenSaver inhibit first and abandons the whole request
                // if it fails, losing the logind idle/sleep inhibits that stop the HOST suspending
                // mid-session. Re-ask without the display part: those are on the system bus.
                let system = if idle || sleep {
                    match keepawake::Builder::new()
                        .display(false)
                        .idle(idle)
                        .sleep(sleep)
                        .create()
                    {
                        Ok(handle) => Some(handle),
                        Err(err) => {
                            log::info!(
                                "wakelock: the logind idle/sleep inhibit did not come back \
                                 either ({err})"
                            );
                            None
                        }
                    }
                } else {
                    None
                };
                let session = if display {
                    SessionIdleInhibit::new("incoming session")
                } else {
                    None
                };
                WakeLock(system, session, root_sleep_block())
            }
        }
    }
}

/// The sleep block the user `--server` cannot take itself (qrd_reboot_linux::SleepBlock).
fn root_sleep_block() -> Option<crate::qrd_reboot_linux::SleepBlock> {
    (!is_root()).then(crate::qrd_reboot_linux::SleepBlock::new)
}

fn has_cmd(cmd: &str) -> bool {
    std::process::Command::new("which")
        .arg(cmd)
        .status()
        .map(|x| x.success())
        .unwrap_or_default()
}

pub fn run_cmds_privileged(cmds: &str) -> bool {
    crate::platform::gtk_sudo::run(vec![cmds]).is_ok()
}

/// Spawn the current executable after a delay.
///
/// # Security
/// The executable path is safely quoted using `shell_quote()` to prevent
/// command injection vulnerabilities. The `secs` parameter is a u32, so it
/// cannot contain malicious input.
///
/// # Arguments
/// * `secs` - Number of seconds to wait before spawning
pub fn run_me_with(secs: u32) {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            log::error!("Failed to get current exe: {}", e);
            return;
        }
    };

    // SECURITY: Use shell_quote to safely escape the executable path,
    // preventing command injection even if the path contains special characters.
    let exe_quoted = shell_quote(&exe.to_string_lossy());

    // Spawn a background process that sleeps and then executes.
    // The child process is automatically orphaned when parent exits,
    // and will be adopted by init (PID 1).
    Command::new(CMD_SH.as_str())
        .arg("-c")
        .arg(&format!("sleep {secs}; exec {exe_quoted}"))
        .spawn()
        .ok();
}

fn switch_service(stop: bool) -> String {
    // SECURITY: Use trusted home directory lookup via getpwuid instead of $HOME env var
    // to prevent confused-deputy attacks where an attacker manipulates environment variables.
    let home = get_home_dir_trusted()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    Config::set_option("stop-service".into(), if stop { "Y" } else { "" }.into());
    if !home.is_empty() && home != "/root" && !Config::get().is_empty() {
        let app_name_lower = crate::get_app_name().to_lowercase();
        let app_name0 = crate::get_app_name();
        let config_subdir = format!(".config/{}", app_name_lower);

        // SECURITY: Quote all paths to prevent shell injection from paths containing
        // spaces, semicolons, or other special characters.
        let src1 = shell_quote(&format!("{}/{}/{}.toml", home, config_subdir, app_name0));
        let src2 = shell_quote(&format!("{}/{}/{}2.toml", home, config_subdir, app_name0));
        let dst = shell_quote(&format!("/root/{}/", config_subdir));

        format!("cp -f {} {}; cp -f {} {};", src1, dst, src2, dst)
    } else {
        "".to_owned()
    }
}

pub fn uninstall_service(show_new_window: bool, _: bool) -> bool {
    if !has_cmd("systemctl") {
        // Failed when installed + flutter run + started by `show_new_window`.
        return false;
    }
    log::info!("Uninstalling service...");
    let cp = switch_service(true);
    let app_name = crate::get_app_name().to_lowercase();
    // This program itself, so it knows the argument; nothing if an upgrade has replaced it.
    let exe = std::env::current_exe().unwrap_or_default();
    let exe = shell_quote(&exe.to_string_lossy());
    // systemctl kill rustdesk --tray, execute cp first
    if !run_cmds_privileged(&crate::qrd_stop_service::linux_commands(
        &cp, &exe, &app_name,
    )) {
        Config::set_option("stop-service".into(), "".into());
        return true;
    }
    // systemctl stop will kill child processes, below may not be executed.
    if show_new_window {
        run_me_with(2);
    }
    exit_gui(0);
}

pub fn install_service() -> bool {
    let _installing = crate::platform::InstallingService::new();
    if !has_cmd("systemctl") {
        return false;
    }
    log::info!("Installing service...");
    let cp = switch_service(false);
    let app_name = crate::get_app_name().to_lowercase();
    if !run_cmds_privileged(&format!(
        "{cp} systemctl enable {app_name}; systemctl start {app_name};"
    )) {
        Config::set_option("stop-service".into(), "Y".into());
    }
    true
}

fn check_if_stop_service() {
    if Config::get_option("stop-service".into()) == "Y" {
        let app_name = crate::get_app_name().to_lowercase();
        allow_err!(run_cmds(&format!(
            "systemctl disable {app_name}; systemctl stop {app_name}"
        )));
    }
}

pub fn check_autostart_config() -> ResultType<()> {
    // SECURITY: Use trusted home directory lookup via getpwuid instead of $HOME env var
    // to prevent confused-deputy attacks where an attacker manipulates environment variables.
    let home = match get_home_dir_trusted() {
        Some(p) => p.to_string_lossy().to_string(),
        None => {
            log::warn!("Failed to get trusted home directory for autostart config check");
            return Ok(());
        }
    };
    let app_name = crate::get_app_name().to_lowercase();
    let path = format!("{home}/.config/autostart");
    let file = format!("{path}/{app_name}.desktop");
    // https://github.com/rustdesk/rustdesk/issues/4863
    std::fs::remove_file(&file).ok();
    /*
        std::fs::create_dir_all(&path).ok();
        if !Path::new(&file).exists() {
            // write text to the desktop file
            let mut file = std::fs::File::create(&file)?;
            file.write_all(
                format!(
                    "
    [Desktop Entry]
    Type=Application
    Exec={app_name} --tray
    NoDisplay=false
            "
                )
                .as_bytes(),
            )?;
        }
        */
    Ok(())
}

pub struct WallPaperRemover {
    old_path: String,
    old_path_dark: Option<String>, // ubuntu 22.04 light/dark theme have different uri
}

impl WallPaperRemover {
    pub fn new() -> ResultType<Self> {
        let start = std::time::Instant::now();
        let old_path = wallpaper::get().map_err(|e| anyhow!(e.to_string()))?;
        let old_path_dark = wallpaper::get_dark().ok();
        if old_path.is_empty() && old_path_dark.clone().unwrap_or_default().is_empty() {
            bail!("already solid color");
        }
        wallpaper::set_from_path("").map_err(|e| anyhow!(e.to_string()))?;
        wallpaper::set_dark_from_path("").ok();
        log::info!(
            "created wallpaper remover,  old_path: {:?}, old_path_dark: {:?}, elapsed: {:?}",
            old_path,
            old_path_dark,
            start.elapsed(),
        );
        Ok(Self {
            old_path,
            old_path_dark,
        })
    }

    pub fn support() -> bool {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        if wallpaper::gnome::is_compliant(&desktop) || desktop.as_str() == "XFCE" {
            return wallpaper::get().is_ok();
        }
        false
    }
}

impl Drop for WallPaperRemover {
    fn drop(&mut self) {
        allow_err!(wallpaper::set_from_path(&self.old_path).map_err(|e| anyhow!(e.to_string())));
        if let Some(old_path_dark) = &self.old_path_dark {
            allow_err!(wallpaper::set_dark_from_path(old_path_dark.as_str())
                .map_err(|e| anyhow!(e.to_string())));
        }
    }
}

#[inline]
pub fn is_x11() -> bool {
    *IS_X11
}

#[inline]
pub fn is_selinux_enforcing() -> bool {
    match run_cmds("getenforce") {
        Ok(output) => output.trim() == "Enforcing",
        Err(_) => match run_cmds("sestatus") {
            Ok(output) => {
                for line in output.lines() {
                    if line.contains("Current mode:") {
                        return line.contains("enforcing");
                    }
                }
                false
            }
            Err(_) => false,
        },
    }
}

/// Get the app ID for shortcuts inhibitor permission.
/// Returns different ID based on whether running in Flatpak or native.
/// The ID must match the installed .desktop filename, as GNOME Shell's
/// inhibitShortcutsDialog uses `Shell.WindowTracker.get_window_app(window).get_id()`.
fn get_shortcuts_inhibitor_app_id() -> String {
    if is_flatpak() {
        // In Flatpak, FLATPAK_ID is set automatically by the runtime to the app ID
        // (e.g., "com.rustdesk.RustDesk"). This is the most reliable source.
        // Fall back to constructing from app name if not available.
        match std::env::var("FLATPAK_ID") {
            Ok(id) if !id.is_empty() => format!("{}.desktop", id),
            _ => {
                let app_name = crate::get_app_name();
                format!("com.{}.{}.desktop", app_name.to_lowercase(), app_name)
            }
        }
    } else {
        format!("{}.desktop", crate::get_app_name().to_lowercase())
    }
}

const PERMISSION_STORE_DEST: &str = "org.freedesktop.impl.portal.PermissionStore";
const PERMISSION_STORE_PATH: &str = "/org/freedesktop/impl/portal/PermissionStore";
const PERMISSION_STORE_IFACE: &str = "org.freedesktop.impl.portal.PermissionStore";

/// Clear GNOME shortcuts inhibitor permission via D-Bus.
/// This allows the permission dialog to be shown again.
pub fn clear_gnome_shortcuts_inhibitor_permission() -> ResultType<()> {
    let app_id = get_shortcuts_inhibitor_app_id();
    log::info!(
        "Clearing shortcuts inhibitor permission for app_id: {}, is_flatpak: {}",
        app_id,
        is_flatpak()
    );

    let conn = dbus::blocking::Connection::new_session()?;
    let proxy = conn.with_proxy(
        PERMISSION_STORE_DEST,
        PERMISSION_STORE_PATH,
        std::time::Duration::from_secs(3),
    );

    // DeletePermission(s table, s id, s app) -> ()
    let result: Result<(), dbus::Error> = proxy.method_call(
        PERMISSION_STORE_IFACE,
        "DeletePermission",
        ("gnome", "shortcuts-inhibitor", app_id.as_str()),
    );

    match result {
        Ok(()) => {
            log::info!("Successfully cleared GNOME shortcuts inhibitor permission");
            Ok(())
        }
        Err(e) => {
            let err_name = e.name().unwrap_or("");
            // If the permission doesn't exist, that's also fine
            if err_name == "org.freedesktop.portal.Error.NotFound"
                || err_name == "org.freedesktop.DBus.Error.UnknownObject"
                || err_name == "org.freedesktop.DBus.Error.ServiceUnknown"
            {
                log::info!(
                    "GNOME shortcuts inhibitor permission was not set ({})",
                    err_name
                );
                Ok(())
            } else {
                bail!("Failed to clear permission: {}", e)
            }
        }
    }
}

/// Check if GNOME shortcuts inhibitor permission exists.
pub fn has_gnome_shortcuts_inhibitor_permission() -> bool {
    let app_id = get_shortcuts_inhibitor_app_id();

    let conn = match dbus::blocking::Connection::new_session() {
        Ok(c) => c,
        Err(e) => {
            log::debug!("Failed to connect to session bus: {}", e);
            return false;
        }
    };
    let proxy = conn.with_proxy(
        PERMISSION_STORE_DEST,
        PERMISSION_STORE_PATH,
        std::time::Duration::from_secs(3),
    );

    // Lookup(s table, s id) -> (a{sas} permissions, v data)
    // We only need the permissions dict; check if app_id is a key.
    let result: Result<
        (
            std::collections::HashMap<String, Vec<String>>,
            dbus::arg::Variant<Box<dyn dbus::arg::RefArg>>,
        ),
        dbus::Error,
    > = proxy.method_call(
        PERMISSION_STORE_IFACE,
        "Lookup",
        ("gnome", "shortcuts-inhibitor"),
    );

    match result {
        Ok((permissions, _)) => {
            let found = permissions.contains_key(&app_id);
            log::debug!(
                "Shortcuts inhibitor permission lookup: app_id={}, found={}, keys={:?}",
                app_id,
                found,
                permissions.keys().collect::<Vec<_>>()
            );
            found
        }
        Err(e) => {
            log::debug!("Failed to query shortcuts inhibitor permission: {}", e);
            false
        }
    }
}

#[cfg(test)]
mod qrd_block_input_tests {
    use super::block_input_result;

    #[test]
    fn blocking_on_is_reported_as_failed_until_implemented() {
        let (ok, msg) = block_input_result(true);
        assert!(!ok, "must not claim local input is blocked");
        assert!(!msg.is_empty());
    }

    #[test]
    fn blocking_off_succeeds() {
        assert_eq!(block_input_result(false), (true, String::new()));
    }
}
