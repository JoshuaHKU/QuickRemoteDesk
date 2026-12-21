//! b50 (doc 32 plan A): Windows privacy mode drawn by the `--server` process
//! itself, like the macOS one: one full-screen, topmost, click-through popup
//! per monitor, excluded from capture (`WDA_EXCLUDEFROMCAPTURE`, Win10 2004+),
//! black or black with the notice text. Local input is blocked by
//! `win_input`. The windows live on their own thread with a message loop that
//! re-asserts topmost every 0.5 s and rebuilds them when the monitors change.
//!
//! Replaces upstream's "Mode 1" (`win_topmost_window`, which needs
//! `WindowInjection.dll`, never shipped by us). Limitation: an ordinary
//! topmost window sits below the z-order band the injected window got, so
//! the Start menu / Task Manager "always on top" could briefly show over it,
//! but local input is blocked so nobody at the computer can open them.
//!
//! The geometry helpers below are plain Rust and built on every platform so
//! they are unit-tested on the Mac too.
//!
//! Windows 隐私模式，由 `--server` 进程自己画：每个显示器一个置顶、鼠标可穿透的全屏窗口，
//! 排除在屏幕采集之外，全黑或带提示文字；本地输入由 `win_input` 拦截。窗口在单独的线程上，
//! 每 0.5 秒重新置顶，显示器变化时重建。
//!
//! 普通置顶窗口的层级低于开始菜单和任务管理器，它们可能短暂盖在上面；但本地输入已被
//! 拦截，机器旁的人打不开它们。

/// A screen rectangle in physical pixels (right / bottom exclusive, as `RECT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    /// A rectangle from its edges.
    pub fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }
    /// Width (negative if inverted).
    pub fn width(&self) -> i32 {
        self.right - self.left
    }
    /// Height (negative if inverted).
    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }
    /// No area: nothing to cover.
    pub fn is_empty(&self) -> bool {
        self.width() <= 0 || self.height() <= 0
    }
}

/// One window per distinct, non-empty monitor rectangle (cloned / mirrored
/// monitors report the same rectangle), in a stable order so two samples can
/// be compared to detect a display change.
pub(super) fn normalize_monitor_rects(rects: &[Rect]) -> Vec<Rect> {
    let mut v: Vec<Rect> = rects.iter().copied().filter(|r| !r.is_empty()).collect();
    v.sort();
    v.dedup();
    v
}

/// Notice font height in pixels for a monitor of this height: readable from a
/// distance, not huge on a 4K screen.
pub(super) fn notice_font_height(monitor_height: i32) -> i32 {
    (monitor_height / 20).clamp(20, 96)
}

/// The box the notice is word-wrapped in: the monitor with a 10 % margin left
/// and right, in window (client) coordinates.
pub(super) fn notice_text_box(width: i32, height: i32) -> Rect {
    let margin = width / 10;
    Rect::new(margin, 0, width - margin, height)
}

/// `text_height` (as measured by DrawText DT_CALCRECT) centred vertically
/// inside `bx`.
pub(super) fn center_vertically(bx: Rect, text_height: i32) -> Rect {
    let h = text_height.clamp(0, bx.height().max(0));
    let top = bx.top + (bx.height() - h) / 2;
    Rect::new(bx.left, top, bx.right, top + h)
}

#[cfg(windows)]
pub(super) use imp::{is_supported, PrivacyModeImpl};

#[cfg(windows)]
mod imp {
    use super::super::{
        win_input, PrivacyMode, PrivacyModeState, INVALID_PRIVACY_MODE_CONN_ID,
        PRIVACY_MODE_IMPL_WIN_NOTICE,
    };
    use super::*;
    use hbb_common::{allow_err, bail, log, ResultType};
    use std::{
        cell::RefCell,
        io::Error,
        mem::{size_of, zeroed},
        ptr::null_mut,
        sync::mpsc::{channel, Sender},
        thread::JoinHandle,
        time::Duration,
    };
    use winapi::{
        shared::{
            minwindef::{BOOL, DWORD, FALSE, LPARAM, LRESULT, TRUE, UINT, WPARAM},
            windef::{HBRUSH, HDC, HMONITOR, HWND, RECT},
        },
        um::{
            libloaderapi::{GetModuleHandleW, GetProcAddress},
            processthreadsapi::GetCurrentThreadId,
            wingdi::*,
            winuser::*,
        },
    };

    const WDA_EXCLUDEFROMCAPTURE: DWORD = 0x11;
    /// Thread message: take the windows down and end the thread.
    const WM_QRD_QUIT: UINT = WM_APP + 0x51;
    /// Thread message: the display changed, rebuild the windows.
    const WM_QRD_REBUILD: UINT = WM_APP + 0x52;
    /// How often topmost is re-asserted and the monitors are re-checked.
    const TOPMOST_INTERVAL_MS: UINT = 500;
    /// How long `turn_on_privacy` waits for the windows to come up.
    const START_TIMEOUT: Duration = Duration::from_secs(5);
    const CLASS_NAME: &str = "QRDeskPrivacyScreen";
    const WINDOW_NAME: &str = "QRDesk privacy screen";
    const TEXT_COLOR: u32 = 0x00E6E6E6; // COLORREF, light grey

    /// Whether this Windows can exclude a window from capture (10 2004+).
    pub fn is_supported() -> bool {
        // Same check as upstream's exclude-from-capture mode: Win10 2004.
        super::super::win_exclude_from_capture::is_supported()
    }

    /// NUL-terminated UTF-16 for the Win32 W functions.
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    thread_local! {
        /// The notice (NUL-terminated UTF-16) painted by this thread's
        /// windows; None for the black screen.
        static NOTICE: RefCell<Option<Vec<u16>>> = RefCell::new(None);
    }

    /// The window thread, as seen from the connection side.
    struct Worker {
        thread_id: DWORD,
        handle: Option<JoinHandle<()>>,
    }

    impl Worker {
        /// Starts the window thread and waits (up to `START_TIMEOUT`) until its
        /// windows are up; `notice` is the text to show, `None` for black.
        ///
        /// 启动窗口线程并等到窗口真的显示出来才返回；超时时丢掉接收端，迟到的线程会自己收拾
        /// 窗口，不会留下没人管的黑屏。
        fn start(notice: Option<String>) -> ResultType<Self> {
            let (tx, rx) = channel();
            let handle = std::thread::Builder::new()
                .name("qrd-privacy-screen".to_owned())
                .spawn(move || run(notice, tx))?;
            match rx.recv_timeout(START_TIMEOUT) {
                Ok(Ok(thread_id)) => Ok(Self {
                    thread_id,
                    handle: Some(handle),
                }),
                Ok(Err(e)) => {
                    let _ = handle.join();
                    Err(e)
                }
                // rx is dropped here: a late `ready` send then fails and the
                // thread tears its windows down by itself.
                Err(e) => bail!("privacy screen did not come up: {}", e),
            }
        }

        /// Tells the window thread to quit and joins it.
        ///
        /// 让窗口线程退出并等它结束，返回时窗口已经消失。
        fn stop(&mut self) {
            // SAFETY: only a thread id and numbers are passed; if the thread has gone, the call fails.
            // SAFETY：只传线程号和数值；线程已退出时调用失败，没有别的后果。
            unsafe {
                if FALSE == PostThreadMessageW(self.thread_id, WM_QRD_QUIT, 0, 0) {
                    log::error!(
                        "privacy screen: failed to post quit, error {}",
                        Error::last_os_error()
                    );
                }
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    impl Drop for Worker {
        fn drop(&mut self) {
            if self.handle.is_some() {
                self.stop();
            }
        }
    }

    /// Privacy mode "black screen" / "notice" (by `impl_key`) drawn by this
    /// process; `conn_id` is the connection that turned it on.
    pub struct PrivacyModeImpl {
        impl_key: String,
        conn_id: i32,
        worker: Option<Worker>,
    }

    impl PrivacyModeImpl {
        /// Off, for the mode named `impl_key`.
        pub fn new(impl_key: &str) -> Self {
            Self {
                impl_key: impl_key.to_owned(),
                conn_id: INVALID_PRIVACY_MODE_CONN_ID,
                worker: None,
            }
        }

        /// Takes the windows down, if up.
        fn stop_windows(&mut self) {
            if let Some(mut w) = self.worker.take() {
                w.stop();
            }
        }
    }

    impl PrivacyMode for PrivacyModeImpl {
        fn is_async_privacy_mode(&self) -> bool {
            false
        }

        fn init(&self) -> ResultType<()> {
            Ok(())
        }

        fn clear(&mut self) {
            allow_err!(self.turn_off_privacy(self.conn_id, None));
            self.stop_windows();
        }

        /// Windows first, input hook second; if the hook fails the windows go down again, so the mode
        /// is never half on.
        ///
        /// 先显示窗口，再装输入钩子；钩子失败就把窗口收掉，不会只开一半。
        fn turn_on_privacy(&mut self, conn_id: i32) -> ResultType<bool> {
            if self.check_on_conn_id(conn_id)? {
                return Ok(true);
            }
            let notice = if self.impl_key == PRIVACY_MODE_IMPL_WIN_NOTICE {
                Some(super::super::privacy_notice_text())
            } else {
                None
            };
            self.stop_windows();
            let worker = Worker::start(notice)?;
            // Switching black <-> notice in one session: the previous mode's
            // hook thread may still be on its way out.
            if !win_input::wait_unhooked(1_000) {
                log::warn!("privacy screen: previous input hook still active");
            }
            if let Err(e) = win_input::hook() {
                drop(worker);
                return Err(e);
            }
            self.worker = Some(worker);
            self.conn_id = conn_id;
            log::info!(
                "privacy mode on for conn {} ({})",
                conn_id,
                if self.impl_key == PRIVACY_MODE_IMPL_WIN_NOTICE {
                    "notice"
                } else {
                    "black"
                }
            );
            Ok(true)
        }

        /// May run on the hook thread itself (Ctrl+P at the machine), so it must not wait for it.
        ///
        /// 可能就运行在钩子线程上（本地按 Ctrl+P），所以不能等钩子线程退出，否则会等待自己。
        fn turn_off_privacy(
            &mut self,
            conn_id: i32,
            state: Option<PrivacyModeState>,
        ) -> ResultType<()> {
            self.check_off_conn_id(conn_id)?;
            // Not waited for: this may run on the hook thread itself (Ctrl+P).
            allow_err!(win_input::unhook());
            self.stop_windows();
            if self.conn_id != INVALID_PRIVACY_MODE_CONN_ID {
                if let Some(state) = state {
                    allow_err!(super::super::set_privacy_mode_state(
                        self.conn_id,
                        state,
                        self.impl_key.clone(),
                        1_000
                    ));
                }
                log::info!("privacy mode off for conn {}", self.conn_id);
                self.conn_id = INVALID_PRIVACY_MODE_CONN_ID;
            }
            Ok(())
        }

        fn pre_conn_id(&self) -> i32 {
            self.conn_id
        }

        fn get_impl_key(&self) -> &str {
            &self.impl_key
        }
    }

    impl Drop for PrivacyModeImpl {
        fn drop(&mut self) {
            self.clear();
        }
    }

    // ---- window thread ----

    /// Physical pixels on mixed-DPI setups. Looked up at run time:
    /// SetThreadDpiAwarenessContext is Win10 1607+, and a static import would
    /// stop the exe from loading on older systems.
    ///
    /// # Safety
    /// Changes the calling thread only. `F` has to match the signature of
    /// `SetThreadDpiAwarenessContext`.
    ///
    /// 只影响调用它的线程；`F` 的签名必须与该系统函数一致。
    unsafe fn set_per_monitor_dpi_aware() {
        let user32 = wide("user32.dll");
        let m = GetModuleHandleW(user32.as_ptr());
        if m.is_null() {
            return;
        }
        let f = GetProcAddress(m, b"SetThreadDpiAwarenessContext\0".as_ptr() as _);
        if f.is_null() {
            return;
        }
        type F = unsafe extern "system" fn(isize) -> isize;
        let f: F = std::mem::transmute(f);
        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
        f(-4);
    }

    /// `EnumDisplayMonitors` callback: appends each monitor's rectangle to the
    /// `Vec<Rect>` passed in `lparam`.
    ///
    /// # Safety
    /// `lparam` must be a `*mut Vec<Rect>` that nothing else uses during `EnumDisplayMonitors`.
    ///
    /// `lparam` 必须是 `*mut Vec<Rect>`，枚举期间没有别处使用它。
    unsafe extern "system" fn enum_monitor_proc(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let rects = &mut *(lparam as *mut Vec<Rect>);
        let mut mi: MONITORINFO = zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as _;
        if FALSE != GetMonitorInfoW(hmon, &mut mi) {
            let r = mi.rcMonitor;
            rects.push(Rect::new(r.left, r.top, r.right, r.bottom));
        }
        TRUE
    }

    /// The rectangles to cover, one per distinct monitor.
    fn monitor_rects() -> Vec<Rect> {
        let mut rects: Vec<Rect> = Vec::new();
        // SAFETY: the callback runs during this call only, and `rects` is a live local not used
        // otherwise meanwhile.
        // SAFETY：回调只在本次调用期间运行，`rects` 有效且没有别处使用。
        unsafe {
            EnumDisplayMonitors(
                null_mut(),
                null_mut(),
                Some(enum_monitor_proc),
                &mut rects as *mut Vec<Rect> as LPARAM,
            );
        }
        normalize_monitor_rects(&rects)
    }

    /// `WM_PAINT`: fills the window black and, in notice mode, draws the notice
    /// centred in its text box.
    ///
    /// # Safety
    /// Only from `wnd_proc`, for a `WM_PAINT` of `hwnd`, on the thread that owns it.
    ///
    /// 只能由 `wnd_proc` 在处理 `hwnd` 的 `WM_PAINT` 时、在窗口所属线程上调用。
    unsafe fn paint(hwnd: HWND) {
        let mut ps: PAINTSTRUCT = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc.is_null() {
            return;
        }
        let mut rc: RECT = zeroed();
        GetClientRect(hwnd, &mut rc);
        FillRect(hdc, &rc, GetStockObject(BLACK_BRUSH as _) as HBRUSH);
        NOTICE.with(|n| {
            let n = n.borrow();
            let Some(text) = n.as_ref() else {
                return;
            };
            let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
            let face = wide("Segoe UI");
            let font = CreateFontW(
                -notice_font_height(h),
                0,
                0,
                0,
                FW_NORMAL,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_SWISS,
                face.as_ptr(),
            );
            let old = if font.is_null() {
                null_mut()
            } else {
                SelectObject(hdc, font as _)
            };
            SetTextColor(hdc, TEXT_COLOR);
            SetBkMode(hdc, TRANSPARENT as _);
            let bx = notice_text_box(w, h);
            let fmt = DT_CENTER | DT_WORDBREAK | DT_NOPREFIX;
            let mut calc = RECT {
                left: bx.left,
                top: bx.top,
                right: bx.right,
                bottom: bx.bottom,
            };
            DrawTextW(hdc, text.as_ptr(), -1, &mut calc, fmt | DT_CALCRECT);
            let out = center_vertically(bx, calc.bottom - calc.top);
            let mut out = RECT {
                left: out.left,
                top: out.top,
                right: out.right,
                bottom: out.bottom,
            };
            DrawTextW(hdc, text.as_ptr(), -1, &mut out, fmt);
            if !font.is_null() {
                SelectObject(hdc, old);
                DeleteObject(font as _);
            }
        });
        EndPaint(hwnd, &ps);
    }

    /// Window procedure: paints, never activates, ignores `WM_CLOSE`, and asks
    /// the thread to rebuild on a display change.
    ///
    /// # Safety
    /// Called by Windows only, on the window's thread.
    ///
    /// 只由 Windows 在窗口所属线程上调用。忽略 `WM_CLOSE`：只有我们自己能销毁它。
    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_PAINT => {
                paint(hwnd);
                0
            }
            WM_ERASEBKGND => 1,
            WM_MOUSEACTIVATE => MA_NOACTIVATE as _,
            // Nobody closes it but us (DestroyWindow).
            WM_CLOSE => 0,
            WM_DISPLAYCHANGE => {
                PostThreadMessageW(GetCurrentThreadId(), WM_QRD_REBUILD, 0, 0);
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    /// Puts the window back on top of the topmost band, without activating it.
    ///
    /// # Safety
    /// `hwnd` must be a window of this thread.
    ///
    /// `hwnd` 必须是本线程的窗口。
    unsafe fn bring_to_top(hwnd: HWND) {
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_SHOWWINDOW,
        );
    }

    /// Destroys every window in `windows` and empties it.
    ///
    /// # Safety
    /// On the window thread: Windows lets only the owner destroy a window.
    ///
    /// 必须在窗口线程上调用：Windows 只允许所属线程销毁窗口。
    unsafe fn destroy_all(windows: &mut Vec<HWND>) {
        for hwnd in windows.drain(..) {
            DestroyWindow(hwnd);
        }
    }

    /// One window per monitor. The capture exclusion is set before the window
    /// is shown; a window it cannot be set on is not shown at all.
    ///
    /// # Safety
    /// On the window thread, after the class was registered.
    ///
    /// 每个显示器一个窗口。先设置“排除采集”再显示；设置失败的窗口一律不显示，否则远程画面会
    /// 变黑。只能在窗口线程上、注册窗口类之后调用。
    unsafe fn create_windows(rects: &[Rect]) -> ResultType<Vec<HWND>> {
        if rects.is_empty() {
            bail!("No monitor found");
        }
        let hinst = GetModuleHandleW(null_mut());
        let class = wide(CLASS_NAME);
        let title = wide(WINDOW_NAME);
        let mut windows = Vec::new();
        for r in rects {
            let hwnd = CreateWindowExW(
                // Layered + transparent: clicks from the remote side go
                // through to the desktop below. No activation, no taskbar.
                WS_EX_TOPMOST
                    | WS_EX_TOOLWINDOW
                    | WS_EX_NOACTIVATE
                    | WS_EX_LAYERED
                    | WS_EX_TRANSPARENT,
                class.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                r.left,
                r.top,
                r.width(),
                r.height(),
                null_mut(),
                null_mut(),
                hinst,
                null_mut(),
            );
            if hwnd.is_null() {
                let e = Error::last_os_error();
                destroy_all(&mut windows);
                bail!("CreateWindowExW failed: {}", e);
            }
            windows.push(hwnd);
            SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
            if FALSE == SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) {
                let e = Error::last_os_error();
                destroy_all(&mut windows);
                bail!("SetWindowDisplayAffinity failed: {}", e);
            }
        }
        for &hwnd in &windows {
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            bring_to_top(hwnd);
            UpdateWindow(hwnd);
        }
        Ok(windows)
    }

    /// The window thread: registers the class, creates the windows, reports its
    /// thread id on `ready`, then runs the message loop (re-asserting topmost,
    /// rebuilding on monitor changes) until `WM_QRD_QUIT`.
    ///
    /// 窗口线程：任何时候结束都先收掉窗口；调用方已经放弃等待时也自行退出。
    fn run(notice: Option<String>, ready: Sender<ResultType<DWORD>>) {
        // SAFETY: everything here runs on this thread, which owns the windows; `class` and `wc` outlive
        // the registration call and the class is unregistered before they go; messages are read into
        // the local `msg`.
        // SAFETY：这里的调用都在拥有窗口的本线程上；`class`、`wc` 在注册期间有效，退出前注销窗口类；
        // 消息读入局部变量 `msg`。
        unsafe {
            set_per_monitor_dpi_aware();
            NOTICE.with(|n| *n.borrow_mut() = notice.as_deref().map(wide));
            let hinst = GetModuleHandleW(null_mut());
            let class = wide(CLASS_NAME);
            let mut wc: WNDCLASSEXW = zeroed();
            wc.cbSize = size_of::<WNDCLASSEXW>() as _;
            wc.lpfnWndProc = Some(wnd_proc);
            wc.hInstance = hinst;
            wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
            wc.hbrBackground = GetStockObject(BLACK_BRUSH as _) as HBRUSH;
            wc.lpszClassName = class.as_ptr();
            // A class left over from an earlier run on another thread is fine.
            RegisterClassExW(&wc);

            let mut rects = monitor_rects();
            let mut windows = match create_windows(&rects) {
                Ok(w) => w,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    UnregisterClassW(class.as_ptr(), hinst);
                    return;
                }
            };
            let timer = SetTimer(null_mut(), 0, TOPMOST_INTERVAL_MS, None);
            if ready.send(Ok(GetCurrentThreadId())).is_err() {
                // The caller gave up waiting; nobody would ever stop us.
                KillTimer(null_mut(), timer);
                destroy_all(&mut windows);
                UnregisterClassW(class.as_ptr(), hinst);
                return;
            }
            drop(ready);
            log::info!("privacy screen up on {} monitor(s)", windows.len());

            let mut msg: MSG = zeroed();
            loop {
                let r = GetMessageW(&mut msg, null_mut(), 0, 0);
                if r == 0 || r == -1 {
                    break;
                }
                if msg.hwnd.is_null() {
                    match msg.message {
                        WM_QRD_QUIT => break,
                        WM_TIMER | WM_QRD_REBUILD => {
                            let now = monitor_rects();
                            if msg.message == WM_QRD_REBUILD || now != rects || windows.is_empty() {
                                log::info!(
                                    "privacy screen: monitors changed ({} -> {}), rebuilding",
                                    rects.len(),
                                    now.len()
                                );
                                destroy_all(&mut windows);
                                rects = now;
                                match create_windows(&rects) {
                                    Ok(w) => windows = w,
                                    // Tried again on the next tick.
                                    Err(e) => log::error!("privacy screen: {}", e),
                                }
                            } else {
                                for &hwnd in &windows {
                                    bring_to_top(hwnd);
                                }
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            KillTimer(null_mut(), timer);
            destroy_all(&mut windows);
            UnregisterClassW(class.as_ptr(), hinst);
            log::info!("privacy screen down");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_privacy_monitor_rects() {
        let a = Rect::new(0, 0, 1920, 1080);
        let b = Rect::new(-2560, -200, 0, 1240);
        // Duplicates (cloned monitors) and empty rects dropped, stable order.
        let v = normalize_monitor_rects(&[a, b, a, Rect::new(5, 5, 5, 100)]);
        assert_eq!(v, vec![b, a]);
        assert_eq!(
            normalize_monitor_rects(&[b, a]),
            normalize_monitor_rects(&[a, b])
        );
        assert!(normalize_monitor_rects(&[]).is_empty());
        assert_eq!(b.width(), 2560);
        assert_eq!(b.height(), 1440);
    }

    #[test]
    fn qrd_privacy_notice_layout() {
        assert_eq!(notice_font_height(1080), 54);
        assert_eq!(notice_font_height(2160), 96);
        assert_eq!(notice_font_height(300), 20);
        let bx = notice_text_box(1920, 1080);
        assert_eq!(bx, Rect::new(192, 0, 1728, 1080));
        let t = center_vertically(bx, 100);
        assert_eq!(t, Rect::new(192, 490, 1728, 590));
        // Taller than the box: clamped to it.
        assert_eq!(center_vertically(bx, 5000), bx);
        assert_eq!(center_vertically(bx, -3).height(), 0);
    }
}
