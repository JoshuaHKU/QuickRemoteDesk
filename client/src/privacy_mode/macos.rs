use super::{PrivacyMode, PrivacyModeState, NO_PHYSICAL_DISPLAYS};
use hbb_common::{anyhow::anyhow, bail, config::Config, log, ResultType};
use std::sync::atomic::{AtomicBool, Ordering};

extern "C" {
    fn MacSetPrivacyMode(on: bool) -> bool;
    /// True once after privacy was given up because a screen could not be covered.
    fn MacPrivacyModeTakeLost() -> bool;
    // legacy 1.6.0 (src/platform/macos.mm, macos_qrd.m).
    fn MacSetPrivacyUseGamma(use_gamma: bool);
    fn fr_privacy_physical_count() -> u32;
    fn fr_notice_show(
        text: *const std::os::raw::c_char,
        changed: extern "C" fn(ids: *const u32, n: u32),
    ) -> i32;
    fn fr_notice_hide();
    #[cfg(not(test))]
    fn fr_lock_screen() -> i32;
}

/// Upstream's mode: physical screens go black (gamma), local input is blocked.
pub const PRIVACY_MODE_IMPL: &str = "privacy_mode_impl_macos";
/// legacy 1.6.0: same, but the physical screens show a notice instead of
/// black. Offered as a second implementation so the upstream toolbar lists
/// both.
pub const PRIVACY_MODE_IMPL_NOTICE: &str = "privacy_mode_impl_macos_notice";

pub const OPT_LOCK_ON_END: &str = "qrd-privacy-lock-on-end";

/// Set by the connection right before it turns privacy mode off because the
/// session is over (normally or not), so that path locks the screen first.
///
/// 会话结束（无论是否正常）、关闭隐私模式之前由连接置位，让关闭流程先锁屏。
static SESSION_ENDING: AtomicBool = AtomicBool::new(false);

pub fn mark_session_ending() {
    SESSION_ENDING.store(true, Ordering::SeqCst);
}

pub struct PrivacyModeImpl {
    impl_key: String,
    conn_id: i32,
    notice: bool,
}

impl PrivacyModeImpl {
    pub fn new(impl_key: &str) -> Self {
        Self {
            impl_key: impl_key.to_owned(),
            conn_id: 0,
            notice: false,
        }
    }

    fn hide_notice(&mut self) {
        if self.notice {
            // SAFETY: takes no arguments; the C side hops to the main thread by itself.
            // SAFETY：没有参数；C 侧自己切到主线程执行。
            unsafe { fr_notice_hide() };
            scrap::sck::set_excluded_windows(Vec::new());
            self.notice = false;
        }
    }

    /// Lock before uncovering the screens, so nobody at the Mac sees the desktop
    /// the remote side left behind.
    ///
    /// On by default; only the option `N` turns it off.
    ///
    /// 先锁屏再露出屏幕，免得机器旁的人看到远程一方留下的桌面。默认开启，选项为 `N` 才关闭。
    fn lock_if_session_ended(&self) {
        let ending = SESSION_ENDING.swap(false, Ordering::SeqCst);
        if ending && self.conn_id != 0 && Config::get_option(OPT_LOCK_ON_END) != "N" {
            // SAFETY: takes no arguments; the private function is looked up at run time and checked.
            // SAFETY：没有参数；私有函数在运行时查找，找不到就换别的办法。
            #[cfg(not(test))]
            let r = unsafe { fr_lock_screen() };
            #[cfg(test)]
            let r = 0;
            log::info!("privacy mode: session ended, lock screen -> {}", r);
            // Give the lock screen a moment to come up before gamma is restored.
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
    }
}

/// The notice windows changed: the capturer has to leave these out. Called on the main thread,
/// first from inside `fr_notice_show` and later whenever a display comes or goes.
///
/// 提示窗口有变化：采集要排除这些窗口。在主线程调用，第一次在 `fr_notice_show` 之内，之后每次
/// 显示器增减时再调用。
extern "C" fn notice_windows_changed(ids: *const u32, n: u32) {
    let ids = if ids.is_null() || n == 0 {
        Vec::new()
    } else {
        // SAFETY: the C side passes `n` readable numbers that live until this returns.
        // SAFETY：C 侧传入 `n` 个可读的编号，在本函数返回之前有效。
        unsafe { std::slice::from_raw_parts(ids, n as usize) }.to_vec()
    };
    scrap::sck::set_excluded_windows(ids);
}

/// Doc 43 CP-04: the native side ended privacy mode by itself (once per time).
///
/// 原生一侧自己结束了隐私模式；每次只返回一次 true。
pub fn take_lost() -> bool {
    // SAFETY: takes no arguments; the C++ side locks its own state.
    // SAFETY：没有参数；C++ 侧自己加锁。
    unsafe { MacPrivacyModeTakeLost() }
}

impl PrivacyMode for PrivacyModeImpl {
    fn is_async_privacy_mode(&self) -> bool {
        false
    }

    fn init(&self) -> ResultType<()> {
        Ok(())
    }

    fn clear(&mut self) {
        unsafe {
            MacSetPrivacyMode(false);
        }
        self.hide_notice();
        self.conn_id = 0;
    }

    fn turn_on_privacy(&mut self, conn_id: i32) -> ResultType<bool> {
        if self.check_on_conn_id(conn_id)? {
            return Ok(true);
        }
        // A Mac whose only screens are QRDesk virtual displays has nothing a
        // passer-by could see (mac-1 without its monitor).
        // SAFETY: takes no arguments.
        if unsafe { fr_privacy_physical_count() } == 0 {
            bail!(NO_PHYSICAL_DISPLAYS);
        }
        // A notice window needs the user's GUI session; at the login window the
        // agent runs as root, so fall back to black there.
        let want_notice = self.impl_key == PRIVACY_MODE_IMPL_NOTICE && !crate::platform::is_root();
        if want_notice {
            // Shared with the Windows notice screen (b50, doc 32).
            let text = super::privacy_notice_text();
            let c = std::ffi::CString::new(text).unwrap_or_default();
            // Any running capturer sees the window list change and rebuilds itself
            // with the new filter (scrap sck::Capturer::excluded_changed); that
            // also covers switching from black to notice inside one session.
            // SAFETY: `c` is NUL-terminated and outlives the call, which waits for the main thread and
            // copies the text; the callback is a plain function.
            // SAFETY：`c` 以 NUL 结尾，调用会等主线程做完并复制文字，期间一直有效；回调是普通函数。
            let n = unsafe { fr_notice_show(c.as_ptr(), notice_windows_changed) };
            if n <= 0 {
                bail!("Failed to show the privacy notice");
            }
            self.notice = true;
        }
        // SAFETY: only a flag is passed.
        unsafe { MacSetPrivacyUseGamma(!want_notice) };
        let success = unsafe { MacSetPrivacyMode(true) };
        if !success {
            self.hide_notice();
            return Err(anyhow!("Failed to turn on privacy mode"));
        }
        log::info!(
            "privacy mode on for conn {} ({})",
            conn_id,
            if want_notice { "notice" } else { "black" }
        );
        self.conn_id = conn_id;
        Ok(true)
    }

    /// The order matters: lock the screen, then restore the picture, then take the notice down.
    ///
    /// 顺序不能变：先锁屏，再恢复画面，最后撤下提示窗口。
    fn turn_off_privacy(
        &mut self,
        conn_id: i32,
        _state: Option<PrivacyModeState>,
    ) -> ResultType<()> {
        // Note: The `_state` parameter is intentionally ignored on macOS.
        // On Windows, it's used to notify the connection manager about privacy mode state changes
        // (see win_topmost_window.rs). macOS currently has a simpler single-mode implementation
        // without the need for such cross-component state synchronization.
        self.check_off_conn_id(conn_id)?;
        self.lock_if_session_ended();
        let success = unsafe { MacSetPrivacyMode(false) };
        self.hide_notice();
        if !success {
            return Err(anyhow!("Failed to turn off privacy mode"));
        }
        self.conn_id = 0;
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
        // Use the same cleanup logic as other code paths to keep conn_id consistent
        // and ensure all cleanup is centralized in one place.
        self.clear();
    }
}
