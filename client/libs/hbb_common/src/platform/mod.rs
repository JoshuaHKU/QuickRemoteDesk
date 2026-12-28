#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(not(debug_assertions))]
use crate::{config::Config, log};
#[cfg(not(debug_assertions))]
use std::process::exit;

#[cfg(not(debug_assertions))]
static mut GLOBAL_CALLBACK: Option<Box<dyn Fn()>> = None;

/// Set by the process that checks the hardware codecs. It exists so that a driver can crash without
/// harm; its crash must not switch the hardware codecs off for good, or the items that work are lost
/// with the one that does not.
///
/// 由检测硬件编解码的进程设置。这个进程就是为了让驱动崩溃时不影响别人；它崩溃不能把硬件编解码永久关掉，
/// 否则一项有问题，能用的也一起没了。
pub static CRASH_KEEPS_HWCODEC: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(not(debug_assertions))]
extern "C" fn breakdown_signal_handler(sig: i32) {
    // QRD (restart after crash): nothing below is async-signal-safe (allocation, logging,
    // config writes). If it faults again or deadlocks, the process must
    // still die *by a signal*, which launchd / the Windows service treat as
    // a crash and restart: a second SIGSEGV now takes the default action, and
    // on unix SIGALRM (default action: terminate) fires after 5 s.
    unsafe {
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        #[cfg(unix)]
        libc::alarm(5);
    }
    // QRD (usable crash stacks): release builds used to strip every symbol, so the names the
    // resolver returned were the nearest exported ones of whatever system
    // library was close (`_cg_event_tap_callback_internal`) -- and the
    // checks below switched hwcodec / rendering off on those names. Each
    // frame now carries its module and the offset inside it, which are
    // right whatever the symbols, and the checks look at modules only.
    let mut stack = vec![];
    let mut modules = vec![];
    backtrace::trace(|frame| {
        let (module, offset) = frame_module(frame);
        let mut name = String::new();
        backtrace::resolve_frame(frame, |symbol| {
            if name.is_empty() {
                if let Some(n) = symbol.name() {
                    name = n.to_string();
                }
            }
        });
        let base = module
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&module)
            .to_owned();
        stack.push(format!(
            "{:>2} {}+{:#x} ({:p}) {}",
            stack.len(),
            base,
            offset,
            frame.ip(),
            name
        ));
        modules.push(base);
        true // keep going to the next frame
    });
    let (software_render, mut no_hwcodec) = crash_config_hints(&modules);
    if CRASH_KEEPS_HWCODEC.load(std::sync::atomic::Ordering::Relaxed) {
        no_hwcodec = false;
    }
    let mut info = String::default();
    if software_render {
        Config::set_option("allow-always-software-render".to_string(), "Y".to_string());
        info = "Always use software rendering will be set.".to_string();
        log::info!("{}", info);
    }
    if no_hwcodec {
        Config::set_option("enable-hwcodec".to_string(), "N".to_string());
        info = "Perhaps hwcodec causing the crash, disable it first".to_string();
        log::info!("{}", info);
    }
    log::error!(
        "Got signal {} and exit. stack:\n{}",
        sig,
        stack.join("\n").to_string()
    );
    if !info.is_empty() {
        #[cfg(target_os = "linux")]
        linux::system_message(
            "QRDesk",
            &format!("Got signal {} and exit.{}", sig, info),
            true,
        )
        .ok();
    }
    unsafe {
        #[allow(static_mut_refs)]
        if let Some(callback) = &GLOBAL_CALLBACK {
            callback()
        }
    }
    // QRD (restart after crash): upstream exited with 0 here. The macOS LaunchAgent restarts
    // the agent only on an unsuccessful exit (KeepAlive.SuccessfulExit =
    // false), so a crashed host stayed offline until someone restarted it.
    // 128 + signal is what a shell reports for a process killed by `sig`.
    exit(128 + sig);
}

/// QRD (usable crash stacks): the module a frame's instruction pointer is in, and the offset
/// inside it. Offsets stay valid with stripped binaries: symbolise them
/// offline against the build's symbols.
#[cfg(not(debug_assertions))]
fn frame_module(frame: &backtrace::Frame) -> (String, usize) {
    let ip = frame.ip() as usize;
    #[cfg(unix)]
    unsafe {
        let mut info: libc::Dl_info = std::mem::zeroed();
        if libc::dladdr(ip as *const libc::c_void, &mut info) != 0 && !info.dli_fname.is_null() {
            let name = std::ffi::CStr::from_ptr(info.dli_fname)
                .to_string_lossy()
                .into_owned();
            return (name, ip.wrapping_sub(info.dli_fbase as usize));
        }
    }
    #[cfg(windows)]
    if let Some(base) = frame.module_base_address() {
        let mut buf = [0u16; 260];
        let n = unsafe {
            winapi::um::libloaderapi::GetModuleFileNameW(
                base as _,
                buf.as_mut_ptr(),
                buf.len() as _,
            )
        };
        return (
            String::from_utf16_lossy(&buf[..n as usize]),
            ip.wrapping_sub(base as usize),
        );
    }
    ("?".to_owned(), ip)
}

/// QRD (usable crash stacks): (force software rendering, disable hwcodec) for a crash whose
/// frames are in `modules` (file names). Decided by module, not by symbol
/// name: names in a stripped build are not trustworthy.
pub fn crash_config_hints(modules: &[String]) -> (bool, bool) {
    let has = |pats: &[&str]| {
        modules.iter().any(|m| {
            let m = m.to_ascii_lowercase();
            pats.iter().any(|p| m.contains(p))
        })
    };
    // Rendering: a Linux GPU driver / GTK / GL frame (upstream's
    // nouveau_pushbuf_kick, gdk_window_end_draw_frame, glGetString).
    let software_render =
        cfg!(target_os = "linux") && has(&["nouveau", "nvidia", "libgdk", "libgl"]);
    // Hardware codecs: NVIDIA (CUDA / NVENC / NVDEC), AMD AMF, Intel MFX.
    // AMD's Direct3D drivers too: D3D11VA decodes in them, without AMF. Flutter draws through the
    // same drivers; a crash below Flutter says nothing about the codecs.
    // 还有 AMD 的 Direct3D 驱动：D3D11VA 解码走的是它们，不经过 AMF。Flutter 绘制也用同一套驱动，
    // 堆栈里有 Flutter 的崩溃与编解码无关。
    let amd_d3d = has(&["atidxx", "amdxx", "amdxc", "atiumd"]) && !has(&["flutter_windows"]);
    let no_hwcodec = amd_d3d || has(&["nvidia", "nvcuda", "nvenc", "nvcuvid", "amfrt", "mfx"]);
    (software_render, no_hwcodec)
}

#[cfg(test)]
mod qrd_crash_tests {
    use super::crash_config_hints;

    #[test]
    fn crash_hints_follow_modules_not_symbols() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            crash_config_hints(&m(&[
                "liblibqrdesk.dylib",
                "CoreGraphics",
                "libsystem_kernel.dylib"
            ])),
            (false, false)
        );
        assert_eq!(
            crash_config_hints(&m(&["libqrdesk.dll", "nvcuda64.dll"])).1,
            true
        );
        assert_eq!(crash_config_hints(&m(&["amfrt64.dll"])).1, true);
        assert_eq!(crash_config_hints(&m(&["libmfxhw64.dll"])).1, true);
        for driver in ["atidxx64.dll", "amdxx64.dll", "amdxc64.dll", "atiumd6a.dll"] {
            let decoding = m(&["libqrdesk.dll", driver, "d3d11.dll", "libqrdesk.dll"]);
            assert!(crash_config_hints(&decoding).1, "{}", driver);
            let drawing = m(&["libqrdesk.dll", driver, "d3d11.dll", "flutter_windows.dll"]);
            assert!(!crash_config_hints(&drawing).1, "{}", driver);
        }
        assert_eq!(
            crash_config_hints(&m(&["libGL.so.1"])).0,
            cfg!(target_os = "linux")
        );
    }
}

#[cfg(not(debug_assertions))]
pub fn register_breakdown_handler<T>(callback: T)
where
    T: Fn() + 'static,
{
    unsafe {
        GLOBAL_CALLBACK = Some(Box::new(callback));
        libc::signal(libc::SIGSEGV, breakdown_signal_handler as _);
    }
}
