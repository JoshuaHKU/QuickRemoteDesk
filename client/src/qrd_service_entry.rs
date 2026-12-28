//! What the root `service` launcher (`src/service.rs`) runs inside this library (doc 74 A1).
//!
//! root 启动程序 `service`（`src/service.rs`）在本库中运行的内容（文档 74 A1）。

use std::ffi::{c_char, c_int, CStr};

/// Version and build of this library; the launcher passes its own, built the same way.
///
/// 本库的版本和 build；启动程序传来它自己的，写法相同。
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "+", env!("QRD_BUILD"));

/// sysexits.h `EX_CONFIG`: launcher and library are not from the same build.
///
/// sysexits.h 的 `EX_CONFIG`：启动程序与库不是同一个 build。
const EXIT_MISMATCH: c_int = 78;

#[derive(Debug, PartialEq)]
enum Action {
    CheckLibrary,
    WritePlists,
    Daemon,
}

/// Only the first argument counts, and anything unknown starts the daemon, as the `service`
/// of b80 and older did.
///
/// 只看第一个参数，不认识的一律启动后台，与 b80 及以前的 `service` 相同。
fn action(first_arg: Option<&str>) -> Action {
    match first_arg {
        Some("--check-library") => Action::CheckLibrary,
        Some("--write-plists") => Action::WritePlists,
        _ => Action::Daemon,
    }
}

/// Entry point for the launcher; returns the exit code. A mixed installation (a copy that
/// stopped half way) starts nothing. Changing the signature needs a new `_vN` name.
///
/// 启动程序的入口，返回退出码。两者不是同一 build（例如复制到一半）时什么都不启动。改动参数时必
/// 须换新的 `_vN` 名称。
///
/// # Safety
/// `launcher_version` is a NUL-terminated string that stays valid during the call.
///
/// `launcher_version` 必须是以 NUL 结尾、调用期间一直有效的字符串。
#[no_mangle]
pub unsafe extern "C" fn qrd_service_main_v1(launcher_version: *const c_char) -> c_int {
    // SAFETY: promised by the caller, see above.
    let launcher = unsafe { CStr::from_ptr(launcher_version) }.to_string_lossy();
    if launcher != VERSION {
        eprintln!("service {launcher}: the core library is {VERSION}, refused; reinstall QRDesk");
        return EXIT_MISMATCH;
    }
    let first_arg = std::env::args_os().nth(1);
    match action(first_arg.as_deref().and_then(|a| a.to_str())) {
        Action::CheckLibrary => println!("service library ok: {VERSION}"),
        Action::WritePlists => {
            if let Err(e) = crate::platform::write_plists() {
                eprintln!("Failed to write plists: {}", e);
                return 1;
            }
        }
        Action::Daemon => {
            crate::common::load_custom_client();
            hbb_common::init_log(false, "service");
            crate::start_os_service();
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_service_arguments() {
        assert_eq!(action(None), Action::Daemon);
        assert_eq!(action(Some("--check-library")), Action::CheckLibrary);
        assert_eq!(action(Some("--write-plists")), Action::WritePlists);
        assert_eq!(action(Some("--other")), Action::Daemon);
    }

    #[test]
    fn qrd_service_refuses_another_build() {
        for other in ["", "1.0.0", "1.0.0+0000"] {
            let v = std::ffi::CString::new(other).unwrap();
            // SAFETY: `v` is NUL-terminated and outlives the call.
            assert_eq!(unsafe { qrd_service_main_v1(v.as_ptr()) }, EXIT_MISMATCH);
        }
    }
}
