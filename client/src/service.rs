//! The macOS root background program `QRDesk.app/Contents/MacOS/service` (doc 74 A1).
//!
//! A small launcher: the code it runs is the core library of the same app bundle,
//! `Contents/Frameworks/liblibqrdesk.dylib`, entered through `qrd_service_main_v1`
//! (`src/qrd_service_entry.rs`). Before b81 the whole core was linked into this file a second
//! time (31 MB). Path, name, signing identity and command line are the same as before: the
//! LaunchDaemon, the update script and the IPC peer check all know this file by its path.
//!
//! It runs as root, so:
//! * the library is loaded by the absolute path derived from this executable, never searched
//!   for, and a symbolic link anywhere below the bundle is refused;
//! * `DYLD_*` variables, which can redirect even an absolute path, are removed by starting over
//!   without them, and the loaded entry point must lie in the expected file;
//! * the library must be of the same version and build, or nothing is started;
//! * linking the library normally is not an option: when it is missing, dyld kills the process
//!   before `main`, launchd starts it again every second and each time leaves a crash report.
//!
//! Only `std` and libSystem are used, so `release/test_service_launcher.py` can compile this
//! file alone.
//!
//! macOS 的 root 后台程序 `QRDesk.app/Contents/MacOS/service`（文档 74 A1）。
//!
//! 它只是一个很小的启动程序：真正运行的是同一应用包里的核心库
//! `Contents/Frameworks/liblibqrdesk.dylib`，入口是 `qrd_service_main_v1`
//! （`src/qrd_service_entry.rs`）。b81 以前，整份核心在这里又静态链接了一遍（31 MB）。路径、
//! 名称、签名身份和命令行都与以前相同：LaunchDaemon、更新脚本和 IPC 对端核对都按路径认这个文件。
//!
//! 它以 root 运行，所以：
//! * 按本程序所在位置推出库的绝对路径再加载，从不搜索；包内路径上有符号链接就拒绝；
//! * `DYLD_*` 环境变量连绝对路径也能改道，所以先去掉它们重新启动自己；加载后还要核对入口确实
//!   在预期的那个文件里；
//! * 库的版本和 build 必须与本程序相同，否则什么都不启动；
//! * 不能用普通链接：库缺失时 dyld 会在 `main` 之前结束进程，launchd 每秒重启一次，每次都留下
//!   崩溃报告。
//!
//! 只用 `std` 和 libSystem，`release/test_service_launcher.py` 才能单独编译这个文件。

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    std::process::exit(launcher::run());
}

#[cfg(target_os = "macos")]
mod launcher {
    use std::{
        ffi::{c_char, c_int, c_void, CStr, CString, OsStr},
        os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
        path::{Path, PathBuf},
        time::Duration,
    };

    const LIBRARY: &str = "liblibqrdesk.dylib";
    const ENTRY: &str = "qrd_service_main_v1";
    /// Must equal `qrd_service_entry::VERSION`: both come from the same build.
    ///
    /// 必须等于 `qrd_service_entry::VERSION`：两者出自同一次编译。
    const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "+", env!("QRD_BUILD"));

    /// sysexits.h `EX_OSFILE`: the library is missing or cannot be loaded.
    ///
    /// sysexits.h 的 `EX_OSFILE`：库缺失或无法加载。
    const EXIT_LIBRARY: c_int = 72;

    /// The bundle may be in the middle of being replaced: look again for a few seconds before
    /// complaining. Then stay around before exiting, because launchd starts the daemon again
    /// after one second: together one log line a minute.
    ///
    /// 应用包可能正在被替换：先等几秒再看，仍不行才报错。报错后停留一阵再退出，因为 launchd 一秒
    /// 后就会重启它：合起来每分钟只写一行日志。
    const RETRIES: u32 = 10;
    const RETRY_EVERY: Duration = Duration::from_secs(1);
    const LINGER: Duration = Duration::from_secs(50);

    const RTLD_NOW: c_int = 0x2;
    const RTLD_GLOBAL: c_int = 0x8;

    #[repr(C)]
    struct DlInfo {
        fname: *const c_char,
        fbase: *mut c_void,
        sname: *const c_char,
        saddr: *mut c_void,
    }

    extern "C" {
        fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
        fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
        fn dlerror() -> *const c_char;
    }

    type Entry = unsafe extern "C" fn(version: *const c_char) -> c_int;

    pub fn run() -> c_int {
        if let Err(e) = drop_dyld_variables() {
            return fail(&e);
        }
        // With an argument (`--write-plists`, `--check-library`) a script waits for the answer.
        // 带参数时（`--write-plists`、`--check-library`）有脚本在等结果，不重试也不停留。
        let daemon = std::env::args_os().len() == 1;
        let mut left = if daemon { RETRIES } else { 0 };
        let entry = loop {
            match load() {
                Ok(entry) => break entry,
                Err(_) if left > 0 => {
                    left -= 1;
                    std::thread::sleep(RETRY_EVERY);
                }
                Err(e) => {
                    let code = fail(&e);
                    linger(daemon);
                    return code;
                }
            }
        };
        let version = CString::new(VERSION).unwrap_or_default();
        // SAFETY: `load` found the symbol in our own library; the `_v1` in its name stands for
        // this signature, and `version` outlives the call.
        let code = unsafe { entry(version.as_ptr()) };
        if code == 78 {
            // The library has said why on standard error.
            // 原因已由库写到标准错误。
            linger(daemon);
        }
        code
    }

    fn linger(daemon: bool) {
        if daemon {
            std::thread::sleep(LINGER);
        }
    }

    fn fail(why: &str) -> c_int {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        eprintln!("[{now}] service {VERSION}: {why}; reinstall QRDesk");
        EXIT_LIBRARY
    }

    /// Starts this program again without `DYLD_*` when any is set: they were read before
    /// `main`, so removing them here would be too late.
    ///
    /// 有 `DYLD_*` 时去掉它们再重新启动自己：dyld 在 `main` 之前就读过了，在这里删掉已经太晚。
    fn drop_dyld_variables() -> Result<(), String> {
        let names: Vec<_> = std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.as_bytes().starts_with(b"DYLD_"))
            .collect();
        if names.is_empty() {
            return Ok(());
        }
        let exe = std::env::current_exe().map_err(|e| format!("own path unknown: {e}"))?;
        let mut again = std::process::Command::new(exe);
        again.args(std::env::args_os().skip(1));
        for name in names {
            again.env_remove(name);
        }
        Err(format!("cannot restart without DYLD_*: {}", again.exec()))
    }

    /// `<bundle>/Contents/MacOS/service` -> `<bundle>/Contents/Frameworks/liblibqrdesk.dylib`.
    ///
    /// 由本程序的路径推出同一应用包里核心库的路径。
    fn library_path(exe: &Path) -> Result<PathBuf, String> {
        let macos = exe.parent().filter(|d| d.ends_with("Contents/MacOS"));
        let Some(contents) = macos.and_then(Path::parent) else {
            return Err(format!("{} is not inside an app bundle", exe.display()));
        };
        let path = contents.join("Frameworks").join(LIBRARY);
        // Equal only if neither `Frameworks` nor the file is a symbolic link.
        // 只有 `Frameworks` 和文件本身都不是符号链接时才相等。
        match std::fs::canonicalize(&path) {
            Ok(real) if real == path && real.is_file() => Ok(path),
            Ok(_) => Err(format!("{} is not a plain file", path.display())),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn load() -> Result<Entry, String> {
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("own path unknown: {e}"))?;
        let path = library_path(&exe)?;
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        let c_entry = CString::new(ENTRY).map_err(|e| e.to_string())?;
        // SAFETY: plain libSystem calls with NUL-terminated strings that outlive them; the
        // results are checked before use. RTLD_GLOBAL is what a linked library would get.
        unsafe {
            let handle = dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_GLOBAL);
            if handle.is_null() {
                return Err(last_error());
            }
            let entry = dlsym(handle, c_entry.as_ptr());
            if entry.is_null() {
                return Err(format!(
                    "{} has no {ENTRY}: not from the same build",
                    path.display()
                ));
            }
            let mut info: DlInfo = std::mem::zeroed();
            let found = dladdr(entry, &mut info) != 0 && !info.fname.is_null();
            if !found || !same_file(CStr::from_ptr(info.fname), &path) {
                return Err(format!(
                    "the entry point is not from {}, refused",
                    path.display()
                ));
            }
            Ok(std::mem::transmute::<*mut c_void, Entry>(entry))
        }
    }

    /// Whether dyld's name for the image it loaded and `path`, which `library_path` has already
    /// checked, are one file. dyld may spell it differently (`/System/Volumes/Data/...` and
    /// `/...` are the same place), so device and inode decide; a symbolic link never matches.
    ///
    /// dyld 报出的已加载文件与 `path`（`library_path` 已核对过）是不是同一个文件。同一位置可能有两
    /// 种写法（`/System/Volumes/Data/...` 与 `/...`），所以比较设备号和 inode；符号链接一律不算。
    fn same_file(loaded: &CStr, path: &Path) -> bool {
        let id = |p: &Path| {
            let m = std::fs::symlink_metadata(p).ok()?;
            m.is_file().then(|| (m.dev(), m.ino()))
        };
        let loaded = id(Path::new(OsStr::from_bytes(loaded.to_bytes())));
        loaded.is_some() && loaded == id(path)
    }

    /// dyld's own words on one line (it may write several).
    ///
    /// dyld 的错误说明，压成一行（原文可能有几行）。
    fn last_error() -> String {
        // SAFETY: the string dlerror returns stays valid until the next dl* call.
        let text = unsafe {
            let e = dlerror();
            if e.is_null() {
                return "dlopen failed".to_owned();
            }
            CStr::from_ptr(e).to_string_lossy().into_owned()
        };
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
}
