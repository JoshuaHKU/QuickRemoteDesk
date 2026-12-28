#![windows_subsystem = "windows"]

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use bin_reader::BinaryReader;

pub mod bin_reader;
#[cfg(windows)]
mod ui;

#[cfg(windows)]
const APP_METADATA: &[u8] = include_bytes!("../app_metadata.toml");
#[cfg(not(windows))]
const APP_METADATA: &[u8] = &[];
const APP_METADATA_CONFIG: &str = "meta.toml";
const WRITE_TRIES: u32 = 10;
const META_LINE_PREFIX_TIMESTAMP: &str = "timestamp = ";
// QRDesk (doc 29, 29a): unpacked to %LOCALAPPDATA%\qrdesk, no longer the
// upstream name (which a real RustDesk installer also uses).
const APP_PREFIX: &str = "qrdesk";
/// Where an update is unpacked when the files in `APP_PREFIX` are in use: by an installer of an
/// earlier update that hangs, say. The new program then sees to that one itself.
///
/// 升级时 `APP_PREFIX` 里的文件被占用（例如上一次升级的安装程序卡住了），就解包到这里，由新程序
/// 自己去处理卡住的那个。
const UPDATE_PREFIX: &str = "qrdesk-update";
/// Where builds up to 47 unpacked to; removed when it is ours.
const LEGACY_APP_PREFIX: &str = "rustdesk";
const APPNAME_RUNTIME_ENV_KEY: &str = "RUSTDESK_APPNAME";
#[cfg(windows)]
const SET_FOREGROUND_WINDOW_ENV_KEY: &str = "SET_FOREGROUND_WINDOW";

fn is_timestamp_matches(dir: &Path, ts: &mut u64) -> bool {
    let Ok(app_metadata) = std::str::from_utf8(APP_METADATA) else {
        return true;
    };
    for line in app_metadata.lines() {
        if line.starts_with(META_LINE_PREFIX_TIMESTAMP) {
            if let Ok(stored_ts) = line.replace(META_LINE_PREFIX_TIMESTAMP, "").parse::<u64>() {
                *ts = stored_ts;
                break;
            }
        }
    }
    if *ts == 0 {
        return true;
    }

    if let Ok(content) = std::fs::read_to_string(dir.join(APP_METADATA_CONFIG)) {
        for line in content.lines() {
            if line.starts_with(META_LINE_PREFIX_TIMESTAMP) {
                if let Ok(stored_ts) = line.replace(META_LINE_PREFIX_TIMESTAMP, "").parse::<u64>() {
                    return *ts == stored_ts;
                }
            }
        }
    }
    false
}

/// Removes the unpack directory of builds up to 47 -- only when it is ours:
/// it has our `meta.toml` and our executable, so a real RustDesk user's
/// directory of the same name is left alone.
fn remove_legacy_dir(legacy: &Path, exe: &str) {
    if legacy_dir_is_ours(legacy, exe) {
        let _ = std::fs::remove_dir_all(legacy);
    }
}

fn legacy_dir_is_ours(legacy: &Path, exe: &str) -> bool {
    !exe.is_empty()
        && !exe.to_ascii_lowercase().contains("rustdesk")
        && legacy.join(APP_METADATA_CONFIG).is_file()
        && legacy.join(exe).is_file()
}

fn write_meta(dir: &Path, ts: u64) {
    let meta_file = dir.join(APP_METADATA_CONFIG);
    if ts != 0 {
        let content = format!("{}{}", META_LINE_PREFIX_TIMESTAMP, ts);
        // Ignore is ok here
        let _ = std::fs::write(meta_file, content);
    }
}

fn setup(
    reader: BinaryReader,
    dir: Option<PathBuf>,
    clear: bool,
    _args: &Vec<String>,
    _ui: &mut bool,
) -> Option<PathBuf> {
    let mut dir = if let Some(dir) = dir {
        dir
    } else {
        // home dir
        if let Some(dir) = dirs::data_local_dir() {
            remove_legacy_dir(&dir.join(LEGACY_APP_PREFIX), &reader.exe);
            dir.join(APP_PREFIX)
        } else {
            eprintln!("not found data local dir");
            return None;
        }
    };

    let mut ts = 0;
    if clear || !is_timestamp_matches(&dir, &mut ts) {
        #[cfg(windows)]
        if _args.is_empty() {
            *_ui = true;
            ui::setup();
        }
        std::fs::remove_dir_all(&dir).ok();
    }
    let other = dir.with_file_name(UPDATE_PREFIX);
    let mut unpacked = write_files(&reader, &dir);
    if unpacked.is_err() {
        // Without `meta.toml` the next start unpacks everything anew.
        let _ = std::fs::remove_file(dir.join(APP_METADATA_CONFIG));
    }
    remove_unless_running(&other, &reader.exe);
    if unpacked.is_err() && _args.first().is_some_and(|a| a == "--update") {
        unpacked = write_files(&reader, &other);
        dir = other;
    }
    if let Err(e) = unpacked {
        eprintln!("{e}");
        #[cfg(windows)]
        if _args.is_empty() {
            win::tell_unpack_failed(&e);
        }
        return None;
    }
    write_meta(&dir, ts);
    #[cfg(windows)]
    win::copy_runtime_broker(&dir);
    #[cfg(linux)]
    reader.configure_permission(&dir);
    Some(dir.join(&reader.exe))
}

/// What the user is told when the package cannot be opened: why, whether the installed QRDesk is
/// affected, and what to do. No translations here, so both languages.
#[cfg(any(windows, test))]
fn unpack_failed_text(e: &str) -> String {
    format!(
        "这个安装包没能打开，因为它的文件没有全部写到这台电脑上。\n原因：{e}\n\n\
         已经安装的 QRDesk 没有任何改动，可以照常使用。\n\n\
         接下来：确认系统盘至少有 500 MB 可用空间，然后重新打开安装包。如果仍然打不开，\
         请重启电脑，或重新下载安装包后再试。\n\n\
         ----------\n\n\
         This package did not open, because not all of its files could be written to this \
         computer.\nReason: {e}\n\n\
         A QRDesk that is already installed has not been changed and works as before.\n\n\
         What to do: make sure the system drive has at least 500 MB free, then open the package \
         again. If it still does not open, restart the computer, or download the package again."
    )
}

/// The program file cannot be removed while it runs; the rest is then left, too.
fn remove_unless_running(dir: &Path, exe: &str) {
    let exe = dir.join(exe);
    if !exe.exists() || std::fs::remove_file(&exe).is_ok() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Unpacks every file. One that is in use for a moment (by a program that is ending, or a virus
/// scanner) is tried again for a few seconds.
fn write_files(reader: &BinaryReader, dir: &Path) -> Result<(), String> {
    for file in reader.files.iter() {
        let mut tries = 0;
        while let Err(e) = file.write_to_file(dir) {
            tries += 1;
            if tries >= WRITE_TRIES {
                return Err(format!("{}: {e}", file.path));
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    Ok(())
}

fn use_null_stdio() -> bool {
    #[cfg(windows)]
    {
        // When running in CMD on Windows 7, using Stdio::inherit() with spawn returns an "invalid handle" error.
        // Since using Stdio::null() didn’t cause any issues, and determining whether the program is launched from CMD or by double-clicking would require calling more APIs during startup, we also use Stdio::null() when launched by double-clicking on Windows 7.
        let is_windows_7 = is_windows_7();
        println!("is windows7: {}", is_windows_7);
        return is_windows_7;
    }
    #[cfg(not(windows))]
    false
}

#[cfg(windows)]
fn is_windows_7() -> bool {
    use windows::Wdk::System::SystemServices::RtlGetVersion;
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

    unsafe {
        let mut version_info = OSVERSIONINFOW::default();
        version_info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;

        if RtlGetVersion(&mut version_info).is_ok() {
            // Windows 7 is version 6.1
            println!(
                "Windows version: {}.{}",
                version_info.dwMajorVersion, version_info.dwMinorVersion
            );
            return version_info.dwMajorVersion == 6 && version_info.dwMinorVersion == 1;
        }
    }
    false
}

fn execute(path: PathBuf, args: Vec<String>, _ui: bool) {
    println!("executing {}", path.display());
    // setup env
    let exe = std::env::current_exe().unwrap_or_default();
    let exe_name = exe.file_name().unwrap_or_default();
    // run executable
    let mut cmd = Command::new(path);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(winapi::um::winbase::CREATE_NO_WINDOW);
        if _ui {
            cmd.env(SET_FOREGROUND_WINDOW_ENV_KEY, "1");
        }
    }

    cmd.env(APPNAME_RUNTIME_ENV_KEY, exe_name);
    if use_null_stdio() {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    } else {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }
    let _child = cmd.spawn();

    #[cfg(windows)]
    if _ui {
        match _child {
            Ok(child) => unsafe {
                winapi::um::winuser::AllowSetForegroundWindow(child.id() as u32);
            },
            Err(e) => {
                eprintln!("{:?}", e);
            }
        }
    }
}

fn main() {
    let mut args = Vec::new();
    let mut arg_exe = Default::default();
    let mut i = 0;
    for arg in std::env::args() {
        if i == 0 {
            arg_exe = arg.clone();
        } else {
            args.push(arg);
        }
        i += 1;
    }
    let click_setup = args.is_empty() && arg_exe.to_lowercase().ends_with("install.exe");
    #[cfg(windows)]
    let quick_support = args.is_empty() && win::is_quick_support_exe(&arg_exe);
    #[cfg(not(windows))]
    let quick_support = false;

    let mut ui = false;
    let reader = BinaryReader::default();
    if let Some(exe) = setup(
        reader,
        None,
        click_setup || args.contains(&"--silent-install".to_owned()),
        &args,
        &mut ui,
    ) {
        if click_setup {
            args = vec!["--install".to_owned()];
        } else if quick_support {
            args = vec!["--quick_support".to_owned()];
        }
        execute(exe, args, ui);
    } else {
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod win {
    use std::{fs, os::windows::process::CommandExt, path::Path, process::Command};

    // Used for privacy mode(magnifier impl).
    pub const RUNTIME_BROKER_EXE: &'static str = "C:\\Windows\\System32\\RuntimeBroker.exe";
    // Keep in sync with src/privacy_mode/win_topmost_window.rs (doc 29 T2).
    pub const WIN_TOPMOST_INJECTED_PROCESS_EXE: &'static str = "RuntimeBroker_qrdesk.exe";
    pub const LEGACY_INJECTED_PROCESS_EXE: &'static str = "RuntimeBroker_rustdesk.exe";

    pub(super) fn copy_runtime_broker(dir: &Path) {
        let src = RUNTIME_BROKER_EXE;
        let tgt = WIN_TOPMOST_INJECTED_PROCESS_EXE;
        let target_file = dir.join(tgt);
        if target_file.exists() {
            if let (Ok(src_file), Ok(tgt_file)) = (fs::read(src), fs::read(&target_file)) {
                let src_md5 = format!("{:x}", md5::compute(&src_file));
                let tgt_md5 = format!("{:x}", md5::compute(&tgt_file));
                if src_md5 == tgt_md5 {
                    return;
                }
            }
        }
        for exe in [WIN_TOPMOST_INJECTED_PROCESS_EXE, LEGACY_INJECTED_PROCESS_EXE] {
            let _allow_err = Command::new("taskkill")
                .args(&["/F", "/IM", exe])
                .creation_flags(winapi::um::winbase::CREATE_NO_WINDOW)
                .output();
        }
        let _allow_err = fs::remove_file(dir.join(LEGACY_INJECTED_PROCESS_EXE));
        let _allow_err = std::fs::copy(src, &format!("{}\\{}", dir.to_string_lossy(), tgt));
    }

    /// Started by a double click: there is nobody else to say why nothing opens.
    pub(super) fn tell_unpack_failed(e: &str) {
        use winapi::um::winuser::{MessageBoxW, MB_ICONERROR, MB_OK};
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let text = wide(&super::unpack_failed_text(e));
        let title = wide("QRDesk");
        // SAFETY: both texts end with a zero and live until the call returns.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }

    /// Check if the executable is a Quick Support version.
    /// Note: This function must be kept in sync with `src/core_main.rs`.
    #[inline]
    pub(super) fn is_quick_support_exe(exe: &str) -> bool {
        let exe = exe.to_lowercase();
        exe.contains("-qs-") || exe.contains("-qs.exe") || exe.contains("_qs.exe")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_unpack_failed_text_has_the_reason_in_both_languages() {
        let s = unpack_failed_text("disk full");
        assert_eq!(s.matches("disk full").count(), 2);
        assert!(!s.contains("  ") && !s.contains("， "));
    }

    #[test]
    fn qrd_unpack_an_update_goes_elsewhere_when_files_are_in_use() {
        let d = std::env::temp_dir().join(format!("qrd-unpack-other-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (usual, other) = (d.join(APP_PREFIX), d.join(UPDATE_PREFIX));
        let unpack = |args: &[&str]| {
            let reader = BinaryReader {
                files: vec![bin_reader::tests::file("QRDesk.exe", b"83")],
                exe: "QRDesk.exe".into(),
            };
            let args = args.iter().map(|a| a.to_string()).collect();
            setup(reader, Some(usual.clone()), false, &args, &mut false)
        };
        // Something that cannot be written over, as a file in use.
        let block = || std::fs::create_dir_all(usual.join("QRDesk.exe/x")).unwrap();
        // (Windows builds clear the directory first when its time stamp is another one.)
        write_meta(&usual, 1);
        block();
        if cfg!(not(windows)) {
            assert_eq!(unpack(&["--update"]), Some(other.join("QRDesk.exe")));
            assert_eq!(std::fs::read(other.join("QRDesk.exe")).unwrap(), b"83");
            // Not for anything else: it would go on beside the old one.
            assert_eq!(unpack(&["--version"]), None);
            std::fs::remove_dir_all(&usual).unwrap();
        }
        // The usual place again, and nothing is left of the other.
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("QRDesk.exe"), b"82").unwrap();
        assert_eq!(unpack(&["--update"]), Some(usual.join("QRDesk.exe")));
        assert!(!other.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_our_legacy_dir_is_removed() {
        let d = std::env::temp_dir().join(format!("qrd-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // A real RustDesk directory: no QRDesk.exe.
        std::fs::write(d.join(APP_METADATA_CONFIG), "timestamp = 1").unwrap();
        std::fs::write(d.join("rustdesk.exe"), b"x").unwrap();
        assert!(!legacy_dir_is_ours(&d, "QRDesk.exe"));
        assert!(!legacy_dir_is_ours(&d, "rustdesk.exe"));
        // Ours: meta.toml and QRDesk.exe.
        std::fs::write(d.join("QRDesk.exe"), b"x").unwrap();
        assert!(legacy_dir_is_ours(&d, "QRDesk.exe"));
        remove_legacy_dir(&d, "QRDesk.exe");
        assert!(!d.exists());
    }
}
