//! The switch "my other devices may restart or shut down this computer" (doc 72 §7.3).
//!
//! It is not an option: whoever can write the configuration (the controller's settings sync, the
//! server's push, a program of the user) must not be able to turn it on, so the name is not
//! looked at there at all. It is kept where only root or SYSTEM can write, and whatever is not
//! exactly as we write it counts as off: no file, another owner, a link, a text that cannot be
//! read.
//!
//! The only way to change it is `Data::QrdPowerSwitch`: `--server` checks the asking program and
//! that no remote session is open (for turning on), then has it written, and answers with what
//! it reads back. On Linux root's `--option` does that itself, by the same rules: `--server` runs
//! as the user there and cannot see which program a process of root is. A remote user with full
//! control of the desktop and an administrator's password can still turn it on: it prevents
//! accidents, it is no boundary against such a session.
//!
//! 开关“允许我的其他设备重启或关闭这台电脑”（文档 72 §7.3）。
//!
//! 它不是普通选项：能写配置的一方（控制端的设置同步、服务器推送、用户的某个程序）不得借此打开它，所以
//! 普通配置里同名的项一律不看。它保存在只有 root / SYSTEM 能写的地方；只要与我们写的不完全一致，就算
//! “关”：没有文件、属主不对、是链接、内容读不懂。
//!
//! 修改只有一条路：`Data::QrdPowerSwitch`。`--server` 核对请求的程序，并确认没有远程会话（从关改成开
//! 时），然后写入，应答里带回读的值。Linux 上由 root 运行的 `--option` 按同样的规则自己完成：那里的
//! `--server` 以普通用户运行，看不到 root 的进程是哪个程序。能完全控制桌面又有管理员密码的远程用户
//! 仍然能打开它：这里防的是误开，不是对这种会话的安全边界。

use hbb_common::log;
#[cfg(not(windows))]
use hbb_common::tokio;

/// Its name for `--option`. Never an entry of the configuration.
pub const NAME: &str = "allow-qrd-power";
/// Why it was not turned on.
pub const ERR_SESSION: &str = "remote_session";
pub const ERR_UNSUPPORTED: &str = "unsupported";
pub const ERR_WRITE: &str = "write_failed";
/// A running `--server` did not say whether it has a session.
#[cfg(not(windows))]
pub const ERR_NO_ANSWER: &str = "no_answer";

/// Whether it can work here: installed, with the service that can restart the computer.
///
/// 本机能不能用：已安装，并且有能重启电脑的服务。
pub fn supported() -> bool {
    #[cfg(test)]
    return tests::SUPPORTED.with(|s| s.get());
    #[cfg(all(not(test), target_os = "macos"))]
    return crate::platform::is_installed() && crate::platform::is_installed_daemon(false);
    #[cfg(all(not(test), target_os = "linux"))]
    return crate::platform::is_installed();
    // The program that would do it is `--server`, which is SYSTEM only when the service runs it.
    #[cfg(all(not(test), windows))]
    return crate::platform::is_installed() && crate::platform::is_root();
}

/// Reads the switch anew.
pub fn is_on() -> bool {
    #[cfg(test)]
    return tests::STORE.with(|s| {
        s.borrow()
            .as_ref()
            .is_some_and(|d| file::read(d, file::me()))
    });
    #[cfg(all(not(test), not(windows)))]
    return file::read(std::path::Path::new(DIR), 0);
    #[cfg(all(not(test), windows))]
    return registry::read();
}

#[cfg(all(not(test), target_os = "macos"))]
const DIR: &str = "/Library/Application Support/QRDesk";
#[cfg(all(not(test), target_os = "linux"))]
const DIR: &str = "/var/lib/qrdesk";

/// In the process that may write it. Answers with what is there afterwards.
///
/// 由有权写入的进程调用；返回写完之后读到的值。
pub fn write(on: bool) -> Result<bool, String> {
    #[cfg(test)]
    let r = tests::STORE.with(|s| match s.borrow().as_ref() {
        Some(d) => file::write(d, file::me(), on),
        None => Err("no store in this test".to_owned()),
    });
    #[cfg(all(not(test), not(windows)))]
    let r = if crate::platform::is_root() {
        file::write(std::path::Path::new(DIR), 0, on)
    } else {
        Err("not root".to_owned())
    };
    #[cfg(all(not(test), windows))]
    let r = registry::write(on);
    if let Err(e) = r {
        log::error!("qrd_power: the switch was not written: {e}");
        return Err(ERR_WRITE.to_owned());
    }
    let now = is_on();
    log::info!(
        "qrd_power: the switch is {} now",
        if now { "on" } else { "off" }
    );
    Ok(now)
}

/// In `--server`, on `Data::QrdPowerSwitch`. `sessions`: remote sessions now. The value read
/// back, and why it is not what was asked for.
///
/// 在 `--server` 里处理 `Data::QrdPowerSwitch`。`sessions` 是当前的远程会话数。返回回读的值，以及没有
/// 改成的原因。
pub async fn change(on: bool, sessions: usize) -> (bool, String) {
    let was = is_on();
    if on && !supported() {
        return (was, ERR_UNSUPPORTED.to_owned());
    }
    if on && !was && sessions > 0 {
        log::warn!("qrd_power: not turned on while a remote session is open");
        return (was, ERR_SESSION.to_owned());
    }
    let error = match hand_over(on).await {
        Ok(()) => String::new(),
        Err(e) => e,
    };
    // What this process reads counts, not what the other one says.
    let now = is_on();
    let error = if now == on {
        String::new()
    } else if error.is_empty() {
        ERR_WRITE.to_owned()
    } else {
        error
    };
    (now, error)
}

/// The same for root's command line. `sessions`: None when it is not known, which is as good as a
/// session. Off needs no answer from anybody.
///
/// 供 root 的命令行使用，规则相同。`sessions` 为 None 表示不知道有没有会话，按有会话处理。关闭不需要
/// 任何程序应答。
#[cfg(not(windows))]
async fn change_as_root(on: bool, sessions: Option<usize>) -> (bool, String) {
    let was = is_on();
    match sessions {
        None if on && !was => (was, ERR_NO_ANSWER.to_owned()),
        n => change(on, n.unwrap_or(0)).await,
    }
}

/// In the command line of root: asks for the sessions, and writes here. The programs that run
/// read the switch anew each time.
///
/// 在 root 的命令行进程里：先查会话数，再直接写入。运行中的程序每次都重新读取开关。
#[cfg(not(windows))]
#[tokio::main(flavor = "current_thread")]
async fn here(want: Option<bool>) -> (bool, String) {
    match want {
        None => (is_on(), String::new()),
        Some(false) => change_as_root(false, None).await,
        Some(true) => change_as_root(true, crate::ipc::qrd_all_sessions().await).await,
    }
}

/// None: `--server` does not answer.
fn ask_or_change(want: Option<bool>) -> Option<(bool, String)> {
    // Everywhere else `--server` can check the asking program, also when that is root's.
    // 其他系统上 `--server` 能核对请求的程序，即使它是 root 的进程。
    #[cfg(not(windows))]
    if cfg!(target_os = "linux") && crate::platform::is_root() {
        return Some(here(want));
    }
    crate::ipc::qrd_power_switch(want).map(|(on, _, error)| (on, error))
}

/// `--option allow-qrd-power [Y|N]`: the exit code. What was not written as asked for is a
/// failure.
///
/// 命令行 `--option allow-qrd-power [Y|N]` 的退出码。回读的值与要求的不同就是失败。
pub fn command_line(args: &[String]) -> i32 {
    use crate::qrd_status::{BAD_ARGUMENT, FAILED, OK};
    let want = match args.iter().map(|a| a.as_str()).collect::<Vec<_>>()[..] {
        [] => None,
        ["Y"] => Some(true),
        ["N"] => Some(false),
        _ => return BAD_ARGUMENT,
    };
    let Some((on, error)) = ask_or_change(want) else {
        println!("QRDesk is not running.");
        return FAILED;
    };
    println!("{}", if on { "Y" } else { "N" });
    if want.is_some_and(|w| w != on) {
        println!("Not changed: {error}");
        return FAILED;
    }
    OK
}

/// From the settings page: `` asks, `:Y` and `:N` change it. "" when `--server` does not answer.
/// `:?` only reads what is stored, `Y` or `N`: cheap enough for every few seconds.
///
/// 供设置页调用：空串表示询问，`:Y`、`:N` 表示修改；`--server` 没有应答时返回空串。`:?` 只读取已保存的值，
/// 返回 `Y` 或 `N`，开销很小，可以每隔几秒调用一次。
pub fn from_the_page(to: &str) -> String {
    if to == ":?" {
        return if is_on() { "Y" } else { "N" }.to_owned();
    }
    let want = match to {
        ":Y" => Some(true),
        ":N" => Some(false),
        _ => None,
    };
    let Some((on, supported, error)) = crate::ipc::qrd_power_switch(want) else {
        return String::new();
    };
    hbb_common::serde_json::json!({ "on": on, "supported": supported, "error": error }).to_string()
}

async fn hand_over(on: bool) -> Result<(), String> {
    #[cfg(not(any(test, windows)))]
    if !crate::platform::is_root() {
        return crate::ipc::qrd_power_switch_at_service(on)
            .await
            .map_err(|e| {
                log::error!("qrd_power: the service did not change the switch: {e}");
                ERR_WRITE.to_owned()
            });
    }
    write(on).map(|_| ())
}

/// The file, with the place and the owner as parameters.
#[cfg(not(windows))]
mod file {
    use std::path::Path;

    const FILE: &str = "power.json";

    #[cfg(test)]
    pub fn me() -> u32 {
        // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
        unsafe { hbb_common::libc::geteuid() }
    }

    /// Owned by `owner`, and nobody else may write it.
    fn ours(md: &std::fs::Metadata, owner: u32) -> bool {
        use std::os::unix::fs::MetadataExt;
        md.uid() == owner && md.mode() & 0o022 == 0
    }

    fn dir_ok(dir: &Path, owner: u32) -> bool {
        std::fs::symlink_metadata(dir).is_ok_and(|md| md.file_type().is_dir() && ours(&md, owner))
    }

    pub fn read(dir: &Path, owner: u32) -> bool {
        use std::{
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        if !dir_ok(dir, owner) {
            return false;
        }
        // Checked on the open file, so that it cannot be exchanged in between.
        // 在打开的文件上核对，中间不会被换掉。
        let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(hbb_common::libc::O_NOFOLLOW | hbb_common::libc::O_NONBLOCK)
            .open(dir.join(FILE))
        else {
            return false;
        };
        let good = f
            .metadata()
            .is_ok_and(|md| md.is_file() && md.nlink() == 1 && ours(&md, owner));
        let mut text = String::new();
        good && f.take(4096).read_to_string(&mut text).is_ok()
            && serde_json::from_str::<serde_json::Value>(&text)
                .is_ok_and(|v| v["allow"] == serde_json::json!(true))
    }

    /// A new file renamed into place: whatever was there, a link included, is replaced and not
    /// written through.
    ///
    /// 先写新文件再改名：原来那里有什么（包括链接）都会被替换掉，不会顺着它写到别处。
    pub fn write(dir: &Path, owner: u32, on: bool) -> Result<(), String> {
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        };
        let mode = std::fs::Permissions::from_mode;
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(dir)
                .and_then(|_| std::fs::set_permissions(dir, mode(0o755)))
                .map_err(|e| format!("create {}: {e}", dir.display()))?;
        }
        if !dir_ok(dir, owner) {
            return Err(format!("{} is not ours alone", dir.display()));
        }
        let tmp = dir.join(format!("{FILE}.{}", hbb_common::uuid::Uuid::new_v4()));
        let r = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(hbb_common::libc::O_NOFOLLOW)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(serde_json::json!({ "allow": on }).to_string().as_bytes())?;
                // `mode` above is cut by the umask.
                f.set_permissions(mode(0o644))?;
                f.sync_all()
            })
            .and_then(|_| std::fs::rename(&tmp, dir.join(FILE)));
        if r.is_err() {
            std::fs::remove_file(&tmp).ok();
        }
        r.map_err(|e| e.to_string())
    }
}

/// For the tests on Windows, which must not touch the switch of this computer: a file that is
/// read and written, and nothing more. Who may write it is not looked at.
///
/// 供 Windows 上的测试使用，测试绝不能碰本机真正的开关：只是一个能读写的文件，不核对谁能写。
#[cfg(all(test, windows))]
mod file {
    use std::path::Path;

    const FILE: &str = "power.txt";

    pub fn me() -> u32 {
        0
    }

    pub fn read(dir: &Path, _: u32) -> bool {
        std::fs::read(dir.join(FILE)).is_ok_and(|v| v == b"on")
    }

    pub fn write(dir: &Path, _: u32, on: bool) -> Result<(), String> {
        std::fs::create_dir_all(dir)
            .and_then(|_| std::fs::write(dir.join(FILE), if on { "on" } else { "off" }))
            .map_err(|e| e.to_string())
    }
}

/// `HKLM\Software\QRDesk`, value `AllowPower`: written by administrators and SYSTEM only. A test
/// build does not know that place; there the functions get another one.
///
/// 只有管理员和 SYSTEM 能写。测试编译里没有这个位置，测试另给一个。
#[cfg(windows)]
mod registry {
    use winreg::{
        enums::{KEY_READ, KEY_WOW64_64KEY, KEY_WRITE},
        RegKey,
    };

    #[cfg(not(test))]
    const KEY: &str = "SOFTWARE\\QRDesk";
    pub const VALUE: &str = "AllowPower";

    #[cfg(not(test))]
    pub fn read() -> bool {
        read_at(&RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE), KEY)
    }

    #[cfg(not(test))]
    pub fn write(on: bool) -> Result<(), String> {
        write_at(&RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE), KEY, on)
    }

    /// No key, no value, another type or another number: off.
    ///
    /// 没有键、没有值、类型不对或不是 1，都算“关”。
    pub fn read_at(root: &RegKey, key: &str) -> bool {
        root.open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY)
            .and_then(|k| k.get_value::<u32, _>(VALUE))
            .is_ok_and(|v| v == 1)
    }

    pub fn write_at(root: &RegKey, key: &str, on: bool) -> Result<(), String> {
        root.create_subkey_with_flags(key, KEY_WRITE | KEY_WOW64_64KEY)
            .and_then(|(k, _)| k.set_value(VALUE, &(on as u32)))
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::{
        cell::{Cell, RefCell},
        path::{Path, PathBuf},
    };

    thread_local! {
        /// The place of the switch in this test, none: off and not to be written. By thread, so
        /// that tests do not meet; a test with a connection stays on one thread for it.
        pub static STORE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        pub static SUPPORTED: Cell<bool> = const { Cell::new(true) };
    }

    /// A folder of its own for the switch, for as long as this lives.
    pub struct Store(pub PathBuf);

    impl Store {
        pub fn new(on: bool) -> Self {
            let dir = std::env::temp_dir().join(format!("qrd-power-{}", uuid::Uuid::new_v4()));
            STORE.with(|s| *s.borrow_mut() = Some(dir.clone()));
            write(on).unwrap();
            Self(dir)
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            STORE.with(|s| *s.borrow_mut() = None);
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn qrd_power_switch_is_off_unless_it_is_as_we_write_it() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        assert!(!is_on());
        let store = Store::new(false);
        let (dir, file) = (&store.0, store.0.join("power.json"));
        assert!(!is_on());
        assert_eq!(write(true), Ok(true));
        assert!(is_on());
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Another owner.
        assert!(!file::read(dir, file::me() + 1));
        assert!(file::write(dir, file::me() + 1, true).is_err());
        // Others may write the file or its folder.
        mode(&file, 0o664);
        assert!(!is_on());
        mode(&file, 0o644);
        mode(dir, 0o777);
        assert!(!is_on() && write(true).is_err());
        mode(dir, 0o755);
        assert!(is_on());
        // A text that is not ours.
        for text in [
            "",
            "true",
            "{\"allow\":\"Y\"}",
            "{\"allow\":1}",
            "{\"allow\":true",
        ] {
            std::fs::write(&file, text).unwrap();
            assert!(!is_on(), "{text}");
        }
        // A link, to a file as well as to a folder; writing replaces it.
        let real = dir.join("real");
        std::fs::write(&real, "{\"allow\":true}").unwrap();
        std::fs::remove_file(&file).unwrap();
        symlink(&real, &file).unwrap();
        assert!(!is_on());
        assert_eq!(write(false), Ok(false));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "{\"allow\":true}");
        assert_eq!(write(true), Ok(true));
        let link = std::env::temp_dir().join(format!("qrd-power-{}", uuid::Uuid::new_v4()));
        symlink(dir, &link).unwrap();
        assert!(!file::read(&link, file::me()));
        assert!(file::write(&link, file::me(), true).is_err());
        std::fs::remove_file(&link).unwrap();
        // Two names for it: somebody else may hold the other one.
        std::fs::hard_link(&file, dir.join("second")).unwrap();
        assert!(!is_on());
    }

    /// The value as Windows keeps it, under a key of this test alone, which goes at the end.
    #[cfg(windows)]
    #[test]
    fn qrd_power_switch_in_the_registry() {
        use winreg::{
            enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE},
            RegKey,
        };
        struct Key(RegKey, String);
        impl Drop for Key {
            fn drop(&mut self) {
                self.0.delete_subkey_all(&self.1).ok();
            }
        }
        let path = format!("Software\\QRDesk-test-{}", uuid::Uuid::new_v4());
        let key = Key(RegKey::predef(HKEY_CURRENT_USER), path);
        let on = || registry::read_at(&key.0, &key.1);
        // Reading makes no key.
        assert!(!on());
        assert!(key.0.open_subkey(&key.1).is_err());
        registry::write_at(&key.0, &key.1, true).unwrap();
        assert!(on());
        registry::write_at(&key.0, &key.1, false).unwrap();
        assert!(!on());
        // Another number, another type, no value.
        let flags = KEY_READ | KEY_WRITE | KEY_WOW64_64KEY;
        let k = key.0.open_subkey_with_flags(&key.1, flags).unwrap();
        for n in [0u32, 2, u32::MAX] {
            k.set_value(registry::VALUE, &n).unwrap();
            assert!(!on(), "{n}");
        }
        k.set_value(registry::VALUE, &1u64).unwrap();
        assert!(!on());
        for text in ["1", "Y", ""] {
            k.set_value(registry::VALUE, &text).unwrap();
            assert!(!on(), "{text}");
        }
        k.delete_value(registry::VALUE).unwrap();
        assert!(!on());
        // What is there in the wrong form is replaced.
        k.set_value(registry::VALUE, &"Y").unwrap();
        registry::write_at(&key.0, &key.1, true).unwrap();
        assert!(on());
    }

    #[test]
    fn qrd_power_switch_the_page_sees_what_is_stored() {
        let _store = Store::new(false);
        assert_eq!(from_the_page(":?"), "N");
        write(true).unwrap();
        assert_eq!(from_the_page(":?"), "Y");
    }

    /// Nothing but Y and N, and before anybody is asked.
    #[test]
    fn qrd_power_switch_on_the_command_line() {
        for args in [&["yes"][..], &[""], &["Y", "N"]] {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(command_line(&args), crate::qrd_status::BAD_ARGUMENT);
        }
    }

    #[tokio::test]
    async fn qrd_power_switch_cannot_be_turned_on_in_a_session() {
        let _store = Store::new(false);
        assert_eq!(change(true, 1).await, (false, ERR_SESSION.to_owned()));
        assert!(!is_on());
        assert_eq!(change(true, 0).await, (true, String::new()));
        // Off always works, and so does "on" when it is on.
        assert_eq!(change(true, 1).await, (true, String::new()));
        assert_eq!(change(false, 1).await, (false, String::new()));
        SUPPORTED.with(|s| s.set(false));
        assert_eq!(change(true, 0).await, (false, ERR_UNSUPPORTED.to_owned()));
        SUPPORTED.with(|s| s.set(true));
    }

    /// Root's command line follows the same rule, and does not take silence for "no session".
    #[cfg(not(windows))]
    #[tokio::test]
    async fn qrd_power_switch_of_root_keeps_the_rule_about_sessions() {
        let _store = Store::new(false);
        assert_eq!(
            change_as_root(true, Some(1)).await,
            (false, ERR_SESSION.to_owned())
        );
        assert_eq!(
            change_as_root(true, None).await,
            (false, ERR_NO_ANSWER.to_owned())
        );
        assert!(!is_on());
        assert_eq!(change_as_root(true, Some(0)).await, (true, String::new()));
        assert!(is_on());
        assert_eq!(change_as_root(true, None).await, (true, String::new()));
        assert_eq!(change_as_root(false, None).await, (false, String::new()));
        assert!(!is_on());
    }

    /// §7.10: an entry of that name in the configuration, by whatever way, says nothing.
    #[test]
    fn qrd_power_switch_is_not_an_option() {
        let mut pushed = std::collections::HashMap::new();
        pushed.insert(NAME.to_owned(), "Y".to_owned());
        crate::hbbs_http::qrd_api::filter_remote_options(&mut pushed);
        assert!(pushed.is_empty());
        // Nothing of this feature asks the configuration for it.
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for f in [
            "qrd_power.rs",
            "qrd_power/switch.rs",
            "qrd_power/gate.rs",
            "qrd_power/exec.rs",
            "server/qrd_power_login.rs",
        ] {
            let text = std::fs::read_to_string(src.join(f)).unwrap();
            assert!(!text.contains(concat!("get_option", "(NAME")), "{f}");
            assert!(!text.contains(concat!("get_option", "(\"allow-qrd")), "{f}");
        }
    }
}
