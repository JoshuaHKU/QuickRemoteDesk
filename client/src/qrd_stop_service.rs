//! "Stop service", chosen by the person at this computer (doc 70 §10.1).
//!
//! The service ends its `--server` the same way for a stop as for a restart, an upgrade or a
//! change of user, and there the controllers are told to come back. So before a stop the sessions
//! are ended as with "stop sharing", which tells the controllers why and that they need not retry.
//!
//! That must not happen before the person has authorised the stop: a refused prompt leaves every
//! session alone. On Windows and Linux it is therefore the first of the commands that run with the
//! new rights ([`ARG`]); on macOS the script's success shows it.
//!
//! An older `--server` does not know the message and ignores it; then the stop goes as before.
//!
//! 本机用户选择“停止服务”。服务结束 `--server` 的方式与重启、升级、切换用户时相同，而那些情况下会
//! 让控制端重连。所以停止之前，先按“停止共享”结束各会话，告诉控制端原因，也不必重试。
//!
//! 用户授权之前绝不能这样做：取消提权时，任何会话都不受影响。因此在 Windows 和 Linux 上，它是提权后
//! 执行的第一条命令（[`ARG`]）；在 macOS 上则以脚本成功为准。
//!
//! 旧版 `--server` 不认识这条消息，会忽略它，停止过程与从前一样。

use crate::ipc::{self, Data};
use hbb_common::{log, tokio, tokio::time::Duration};

/// The hidden argument that ends the sessions, see [`run`].
pub const ARG: &str = "--qrd-stop-sharing";
/// How long `--server` waits for the controllers to read why.
pub const WAIT: Duration = Duration::from_secs(3);

/// Asks the running `--server` to end its sessions, and waits until the controllers know. Bounded:
/// the stop goes on whatever comes of this.
///
/// 请正在运行的 `--server` 结束各会话，等控制端得知原因。有时限；无论结果如何，停止都会继续。
#[tokio::main(flavor = "current_thread")]
pub async fn run() {
    let limit = WAIT + Duration::from_secs(2);
    if tokio::time::timeout(limit, ask()).await.is_err() {
        log::warn!("stop service: no answer about the sessions");
    }
}

async fn ask() {
    #[cfg(target_os = "linux")]
    let servers = ipc::qrd_connect_servers().await;
    #[cfg(not(target_os = "linux"))]
    let servers = ipc::connect(1000, "").await.into_iter();
    for mut server in servers {
        if server.send(&Data::QrdStopSharing(None)).await.is_err() {
            continue;
        }
        if let Ok(Some(Data::QrdStopSharing(Some(n)))) = server.next().await {
            log::info!("stop service: {n} session(s) ended first");
        }
    }
}

/// The first command of a batch file that stops the service for good; empty if it cannot be used.
/// `exe` is the installed program, or empty if its path cannot be put into a batch file. A batch file
/// waits for each program it runs.
///
/// `is_this`: the installed program is the one running now. Otherwise (a portable copy) it may be
/// an older one, which does not know [`ARG`]: it would open its main window, and the batch file
/// would wait for that instead of stopping the service.
///
/// `is_this`：已安装的程序就是正在运行的这一个。否则（便携版）它可能较旧，不认识 [`ARG`]，会打开主
/// 窗口，批处理就一直等着，服务停不下来。
#[cfg(any(target_os = "windows", test))]
fn first_command(exe: &str, is_this: bool) -> String {
    if exe.is_empty() || !is_this {
        String::new()
    } else {
        format!("\"{exe}\" {ARG}")
    }
}

/// What Windows runs to uninstall the program: `rest`, and before it the end of the sessions. An
/// installation or an upgrade must not use this, although it runs most of `rest` too: there the
/// controllers are to come back. For `exe` and `is_this` see [`first_command`].
///
/// 卸载时执行的命令：先结束各会话，再执行 `rest`。安装和升级也会执行 `rest` 的大部分内容，但绝不能用这个函数：那时
/// 控制端应当重连。`exe` 和 `is_this` 见 [`first_command`]。
#[cfg(any(target_os = "windows", test))]
pub fn windows_uninstall(exe: &str, is_this: bool, rest: &str) -> String {
    let stop_sharing = first_command(exe, is_this);
    format!(
        "
    chcp 65001
    {stop_sharing}
    {rest}"
    )
}

/// What Windows runs with administrator rights to stop the service. For `exe` and `is_this` see
/// [`first_command`].
#[cfg(any(target_os = "windows", test))]
pub fn windows_commands(
    app_name: &str,
    exe: &str,
    is_this: bool,
    brokers: [&str; 2],
    keep_pid: u32,
) -> String {
    let stop_sharing = first_command(exe, is_this);
    let [broker_exe, legacy_broker_exe] = brokers;
    format!(
        "
    chcp 65001
    {stop_sharing}
    sc stop {app_name}
    sc delete {app_name}
    if exist \"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\{app_name} Tray.lnk\" del /f /q \"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\{app_name} Tray.lnk\"
    taskkill /F /IM {broker_exe}
    taskkill /F /IM {legacy_broker_exe}
    taskkill /F /IM {app_name}.exe /FI \"PID ne {keep_pid}\"
    "
    )
}

/// What Linux runs as root. `cp` copies the configuration, `exe` is quoted for the shell.
#[cfg(any(target_os = "linux", test))]
pub fn linux_commands(cp: &str, exe: &str, service: &str) -> String {
    format!("{cp} {exe} {ARG}; systemctl disable {service}; systemctl stop {service};")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_order(text: &str, parts: &[&str]) {
        let mut from = 0;
        for p in parts {
            let at = text[from..].find(p);
            from += at.unwrap_or_else(|| panic!("{p:?} is missing or too early in {text}"));
        }
    }

    #[test]
    fn qrd_the_sessions_end_before_the_service_does() {
        let exe = r"C:\Program Files\App\app.exe";
        let cmds = windows_commands("App", exe, true, ["b1.exe", "b2.exe"], 7);
        let first = format!("\"{exe}\" {ARG}\n");
        in_order(
            &cmds,
            &[&first, "sc stop App", "/IM App.exe /FI \"PID ne 7\""],
        );
        // A path that cannot be used; a portable copy beside an older installed program.
        for (exe, is_this) in [("", true), (exe, false)] {
            let cmds = windows_commands("App", exe, is_this, ["b1.exe", "b2.exe"], 7);
            assert!(!cmds.contains(ARG) && !cmds.contains("app.exe"));
            assert!(cmds.contains("sc stop App"));
        }

        let cmds = linux_commands("cp a b;", "'/usr/share/app/app'", "app");
        let first = format!("cp a b; '/usr/share/app/app' {ARG};");
        in_order(
            &cmds,
            &[&first, "systemctl disable app;", "systemctl stop app;"],
        );
    }

    /// Doc 89a T17: whoever uninstalls it does not want the controllers back; an upgrade does.
    #[test]
    fn qrd_the_sessions_end_before_it_is_uninstalled() {
        let exe = r"C:\Program Files\App\app.exe";
        let first = format!("\"{exe}\" {ARG}\n");
        let rest = "\n    sc stop App\n    sc delete App\n";
        in_order(
            &windows_uninstall(exe, true, rest),
            &["chcp 65001", &first, "sc stop App", "sc delete App"],
        );
        for (exe, is_this) in [("", true), (exe, false)] {
            let cmds = windows_uninstall(exe, is_this, rest);
            assert!(!cmds.contains(ARG) && !cmds.contains("app.exe"));
            assert!(cmds.contains("sc stop App"));
        }

        // What an installation and an upgrade run is put together by other functions.
        let source = include_str!("platform/windows.rs");
        let users: Vec<_> = source
            .split("\nfn ")
            .flat_map(|s| s.split("\npub fn "))
            .filter(|f| f.contains("qrd_stop_service::") || f.contains(ARG))
            .map(|f| f.split('(').next().unwrap_or_default())
            .collect();
        assert_eq!(users, ["uninstall_me", "uninstall_service"]);
    }

    /// Doc 89a T18: what the Debian package runs before it is removed. Every program it calls is a shell
    /// function here, and the real ones are not to be found.
    ///
    /// 文档 89a T18：Debian 软件包卸载前执行的脚本。它调用的程序在这里都是 shell 函数，真正的程序找不到。
    #[cfg(unix)]
    #[test]
    fn qrd_the_sessions_end_before_the_package_is_removed() {
        let script = include_str!("../res/linux/DEBIAN/prerm");
        let (exe, systemd) = ("/usr/share/qrdesk/qrdesk", "/run/systemd/system");
        assert!(script.contains(systemd) && !script.contains("/systemctl"));
        let script = script.replace(exe, "app").replace(systemd, "/");
        let run = |code: i32, args: &[&str]| {
            let programs = format!(
                "systemctl() {{ echo \"systemctl $*\"; }}
                timeout() {{ shift; \"$@\"; }}
                app() {{ echo \"app $*\"; return {code}; }}
                "
            );
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", &(programs + &script), "prerm"])
                .args(args)
                .env("PATH", "/nowhere")
                .output()
                .unwrap();
            assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let stop = "systemctl stop qrdesk.service\n";
        let off = "systemctl disable qrdesk.service\n";
        // Also if the program fails.
        for code in [0, 1] {
            let done = run(code, &["remove"]);
            assert_eq!(done, format!("app {ARG}\n{stop}{off}"));
        }
        // An upgrade; another package takes its place; one it depends on is taken away.
        assert_eq!(run(0, &["upgrade", "1.0.1"]), stop);
        let other = ["remove", "in-favour", "other", "1.0"];
        assert_eq!(run(0, &other), format!("{stop}{off}"));
        assert_eq!(run(0, &["deconfigure", "in-favour", "other", "1.0"]), stop);
    }

    /// The session broker takes the missing file for "stopped by the user" when it is told to end.
    #[test]
    fn qrd_on_a_mac_the_agent_file_goes_before_the_service_ends() {
        let script = include_str!("platform/privileges_scripts/uninstall.scpt");
        in_order(
            script,
            &[
                "rm /Library/LaunchAgents",
                "launchctl unload",
                "sh1 & sh2 & sh4 & sh3",
            ],
        );
        // Whoever installs it again has not allowed restarts yet (doc 86 F7); after an update it is
        // as before.
        let (dir, file) = ("/Library/Application Support/QRDesk", "power.json");
        assert!(script.contains(&format!("rm -f '{dir}/{file}';")));
        let switch = include_str!("qrd_power/switch.rs");
        assert!(switch.contains(&format!("\"{dir}\"")) && switch.contains(&format!("\"{file}\"")));
        // An update leaves it, or puts it back at once.
        let script = include_str!("platform/privileges_scripts/update.scpt");
        assert!(!script.contains("rm /Library/LaunchAgents") && !script.contains("rm -f"));
        assert!(!script.contains("power.json"));
    }

    /// Old and new programs run side by side during an upgrade.
    #[test]
    fn qrd_the_message_of_a_restart_is_still_the_old_one() {
        let json = |d: &Data| serde_json::to_string(d).unwrap();
        assert_eq!(json(&Data::Close), r#"{"t":"Close"}"#);
        assert_eq!(
            json(&Data::QrdStopSharing(None)),
            r#"{"t":"QrdStopSharing","c":null}"#
        );
        // What an older program does with a message it does not know: `Ok(None)`, nothing.
        assert!(serde_json::from_str::<Data>(r#"{"t":"QrdOfTheFuture","c":null}"#).is_err());
    }
}
