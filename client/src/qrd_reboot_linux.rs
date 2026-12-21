//! Linux restart (doc 36 §5.2). The plain restart only: no auth-restart exists here, a
//! LUKS machine stops at its passphrase prompt (reported to the controller, which warns).
//!
//! Linux 重启。只有普通重启，没有认证重启；使用 LUKS 的机器会停在口令提示处并离线（已告知控制
//! 端，由它提醒用户）。
//!
//! 重启和阻止睡眠都由 root 服务执行，只接受受保护的 `_service` 通道上已核对过身份的请求。服务不
//! 可用时重启失败并报错；阻止睡眠失败只记日志，会话照常进行，但机器可能中途休眠。

use hbb_common::{log, ResultType};
use std::{process::Command, time::Duration};

/// Linux (doc 36 §5.2): the plain restart. A user `--server` runs outside any session
/// (system.slice), where logind answers "challenge" to a reboot, so the root service
/// does it. Answers before the machine goes down.
pub async fn linux_reboot() -> ResultType<Result<(), String>> {
    if crate::platform::is_root() {
        return Ok(linux_reboot_as_root());
    }
    let mut conn = crate::ipc::connect_service(3000).await?;
    conn.send(&crate::ipc::Data::QrdReboot).await?;
    match conn.next_timeout(10_000).await? {
        Some(crate::ipc::Data::QrdRebootResult { ok: true, .. }) => Ok(Ok(())),
        Some(crate::ipc::Data::QrdRebootResult { error, .. }) => Ok(Err(error)),
        Some(_) => Ok(Err("unexpected answer from service".to_owned())),
        None => Ok(Err("no answer from service".to_owned())),
    }
}

/// Root side: `systemctl reboot` 1.5 s from now, after the answer went out.
///
/// root 一侧：1.5 秒后执行 `systemctl reboot`，先让应答发出去。调用者必须已核对过请求方。
pub fn linux_reboot_as_root() -> Result<(), String> {
    if !crate::platform::is_root() {
        return Err("not root".to_owned());
    }
    log::info!("qrd_restart: rebooting in 1.5 s (requested by the remote side)");
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(1500));
        match Command::new("systemctl").arg("reboot").status() {
            Ok(s) if s.success() => {}
            r => log::error!("qrd_restart: systemctl reboot: {r:?}"),
        }
    });
    Ok(())
}

/// Linux: whether a LUKS (dm-crypt) volume is in use. Such a machine stops at the
/// passphrase prompt after a restart, offline, like a FileVault Mac.
pub fn linux_luks() -> bool {
    Command::new("lsblk")
        .args(["-n", "-o", "TYPE"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim() == "crypt")
        })
        .unwrap_or(false)
}

/// Sleep block for the length of the remote sessions (doc 36 A.14). The greeter's
/// gsd-power on seat0 suspends the machine after 20 idle minutes, a remote session
/// counting for nothing there; the user `--server` may only take a logind *idle*
/// inhibit outside a session ("sleep" asks for admin auth), which gsd-power ignores.
/// So the root service holds the sleep block, for as long as this IPC connection
/// stays open: a crashed `--server` releases it with the socket.
///
/// 远程会话期间阻止系统睡眠。用户的 `--server` 在会话之外无权阻止睡眠，因此由 root 服务代持，持
/// 续到这条 IPC 连接关闭；`--server` 崩溃时套接字关闭，阻止随之解除。
pub struct SleepBlock(Option<std::sync::mpsc::Sender<()>>);

impl SleepBlock {
    pub fn new() -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let rt = match hbb_common::tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    log::error!("sleep block: no runtime: {e}");
                    return;
                }
            };
            rt.block_on(async move {
                let mut conn = match crate::ipc::connect_service(3000).await {
                    Ok(c) => c,
                    Err(e) => {
                        log::warn!("sleep block: service not reachable ({e}), the machine may suspend mid-session");
                        return;
                    }
                };
                if let Err(e) = conn.send(&crate::ipc::Data::QrdSleepBlock).await {
                    log::warn!("sleep block: {e}");
                    return;
                }
                match conn.next_timeout(5_000).await {
                    Ok(Some(crate::ipc::Data::QrdRebootResult { ok: true, .. })) => {
                        log::info!("sleep block: held by the service")
                    }
                    r => log::warn!("sleep block: service answered {r:?}"),
                }
                // Hold the connection until dropped (sender gone).
                let _ = hbb_common::tokio::task::spawn_blocking(move || {
                    let _ = rx.recv();
                })
                .await;
                log::info!("sleep block: released");
            });
        });
        SleepBlock(Some(tx))
    }
}

/// Root side: a logind sleep block inhibit, dropped by the caller when the IPC peer goes.
pub fn sleep_block_as_root() -> Result<keepawake::AwakeHandle, String> {
    keepawake::Builder::new()
        .display(false)
        .idle(false)
        .sleep(true)
        .reason("remote session in progress")
        .app_name(crate::get_app_name())
        .create()
        .map_err(|e| e.to_string())
}
