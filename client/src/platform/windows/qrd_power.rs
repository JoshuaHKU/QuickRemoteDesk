//! Restart and shutdown of the computer (doc 72 §7.6), for `qrd_power::exec` only. Not in test
//! builds.
//!
//! 重启和关闭电脑（文档 72 §7.6），只供 `qrd_power::exec` 使用。测试编译里没有本文件。

use std::{io, ptr::null_mut};
use winapi::{
    shared::{minwindef::FALSE, winerror::ERROR_NOT_ALL_ASSIGNED},
    um::{
        errhandlingapi::GetLastError,
        handleapi::CloseHandle,
        processthreadsapi::{GetCurrentProcess, OpenProcessToken},
        securitybaseapi::AdjustTokenPrivileges,
        winbase::LookupPrivilegeValueW,
        winnt::{
            HANDLE, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
            TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        winreg::InitiateSystemShutdownExW,
    },
};

/// `SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_FLAG_PLANNED`.
const PLANNED: u32 = 0x8000_0000;

/// Turns on `SeShutdownPrivilege`, which SYSTEM has but does not use by default.
fn may_shut_down() -> io::Result<()> {
    let name: Vec<u16> = "SeShutdownPrivilege"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut token: HANDLE = null_mut();
    // SAFETY: the name is NUL-terminated and every out pointer is a live local; the token is
    // opened here and closed once. The size of `new` is not needed when no old state is asked for.
    // SAFETY：名字以 NUL 结尾，输出指针都是有效的局部变量；令牌在这里打开并只关闭一次。不取回旧状态，
    // 因此不需要给出长度。
    unsafe {
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == FALSE
        {
            return Err(io::Error::last_os_error());
        }
        let mut new = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: std::mem::zeroed(),
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let found = LookupPrivilegeValueW(null_mut(), name.as_ptr(), &mut new.Privileges[0].Luid);
        let r = if found == FALSE
            || AdjustTokenPrivileges(token, FALSE, &mut new, 0, null_mut(), null_mut()) == FALSE
            // Reported this way although the call succeeded.
            || GetLastError() == ERROR_NOT_ALL_ASSIGNED
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        CloseHandle(token);
        r
    }
}

/// At once and forced: programs are not asked, and what is not saved is lost. A shutdown by this
/// call is a full one, never the "fast startup" kind, so the next start is a new boot.
///
/// 立即并强制执行：不询问程序，未保存的内容会丢失。这个调用的关机是完整关机，不走“快速启动”，所以下次
/// 开机编号会变。
pub fn shut_down(restart: bool) -> io::Result<()> {
    may_shut_down()?;
    // SAFETY: no computer name (this one) and no text; the rest are plain values.
    let ok =
        unsafe { InitiateSystemShutdownExW(null_mut(), null_mut(), 0, 1, restart as i32, PLANNED) };
    if ok == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
