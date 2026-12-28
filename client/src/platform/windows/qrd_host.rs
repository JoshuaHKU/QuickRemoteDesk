//! Windows calls of the controlled side: the boot value (doc 70 §2.3), display modes with their
//! refresh rate (§2.3), the power source and the request that keeps the computer awake (§4.3).
//!
//! 被控端用到的 Windows 调用：本次开机标识、带刷新率的显示模式（文档 70 §2.3），以及电源状态和
//! 保持唤醒的请求（§4.3）。

use std::ptr::null_mut;
use winapi::{
    shared::{
        minwindef::{BYTE, DWORD, FALSE, HKEY},
        winerror::ERROR_SUCCESS,
    },
    um::{
        errhandlingapi::GetLastError,
        handleapi::{CloseHandle, INVALID_HANDLE_VALUE},
        minwinbase::REASON_CONTEXT,
        winbase::{
            GetSystemPowerStatus, PowerClearRequest, PowerCreateRequest, PowerSetRequest,
            SYSTEM_POWER_STATUS,
        },
        wingdi::{
            DEVMODEW, DISPLAY_DEVICEW, DISPLAY_DEVICE_ACTIVE, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP,
            DISPLAY_DEVICE_MIRRORING_DRIVER, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH,
        },
        winnt::{
            PowerRequestSystemRequired, HANDLE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY,
            LPWSTR, POWER_REQUEST_CONTEXT_SIMPLE_STRING, POWER_REQUEST_CONTEXT_VERSION,
            REG_CREATED_NEW_KEY, REG_OPTION_VOLATILE, REG_SZ,
        },
        winreg::{
            RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
            HKEY_LOCAL_MACHINE,
        },
        winuser::{
            ChangeDisplaySettingsExW, EnumDisplayDevicesW, EnumDisplaySettingsW, CDS_GLOBAL,
            CDS_RESET, CDS_UPDATEREGISTRY, DISP_CHANGE_SUCCESSFUL, EDD_GET_DEVICE_INTERFACE_NAME,
            ENUM_CURRENT_SETTINGS,
        },
    },
};

/// Directly below `SOFTWARE`: missing parents would be created volatile as well.
const BOOT_KEY: &str = "SOFTWARE\\QRDeskBoot";
const BOOT_VALUE: &str = "id";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Up to the first NUL.
fn text(s: &[u16]) -> String {
    let len = s.iter().position(|c| *c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..len])
}

/// The random value of this boot, in a volatile key that is gone after a restart. Shutting down
/// with fast startup is none: the kernel is hibernated, and the key should come back with it.
/// Such a start counts as the same boot, as it does for Windows itself.
///
/// Only `may_create`, the SYSTEM `--server`, writes the value; others get None until it is there.
/// Of two starting together the one that created the key writes; the other waits for its value.
/// A key still without a value after that was left by a process that ended in between, and the
/// value is filled in: otherwise this boot would stay unknown until the next restart.
///
/// 本次开机的随机值，存在重启后自动消失的易失注册表键里。开着“快速启动”时关机不算重启：内核是休眠的，
/// 这个键应当随之保留，因此算同一次开机，与 Windows 自己的算法一致。
///
/// 只有 `may_create`（SYSTEM 身份的 `--server`）写值，其他进程在写好之前得到 None。两个同时启动时，
/// 由建键的那个写，另一个等它写好。等过之后键里仍没有值，说明建键的进程中途结束了，这时补写；否则本次
/// 开机会一直是“不知道”，直到下次重启。
pub fn qrd_boot_value(may_create: bool, new: impl FnOnce() -> String) -> Option<String> {
    if let Some(value) = read_boot_value() {
        return Some(value);
    }
    if !may_create {
        return None;
    }
    let mut key: HKEY = null_mut();
    let mut disposition: DWORD = 0;
    // SAFETY: the name is NUL-terminated; both out pointers are live locals; no class and no
    // security attributes are given, so the key inherits the rights of `SOFTWARE` (written by
    // administrators and SYSTEM only).
    // SAFETY：键名以 NUL 结尾，两个输出指针都是有效的局部变量；不指定安全属性，权限继承自
    // `SOFTWARE`，只有管理员和 SYSTEM 能写。
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(BOOT_KEY).as_ptr(),
            0,
            null_mut(),
            REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            null_mut(),
            &mut key,
            &mut disposition,
        )
    };
    if r != ERROR_SUCCESS as i32 {
        return None;
    }
    let found = if disposition == REG_CREATED_NEW_KEY {
        None
    } else {
        crate::qrd_boot::wait_for_value(read_boot_value, std::thread::sleep)
    };
    let written = found.is_none() && {
        let value = wide(&new());
        // SAFETY: `key` was opened above for writing; `value` is NUL-terminated and its size in
        // bytes, NUL included, is given.
        // SAFETY：`key` 刚以可写方式打开；`value` 以 NUL 结尾，长度按字节给出并包含 NUL。
        let r = unsafe {
            RegSetValueExW(
                key,
                wide(BOOT_VALUE).as_ptr(),
                0,
                REG_SZ,
                value.as_ptr() as *const BYTE,
                (value.len() * 2) as DWORD,
            )
        };
        r == ERROR_SUCCESS as i32
    };
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(key) };
    // What is there counts, not what was written: all processes must get the same.
    if written {
        read_boot_value()
    } else {
        found
    }
}

fn read_boot_value() -> Option<String> {
    let mut key: HKEY = null_mut();
    // SAFETY: the name is NUL-terminated and `key` is a live local.
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(BOOT_KEY).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if r != ERROR_SUCCESS as i32 {
        return None;
    }
    let mut kind: DWORD = 0;
    let mut buf = [0u16; 64];
    let mut len = std::mem::size_of_val(&buf) as DWORD;
    // SAFETY: `len` is the size of `buf` in bytes, the call writes at most that much.
    let r = unsafe {
        RegQueryValueExW(
            key,
            wide(BOOT_VALUE).as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr() as *mut BYTE,
            &mut len,
        )
    };
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(key) };
    (r == ERROR_SUCCESS as i32 && kind == REG_SZ).then(|| text(&buf))
}

fn new_devmode() -> DEVMODEW {
    // SAFETY: a plain C struct for which all zeros is valid.
    let mut dm: DEVMODEW = unsafe { std::mem::zeroed() };
    dm.dmSize = std::mem::size_of::<DEVMODEW>() as _;
    dm
}

fn new_display_device() -> DISPLAY_DEVICEW {
    // SAFETY: a plain C struct for which all zeros is valid.
    let mut dd: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
    dd.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as _;
    dd
}

/// The displays of the desktop: (`\\.\DISPLAYn`, interface name of the monitor on it). The
/// first may change with every restart, the second belongs to the monitor and its port.
///
/// 桌面上的显示器：（`\\.\DISPLAYn`，所接显示器的设备接口名）。前者重启后可能变，后者跟着显示器和
/// 它所接的端口走。
pub fn qrd_displays() -> Vec<(String, String)> {
    let mut v = vec![];
    let mut i = 0;
    loop {
        let mut adapter = new_display_device();
        // SAFETY: `cb` is set; a null device name lists the adapters.
        if unsafe { EnumDisplayDevicesW(null_mut(), i, &mut adapter, 0) } == FALSE {
            return v;
        }
        i += 1;
        if adapter.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP == 0
            || adapter.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER != 0
        {
            continue;
        }
        let mut j = 0;
        loop {
            let mut monitor = new_display_device();
            // SAFETY: `cb` is set; the adapter's name comes from the call above, NUL-terminated.
            let ok = unsafe {
                EnumDisplayDevicesW(
                    adapter.DeviceName.as_ptr(),
                    j,
                    &mut monitor,
                    EDD_GET_DEVICE_INTERFACE_NAME,
                )
            };
            if ok == FALSE {
                break;
            }
            j += 1;
            let id = text(&monitor.DeviceID);
            if monitor.StateFlags & DISPLAY_DEVICE_ACTIVE != 0 && !id.is_empty() {
                v.push((text(&adapter.DeviceName), id));
                break;
            }
        }
    }
}

/// Width, height and refresh rate; a rate of 0 or 1 means "the driver's default".
pub type QrdMode = (i32, i32, u32);

fn mode_of(dm: &DEVMODEW) -> QrdMode {
    (
        dm.dmPelsWidth as _,
        dm.dmPelsHeight as _,
        dm.dmDisplayFrequency,
    )
}

pub fn qrd_current_mode(display: &str) -> Option<QrdMode> {
    let mut dm = new_devmode();
    // SAFETY: the name is NUL-terminated and `dmSize` is set.
    let ok = unsafe {
        EnumDisplaySettingsW(wide(display).as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm) != FALSE
    };
    ok.then(|| mode_of(&dm))
}

pub fn qrd_modes(display: &str) -> Vec<QrdMode> {
    let name = wide(display);
    let mut v = vec![];
    let mut dm = new_devmode();
    // SAFETY: as above; the call returns 0 after the last mode.
    while unsafe { EnumDisplaySettingsW(name.as_ptr(), v.len() as _, &mut dm) } != FALSE {
        v.push(mode_of(&dm));
    }
    v
}

/// As `change_resolution_directly`, with the refresh rate if one is given. The caller has checked
/// that the display offers the mode.
///
/// 同 `change_resolution_directly`，给了刷新率就一起设置。调用者必须已核对显示器支持该模式。
pub fn qrd_set_mode(display: &str, w: i32, h: i32, hz: Option<u32>) -> Result<(), String> {
    let mut dm = new_devmode();
    dm.dmPelsWidth = w as _;
    dm.dmPelsHeight = h as _;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    if let Some(hz) = hz {
        dm.dmDisplayFrequency = hz;
        dm.dmFields |= DM_DISPLAYFREQUENCY;
    }
    // SAFETY: the name is NUL-terminated, `dmSize` is set and `dmFields` names what is filled in.
    let r = unsafe {
        ChangeDisplaySettingsExW(
            wide(display).as_ptr(),
            &mut dm,
            null_mut(),
            CDS_UPDATEREGISTRY | CDS_GLOBAL | CDS_RESET,
            null_mut(),
        )
    };
    if r == DISP_CHANGE_SUCCESSFUL {
        Ok(())
    } else {
        Err(format!("ChangeDisplaySettingsExW: {r}"))
    }
}

/// `GetSystemPowerStatus`: (ACLineStatus, BatteryFlag, BatteryLifePercent).
pub fn qrd_power_status() -> Option<(u8, u8, u8)> {
    // SAFETY: a plain C struct for which all zeros is valid; the call fills it in.
    let mut s: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetSystemPowerStatus(&mut s) } != FALSE;
    ok.then_some((s.ACLineStatus, s.BatteryFlag, s.BatteryLifePercent))
}

/// Keeps the computer from going to sleep by itself, until dropped or the process ends (Windows
/// closes the handle then). The screen may turn off. Shown by `powercfg /requests`.
///
/// 让电脑不自动睡眠，直到释放或进程结束（那时由 Windows 关闭句柄）；屏幕照常可以关。
/// `powercfg /requests` 能看到。
pub struct QrdPowerRequest(HANDLE);

impl QrdPowerRequest {
    pub fn new(reason: &str) -> Result<Self, String> {
        let mut reason = wide(reason);
        // SAFETY: a plain C struct for which all zeros is valid. The flag says which member of the
        // union is set; Windows copies the string, which outlives the call.
        // SAFETY：全零对这个 C 结构有效。标志指明联合体用的是哪个成员；字符串由 Windows 复制，
        // 在调用期间一直有效。
        let request = unsafe {
            let mut context: REASON_CONTEXT = std::mem::zeroed();
            context.Version = POWER_REQUEST_CONTEXT_VERSION;
            context.Flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING;
            *context.Reason.SimpleReasonString_mut() = reason.as_mut_ptr() as LPWSTR;
            PowerCreateRequest(&mut context)
        };
        if request.is_null() || request == INVALID_HANDLE_VALUE {
            // SAFETY: no arguments.
            return Err(format!("PowerCreateRequest: {}", unsafe { GetLastError() }));
        }
        // SAFETY: a valid request handle.
        if unsafe { PowerSetRequest(request, PowerRequestSystemRequired) } == FALSE {
            // SAFETY: no arguments; the handle is closed once, `Self` is not created.
            let e = unsafe { GetLastError() };
            unsafe { CloseHandle(request) };
            return Err(format!("PowerSetRequest: {e}"));
        }
        Ok(Self(request))
    }
}

impl Drop for QrdPowerRequest {
    fn drop(&mut self) {
        // SAFETY: created by `new`, which also set the request; closed only here.
        unsafe {
            PowerClearRequest(self.0, PowerRequestSystemRequired);
            CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_reading_only() {
        // Not created by a test: that is left to the SYSTEM `--server`.
        let _ = qrd_boot_value(false, || unreachable!());
        assert!(qrd_power_status().is_some());
        for (name, id) in qrd_displays() {
            assert!(!id.is_empty());
            let now = qrd_current_mode(&name).unwrap();
            assert!(now.0 > 0 && now.1 > 0);
        }
    }

    #[test]
    fn qrd_wide_text() {
        assert_eq!(text(&wide("QRDesk")), "QRDesk");
        assert_eq!(text(&[0x41, 0, 0x42]), "A");
    }
}
