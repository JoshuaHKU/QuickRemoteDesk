//! legacy 1.8 (hardened update directory): directories and files the SYSTEM updater writes to and
//! runs from. Every check works on a handle opened without following reparse
//! points, so what is checked is what gets used.
//!
//! 以 SYSTEM 身份运行的更新程序在这里写文件、并从这里启动安装包，所以普通用户绝不能写入
//! 或替换这些目录。每项检查都在“不跟随重解析点”打开的句柄上做，检查的对象就是之后使用的
//! 对象；拿不准的一律当作不可信。

use super::ResultType;
use hbb_common::{anyhow::anyhow, bail, log};
use std::{
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use windows::{
    core::{BOOL, PCWSTR},
    Win32::{
        Foundation::{CloseHandle, LocalFree, GENERIC_READ, HANDLE, HLOCAL},
        Security::{
            AclSizeInformation,
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            GetAce, GetAclInformation, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
            IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE,
            ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            PSID, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, GetFileInformationByHandle, MoveFileExW,
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_MODE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, READ_CONTROL,
            WRITE_DAC, WRITE_OWNER,
        },
    },
};

/// Owner SYSTEM, inheritance off, full control for SYSTEM and Administrators only.
const PROTECTED_SDDL: &str = "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// Rights that let a principal plant, replace or re-permission something here.
///
/// 能让人在这里放入、替换文件或改权限的权利；SYSTEM / Administrators 以外的人有任何一项，
/// 就不可信。
const WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// A Win32 handle closed on drop.
pub struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this type owns the handle; it is closed here, once.
        // SAFETY：句柄归本类型所有，只在这里关闭一次。
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct LocalMem(*mut std::ffi::c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the memory came from a Win32 call that says to free it with `LocalFree`; once.
            // SAFETY：内存来自要求用 `LocalFree` 释放的 Win32 调用，只释放一次。
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

/// NUL-terminated UTF-16 path for Win32 calls.
fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Opens an existing file or directory without following a reparse point at
/// `path` itself (the handle is to the link, so it can be detected).
fn open_no_follow(path: &Path, access: u32, share: FILE_SHARE_MODE) -> ResultType<OwnedHandle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call.
    // SAFETY：`w` 以 NUL 结尾，调用期间有效。
    let h = unsafe {
        CreateFileW(
            PCWSTR::from_raw(w.as_ptr()),
            access,
            share,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|e| anyhow!("open '{}': {}", path.display(), e))?;
    Ok(OwnedHandle(h))
}

/// `dwFileAttributes` of an open handle.
fn attributes(h: &OwnedHandle) -> ResultType<u32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `h` is an open handle and `info` a live local.
    unsafe { GetFileInformationByHandle(h.0, &mut info) }
        .map_err(|e| anyhow!("GetFileInformationByHandle: {}", e))?;
    Ok(info.dwFileAttributes)
}

/// SYSTEM or the built-in Administrators group.
fn is_trusted_sid(sid: PSID) -> bool {
    // SAFETY: the callers pass a SID inside a security descriptor that is still allocated.
    // SAFETY：调用方传入的 SID 位于尚未释放的安全描述符内。
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
    }
}

/// Owner is SYSTEM or Administrators and no allow-ACE grants anyone else a
/// write-type right. Read from the handle, not the path.
///
/// Fails closed: a NULL DACL and any kind of ACE not known here count as untrusted.
///
/// 所有者必须是 SYSTEM 或 Administrators，且没有给别人写入类权利。拿不准就不信任：空 DACL
/// （等于人人可写）和不认识的 ACE 类型都算不可信。
fn is_trusted(h: &OwnedHandle, check_dacl: bool) -> ResultType<bool> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the out pointers are live locals. `owner` and `dacl` point into `sd`, which `_sd`
    // frees at the end of this function.
    // SAFETY：输出指针都是有效的局部变量；`owner`、`dacl` 指向 `sd` 内部，`_sd` 到函数结束才释放。
    let r = unsafe {
        GetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        )
    };
    if r.0 != 0 {
        bail!("GetSecurityInfo: win32_error={}", r.0);
    }
    let _sd = LocalMem(sd.0);
    if owner.0.is_null() || !is_trusted_sid(owner) {
        return Ok(false);
    }
    if !check_dacl {
        return Ok(true);
    }
    if dacl.is_null() {
        // A NULL DACL grants everyone everything.
        return Ok(false);
    }
    let mut size = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` is not null and lives in `sd`; the size of the output structure is passed.
    unsafe {
        GetAclInformation(
            dacl,
            &mut size as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    }
    .map_err(|e| anyhow!("GetAclInformation: {}", e))?;
    for i in 0..size.AceCount {
        let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `i` is below the ACL's own `AceCount`.
        unsafe { GetAce(dacl, i, &mut ace) }.map_err(|e| anyhow!("GetAce: {}", e))?;
        // SAFETY: GetAce returned a pointer into the DACL, which `_sd` keeps alive.
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => {
                // SAFETY: as for `header`; the type says it is an ACCESS_ALLOWED_ACE, whose SID starts at
                // `SidStart`.
                // SAFETY：同 `header`；类型已确认是 ACCESS_ALLOWED_ACE，其 SID 从 `SidStart` 开始。
                let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
                let sid = PSID(&allowed.SidStart as *const u32 as *mut std::ffi::c_void);
                if allowed.Mask & WRITE_MASK != 0 && !is_trusted_sid(sid) {
                    return Ok(false);
                }
            }
            ACCESS_DENIED_ACE_TYPE => {}
            // Object / callback ACEs have no business here.
            _ => return Ok(false),
        }
    }
    Ok(true)
}

struct ProtectedSd(LocalMem);

impl ProtectedSd {
    fn new() -> ResultType<Self> {
        let sddl: Vec<u16> = PROTECTED_SDDL.encode_utf16().chain(Some(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is NUL-terminated and outlives the call; the result is freed by `LocalMem`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR::from_raw(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| {
            anyhow!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW: {}",
                e
            )
        })?;
        Ok(Self(LocalMem(sd.0)))
    }

    fn sd(&self) -> PSECURITY_DESCRIPTOR {
        PSECURITY_DESCRIPTOR(self.0 .0)
    }
}

/// Owner SYSTEM, protected DACL for SYSTEM + Administrators, then read back.
///
/// 设为 SYSTEM 所有、关闭继承、只有 SYSTEM 和 Administrators 可访问，再读回来确认确实生效。
fn protect(h: &OwnedHandle) -> ResultType<()> {
    let psd = ProtectedSd::new()?;
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let (mut present, mut defaulted) = (BOOL::default(), BOOL::default());
    // SAFETY: `psd` owns the descriptor and outlives `owner` and `dacl`, which point into it.
    // SAFETY：`owner`、`dacl` 指向 `psd` 拥有的描述符内部，`psd` 活得更久。
    unsafe {
        GetSecurityDescriptorOwner(psd.sd(), &mut owner, &mut defaulted)
            .map_err(|e| anyhow!("GetSecurityDescriptorOwner: {}", e))?;
        GetSecurityDescriptorDacl(psd.sd(), &mut present, &mut dacl, &mut defaulted)
            .map_err(|e| anyhow!("GetSecurityDescriptorDacl: {}", e))?;
    }
    // SAFETY: `h` was opened with WRITE_DAC and WRITE_OWNER; `psd` is still alive.
    let r = unsafe {
        SetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            Some(owner),
            None,
            Some(dacl as *const ACL),
            None,
        )
    };
    if r.0 != 0 {
        bail!("SetSecurityInfo: win32_error={}", r.0);
    }
    if !is_trusted(h, true)? {
        bail!("permissions did not stick");
    }
    Ok(())
}

/// Creates `path` with the protected descriptor from the start, so there is no
/// window with inherited permissions.
///
/// 创建时就带上受保护的权限，中间没有沿用继承权限的空档。
fn create_protected_dir(path: &Path) -> ResultType<()> {
    let psd = ProtectedSd::new()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd.sd().0,
        bInheritHandle: BOOL::from(false),
    };
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated; `sa` points to the descriptor `psd` owns; all outlive the call.
    unsafe { CreateDirectoryW(PCWSTR::from_raw(w.as_ptr()), Some(&sa)) }
        .map_err(|e| anyhow!("create '{}': {}", path.display(), e))
}

/// Renames an untrusted `path` aside to `<name>.untrusted-<unix ts>` and
/// returns the new path.
///
/// 把不可信的目录改名搁置，不删除也不跟随：里面可能是指向别处的链接。
fn quarantine(path: &Path) -> ResultType<PathBuf> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let to = path.with_file_name(format!("{name}.untrusted-{ts}"));
    let (wf, wt) = (wide(path), wide(&to));
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe {
        MoveFileExW(
            PCWSTR::from_raw(wf.as_ptr()),
            PCWSTR::from_raw(wt.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| anyhow!("rename '{}' aside: {}", path.display(), e))?;
    Ok(to)
}

/// `parent\name` as a directory only SYSTEM and Administrators can change,
/// creating it if missing. A reparse point (junction, symlink), a non-directory,
/// or a directory with a foreign owner or write grant is renamed to
/// `<name>.untrusted-<ts>` and recreated. `MoveFileExW` moves a link itself,
/// never its target, so nothing is written through it.
///
/// An error after three rounds means somebody keeps putting it back: the caller must not
/// install.
///
/// 得到一个只有 SYSTEM 和 Administrators 能改的 `parent\name`，没有就创建。链接、不是目录、
/// 所有者或权限不对的，一律改名搁置后重建。三轮仍不行说明有人在反复替换，返回错误，
/// 调用方必须放弃安装。
pub fn secure_child_dir(parent: &Path, name: &str) -> ResultType<PathBuf> {
    let path = parent.join(name);
    for _ in 0..3 {
        match open_no_follow(
            &path,
            READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        ) {
            Ok(h) => {
                let attrs = attributes(&h)?;
                if attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                    log::warn!("qrd_update: '{}' is a reparse point", path.display());
                } else if attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0
                    && is_trusted(&h, true).unwrap_or(false)
                {
                    protect(&h)?;
                    return Ok(path);
                }
                // The handle is closed here, before the rename below.
            }
            Err(e) => match std::fs::symlink_metadata(&path) {
                Err(_) => {
                    // Missing; losing a creation race just means another round.
                    let _ = create_protected_dir(&path);
                    continue;
                }
                Ok(md) if is_reparse_md(&md) => {
                    log::warn!("qrd_update: '{}' is a reparse point", path.display())
                }
                // Exists but SYSTEM may not open it (a DACL denying us): untrusted.
                // Renaming needs only DELETE_CHILD on the parent, which we hold.
                Ok(_) => log::warn!("qrd_update: cannot open '{}': {e}", path.display()),
            },
        }
        let moved = quarantine(&path)?;
        log::warn!(
            "qrd_update: '{}' was not trustworthy, moved to '{}'",
            path.display(),
            moved.display()
        );
        // Someone else recreating it first is caught by the next round.
        let _ = create_protected_dir(&path);
    }
    bail!("could not secure '{}'", path.display())
}

/// Removes `parent\<name>.untrusted-<ts>` left by `secure_child_dir` once older
/// than `max_age_secs`. Links are removed as links, never followed.
///
/// 清理过期的搁置目录。链接只删链接本身，绝不跟随到目标里去删。
pub fn remove_stale_quarantine(parent: &Path, name: &str, max_age_secs: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let prefix = format!("{name}.untrusted-");
    let Ok(rd) = std::fs::read_dir(parent) else {
        return;
    };
    for e in rd.flatten() {
        let file_name = e.file_name().to_string_lossy().to_string();
        let Some(ts) = file_name
            .strip_prefix(&prefix)
            .and_then(|t| t.parse::<u64>().ok())
        else {
            continue;
        };
        if now.saturating_sub(ts) < max_age_secs {
            continue;
        }
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let r = if is_reparse_md(&md) {
            // A directory junction/symlink goes with remove_dir, a file link
            // with remove_file; both delete the link only.
            std::fs::remove_dir(&p).or_else(|_| std::fs::remove_file(&p))
        } else if md.is_dir() {
            // std's remove_dir_all does not descend into links.
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
        match r {
            Ok(()) => log::info!("qrd_update: removed stale '{}'", p.display()),
            Err(err) => log::warn!("qrd_update: cannot remove '{}': {err}", p.display()),
        }
    }
}

/// Writes `data` to `path`, first removing a link planted under that name, so
/// the write cannot be redirected. `path`'s directory must already be secured.
///
/// 先删掉同名的链接再写，写入不会被引到别处。所在目录必须已经由 `secure_child_dir` 保护，
/// 否则检查之后仍可能被替换。
pub fn write_no_follow(path: &Path, data: &[u8]) -> ResultType<()> {
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if is_reparse_md(&md) || md.is_dir() {
            log::warn!(
                "qrd_update: replacing '{}' (not a plain file)",
                path.display()
            );
            std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path))?;
        }
    }
    std::fs::write(path, data)?;
    Ok(())
}

/// Whether `md` (from `symlink_metadata`) is a reparse point: symlink,
/// junction, or mount point.
fn is_reparse_md(md: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

/// A real directory, not a reparse point (checked without following links).
pub fn is_plain_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|md| md.is_dir() && !is_reparse_md(&md))
        .unwrap_or(false)
}

/// A file that is not a reparse point and is owned by SYSTEM or Administrators.
///
/// Looks at the owner only, not at who may write.
///
/// 只看所有者，不看谁有写权限。
pub fn file_owner_trusted(path: &Path) -> bool {
    let Ok(h) = open_no_follow(path, READ_CONTROL.0, FILE_SHARE_READ | FILE_SHARE_WRITE) else {
        return false;
    };
    matches!(attributes(&h), Ok(a) if a & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_DIRECTORY.0) == 0)
        && is_trusted(&h, false).unwrap_or(false)
}

/// Read handle that lets others read but not write, rename or delete the file
/// while it is held (the installer between its hash check and its launch).
///
/// The caller has to keep the handle until the process has been started.
///
/// 持有期间别人只能读，不能写、改名或删除。用在校验散列与启动安装包之间，调用方必须把
/// 句柄保留到进程启动之后，否则校验过的文件可能被换掉。
pub fn lock_for_execution(path: &Path) -> ResultType<OwnedHandle> {
    let h = open_no_follow(path, GENERIC_READ.0, FILE_SHARE_READ)?;
    let attrs = attributes(&h)?;
    if attrs & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        bail!("'{}' is not a regular file", path.display());
    }
    Ok(h)
}

/// `run-<16 hex>` under `parent`, fresh for every install.
///
/// 每次安装用一个全新的随机目录名，`create_protected_dir` 遇到已存在的目录会失败。
pub fn new_run_dir(parent: &Path) -> ResultType<PathBuf> {
    let suffix: String = (0..8)
        .map(|_| format!("{:02x}", hbb_common::rand::random::<u8>()))
        .collect();
    let dir = parent.join(format!("run-{suffix}"));
    create_protected_dir(&dir)?;
    Ok(dir)
}

/// Run elevated (e.g. an administrator's SSH session on a build machine). The
/// real protected descriptor has owner SYSTEM, so the tests enable
/// SeRestorePrivilege, which an elevated administrator holds, to set it the way
/// the SYSTEM updater does. Without it they say so and pass vacuously.
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        sync::atomic::{AtomicU32, Ordering},
    };
    use windows::Win32::{
        Foundation::{GetLastError, ERROR_NOT_ALL_ASSIGNED, LUID},
        Security::{
            AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES,
            SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    const NAME: &str = "update";

    fn enable_restore() -> bool {
        unsafe {
            let mut tok = HANDLE::default();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut tok,
            )
            .is_err()
            {
                return false;
            }
            let _tok = OwnedHandle(tok);
            let name: Vec<u16> = "SeRestorePrivilege".encode_utf16().chain(Some(0)).collect();
            let mut luid = LUID::default();
            if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR::from_raw(name.as_ptr()), &mut luid)
                .is_err()
            {
                return false;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(tok, false, Some(&tp), 0, None, None).is_ok()
                && GetLastError() != ERROR_NOT_ALL_ASSIGNED
        }
    }

    /// A fresh parent directory under %TEMP%, removed on drop.
    struct Parent(PathBuf);

    impl Parent {
        fn new(tag: &str) -> Option<Self> {
            if !enable_restore() {
                eprintln!("qrd_secure_dir tests need an elevated administrator; skipped");
                return None;
            }
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "qrd-sd-{}-{}-{tag}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Some(Self(p))
        }
        fn child(&self) -> PathBuf {
            self.0.join(NAME)
        }
        fn quarantined(&self) -> Vec<PathBuf> {
            let prefix = format!("{NAME}.untrusted-");
            std::fs::read_dir(&self.0)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
                .map(|e| e.path())
                .collect()
        }
    }

    impl Drop for Parent {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mkdir_sddl(path: &Path, sddl: &str) {
        let s: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR::from_raw(s.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .unwrap();
        let _m = LocalMem(sd.0);
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: BOOL::from(false),
        };
        let w = wide(path);
        unsafe { CreateDirectoryW(PCWSTR::from_raw(w.as_ptr()), Some(&sa)) }
            .unwrap_or_else(|e| panic!("create {} with {sddl}: {e}", path.display()));
    }

    fn trusted(path: &Path) -> bool {
        let h = open_no_follow(path, READ_CONTROL.0, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
        is_trusted(&h, true).unwrap()
    }

    fn user_sid() -> String {
        let out = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        s.trim()
            .rsplit(',')
            .next()
            .unwrap()
            .trim_matches('"')
            .to_string()
    }

    fn junction(link: &Path, target: &Path) {
        let st = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(st.status.success(), "mklink /J failed");
    }

    /// The child was renamed aside and recreated as a protected plain directory.
    fn assert_replaced(p: &Parent) {
        let child = secure_child_dir(&p.0, NAME).unwrap();
        assert_eq!(child, p.child());
        assert!(is_plain_dir(&child));
        assert!(trusted(&child));
        assert_eq!(p.quarantined().len(), 1, "exactly one quarantined entry");
    }

    #[test]
    fn missing_dir_is_created_protected() {
        let Some(p) = Parent::new("missing") else {
            return;
        };
        let child = secure_child_dir(&p.0, NAME).unwrap();
        assert!(is_plain_dir(&child));
        assert!(trusted(&child));
        assert!(p.quarantined().is_empty());
    }

    #[test]
    fn trusted_dir_is_kept_with_contents() {
        let Some(p) = Parent::new("kept") else { return };
        mkdir_sddl(&p.child(), PROTECTED_SDDL);
        std::fs::write(p.child().join("marker"), b"x").unwrap();
        let child = secure_child_dir(&p.0, NAME).unwrap();
        assert!(child.join("marker").exists());
        assert!(p.quarantined().is_empty());
        // Administrators as owner is trusted too, and gets re-protected.
        let Some(p) = Parent::new("kept-ba") else {
            return;
        };
        mkdir_sddl(&p.child(), "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        secure_child_dir(&p.0, NAME).unwrap();
        assert!(p.quarantined().is_empty());
        assert!(trusted(&p.child()));
    }

    #[test]
    fn read_only_grant_to_users_is_not_a_reason_to_replace() {
        let Some(p) = Parent::new("readonly") else {
            return;
        };
        mkdir_sddl(
            &p.child(),
            "O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
        );
        secure_child_dir(&p.0, NAME).unwrap();
        assert!(p.quarantined().is_empty());
    }

    #[test]
    fn junction_is_moved_aside_and_never_followed() {
        let Some(p) = Parent::new("junction") else {
            return;
        };
        let target = p.0.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("victim"), b"keep").unwrap();
        let before = trusted(&target);
        junction(&p.child(), &target);
        assert!(!is_plain_dir(&p.child()));
        assert_replaced(&p);
        // The target was neither re-permissioned nor emptied.
        assert_eq!(trusted(&target), before);
        assert_eq!(std::fs::read(target.join("victim")).unwrap(), b"keep");
        // The quarantined entry is still the link, and cleanup deletes only the link.
        let q = p.quarantined().remove(0);
        assert!(is_reparse_md(&std::fs::symlink_metadata(&q).unwrap()));
        remove_stale_quarantine(&p.0, NAME, 0);
        assert!(p.quarantined().is_empty());
        assert_eq!(std::fs::read(target.join("victim")).unwrap(), b"keep");
    }

    #[test]
    fn foreign_owner_is_replaced() {
        let Some(p) = Parent::new("owner") else {
            return;
        };
        let sid = user_sid();
        assert!(sid.starts_with("S-1-5-"), "unexpected sid {sid}");
        mkdir_sddl(
            &p.child(),
            &format!("O:{sid}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        );
        assert!(!trusted(&p.child()));
        assert_replaced(&p);
    }

    #[test]
    fn writable_grant_to_others_is_replaced() {
        // FILE_ADD_FILE alone, and a generic write, each disqualify.
        for (tag, ace) in [("addfile", "0x2"), ("gw", "GW"), ("wdac", "WD")] {
            let Some(p) = Parent::new(tag) else { return };
            mkdir_sddl(
                &p.child(),
                &format!("O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;{ace};;;BU)"),
            );
            assert!(!trusted(&p.child()), "{ace}");
            assert_replaced(&p);
        }
    }

    #[test]
    fn null_dacl_is_replaced() {
        let Some(p) = Parent::new("nulldacl") else {
            return;
        };
        mkdir_sddl(&p.child(), "O:SYD:NO_ACCESS_CONTROL");
        assert!(!trusted(&p.child()));
        assert_replaced(&p);
    }

    #[test]
    fn plain_file_in_its_place_is_replaced() {
        let Some(p) = Parent::new("file") else { return };
        std::fs::write(p.child(), b"not a dir").unwrap();
        assert_replaced(&p);
    }

    #[test]
    fn write_no_follow_removes_a_planted_junction() {
        let Some(p) = Parent::new("write") else {
            return;
        };
        let target = p.0.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let path = p.0.join("health.json");
        junction(&path, &target);
        write_no_follow(&path, b"{}").unwrap();
        let md = std::fs::symlink_metadata(&path).unwrap();
        assert!(md.is_file() && !is_reparse_md(&md));
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    }

    #[test]
    fn file_owner_and_execution_lock_refuse_links_and_dirs() {
        let Some(p) = Parent::new("owner-file") else {
            return;
        };
        let dir = p.0.join("d");
        std::fs::create_dir(&dir).unwrap();
        let link = p.0.join("l");
        junction(&link, &dir);
        assert!(!file_owner_trusted(&dir));
        assert!(!file_owner_trusted(&link));
        assert!(lock_for_execution(&dir).is_err());
        assert!(lock_for_execution(&link).is_err());
        // A file owned by the (non-administrator) user SID is not trusted.
        let f = p.0.join("installer.exe");
        std::fs::write(&f, b"MZ").unwrap();
        let st = Command::new("icacls")
            .arg(&f)
            .args(["/setowner", &format!("*{}", user_sid())])
            .output()
            .unwrap();
        assert!(st.status.success(), "icacls /setowner");
        assert!(!file_owner_trusted(&f));
        // Owned by Administrators it is.
        let st = Command::new("icacls")
            .arg(&f)
            .args(["/setowner", "*S-1-5-32-544"])
            .output()
            .unwrap();
        assert!(st.status.success(), "icacls /setowner BA");
        assert!(file_owner_trusted(&f));
        let _h = lock_for_execution(&f).unwrap();
        // Held: nobody can replace it.
        assert!(std::fs::write(&f, b"evil").is_err());
    }

    #[test]
    fn new_run_dir_is_fresh_and_protected() {
        let Some(p) = Parent::new("run") else { return };
        let a = new_run_dir(&p.0).unwrap();
        let b = new_run_dir(&p.0).unwrap();
        assert_ne!(a, b);
        assert!(trusted(&a) && trusted(&b));
    }
}
