//! The folder on macOS and Linux (doc 71 §6.6): every step goes through the handle of the folder
//! above and looks at what was opened, never at a path that may lead elsewhere a moment later.
//!
//! macOS、Linux 上的文件夹（文档 71 §6.6）：每一步都从上一级文件夹的句柄出发，检查的是已经打开的对象，
//! 而不是下一刻可能指向别处的路径。

use super::{Identity, Looks, IN, OUT, PARTIAL, ROOT};
use hbb_common::libc;
use std::{
    ffi::{CStr, CString, OsStr, OsString},
    fs::File,
    io::{Error, ErrorKind, Result},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
};

/// The folders, open. Made anew for each request, so that they are the ones that are there now.
///
/// 已打开的各级文件夹。每次请求重新打开，确保用的是当前存在的文件夹。
pub struct Folders {
    received: OwnedFd,
    partial: OwnedFd,
    /// Only while browsers may fetch files.
    out: Option<OwnedFd>,
}

pub fn home() -> Option<PathBuf> {
    // Not from the environment, which whoever started this process may have set.
    // 不取环境变量，启动本进程的人可能改过它。
    let mut buf = vec![0u8; 16 * 1024];
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call, and `buf` is as long as said. The strings of the
    // entry lie in `buf`, which outlives their use here.
    // 安全说明：指针在调用期间都有效，长度与 `buf` 相符；条目里的字符串位于 `buf` 中，用完之前不会释放。
    unsafe {
        let r = libc::getpwuid_r(
            libc::geteuid(),
            entry.as_mut_ptr(),
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            &mut found,
        );
        if r != 0 || found.is_null() || (*found).pw_dir.is_null() {
            return None;
        }
        let dir = PathBuf::from(OsStr::from_bytes(
            CStr::from_ptr((*found).pw_dir).to_bytes(),
        ));
        dir.is_absolute().then_some(dir)
    }
}

/// Files of a user are written as that user, never as root.
pub fn is_privileged() -> bool {
    // SAFETY: takes nothing and cannot fail.
    // 安全说明：没有参数，也不会失败。
    unsafe { libc::geteuid() == 0 }
}

fn c_name(name: &OsStr) -> Result<CString> {
    // Exactly one component: `openat` follows a path, and an absolute one ignores the handle.
    // 只能是单独一级：`openat` 会顺着路径走，绝对路径还会无视目录句柄。
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(CString::new(bytes)?)
}

fn open_at(dir: &OwnedFd, name: &CStr, flags: libc::c_int) -> Result<OwnedFd> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    loop {
        // SAFETY: `dir` is open and `name` ends with a zero. The mode is only read with O_CREAT.
        // 安全说明：`dir` 已打开，`name` 以零结尾；权限参数只在带 O_CREAT 时使用。
        let fd =
            unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd >= 0 {
            // SAFETY: the call above has just returned it, and nobody else has it.
            // 安全说明：句柄刚由上面的调用返回，没有别的持有者。
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn stat(fd: &impl AsRawFd) -> Result<libc::stat> {
    let mut s = MaybeUninit::uninit();
    // SAFETY: `fd` is open, and `s` is written in full when the call succeeds.
    // 安全说明：`fd` 已打开；调用成功时 `s` 已写满。
    unsafe {
        if libc::fstat(fd.as_raw_fd(), s.as_mut_ptr()) != 0 {
            return Err(Error::last_os_error());
        }
        Ok(s.assume_init())
    }
}

fn identity(s: &libc::stat) -> Identity {
    Identity {
        device: s.st_dev as _,
        file: s.st_ino as _,
    }
}

/// `None` for whatever is not offered to a browser: anything but a plain file, a hidden one, and one with
/// more than one link, which may be a file from somewhere else.
///
/// 不能给浏览器的返回 `None`：不是普通文件、隐藏文件，以及不止一个链接的文件（可能是别处的文件）。
fn looks(s: &libc::stat) -> Option<Looks> {
    #[cfg(target_os = "macos")]
    if s.st_flags & libc::UF_HIDDEN != 0 {
        return None;
    }
    let plain = s.st_mode as libc::mode_t & libc::S_IFMT == libc::S_IFREG;
    (plain && s.st_nlink == 1).then(|| Looks {
        size: s.st_size as _,
        modified: (s.st_mtime as _, s.st_mtime_nsec as _),
        identity: identity(s),
    })
}

/// Opens the folder `name` in `dir`, and makes it if it is not there. No link, nobody else's.
///
/// 打开 `dir` 里的文件夹 `name`，没有就建立。不接受链接，也不接受别人的文件夹。
fn folder(dir: &OwnedFd, name: &str) -> Result<OwnedFd> {
    let name = c_name(OsStr::new(name))?;
    // SAFETY: `dir` is open and `name` ends with a zero.
    // 安全说明：`dir` 已打开，`name` 以零结尾。
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    let fd = open_at(dir, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let s = stat(&fd)?;
    // SAFETY: takes nothing and cannot fail.
    // 安全说明：没有参数，也不会失败。
    if s.st_uid != unsafe { libc::geteuid() } {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "not the user's own",
        ));
    }
    if s.st_mode as u32 & 0o777 != 0o700 {
        // SAFETY: `fd` is open.
        // 安全说明：`fd` 已打开。
        if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(fd)
}

/// The names in a folder, without `.` and `..`; at most `max` of them.
fn names(dir: &OwnedFd, max: usize) -> Result<Vec<OsString>> {
    // A handle of its own, as reading moves its position and closing closes it.
    // 用单独的句柄：读取会移动位置，关闭目录流也会关掉它。
    let here = CString::new(".")?;
    let fd = open_at(dir, &here, libc::O_RDONLY | libc::O_DIRECTORY)?;
    // SAFETY: `fd` is an open folder. On success the stream owns the handle, so it is released from
    // `fd`; each entry is copied before the next is read, and the stream is closed once.
    // 安全说明：`fd` 是已打开的文件夹。成功后句柄归目录流所有，因此从 `fd` 释放；每一项在读下一项之前就已
    // 复制，目录流只关闭一次。
    unsafe {
        let stream = libc::fdopendir(fd.as_raw_fd());
        if stream.is_null() {
            return Err(Error::last_os_error());
        }
        std::mem::forget(fd);
        let mut all = vec![];
        while all.len() < max {
            let entry = libc::readdir(stream);
            if entry.is_null() {
                break;
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
            if name != b"." && name != b".." {
                all.push(OsString::from_vec(name.to_vec()));
            }
        }
        libc::closedir(stream);
        Ok(all)
    }
}

impl Folders {
    pub fn open(home: &Path, fetching: bool) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        // The home folder is where the system says; it may be behind a link of the administrator's.
        // 主目录以系统给出的为准；它前面可能有管理员设的链接。
        let home: OwnedFd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(home)?
            .into();
        let root = folder(&home, ROOT)?;
        let received = folder(&root, IN)?;
        Ok(Self {
            partial: folder(&received, PARTIAL)?,
            out: match fetching {
                true => Some(folder(&root, OUT)?),
                false => None,
            },
            received,
        })
    }

    /// Bytes this user may still write there.
    pub fn free(&self) -> Result<u64> {
        let mut s = MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the folder is open, and `s` is written in full when the call succeeds.
        // 安全说明：文件夹已打开；调用成功时 `s` 已写满。
        let s = unsafe {
            if libc::fstatvfs(self.received.as_raw_fd(), s.as_mut_ptr()) != 0 {
                return Err(Error::last_os_error());
            }
            s.assume_init()
        };
        Ok((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
    }

    /// A file that was not there before, for this user only.
    pub fn new_partial(&self, name: &str) -> Result<File> {
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
        Ok(open_at(&self.partial, &c_name(OsStr::new(name))?, flags)?.into())
    }

    pub fn remove_partial(&self, name: &str) -> Result<()> {
        remove(&self.partial, OsStr::new(name))
    }

    pub fn partials(&self, max: usize) -> Result<Vec<OsString>> {
        names(&self.partial, max)
    }

    /// The names that are taken.
    pub fn received(&self, max: usize) -> Result<Vec<OsString>> {
        names(&self.received, max)
    }

    /// The names of what lies there to be fetched.
    pub fn outgoing(&self, max: usize) -> Result<Vec<OsString>> {
        names(self.out()?, max)
    }

    fn out(&self) -> Result<&OwnedFd> {
        self.out.as_ref().ok_or(ErrorKind::NotFound.into())
    }

    /// Without opening it. `None`: not to be fetched.
    pub fn look(&self, name: &OsStr) -> Result<Option<Looks>> {
        let name = c_name(name)?;
        let mut s = MaybeUninit::uninit();
        // SAFETY: the folder is open, `name` ends with a zero, and `s` is written in full when the call
        // succeeds.
        // 安全说明：文件夹已打开，`name` 以零结尾；调用成功时 `s` 已写满。
        let s = unsafe {
            let flags = libc::AT_SYMLINK_NOFOLLOW;
            if libc::fstatat(
                self.out()?.as_raw_fd(),
                name.as_ptr(),
                s.as_mut_ptr(),
                flags,
            ) != 0
            {
                return Err(Error::last_os_error());
            }
            s.assume_init()
        };
        Ok(looks(&s))
    }

    /// The file and what it is, looked at through its own handle.
    ///
    /// 打开的文件，以及从它自己的句柄查到的情况。
    pub fn open_outgoing(&self, name: &OsStr) -> Result<(File, Option<Looks>)> {
        // Without O_NONBLOCK a named pipe would hold this thread for ever.
        // 不带 O_NONBLOCK 时，遇到命名管道会一直卡住。
        let flags = libc::O_RDONLY | libc::O_NONBLOCK;
        let file = open_at(self.out()?, &c_name(name)?, flags)?;
        let looks = looks(&stat(&file)?);
        Ok((file.into(), looks))
    }

    /// Gives the finished file its name; `false` if there is something of that name. Never replaces
    /// anything.
    ///
    /// 给收完的文件换上正式名字；已有同名的返回 `false`。绝不替换任何东西。
    pub fn publish(&self, partial: &str, file: &File, name: &str) -> Result<bool> {
        let (from, to) = (c_name(OsStr::new(partial))?, c_name(OsStr::new(name))?);
        let ours = identity(&stat(file)?);
        let there = open_at(&self.partial, &from, libc::O_RDONLY | libc::O_NONBLOCK)?;
        if identity(&stat(&there)?) != ours {
            return Err(Error::new(
                ErrorKind::Other,
                "the temporary file was replaced",
            ));
        }
        match rename_new(&self.partial, &from, &self.received, &to) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(e) if is_unsupported(&e) => self.publish_over_own(&from, &to),
            Err(e) => Err(e),
        }
    }

    /// For file systems without such a rename: takes the name with an empty file of our own first,
    /// and replaces that one.
    ///
    /// 文件系统不支持这种改名时：先用自己新建的空文件占住名字，再替换它。
    fn publish_over_own(&self, from: &CStr, to: &CStr) -> Result<bool> {
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        match open_at(&self.received, to, flags) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(e),
        }
        // SAFETY: both folders are open and both names end with a zero.
        // 安全说明：两个文件夹都已打开，两个名字都以零结尾。
        let r = unsafe {
            libc::renameat(
                self.partial.as_raw_fd(),
                from.as_ptr(),
                self.received.as_raw_fd(),
                to.as_ptr(),
            )
        };
        if r != 0 {
            let e = Error::last_os_error();
            remove(&self.received, OsStr::from_bytes(to.to_bytes())).ok();
            return Err(e);
        }
        Ok(true)
    }

    /// Marks a file as one from the network: macOS then warns before it is opened. Linux has no such
    /// mark; there a file is just never executable.
    ///
    /// 标明文件来自网络：macOS 打开前会提醒。Linux 没有这种标记，只保证文件不可执行。
    pub fn mark(&self, _partial: &str, _file: &File) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let now = hbb_common::get_time() / 1000;
            const QUARANTINE: &[u8] = b"com.apple.quarantine\0";
            let value = format!("0081;{now:08x};{};", crate::get_app_name());
            // SAFETY: the file is open, the name ends with a zero, and the value is as long as said.
            // 安全说明：文件已打开，属性名以零结尾，长度与内容相符。
            let r = unsafe {
                libc::fsetxattr(
                    _file.as_raw_fd(),
                    QUARANTINE.as_ptr() as *const _,
                    value.as_ptr() as *const _,
                    value.len(),
                    0,
                    0,
                )
            };
            if r != 0 {
                return Err(Error::last_os_error());
            }
        }
        Ok(())
    }
}

fn remove(dir: &OwnedFd, name: &OsStr) -> Result<()> {
    let name = c_name(name)?;
    // SAFETY: `dir` is open and `name` ends with a zero. Without a flag this removes no folder, and a
    // link itself rather than what it points to.
    // 安全说明：`dir` 已打开，`name` 以零结尾。不带标志时不会删除文件夹；遇到链接删的是链接本身。
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn is_unsupported(e: &Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::ENOTSUP)
    )
}

/// Fails if there is anything named `to`.
#[cfg(target_os = "macos")]
fn rename_new(from_dir: &OwnedFd, from: &CStr, to_dir: &OwnedFd, to: &CStr) -> Result<()> {
    // SAFETY: both folders are open and both names end with a zero.
    // 安全说明：两个文件夹都已打开，两个名字都以零结尾。
    let r = unsafe {
        libc::renameatx_np(
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if r != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Fails if there is anything named `to`. By number, as older C libraries lack the function.
#[cfg(target_os = "linux")]
fn rename_new(from_dir: &OwnedFd, from: &CStr, to_dir: &OwnedFd, to: &CStr) -> Result<()> {
    const RENAME_NOREPLACE: libc::c_uint = 1;
    // SAFETY: both folders are open and both names end with a zero; the arguments are those of
    // renameat2(2).
    // 安全说明：两个文件夹都已打开，两个名字都以零结尾；参数与 renameat2(2) 一致。
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if r != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}
