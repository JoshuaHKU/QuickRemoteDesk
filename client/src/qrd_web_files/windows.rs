//! The folder on Windows (doc 71 §6.6). A handle that does not share deletion is kept on each folder
//! while it is in use: nobody can rename, delete or replace one meanwhile, so the paths below stay
//! what they were when they were checked. What was opened is checked through its own handle, and links
//! of any kind (reparse points) are opened themselves, not followed, and refused.
//!
//! Windows 上的文件夹（文档 71 §6.6）。使用期间对每级文件夹持有一个“不共享删除”的句柄：这时谁也不能给它
//! 改名、删除或替换，所以检查过的路径不会变。检查的都是已打开对象自己的句柄；各种链接（重解析点）只打开
//! 链接本身、不跟随，并且一律拒绝。

use super::{Identity, Looks, IN, OUT, PARTIAL, ROOT};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{Error, ErrorKind, Result, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL},
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            EqualSid, GetTokenInformation, IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::{
            GetDiskFreeSpaceExW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
            MoveFileExW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_LIST_DIRECTORY,
            FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, MOVEFILE_WRITE_THROUGH, READ_CONTROL,
        },
        System::{
            Com::CoTaskMemFree,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::Shell::{FOLDERID_Profile, SHGetKnownFolderPath, KF_FLAG_DEFAULT},
    },
};

/// A folder and the handle that keeps it in place.
struct Folder {
    path: PathBuf,
    /// As the system names it, without links or short names.
    real: PathBuf,
    _held: File,
}

/// The folders, held. Made anew for each request, so that they are the ones that are there now.
///
/// 持有句柄的各级文件夹。每次请求重新打开，确保用的是当前存在的文件夹。
pub struct Folders {
    _home: Folder,
    _root: Folder,
    received: Folder,
    partial: Folder,
    /// Only while browsers may fetch files.
    out: Option<Folder>,
}

pub fn home() -> Option<PathBuf> {
    // The known folder of this process's user, not an environment variable.
    // 取本进程用户的系统文件夹，不取环境变量。
    // SAFETY: on success the string ends with a zero and is ours to free, which happens once, after it
    // was copied.
    // 安全说明：成功时字符串以零结尾，由我们释放；先复制，再释放，只释放一次。
    let dir: PathBuf = unsafe {
        let dir = SHGetKnownFolderPath(&FOLDERID_Profile, KF_FLAG_DEFAULT, None).ok()?;
        let copy = OsString::from_wide(dir.as_wide());
        CoTaskMemFree(Some(dir.0 as _));
        copy.into()
    };
    dir.is_absolute().then_some(dir)
}

/// Files of a user are written as that user, never as SYSTEM.
pub fn is_privileged() -> bool {
    crate::platform::is_root()
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn handle(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle() as _)
}

fn info(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, and `info` is a valid place for the answer.
    // 安全说明：句柄已打开，`info` 可写。
    if unsafe { GetFileInformationByHandle(handle(file), &mut info) }.is_err() {
        return Err(Error::last_os_error());
    }
    Ok(info)
}

/// Where a handle leads, as the system sees it.
fn real_path(file: &File) -> Result<PathBuf> {
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: the handle is open, and the call is told the length of `buf`.
        // 安全说明：句柄已打开，`buf` 的长度随调用传入。
        let n = unsafe { GetFinalPathNameByHandleW(handle(file), &mut buf, FILE_NAME_NORMALIZED) };
        let n = n as usize;
        if n == 0 {
            return Err(Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(OsString::from_wide(&buf[..n]).into());
        }
        // Too short: `n` is what it takes, with the zero.
        buf.resize(n + 1, 0);
    }
}

fn is_same_path(a: &Path, b: &Path) -> bool {
    let fold = |p: &Path| p.to_string_lossy().to_lowercase();
    fold(a) == fold(b)
}

/// The user of this process or the administrators, whose files an elevated process of the same user
/// makes.
///
/// 本进程的用户，或管理员组：同一用户以提升权限运行的程序，建立的文件归管理员组。
fn is_own(file: &File) -> Result<bool> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is open with READ_CONTROL. `owner` points into `descriptor`, which is freed
    // only at the end.
    // 安全说明：句柄带 READ_CONTROL 打开。`owner` 指向 `descriptor` 内部，后者到最后才释放。
    unsafe {
        let r = GetSecurityInfo(
            handle(file),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        );
        if r != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(r.0 as i32));
        }
        let own = is_user(owner)
            .map(|user| user || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool());
        LocalFree(Some(HLOCAL(descriptor.0)));
        own
    }
}

/// # Safety
/// `sid` has to be a valid SID.
///
/// 安全要求：`sid` 必须是有效的 SID。
unsafe fn is_user(sid: PSID) -> Result<bool> {
    let mut token = HANDLE::default();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
        return Err(Error::last_os_error());
    }
    // In units of 8 bytes, as TOKEN_USER starts with a pointer. A SID has 68 bytes at most.
    // 以 8 字节为单位，因为 TOKEN_USER 以指针开头。SID 最多 68 字节。
    let mut buf = [0u64; 32];
    let mut len = 0;
    let got = GetTokenInformation(
        token,
        TokenUser,
        Some(buf.as_mut_ptr() as _),
        std::mem::size_of_val(&buf) as u32,
        &mut len,
    );
    let same = if got.is_ok() {
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        Ok(EqualSid(user.User.Sid, sid).is_ok())
    } else {
        Err(Error::last_os_error())
    };
    CloseHandle(token).ok();
    same
}

fn is_link(i: &BY_HANDLE_FILE_INFORMATION) -> bool {
    i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

fn is_folder(i: &BY_HANDLE_FILE_INFORMATION) -> bool {
    i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
}

/// `None` for whatever is not offered to a browser: anything but a plain file, a hidden one, and one with
/// more than one link, which may be a file from somewhere else.
///
/// 不能给浏览器的返回 `None`：不是普通文件、隐藏文件，以及不止一个链接的文件（可能是别处的文件）。
fn looks(i: &BY_HANDLE_FILE_INFORMATION) -> Option<Looks> {
    let hidden = i.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN.0 != 0;
    if is_folder(i) || is_link(i) || hidden || i.nNumberOfLinks != 1 {
        return None;
    }
    let both = |high: u32, low: u32| (high as u64) << 32 | low as u64;
    let time = i.ftLastWriteTime;
    Some(Looks {
        size: both(i.nFileSizeHigh, i.nFileSizeLow),
        modified: (both(time.dwHighDateTime, time.dwLowDateTime) as i64, 0),
        identity: Identity {
            device: i.dwVolumeSerialNumber as u64,
            file: both(i.nFileIndexHigh, i.nFileIndexLow),
        },
    })
}

fn hold(path: PathBuf, no_link: bool) -> Result<Folder> {
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS.0;
    if no_link {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT.0;
    }
    let held = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(flags)
        .open(&path)?;
    let i = info(&held)?;
    if !is_folder(&i) || no_link && is_link(&i) {
        return Err(Error::new(ErrorKind::InvalidInput, "not a plain folder"));
    }
    Ok(Folder {
        real: real_path(&held)?,
        path,
        _held: held,
    })
}

/// Opens the folder `name` in `dir`, and makes it if it is not there. No link, nobody else's.
///
/// 打开 `dir` 里的文件夹 `name`，没有就建立。不接受链接，也不接受别人的文件夹。
fn folder(dir: &Folder, name: &str) -> Result<Folder> {
    let path = dir.path.join(name);
    match std::fs::create_dir(&path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let new = hold(path, true)?;
    if !is_same_path(&new.real, &dir.real.join(name)) {
        return Err(Error::new(ErrorKind::InvalidInput, "leads elsewhere"));
    }
    if !is_own(&new._held)? {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "not the user's own",
        ));
    }
    Ok(new)
}

/// A name of one component. Backslashes, drives and streams are out: `Path::join` and the system give
/// them a meaning.
///
/// 只能是单独一级的名字。反斜杠、盘符、数据流都不行：`Path::join` 和系统会另作解释。
fn one(name: &OsStr) -> Result<&OsStr> {
    let bad = name.is_empty()
        || name == "."
        || name == ".."
        || name
            .encode_wide()
            .any(|c| c == 0 || c == b'/' as u16 || c == b'\\' as u16 || c == b':' as u16);
    if bad {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(name)
}

fn names(dir: &Folder, max: usize) -> Result<Vec<OsString>> {
    std::fs::read_dir(&dir.path)?
        .take(max)
        .map(|e| Ok(e?.file_name()))
        .collect()
}

impl Folders {
    pub fn open(home: &Path, fetching: bool) -> Result<Self> {
        // The home folder is where the system says; it may be behind a link of the administrator's.
        // 主目录以系统给出的为准；它前面可能有管理员设的链接。
        let home = hold(home.to_owned(), false)?;
        let root = folder(&home, ROOT)?;
        let received = folder(&root, IN)?;
        Ok(Self {
            partial: folder(&received, PARTIAL)?,
            out: match fetching {
                true => Some(folder(&root, OUT)?),
                false => None,
            },
            received,
            _root: root,
            _home: home,
        })
    }

    /// Bytes this user may still write there.
    pub fn free(&self) -> Result<u64> {
        let path = wide(&self.received.path);
        let mut free = 0;
        // SAFETY: `path` ends with a zero, and `free` is a valid place for the answer.
        // 安全说明：`path` 以零结尾，`free` 可写。
        let r = unsafe { GetDiskFreeSpaceExW(PCWSTR(path.as_ptr()), Some(&mut free), None, None) };
        if r.is_err() {
            return Err(Error::last_os_error());
        }
        Ok(free)
    }

    /// A file that was not there before.
    pub fn new_partial(&self, name: &str) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            // Deletion is shared, as the file is renamed while it is open.
            // 共享删除权限，因为要在打开状态下改名。
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(self.partial.path.join(one(OsStr::new(name))?))?;
        if !is_same_path(&real_path(&file)?, &self.partial.real.join(name)) {
            drop(file);
            self.remove_partial(name).ok();
            return Err(Error::new(ErrorKind::InvalidInput, "leads elsewhere"));
        }
        Ok(file)
    }

    pub fn remove_partial(&self, name: &str) -> Result<()> {
        std::fs::remove_file(self.partial.path.join(one(OsStr::new(name))?))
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

    fn out(&self) -> Result<&Folder> {
        self.out.as_ref().ok_or(ErrorKind::NotFound.into())
    }

    /// Without reading from it. `None`: not to be fetched.
    pub fn look(&self, name: &OsStr) -> Result<Option<Looks>> {
        // The backup flag is for folders, which could not be opened otherwise.
        // 备份标志是为了能打开文件夹，否则会报错。
        let flags = FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0;
        self.out_file(name, FILE_READ_ATTRIBUTES.0, flags)
            .map(|f| f.1)
    }

    /// The file and what it is, looked at through its own handle.
    ///
    /// 打开的文件，以及从它自己的句柄查到的情况。
    pub fn open_outgoing(&self, name: &OsStr) -> Result<(File, Option<Looks>)> {
        self.out_file(name, FILE_GENERIC_READ.0, FILE_FLAG_OPEN_REPARSE_POINT.0)
    }

    fn out_file(&self, name: &OsStr, access: u32, flags: u32) -> Result<(File, Option<Looks>)> {
        let file = OpenOptions::new()
            .access_mode(access)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(flags)
            .open(self.out()?.path.join(one(name)?))?;
        let looks = looks(&info(&file)?);
        // A link is not looked at any further, and leads nowhere.
        if looks.is_some() && !is_same_path(&real_path(&file)?, &self.out()?.real.join(name)) {
            return Err(Error::new(ErrorKind::InvalidInput, "leads elsewhere"));
        }
        Ok((file, looks))
    }

    /// Gives the finished file its name; `false` if there is something of that name. Never replaces
    /// anything.
    ///
    /// 给收完的文件换上正式名字；已有同名的返回 `false`。绝不替换任何东西。
    pub fn publish(&self, partial: &str, file: &File, name: &str) -> Result<bool> {
        let replaced = || Error::new(ErrorKind::Other, "the temporary file was replaced");
        // Still under its name, and not renamed away with another one in its place.
        // 确认它仍在原来的名字下，没有被挪走、换成别的文件。
        if !is_same_path(&real_path(file)?, &self.partial.real.join(partial)) {
            return Err(replaced());
        }
        let from = wide(self.partial.path.join(one(OsStr::new(partial))?));
        let to = wide(self.received.path.join(one(OsStr::new(name))?));
        // SAFETY: both paths end with a zero. Without MOVEFILE_REPLACE_EXISTING it fails when the name
        // is taken, and without MOVEFILE_COPY_ALLOWED it never leaves the volume.
        // 安全说明：两个路径都以零结尾。不带替换标志，名字已被占用就失败；不带复制标志，不会跨卷。
        let moved = unsafe {
            MoveFileExW(
                PCWSTR(from.as_ptr()),
                PCWSTR(to.as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved.is_err() {
            let e = Error::last_os_error();
            return match e.kind() {
                ErrorKind::AlreadyExists => Ok(false),
                _ => Err(e),
            };
        }
        if !is_same_path(&real_path(file)?, &self.received.real.join(name)) {
            return Err(replaced());
        }
        Ok(true)
    }

    /// Marks a file as one from the network: Windows then warns before it is opened.
    ///
    /// 标明文件来自网络：Windows 打开前会提醒。
    pub fn mark(&self, partial: &str, _file: &File) -> Result<()> {
        let mut stream = one(OsStr::new(partial))?.to_owned();
        stream.push(":Zone.Identifier");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.partial.path.join(stream))?
            .write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n")
    }
}
