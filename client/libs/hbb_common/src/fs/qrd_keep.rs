//! Doc 89e §2.2: files dropped into a remote picture. The controller looked for free names before,
//! but only the side that writes can keep a file that appeared since. So here the last step, giving
//! a complete file its name, never replaces anything: the system refuses, and the file gets another
//! name, which the controller is told. The unfinished parts are created in the same way, and
//! only those that this job created are ever continued or removed.
//!
//! 文档 89e §2.2：拖进远程画面的文件。控制端事先找过空着的名字，但之后才出现的文件，只有写的这一端保得住。
//! 所以最后改名这一步绝不替换：由系统拒绝，然后换一个名字，并告诉控制端。没有传完的部分也用独占方式创建，
//! 只有本任务自己创建的才会续传或删除。

use super::*;
use std::io::{ErrorKind, Result};

mod qrd_done;

/// `name`, `name (1)`, … like the controller.
const MAX_NAMES: u32 = 999;

/// What such a job has to remember.
#[derive(Debug, Default)]
pub struct Keep {
    /// Tells our unfinished parts from those of others, after a lost connection too.
    owner: String,
    /// The file whose `.download` and `.digest` this job created and has not finished.
    part: Option<PathBuf>,
    /// The first file of this connection: the only one that may be complete already.
    first: i32,
    /// File number and actual name of files that could not get their own.
    renamed: Vec<(i32, String)>,
    /// What this job finished last, in all its connections.
    /// 本任务（跨它的所有连接）最近传完的文件。
    done: qrd_done::DoneFiles,
    left: OldNames,
}

/// Old names (`.download`) of files that have their own name by now, and the new ones. A hard link gives
/// the new name, and then the old one could not be removed. Tried again with every file, and for the
/// last time when the job goes, in whatever way.
///
/// 已经有了正式名字的文件的旧名（`.download`）和新名：硬链接给了新名，旧名却没能删掉。每传完一个文件再试一次，
/// 任务对象释放时（不管怎样结束）最后试一次。
#[derive(Debug, Default)]
struct OldNames(Vec<(PathBuf, PathBuf)>);

impl OldNames {
    fn remove(&mut self) {
        self.0.retain(|(old, new)| {
            match (file_id_at(old), file_id_at(new)) {
                // Two names of one file: without the old one nothing is lost.
                // 同一个文件的两个名字，删掉旧的什么也不丢。
                (Some(a), Some(b)) if a == b => std::fs::remove_file(old).is_err(),
                // Not ours any more. 已经不是我们的了。
                (Some(_), Some(_)) => false,
                // Cannot be told now, for one that a scanner holds: later.
                // 现在看不出来（例如正被杀毒软件占着）：以后再看。
                _ => true,
            }
        });
    }
}

impl Drop for OldNames {
    fn drop(&mut self) {
        self.remove();
    }
}

fn with_end(path: &Path, end: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(end);
    p.into()
}

fn names(path: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let end = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()));
    let end = end.unwrap_or_default();
    std::iter::once(path.to_owned())
        .chain((1..=MAX_NAMES).map(move |i| path.with_file_name(format!("{stem} ({i}){end}"))))
}

/// Also a link that leads nowhere is there.
fn is_there(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Renames `from`; `AlreadyExists` if there is something at `to`, which stays as it is.
///
/// 改名；`to` 已经有东西时回答 `AlreadyExists`，那个东西不变。
fn rename_new(from: &Path, to: &Path) -> Result<()> {
    match rename_new_by_system(from, to) {
        // Not on this file system, or not on this system at all.
        None => claim_and_rename(from, to),
        Some(res) => res,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn rename_new_by_system(from: &Path, to: &Path) -> Option<Result<()>> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes());
    let (Ok(from), Ok(to)) = (c(from), c(to)) else {
        return Some(Err(ErrorKind::InvalidInput.into()));
    };
    // SAFETY: both are strings that end with a zero and live until the call returns.
    // 安全性：两个都是以零结尾的字符串，在调用返回之前一直有效。
    #[cfg(target_os = "macos")]
    let res = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    // SAFETY: as above. By its number, because an old glibc has no function for it.
    // 安全性：同上。按编号调用，因为旧的 glibc 没有这个函数。
    #[cfg(target_os = "linux")]
    let res = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    let unknown = [
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
        libc::EINVAL,
        // Some sandboxes refuse calls that they do not know.
        libc::EPERM,
    ];
    system_answer(res == 0, &unknown)
}

/// Neither "replace" nor "copy": the system refuses if the name is taken, whoever took it and
/// however late.
///
/// 不带“替换”，也不带“复制”：名字被占用时由系统拒绝，不管是谁、多晚占用的。
#[cfg(windows)]
fn rename_new_by_system(from: &Path, to: &Path) -> Option<Result<()>> {
    use std::os::windows::ffi::OsStrExt;
    let wide = |p: &Path| wide_path(p.as_os_str().encode_wide().collect());
    let (Some(from), Some(to)) = (wide(from), wide(to)) else {
        return Some(Err(ErrorKind::InvalidInput.into()));
    };
    // SAFETY: both are strings that end with a zero and live until the call returns.
    // 安全性：两个都是以零结尾的字符串，在调用返回之前一直有效。
    let res = unsafe { winapi::um::winbase::MoveFileExW(from.as_ptr(), to.as_ptr(), 0) };
    // INVALID_FUNCTION, NOT_SUPPORTED, CALL_NOT_IMPLEMENTED
    system_answer(res != 0, &[1, 50, 120])
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn rename_new_by_system(_from: &Path, _to: &Path) -> Option<Result<()>> {
    None
}

/// Right after the call. None: it is `unknown` here, and nothing was done.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn system_answer(is_done: bool, unknown: &[i32]) -> Option<Result<()>> {
    if is_done {
        return Some(Ok(()));
    }
    let err = std::io::Error::last_os_error();
    (!is_os_error(&err, unknown)).then_some(Err(err))
}

/// `path` for a call of Windows, with the final zero. The standard library does this for its own
/// calls: beyond 260 characters a path needs `\\?\` in front. None: there is a zero in it.
#[cfg(any(windows, test))]
fn wide_path(path: Vec<u16>) -> Option<Vec<u16>> {
    // A folder may have 12 less.
    const LONG: usize = 248;
    const SLASH: u16 = b'\\' as u16;
    if path.contains(&0) {
        return None;
    }
    let starts = |p: &[u16], s: &str| p.iter().copied().take(s.len()).eq(s.encode_utf16());
    let mut full = path;
    if full.len() >= LONG && !starts(&full, r"\\?\") && !starts(&full, r"\\.\") {
        for c in full.iter_mut().filter(|c| **c == b'/' as u16) {
            *c = SLASH;
        }
        let (prefix, skip) = match &full[..] {
            [SLASH, SLASH, ..] => (r"\\?\UNC\", 2),
            [_, colon, SLASH, ..] if *colon == b':' as u16 => (r"\\?\", 0),
            _ => ("", 0),
        };
        // With the prefix the system takes every part word for word. Without it, it leaves out dots
        // and spaces at the end, and an empty part.
        let is_changed = |p: &[u16]| {
            p.last()
                .map_or(true, |c| b". ".iter().any(|b| *c == *b as u16))
        };
        let mut parts = full.split(|c| *c == SLASH).skip(skip.max(1));
        let is_plain = !parts.any(is_changed);
        if is_plain && !prefix.is_empty() {
            full = prefix.encode_utf16().chain(full.drain(skip..)).collect();
        }
    }
    full.push(0);
    Some(full)
}

/// For systems and file systems without such a call. Where there are hard links, the name is
/// taken with one: it only works on a free name, and the file is whole the moment it has it —
/// nothing is replaced, nothing is cleaned up. Where there are no links, the name is held by
/// an empty claim, and only that one — known again by its identity — is replaced, and only
/// that one is cleaned up (doc 92 B2, 91 F3).
///
/// 用于没有这种调用的系统和文件系统。有硬链接时用硬链接拿名字：只有名字空着才拿得到，拿到时文件
/// 就已经是完整的——不替换什么，也没有什么要清理。没有硬链接的地方，用空文件占住名字，之后只有
/// 这个——凭身份重新认过的——才被替换，也只有它会被清理（文档 92 B2、91 F3）。
fn claim_and_rename(from: &Path, to: &Path) -> Result<()> {
    match std::fs::hard_link(from, to) {
        Ok(()) => {
            // If the old name stays, `keep_finish` sees it and goes on trying (`OldNames`).
            // 旧名若没删掉，`keep_finish` 会发现并继续尝试（`OldNames`）。
            std::fs::remove_file(from).ok();
            return Ok(());
        }
        // The name is taken: whoever has it keeps it. 名字被占：谁占着归谁。
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(e),
        // No hard links here, or a reason of its own: the empty claim below answers for
        // itself. 这里没有硬链接，或另有原因：下面的空占位自己会说明。
        Err(_) => {}
    }
    claim_and(to, || std::fs::rename(from, to))
}

/// What tells this file from every other one, also after its name was given to somebody
/// else: device and number. 跨设备与编号，把这一个文件和所有别的区分开，名字给了别人也一样。
#[cfg(unix)]
type FileId = (u64, u64);

/// What tells this file from every other one on Windows: volume and file index.
/// Windows 上把这一个文件和所有别的区分开的：卷序列号与文件索引。
#[cfg(windows)]
type FileId = (u32, u64);

#[cfg(unix)]
fn file_id(file: &std::fs::File) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(windows)]
fn file_id(file: &std::fs::File) -> Option<FileId> {
    use std::os::windows::io::AsRawHandle;
    use winapi::um::fileapi::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is ours and lives until the call returns; `info` is zeroed room of
    // exactly the size that the call writes to. The cast only reconciles the two c_void
    // typedefs: std's RawHandle (*mut core::ffi::c_void) and winapi's HANDLE
    // (*mut winapi::ctypes::c_void) name the same pointer.
    // 安全性：句柄是我们的，到调用返回一直有效；info 是按该调用写入大小清零的空间。转型只是
    // 调和两个 c_void 的 typedef：std 的 RawHandle 与 winapi 的 HANDLE 指的是同一种指针。
    let known = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } != 0;
    known.then(|| {
        (
            info.dwVolumeSerialNumber,
            (info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64,
        )
    })
}

#[cfg(not(any(unix, windows)))]
type FileId = ();

#[cfg(not(any(unix, windows)))]
fn file_id(_file: &std::fs::File) -> Option<FileId> {
    None
}

/// The identity of the file at `path` now, if it can be told. Only of an ordinary file: opening a named
/// pipe would wait for its other end.
///
/// `path` 处文件现在的身份，看不出来时为 None。只看普通文件：打开命名管道会一直等另一端。
fn file_id_at(path: &Path) -> Option<FileId> {
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let f = std::fs::File::open(path).ok()?;
    file_id(&f)
}

/// Only for tests: what a stranger does in the moment between our claim and our look at the
/// name. Filled in by `qrd_tests`, empty otherwise.
#[cfg(test)]
fn stranger_in_the_window(to: &Path) {
    qrd_tests::STRANGER_IN_THE_WINDOW.with(|s| s.borrow().as_ref().map(|stranger| stranger(to)));
}

/// Whether `to` is still our own empty claim: the very file that we created there (`claim`), and
/// still empty. What somebody else put there is his — his own file, or his words in ours.
///
/// `to` 是否仍是我们的空占位：正是我们建的那个文件（`claim`），而且仍然空着。别人的东西归别人——无论是
/// 他自己放的文件，还是写进我们占位里的内容。
fn still_ours(to: &Path, claim: Option<FileId>) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(to) else {
        return false;
    };
    if !meta.is_file() || meta.len() != 0 {
        return false;
    }
    match (claim, file_id_at(to)) {
        (Some(mine), Some(there)) => mine == there,
        // Without identities, the old word stays: an empty file (doc 91 F3 is kept at bay
        // only where identities are to be had).
        // 拿不到身份时维持旧口径：空文件即算（文档 91 F3 只在拿得到身份的地方被挡住）。
        (None, None) => true,
        _ => false,
    }
}

fn claim_and(to: &Path, rename: impl FnOnce() -> Result<()>) -> Result<()> {
    let file = new_file(to)?;
    let claim = file_id(&file);
    #[cfg(test)]
    stranger_in_the_window(to);
    // Only over our own empty claim: whatever came there since keeps the name (doc 92 B2). Between
    // this look and the rename there is still a moment, a very short one (doc 92a §3).
    // 只覆盖我们自己的空占位：期间换成别的什么的，名字归它（文档 92 B2）。这一眼与改名之间仍有
    // 极短的一瞬（文档 92a §3）。
    if !still_ours(to, claim) {
        return Err(ErrorKind::AlreadyExists.into());
    }
    // Windows does not replace a file that is open, on FAT and many network drives. Elsewhere it stays
    // open: as long as it is, no other file can get its number.
    // Windows 在 FAT 和许多网络盘上不能替换正打开着的文件。其他系统上一直开着：开着时，别的文件拿不到
    // 它的编号。
    #[cfg(windows)]
    drop(file);
    rename().map_err(|err| {
        // And only that one is cleaned up — by its identity and its emptiness, never by its
        // looks alone (doc 92 B2, 91 F3; doc 89e review R1).
        // 也只清理它——凭身份和仍然空着，绝不只凭长相（文档 92 B2、91 F3；文档 89e 评审 R1）。
        if still_ours(to, claim) {
            std::fs::remove_file(to).ok();
        }
        err
    })
}

fn new_file(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

impl TransferJob {
    /// This job never replaces a file. `owner` is the same when it goes on in a new connection, and
    /// no other job has it.
    ///
    /// 本任务绝不替换已有文件。`owner` 是任务归属标识：同一任务换连接继续时必须相同，不同任务之间不能相同。
    /// 调用者保证：只有 `.digest` 里记的是这个 `owner` 的 `.download` 半成品才会被本任务续传或清理；
    /// 文件一旦改名落盘就不再由半成品清理删除。
    pub fn qrd_keep_existing(&mut self, owner: String) {
        self.keep_with_notes_in(owner, qrd_done::folder());
    }

    fn keep_with_notes_in(&mut self, owner: String, folder: Option<PathBuf>) {
        self.keep = Some(Keep {
            done: qrd_done::DoneFiles::open(folder, &owner),
            owner,
            first: self.file_num,
            ..Default::default()
        });
    }

    /// The job ends here, well or not, and does not come back under this owner: what it noted for that
    /// goes, and nothing more is noted. Before the last `finish`. Not when only the connection is lost.
    ///
    /// 任务到此结束，不论成败，也不会再以这个 owner 回来：为续传记下的东西删掉，之后也不再记。在最后一次
    /// `finish` 之前调用。只是断线时不要调用。
    pub fn qrd_keep_end(&mut self) {
        if let Some(keep) = self.keep.as_mut() {
            keep.done.end();
        }
    }

    /// Files that got another name since the last call: number, and name as in the list.
    pub fn qrd_take_renamed(&mut self) -> Vec<(i32, String)> {
        let renamed = self.keep.as_mut().map(|k| std::mem::take(&mut k.renamed));
        renamed.unwrap_or_default()
    }

    /// Whether it holds a file open.
    pub fn qrd_is_open(&self) -> bool {
        self.data_stream.is_some()
    }

    pub fn qrd_keeps(&self) -> bool {
        self.keep.is_some()
    }

    fn wanted_path(&self, file_num: i32) -> ResultType<PathBuf> {
        match (&self.data_source, self.files.get(file_num as usize)) {
            (DataSource::FilePath(p), Some(f)) => join_validated_path(p, &f.name),
            _ => bail!("Wrong file number"),
        }
    }

    /// The controller is about to send file `file_num`: is a part of it here, or all of it?
    /// Whatever else has this name does not matter.
    ///
    /// 控制端要发第 `file_num` 个文件：这里有没有它的一部分，或者全部？别的同名文件不相干。
    pub async fn qrd_ask(
        &mut self,
        is_resume: bool,
        digest: &FileTransferDigest,
    ) -> ResultType<DigestCheckResult> {
        let file_num = digest.file_num;
        if file_num != self.file_num {
            // The one before it is done, and gets its name before this one looks for its own.
            self.finish().await;
            self.file_num = file_num;
        }
        self.next_file = file_num;
        let path = self.wanted_path(file_num)?;
        self.set_digest(digest.file_size, digest.last_modified);
        let Some(keep) = self.keep.as_mut().filter(|_| is_resume) else {
            return Ok(DigestCheckResult::NoSuchFile);
        };
        let mut free = 0;
        for at in names(&path) {
            let (part, note) = (with_end(&at, ".download"), with_end(&at, ".digest"));
            let ours = std::fs::read_to_string(&note)
                .ok()
                .and_then(|s| serde_json::from_str::<FileDigest>(&s).ok())
                .filter(|d| d.qrd_owner == keep.owner);
            let mut answer = FileTransferDigest {
                id: digest.id,
                file_num,
                last_modified: digest.last_modified,
                file_size: digest.file_size,
                is_identical: true,
                ..Default::default()
            };
            if let Some(ours) = ours {
                let same = (ours.size, ours.modified) == (digest.file_size, digest.last_modified);
                let len = std::fs::symlink_metadata(&part).map_or(0, |m| m.len());
                if same && (1..=digest.file_size).contains(&len) {
                    keep.part = Some(at);
                    answer.transferred_size = len;
                    return Ok(DigestCheckResult::NeedConfirm(answer));
                }
                // Of no use any more: the file has changed here, or nothing had come of it.
                std::fs::remove_file(&part).ok();
                std::fs::remove_file(&note).ok();
            } else if file_num == keep.first && is_complete(&at, digest) && keep.done.has(&at) {
                // Doc 92 B1: only a file that this job finished may be skipped. The note stays:
                // the next resume may ask for this very file again.
                //
                // 文档 92 B1：只有本任务传完的文件才能跳过。记录留着：下次续传可能还会再问这个文件。
                note_name(keep, file_num, &path, &at, &self.files);
                self.written_files += 1;
                return Ok(DigestCheckResult::NeedConfirm(answer));
            }
            // What stood in the way may be gone by now, so one free name is not the end.
            free += (!is_there(&at) && !is_there(&part)) as i32;
            if free == 2 {
                break;
            }
        }
        Ok(DigestCheckResult::NoSuchFile)
    }

    /// Creates a fresh `.download` and its `.digest` under a free candidate name (`create_new`, never
    /// reusing an existing file or part). Writes `owner` into the digest so a later connection can tell
    /// this job's partial file from somebody else's.
    ///
    /// 在空闲候选名下以排他方式（`create_new`）新建 `.download` 和对应的 `.digest`，绝不覆盖已存在的文件或
    /// 半成品。把 `owner` 写进 `.digest`，供换连接续传时区分这是本任务的半成品还是别人的；若 `.digest` 创建失败，
    /// 会删掉刚建好的 `.download` 再试下一个候选名或报错。
    pub(super) async fn keep_create(&mut self, file_num: i32) -> ResultType<()> {
        let path = self.wanted_path(file_num)?;
        if let Some(folder) = path.parent().filter(|p| !p.is_dir()) {
            std::fs::create_dir_all(folder)?;
        }
        let Some(keep) = self.keep.as_mut() else {
            bail!("Not such a job");
        };
        keep.part = None;
        self.digest.qrd_owner = keep.owner.clone();
        for at in names(&path) {
            if is_there(&at) {
                continue;
            }
            let part = with_end(&at, ".download");
            let file = match new_file(&part) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                res => res?,
            };
            match new_file(&with_end(&at, ".digest")) {
                Ok(mut note) => {
                    // Without it the file cannot be continued, that is all.
                    std::io::Write::write_all(&mut note, json!(self.digest).to_string().as_bytes())
                        .ok();
                }
                Err(e) => {
                    drop(file);
                    std::fs::remove_file(&part).ok();
                    if e.kind() == ErrorKind::AlreadyExists {
                        continue;
                    }
                    return Err(e.into());
                }
            }
            keep.part = Some(at);
            self.data_stream = Some(DataStream::FileStream(File::from_std(file)));
            self.current_size = 0;
            return Ok(());
        }
        bail!("No free name");
    }

    /// The part to go on with.
    pub(super) fn keep_part(&self) -> Option<PathBuf> {
        let part = self.keep.as_ref()?.part.as_ref()?;
        Some(with_end(part, ".download"))
    }

    /// The part is complete and closed: gives it a name that nobody has. After an error the callers
    /// (`finish`, `write`) remove the part and its `.digest`.
    ///
    /// 半成品写满且大小核对一致后落盘：从 `base` 起往后找第一个没被占用的候选名改名，遇到已存在（含同名
    /// 文件夹）一律跳过、绝不覆盖；落盘成功后删除对应 `.digest`、清空 `keep.part`，并通过 `note_name`
    /// 记下最终文件名（改名结果经上层 `QrdRenamed` 通知对端与恢复记录）。若出错或所有候选名都被占用则报错
    /// 返回，这里不动半成品；调用者（`finish`、`write`）随即用 `keep_remove` 把它和 `.digest` 一起删掉。
    pub(super) async fn keep_finish(&mut self) -> ResultType<()> {
        let path = self.wanted_path(self.file_num)?;
        let Some((keep, base)) = self.keep.as_mut().and_then(|k| {
            let base = k.part.clone()?;
            Some((k, base))
        }) else {
            bail!("No part of this file");
        };
        let part = with_end(&base, ".download");
        // An error while closing is not reported, on a network drive it may be the only one.
        let len = std::fs::metadata(&part)?.len();
        if len != self.current_size {
            bail!("{} bytes written, but {} are there", self.current_size, len);
        }
        // Not the other names before it: they were taken, or are of somebody who still writes.
        let mut found = None;
        for at in names(&path).skip_while(|p| *p != base) {
            match rename_patiently(&part, &at).await {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                // Windows says so if a folder has the name.
                Err(_) if is_there(&at) => {}
                res => {
                    res?;
                    found = Some(at);
                    break;
                }
            }
        }
        let Some(at) = found else {
            bail!("No free name");
        };
        std::fs::remove_file(with_end(&base, ".digest")).ok();
        keep.part = None;
        keep.left.remove();
        if is_there(&part) {
            keep.left.0.push((part, at.clone()));
        }
        let time = self.files.get(self.file_num as usize);
        let time = time.map_or(0, |f| f.modified_time);
        filetime::set_file_mtime(&at, filetime::FileTime::from_unix_time(time as _, 0)).ok();
        // Doc 92 B1: a connection that goes on may skip its first file only if this job finished it.
        // 文档 92 B1：续传的连接只有在首文件确是本任务传完的时，才能跳过它。
        keep.done.add(&at);
        note_name(keep, self.file_num, &path, &at, &self.files);
        Ok(())
    }

    /// Only what this job created.
    ///
    /// 先关闭并丢弃本任务的文件写句柄（Windows 上句柄未关会删不掉文件），再只删除 `keep.part` 记录的本任务
    /// 半成品 `.download` 与对应 `.digest`；绝不碰目标正式路径或其它任务的文件。`keep.part` 为 `None`
    /// 时（例如已经 `keep_finish` 落盘改名）什么都不删。
    pub(super) fn keep_remove(&mut self) {
        self.data_stream = None;
        if let Some(part) = self.keep.as_mut().and_then(|k| k.part.take()) {
            std::fs::remove_file(with_end(&part, ".download")).ok();
            std::fs::remove_file(with_end(&part, ".digest")).ok();
        }
    }
}

async fn rename_patiently(from: &Path, to: &Path) -> Result<()> {
    // A virus scanner may hold a new file for a moment.
    let mut retries = if cfg!(windows) { 5 } else { 0 };
    loop {
        match rename_new(from, to) {
            Err(e)
                if retries > 0
                    && !is_there(to)
                    && (is_denied(&e) || is_os_error(&e, os_errors::BUSY)) =>
            {
                retries -= 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            res => return res,
        }
    }
}

/// FAT keeps every other second only.
fn is_complete(path: &Path, digest: &FileTransferDigest) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let time = meta.modified().ok();
    let time = time.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    meta.is_file()
        && meta.len() == digest.file_size
        && time.map_or(false, |t| t.as_secs().abs_diff(digest.last_modified) <= 2)
}

fn note_name(keep: &mut Keep, file_num: i32, wanted: &Path, got: &Path, files: &[FileEntry]) {
    if wanted == got {
        return;
    }
    let name = get_file_name(got);
    let folder = files
        .get(file_num as usize)
        .and_then(|f| f.name.rfind(['/', '\\']).map(|i| &f.name[..=i]));
    let name = format!("{}{name}", folder.unwrap_or_default());
    keep.renamed.push((file_num, name));
}

#[cfg(test)]
mod qrd_tests;
