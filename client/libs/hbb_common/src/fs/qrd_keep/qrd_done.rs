//! Doc 92a §4: which files a job of dropped files has finished last. A connection that goes on asks
//! for its first file again, and only with this note may it be skipped: name, size and time alone do
//! not tell our file from one that somebody else put there.
//!
//! The note is in the program's own folder, never beside the user's files, where any name may be one
//! of his (b86 wrote `<name>.done` there and could destroy a file of that name). One small file for
//! each job; it goes when the job ends in any way, and after some days if the job never came back.
//! Whoever writes the files writes the note, into the config folder of the same account. Without a
//! note nothing is lost: the file is sent again, under another name.
//!
//! 文档 92a §4：拖放任务最近传完了哪些文件。续传的连接会重新询问首文件，只有凭这份记录才能跳过它：单凭名字、
//! 大小和时间，分不清是我们的文件还是别人放的。
//!
//! 记录放在程序自己的目录里，绝不放在用户的文件旁边：那里的任何名字都可能是用户自己的文件（b86 写的
//! `<名>.done` 会毁掉同名文件）。每个任务一个小文件；任务以任何方式结束都删掉，一直没有回来的过几天删掉。
//! 谁落盘就由谁写记录，写进同一账号的配置目录。没有记录也不丢数据：文件换个名字重传一遍。

use super::*;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

const FOLDER: &str = "qrd_drop";
/// The controller may be some files behind, not more.
/// 控制端最多落后这么几个文件，不会更多。
const MAX_FILES: usize = 16;
const MAX_LEN: usize = 64 * 1024;
const MAX_NOTES: usize = 64;
const KEPT_FOR: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct DoneFile {
    path: PathBuf,
    size: u64,
    /// As the file system gives it back, in seconds.
    modified: u64,
}

#[derive(Debug, Default)]
pub(super) struct DoneFiles {
    /// None: there is no folder for it, and nothing is noted.
    /// None：没有可放记录的目录，什么也不记。
    note: Option<PathBuf>,
    /// The last one was finished last.
    files: Vec<DoneFile>,
    is_over: bool,
}

/// The folder of the account that this process runs as.
///
/// 本进程所属账号的目录（只接受绝对路径）。
pub(super) fn folder() -> Option<PathBuf> {
    Some(Config::path(FOLDER)).filter(|p| p.is_absolute())
}

/// `owner` comes from another process, so it is not used as a file name.
///
/// `owner` 来自另一个进程，不可信，所以不直接当文件名用，只用它的散列。
pub(super) fn note_of(folder: &Path, owner: &str) -> PathBuf {
    let hash = Sha256::digest(owner.as_bytes());
    let name: String = hash[..16].iter().map(|b| format!("{b:02x}")).collect();
    folder.join(name + ".json")
}

impl DoneFiles {
    /// With what earlier connections of `owner` noted.
    ///
    /// 带上 `owner` 先前各连接记下的文件；顺手清掉过期的记录。
    pub(super) fn open(folder: Option<PathBuf>, owner: &str) -> Self {
        let note = folder.map(|f| {
            remove_old(&f);
            note_of(&f, owner)
        });
        Self {
            files: note.as_deref().and_then(read).unwrap_or_default(),
            note,
            is_over: false,
        }
    }

    /// `path` is complete and has its own name and time.
    ///
    /// `path` 已经传完，有了正式的名字和时间。
    pub(super) fn add(&mut self, path: &Path) {
        if let Some(file) = look(path) {
            self.add_file(file);
        }
    }

    fn add_file(&mut self, file: DoneFile) {
        let Some(note) = self.note.as_deref().filter(|_| !self.is_over) else {
            return;
        };
        // A path that is not text cannot be written down. In the list it would keep all the others from
        // being written as well.
        // 不是文本的路径写不下来；留在列表里，其他文件也会跟着写不进去。
        if serde_json::to_string(&file).is_err() {
            return;
        }
        self.files.retain(|f| f.path != file.path);
        self.files.push(file);
        let extra = self.files.len().saturating_sub(MAX_FILES);
        self.files.drain(..extra);
        while let Ok(text) = serde_json::to_string(&self.files) {
            if text.len() <= MAX_LEN {
                if let Err(err) = write(note, &text) {
                    log::debug!("Finished files are not noted: {err}");
                }
                return;
            }
            self.files.remove(0);
        }
    }

    /// Whether this job finished `path`, and nobody has changed it since.
    ///
    /// 是否本任务传完了 `path`，且之后没人改过它（路径、大小、修改时间都要相同）；只有为真才可跳过重传。
    pub(super) fn has(&self, path: &Path) -> bool {
        look(path).map_or(false, |file| self.files.contains(&file))
    }

    /// The job has ended, well or not: it will not come back.
    ///
    /// 任务已经结束，不论成败：它不会再回来。
    pub(super) fn end(&mut self) {
        self.is_over = true;
        self.files.clear();
        if let Some(note) = &self.note {
            std::fs::remove_file(note).ok();
        }
    }
}

fn look(path: &Path) -> Option<DoneFile> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    meta.is_file().then(|| DoneFile {
        path: path.to_owned(),
        size: meta.len(),
        modified: modified.as_secs(),
    })
}

fn read(note: &Path) -> Option<Vec<DoneFile>> {
    // Not a link, and not a pipe that never ends.
    // 不是链接，也不是永远读不完的管道。
    if !std::fs::symlink_metadata(note).ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    let file = std::fs::File::open(note).ok()?;
    file.take(MAX_LEN as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    serde_json::from_str(&text).ok()
}

/// A new file that nobody else has, then renamed: whoever reads sees the old note or the new one, and
/// a link in the way is replaced, not followed.
///
/// 先独占创建一个新文件，再改名：读到的要么是旧记录、要么是新记录；名字上若有链接，是替换它而不是跟着它写。
fn write(note: &Path, text: &str) -> Result<()> {
    make_folder(note.parent().ok_or(ErrorKind::InvalidInput)?)?;
    let new = note.with_extension(format!("{:016x}.new", rand::random::<u64>()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&new)?;
    let written = file.write_all(text.as_bytes());
    drop(file);
    let res = written.and_then(|_| std::fs::rename(&new, note));
    if res.is_err() {
        std::fs::remove_file(&new).ok();
    }
    res
}

/// Only for this account. A process that runs as one user with the folders of another (root with a
/// `HOME` that is not its own) must leave nothing there that the user cannot remove.
///
/// 只给本账号用。以某个用户身份运行、目录却是另一个用户的进程（例如 `HOME` 不是自己的 root），不能在那里
/// 留下用户删不掉的东西。
#[cfg(unix)]
fn make_folder(folder: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    // SAFETY: takes nothing, always succeeds. 安全性：没有参数，总是成功。
    let me = unsafe { libc::geteuid() };
    let above = folder.parent().ok_or(ErrorKind::InvalidInput)?;
    std::fs::create_dir_all(above)?;
    if std::fs::metadata(above)?.uid() != me {
        return Err(ErrorKind::PermissionDenied.into());
    }
    match std::fs::DirBuilder::new().mode(0o700).create(folder) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let meta = std::fs::symlink_metadata(folder)?;
    if !meta.is_dir() || meta.uid() != me {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The config folder is in the profile of the account (for SYSTEM in one that only the system can
/// write), and what is made there gets the rights of that folder.
///
/// 配置目录在该账号的用户目录里（SYSTEM 的则在只有系统能写的目录里），在那里建的东西继承该目录的权限。
#[cfg(not(unix))]
fn make_folder(folder: &Path) -> Result<()> {
    std::fs::create_dir_all(folder)?;
    if !std::fs::symlink_metadata(folder)?.is_dir() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Notes of jobs that never came back, and of writes that were interrupted.
///
/// 删掉一直没回来的任务的记录和写到一半的临时文件：只动本目录里的 `.json` / `.new` 普通文件，
/// 超过 `KEPT_FOR` 或超出 `MAX_NOTES` 个（留最新的）才删。
fn remove_old(folder: &Path) {
    if !std::fs::symlink_metadata(folder).map_or(false, |m| m.is_dir()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    let mut notes = vec![];
    for path in entries.flatten().map(|e| e.path()) {
        let is_ours = path
            .extension()
            .map_or(false, |e| e == "json" || e == "new");
        let meta = std::fs::symlink_metadata(&path).ok();
        let Some(time) = meta.filter(|m| m.is_file()).and_then(|m| m.modified().ok()) else {
            continue;
        };
        if is_ours {
            notes.push((time, path));
        }
    }
    // The newest first. 最新的在前。
    notes.sort_by(|a, b| b.0.cmp(&a.0));
    for (i, (time, path)) in notes.into_iter().enumerate() {
        // Not older than now: the clock was changed.
        // 比现在还新：时钟被改过，不按过期删。
        if i >= MAX_NOTES || time.elapsed().map_or(false, |t| t > KEPT_FOR) {
            std::fs::remove_file(path).ok();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Not every file system takes such a name, so there is no file here.
    #[test]
    fn qrd_a_path_that_is_not_text_does_not_stop_the_notes() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("qrd-done-{}", rand::random::<u64>()));
        let file = |name: &[u8]| DoneFile {
            path: PathBuf::from(std::ffi::OsStr::from_bytes(name)),
            size: 1,
            modified: 1,
        };
        let mut done = DoneFiles::open(Some(dir.join("notes")), "me");
        for name in [&b"/a"[..], b"/\xff", b"/b"] {
            done.add_file(file(name));
        }
        let again = DoneFiles::open(Some(dir.join("notes")), "me");
        assert_eq!(again.files, [file(b"/a"), file(b"/b")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
