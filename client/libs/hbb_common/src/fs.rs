#[cfg(windows)]
use std::os::windows::prelude::*;
use std::{
    fmt::{Debug, Display},
    io::Cursor,
    path::{Path, PathBuf},
    sync::atomic::{AtomicI32, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_derive::{Deserialize, Serialize};
use serde_json::json;
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufStream as TokioBufStream},
};

use crate::{anyhow::anyhow, bail, get_version_number, message_proto::*, ResultType, Stream};
// https://doc.rust-lang.org/std/os/windows/fs/trait.MetadataExt.html
use crate::{
    compress::{compress, try_decompress},
    config::Config,
};

mod qrd_keep;

static NEXT_JOB_ID: AtomicI32 = AtomicI32::new(1);

pub fn get_next_job_id() -> i32 {
    NEXT_JOB_ID.fetch_add(1, Ordering::SeqCst)
}

pub fn update_next_job_id(id: i32) {
    NEXT_JOB_ID.store(id, Ordering::SeqCst);
}

pub fn read_dir(path: &Path, include_hidden: bool) -> ResultType<FileDirectory> {
    read_dir_and_count(path, include_hidden, &mut 0)
}

/// `unnamed`: entries left out because their name cannot be sent.
fn read_dir_and_count(
    path: &Path,
    include_hidden: bool,
    unnamed: &mut u32,
) -> ResultType<FileDirectory> {
    let mut dir = FileDirectory {
        path: get_string(path),
        ..Default::default()
    };
    #[cfg(windows)]
    if "/" == &get_string(path) {
        let drives = unsafe { winapi::um::fileapi::GetLogicalDrives() };
        for i in 0..32 {
            if drives & (1 << i) != 0 {
                let name = format!(
                    "{}:",
                    std::char::from_u32('A' as u32 + i as u32).unwrap_or('A')
                );
                dir.entries.push(FileEntry {
                    name,
                    entry_type: FileType::DirDrive.into(),
                    ..Default::default()
                });
            }
        }
        return Ok(dir);
    }
    for entry in path.read_dir()?.flatten() {
        let p = entry.path();
        let name = p
            .file_name()
            .map(|p| p.to_str().unwrap_or(""))
            .unwrap_or("")
            .to_owned();
        if name.is_empty() {
            *unnamed += 1;
            continue;
        }
        let mut is_hidden = false;
        let meta;
        if let Ok(tmp) = std::fs::symlink_metadata(&p) {
            meta = tmp;
        } else {
            continue;
        }
        // docs.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants
        #[cfg(windows)]
        if meta.file_attributes() & 0x2 != 0 {
            is_hidden = true;
        }
        #[cfg(not(windows))]
        if name.find('.').unwrap_or(usize::MAX) == 0 {
            is_hidden = true;
        }
        if is_hidden && !include_hidden {
            continue;
        }
        let (entry_type, size) = {
            if p.is_dir() {
                if meta.file_type().is_symlink() {
                    (FileType::DirLink.into(), 0)
                } else {
                    (FileType::Dir.into(), 0)
                }
            } else if !meta.is_file() {
                // A link, or a pipe, socket or device: opening that could wait for ever, so
                // nobody may take it for a file.
                (FileType::FileLink.into(), 0)
            } else {
                (FileType::File.into(), meta.len())
            }
        };
        let modified_time = meta
            .modified()
            .map(|x| {
                x.duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .map(|x| x.as_secs())
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        dir.entries.push(FileEntry {
            name: get_file_name(&p),
            entry_type,
            is_hidden,
            size,
            modified_time,
            ..Default::default()
        });
    }
    Ok(dir)
}

#[inline]
pub fn get_file_name(p: &Path) -> String {
    p.file_name()
        .map(|p| p.to_str().unwrap_or(""))
        .unwrap_or("")
        .to_owned()
}

#[inline]
pub fn get_string(path: &Path) -> String {
    path.to_str().unwrap_or("").to_owned()
}

#[inline]
pub fn get_path(path: &str) -> PathBuf {
    Path::new(path).to_path_buf()
}

#[inline]
pub fn get_home_as_string() -> String {
    get_string(&Config::get_home())
}

/// What a folder holds that is not sent with it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SkippedEntries {
    pub links: u32,
    /// Pipes, sockets, devices.
    pub specials: u32,
    /// Folders that cannot be read, and names that cannot be sent.
    pub unreadable: u32,
}

fn read_dir_recursive(
    path: &Path,
    prefix: &Path,
    include_hidden: bool,
    skipped: &mut SkippedEntries,
) -> ResultType<Vec<FileEntry>> {
    let mut files = Vec::new();
    if path.is_dir() {
        // to-do: symbol link handling, cp the link rather than the content
        // to-do: file mode, for unix
        let fd = read_dir_and_count(path, include_hidden, &mut skipped.unreadable)?;
        for entry in fd.entries.iter() {
            match entry.entry_type.enum_value() {
                Ok(FileType::File) => {
                    let mut entry = entry.clone();
                    entry.name = get_string(&prefix.join(entry.name));
                    files.push(entry);
                }
                Ok(FileType::Dir) => {
                    if let Ok(mut tmp) = read_dir_recursive(
                        &path.join(&entry.name),
                        &prefix.join(&entry.name),
                        include_hidden,
                        skipped,
                    ) {
                        for entry in tmp.drain(0..) {
                            files.push(entry);
                        }
                    } else {
                        skipped.unreadable += 1;
                    }
                }
                Ok(FileType::DirLink) => skipped.links += 1,
                Ok(FileType::FileLink) => match std::fs::symlink_metadata(path.join(&entry.name)) {
                    Ok(m) if !m.file_type().is_symlink() => skipped.specials += 1,
                    _ => skipped.links += 1,
                },
                _ => {}
            }
        }
        Ok(files)
    } else if path.is_file() {
        let (size, modified_time) = if let Ok(meta) = std::fs::metadata(path) {
            (
                meta.len(),
                meta.modified()
                    .map(|x| {
                        x.duration_since(std::time::SystemTime::UNIX_EPOCH)
                            .map(|x| x.as_secs())
                            .unwrap_or(0)
                    })
                    .unwrap_or(0),
            )
        } else {
            (0, 0)
        };
        files.push(FileEntry {
            entry_type: FileType::File.into(),
            size,
            modified_time,
            ..Default::default()
        });
        Ok(files)
    } else {
        bail!("Not exists");
    }
}

pub fn get_recursive_files(path: &str, include_hidden: bool) -> ResultType<Vec<FileEntry>> {
    Ok(qrd_recursive_files(path, include_hidden)?.0)
}

/// [`get_recursive_files`], and how much it left out.
fn qrd_recursive_files(
    path: &str,
    include_hidden: bool,
) -> ResultType<(Vec<FileEntry>, SkippedEntries)> {
    let mut skipped = SkippedEntries::default();
    let files = read_dir_recursive(&get_path(path), &get_path(""), include_hidden, &mut skipped)?;
    Ok((files, skipped))
}

fn read_empty_dirs_recursive(
    path: &Path,
    prefix: &Path,
    include_hidden: bool,
) -> ResultType<Vec<FileDirectory>> {
    let mut dirs = Vec::new();
    if path.is_dir() {
        // to-do: symbol link handling, cp the link rather than the content
        // to-do: file mode, for unix
        let fd = read_dir(path, include_hidden)?;
        // One with nothing but links or pipes, which stay here, is empty over there.
        let goes = |e: &FileEntry| {
            let t = e.entry_type.enum_value();
            matches!(t, Ok(FileType::File) | Ok(FileType::Dir))
        };
        if !fd.entries.iter().any(goes) {
            dirs.push(fd);
        } else {
            for entry in fd.entries.iter() {
                match entry.entry_type.enum_value() {
                    Ok(FileType::Dir) => {
                        if let Ok(mut tmp) = read_empty_dirs_recursive(
                            &path.join(&entry.name),
                            &prefix.join(&entry.name),
                            include_hidden,
                        ) {
                            for entry in tmp.drain(0..) {
                                dirs.push(entry);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(dirs)
    } else if path.is_file() {
        Ok(dirs)
    } else {
        bail!("Not exists");
    }
}

pub fn get_empty_dirs_recursive(
    path: &str,
    include_hidden: bool,
) -> ResultType<Vec<FileDirectory>> {
    read_empty_dirs_recursive(&get_path(path), &get_path(""), include_hidden)
}

#[inline]
pub fn is_file_exists(file_path: &str) -> bool {
    return Path::new(file_path).exists();
}

#[inline]
pub fn can_enable_overwrite_detection(version: i64) -> bool {
    version >= get_version_number("1.1.10")
}

#[repr(i32)]
#[derive(Copy, Clone, Serialize, Debug, PartialEq)]
pub enum JobType {
    Generic = 0,
    Printer = 1,
}

impl Default for JobType {
    fn default() -> Self {
        JobType::Generic
    }
}

impl From<JobType> for file_transfer_send_request::FileType {
    fn from(t: JobType) -> Self {
        match t {
            JobType::Generic => file_transfer_send_request::FileType::Generic,
            JobType::Printer => file_transfer_send_request::FileType::Printer,
        }
    }
}

impl From<i32> for JobType {
    fn from(value: i32) -> Self {
        match value {
            0 => JobType::Generic,
            1 => JobType::Printer,
            _ => JobType::Generic,
        }
    }
}

impl Into<i32> for JobType {
    fn into(self) -> i32 {
        self as i32
    }
}

impl JobType {
    pub fn from_proto(t: ::protobuf::EnumOrUnknown<file_transfer_send_request::FileType>) -> Self {
        match t.enum_value() {
            Ok(file_transfer_send_request::FileType::Generic) => JobType::Generic,
            Ok(file_transfer_send_request::FileType::Printer) => JobType::Printer,
            _ => JobType::Generic,
        }
    }
}

#[derive(Debug)]
pub enum DataSource {
    FilePath(PathBuf),
    MemoryCursor(Cursor<Vec<u8>>),
}

impl Default for DataSource {
    fn default() -> Self {
        DataSource::FilePath(PathBuf::new())
    }
}

impl serde::Serialize for DataSource {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            DataSource::FilePath(p) => serializer.serialize_str(p.to_str().unwrap_or("")),
            DataSource::MemoryCursor(_) => serializer.serialize_str(""),
        }
    }
}

impl Display for DataSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataSource::FilePath(p) => write!(f, "File: {}", p.to_string_lossy().to_string()),
            DataSource::MemoryCursor(_) => write!(f, "Bytes"),
        }
    }
}

impl DataSource {
    fn for_log(&self) -> String {
        match self {
            DataSource::FilePath(p) => format!("File: {}", qrd_name_for_log(&p.to_string_lossy())),
            DataSource::MemoryCursor(_) => "Bytes".to_owned(),
        }
    }

    fn to_meta(&self) -> String {
        match self {
            DataSource::FilePath(p) => p.to_string_lossy().to_string(),
            DataSource::MemoryCursor(_) => "".to_string(),
        }
    }
}

enum DataStream {
    FileStream(File),
    BufStream(TokioBufStream<Cursor<Vec<u8>>>),
}

impl Debug for DataStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataStream::FileStream(fs) => write!(f, "{:?}", fs),
            DataStream::BufStream(_) => write!(f, "BufStream"),
        }
    }
}

impl DataStream {
    async fn write_all(&mut self, buf: &[u8]) -> ResultType<()> {
        match self {
            DataStream::FileStream(fs) => fs.write_all(buf).await?,
            DataStream::BufStream(bs) => bs.write_all(buf).await?,
        }
        Ok(())
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            DataStream::FileStream(fs) => fs.read(buf).await,
            DataStream::BufStream(bs) => bs.read(buf).await,
        }
    }
}

#[derive(Default, Serialize, Deserialize, Debug)]
pub struct FileDigest {
    pub size: u64,
    pub modified: u64,
    /// Doc 89e §2.2: the job that writes this file, see `qrd_keep`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub qrd_owner: String,
}

#[derive(Default, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TransferJob {
    pub id: i32,
    pub r#type: JobType,
    pub remote: String,
    pub data_source: DataSource,
    pub show_hidden: bool,
    pub is_remote: bool,
    pub is_last_job: bool,
    pub is_resume: bool,
    pub file_num: i32,
    #[serde(skip_serializing)]
    files: Vec<FileEntry>,
    pub conn_id: i32, // server only
    /// The peer takes the other files when one cannot be read here (dropped files, b85 and later).
    #[serde(skip_serializing)]
    pub qrd_goes_on: bool,
    /// What this side does not send, as its folder holds more than files.
    #[serde(skip_serializing)]
    pub skipped: SkippedEntries,

    #[serde(skip_serializing)]
    data_stream: Option<DataStream>,
    pub total_size: u64,
    finished_size: u64,
    transferred: u64,
    enable_overwrite_detection: bool,
    file_confirmed: bool,
    // indicating the last file is skipped
    file_skipped: bool,
    file_is_waiting: bool,
    default_overwrite_strategy: Option<bool>,
    #[serde(skip_serializing)]
    digest: FileDigest,

    /// This side writes the files (`new_write`).
    #[serde(skip_serializing)]
    is_write: bool,
    /// Bytes of the file being written that are in `finished_size`.
    #[serde(skip_serializing)]
    current_size: u64,
    /// Files that are in place under their own name.
    #[serde(skip_serializing)]
    written_files: i32,
    #[serde(skip_serializing)]
    failures: WriteFailures,
    /// The first file that has not come to its end: the one the peer is at.
    #[serde(skip_serializing)]
    next_file: i32,
    /// The file the peer asked about last. It could open that one.
    #[serde(skip_serializing)]
    asked_file: Option<i32>,
    #[serde(skip_serializing)]
    sync_time: SyncTime,
    /// Never replaces a file, see `qrd_keep`.
    #[serde(skip_serializing)]
    keep: Option<qrd_keep::Keep>,
    #[cfg(test)]
    #[serde(skip_serializing)]
    inject: Option<(tests::FailAt, i32)>,
}

/// Limits how long a session waits for a slow disk. Nothing else is answered meanwhile, and both
/// sides give up after 30 s of silence. What is over the limit is left to the system.
///
/// 限制会话等待慢速磁盘的时间：等待时不能回应对方，而两端超过 30 秒没有消息就会断开。
/// 超出的部分交给系统自己写。
#[derive(Debug)]
struct SyncTime {
    since: std::time::Instant,
    spent: Duration,
}

impl Default for SyncTime {
    fn default() -> Self {
        Self {
            since: std::time::Instant::now(),
            spent: Duration::ZERO,
        }
    }
}

impl SyncTime {
    const MAX: Duration = Duration::from_secs(10);
    const PERIOD: Duration = Duration::from_secs(30);

    /// What is left of the time for this period.
    fn left(&mut self) -> Duration {
        if self.since.elapsed() >= Self::PERIOD {
            *self = Self::default();
        }
        Self::MAX.saturating_sub(self.spent)
    }

    /// `None` if the time was up before `sync` was done.
    async fn limit<T>(&mut self, sync: impl std::future::Future<Output = T>) -> Option<T> {
        let left = self.left();
        if left.is_zero() {
            return None;
        }
        let start = std::time::Instant::now();
        let res = tokio::time::timeout(left, sync).await.ok();
        self.spent += start.elapsed();
        res
    }
}

/// Why a file was not written, as far as the user can do something about it.
#[derive(Debug, Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WriteFailReason {
    /// Nothing can be put into the folder.
    Folder,
    /// Only this file is protected.
    File,
    Full,
    Busy,
    /// The peer could not read it.
    Peer,
    #[default]
    #[serde(other)]
    Other,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct WriteFailure {
    pub reason: WriteFailReason,
    /// The file, or the folder if the transfer was not started.
    pub name: String,
    /// The error of the system.
    pub detail: String,
}

#[derive(Debug, Default)]
struct WriteFailures {
    count: i32,
    first: Option<WriteFailure>,
    /// The last file that failed: what still arrives of it is thrown away.
    file_num: Option<i32>,
    /// Going on cannot give another file.
    stop: bool,
}

/// How a transfer with files that were not written came to its end.
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WriteEnd {
    Refused,
    Stopped,
    Partial,
    /// Only an empty folder is missing.
    Folder,
}

/// What the error text of a job starts with when files could not be written; JSON follows, see
/// `write_failed_text`. The window of the controlling side reads it (`QrdWriteFailed`).
pub const WRITE_FAILED: &str = "qrd_write_failed:";

fn write_failed_text(
    end: WriteEnd,
    first: &WriteFailure,
    failed: i32,
    written: i32,
    size: u64,
) -> String {
    let v = json!({
        "end": end,
        "reason": first.reason,
        "name": first.name,
        "detail": first.detail,
        "failed": failed,
        "written": written,
        "size": size,
    });
    format!("{WRITE_FAILED}{v}")
}

/// What a log may say about a file or folder: how deep, how long, and the kind. Names tell what
/// people work on, and logs are passed on.
///
/// 日志里对文件或文件夹只写层数、长度和类型。名称会透露别人在做什么，而日志是会转交的。
pub fn qrd_name_for_log(path: &str) -> String {
    let mut parts = path.split(['/', '\\']).filter(|p| !p.is_empty());
    let name = parts.next_back().unwrap_or_default();
    let kind = match name.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty()
                && (1..=5).contains(&ext.len())
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            format!(" .{ext}")
        }
        _ => String::new(),
    };
    format!(
        "<{} folder(s), {} characters{kind}>",
        parts.count(),
        name.chars().count()
    )
}

/// The error text of a job that was not started because of `failure`.
pub fn write_refused_text(failure: &WriteFailure) -> String {
    log::error!(
        "Transfer not started, cannot write to {}: {}",
        qrd_name_for_log(&failure.name),
        failure.detail
    );
    write_failed_text(WriteEnd::Refused, failure, 0, 0, 0)
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct TransferJobMeta {
    #[serde(default)]
    pub id: i32,
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub show_hidden: bool,
    #[serde(default)]
    pub file_num: i32,
    #[serde(default)]
    pub is_remote: bool,
    /// The user had not resumed it: a reconnect must not do so either.
    #[serde(default)]
    pub paused: bool,
    /// Files that were not written before the connection was lost, and why the first one was not.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failed: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failure: Option<WriteFailure>,
}

fn is_zero(n: &i32) -> bool {
    *n == 0
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct RemoveJobMeta {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub is_remote: bool,
    #[serde(default)]
    pub no_confirm: bool,
}

#[inline]
fn get_ext(name: &str) -> &str {
    if let Some(i) = name.rfind('.') {
        return &name[i + 1..];
    }
    ""
}

#[inline]
fn is_compressed_file(name: &str) -> bool {
    let compressed_exts = ["xz", "gz", "zip", "7z", "rar", "bz2", "tgz", "png", "jpg"];
    let ext = get_ext(name);
    compressed_exts.contains(&ext)
}

pub fn validate_file_name_no_traversal(name: &str) -> ResultType<()> {
    if name.bytes().any(|b| b == 0) {
        bail!("file name contains null bytes");
    }
    let has_traversal = name
        .split(|c: char| c == '/' || (cfg!(windows) && c == '\\'))
        .filter(|s| !s.is_empty())
        .any(|s| s == "..");
    if has_traversal {
        bail!("path traversal detected in file name");
    }
    #[cfg(windows)]
    {
        if name.len() >= 2 {
            let bytes = name.as_bytes();
            if bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                bail!("absolute path detected in file name");
            }
        }
        if name.starts_with('/') || name.starts_with('\\') {
            bail!("absolute path detected in file name");
        }
    }
    #[cfg(not(windows))]
    if name.starts_with('/') {
        bail!("absolute path detected in file name");
    }
    Ok(())
}

/// Whether `name` is one path component: what a peer may call an entry of a
/// directory listing. The controlling side joins these names to a local
/// directory when it downloads, so a separator or `..` in them would choose
/// where the file lands (doc 43, FL-01). `windows`: the rules of the side that
/// joins; drives ("C:") are only listed, never joined, and are not names here.
pub fn is_single_file_name(name: &str, windows: bool) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(|c| c == '/' || c == '\0' || (windows && (c == '\\' || c == ':')))
}

/// Drops the entries of a peer's directory listing whose name is not a single
/// component. Drives are kept: they can be opened but not transferred.
pub fn retain_listable_entries(entries: &mut Vec<FileEntry>) -> usize {
    let before = entries.len();
    entries.retain(|e| {
        let b = e.name.as_bytes();
        let drive = e.entry_type == FileType::DirDrive.into()
            && b.len() == 2
            && b[0].is_ascii_alphabetic()
            && b[1] == b':';
        drive || is_single_file_name(&e.name, cfg!(windows))
    });
    before - entries.len()
}

/// A name below a folder: what a peer may say that a file of ours is called now.
pub fn is_relative_name(name: &str) -> bool {
    !name.is_empty() && validate_file_name_no_traversal(name).is_ok()
}

fn validate_transfer_file_names(files: &[FileEntry]) -> ResultType<()> {
    // Single-file transfer may use an empty relative name, because
    // the destination file path is carried by transfer metadata.
    if files.len() == 1 && files.first().map_or(false, |f| f.name.is_empty()) {
        return Ok(());
    }
    for file in files {
        if file.name.is_empty() {
            bail!("empty file name in multi-file transfer");
        }
        validate_file_name_no_traversal(&file.name)?;
    }
    Ok(())
}

#[inline]
fn validate_fs_path_argument(path: &str, arg_name: &str) -> ResultType<()> {
    if path.is_empty() {
        bail!("{arg_name} cannot be empty");
    }
    if path.bytes().any(|b| b == 0) {
        bail!("{arg_name} contains null bytes");
    }
    Ok(())
}

fn validate_no_symlink_components(base: &PathBuf, name: &str) -> ResultType<()> {
    if name.is_empty() {
        return Ok(());
    }
    let mut current = base.clone();
    for component in Path::new(name).components() {
        match component {
            std::path::Component::Normal(seg) => {
                current.push(seg);
                // Best-effort guard: path-based checks are inherently TOCTOU-prone
                // if local filesystem state changes between validation and write.
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        // This is inherent to filesystem-based checks and acknowledged as a limitation.
                        // For true protection, you'd need openat(2) / O_NOFOLLOW at write time.
                        if meta.file_type().is_symlink() {
                            bail!("symlink path component is not allowed");
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        // Component does not exist yet, continue best-effort validation.
                    }
                    Err(err) => {
                        bail!(
                            "failed to validate path component '{}': {}",
                            current.display(),
                            err
                        );
                    }
                }
            }
            std::path::Component::CurDir => {}
            _ => {
                bail!("invalid file name component");
            }
        }
    }
    Ok(())
}

/// Validate an untrusted relative file name and existing path components before joining it.
pub fn join_validated_path(base: &PathBuf, name: &str) -> ResultType<PathBuf> {
    validate_file_name_no_traversal(name)?;
    validate_no_symlink_components(base, name)?;
    Ok(TransferJob::join(base, name))
}

// The numbers are used because the `ErrorKind` names came after the Rust version of the Windows build.
#[cfg(windows)]
mod os_errors {
    // DISK_FULL, HANDLE_DISK_FULL, DISK_RESOURCES_EXHAUSTED, DISK_QUOTA_EXCEEDED
    pub const FULL: &[i32] = &[112, 39, 314, 1295];
    // WRITE_PROTECT
    pub const READ_ONLY: &[i32] = &[19];
    // SHARING_VIOLATION, LOCK_VIOLATION
    pub const BUSY: &[i32] = &[32, 33];
    // INVALID_FUNCTION, NOT_SUPPORTED, INVALID_PARAMETER
    pub const NO_SYNC: &[i32] = &[1, 50, 87];
}
#[cfg(not(windows))]
mod os_errors {
    pub const FULL: &[i32] = &[libc::ENOSPC, libc::EDQUOT];
    pub const READ_ONLY: &[i32] = &[libc::EROFS];
    pub const BUSY: &[i32] = &[libc::ETXTBSY, libc::EBUSY];
    pub const NO_SYNC: &[i32] = &[
        libc::EINVAL,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
        libc::ENOTTY,
    ];
}

fn is_os_error(err: &std::io::Error, codes: &[i32]) -> bool {
    err.raw_os_error().map_or(false, |c| codes.contains(&c))
}

fn is_denied(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied || is_os_error(err, os_errors::READ_ONLY)
}

/// Whether a file can be put into `dir`, found out by doing it: permission bits say little on
/// Windows and on network drives. A missing `dir` is judged by whether it can be created.
/// Nothing is left behind.
fn probe_folder(dir: &Path) -> std::io::Result<()> {
    let mut missing = None;
    let mut existing = dir;
    loop {
        if existing.as_os_str().is_empty() {
            existing = Path::new(".");
            break;
        }
        match std::fs::metadata(existing) {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing = Some(existing);
                existing = existing.parent().ok_or(err)?;
            }
            Err(err) => return Err(err),
        }
    }
    // Not a file in the folder above: a user may make folders in the root of a drive, but not files.
    if let Some(missing) = missing {
        return match std::fs::create_dir(missing) {
            Ok(()) => {
                std::fs::remove_dir(missing).ok();
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(err),
        };
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    // A name like that of the files to come: a share may forbid others, `.x` or `x.tmp` say.
    let path = existing.join(format!("qrd-{}-{nanos}.download", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        // The system removes it, even if this process ends right here.
        options
            .access_mode(GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
    }
    drop(options.open(&path)?);
    #[cfg(not(windows))]
    std::fs::remove_file(&path).ok();
    Ok(())
}

/// The reason to refuse, if `err` of `probe_folder` is one. Anything unclear is left to the
/// transfer itself: a check must not stop what would have worked.
fn probe_refusal(folder: &Path, err: &std::io::Error) -> Option<WriteFailure> {
    let reason = if is_denied(err) {
        WriteFailReason::Folder
    } else if is_os_error(err, os_errors::FULL) {
        WriteFailReason::Full
    } else {
        return None;
    };
    Some(WriteFailure {
        reason,
        name: get_string(folder),
        detail: err.to_string(),
    })
}

/// `folder`: where the file or folder was to be put.
fn fail_reason(err: &anyhow::Error, folder: Option<&Path>) -> WriteFailReason {
    let Some(err) = err.downcast_ref::<std::io::Error>() else {
        return WriteFailReason::Other;
    };
    if is_os_error(err, os_errors::FULL) {
        WriteFailReason::Full
    } else if is_os_error(err, os_errors::BUSY) {
        WriteFailReason::Busy
    } else if !is_denied(err) {
        WriteFailReason::Other
    } else if folder.map_or(false, |f| probe_folder(f).is_ok()) {
        WriteFailReason::File
    } else {
        WriteFailReason::Folder
    }
}

/// The error text when an empty folder of a transfer could not be created.
pub fn folder_failed_text(folder: &str, err: &anyhow::Error) -> String {
    log::error!("Folder not created: {}: {}", qrd_name_for_log(folder), err);
    let failure = WriteFailure {
        reason: fail_reason(err, None),
        name: folder.to_owned(),
        detail: err.to_string(),
    };
    write_failed_text(WriteEnd::Folder, &failure, 0, 0, 0)
}

/// Before anything is asked of the peer: `target` is the file or the folder to be made, it is not
/// known which. `None` when it may work; `check_targets` looks again when the list is there.
pub fn check_new_target(target: &Path) -> Option<WriteFailure> {
    if target.is_dir() {
        // Its files may all belong into folders below it, with other permissions.
        return None;
    }
    let folder = target.parent()?;
    let refusal = probe_refusal(folder, &probe_folder(folder).err()?)?;
    // As in `probe_folder`: a folder may be allowed where a file is not.
    if probe_folder(target).is_ok() {
        return None;
    }
    Some(refusal)
}

/// What a file is read by.
pub const READ_BLOCK: usize = 128 * 1024;

impl TransferJob {
    #[allow(clippy::too_many_arguments)]
    pub fn new_write(
        id: i32,
        r#type: JobType,
        remote: String,
        data_source: DataSource,
        file_num: i32,
        show_hidden: bool,
        is_remote: bool,
        enable_overwrite_detection: bool,
    ) -> Self {
        log::info!("new write {}", data_source.for_log());
        Self {
            id,
            r#type,
            remote,
            data_source,
            file_num,
            show_hidden,
            is_remote,
            files: Vec::new(),
            total_size: 0,
            enable_overwrite_detection,
            is_write: true,
            written_files: file_num.max(0),
            next_file: file_num.max(0),
            ..Default::default()
        }
    }

    pub fn with_files(mut self, files: Vec<FileEntry>) -> ResultType<Self> {
        self.set_files(files)?;
        Ok(self)
    }

    pub fn new_read(
        id: i32,
        r#type: JobType,
        remote: String,
        data_source: DataSource,
        file_num: i32,
        show_hidden: bool,
        is_remote: bool,
        enable_overwrite_detection: bool,
    ) -> ResultType<Self> {
        log::info!("new read {}", data_source.for_log());
        let mut skipped = SkippedEntries::default();
        let (files, total_size) = match &data_source {
            DataSource::FilePath(p) => {
                let p = p.to_str().ok_or(anyhow!("Invalid path"))?;
                let files;
                (files, skipped) = qrd_recursive_files(p, show_hidden)?;
                let total_size = files.iter().map(|x| x.size).sum();
                (files, total_size)
            }
            DataSource::MemoryCursor(c) => (Vec::new(), c.get_ref().len() as u64),
        };
        Ok(Self {
            id,
            r#type,
            remote,
            data_source,
            file_num,
            show_hidden,
            is_remote,
            files,
            total_size,
            skipped,
            enable_overwrite_detection,
            ..Default::default()
        })
    }

    pub async fn get_buf_data(self) -> ResultType<Option<Vec<u8>>> {
        match self.data_stream {
            Some(DataStream::BufStream(mut bs)) => {
                bs.flush().await?;
                Ok(Some(bs.into_inner().into_inner()))
            }
            _ => Ok(None),
        }
    }

    #[inline]
    pub fn files(&self) -> &Vec<FileEntry> {
        &self.files
    }

    #[inline]
    pub fn set_files(&mut self, files: Vec<FileEntry>) -> ResultType<()> {
        validate_transfer_file_names(&files)?;
        if let DataSource::FilePath(base) = &self.data_source {
            for file in &files {
                validate_no_symlink_components(base, &file.name)?;
            }
        }
        self.total_size = files.iter().map(|x| x.size).sum();
        self.files = files;
        Ok(())
    }

    #[inline]
    pub fn set_digest(&mut self, size: u64, modified: u64) {
        self.digest.size = size;
        self.digest.modified = modified;
    }

    #[inline]
    pub fn id(&self) -> i32 {
        self.id
    }

    #[inline]
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    #[inline]
    pub fn finished_size(&self) -> u64 {
        self.finished_size
    }

    #[inline]
    pub fn transferred(&self) -> u64 {
        self.transferred
    }

    #[inline]
    pub fn file_num(&self) -> i32 {
        self.file_num
    }

    fn resolve_entry_path(&self, base: &PathBuf, name: &str) -> Option<PathBuf> {
        if self.r#type == JobType::Generic {
            match join_validated_path(base, name) {
                Ok(path) => Some(path),
                Err(err) => {
                    log::error!("Invalid file name in transfer job {}: {}", self.id, err);
                    None
                }
            }
        } else {
            Some(Self::join(base, name))
        }
    }

    /// The file being written is complete: gives it its own name. An error means it is not there.
    async fn finish_file(&mut self) -> ResultType<()> {
        if !matches!(self.data_stream, Some(DataStream::FileStream(_))) {
            return Ok(());
        }
        let Some(DataStream::FileStream(mut file)) = self.data_stream.take() else {
            return Ok(());
        };
        #[cfg(test)]
        self.injected(tests::FailAt::Sync)?;
        // `write_all` returns before the data is written; only `flush` gives the error of the
        // last write, `sync_all` drops it.
        file.flush().await?;
        match self.sync_time.limit(file.sync_all()).await {
            // Some network drives cannot do it.
            Some(Err(err)) if !is_os_error(&err, os_errors::NO_SYNC) => return Err(err.into()),
            Some(_) => {}
            None => log::debug!("Job {}: the disk is slow, not waiting for it", self.id),
        }
        drop(file);
        if self.keep.is_some() {
            self.keep_finish().await?;
        } else if self.r#type != JobType::Printer {
            let entry = self
                .files
                .get(self.file_num as usize)
                .ok_or(anyhow!("Wrong file number"))?;
            let DataSource::FilePath(p) = &self.data_source else {
                return Ok(());
            };
            let path = join_validated_path(p, &entry.name)?;
            let download_path = format!("{}.download", get_string(&path));
            // An error while closing is not reported, on a network drive it may be the only one.
            let len = std::fs::metadata(&download_path)?.len();
            if len != self.current_size {
                bail!("{} bytes written, but {} are there", self.current_size, len);
            }
            Self::rename_download(&download_path, &path).await?;
            std::fs::remove_file(format!("{}.digest", get_string(&path))).ok();
            filetime::set_file_mtime(
                &path,
                filetime::FileTime::from_unix_time(entry.modified_time as _, 0),
            )
            .ok();
        }
        self.written_files += 1;
        self.current_size = 0;
        Ok(())
    }

    /// Whether an error of renaming to `to` may go away by itself.
    fn may_pass(err: &std::io::Error, to: &Path) -> bool {
        // Not if the file there is protected: with many of them the waiting adds up.
        let protected =
            std::fs::metadata(to).map_or(false, |m| m.is_dir() || m.permissions().readonly());
        !protected && (is_denied(err) || is_os_error(err, os_errors::BUSY))
    }

    async fn rename_download(from: &str, to: &Path) -> std::io::Result<()> {
        // A virus scanner may hold a new file for a moment.
        let mut retries = if cfg!(windows) { 5 } else { 0 };
        loop {
            match std::fs::rename(from, to) {
                Err(err) if retries > 0 && Self::may_pass(&err, to) => {
                    retries -= 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                res => return res,
            }
        }
    }

    /// The last file is complete. False if any file of the job was not written: the job must not
    /// be shown as finished then, see `failure_text`.
    pub async fn finish(&mut self) -> bool {
        if let Err(err) = self.finish_file().await {
            self.record_failure(self.file_num, &err);
            self.remove_download_file();
        }
        self.failures.count == 0
    }

    /// File `file_num` will not be written, and no data of it has come yet.
    pub async fn fail_file(&mut self, file_num: i32, err: &anyhow::Error) {
        if file_num != self.file_num {
            self.finish().await;
        }
        self.record_failure(file_num, err);
        // The one before it is done: a new connection goes on here, not there.
        self.file_num = file_num;
        self.next_file = file_num + 1;
    }

    /// The peer asks whether to send file `file_num`.
    pub fn asked(&mut self, file_num: i32) {
        self.asked_file = Some(file_num);
        self.next_file = file_num;
    }

    /// Whether an error with number `file_num` is about a single file. Depending on where it
    /// failed, the peer has already counted on.
    pub fn is_file_error(&self, file_num: i32) -> bool {
        self.r#type == JobType::Generic
            && (self.next_file as usize) < self.files.len()
            && (file_num == self.next_file || file_num == self.next_file + 1)
    }

    /// The peer cannot read the file it is at. Returns whether it had been able to open it.
    pub async fn fail_by_peer(&mut self, err: &str) -> bool {
        let file_num = self.next_file;
        if file_num != self.file_num {
            self.finish().await;
        } else if self.data_stream.take().is_some() {
            self.remove_download_file();
        }
        // It may have failed here before.
        if self.failures.file_num != Some(file_num) {
            self.count_failure(
                file_num,
                &anyhow!(err.to_owned()),
                Some(WriteFailReason::Peer),
            );
        }
        self.file_num = file_num;
        self.next_file = file_num + 1;
        self.asked_file == Some(file_num)
    }

    /// The number of the next file, if there is one.
    pub fn next_file(&self) -> Option<i32> {
        ((self.next_file as usize) < self.files.len()).then_some(self.next_file)
    }

    /// Whether the numbers of the files mean the same in `files`.
    pub fn has_same_files(&self, files: &[FileEntry]) -> bool {
        self.files.len() == files.len()
            && self.files.iter().zip(files).all(|(a, b)| a.name == b.name)
    }

    /// The rest cannot be had.
    pub fn give_up(&mut self) {
        self.failures.stop = true;
    }

    /// Notes that file `file_num` is not written; the rest of it is ignored.
    fn record_failure(&mut self, file_num: i32, err: &anyhow::Error) {
        self.count_failure(file_num, err, None);
        let full = err
            .downcast_ref::<std::io::Error>()
            .map_or(false, |e| is_os_error(e, os_errors::FULL));
        self.failures.stop |= full || !self.may_write_others(file_num);
    }

    fn count_failure(
        &mut self,
        file_num: i32,
        err: &anyhow::Error,
        reason: Option<WriteFailReason>,
    ) {
        self.data_stream = None;
        self.finished_size = self.finished_size.saturating_sub(self.current_size);
        self.current_size = 0;
        self.failures.file_num = Some(file_num);
        self.failures.count += 1;
        if self.failures.first.is_none() {
            let path = self.target_path(file_num as usize);
            let reason =
                reason.unwrap_or_else(|| fail_reason(err, path.as_deref().and_then(Path::parent)));
            let name = match self.files.get(file_num as usize) {
                Some(f) if !f.name.is_empty() => f.name.clone(),
                _ => path.as_deref().map(get_file_name).unwrap_or_default(),
            };
            // The others are only counted, or a big folder would fill the log.
            log::error!(
                "Job {}: file {} {} not written: {}",
                self.id,
                file_num,
                qrd_name_for_log(&name),
                err
            );
            self.failures.first = Some(WriteFailure {
                reason,
                name,
                detail: err.to_string(),
            });
        }
    }

    /// Whether there is a file after `file_num` that may still be written.
    fn may_write_others(&self, file_num: i32) -> bool {
        let next = file_num.max(0) as usize + 1;
        if !matches!(self.data_source, DataSource::FilePath(_)) || next >= self.files.len() {
            return false;
        }
        // Not every time: thousands of files may fail one after the other.
        if self.failures.count & (self.failures.count - 1) != 0 {
            return true;
        }
        self.probe_targets(next, |_, _| true).is_none()
    }

    fn target_path(&self, file_num: usize) -> Option<PathBuf> {
        match (&self.data_source, self.files.get(file_num)) {
            (DataSource::FilePath(p), Some(f)) => Some(Self::join(p, &f.name)),
            _ => None,
        }
    }

    /// The first folder and its error, if none of the folders that the files from `from` on go
    /// to can be written; `None` as soon as one can or its error does not count.
    fn probe_targets(
        &self,
        from: usize,
        counts: impl Fn(&Path, &std::io::Error) -> bool,
    ) -> Option<(PathBuf, std::io::Error)> {
        const MAX_FOLDERS: usize = 64;
        let mut seen = std::collections::HashSet::new();
        let mut first = None;
        for i in from..self.files.len() {
            let path = self.target_path(i)?;
            let folder = path.parent()?;
            if seen.contains(folder) {
                continue;
            }
            if seen.len() >= MAX_FOLDERS {
                return None;
            }
            let err = probe_folder(folder).err()?;
            if !counts(folder, &err) {
                return None;
            }
            seen.insert(folder.to_path_buf());
            first.get_or_insert((folder.to_path_buf(), err));
        }
        first
    }

    /// With the list of files there and before their data: the reason why not one of them can be
    /// written.
    pub fn check_targets(&self) -> Option<WriteFailure> {
        if self.r#type != JobType::Generic {
            return None;
        }
        let (folder, err) = self.probe_targets(self.file_num.max(0) as usize, |folder, err| {
            probe_refusal(folder, err).is_some()
        })?;
        probe_refusal(&folder, &err)
    }

    /// Nothing more can be written: the peer should stop sending.
    pub fn must_stop(&self) -> bool {
        self.failures.stop
    }

    pub fn failed_files(&self) -> i32 {
        self.failures.count
    }

    pub fn written_files(&self) -> i32 {
        self.written_files
    }

    /// The error text of the job (`WRITE_FAILED`) if files were not written.
    pub fn failure_text(&self) -> Option<String> {
        let first = self.failures.first.as_ref()?;
        let failed = self.failures.count;
        log::error!(
            "Job {}: {} of {} files not written, {} written",
            self.id,
            failed,
            self.files.len(),
            self.written_files
        );
        let last = self.files.len() as i32 - 1;
        let end = if self.failures.stop && self.failures.file_num.map_or(false, |n| n < last) {
            WriteEnd::Stopped
        } else {
            WriteEnd::Partial
        };
        Some(write_failed_text(
            end,
            first,
            failed,
            self.written_files,
            self.finished_size,
        ))
    }

    /// Takes over what `gen_meta` kept, when the job goes on in a new connection.
    pub fn restore_failures(&mut self, meta: &TransferJobMeta) {
        if meta.failed > 0 && meta.first_failure.is_some() {
            self.failures.count = meta.failed;
            self.failures.first = meta.first_failure.clone();
            self.written_files = (self.file_num - meta.failed).max(0);
        }
    }

    pub fn remove_download_file(&mut self) {
        if self.keep.is_some() {
            self.keep_remove();
            return;
        }
        if self.r#type == JobType::Printer {
            return;
        }
        if let DataSource::FilePath(p) = &self.data_source {
            let file_num = self.file_num as usize;
            if file_num < self.files.len() {
                let entry = &self.files[file_num];
                let Some(path) = self.resolve_entry_path(p, &entry.name) else {
                    return;
                };
                let download_path = format!("{}.download", get_string(&path));
                let digest_path = format!("{}.digest", get_string(&path));
                std::fs::remove_file(download_path).ok();
                std::fs::remove_file(digest_path).ok();
            }
        }
    }

    #[inline]
    pub fn set_finished_size_on_resume(&mut self) {
        if self.is_resume && self.file_num > 0 {
            let finished_size: u64 = self
                .files
                .iter()
                .take(self.file_num as usize)
                .map(|file| file.size)
                .sum();
            self.finished_size = finished_size;
        }
    }

    /// Writes a block. An error means that a file was not written, this one or the one before it,
    /// which is completed here; it is recorded, and the next files can still be written unless
    /// `must_stop`. The rest of a failed file is ignored without another error.
    pub async fn write(&mut self, block: FileTransferBlock) -> ResultType<()> {
        if block.id != self.id {
            bail!("Wrong id");
        }
        let received = block.data.len() as u64;
        self.transferred += received;
        // The peer ends a file with an empty block.
        self.next_file = block.file_num.saturating_add((received == 0) as i32);
        if self.failures.file_num == Some(block.file_num) {
            return Ok(());
        }
        let mut previous = Ok(());
        let is_file = matches!(self.data_source, DataSource::FilePath(_));
        if is_file && (block.file_num != self.file_num || self.data_stream.is_none()) {
            previous = self.finish_file().await;
            if let Err(err) = &previous {
                self.record_failure(self.file_num, err);
                self.remove_download_file();
                if self.must_stop() {
                    return previous;
                }
            }
            self.file_num = block.file_num;
            if let Err(err) = self.create_file(block.file_num).await {
                self.record_failure(block.file_num, &err);
                return Err(err);
            }
        }
        if let Err(err) = self.write_data(block).await {
            self.record_failure(self.file_num, &err);
            self.remove_download_file();
            return Err(err);
        }
        previous
    }

    async fn create_file(&mut self, file_num: i32) -> ResultType<()> {
        #[cfg(test)]
        self.injected(tests::FailAt::Create)?;
        if self.keep.is_some() {
            return self.keep_create(file_num).await;
        }
        let DataSource::FilePath(p) = &self.data_source else {
            return Ok(());
        };
        let entry = self
            .files
            .get(file_num as usize)
            .ok_or(anyhow!("Wrong file number"))?;
        let (path, digest_path) = if self.r#type == JobType::Printer {
            (p.to_string_lossy().to_string(), None)
        } else {
            let path = join_validated_path(p, &entry.name)?;
            // NOTE: We intentionally keep path-based validation + regular file open here.
            // This still has a known TOCTOU window for symlink races, but avoids a large
            // cross-platform rewrite for now.
            // Revisit with descriptor/handle-based no-follow open in future hardening.
            if let Some(pp) = path.parent() {
                if !pp.is_dir() {
                    std::fs::create_dir_all(pp)?;
                }
            }
            let file_path = get_string(&path);
            (
                format!("{}.download", &file_path),
                Some(format!("{}.digest", &file_path)),
            )
        };
        if let Some(dp) = digest_path.as_ref() {
            if Path::new(dp).exists() {
                std::fs::remove_file(dp)?;
            }
        }
        self.data_stream = Some(DataStream::FileStream(File::create(&path).await?));
        self.current_size = 0;
        if let Some(dp) = digest_path.as_ref() {
            std::fs::write(dp, json!(self.digest).to_string()).ok();
        }
        Ok(())
    }

    async fn write_data(&mut self, block: FileTransferBlock) -> ResultType<()> {
        #[cfg(test)]
        self.injected(tests::FailAt::Data)?;
        if let DataSource::MemoryCursor(c) = &self.data_source {
            if self.data_stream.is_none() {
                self.data_stream = Some(DataStream::BufStream(TokioBufStream::new(c.clone())));
            }
        }
        let unpacked;
        let data: &[u8] = if block.compressed {
            unpacked = try_decompress(&block.data)?;
            &unpacked
        } else {
            &block.data
        };
        self.data_stream
            .as_mut()
            .ok_or(anyhow!("data stream is None"))?
            .write_all(data)
            .await?;
        self.finished_size += data.len() as u64;
        self.current_size += data.len() as u64;
        Ok(())
    }

    #[inline]
    pub fn join(p: &PathBuf, name: &str) -> PathBuf {
        if name.is_empty() {
            p.clone()
        } else {
            p.join(name)
        }
    }

    /// Open the data stream for the current file.
    /// Returns Ok(true) if job is done, Ok(false) otherwise.
    async fn open_data_stream(&mut self) -> ResultType<bool> {
        let file_num = self.file_num as usize;
        match &mut self.data_source {
            DataSource::FilePath(p) => {
                if file_num >= self.files.len() {
                    // job done
                    self.data_stream.take();
                    return Ok(true);
                };
                if self.data_stream.is_none() {
                    match File::open(Self::join(p, &self.files[file_num].name)).await {
                        Ok(file) => {
                            self.data_stream = Some(DataStream::FileStream(file));
                            self.file_confirmed = false;
                            self.file_is_waiting = false;
                        }
                        // On open error, behave the same as validation failure: advance
                        // to next file and return the error.
                        Err(err) => {
                            self.file_num += 1;
                            self.file_confirmed = false;
                            self.file_is_waiting = false;
                            return Err(err.into());
                        }
                    }
                }
            }
            DataSource::MemoryCursor(c) => {
                if self.data_stream.is_none() {
                    let mut t = std::io::Cursor::new(Vec::new());
                    std::mem::swap(&mut t, c);
                    self.data_stream = Some(DataStream::BufStream(TokioBufStream::new(t)));
                }
            }
        }
        Ok(false)
    }

    /// Get current file's digest (last_modified, file_size) for overwrite detection.
    async fn get_current_digest(&self) -> ResultType<(u64, u64)> {
        let meta = match self.data_stream.as_ref().ok_or(anyhow!("file is None"))? {
            DataStream::FileStream(file) => file.metadata().await?,
            DataStream::BufStream(_) => bail!("No digest for buf stream"),
        };
        let last_modified = meta
            .modified()?
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        Ok((last_modified, meta.len()))
    }

    async fn init_data_stream(&mut self, stream: &mut crate::Stream) -> ResultType<()> {
        if self.open_data_stream().await? {
            return Ok(());
        }
        if self.r#type == JobType::Generic
            && self.enable_overwrite_detection
            && !self.file_confirmed()
            && !self.file_is_waiting()
        {
            self.send_current_digest(stream).await?;
            self.set_file_is_waiting(true);
        }
        Ok(())
    }

    /// Initialize data stream for CM (Connection Manager) scenario.
    /// Returns digest info (last_modified, file_size) if overwrite detection is enabled,
    /// so caller can send it via IPC instead of network stream.
    /// Returns Ok(None) if job is done or already initialized.
    pub async fn init_data_stream_for_cm(&mut self) -> ResultType<Option<(u64, u64)>> {
        if self.open_data_stream().await? {
            return Ok(None);
        }
        // For overwrite detection, return digest info instead of sending via stream
        if self.r#type == JobType::Generic
            && self.enable_overwrite_detection
            && !self.file_confirmed()
            && !self.file_is_waiting()
        {
            let digest = self.get_current_digest().await?;
            self.set_file_is_waiting(true);
            return Ok(Some(digest));
        }
        Ok(None)
    }

    pub async fn read(&mut self) -> ResultType<Option<FileTransferBlock>> {
        self.read_at_most(READ_BLOCK).await
    }

    /// `most`: the content of the block, before it is compressed; 0 counts as 1, for an empty block
    /// ends the file.
    pub async fn read_at_most(&mut self, most: usize) -> ResultType<Option<FileTransferBlock>> {
        let most = most.clamp(1, READ_BLOCK);
        if self.r#type == JobType::Generic {
            if self.enable_overwrite_detection && !self.file_confirmed() {
                return Ok(None);
            }
        }

        let file_num = self.file_num as usize;
        let name = match &self.data_source {
            DataSource::FilePath(p) => {
                if file_num >= self.files.len() {
                    self.data_stream.take();
                    return Ok(None);
                };
                if self.files.len() == 1 && self.files[file_num].name.is_empty() {
                    p.file_name()
                        .map(|p| p.to_str().unwrap_or(""))
                        .unwrap_or("")
                } else {
                    &self.files[file_num].name
                }
            }
            DataSource::MemoryCursor(..) => "",
        };
        let mut buf: Vec<u8> = vec![0; most];
        let mut compressed = false;
        let mut offset: usize = 0;
        loop {
            match self
                .data_stream
                .as_mut()
                .ok_or(anyhow!("data stream is None"))?
                .read(&mut buf[offset..])
                .await
            {
                Err(err) => {
                    self.file_num += 1;
                    self.data_stream = None;
                    self.file_confirmed = false;
                    self.file_is_waiting = false;
                    return Err(err.into());
                }
                Ok(n) => {
                    offset += n;
                    if n == 0 || offset == most {
                        break;
                    }
                }
            }
        }
        unsafe { buf.set_len(offset) };
        if offset == 0 {
            if matches!(self.data_source, DataSource::MemoryCursor(_)) {
                self.data_stream.take();
                return Ok(None);
            }
            self.file_num += 1;
            self.data_stream = None;
            self.file_confirmed = false;
            self.file_is_waiting = false;
        } else {
            self.finished_size += offset as u64;
            if matches!(self.data_source, DataSource::FilePath(_)) && !is_compressed_file(name) {
                let tmp = compress(&buf);
                if tmp.len() < buf.len() {
                    buf = tmp;
                    compressed = true;
                }
            }
            self.transferred += buf.len() as u64;
        }
        Ok(Some(FileTransferBlock {
            id: self.id,
            file_num: file_num as _,
            data: buf.into(),
            compressed,
            ..Default::default()
        }))
    }

    // Only for generic job and file stream
    async fn send_current_digest(&mut self, stream: &mut Stream) -> ResultType<()> {
        let (last_modified, file_size) = self.get_current_digest().await?;
        let mut msg = Message::new();
        let mut resp = FileResponse::new();
        resp.set_digest(FileTransferDigest {
            id: self.id,
            file_num: self.file_num,
            last_modified,
            file_size,
            is_resume: self.is_resume,
            ..Default::default()
        });
        msg.set_file_response(resp);
        stream.send(&msg).await?;
        log::info!(
            "id: {}, file_num: {}, digest message is sent. waiting for confirm. msg: {:?}",
            self.id,
            self.file_num,
            msg
        );
        Ok(())
    }

    pub fn set_overwrite_strategy(&mut self, overwrite_strategy: Option<bool>) {
        self.default_overwrite_strategy = overwrite_strategy;
    }

    pub fn default_overwrite_strategy(&self) -> Option<bool> {
        self.default_overwrite_strategy
    }

    pub fn set_file_confirmed(&mut self, file_confirmed: bool) {
        log::info!("id: {}, file_confirmed: {}", self.id, file_confirmed);
        self.file_confirmed = file_confirmed;
        self.file_skipped = false;
    }

    pub fn set_file_is_waiting(&mut self, file_is_waiting: bool) {
        self.file_is_waiting = file_is_waiting;
    }

    #[inline]
    pub fn file_is_waiting(&self) -> bool {
        self.file_is_waiting
    }

    #[inline]
    pub fn file_confirmed(&self) -> bool {
        self.file_confirmed
    }

    /// Indicating whether the last file is skipped
    #[inline]
    pub fn file_skipped(&self) -> bool {
        self.file_skipped
    }

    /// Indicating whether the whole task is skipped
    #[inline]
    pub fn job_skipped(&self) -> bool {
        self.file_skipped() && self.files.len() == 1
    }

    /// Check whether the job is completed after `read` returns `None`
    /// This is a helper function which gives additional lifecycle when the job reads `None`.
    /// If returns `true`, it means we can delete the job automatically. `False` otherwise.
    ///
    /// [`Note`]
    /// Conditions:
    /// 1. Files are not waiting for confirmation by peers.
    #[inline]
    pub fn job_completed(&self) -> bool {
        // has no error, Condition 2
        !self.enable_overwrite_detection || (!self.file_confirmed && !self.file_is_waiting)
    }

    /// Get job error message, useful for getting status when job had finished
    pub fn job_error(&self) -> Option<String> {
        if self.job_skipped() {
            return Some("skipped".to_string());
        }
        None
    }

    pub fn set_file_skipped(&mut self) -> bool {
        log::debug!("skip file {} in job {}", self.file_num, self.id);
        self.data_stream.take();
        self.set_file_confirmed(false);
        self.set_file_is_waiting(false);
        self.file_num += 1;
        self.file_skipped = true;
        true
    }

    /// Opens the partial file of an earlier transfer to go on at `offset`.
    async fn open_at_offset(&mut self, file_num: usize, offset: u64) -> ResultType<()> {
        let path = match (&self.data_source, self.files.get(file_num)) {
            (DataSource::FilePath(p), Some(entry)) => join_validated_path(p, &entry.name)?,
            _ => bail!("Wrong file number"),
        };
        let part = match &self.keep {
            Some(_) => self.keep_part().ok_or(anyhow!("No part of this file"))?,
            None => PathBuf::from(format!("{}.download", get_string(&path))),
        };
        // NOTE: same as write path: best-effort symlink validation happened earlier,
        // but this reopen remains TOCTOU-prone by design for now.
        let mut f = OpenOptions::new().write(true).open(part).await?;
        f.seek(std::io::SeekFrom::Start(offset)).await?;
        self.data_stream = Some(DataStream::FileStream(f));
        Ok(())
    }

    async fn set_stream_offset(&mut self, file_num: usize, offset: u64) {
        if self.is_write {
            // The peer sends only what comes after `offset`: without the first part the file
            // would be damaged, and taken for a complete one.
            match self.open_at_offset(file_num, offset).await {
                Ok(()) => {
                    self.transferred += offset;
                    self.finished_size += offset;
                    self.current_size = offset;
                }
                Err(err) => self.record_failure(file_num as i32, &err),
            }
            return;
        }
        if let DataSource::FilePath(p) = &self.data_source {
            // The number comes from the peer (doc 43, CP-05).
            let Some(entry) = self.files.get(file_num) else {
                log::warn!("No file {} in job {}", file_num, self.id);
                return;
            };
            let Some(path) = self.resolve_entry_path(p, &entry.name) else {
                return;
            };
            let file_path = get_string(&path);
            let mut f = if Path::new(&file_path).exists() {
                // If `file_path` exists, seek (reader) to the offset
                match File::open(&file_path).await {
                    Ok(f) => f,
                    Err(e) => {
                        log::warn!(
                            "Failed to open file {}: {}",
                            qrd_name_for_log(&file_path),
                            e
                        );
                        return;
                    }
                }
            } else {
                log::warn!(
                    "File {} not found, cannot seek to offset {}",
                    qrd_name_for_log(&file_path),
                    offset
                );
                return;
            };
            if f.seek(std::io::SeekFrom::Start(offset)).await.is_ok() {
                self.data_stream = Some(DataStream::FileStream(f));
                self.transferred += offset;
                self.finished_size += offset;
            }
        }
    }

    pub async fn confirm(&mut self, r: &FileTransferSendConfirmRequest) -> bool {
        if self.is_write && r.skip() {
            self.next_file = r.file_num.saturating_add(1);
        }
        if self.is_write && self.file_num != r.file_num && r.offset_blk() > 0 {
            // Going on with a partial file that is not the first one: the one before it is done.
            self.finish().await;
            self.file_num = r.file_num;
        }
        if self.file_num() != r.file_num {
            // This branch will always be hit if:
            // 1. `confirm()` is called in `ui_cm_interface.rs`
            // 2. Not resuming
            //
            // It is ok. Because `confirm()` in `ui_cm_interface.rs` is only used for resuming.
            log::info!("file num truncated, ignoring");
        } else {
            match r.union {
                Some(file_transfer_send_confirm_request::Union::Skip(s)) => {
                    if s {
                        self.set_file_skipped();
                    } else {
                        self.set_file_confirmed(true);
                    }
                }
                Some(file_transfer_send_confirm_request::Union::OffsetBlk(offset)) => {
                    self.set_file_confirmed(true);
                    // If offset is greater than 0, we need to seek to the offset
                    if offset > 0 {
                        self.set_stream_offset(r.file_num as usize, offset as u64)
                            .await;
                    }
                }
                _ => {}
            }
        }
        true
    }

    /// Doc 92 B4: a single file got another name where it arrived, so what this job sends to
    /// follows it — a later connection asks for the name that is really there. A job of more
    /// than one file keeps its path: that is a folder, and the new name belongs to one file
    /// within it.
    ///
    /// 文档 92 B4：单文件任务在对方那里改了名，本任务发送的目标跟着改——后续连接要的是真正在那里的
    /// 名字。多文件任务不改：那是文件夹路径，新名字只属于其中一个文件。
    pub fn qrd_remote_renamed(&mut self, name: &str) {
        let Some(one) = self.files.first() else {
            return;
        };
        let is_file =
            one.entry_type == FileType::File.into() || one.entry_type == FileType::FileLink.into();
        // A single-file job carries an empty entry name (read_dir_recursive
        // gives a file source an unnamed entry, and validate_transfer_file_names
        // lets it through): every non-empty name is a file inside a folder the
        // job stands for — one file's new name must not rewrite that folder's
        // path. The new name must be a single name too, like the Dart side's
        // isSingleName (qrd_drop_model.dart, _onRenamed): a name below a folder
        // speaks about one file inside, not about the job's target.
        //
        // 单文件任务的条目名为空（read_dir_recursive 对文件源给出无名条目，
        // validate_transfer_file_names 放行该约定）：任何非空条目名都是任务所代表的文件
        // 夹里的一个文件——不能跟着一个文件的新名改写文件夹路径。新名字同样必须是不带
        // 文件夹的单名（与 Dart 侧 isSingleName 一致）：带文件夹的名字说的是里面的一
        // 个文件，不是任务的目标。
        let alone = one.name.is_empty();
        let single = !name.contains(['/', '\\']);
        if self.files.len() != 1 || !is_file || !alone || !single {
            return;
        }
        let Some(at) = self.remote.rfind(['/', '\\']) else {
            self.remote = name.to_owned();
            return;
        };
        self.remote = format!("{}{}", &self.remote[..at + 1], name);
    }

    #[inline]
    pub fn gen_meta(&self) -> TransferJobMeta {
        // The current file is sent again, so its failure does not count.
        let failed = self.failures.count
            - (self.failures.count > 0 && self.failures.file_num == Some(self.file_num)) as i32;
        TransferJobMeta {
            id: self.id,
            remote: self.remote.to_string(),
            to: self.data_source.to_meta(),
            file_num: self.file_num,
            show_hidden: self.show_hidden,
            is_remote: self.is_remote,
            paused: self.is_last_job,
            failed,
            first_failure: self.failures.first.clone().filter(|_| failed > 0),
        }
    }
}

#[inline]
pub fn new_error<T: std::string::ToString>(id: i32, err: T, file_num: i32) -> Message {
    let mut resp = FileResponse::new();
    resp.set_error(FileTransferError {
        id,
        error: err.to_string(),
        file_num,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn new_dir(id: i32, path: String, files: Vec<FileEntry>) -> Message {
    let mut resp = FileResponse::new();
    resp.set_dir(FileDirectory {
        id,
        path,
        entries: files,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn new_block(block: FileTransferBlock) -> Message {
    let mut resp = FileResponse::new();
    resp.set_block(block);
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn new_send_confirm(r: FileTransferSendConfirmRequest) -> Message {
    let mut msg_out = Message::new();
    let mut action = FileAction::new();
    action.set_send_confirm(r);
    msg_out.set_file_action(action);
    msg_out
}

#[inline]
pub fn new_receive(
    id: i32,
    path: String,
    file_num: i32,
    files: Vec<FileEntry>,
    total_size: u64,
) -> Message {
    let mut action = FileAction::new();
    action.set_receive(FileTransferReceiveRequest {
        id,
        path,
        files,
        file_num,
        total_size,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_action(action);
    msg_out
}

#[inline]
pub fn new_send(
    id: i32,
    r#type: JobType,
    path: String,
    file_num: i32,
    include_hidden: bool,
) -> Message {
    log::info!("new send: {}, id: {}", qrd_name_for_log(&path), id);
    let mut action = FileAction::new();
    let t: file_transfer_send_request::FileType = r#type.into();
    action.set_send(FileTransferSendRequest {
        id,
        path,
        include_hidden,
        file_num,
        file_type: t.into(),
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_action(action);
    msg_out
}

#[inline]
pub fn new_done(id: i32, file_num: i32) -> Message {
    let mut resp = FileResponse::new();
    resp.set_done(FileTransferDone {
        id,
        file_num,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_file_response(resp);
    msg_out
}

#[inline]
pub fn remove_job(id: i32, jobs: &mut Vec<TransferJob>) -> Option<TransferJob> {
    jobs.iter()
        .position(|x| x.id() == id)
        .map(|index| jobs.remove(index))
}

#[inline]
pub fn get_job(id: i32, jobs: &mut [TransferJob]) -> Option<&mut TransferJob> {
    jobs.iter_mut().find(|x| x.id() == id)
}

#[inline]
pub fn get_job_immutable(id: i32, jobs: &[TransferJob]) -> Option<&TransferJob> {
    jobs.iter().find(|x| x.id() == id)
}

/// False: its file cannot be opened, and there may be others.
async fn init_jobs(jobs: &mut Vec<TransferJob>, stream: &mut crate::Stream) -> ResultType<bool> {
    // Only the one whose turn it is. The others would hold a file open each, and a program may have
    // no more than 256 on a Mac; and what the peer says about a file is out of date an hour later.
    //
    // 只打开轮到的那一个。否则每个排队的任务都占着一个打开的文件，而 Mac 上一个程序最多 256 个；对方对一个文件
    // 的回答，过一小时也不算数了。
    if let Some(job) = jobs.iter_mut().find(|j| !j.is_last_job) {
        if let Err(err) = job.init_data_stream(stream).await {
            stream
                .send(&new_error(job.id(), err, job.file_num()))
                .await?;
            // What follows would take the job for complete, as nothing is open.
            return Ok(!job.qrd_goes_on);
        }
    }
    Ok(true)
}

pub async fn handle_read_jobs(
    jobs: &mut Vec<TransferJob>,
    stream: &mut crate::Stream,
) -> ResultType<String> {
    Ok(handle_read_jobs_at_most(jobs, stream, READ_BLOCK).await?.0)
}

/// [`handle_read_jobs`] with a smaller block. Also returns how much file content was sent, and how long
/// that took without reading it.
pub async fn handle_read_jobs_at_most(
    jobs: &mut Vec<TransferJob>,
    stream: &mut crate::Stream,
    most: usize,
) -> ResultType<(String, usize, std::time::Duration)> {
    if !init_jobs(jobs, stream).await? {
        return Ok(Default::default());
    }

    let mut sent = 0;
    let mut waited = Default::default();
    let mut job_log = Default::default();
    let mut finished = Vec::new();
    for job in jobs.iter_mut() {
        if job.is_last_job {
            continue;
        }
        match job.read_at_most(most).await {
            Err(err) => {
                stream
                    .send(&new_error(job.id(), err, job.file_num()))
                    .await?;
            }
            Ok(Some(block)) => {
                sent = block.data.len();
                let began = std::time::Instant::now();
                stream.send(&new_block(block)).await?;
                waited = began.elapsed();
            }
            Ok(None) => {
                if job.job_completed() {
                    job_log = serialize_transfer_job(job, true, false, "");
                    finished.push(job.id());
                    match job.job_error() {
                        Some(err) => {
                            job_log = serialize_transfer_job(job, false, false, &err);
                            stream
                                .send(&new_error(job.id(), err, job.file_num()))
                                .await?
                        }
                        None => stream.send(&new_done(job.id(), job.file_num())).await?,
                    }
                } else {
                    // waiting confirmation.
                }
            }
        }
        // Break to handle jobs one by one.
        break;
    }
    for id in finished {
        let _ = remove_job(id, jobs);
    }
    Ok((job_log, sent, waited))
}

pub fn remove_all_empty_dir(path: &Path) -> ResultType<()> {
    let fd = read_dir(path, true)?;
    for entry in fd.entries.iter() {
        match entry.entry_type.enum_value() {
            Ok(FileType::Dir) => {
                remove_all_empty_dir(&path.join(&entry.name)).ok();
            }
            Ok(FileType::DirLink) | Ok(FileType::FileLink) => {
                std::fs::remove_file(path.join(&entry.name)).ok();
            }
            _ => {}
        }
    }
    std::fs::remove_dir(path).ok();
    Ok(())
}

#[inline]
pub fn remove_file(file: &str) -> ResultType<()> {
    validate_fs_path_argument(file, "file path")?;
    std::fs::remove_file(get_path(file))?;
    Ok(())
}

#[inline]
pub fn create_dir(dir: &str) -> ResultType<()> {
    validate_fs_path_argument(dir, "directory path")?;
    std::fs::create_dir_all(get_path(dir))?;
    Ok(())
}

#[inline]
pub fn rename_file(path: &str, new_name: &str) -> ResultType<()> {
    validate_fs_path_argument(path, "path")?;
    if new_name.is_empty() {
        bail!("new file name cannot be empty");
    }
    validate_file_name_no_traversal(new_name)?;
    let path = std::path::Path::new(&path);
    if path.exists() {
        let dir = path
            .parent()
            .ok_or(anyhow!("Parent directoy of {path:?} not exists"))?;
        let new_path = dir.join(&new_name);
        std::fs::rename(&path, &new_path)?;
        Ok(())
    } else {
        bail!("{path:?} not exists");
    }
}

#[inline]
pub fn transform_windows_path(entries: &mut Vec<FileEntry>) {
    for entry in entries {
        entry.name = entry.name.replace('\\', "/");
    }
}

pub enum DigestCheckResult {
    IsSame,
    NeedConfirm(FileTransferDigest),
    NoSuchFile,
}

#[inline]
pub fn is_write_need_confirmation(
    is_resume: bool,
    file_path: &str,
    digest: &FileTransferDigest,
) -> ResultType<DigestCheckResult> {
    let path = Path::new(file_path);
    let digest_file = format!("{}.digest", file_path);
    let download_file = format!("{}.download", file_path);
    if is_resume && Path::new(&digest_file).exists() && Path::new(&download_file).exists() {
        // If the digest file exists, it means the file was transferred before.
        // We can use the digest file to check whether the file is the same.
        if let Ok(content) = std::fs::read_to_string(digest_file) {
            if let Ok(local_digest) = serde_json::from_str::<FileDigest>(&content) {
                let is_identical = local_digest.modified == digest.last_modified
                    && local_digest.size == digest.file_size;
                if is_identical {
                    if let Ok(download_metadata) = std::fs::metadata(download_file) {
                        // Get the file size of the local file
                        // Only send confirmation if the file is not empty.
                        let transferred_size = download_metadata.len();
                        if transferred_size > 0 {
                            return Ok(DigestCheckResult::NeedConfirm(FileTransferDigest {
                                id: digest.id,
                                file_num: digest.file_num,
                                last_modified: digest.last_modified,
                                file_size: digest.file_size,
                                is_identical,
                                transferred_size,
                                ..Default::default()
                            }));
                        }
                    }
                }
            }
        }
    }

    if path.exists() && path.is_file() {
        let metadata = std::fs::metadata(path)?;
        let modified_time = metadata.modified()?;
        let remote_mt = Duration::from_secs(digest.last_modified);
        // An error would leave the peer waiting for an answer.
        let local_mt = modified_time.duration_since(UNIX_EPOCH).unwrap_or_default();
        // [Note]
        // We decide to give the decision whether to override the existing file to users,
        // which obey the behavior of the file manager in our system.
        let mut is_identical = false;
        if remote_mt == local_mt && digest.file_size == metadata.len() {
            is_identical = true;
        }
        Ok(DigestCheckResult::NeedConfirm(FileTransferDigest {
            id: digest.id,
            file_num: digest.file_num,
            last_modified: local_mt.as_secs(),
            file_size: metadata.len(),
            is_identical,
            ..Default::default()
        }))
    } else {
        // If the file does not exist, or the digest file and download file do not exist, we return NoSuchFile.
        Ok(DigestCheckResult::NoSuchFile)
    }
}

pub fn serialize_transfer_jobs(jobs: &[TransferJob]) -> String {
    let mut v = vec![];
    for job in jobs {
        let value = serde_json::to_value(job).unwrap_or_default();
        v.push(value);
    }
    serde_json::to_string(&v).unwrap_or_default()
}

pub fn serialize_transfer_job(job: &TransferJob, done: bool, cancel: bool, error: &str) -> String {
    let mut value = serde_json::to_value(job).unwrap_or_default();
    value["done"] = json!(done);
    value["cancel"] = json!(cancel);
    value["error"] = json!(error);
    serde_json::to_string(&value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn qrd_a_name_in_the_log_tells_no_name() {
        let f = super::qrd_name_for_log;
        assert_eq!(
            f("/Users/x/Tax 2025.pdf"),
            "<2 folder(s), 12 characters .pdf>"
        );
        assert_eq!(f(r"D:\张三\合同"), "<2 folder(s), 2 characters>");
        assert_eq!(f("Dr. Smith"), "<0 folder(s), 9 characters>");
        assert_eq!(f(""), "<0 folder(s), 0 characters>");
    }

    use super::*;

    /// Where a test lets the system fail.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub(super) enum FailAt {
        Create,
        Data,
        Sync,
    }

    impl TransferJob {
        /// The error the test asked for, once.
        pub(super) fn injected(&mut self, at: FailAt) -> std::io::Result<()> {
            match self.inject {
                Some((wanted, code)) if wanted == at => {
                    self.inject = None;
                    Err(std::io::Error::from_raw_os_error(code))
                }
                _ => Ok(()),
            }
        }
    }

    /// Doc 89e T14: a pipe has no end until somebody writes to it.
    #[cfg(unix)]
    #[test]
    fn qrd_a_folder_with_a_pipe_and_links_is_read_to_its_end() {
        let dir = unique_temp_dir("special");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        std::fs::write(dir.join("sub/.b"), "two").unwrap();
        std::os::unix::fs::symlink("a.txt", dir.join("link")).unwrap();
        std::os::unix::fs::symlink("nowhere", dir.join("sub/broken")).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("sub/round")).unwrap();
        let pipe = std::ffi::CString::new(get_string(&dir.join("0pipe"))).unwrap();
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let from = dir.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (names, text, skipped) = rt.block_on(async {
                let mut job = TransferJob::new_read(
                    1,
                    JobType::Generic,
                    "/dl/x".to_owned(),
                    DataSource::FilePath(from),
                    0,
                    true,
                    false,
                    false,
                )
                .unwrap();
                let mut text = Vec::new();
                while (job.file_num() as usize) < job.files().len() {
                    job.open_data_stream().await.unwrap();
                    if let Some(block) = job.read().await.unwrap() {
                        let data = block.data.to_vec();
                        text.extend(match block.compressed {
                            true => try_decompress(&data).unwrap(),
                            false => data,
                        });
                    }
                }
                let names: Vec<_> = job.files().iter().map(|f| f.name.clone()).collect();
                (names, text, format!("{:?}", job.skipped))
            });
            tx.send((names, text, skipped)).ok();
        });
        let got = rx.recv_timeout(Duration::from_secs(10));
        let listed = read_dir(&dir, true).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let (mut names, mut text, skipped) = got.expect("reading never ended");
        names.sort();
        text.sort();
        assert_eq!(names, ["a.txt", "sub/.b"]);
        assert_eq!(text, b"enootw");
        assert_eq!(
            skipped,
            "SkippedEntries { links: 3, specials: 1, unreadable: 0 }"
        );
        // Its name is taken, so a listing still has it.
        assert!(listed.entries.iter().any(|e| e.name == "0pipe"));
    }

    /// Review S5: what does not go over is counted, and a folder of links is an empty one there.
    #[cfg(unix)]
    #[test]
    fn qrd_what_cannot_be_read_in_a_folder_is_counted() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = unique_temp_dir("unreadable");
        for d in ["links", "shut", "full"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        symlink("nowhere", dir.join("links/l")).unwrap();
        std::fs::write(dir.join("full/a"), "a").unwrap();
        std::fs::write(dir.join("shut/b"), "b").unwrap();
        #[allow(unused_mut)]
        let mut unreadable = 0;
        // macOS has no such names.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::OsStr::from_bytes(b"full/\xff");
            std::fs::write(dir.join(name), "c").unwrap();
            unreadable += 1;
        }
        let mode = |m| std::fs::set_permissions(dir.join("shut"), PermissionsExt::from_mode(m));
        mode(0).unwrap();
        // Root reads everything.
        let is_shut = std::fs::read_dir(dir.join("shut")).is_err();
        let path = get_string(&dir);
        let found = qrd_recursive_files(&path, true);
        let empty = get_empty_dirs_recursive(&path, true);
        mode(0o700).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        let (files, skipped) = found.unwrap();
        assert_eq!(files.len(), 1 + !is_shut as usize);
        assert_eq!(
            (skipped.links, skipped.unreadable),
            (1, unreadable + is_shut as u32)
        );
        let empty: Vec<_> = empty.unwrap().into_iter().map(|d| d.path).collect();
        assert_eq!(empty, [format!("{path}/links")]);
    }

    fn data_block(file_num: i32, data: &[u8]) -> FileTransferBlock {
        FileTransferBlock {
            id: 1,
            file_num,
            data: data.to_vec().into(),
            ..Default::default()
        }
    }

    fn write_job(target: PathBuf, names: &[&str]) -> TransferJob {
        let files = names.iter().map(|n| new_file_entry(n)).collect();
        TransferJob::new_write(
            1,
            JobType::Generic,
            "/fake/remote".to_owned(),
            DataSource::FilePath(target),
            0,
            false,
            true,
            true,
        )
        .with_files(files)
        .unwrap()
    }

    /// As the peer sends it: the data, then an empty block.
    async fn send_file(job: &mut TransferJob, file_num: i32, data: &[u8]) -> ResultType<()> {
        let res = job.write(data_block(file_num, data)).await;
        res.and(job.write(data_block(file_num, b"")).await)
    }

    fn failure(job: &TransferJob) -> serde_json::Value {
        let text = job.failure_text().expect("a job with a failure");
        serde_json::from_str(text.strip_prefix(WRITE_FAILED).unwrap()).unwrap()
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Takes away the right to write; given back when dropped, so that it can be removed.
    #[cfg(unix)]
    struct ReadOnly(PathBuf);

    #[cfg(unix)]
    impl ReadOnly {
        fn new(dir: PathBuf) -> Self {
            std::fs::create_dir_all(&dir).unwrap();
            Self::set(&dir, 0o555);
            Self(dir)
        }

        fn set(dir: &Path, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    #[cfg(unix)]
    impl Drop for ReadOnly {
        fn drop(&mut self) {
            Self::set(&self.0, 0o755);
        }
    }

    #[tokio::test]
    async fn qrd_a_folder_is_written_and_counted() {
        let tmp = TestTempDir::new("qrd_write_ok");
        let mut job = write_job(tmp.join("docs"), &["a", "sub/b", "c"]);
        assert!(job.check_targets().is_none());
        assert!(!tmp.join("docs").exists());
        send_file(&mut job, 0, b"one").await.unwrap();
        send_file(&mut job, 1, b"").await.unwrap();
        send_file(&mut job, 2, b"three").await.unwrap();
        assert!(job.finish().await);
        assert!(job.failure_text().is_none());
        assert_eq!((job.written_files(), job.finished_size()), (3, 8));
        assert_eq!(names_in(&tmp.join("docs")), ["a", "c", "sub"]);
        assert_eq!(names_in(&tmp.join("docs/sub")), ["b"]);
        assert_eq!(std::fs::read(tmp.join("docs/c")).unwrap(), b"three");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn qrd_a_read_only_folder_is_refused_before_and_stops_the_job() {
        let tmp = TestTempDir::new("qrd_write_ro");
        let dir = ReadOnly::new(tmp.join("ro"));
        for target in ["docs", "one.txt", "missing/docs"] {
            let refused = check_new_target(&dir.0.join(target)).unwrap();
            assert_eq!(refused.reason, WriteFailReason::Folder);
        }
        let mut job = write_job(dir.0.join("docs"), &["a", "sub/b"]);
        assert_eq!(job.check_targets().unwrap().reason, WriteFailReason::Folder);

        // The same if the transfer began anyway.
        assert!(job.write(data_block(0, b"one")).await.is_err());
        assert!(job.must_stop());
        assert!(!job.finish().await);
        let v = failure(&job);
        assert_eq!(
            (&v["end"], &v["reason"]),
            (&json!("stopped"), &json!("folder"))
        );
        assert_eq!((&v["failed"], &v["written"]), (&json!(1), &json!(0)));
        assert_eq!((&v["size"], &v["name"]), (&json!(0), &json!("a")));

        // A single file, whose name is in the target.
        let mut job = write_job(dir.0.join("one.txt"), &[""]);
        assert!(job.write(data_block(0, b"one")).await.is_err());
        assert!(job.must_stop());
        let v = failure(&job);
        assert_eq!(
            (&v["end"], &v["name"]),
            (&json!("partial"), &json!("one.txt"))
        );
        assert!(names_in(&dir.0).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn qrd_the_check_leaves_nothing_and_does_not_stop_what_works() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TestTempDir::new("qrd_write_check");
        std::fs::create_dir_all(tmp.join("docs/open")).unwrap();
        let locked = tmp.join("locked.txt");
        std::fs::write(&locked, b"x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(check_new_target(&locked).is_none());
        assert!(check_new_target(&tmp.join("new/deep")).is_none());
        // The folder itself is locked, one below it is not.
        let docs = ReadOnly::new(tmp.join("docs"));
        assert!(check_new_target(&docs.0).is_none());
        assert!(write_job(docs.0.clone(), &["a", "open/b"])
            .check_targets()
            .is_none());
        assert!(write_job(docs.0.clone(), &["a", "b"])
            .check_targets()
            .is_some());
        // Not a reason to refuse: the transfer will tell.
        assert!(check_new_target(&locked.join("below")).is_none());
        assert_eq!(names_in(&tmp.path), ["docs", "locked.txt"]);
        assert!(names_in(&docs.0.join("open")).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn qrd_the_other_files_go_on_when_some_fail() {
        let tmp = TestTempDir::new("qrd_write_some");
        // `b` cannot get its name, `ro/c` its place.
        std::fs::create_dir_all(tmp.join("b/taken")).unwrap();
        let _ro = ReadOnly::new(tmp.join("ro"));
        let mut job = write_job(tmp.path.clone(), &["a", "b", "ro/c", "ro/d", "e"]);
        assert!(job.check_targets().is_none());
        send_file(&mut job, 0, b"aa").await.unwrap();
        send_file(&mut job, 1, b"bbb").await.unwrap();
        // Both at once: `b` when it is completed, and `ro/c`.
        assert!(job.write(data_block(2, b"c")).await.is_err());
        assert_eq!(job.failed_files(), 2);
        // Only one error for a file.
        assert!(job.write(data_block(2, b"c")).await.is_ok());
        assert!(send_file(&mut job, 3, b"d").await.is_err());
        assert!(!job.must_stop());
        send_file(&mut job, 4, b"eeee").await.unwrap();
        assert!(!job.finish().await);
        let v = failure(&job);
        assert_eq!((&v["end"], &v["name"]), (&json!("partial"), &json!("b")));
        assert_eq!((&v["failed"], &v["written"]), (&json!(3), &json!(2)));
        assert_eq!(v["size"], 6);
        assert_eq!(names_in(&tmp.path), ["a", "b", "e", "ro"]);
    }

    #[tokio::test]
    async fn qrd_a_full_disk_stops_the_job_wherever_it_shows() {
        for at in [FailAt::Create, FailAt::Data, FailAt::Sync] {
            let tmp = TestTempDir::new("qrd_write_full");
            let mut job = write_job(tmp.path.clone(), &["a", "b", "c"]);
            send_file(&mut job, 0, b"aa").await.unwrap();
            job.write(data_block(1, b"b")).await.unwrap();
            job.inject = Some((at, os_errors::FULL[0]));
            let next = if at == FailAt::Data { 1 } else { 2 };
            let res = job.write(data_block(next, b"x")).await;
            assert!(res.is_err(), "{:?}", at);
            assert!(job.must_stop(), "{:?}", at);
            let v = failure(&job);
            assert_eq!(v["reason"], "full");
            let written = if at == FailAt::Create { 2 } else { 1 };
            assert_eq!(v["written"], written, "{at:?}");
            assert_eq!(names_in(&tmp.path).len() as i32, written, "{at:?}");
        }
    }

    #[tokio::test]
    async fn qrd_a_slow_disk_does_not_hold_up_the_session() {
        let mut t = SyncTime::default();
        assert_eq!(t.limit(async { 7 }).await, Some(7));
        t.spent = SyncTime::MAX - Duration::from_millis(20);
        assert_eq!(t.limit(std::future::pending::<()>()).await, None);
        assert_eq!(t.limit(async { 7 }).await, None);
        let Some(before) = std::time::Instant::now().checked_sub(SyncTime::PERIOD) else {
            return;
        };
        t.since = before;
        assert_eq!(t.limit(async { 7 }).await, Some(7));
    }

    #[tokio::test]
    async fn qrd_a_file_shorter_than_what_was_written_is_missing() {
        let tmp = TestTempDir::new("qrd_write_short");
        let mut job = write_job(tmp.path.clone(), &["a"]);
        job.write(data_block(0, b"abc")).await.unwrap();
        if let Some(DataStream::FileStream(f)) = job.data_stream.as_mut() {
            f.flush().await.unwrap();
        }
        std::fs::write(tmp.join("a.download"), b"a").unwrap();
        assert!(!job.finish().await);
        assert_eq!(failure(&job)["written"], 0);
        assert!(names_in(&tmp.path).is_empty());
    }

    #[test]
    fn qrd_a_protected_file_is_not_tried_again() {
        let tmp = TestTempDir::new("qrd_write_retry");
        std::fs::create_dir_all(&tmp.path).unwrap();
        let file = tmp.join("a");
        let busy = std::io::Error::from_raw_os_error(os_errors::BUSY[0]);
        assert!(TransferJob::may_pass(&busy, &file));
        std::fs::write(&file, b"x").unwrap();
        assert!(TransferJob::may_pass(&busy, &file));
        let writable = std::fs::metadata(&file).unwrap().permissions();
        let mut locked = writable.clone();
        locked.set_readonly(true);
        std::fs::set_permissions(&file, locked).unwrap();
        assert!(!TransferJob::may_pass(&busy, &file));
        std::fs::set_permissions(&file, writable).unwrap();
        assert!(!TransferJob::may_pass(&busy, &tmp.path));
        let full = std::io::Error::from_raw_os_error(os_errors::FULL[0]);
        assert!(!TransferJob::may_pass(&full, &file));
    }

    #[tokio::test]
    async fn qrd_the_last_file_fails_after_all_its_data() {
        let tmp = TestTempDir::new("qrd_write_last");
        let mut job = write_job(tmp.path.clone(), &["a"]);
        send_file(&mut job, 0, b"aa").await.unwrap();
        job.inject = Some((FailAt::Sync, os_errors::BUSY[0]));
        assert!(!job.finish().await);
        let v = failure(&job);
        assert_eq!((&v["reason"], &v["written"]), (&json!("busy"), &json!(0)));
        assert_eq!(v["size"], 0);
        assert!(names_in(&tmp.path).is_empty());
    }

    #[tokio::test]
    async fn qrd_resuming_keeps_the_first_part_and_the_failures() {
        let tmp = TestTempDir::new("qrd_write_resume");
        std::fs::create_dir_all(tmp.join("b")).unwrap();
        let names = ["a", "b", "c", "d"];
        let mut job = write_job(tmp.path.clone(), &names);
        send_file(&mut job, 0, b"aa").await.unwrap();
        send_file(&mut job, 1, b"b").await.unwrap();
        assert!(job.write(data_block(2, b"abc")).await.is_err());
        let meta: TransferJobMeta =
            serde_json::from_str(&serde_json::to_string(&job.gen_meta()).unwrap()).unwrap();
        assert_eq!((meta.file_num, meta.failed), (2, 1));
        if let Some(DataStream::FileStream(f)) = job.data_stream.as_mut() {
            f.flush().await.unwrap();
        }
        drop(job);

        let confirm = |file_num, offset| FileTransferSendConfirmRequest {
            id: 1,
            file_num,
            union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(offset)),
            ..Default::default()
        };
        let mut job = write_job(tmp.path.clone(), &names);
        job.file_num = meta.file_num;
        job.restore_failures(&meta);
        job.confirm(&confirm(2, 3)).await;
        send_file(&mut job, 2, b"def").await.unwrap();
        // A second partial file, from an earlier transfer.
        std::fs::write(tmp.join("d.download"), b"12").unwrap();
        job.confirm(&confirm(3, 2)).await;
        send_file(&mut job, 3, b"34").await.unwrap();
        assert!(!job.finish().await);
        let v = failure(&job);
        assert_eq!((&v["failed"], &v["written"]), (&json!(1), &json!(3)));
        assert_eq!(v["name"], "b");
        assert_eq!(std::fs::read(tmp.join("c")).unwrap(), b"abcdef");
        assert_eq!(std::fs::read(tmp.join("d")).unwrap(), b"1234");

        // Without the first part, the rest alone is not the file.
        let mut job = write_job(tmp.join("other"), &["a"]);
        job.confirm(&confirm(0, 3)).await;
        job.write(data_block(0, b"def")).await.unwrap();
        assert!(!job.finish().await);
        assert!(!tmp.join("other").exists());
    }

    #[test]
    fn qrd_a_job_without_failures_is_saved_as_before() {
        let meta = write_job(std::env::temp_dir(), &["a"]).gen_meta();
        let text = serde_json::to_string(&meta).unwrap();
        assert!(!text.contains("fail"), "{}", text);
    }

    /// Doc 92 B4: a single file that got another name where it arrived — what the job sends
    /// to follows. A job of a folder keeps its path: the new name belongs to one file within
    /// it.
    ///
    /// 文档 92 B4：单文件在对方那里改了名——任务发送的目标跟着改。文件夹任务不改：新名字只属于其中
    /// 一个文件。
    #[test]
    fn qrd_a_renamed_single_file_is_sent_to_its_new_name() {
        let tmp = TestTempDir::new("qrd_remote_renamed");
        std::fs::create_dir_all(&tmp.path).unwrap();
        std::fs::write(tmp.join("a.txt"), b"x").unwrap();
        let mut one = TransferJob::new_read(
            1,
            JobType::Generic,
            r"D:\x\a.txt".to_owned(),
            DataSource::FilePath(tmp.join("a.txt")),
            0,
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(one.files.len(), 1);
        one.qrd_remote_renamed("a (1).txt");
        assert_eq!(one.remote, r"D:\x\a (1).txt");
        // What a later connection is told is the name that is really there.
        // 后续连接被告知的就是真正在那里的名字。
        assert_eq!(one.gen_meta().remote, r"D:\x\a (1).txt");

        // A folder: its own path stays, whatever one of its files was called.
        // 文件夹：它自己的路径不变，不管其中哪个文件改了名。
        std::fs::write(tmp.join("b.txt"), b"x").unwrap();
        std::fs::write(tmp.join("c.txt"), b"x").unwrap();
        let mut many = TransferJob::new_read(
            2,
            JobType::Generic,
            r"D:\x\f".to_owned(),
            DataSource::FilePath(tmp.path.clone()),
            0,
            false,
            false,
            true,
        )
        .unwrap();
        assert!(many.files.len() > 1);
        many.qrd_remote_renamed("b (1).txt");
        assert_eq!(many.remote, r"D:\x\f");
        assert_eq!(many.gen_meta().remote, r"D:\x\f");

        // A name without a folder in it takes the whole place.
        // 不带文件夹的名字占满整个位置。
        let mut bare = TransferJob::new_read(
            3,
            JobType::Generic,
            "a.txt".to_owned(),
            DataSource::FilePath(tmp.join("a.txt")),
            0,
            false,
            false,
            true,
        )
        .unwrap();
        bare.qrd_remote_renamed("a (2).txt");
        assert_eq!(bare.remote, "a (2).txt");

        // A folder with a single file in it is still a folder: its entries are
        // named (the file's name, no separator needed), so the rename of that
        // one file must not take the job's path. Doc 92 B4, audit follow-up.
        //
        // 只含一个文件的文件夹仍是文件夹：它的条目有名字（文件名，不需要分隔符），
        // 那一个文件改名不能改任务路径。文档 92 B4，审计跟进。
        let dir = TestTempDir::new("qrd_remote_renamed_one");
        std::fs::create_dir_all(&dir.path).unwrap();
        std::fs::write(dir.path.join("solo.txt"), b"x").unwrap();
        let mut folder_one = TransferJob::new_read(
            4,
            JobType::Generic,
            r"D:\x\one".to_owned(),
            DataSource::FilePath(dir.path.clone()),
            0,
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(folder_one.files.len(), 1);
        assert!(!folder_one.files[0].name.is_empty());
        folder_one.qrd_remote_renamed("solo (1).txt");
        assert_eq!(folder_one.remote, r"D:\x\one");
        assert_eq!(folder_one.gen_meta().remote, r"D:\x\one");

        // A new name below a folder is about one file inside, not the target.
        // 带文件夹的新名说的是里面的一个文件，不是目标。
        one.qrd_remote_renamed("d/a (2).txt");
        assert_eq!(one.remote, r"D:\x\a (1).txt");
    }

    #[tokio::test]
    async fn qrd_a_file_that_fails_before_its_data_leaves_the_one_before_it() {
        let tmp = TestTempDir::new("qrd_write_digest");
        let mut job = write_job(tmp.path.clone(), &["a", "b", "c"]);
        send_file(&mut job, 0, b"aa").await.unwrap();
        job.fail_file(1, &anyhow!("no answer")).await;
        // A new connection asks for this file again, so it is not counted now.
        let meta = job.gen_meta();
        assert_eq!((meta.file_num, meta.failed), (1, 0));
        send_file(&mut job, 2, b"c").await.unwrap();
        assert!(!job.finish().await);
        let v = failure(&job);
        assert_eq!((&v["failed"], &v["written"]), (&json!(1), &json!(2)));
        assert_eq!(
            (&v["reason"], &v["detail"]),
            (&json!("other"), &json!("no answer"))
        );
        assert_eq!(names_in(&tmp.path), ["a", "c"]);
    }

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            Self {
                path: unique_temp_dir(prefix),
            }
        }

        fn join(&self, path: &str) -> PathBuf {
            self.path.join(path)
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), timestamp))
    }

    fn new_file_entry(name: &str) -> FileEntry {
        let mut entry = FileEntry::new();
        entry.name = name.to_string();
        entry
    }

    fn new_validation_job(id: i32) -> TransferJob {
        TransferJob::new_write(
            id,
            JobType::Generic,
            "/fake/remote".to_string(),
            DataSource::FilePath(std::env::temp_dir().join(format!("rustdesk_validation_{id}"))),
            0,
            false,
            true,
            false,
        )
    }

    fn new_write_job(id: i32, download_dir: PathBuf, name: &str) -> ResultType<TransferJob> {
        let job = TransferJob::new_write(
            id,
            JobType::Generic,
            "/fake/remote".to_string(),
            DataSource::FilePath(download_dir),
            0,
            false,
            true,
            false,
        )
        .with_files(vec![new_file_entry(name)])?;
        Ok(job)
    }

    fn assert_err_contains(err: anyhow::Error, expected: &str) {
        assert!(
            err.to_string().contains(expected),
            "expected error containing '{}', got: {}",
            expected,
            err
        );
    }

    #[test]
    fn listing_names_are_single_components() {
        for ok in [
            "a.txt",
            "..a",
            "...",
            "a b",
            "\u{4e2d}\u{6587}.txt",
            ".hidden",
        ] {
            assert!(is_single_file_name(ok, false), "{ok}");
            assert!(is_single_file_name(ok, true), "{ok}");
        }
        for bad in ["", ".", "..", "/etc/x", "../x", "a/../../x", "a\0b"] {
            assert!(!is_single_file_name(bad, false), "{bad:?}");
            assert!(!is_single_file_name(bad, true), "{bad:?}");
        }
        for bad in ["..\\x", "a   \\..\\x", "C:", "C:x", "a:stream", "\\\\h\\s"] {
            assert!(!is_single_file_name(bad, true), "{bad:?}");
        }
        // Legal names on Unix.
        assert!(is_single_file_name("a:b\\c", false));
    }

    #[test]
    fn listing_drops_paths_and_keeps_drives() {
        let drive = |n: &str| FileEntry {
            entry_type: FileType::DirDrive.into(),
            ..new_file_entry(n)
        };
        let mut v = vec![
            new_file_entry("ok.txt"),
            new_file_entry("x/../../evil"),
            drive("C:"),
            drive("../x"),
        ];
        assert_eq!(retain_listable_entries(&mut v), 2);
        let names: Vec<_> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["ok.txt", "C:"]);
    }

    #[tokio::test]
    async fn offset_for_a_missing_file_is_ignored() {
        let mut job = new_validation_job(7);
        job.set_stream_offset(usize::MAX, 1).await;
        job.set_stream_offset(0, 1).await;
        assert!(job.data_stream.is_none());
    }

    #[test]
    fn path_traversal_e2e_write_rejects_relative_escape() {
        let tmp_root = TestTempDir::new("rustdesk_e2e_relative");
        let downloads = tmp_root.join("downloads");
        std::fs::create_dir_all(&downloads).expect("create downloads dir");

        let err = new_write_job(1, downloads, "../traversal_proof.txt")
            .expect_err("relative path traversal must be rejected");
        assert_err_contains(err, "path traversal");
        assert!(!tmp_root.join("traversal_proof.txt").exists());
    }

    #[test]
    fn path_traversal_e2e_write_rejects_absolute_path() {
        let tmp_root = TestTempDir::new("rustdesk_e2e_absolute");
        let downloads = tmp_root.join("downloads");
        let absolute_target = tmp_root.join("fake_ssh").join("authorized_keys");
        std::fs::create_dir_all(&downloads).expect("create downloads dir");

        let err = new_write_job(2, downloads, &absolute_target.to_string_lossy())
            .expect_err("absolute path must be rejected");
        assert_err_contains(err, "absolute path");
        assert!(!absolute_target.exists());
    }

    #[test]
    #[cfg_attr(windows, ignore = "requires symlink privilege to create test symlink")]
    fn path_traversal_e2e_write_rejects_symlink_escape() {
        let tmp_root = TestTempDir::new("rustdesk_e2e_symlink");
        let downloads = tmp_root.join("downloads");
        let outside = tmp_root.join("outside");
        let escaped_target = outside.join("escape.txt");
        std::fs::create_dir_all(&downloads).expect("create downloads dir");
        std::fs::create_dir_all(&outside).expect("create outside dir");

        let symlink_path = downloads.join("link");
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside, &symlink_path).expect("create symlink for test");
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::symlink_dir;
            symlink_dir(&outside, &symlink_path).expect("create directory symlink for test");
        }

        let err = new_write_job(3, downloads, "link/escape.txt")
            .expect_err("symlink traversal must be rejected");
        assert_err_contains(err, "symlink");
        assert!(!escaped_target.exists());
    }

    #[test]
    fn set_files_allows_single_empty_name_for_single_file_transfer() {
        let mut job = new_validation_job(101);
        assert!(job.set_files(vec![new_file_entry("")]).is_ok());
    }

    #[test]
    fn set_files_rejects_empty_name_in_multi_file_transfer() {
        let mut job = new_validation_job(102);
        let err = job
            .set_files(vec![new_file_entry(""), new_file_entry("ok.txt")])
            .expect_err("empty name in multi-file transfer must be rejected");
        assert_err_contains(err, "empty file name");
    }

    #[test]
    fn set_files_rejects_null_byte_name() {
        let mut job = new_validation_job(103);
        let err = job
            .set_files(vec![new_file_entry("bad\0name.txt")])
            .expect_err("null byte in file name must be rejected");
        assert_err_contains(err, "null bytes");
    }

    #[test]
    fn set_files_rejects_mixed_entries_when_one_is_traversal() {
        let mut job = new_validation_job(104);
        let err = job
            .set_files(vec![
                new_file_entry("safe/file.txt"),
                new_file_entry("../../escape.txt"),
            ])
            .expect_err("any traversal entry must reject the full file list");
        assert_err_contains(err, "path traversal");
    }

    #[cfg(windows)]
    #[test]
    fn set_files_rejects_unc_absolute_path() {
        let mut job = new_validation_job(105);
        let err = job
            .set_files(vec![new_file_entry("\\\\server\\share\\payload.txt")])
            .expect_err("UNC absolute path must be rejected");
        assert_err_contains(err, "absolute path");
    }

    #[cfg(not(windows))]
    #[test]
    fn set_files_allows_backslash_prefixed_name_on_unix() {
        let mut job = new_validation_job(105);
        assert!(job
            .set_files(vec![new_file_entry("\\\\server\\share\\payload.txt")])
            .is_ok());
    }

    #[test]
    fn remove_file_rejects_empty_path() {
        let err = remove_file("").expect_err("empty file path must be rejected");
        assert_err_contains(err, "cannot be empty");
    }

    #[test]
    fn remove_file_rejects_null_byte_path() {
        let err = remove_file("bad\0path").expect_err("null byte path must be rejected");
        assert_err_contains(err, "null bytes");
    }

    #[test]
    fn create_dir_rejects_empty_path() {
        let err = create_dir("").expect_err("empty directory path must be rejected");
        assert_err_contains(err, "cannot be empty");
    }

    #[test]
    fn create_dir_rejects_null_byte_path() {
        let err = create_dir("bad\0path").expect_err("null byte path must be rejected");
        assert_err_contains(err, "null bytes");
    }

    #[test]
    fn rename_file_rejects_invalid_new_name() {
        let tmp_root = TestTempDir::new("rustdesk_rename_invalid");
        let src = tmp_root.join("source.txt");
        std::fs::create_dir_all(&tmp_root.path).expect("create temp dir");
        std::fs::write(&src, b"content").expect("create source file");

        let src_str = src.to_string_lossy().to_string();

        let err_empty =
            rename_file(&src_str, "").expect_err("empty new file name must be rejected");
        assert_err_contains(err_empty, "cannot be empty");

        let err_traversal = rename_file(&src_str, "../escape.txt")
            .expect_err("traversal new file name must be rejected");
        assert_err_contains(err_traversal, "path traversal");

        let err_null = rename_file(&src_str, "bad\0name.txt")
            .expect_err("null byte in new file name must be rejected");
        assert_err_contains(err_null, "null bytes");

        #[cfg(windows)]
        {
            let err_abs = rename_file(&src_str, "C:\\Windows\\Temp\\payload.txt")
                .expect_err("absolute new file name must be rejected");
            assert_err_contains(err_abs, "absolute path");
        }
        #[cfg(not(windows))]
        {
            let err_abs = rename_file(&src_str, "/tmp/payload.txt")
                .expect_err("absolute new file name must be rejected");
            assert_err_contains(err_abs, "absolute path");
        }
    }

    #[test]
    fn rename_file_accepts_valid_new_name() {
        let tmp_root = TestTempDir::new("rustdesk_rename_ok");
        let src = tmp_root.join("rename_src.txt");
        let dst = tmp_root.join("renamed.txt");
        std::fs::create_dir_all(&tmp_root.path).expect("create temp dir");
        std::fs::write(&src, b"content").expect("create source file");

        let src_str = src.to_string_lossy().to_string();
        rename_file(&src_str, "renamed.txt").expect("rename should succeed");

        assert!(!src.exists());
        assert!(dst.exists());
    }

    #[cfg(windows)]
    #[test]
    fn set_files_rejects_windows_drive_absolute_path() {
        let mut job = new_validation_job(106);
        let err = job
            .set_files(vec![new_file_entry("C:\\Windows\\Temp\\payload.txt")])
            .expect_err("drive-letter absolute path must be rejected");
        assert_err_contains(err, "absolute path");
    }

    #[cfg(windows)]
    #[test]
    fn set_files_rejects_windows_verbatim_drive_absolute_path() {
        let mut job = new_validation_job(1061);
        let err = job
            .set_files(vec![new_file_entry(r"\\?\C:\Windows\Temp\x.txt")])
            .expect_err("verbatim drive absolute path must be rejected");
        assert_err_contains(err, "absolute path");
    }
}
