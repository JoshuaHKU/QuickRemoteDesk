//! Files from and to a browser, on the side that touches the disk (doc 71 §6.6).
//!
//! This runs in the connection manager, as the user who is signed in; `--server` only checks and
//! passes on. What arrives was written by a page, in the end by whoever controls that page, so
//! nothing in it is believed twice: the name goes through [`names`], the folders are fixed and opened
//! step by step ([`disk`]), and offsets and sizes are counted here again. A file gets its name only
//! when all of it is there; until then it lies in `.partial`, and whatever ends the transfer removes
//! it.
//!
//! 与浏览器互传文件时，真正读写磁盘的一侧（文档 71 §6.6）。
//!
//! 在连接管理进程里运行，身份是已登录的用户；`--server` 只核对并转发。收到的内容由网页写成，归根到底由控制
//! 网页的人写成，所以这里不轻信任何一项：文件名经过 [`names`]，文件夹固定并逐级打开（[`disk`]），偏移和
//! 大小在这里再数一遍。文件收齐之后才有正式名字，此前放在 `.partial` 里；不论因何中断，都会删掉。

#[cfg_attr(windows, path = "qrd_web_files/windows.rs")]
#[cfg_attr(not(windows), path = "qrd_web_files/unix.rs")]
mod disk;
pub mod names;

use crate::ipc::Data;
use disk::Folders;
use hbb_common::{
    log,
    message_proto::*,
    protobuf::Message as _,
    rand::{self, RngCore},
    tokio::sync::mpsc::UnboundedSender,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Whether a browser may take files from `To browser`. Not in this version: files to this computer have to
/// prove themselves on real devices first, since what has left a computer cannot be called back; and the
/// listing and opening of files has not run on Windows yet. Until then `List` and `Get` answer `off`, the
/// page is not told of it, the folder is not made, and no text mentions it. The tests run with both.
///
/// 是否允许浏览器取走“待取”文件夹里的文件。这一版不开：要先在真机上验证往本机传，因为传出去的内容收不回来；列
/// 目录、打开文件的代码也还没有在 Windows 上跑过。在此之前 `List`、`Get` 一律答 `off`，能力声明里不提，不建这个
/// 文件夹，界面上也不出现。两种情况都有测试。
pub const FETCHING: bool = false;

const ROOT: &str = "QRDesk-Web";
const IN: &str = "Received";
const OUT: &str = "To browser";
const PARTIAL: &str = ".partial";
/// What the audit says instead of a path of this computer.
///
/// 审计里写这个，不写本机的路径。
pub const SHOWN_IN: &str = "QRDesk-Web/Received";
pub const SHOWN_OUT: &str = "QRDesk-Web/To browser";

pub const MAX_UPLOAD: u64 = 1 << 30;
/// A phone has to hold it in memory.
pub const MAX_DOWNLOAD: u64 = 200 << 20;
/// Files in a list; and how many names are looked at for it.
const MAX_LISTED: usize = 200;
const MAX_LOOKED_AT: usize = 5000;
/// Of file content in one message.
pub const MAX_BLOCK: usize = 60 * 1024;
/// How far the sender may be ahead of what is written.
pub const WINDOW: u64 = 1 << 20;
/// The disk is never filled further than this.
const RESERVE: u64 = 1 << 30;
/// The free space is looked at again after this many bytes, as others write too.
const RECHECK: u64 = 32 << 20;
/// Credit is given in steps, not for every block.
const CREDIT_STEP: u64 = 64 * 1024;
/// `(1)` to `(999)`.
const MAX_SAME_NAME: u32 = 999;
/// More names than this are not compared; the system refuses a taken one in any case.
const MAX_COMPARED: usize = 20_000;
const LEFTOVER_AFTER: i64 = 24 * 3600;
/// Messages waiting for the disk. `--server` lets `WINDOW` through; this is in case it does not.
const MAX_QUEUED: usize = 4 * WINDOW as usize;
const SHOW_EVERY: Duration = Duration::from_millis(500);

/// Which file it is, wherever its name points by now.
///
/// 是哪一个文件，与名字此刻指向哪里无关。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    file: u64,
}

/// What a file to be fetched looked like. When any of it is different, it is not that file any more.
///
/// 待取文件当时的情况；有任何一项不同，就不再是那个文件。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Looks {
    size: u64,
    /// Seconds and the rest of them, or the system's own count.
    modified: (i64, i64),
    identity: Identity,
}

/// The short codes the page has texts for (doc 71 §6.12).
pub mod error {
    pub const OFF: &str = "off";
    pub const LOCKED: &str = "locked";
    pub const PAUSED: &str = "paused";
    pub const VIEW_ONLY: &str = "view_only";
    pub const TOO_MANY: &str = "too_many";
    pub const NO_USER: &str = "no_user";
    pub const TOO_BIG: &str = "too_big";
    pub const NO_SPACE: &str = "no_space";
    pub const QUOTA: &str = "quota";
    pub const BAD_NAME: &str = "bad_name";
    pub const CHANGED: &str = "changed";
    /// These have no text of their own in the design; the page shows a general one.
    /// 以下几个在设计里没有专门的文字，网页显示通用说明。
    pub const BUSY: &str = "busy";
    pub const BAD_DATA: &str = "bad_data";
    pub const CANCELLED: &str = "cancelled";
    pub const FAILED: &str = "failed";
    /// The connection ended in the middle. Only for the log and the audit: nobody is left to tell.
    /// 连接中途结束。只用于日志和审计，此时已没有对方可告知。
    pub const LOST: &str = "lost";
    /// All of it had arrived, but whether it was saved could not be learnt. Also only written down.
    /// 内容已收齐，但没能得知是否存下。同样只用于记录。
    pub const UNSURE: &str = "unsure";
}

/// For the way between `--server` and the connection manager, which is JSON: the content of a file
/// goes beside it, as a frame of its own.
///
/// `--server` 与连接管理进程之间用 JSON 传；文件内容不进 JSON，另作一帧。
pub fn to_ipc(mut m: QrdWebFile) -> Data {
    let mut data = Default::default();
    let mut raw = false;
    if let Some(qrd_web_file::Union::Data(d)) = &mut m.union {
        data = std::mem::take(&mut d.data);
        raw = true;
    }
    Data::QrdWebFs {
        head: m.write_to_bytes().unwrap_or_default(),
        data,
        raw,
    }
}

pub fn from_ipc(head: &[u8], data: bytes::Bytes) -> Option<QrdWebFile> {
    let mut m = QrdWebFile::parse_from_bytes(head).ok()?;
    if let Some(qrd_web_file::Union::Data(d)) = &mut m.union {
        d.data = data;
    }
    Some(m)
}

/// The answer to what would have gone to the connection manager, had that been the user's own.
///
/// 连接管理进程不属于当前用户时，代替它作答。
pub fn no_user(head: &[u8]) -> Option<Data> {
    use qrd_web_file::Union;
    let m = match from_ipc(head, Default::default())?.union? {
        Union::Offer(o) => answer(o.id, error::NO_USER, 0),
        Union::Get(g) => answer(g.id, error::NO_USER, 0),
        Union::List(_) => of(Union::List(QrdWebFileList {
            error: error::NO_USER.to_owned(),
            ..Default::default()
        })),
        _ => return None,
    };
    Some(to_ipc(m))
}

/// Sends [`Data::QrdWebFs`] with its content. The other side reads that with `next_raw` if `raw` is set.
pub async fn send_ipc<T>(
    stream: &mut crate::ipc::ConnectionTmpl<T>,
    data: Data,
) -> hbb_common::ResultType<()>
where
    T: hbb_common::tokio::io::AsyncRead + hbb_common::tokio::io::AsyncWrite + Unpin,
{
    stream.send(&data).await?;
    if let Data::QrdWebFs {
        data, raw: true, ..
    } = data
    {
        stream.send_raw(data).await?;
    }
    Ok(())
}

pub fn of(union: qrd_web_file::Union) -> QrdWebFile {
    QrdWebFile {
        union: Some(union),
        ..Default::default()
    }
}

pub fn answer(id: u32, error: &str, credit: u64) -> QrdWebFile {
    of(qrd_web_file::Union::Answer(QrdWebFileAnswer {
        id,
        error: error.to_owned(),
        credit,
        ..Default::default()
    }))
}

pub fn done(id: u32, error: &str, saved_as: &str) -> QrdWebFile {
    of(qrd_web_file::Union::Done(QrdWebFileDone {
        id,
        error: error.to_owned(),
        saved_as: saved_as.to_owned(),
        ..Default::default()
    }))
}

/// A line of the connection window's list, as that of a native file transfer.
#[derive(Clone, Debug, Default, PartialEq)]
struct Shown {
    number: i32,
    name: String,
    size: u64,
    moved: u64,
    done: bool,
    to_browser: bool,
    error: &'static str,
}

impl Shown {
    fn json(&self, conn_id: i32) -> String {
        serde_json::json!([{
            "connId": conn_id,
            "id": self.number,
            "dataSource": names::printable(&self.name),
            // Whether it goes from here to the controller.
            "isRemote": self.to_browser,
            "totalSize": self.size,
            "finishedSize": self.moved,
            "transferred": self.moved,
            "done": self.done,
            "cancel": self.error == error::CANCELLED,
            "error": self.error,
        }])
        .to_string()
    }
}

/// A file that is not finished. It is gone from the disk when this is dropped, unless it was
/// published.
///
/// 还没收完的文件。只要没有正式发布，这个值一释放，磁盘上的文件就删掉。
struct Temporary {
    folders: Folders,
    name: String,
    /// `None` once it has its final name.
    file: Option<File>,
}

impl Temporary {
    fn new(folders: Folders) -> std::io::Result<Self> {
        let name = partial_name(hbb_common::get_time() / 1000);
        let file = folders.new_partial(&name)?;
        Ok(Self {
            folders,
            name,
            file: Some(file),
        })
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match &mut self.file {
            Some(f) => f.write_all(data),
            None => Err(std::io::ErrorKind::NotFound.into()),
        }
    }

    /// Marks the file as one from the network, then gives it `name` or the first free `name (1)`.
    /// In this order, so that it is never there without the mark. `None`: given up meanwhile, which is asked
    /// last, as writing to the disk may take long.
    ///
    /// 先标明来自网络，再换成 `name` 或第一个空着的 `name (1)`。按这个次序，正式名字出现时标记已经在。返回
    /// `None` 表示期间已被放弃；落盘可能很久，所以改名前才查。
    fn publish(
        &mut self,
        name: &str,
        given_up: impl Fn() -> bool,
    ) -> std::io::Result<Option<String>> {
        let Some(file) = &self.file else {
            return Err(std::io::ErrorKind::NotFound.into());
        };
        file.sync_all()?;
        if let Err(e) = self.folders.mark(&self.name, file) {
            log::warn!("cannot mark a file from a browser as one from the network: {e}");
        }
        // Also names that only another file system takes for the same one.
        // 连“换个文件系统就算同名”的也避开。
        let taken: HashSet<String> = self
            .folders
            .received(MAX_COMPARED)?
            .iter()
            .map(|n| names::fold(&n.to_string_lossy()))
            .collect();
        if given_up() {
            return Ok(None);
        }
        for n in 0..=MAX_SAME_NAME {
            let try_name = match n {
                0 => Some(name.to_owned()),
                _ => names::numbered(name, n),
            };
            let Some(try_name) = try_name else { break };
            if !taken.contains(&names::fold(&try_name))
                && self.folders.publish(&self.name, file, &try_name)?
            {
                self.file = None;
                return Ok(Some(try_name));
            }
        }
        Err(std::io::ErrorKind::AlreadyExists.into())
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            if let Err(e) = self.folders.remove_partial(&self.name) {
                log::warn!("cannot remove an unfinished file from a browser: {e}");
            }
        }
    }
}

const PARTIAL_PREFIX: &str = "qrd-";
const PARTIAL_SUFFIX: &str = ".part";

/// Tells when it was made, so that leftovers are recognised by the name alone.
fn partial_name(now: i64) -> String {
    let mut random = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut random);
    format!(
        "{PARTIAL_PREFIX}{now:010x}-{}{PARTIAL_SUFFIX}",
        hbb_common::sodiumoxide::hex::encode(random)
    )
}

/// `None` for whatever this program did not make.
fn partial_made_at(name: &str) -> Option<i64> {
    let inner = name
        .strip_prefix(PARTIAL_PREFIX)?
        .strip_suffix(PARTIAL_SUFFIX)?;
    let (at, random) = inner.split_once('-')?;
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(at, 10) || !hex(random, 32) {
        return None;
    }
    i64::from_str_radix(at, 16).ok()
}

/// What is left from a process that was ended in the middle of a file.
///
/// 进程在传送中途被结束时留下的临时文件。
fn remove_leftovers(folders: &Folders, now: i64) {
    let Ok(all) = folders.partials(MAX_COMPARED) else {
        return;
    };
    for name in all.iter().filter_map(|n| n.to_str()) {
        let old = |at: i64| at < now - LEFTOVER_AFTER || at > now + LEFTOVER_AFTER;
        if partial_made_at(name).map_or(false, old) {
            log::info!("removing an unfinished file from a browser, left from before");
            folders.remove_partial(name).ok();
        }
    }
}

struct Upload {
    id: u32,
    size: u64,
    received: u64,
    /// What the sender was told.
    credit: u64,
    /// `received` when the free space was looked at last.
    checked: u64,
    file: Temporary,
    shown: Shown,
    shown_at: Instant,
}

/// A file on its way to the browser. Only read: it stays where it is.
///
/// 正在发给浏览器的文件。只读，原文件不动。
struct Download {
    id: u32,
    size: u64,
    sent: u64,
    file: File,
    shown: Shown,
    shown_at: Instant,
}

/// The files of one connection, one at a time. All of it on a thread of its own: a disk may hang.
///
/// 一条连接的文件，一次一个。全部在单独的线程里进行，因为磁盘可能卡住。
struct Store<S: FnMut(QrdWebFile), W: FnMut(Shown)> {
    /// `None`: nobody whose files these could be.
    home: Option<PathBuf>,
    send: S,
    show: W,
    upload: Option<Upload>,
    download: Option<Download>,
    /// The last list: the keys are good for that one only.
    /// 最近一次的列表；编号只对这一次有效。
    listed: HashMap<u32, (OsString, Looks)>,
    number: i32,
    free: fn(&Folders) -> std::io::Result<u64>,
    fetching: bool,
    /// Whether this file was given up, although the message about it is still in the queue.
    given_up: Box<dyn Fn(u32) -> bool>,
}

impl<S: FnMut(QrdWebFile), W: FnMut(Shown)> Store<S, W> {
    fn new(home: Option<PathBuf>, send: S, show: W) -> Self {
        Self {
            home,
            send,
            show,
            upload: None,
            download: None,
            listed: HashMap::new(),
            number: 0,
            free: Folders::free,
            fetching: FETCHING,
            given_up: Box::new(|_| false),
        }
    }

    fn handle(&mut self, m: QrdWebFile) {
        use qrd_web_file::Union;
        match m.union {
            Some(Union::Offer(o)) => {
                if let Err(e) = self.offer(&o) {
                    (self.send)(answer(o.id, e, 0));
                }
            }
            Some(Union::Data(d)) => self.data(&d),
            Some(Union::Cancel(id)) => {
                let up = self.upload.as_ref().map(|u| u.id);
                if up.or(self.download.as_ref().map(|d| d.id)) == Some(id) {
                    self.end(error::CANCELLED);
                }
            }
            Some(Union::List(_)) => {
                let list = self.list().unwrap_or_else(|e| QrdWebFileList {
                    error: e.to_owned(),
                    ..Default::default()
                });
                (self.send)(of(Union::List(list)));
            }
            Some(Union::Get(g)) => {
                if let Err(e) = self.get(&g) {
                    (self.send)(answer(g.id, e, 0));
                }
            }
            Some(Union::Credit(c)) => self.give(&c),
            _ => {}
        }
    }

    fn folders(&self) -> Result<Folders, &'static str> {
        let home = self.home.as_ref().ok_or(error::NO_USER)?;
        Folders::open(home, self.fetching).map_err(|e| {
            log::error!("cannot use the folder for files from a browser: {e}");
            error::FAILED
        })
    }

    /// What lies in `To browser`, the newest first. Whatever a browser cannot have is only counted.
    ///
    /// “待取”文件夹里的文件，新的在前。不能给浏览器的只计数。
    fn list(&mut self) -> Result<QrdWebFileList, &'static str> {
        if !self.fetching {
            return Err(error::OFF);
        }
        self.listed.clear();
        let folders = self.folders()?;
        let names = folders.outgoing(MAX_LOOKED_AT).map_err(failure)?;
        let mut skipped = 0;
        let mut found = vec![];
        for name in names {
            if name.to_str().map_or(false, names::is_systems_own) {
                continue;
            }
            let shown = name.to_str().and_then(names::offered);
            match (shown, folders.look(&name)) {
                (Some(shown), Ok(Some(looks))) => found.push((looks, shown, name)),
                _ => skipped += 1,
            }
        }
        found.sort_by(|a, b| (b.0.modified, &a.1).cmp(&(a.0.modified, &b.1)));
        skipped += found.len().saturating_sub(MAX_LISTED);
        found.truncate(MAX_LISTED);
        let mut entries = vec![];
        for (looks, shown, name) in found {
            // Never 0, and none twice.
            let key = loop {
                let key = rand::rngs::OsRng.next_u32();
                if key != 0 && !self.listed.contains_key(&key) {
                    break key;
                }
            };
            self.listed.insert(key, (name, looks));
            entries.push(QrdWebFileEntry {
                key,
                name: shown,
                size: looks.size,
                ..Default::default()
            });
        }
        Ok(QrdWebFileList {
            entries,
            skipped: skipped as _,
            ..Default::default()
        })
    }

    /// Opens a file of the last list, if it is still the same one. Nothing is sent before the browser
    /// gives credit.
    ///
    /// 打开最近列表里的一个文件，前提是它没有变。浏览器给出额度之前不发内容。
    fn get(&mut self, g: &QrdWebFileGet) -> Result<(), &'static str> {
        if !self.fetching {
            return Err(error::OFF);
        }
        if self.upload.is_some() || self.download.is_some() {
            return Err(error::BUSY);
        }
        let folders = self.folders()?;
        let (name, looks) = self.listed.get(&g.key).ok_or(error::CHANGED)?;
        let file = match folders.open_outgoing(name) {
            Ok((file, now)) if now.as_ref() == Some(looks) => file,
            Ok(_) => return Err(error::CHANGED),
            // Gone, or replaced by something that cannot be opened.
            Err(_) if !matches!(folders.look(name), Ok(Some(l)) if l == *looks) => {
                return Err(error::CHANGED)
            }
            Err(e) => return Err(failure(e)),
        };
        if looks.size > MAX_DOWNLOAD {
            return Err(error::TOO_BIG);
        }
        let shown = name.to_str().and_then(names::offered);
        let shown = shown.ok_or(error::BAD_NAME)?;
        self.number += 1;
        (self.send)(of(qrd_web_file::Union::Answer(QrdWebFileAnswer {
            id: g.id,
            name: shown.clone(),
            size: looks.size,
            ..Default::default()
        })));
        self.download = Some(Download {
            id: g.id,
            size: looks.size,
            sent: 0,
            file,
            shown: Shown {
                number: self.number,
                name: shown,
                size: looks.size,
                to_browser: true,
                ..Default::default()
            },
            shown_at: Instant::now(),
        });
        self.show_now();
        Ok(())
    }

    /// The browser has room for more, or has all of it.
    fn give(&mut self, c: &QrdWebFileCredit) {
        let Some(d) = self.download.as_mut().filter(|d| d.id == c.id) else {
            return;
        };
        let most = d.size.min(c.received.saturating_add(WINDOW));
        if c.received > d.sent || c.credit > most {
            return self.end(error::BAD_DATA);
        }
        while d.sent < c.credit {
            let mut data = vec![0; MAX_BLOCK.min((c.credit - d.sent) as usize)];
            // Shorter than it was: what is left would be another file's. Longer does not matter, as no
            // more than was announced is sent.
            // 比原来短：剩下的内容已对不上。变长没有关系，只发当初声明的大小。
            if let Err(e) = d.file.read_exact(&mut data) {
                let short = e.kind() == std::io::ErrorKind::UnexpectedEof;
                return self.end(if short { error::CHANGED } else { failure(e) });
            }
            let offset = d.sent;
            d.sent += data.len() as u64;
            (self.send)(of(qrd_web_file::Union::Data(QrdWebFileData {
                id: d.id,
                offset,
                data: data.into(),
                ..Default::default()
            })));
        }
        d.shown.moved = c.received;
        if d.sent == d.size && !d.shown.done {
            // Nothing can take it back from now on.
            d.shown.moved = d.size;
            d.shown.done = true;
            (self.show)(d.shown.clone());
        }
        if c.received == d.size {
            self.download = None;
        } else if !d.shown.done && d.shown_at.elapsed() >= SHOW_EVERY {
            self.show_now();
        }
    }

    fn offer(&mut self, o: &QrdWebFileOffer) -> Result<(), &'static str> {
        if self.upload.is_some() || self.download.is_some() {
            return Err(error::BUSY);
        }
        let name = names::clean(&o.name).ok_or(error::BAD_NAME)?;
        if o.size > MAX_UPLOAD {
            return Err(error::TOO_BIG);
        }
        let folders = self.folders()?;
        if self.is_full(&folders, o.size) {
            return Err(error::NO_SPACE);
        }
        let file = Temporary::new(folders).map_err(failure)?;
        self.number += 1;
        let credit = o.size.min(WINDOW);
        self.upload = Some(Upload {
            id: o.id,
            size: o.size,
            received: 0,
            credit,
            checked: 0,
            file,
            shown: Shown {
                number: self.number,
                name,
                size: o.size,
                ..Default::default()
            },
            shown_at: Instant::now(),
        });
        (self.send)(answer(o.id, "", credit));
        self.show_now();
        if o.size == 0 {
            self.finish();
        }
        Ok(())
    }

    /// Cannot be found out counts as full.
    fn is_full(&self, folders: &Folders, more: u64) -> bool {
        match (self.free)(folders) {
            Ok(free) => free < more.saturating_add(RESERVE),
            Err(e) => {
                log::error!("cannot tell how much space is left: {e}");
                true
            }
        }
    }

    fn data(&mut self, d: &QrdWebFileData) {
        // Of a file that has ended meanwhile.
        let Some(u) = self.upload.as_mut().filter(|u| u.id == d.id) else {
            return;
        };
        let end = u.received.checked_add(d.data.len() as u64);
        let good = !d.data.is_empty() && d.data.len() <= MAX_BLOCK && d.offset == u.received;
        let end = match end {
            Some(end) if good && end <= u.credit && end <= u.size => end,
            _ => return self.end(error::BAD_DATA),
        };
        if let Err(e) = u.file.write(&d.data) {
            return self.end(failure(e));
        }
        u.received = end;
        u.shown.moved = end;
        if end == u.size {
            return self.finish();
        }
        if end - u.checked >= RECHECK {
            u.checked = end;
            let left = u.size - end;
            let u = self.upload.as_ref();
            if u.map_or(true, |u| self.is_full(&u.file.folders, left)) {
                return self.end(error::NO_SPACE);
            }
        }
        let Some(u) = &mut self.upload else { return };
        let credit = u.size.min(end + WINDOW);
        if credit - u.credit >= CREDIT_STEP || credit == u.size && credit > u.credit {
            u.credit = credit;
            (self.send)(of(qrd_web_file::Union::Credit(QrdWebFileCredit {
                id: d.id,
                received: end,
                credit,
                ..Default::default()
            })));
        }
        if u.shown_at.elapsed() >= SHOW_EVERY {
            self.show_now();
        }
    }

    fn show_now(&mut self) {
        if let Some(u) = &mut self.upload {
            u.shown_at = Instant::now();
            (self.show)(u.shown.clone());
        }
        if let Some(d) = &mut self.download {
            d.shown_at = Instant::now();
            (self.show)(d.shown.clone());
        }
    }

    /// All of it has arrived.
    fn finish(&mut self) {
        let Some(mut u) = self.upload.take() else {
            return;
        };
        let given_up = || (self.given_up)(u.id);
        match u.file.publish(&u.shown.name, given_up) {
            Ok(None) => {
                self.upload = Some(u);
                self.end(error::CANCELLED);
            }
            Ok(Some(name)) => {
                (self.send)(done(u.id, "", &name));
                u.shown.name = name;
                u.shown.done = true;
                (self.show)(u.shown);
            }
            Err(e) => {
                self.upload = Some(u);
                self.end(failure(e));
            }
        }
    }

    /// Without the file. It is off the disk before anybody hears of it.
    ///
    /// 放弃这个文件。先从磁盘上删掉，再告诉别人。
    fn end(&mut self, error: &'static str) {
        if let Some(mut d) = self.download.take() {
            (self.send)(done(d.id, error, ""));
            if !d.shown.done {
                d.shown.error = error;
                (self.show)(d.shown);
            }
        }
        let Some(u) = self.upload.take() else { return };
        let Upload {
            id,
            file,
            mut shown,
            ..
        } = u;
        drop(file);
        shown.error = error;
        (self.send)(done(id, error, ""));
        (self.show)(shown);
    }
}

fn failure(e: std::io::Error) -> &'static str {
    log::error!("a file from a browser: {e}");
    #[cfg(windows)]
    // ERROR_HANDLE_DISK_FULL, ERROR_DISK_FULL, ERROR_DISK_QUOTA_EXCEEDED
    let full = matches!(e.raw_os_error(), Some(39 | 112 | 1295));
    #[cfg(not(windows))]
    let full = matches!(
        e.raw_os_error(),
        Some(hbb_common::libc::ENOSPC | hbb_common::libc::EDQUOT)
    );
    if full {
        error::NO_SPACE
    } else {
        error::FAILED
    }
}

/// Runs the files of one connection. Dropping it ends the transfer and removes the unfinished file.
///
/// 处理一条连接的文件。释放它，传送即结束，未完成的文件随之删除。
pub struct Keeper {
    tx: Option<mpsc::Sender<QrdWebFile>>,
    queued: Arc<AtomicUsize>,
    /// This file and those before it are given up, although their data may still be in the queue. `--server`
    /// never uses a number again.
    /// 这个编号及之前的文件都已放弃，即使数据还在队列里。`--server` 不会重复使用编号。
    cancelled: Arc<AtomicU32>,
    ended: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Keeper {
    pub fn new(
        conn_id: i32,
        tx: UnboundedSender<Data>,
        show: impl Fn(String) + Send + 'static,
    ) -> Self {
        let home = if disk::is_privileged() {
            log::error!("files from a browser are not written by a privileged process");
            None
        } else {
            disk::home()
        };
        Self::with_home(conn_id, home, tx, show, Folders::free, FETCHING)
    }

    /// With the folders in another place; `None`: as if this process were privileged.
    #[cfg(test)]
    pub fn for_test(
        conn_id: i32,
        home: Option<PathBuf>,
        tx: UnboundedSender<Data>,
        fetching: bool,
    ) -> Self {
        Self::with_home(conn_id, home, tx, |_| {}, |_| Ok(u64::MAX), fetching)
    }

    fn with_home(
        conn_id: i32,
        home: Option<PathBuf>,
        tx_out: UnboundedSender<Data>,
        show: impl Fn(String) + Send + 'static,
        free: fn(&Folders) -> std::io::Result<u64>,
        fetching: bool,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<QrdWebFile>();
        let queued = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicU32::new(0));
        let ended = Arc::new(AtomicUsize::new(0));
        let (q, c, e) = (queued.clone(), cancelled.clone(), ended.clone());
        let run = move || {
            if let Some(folders) = home.as_ref().and_then(|h| Folders::open(h, fetching).ok()) {
                remove_leftovers(&folders, hbb_common::get_time() / 1000);
            }
            let send = move |m| {
                tx_out.send(to_ipc(m)).ok();
            };
            let mut store = Store::new(home, send, move |s: Shown| show(s.json(conn_id)));
            store.free = free;
            store.fetching = fetching;
            let (ended, given_up) = (e.clone(), c.clone());
            store.given_up = Box::new(move |id| {
                ended.load(Ordering::SeqCst) != 0 || id <= given_up.load(Ordering::SeqCst)
            });
            for m in rx {
                q.fetch_sub(weight(&m), Ordering::SeqCst);
                if e.load(Ordering::SeqCst) != 0 {
                    break;
                }
                if let Some(qrd_web_file::Union::Data(d)) = &m.union {
                    if d.id <= c.load(Ordering::SeqCst) {
                        continue;
                    }
                }
                store.handle(m);
            }
            store.end(error::CANCELLED);
        };
        let thread = std::thread::Builder::new()
            .name("qrd-web-files".to_owned())
            .spawn(run)
            .map_err(|e| log::error!("no thread for files from a browser: {e}"))
            .ok();
        Self {
            tx: Some(tx),
            queued,
            cancelled,
            ended,
            thread,
        }
    }

    /// `false` if this cannot go on.
    pub fn take(&self, m: QrdWebFile) -> bool {
        if let Some(qrd_web_file::Union::Cancel(id)) = &m.union {
            self.cancelled.fetch_max(*id, Ordering::SeqCst);
        }
        let waiting = self.queued.fetch_add(weight(&m), Ordering::SeqCst);
        let Some(tx) = self.tx.as_ref().filter(|_| waiting < MAX_QUEUED) else {
            return false;
        };
        tx.send(m).is_ok()
    }

    /// Ends the transfer and waits until the unfinished file is gone, but not for ever: a disk may
    /// hang. This process may be ended as soon as its last connection is.
    ///
    /// 结束传送，并等未完成的文件删掉；但不会一直等，因为磁盘可能卡住。最后一条连接结束后，本进程随时
    /// 可能退出，所以要等。
    pub async fn stop(mut self) {
        self.end();
        let start = Instant::now();
        while let Some(t) = &self.thread {
            if t.is_finished() {
                break;
            }
            if start.elapsed() > Duration::from_secs(2) {
                log::error!("the disk does not answer; an unfinished file may be left");
                break;
            }
            hbb_common::tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn end(&mut self) {
        self.ended.store(1, Ordering::SeqCst);
        self.tx = None;
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.end();
    }
}

fn weight(m: &QrdWebFile) -> usize {
    match &m.union {
        Some(qrd_web_file::Union::Data(d)) => d.data.len() + 64,
        Some(qrd_web_file::Union::Offer(o)) => o.name.len() + 64,
        _ => 64,
    }
}

/// Shows one of the two folders on this computer's own screen. Nothing else can be asked for, and at
/// most every 5 seconds, since anybody who controls a browser session may ask.
///
/// 在本机自己的屏幕上打开两个文件夹之一。不能指定别的；最多每 5 秒一次，因为浏览器会话随时可以请求。
pub fn open_folder(which: qrd_web_folder::Which) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if which == qrd_web_folder::Which::TO_BROWSER && !FETCHING {
        return;
    }
    if disk::is_privileged() || !may_open(&LAST, Instant::now()) {
        return;
    }
    std::thread::spawn(move || {
        if let Err(e) = show_folder(which) {
            log::error!("cannot open the folder for files from a browser: {e}");
        }
    });
}

fn may_open(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let mut last = last.lock().unwrap();
    if last.map_or(false, |t| now.duration_since(t) < Duration::from_secs(5)) {
        return false;
    }
    *last = Some(now);
    true
}

fn show_folder(which: qrd_web_folder::Which) -> std::io::Result<()> {
    let name = match which {
        qrd_web_folder::Which::RECEIVED => IN,
        qrd_web_folder::Which::TO_BROWSER => OUT,
        qrd_web_folder::Which::NONE => return Ok(()),
    };
    let home = disk::home().ok_or(std::io::ErrorKind::NotFound)?;
    // Makes them if need be, and refuses links.
    drop(Folders::open(&home, FETCHING)?);
    let path = home.join(ROOT).join(name);
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("/usr/bin/open");
    #[cfg(windows)]
    let mut cmd = {
        let dir = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        std::process::Command::new(PathBuf::from(dir).join("explorer.exe"))
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let mut cmd = std::process::Command::new("xdg-open");
    cmd.arg(path).status().map(|_| ())
}

#[cfg(test)]
mod tests;
