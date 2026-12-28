//! What this device keeps about files from and to browsers (doc 71 §6.7 and §6.11): how many there
//! were, a local log of each, and the records for the server.
//!
//! All of it belongs to the device, not to a connection: a page that connects again, or somebody
//! with another account, finds the same counters.
//!
//! 本机为浏览器传文件记的账（文档 71 §6.7、§6.11）：数量、每个文件的本机日志、报给服务端的记录。
//!
//! 都按整台设备算，不按连接算：重连或者换一个账号，计数都不会清零。

use hbb_common::{
    chrono::{DateTime, Local, NaiveDate},
    config::Config,
    log,
};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    io::{Read, Result, Write},
    path::{Path, PathBuf},
    sync::{mpsc, Mutex, OnceLock},
    time::Duration,
};

use crate::qrd_web_files::{error, names::printable};

const FILES_PER_HOUR: usize = 200;
const BYTES_PER_DAY: u64 = 10 << 30;
/// Counted bytes are written down at least this often while a file is on its way.
const SAVE_EVERY: u64 = 64 << 20;
const HOUR: i64 = 3600;
const KEEP_DAYS: i64 = 90;
const MAX_LOG: usize = 10 << 20;
/// Cut to this, so that not every line cuts again.
const CUT_LOG: usize = 8 << 20;

/// Which way a file goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Way {
    ToHost,
    ToBrowser,
}

/// Whose files they are: one per file connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Who {
    pub conn_id: i32,
    /// `web:<session>`.
    pub peer_id: String,
    pub account: String,
    pub ip: String,
}

// ---- the counters ----

/// What was counted, as it is on disk.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Counted {
    /// When the files of the last hour began, in seconds.
    #[serde(default)]
    begun: VecDeque<i64>,
    /// This computer's date, and the bytes of that day in both directions.
    #[serde(default)]
    day: String,
    #[serde(default)]
    bytes: u64,
}

struct Budget {
    path: PathBuf,
    counted: Counted,
    /// What is still to come of the files on their way.
    /// 正在传的文件里还没到的部分。
    expected: u64,
    unsaved: u64,
}

impl Budget {
    /// If the count cannot be read, it starts from 0.
    fn load(path: PathBuf) -> Self {
        let counted = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                log::error!("the count of files from browsers is lost, starting from 0: {e}");
                Counted::default()
            }),
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    log::error!(
                        "cannot read the count of files from browsers: {e}; it starts at 0"
                    );
                }
                Counted::default()
            }
        };
        Self {
            path,
            counted,
            expected: 0,
            unsaved: 0,
        }
    }

    fn save(&mut self) {
        self.unsaved = 0;
        let new = self.path.with_extension("new");
        let r = serde_json::to_vec(&self.counted)
            .map_err(Into::into)
            .and_then(|b| std::fs::write(&new, b))
            .and_then(|_| std::fs::rename(&new, &self.path));
        if let Err(e) = r {
            log::error!("cannot write the count of files from browsers: {e}");
        }
    }

    fn roll(&mut self, now: DateTime<Local>) {
        let (t, day) = (now.timestamp(), now.format("%Y-%m-%d").to_string());
        // One that lies ahead was counted before the clock was set back.
        // 时间在将来的，是时钟往回调之前记下的。
        let begun = &mut self.counted.begun;
        begun.retain(|&b| b > t - HOUR && b <= t + HOUR);
        if self.counted.day != day {
            self.counted.day = day;
            self.counted.bytes = 0;
        }
    }

    fn begin(&mut self, size: u64, now: DateTime<Local>) -> std::result::Result<(), &'static str> {
        self.roll(now);
        if self.counted.begun.len() >= FILES_PER_HOUR {
            return Err(error::TOO_MANY);
        }
        let all = self.counted.bytes.checked_add(self.expected);
        let all = all.and_then(|n| n.checked_add(size));
        if all.map_or(true, |n| n > BYTES_PER_DAY) {
            return Err(error::QUOTA);
        }
        self.expected += size;
        self.counted.begun.push_back(now.timestamp());
        self.save();
        Ok(())
    }

    fn moved(&mut self, bytes: u64, now: DateTime<Local>) {
        self.roll(now);
        self.expected = self.expected.saturating_sub(bytes);
        self.counted.bytes = self.counted.bytes.saturating_add(bytes);
        self.unsaved += bytes;
        if self.unsaved >= SAVE_EVERY {
            self.save();
        }
    }

    fn end(&mut self, rest: u64) {
        self.expected = self.expected.saturating_sub(rest);
        self.save();
    }
}

// ---- the local log ----

struct LocalLog {
    path: PathBuf,
    /// The day it was cut last.
    cut: Option<NaiveDate>,
}

impl LocalLog {
    fn add(&mut self, now: DateTime<Local>, line: &str) -> Result<()> {
        let today = now.date_naive();
        let size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        if self.cut != Some(today) || size > MAX_LOG as u64 {
            // Being too long is no reason to refuse a file. Not being able to write is, below.
            if let Err(e) = cut_log(&self.path, today) {
                log::error!("cannot shorten the log of files from browsers: {e}");
            }
            self.cut = Some(today);
        }
        let line = format!("{} {line}\n", now.format("%Y-%m-%d %H:%M:%S %z"));
        // In one piece, so that lines do not end up inside each other.
        private(std::fs::OpenOptions::new().create(true).append(true))
            .open(&self.path)?
            .write_all(line.as_bytes())
    }
}

/// Only this user may read it.
fn private(open: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(open, 0o600);
    open
}

/// Drops what is older than 90 days, and the oldest lines of a log that is too long.
///
/// 删掉 90 天以前的；整个日志太长时，从最旧的行删起。
fn cut_log(path: &Path, today: NaiveDate) -> Result<()> {
    let mut all = vec![];
    match std::fs::File::open(path) {
        Ok(f) => f.take(8 * MAX_LOG as u64).read_to_end(&mut all)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let too_long = all.len() > MAX_LOG;
    let mut start = 0;
    for line in all.split_inclusive(|b| *b == b'\n') {
        let date = line.get(..10).and_then(|d| std::str::from_utf8(d).ok());
        let date = date.and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
        let old = date.map_or(true, |d| (today - d).num_days() > KEEP_DAYS);
        if !old && !(too_long && all.len() - start > CUT_LOG) {
            break;
        }
        start += line.len();
    }
    if start == 0 {
        return Ok(());
    }
    let new = path.with_extension("log.new");
    let mut open = std::fs::OpenOptions::new();
    private(open.create(true).write(true).truncate(true))
        .open(&new)?
        .write_all(&all[start..])?;
    std::fs::rename(new, path)
}

// ---- both, for the connections ----

pub(super) struct Books {
    budget: Mutex<Budget>,
    log: Mutex<LocalLog>,
    report: Option<mpsc::Sender<Finished>>,
}

/// Of this device. Made on first use.
pub(super) fn books() -> &'static Books {
    static BOOKS: OnceLock<Books> = OnceLock::new();
    BOOKS.get_or_init(|| {
        let mut books = Books::at(&Config::path(""));
        if !cfg!(test) {
            books.report = start_reports();
        }
        books
    })
}

impl Books {
    fn at(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).ok();
        Self {
            budget: Mutex::new(Budget::load(dir.join("qrd_web_files.json"))),
            log: Mutex::new(LocalLog {
                path: dir.join("qrd_web_files.log"),
                cut: None,
            }),
            report: None,
        }
    }

    /// Counts a file and writes the first line about it, or says why it may not come. Without that
    /// line there is no file.
    ///
    /// 给一个文件记账并写下第一行日志，或说明为什么不能传。写不进日志就不传。
    pub fn begin(
        &'static self,
        who: &Who,
        way: Way,
        name: &str,
        size: u64,
    ) -> std::result::Result<Entry, &'static str> {
        let now = Local::now();
        self.budget.lock().unwrap().begin(size, now)?;
        let mut entry = Entry {
            books: self,
            who: who.clone(),
            way,
            name: name.to_owned(),
            size,
            moved: 0,
            result: None,
            unheard: false,
        };
        if let Err(e) = entry.write_line(now, "begin") {
            log::error!("cannot write the log of files from browsers, refusing them: {e}");
            entry.unheard = true;
            return Err(error::FAILED);
        }
        Ok(entry)
    }
}

/// A file on its way. Ends with [`Entry::finish`], or as lost when it is just dropped.
///
/// 正在传的一个文件。由 [`Entry::finish`] 结束；没有调用就释放，记为连接断开。
pub(super) struct Entry {
    books: &'static Books,
    who: Who,
    way: Way,
    name: String,
    size: u64,
    moved: u64,
    result: Option<String>,
    /// It was refused before it began: no more about it.
    unheard: bool,
}

impl Entry {
    /// These bytes have come over the network, whether the file gets complete or not.
    pub fn moved(&mut self, bytes: u64) {
        self.moved += bytes;
        self.books.budget.lock().unwrap().moved(bytes, Local::now());
    }

    /// `error` empty: complete. `name`: what it is called now.
    pub fn finish(mut self, error: &str, name: &str) {
        if error.is_empty() && !name.is_empty() {
            self.name = name.to_owned();
        }
        self.result = Some(error.to_owned());
    }

    fn write_line(&self, now: DateTime<Local>, what: &str) -> Result<()> {
        let way = match self.way {
            Way::ToHost => "to-host",
            Way::ToBrowser => "to-browser",
        };
        // `{:?}` puts quotes around a name and escapes those within, so that it cannot pass for
        // another column.
        // `{:?}` 给名字加引号并转义其中的引号，名字冒充不了别的列。
        let line = format!(
            "{what} conn={} session={:?} account={:?} from={:?} {way} {:?} {}",
            self.who.conn_id,
            printable(&self.who.peer_id),
            printable(&self.who.account),
            printable(&self.who.ip),
            printable(&self.name),
            self.size
        );
        self.books.log.lock().unwrap().add(now, &line)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        let rest = self.size.saturating_sub(self.moved);
        self.books.budget.lock().unwrap().end(rest);
        if self.unheard {
            return;
        }
        let error = self.result.take().unwrap_or_else(|| error::LOST.to_owned());
        let result = if error.is_empty() { "ok" } else { &error };
        let what = format!("end {} moved={}", printable(result), self.moved);
        if let Err(e) = self.write_line(Local::now(), &what) {
            log::error!("cannot write the log of files from browsers: {e}");
        }
        if let Some(tx) = &self.books.report {
            tx.send(Finished {
                who: self.who.clone(),
                way: self.way,
                name: std::mem::take(&mut self.name),
                size: self.size,
                moved: self.moved,
                error,
            })
            .ok();
        }
    }
}

// ---- the records for the server ----

/// At most one record in this time, as the server counts all requests of a device, heartbeats
/// included.
const REPORT_EVERY: Duration = Duration::from_secs(10);
const RETRY_AFTER: Duration = Duration::from_secs(60);
/// Of `info`, in bytes. The server cuts a field at 4096, and a cut JSON is worth nothing.
const MAX_INFO: usize = 3500;

#[derive(Clone, Debug, PartialEq)]
struct Finished {
    who: Who,
    way: Way,
    name: String,
    size: u64,
    moved: u64,
    error: String,
}

/// What became of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Posted {
    Stored,
    /// Not now: the same record again later.
    Later,
    /// Never, say because this device belongs to no account.
    Refused,
}

/// Takes the next record from the front: files of one connection and one direction, in order, as many
/// as fit. None is left out.
///
/// 从队首取出下一条记录：同一连接、同一方向的文件，按次序，能装多少装多少；不丢掉任何一个。
fn next_record(waiting: &mut VecDeque<Finished>, seq: u64) -> Option<(Way, Who, Value)> {
    let first = waiting.pop_front()?;
    let (who, way) = (first.who.clone(), first.way);
    let mut taken = vec![first];
    let mut info = record_info(&who, &taken, seq);
    let mut i = 0;
    while i < waiting.len() {
        if waiting[i].who != who || waiting[i].way != way {
            i += 1;
            continue;
        }
        taken.push(waiting[i].clone());
        let more = record_info(&who, &taken, seq);
        if more.to_string().len() > MAX_INFO {
            break;
        }
        info = more;
        waiting.remove(i);
    }
    Some((way, who, info))
}

fn record_info(who: &Who, files: &[Finished], seq: u64) -> Value {
    // One that may be there is not kept from the user.
    // 可能已存下的也算，不能瞒着用户。
    let arrived = |f: &&Finished| f.error.is_empty() || f.error == error::UNSURE;
    let good = files.iter().filter(arrived).count();
    let list: Vec<_> = files
        .iter()
        .map(|f| json!([printable(&f.name), f.size, printable(&f.error)]))
        .collect();
    json!({
        "ip": who.ip,
        "name": who.account,
        // Those that arrived: the notification says this number.
        "num": good,
        "files": list,
        "total": files.len(),
        "bytes": files.iter().map(|f| f.moved).sum::<u64>(),
        "seq": seq,
        "via": "browser",
    })
}

/// The whole record. Built once, so that a retry has the same nonce.
///
/// 完整的一条记录。只生成一次，重试时 nonce 不变。
fn record(way: Way, who: &Who, info: &Value) -> Value {
    let (typ, path) = match way {
        // As `FileAuditType::RemoteReceive`.
        Way::ToHost => (1, crate::qrd_web_files::SHOWN_IN),
        // As `FileAuditType::RemoteSend`.
        Way::ToBrowser => (0, crate::qrd_web_files::SHOWN_OUT),
    };
    json!({
        "id": Config::get_id(),
        "uuid": crate::encode64(hbb_common::get_uuid()),
        "peer_id": who.peer_id,
        "conn_id": who.conn_id,
        "type": typ,
        "path": path,
        "is_file": false,
        "info": info.to_string(),
        "nonce": uuid::Uuid::new_v4().to_string(),
    })
}

fn start_reports() -> Option<mpsc::Sender<Finished>> {
    // A thread of its own: what is waiting outlives the connections and their tasks.
    // 单独的线程：等待上报的内容比连接和它们的任务活得久。
    let (tx, rx) = mpsc::channel();
    let run = move || {
        let rt = hbb_common::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        match rt {
            Ok(rt) => report_all(rx, std::thread::sleep, |v| rt.block_on(post(v))),
            Err(e) => log::error!("no records of files from browsers: {e}"),
        }
    };
    std::thread::Builder::new()
        .name("qrd-file-audit".to_owned())
        .spawn(run)
        .map_err(|e| log::error!("no records of files from browsers: {e}"))
        .ok()?;
    Some(tx)
}

/// One record after the other until nobody can send any more. The first goes out at once.
///
/// 逐条上报，直到不会再有新的。第一条立即发出。
fn report_all(
    rx: mpsc::Receiver<Finished>,
    pause: impl Fn(Duration),
    mut post: impl FnMut(Value) -> Posted,
) {
    let mut waiting = VecDeque::new();
    let mut seq = 0;
    loop {
        if waiting.is_empty() {
            let Ok(f) = rx.recv() else { return };
            waiting.push_back(f);
        }
        waiting.extend(rx.try_iter());
        seq += 1;
        let Some((way, who, info)) = next_record(&mut waiting, seq) else {
            continue;
        };
        let record = record(way, &who, &info);
        loop {
            match post(record.clone()) {
                Posted::Stored => break,
                Posted::Later => pause(RETRY_AFTER),
                Posted::Refused => {
                    waiting.extend(rx.try_iter());
                    let more = waiting.len();
                    log::warn!("the server takes no record of files from browsers, {more} more left out; see the local log");
                    waiting.clear();
                    break;
                }
            }
        }
        pause(REPORT_EVERY);
    }
}

async fn post(record: Value) -> Posted {
    let url = crate::get_audit_server(
        Config::get_option("api-server"),
        Config::get_option("custom-rendezvous-server"),
        "file".to_owned(),
    );
    if url.is_empty() {
        return Posted::Refused;
    }
    // A browser's session came through a server of ours, so "no" means here that it is out of reach.
    // 浏览器会话必定经过我们的服务端，所以这里的“否”只说明眼下连不上。
    if !crate::hbbs_http::qrd_api::is_qrd_url(&url, "audit").await {
        return Posted::Later;
    }
    let answer = crate::hbbs_http::qrd_api::post_signed(&url, record.to_string()).await;
    outcome(answer.map(|r| (r.status, r.body)).ok())
}

/// `None`: no answer. Success is an empty body, as in `Connection::post_audit_async`.
fn outcome(answer: Option<(u16, String)>) -> Posted {
    match answer {
        Some((200..=299, body)) if body.trim().is_empty() => Posted::Stored,
        Some((408 | 429, _)) => Posted::Later,
        Some((status @ 400..=499, body)) => {
            log::info!("record refused, status {status}: {}", printable(&body));
            Posted::Refused
        }
        _ => Posted::Later,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use hbb_common::chrono::TimeZone;
    use std::sync::Arc;

    pub struct Dir(pub PathBuf);

    impl Dir {
        pub fn new() -> Self {
            let name = format!("qrd-file-audit-{}", uuid::Uuid::new_v4());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        /// Of a device of its own. Leaked, as those of a real one are never freed.
        pub fn books(&self) -> &'static Books {
            Box::leak(Box::new(Books::at(&self.0)))
        }

        pub fn log(&self) -> String {
            std::fs::read_to_string(self.0.join("qrd_web_files.log")).unwrap_or_default()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn who(n: i32) -> Who {
        Who {
            conn_id: n,
            peer_id: format!("web:s-{n}"),
            account: "alice".to_owned(),
            ip: "203.0.113.5".to_owned(),
        }
    }

    fn at(h: u32, m: u32) -> DateTime<Local> {
        Local.with_ymd_and_hms(2026, 12, 23, h, m, 0).unwrap()
    }

    #[test]
    fn qrd_web_files_200_an_hour_whoever_and_after_a_restart() {
        let dir = Dir::new();
        let path = dir.0.join("count.json");
        let mut b = Budget::load(path.clone());
        for i in 0..200 {
            // Another process each time: it is all on disk.
            if i % 50 == 0 {
                b = Budget::load(path.clone());
            }
            assert_eq!(b.begin(1, at(10, i / 10)), Ok(()));
            b.end(1);
        }
        assert_eq!(b.begin(1, at(10, 30)), Err(error::TOO_MANY));
        let mut b = Budget::load(path.clone());
        assert_eq!(b.begin(1, at(10, 30)), Err(error::TOO_MANY));
        // Setting the clock back does not help at once.
        assert_eq!(b.begin(1, at(9, 45)), Err(error::TOO_MANY));
        // The first ten are an hour old.
        for _ in 0..10 {
            assert_eq!(b.begin(1, at(11, 0)), Ok(()));
        }
        assert_eq!(b.begin(1, at(11, 0)), Err(error::TOO_MANY));
    }

    #[test]
    fn qrd_web_files_10_gb_a_day() {
        const G: u64 = 1 << 30;
        let dir = Dir::new();
        let path = dir.0.join("count.json");
        let mut b = Budget::load(path.clone());
        for _ in 0..9 {
            b.begin(G, at(10, 0)).unwrap();
            b.moved(G, at(10, 0));
            b.end(0);
        }
        // What was only announced does not stay counted, what came does, although it failed.
        b.begin(G, at(10, 0)).unwrap();
        b.moved(G / 2, at(10, 0));
        // Two at the same time cannot both have the rest.
        assert_eq!(b.begin(1, at(10, 0)), Err(error::QUOTA));
        b.end(G / 2);
        assert_eq!(b.begin(G / 2 + 1, at(10, 0)), Err(error::QUOTA));
        let mut b = Budget::load(path.clone());
        assert_eq!(b.begin(G / 2 + 1, at(23, 59)), Err(error::QUOTA));
        assert_eq!(b.begin(u64::MAX, at(23, 59)), Err(error::QUOTA));
        assert_eq!(b.begin(G / 2, at(23, 59)), Ok(()));
        b.end(G / 2);
        let tomorrow = at(0, 0) + hbb_common::chrono::Duration::days(1);
        assert_eq!(b.begin(G, tomorrow), Ok(()));

        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(Budget::load(path).counted, Counted::default());
    }

    #[test]
    fn qrd_web_files_log_two_lines_each() {
        let dir = Dir::new();
        let books = dir.books();
        let mut e = books.begin(&who(1), Way::ToHost, "a.txt", 5).unwrap();
        e.moved(5);
        e.finish("", "a (1).txt");
        // A name that tries to add a line, or a column.
        let bad = "x\n2026-12-23 end ok \"y\"\u{202e}";
        let mut e = books.begin(&who(2), Way::ToHost, bad, 9).unwrap();
        e.moved(3);
        drop(e);
        let log = dir.log();
        let lines: Vec<_> = log.lines().collect();
        assert_eq!(lines.len(), 4, "{log}");
        assert!(lines[0].contains(" begin conn=1 session=\"web:s-1\" account=\"alice\""));
        assert!(lines[0].ends_with("from=\"203.0.113.5\" to-host \"a.txt\" 5"));
        assert!(lines[1].contains(" end ok moved=5 "));
        assert!(lines[1].ends_with("\"a (1).txt\" 5"));
        assert!(lines[3].contains(" end lost moved=3 "));
        assert!(lines[3].ends_with("\"x_2026-12-23 end ok \\\"y\\\"_\" 9"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.0.join("qrd_web_files.log")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn qrd_web_files_no_log_no_file() {
        let dir = Dir::new();
        let books = dir.books();
        std::fs::create_dir(dir.0.join("qrd_web_files.log")).unwrap();
        let r = books.begin(&who(1), Way::ToHost, "a", 5);
        assert_eq!(r.err(), Some(error::FAILED));
        assert_eq!(books.budget.lock().unwrap().expected, 0);
    }

    #[test]
    fn qrd_web_files_log_is_kept_short() {
        let dir = Dir::new();
        let path = dir.0.join("l.log");
        let today = at(1, 1).date_naive();
        let read = || std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, "junk\n2026-09-23 a\n2026-09-24 b\n2026-12-23 c\n").unwrap();
        cut_log(&path, today).unwrap();
        assert_eq!(read(), "2026-09-24 b\n2026-12-23 c\n");

        let line = format!("2026-12-23 {}\n", "x".repeat(1000));
        std::fs::write(&path, line.repeat(MAX_LOG / line.len() + 1)).unwrap();
        cut_log(&path, today).unwrap();
        let left = read();
        assert!(left.len() <= CUT_LOG && left.len() > CUT_LOG - 2 * line.len());
        assert!(left.starts_with("2026-12-23 x") && left.ends_with(&line));
        cut_log(&path.with_extension("none"), today).unwrap();
    }

    fn finished(n: i32, name: &str, error: &str) -> Finished {
        Finished {
            who: who(n),
            way: Way::ToHost,
            name: name.to_owned(),
            size: 1,
            moved: 1,
            error: error.to_owned(),
        }
    }

    fn info(record: &Value) -> Value {
        serde_json::from_str(record["info"].as_str().unwrap()).unwrap()
    }

    /// 200 small files: every name gets there, in order, in few records.
    #[test]
    fn qrd_web_files_audit_has_every_name() {
        let (tx, rx) = mpsc::channel();
        for i in 0..200 {
            tx.send(finished(1, &format!("照片 {i:03}.jpg"), ""))
                .unwrap();
        }
        drop(tx);
        let waited = std::cell::Cell::new(Duration::ZERO);
        let mut records = vec![];
        report_all(
            rx,
            |d| waited.set(waited.get() + d),
            |r| {
                records.push(r);
                Posted::Stored
            },
        );
        let mut names = vec![];
        for (i, r) in records.iter().enumerate() {
            assert!(r["info"].as_str().unwrap().len() <= MAX_INFO);
            let info = info(r);
            assert_eq!(info["seq"], i + 1);
            assert_eq!(
                (&info["via"], &info["name"]),
                (&json!("browser"), &json!("alice"))
            );
            assert_eq!(info["num"], info["files"].as_array().unwrap().len());
            assert_eq!(
                (&r["type"], &r["path"]),
                (&json!(1), &json!("QRDesk-Web/Received"))
            );
            for f in info["files"].as_array().unwrap() {
                names.push(f[0].as_str().unwrap().to_owned());
            }
        }
        let want: Vec<_> = (0..200).map(|i| format!("照片 {i:03}.jpg")).collect();
        assert_eq!(names, want);
        assert!(records.len() < 10);
        // Six a minute at most.
        assert_eq!(waited.get(), REPORT_EVERY * records.len() as u32);
    }

    #[test]
    fn qrd_web_files_audit_by_connection_and_with_failures() {
        let mut q: VecDeque<_> = [
            finished(1, "a", ""),
            finished(2, "b", ""),
            finished(1, "c\nd", "no_space"),
        ]
        .into();
        let (_, w, i) = next_record(&mut q, 1).unwrap();
        assert_eq!(w, who(1));
        assert_eq!(
            (&i["num"], &i["total"], &i["bytes"]),
            (&json!(1), &json!(2), &json!(2))
        );
        assert_eq!(i["files"], json!([["a", 1, ""], ["c_d", 1, "no_space"]]));
        assert_eq!(next_record(&mut q, 2).unwrap().1, who(2));
        assert!(next_record(&mut q, 3).is_none());
        // The longest name there can be still fits.
        let mut q: VecDeque<_> = [finished(1, &"\"".repeat(5000), "")].into();
        assert!(next_record(&mut q, 1).unwrap().2.to_string().len() < MAX_INFO);
    }

    /// The server is out of reach for five minutes: the same record, then the rest.
    #[test]
    fn qrd_web_files_audit_waits_for_the_server() {
        let (tx, rx) = mpsc::channel();
        tx.send(finished(1, "a", "")).unwrap();
        let mut tx = Some(tx);
        let mut seen = vec![];
        let waited = Arc::new(Mutex::new(Duration::ZERO));
        let w = waited.clone();
        report_all(
            rx,
            move |d| *w.lock().unwrap() += d,
            |r| {
                seen.push(r);
                if seen.len() <= 5 {
                    if let Some(tx) = &tx {
                        tx.send(finished(1, &format!("b{}", seen.len()), ""))
                            .unwrap();
                    }
                    return Posted::Later;
                }
                tx = None;
                Posted::Stored
            },
        );
        assert_eq!(seen.len(), 7);
        assert!(seen[..6].iter().all(|r| *r == seen[0]), "same nonce");
        assert_ne!(seen[6]["nonce"], seen[0]["nonce"]);
        assert_eq!(info(&seen[6])["total"], 5);
        assert_eq!(*waited.lock().unwrap(), RETRY_AFTER * 5 + REPORT_EVERY * 2);
    }

    #[test]
    fn qrd_web_files_audit_answers() {
        let is = |status, body: &str| outcome(Some((status, body.to_owned())));
        assert_eq!(is(200, ""), Posted::Stored);
        assert_eq!(is(200, r#"{"error":"db"}"#), Posted::Later);
        for status in [408, 429, 500, 502, 503, 301] {
            assert_eq!(is(status, ""), Posted::Later);
        }
        for status in [400, 401, 403, 404] {
            assert_eq!(is(status, "unbound"), Posted::Refused);
        }
        assert_eq!(outcome(None), Posted::Later);
    }

    /// A file that may have been saved is not kept from the notification, which says `num`.
    #[test]
    fn qrd_web_files_audit_counts_what_may_be_there() {
        let all = [("", 1), (error::UNSURE, 1), (error::CANCELLED, 0)];
        for (error, num) in all {
            let info = record_info(&who(1), &[finished(1, "a", error)], 1);
            assert_eq!(info["num"], num, "{error}");
            assert_eq!(info["files"][0][2], error);
        }
    }
}
