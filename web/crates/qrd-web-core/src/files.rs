//! Files over a connection of their own (doc 71 §6.5): one at a time, in blocks that follow on from
//! each other, and never further than the receiver has allowed.
//!
//! The page keeps the queue and holds the contents. What is in here decides when the next block may go
//! and whether what arrives fits: a wrong offset, more than was announced or more than was allowed ends
//! the file. Names and error codes of the device are data, cut and, in the case of codes, known ones only.
//!
//! How much is on its way is counted with marks, the protocol's own echo sent behind every block: the
//! device's credit says how far it can take data, not how far it has got near the end of a file.
//!
//! 走单独连接传文件：一次一个，数据块首尾相接，绝不超过接收方给的额度。
//!
//! 队列和内容由网页保管；这里决定何时发下一块、收到的是否合规：偏移不对、超过声明的大小或超过额度，都
//! 结束该文件。对方给的文件名和错误代码只当数据：截断，代码只认已知的。
//!
//! 在途的数据量用回声标记来数（每块后面跟一个协议自带的延迟探测）：对方的额度只说明能收到哪里，接近文件
//! 末尾时不再更新，不能用来判断已收到多少。

use qrd_proto::message::{qrd_web_file::Union, *};

/// Of content in one message.
pub(crate) const BLOCK: u64 = 60 * 1024;
/// The device refuses more; asked here first, so that nothing is counted there for it.
pub const UPLOAD_MAX: u64 = 1 << 30;
/// A phone has to hold it in memory. 手机要整个放在内存里。
pub const FETCH_MAX: u64 = 200 << 20;
/// The socket has this much to send already: wait.
const BUFFERED: u64 = 256 * 1024;
/// The device ends a connection that asks for too much: 60 at once and 5 a second. We stay below.
/// 对方限制请求次数（一次最多 60、每秒 5），超过会断开；这里留有余量。
const REQUESTS: f64 = 50.;
const REQUESTS_PER_MS: f64 = 4. / 1000.;
/// Between two allowances for the device, for the same reason.
const CREDIT_EVERY: u64 = 250;
/// All of it is here, but the device has not said so.
const LAST_WORD: u64 = 3000;
const MAX_LISTED: usize = 200;
const LONGEST_NAME: usize = 255;

/// A file that can be fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Good for this list only.
    pub key: u32,
    pub name: String,
    pub size: u64,
}

/// What the page has to know or do about its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileEvent {
    /// Logged in: a file may be sent or fetched, or the list asked for.
    Ready,
    /// Hand in these bytes of the file with [`crate::Session::file_data`].
    Read { offset: u64, len: u64 },
    /// So much has gone or come.
    Moved(u64),
    /// The device begins to send it.
    Begin { name: String, size: u64 },
    /// Belongs at the end of what has come so far.
    Data(Vec<u8>),
    /// No more of this file. `error` is empty when all is well; `name` is the one it has there.
    Over { error: &'static str, name: String },
    List {
        entries: Vec<Entry>,
        /// There, but not listed.
        skipped: u32,
        error: &'static str,
    },
}

pub(crate) enum Out {
    Send(QrdWebFile),
    /// An echo with this number, please.
    Mark(u64),
    Event(FileEvent),
}

struct Job {
    id: u32,
    /// The first message, until it may go.
    ask: Option<Union>,
    up: bool,
    /// The device has agreed.
    begun: bool,
    name: String,
    size: u64,
    /// Sent or received so far.
    at: u64,
    /// Up to where data may go.
    credit: u64,
    /// Bytes the page was asked for.
    reading: Option<u64>,
    /// When all of it had arrived.
    whole: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Files {
    job: Option<Job>,
    id: u32,
    window: u64,
    /// What the socket held when the page last looked, and all since.
    buffered: u64,
    /// Bytes sent over this connection, and how many of them came back as a mark.
    sent: u64,
    marked: u64,
    /// Requests that may go, and when that was so.
    requests: Option<(f64, u64)>,
    credited: u64,
}

/// The codes the page has words for; anything else is a failure without a reason.
pub(crate) fn code(s: &str) -> &'static str {
    const KNOWN: [&str; 14] = [
        "off",
        "locked",
        "paused",
        "view_only",
        "too_many",
        "no_user",
        "too_big",
        "no_space",
        "quota",
        "bad_name",
        "changed",
        "lost",
        "busy",
        "cancelled",
    ];
    if s.is_empty() {
        return "";
    }
    KNOWN.into_iter().find(|k| *k == s).unwrap_or("failed")
}

/// A name of the device for showing and for the browser's own "save as": without a path, control
/// characters or marks that turn the direction of writing.
///
/// 对方给的文件名，用于显示和浏览器保存：去掉路径、控制字符和改变书写方向的字符。
fn plain_name(s: &str) -> String {
    let last = s.rsplit(['/', '\\']).next().unwrap_or("");
    let s: String = crate::session::cut(last).replace('\n', "");
    s.chars().take(LONGEST_NAME).collect()
}

impl Files {
    /// Every 50 ms or so while there is something to do. `buffered`: what the socket has not sent
    /// yet; `window`: how much may be on its way.
    pub fn on_tick(&mut self, now: u64, buffered: u64, window: u64, out: &mut Vec<Out>) {
        self.buffered = buffered;
        self.window = window;
        self.go_on(now, out);
    }

    fn begin(&mut self, up: bool, name: &str, size: u64, ask: impl FnOnce(u32) -> Union) {
        self.id = self.id.wrapping_add(1).max(1);
        self.job = Some(Job {
            id: self.id,
            ask: Some(ask(self.id)),
            up,
            begun: false,
            name: name.to_owned(),
            size,
            at: 0,
            credit: 0,
            reading: None,
            whole: None,
        });
    }

    /// `false`: another one is still under way.
    pub fn upload(&mut self, now: u64, name: &str, size: u64, out: &mut Vec<Out>) -> bool {
        if self.job.is_some() {
            return false;
        }
        if size > UPLOAD_MAX {
            over(out, "too_big", name);
            return true;
        }
        self.begin(true, name, size, |id| {
            Union::Offer(QrdWebFileOffer {
                id,
                name: name.to_owned(),
                size,
                ..Default::default()
            })
        });
        self.go_on(now, out);
        true
    }

    pub fn fetch(&mut self, now: u64, key: u32, out: &mut Vec<Out>) -> bool {
        if self.job.is_some() {
            return false;
        }
        self.begin(false, "", 0, |id| {
            Union::Get(QrdWebFileGet {
                id,
                key,
                ..Default::default()
            })
        });
        self.go_on(now, out);
        true
    }

    pub fn list(&mut self, now: u64, out: &mut Vec<Out>) {
        self.may_ask(now);
        send(out, Union::List(QrdWebFileList::new()));
    }

    /// The user does not want the file any more. What is there of it, the device deletes.
    pub fn cancel(&mut self, now: u64, out: &mut Vec<Out>) {
        self.give_up(now, "cancelled", out);
    }

    fn give_up(&mut self, now: u64, error: &'static str, out: &mut Vec<Out>) {
        if let Some(j) = self.job.take() {
            if j.ask.is_none() {
                self.may_ask(now);
                send(out, Union::Cancel(j.id));
            }
            over(out, error, &j.name);
        }
    }

    /// Counts one more request, if there may be one.
    fn may_ask(&mut self, now: u64) -> bool {
        let (n, at) = self.requests.unwrap_or((REQUESTS, now));
        let n = (n + now.saturating_sub(at) as f64 * REQUESTS_PER_MS).min(REQUESTS);
        let ok = n >= 1.;
        self.requests = Some((if ok { n - 1. } else { n }, now));
        ok
    }

    /// The bytes that were asked for. Not as many: the file is not the one that was chosen.
    pub fn data(&mut self, now: u64, data: Vec<u8>, out: &mut Vec<Out>) {
        let Some(j) = self.job.as_mut() else { return };
        let Some(len) = j.reading.take() else { return };
        if data.len() as u64 != len {
            return self.give_up(now, "changed", out);
        }
        let block = QrdWebFileData {
            id: j.id,
            offset: j.at,
            data: data.into(),
            ..Default::default()
        };
        j.at += len;
        self.sent += len;
        self.buffered += len;
        send(out, Union::Data(block));
        out.push(Out::Mark(self.sent));
        out.push(Out::Event(FileEvent::Moved(j.at)));
    }

    /// A mark came back.
    pub fn on_mark(&mut self, now: u64, n: u64, out: &mut Vec<Out>) {
        self.marked = self.marked.max(n.min(self.sent));
        self.go_on(now, out);
    }

    pub fn mark(&self) -> u64 {
        self.sent
    }

    /// Whatever may be done next; also after each message.
    fn go_on(&mut self, now: u64, out: &mut Vec<Out>) {
        if self.job.as_ref().is_some_and(|j| j.ask.is_some()) && self.may_ask(now) {
            if let Some(u) = self.job.as_mut().and_then(|j| j.ask.take()) {
                send(out, u);
            }
        }
        let Some(j) = self.job.as_mut().filter(|j| j.begun) else {
            return;
        };
        if j.whole.is_some_and(|t| now >= t + LAST_WORD) {
            let name = std::mem::take(&mut j.name);
            self.job = None;
            return over(out, "", &name);
        }
        if !j.up {
            return self.allow(now, out);
        }
        let len = BLOCK.min(j.credit.min(j.size).saturating_sub(j.at));
        let ahead = self.sent - self.marked;
        // Alone it may always go, or a small window would stop everything.
        let fits = ahead == 0 || ahead + len <= self.window;
        if j.reading.is_none() && len > 0 && fits && self.buffered <= BUFFERED {
            j.reading = Some(len);
            out.push(Out::Event(FileEvent::Read { offset: j.at, len }));
        }
    }

    /// Lets the device send more, not too often.
    fn allow(&mut self, now: u64, out: &mut Vec<Out>) {
        let Some(j) = self.job.as_mut() else { return };
        let credit = j.size.min(j.at + self.window.max(BLOCK));
        if credit > j.credit && (j.credit == 0 || now >= self.credited + CREDIT_EVERY) {
            j.credit = credit;
            self.credited = now;
            send(out, credit_of(j));
        }
    }

    pub fn on_message(&mut self, now: u64, m: QrdWebFile, out: &mut Vec<Out>) {
        let id = match &m.union {
            Some(Union::Answer(a)) => a.id,
            Some(Union::Data(d)) => d.id,
            Some(Union::Credit(c)) => c.id,
            Some(Union::Done(d)) => d.id,
            Some(Union::List(l)) => {
                let entries = l.entries.iter().take(MAX_LISTED).map(|e| Entry {
                    key: e.key,
                    name: plain_name(&e.name),
                    size: e.size,
                });
                return out.push(Out::Event(FileEvent::List {
                    entries: entries.collect(),
                    skipped: l.skipped,
                    error: code(&l.error),
                }));
            }
            _ => return,
        };
        // What was still on its way when its file ended.
        let Some(j) = self.job.as_mut().filter(|j| j.id == id && j.ask.is_none()) else {
            return;
        };
        match m.union {
            Some(Union::Answer(a)) if !j.begun => {
                if !a.error.is_empty() {
                    let name = std::mem::take(&mut j.name);
                    self.job = None;
                    return over(out, code(&a.error), &name);
                }
                j.begun = true;
                if j.up {
                    j.credit = a.credit;
                } else {
                    (j.name, j.size) = (plain_name(&a.name), a.size);
                    if a.size > FETCH_MAX {
                        return self.give_up(now, "too_big", out);
                    }
                    out.push(Out::Event(FileEvent::Begin {
                        name: j.name.clone(),
                        size: j.size,
                    }));
                    self.look_whole(now, out);
                }
            }
            Some(Union::Credit(c)) if j.up => j.credit = j.credit.max(c.credit),
            Some(Union::Data(d)) if !j.up => {
                let n = d.data.len() as u64;
                let end = j.at.saturating_add(n);
                // Also the end of the file: `credit` is never beyond it.
                let good = j.begun && d.offset == j.at && (1..=BLOCK).contains(&n);
                if !good || end > j.credit {
                    return self.give_up(now, "failed", out);
                }
                j.at = end;
                out.push(Out::Event(FileEvent::Data(d.data.to_vec())));
                out.push(Out::Event(FileEvent::Moved(end)));
                self.look_whole(now, out);
            }
            Some(Union::Done(d)) => {
                let error = match code(&d.error) {
                    "" if !j.begun || j.at != j.size => "failed",
                    e => e,
                };
                let name = if j.up && error.is_empty() {
                    plain_name(&d.saved_as)
                } else {
                    std::mem::take(&mut j.name)
                };
                self.job = None;
                over(out, error, &name);
            }
            _ => {}
        }
        self.go_on(now, out);
    }

    /// Tells the device that the last byte is here. Its own last word is waited for a little.
    fn look_whole(&mut self, now: u64, out: &mut Vec<Out>) {
        if let Some(j) = self.job.as_mut().filter(|j| j.at == j.size) {
            j.credit = j.size;
            j.whole = Some(now);
            send(out, credit_of(j));
        }
    }
}

fn credit_of(j: &Job) -> Union {
    Union::Credit(QrdWebFileCredit {
        id: j.id,
        received: j.at,
        credit: j.credit,
        ..Default::default()
    })
}

fn send(out: &mut Vec<Out>, u: Union) {
    out.push(Out::Send(QrdWebFile {
        union: Some(u),
        ..Default::default()
    }));
}

fn over(out: &mut Vec<Out>, error: &'static str, name: &str) {
    out.push(Out::Event(FileEvent::Over {
        error,
        name: name.to_owned(),
    }));
}
