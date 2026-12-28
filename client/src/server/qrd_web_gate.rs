//! What goes through a browser's file connection (doc 71 §6.5 to §6.10): between the page, which may
//! send anything, and the connection manager, which touches the disk.
//!
//! No input or output in here. The connection's loop hands in what it receives and the state of the
//! screen, and carries out the [`Act`]s that come back. One file at a time. The page never gets ahead of
//! what is written by more than `WINDOW`, so a slow disk fills no memory; and the page counts its own
//! ids, while the connection manager only sees ours, so an answer about an old file cannot be taken for
//! one about the next.
//!
//! 浏览器文件连接里经过的内容（文档 71 §6.5–§6.10）：一边是什么都可能发来的网页，一边是读写磁盘的连接管理
//! 进程。
//!
//! 这里不做输入输出。连接的主循环把收到的消息和屏幕状态交进来，再执行返回的 [`Act`]。一次只传一个文件。网页
//! 最多比已写入的部分超前 `WINDOW`，慢磁盘不会撑大内存。网页自己编号，连接管理进程只见到我们的编号，所以
//! 关于旧文件的应答不会被当成下一个文件的。

use super::{
    qrd_file_audit::{Books, Entry, Way, Who},
    qrd_lock_state::LockState,
};
use crate::qrd_web_files::{
    answer, done, error, names, of, MAX_BLOCK, MAX_DOWNLOAD, MAX_UPLOAD, WINDOW,
};
use hbb_common::{
    message_proto::{qrd_web_file::Union, *},
    tokio::time::Instant,
};
use std::time::Duration;

/// Nothing to do for this long: the page opens another connection when it needs one.
const IDLE: Duration = Duration::from_secs(300);
/// An administrator's prompt may stay this long before the file is given up.
const PROMPT: Duration = Duration::from_secs(60);
/// The connection manager says yes or no within this.
const ANSWERS: Duration = Duration::from_secs(10);
/// Writing the last of it to the disk may take longer.
const FINISHES: Duration = Duration::from_secs(120);
/// Requests that are no file content: this many at once, then this many a second. More than the files of an
/// hour, so that many small ones do not end the connection.
///
/// 不含文件内容的请求：一次最多这么多，之后每秒这么多。多于一小时的文件数，所以传很多小文件不会因此断开。
const REQUESTS: f64 = 300.0;
const REQUESTS_PER_SECOND: f64 = 5.0;

#[derive(Debug, PartialEq)]
pub(super) enum Act {
    ToPage(QrdWebFile),
    ToManager(QrdWebFile),
    /// End the connection; the reason is for the log.
    End(&'static str),
}

struct Moving {
    way: Way,
    /// The page's.
    id: u32,
    /// Ours.
    number: u32,
    /// Of a file for the page only known once the connection manager has answered.
    size: u64,
    /// How much has come through here.
    received: u64,
    /// Up to where the sending side may send.
    credit: u64,
    /// What the receiving side allows. More than `credit` while a prompt is up.
    allowed: Option<(u64, u64)>,
    /// When it was offered, and later when the last of it came.
    since: Instant,
    accepted: bool,
    /// From the moment that name and size are known, until the result is.
    entry: Option<Entry>,
}

impl Moving {
    fn new(way: Way, id: u32, number: u32, now: Instant) -> Self {
        Self {
            way,
            id,
            number,
            size: 0,
            received: 0,
            credit: 0,
            allowed: None,
            since: now,
            accepted: false,
            entry: None,
        }
    }

    /// Counts a block, or says that it does not fit. `credit` is never beyond the size that was
    /// announced.
    ///
    /// 记下一块数据；对不上则返回 `false`。`credit` 不会超过声明的大小。
    fn take(&mut self, offset: u64, n: u64, now: Instant) -> bool {
        if let Some(e) = &mut self.entry {
            e.moved(n);
        }
        let good = self.accepted && n > 0 && n <= MAX_BLOCK as u64 && offset == self.received;
        match offset.checked_add(n) {
            Some(end) if good && end <= self.credit => self.received = end,
            _ => return false,
        }
        if self.received == self.size {
            self.since = now;
        }
        true
    }

    fn finish(&mut self, error: &str, saved_as: &str) {
        if let Some(e) = self.entry.take() {
            e.finish(error, saved_as);
        }
    }

    /// All of it went to the connection manager, which may be saving it at this moment.
    fn may_be_saved(&self) -> bool {
        self.way == Way::ToHost && self.received == self.size
    }
}

/// Given up after all of it had gone to the connection manager. Only that knows whether the file is there,
/// so what is written down waits for its answer.
///
/// 内容已全部交给连接管理进程之后才放弃的文件。是否已存下只有它知道，所以记录要等它的答复。
struct Settling {
    file: Moving,
    /// What becomes of it if it was not saved.
    error: &'static str,
    since: Instant,
}

pub(super) struct Gate {
    who: Who,
    books: &'static Books,
    file: Option<Moving>,
    settling: Vec<Settling>,
    /// Whether the page may take files from here.
    fetching: bool,
    number: u32,
    /// The page wants a list, and has not got it yet.
    listing: Option<Instant>,
    screen: LockState,
    prompt: Option<Instant>,
    active: Instant,
    requests: (f64, Instant),
    /// Content without a file: what was on its way when the file ended.
    stray: u64,
}

impl Gate {
    pub fn new(
        who: Who,
        books: &'static Books,
        screen: LockState,
        fetching: bool,
        now: Instant,
    ) -> Self {
        Self {
            who,
            books,
            file: None,
            settling: vec![],
            fetching,
            number: 0,
            listing: None,
            screen,
            prompt: (screen == LockState::SecurePrompt).then_some(now),
            active: now,
            requests: (REQUESTS, now),
            stray: 0,
        }
    }

    pub fn from_page(&mut self, m: QrdWebFile, now: Instant) -> Vec<Act> {
        if let Some(Union::Data(d)) = m.union {
            return self.data(d, now);
        }
        let (left, at) = self.requests;
        let left = left + now.duration_since(at).as_secs_f64() * REQUESTS_PER_SECOND;
        if left < 1.0 {
            return vec![Act::End("too many requests")];
        }
        self.requests = (left.min(REQUESTS) - 1.0, now);
        match m.union {
            Some(Union::Offer(o)) => {
                self.active = now;
                match self.offer(&o, now) {
                    Ok(act) => vec![act],
                    Err(e) => vec![Act::ToPage(answer(o.id, e, 0))],
                }
            }
            Some(Union::Cancel(id)) if self.file.as_ref().map_or(false, |f| f.id == id) => {
                self.give_up(error::CANCELLED, now)
            }
            Some(Union::List(_)) if !self.fetching => vec![no_list(error::OFF)],
            Some(Union::Get(g)) if !self.fetching => {
                vec![Act::ToPage(answer(g.id, error::OFF, 0))]
            }
            Some(Union::List(_)) => {
                self.active = now;
                if let Some(e) = self.closed() {
                    return vec![no_list(e)];
                }
                // One answer is enough for all that ask meanwhile.
                if self.listing.is_some() {
                    return vec![];
                }
                self.listing = Some(now);
                vec![Act::ToManager(of(Union::List(Default::default())))]
            }
            Some(Union::Get(g)) => {
                self.active = now;
                match self.get(&g, now) {
                    Ok(act) => vec![act],
                    Err(e) => vec![Act::ToPage(answer(g.id, e, 0))],
                }
            }
            Some(Union::Credit(c)) => self.credit(&c, now),
            _ => vec![],
        }
    }

    fn get(&mut self, g: &QrdWebFileGet, now: Instant) -> Result<Act, &'static str> {
        if self.file.is_some() {
            return Err(error::BUSY);
        }
        if let Some(e) = self.closed() {
            return Err(e);
        }
        self.number += 1;
        self.stray = 0;
        self.file = Some(Moving::new(Way::ToBrowser, g.id, self.number, now));
        Ok(Act::ToManager(of(Union::Get(QrdWebFileGet {
            id: self.number,
            key: g.key,
            ..Default::default()
        }))))
    }

    /// The page has room for more of the file it gets, or has all of it.
    fn credit(&mut self, c: &QrdWebFileCredit, now: Instant) -> Vec<Act> {
        let Some(f) = self.file.as_mut().filter(|f| f.id == c.id) else {
            return vec![];
        };
        if f.way != Way::ToBrowser || !f.accepted || c.received > f.received {
            return self.give_up(error::BAD_DATA, now);
        }
        if c.received == f.size {
            let (id, number, size) = (f.id, f.number, f.size);
            self.finish("", "");
            let all = QrdWebFileCredit {
                id: number,
                received: size,
                credit: size,
                ..Default::default()
            };
            return vec![
                Act::ToManager(of(Union::Credit(all))),
                Act::ToPage(done(id, "", "")),
            ];
        }
        let credit = c.credit.min(f.size).min(c.received + WINDOW);
        if credit > f.credit.max(f.allowed.map_or(0, |a| a.1)) {
            // Only what gets on counts as something to do.
            self.active = now;
            f.allowed = Some((c.received, credit));
        }
        self.give()
    }

    /// What the connection manager has opened for the page. Only now is there something to count and to
    /// write down, and the last chance to refuse.
    ///
    /// 连接管理进程已打开要给网页的文件。到这时才有名字和大小可以记账、写日志，也是最后一次拒绝的机会。
    fn opened(&mut self, a: QrdWebFileAnswer) -> Vec<Act> {
        let Some(f) = &mut self.file else {
            return vec![];
        };
        let begun = if !self.fetching {
            Err(error::OFF)
        } else if a.size > MAX_DOWNLOAD {
            Err(error::TOO_BIG)
        } else if names::offered(&a.name).as_ref() != Some(&a.name) {
            Err(error::BAD_NAME)
        } else {
            self.books.begin(&self.who, f.way, &a.name, a.size)
        };
        let (id, number) = (f.id, f.number);
        match begun {
            Ok(entry) => {
                f.entry = Some(entry);
                f.accepted = true;
                f.size = a.size;
                if f.size == 0 {
                    f.finish("", "");
                }
                let (name, size) = (a.name, a.size);
                vec![Act::ToPage(of(Union::Answer(QrdWebFileAnswer {
                    id,
                    name,
                    size,
                    ..Default::default()
                })))]
            }
            Err(e) => {
                self.finish(e, "");
                vec![
                    Act::ToManager(of(Union::Cancel(number))),
                    Act::ToPage(answer(id, e, 0)),
                ]
            }
        }
    }

    /// Why nothing new may begin while the screen looks like this.
    fn closed(&self) -> Option<&'static str> {
        match self.screen {
            LockState::Unlocked => None,
            LockState::SecurePrompt => Some(error::PAUSED),
            LockState::Locked | LockState::LoginScreen | LockState::Unknown => Some(error::LOCKED),
        }
    }

    fn offer(&mut self, o: &QrdWebFileOffer, now: Instant) -> Result<Act, &'static str> {
        if self.file.is_some() {
            return Err(error::BUSY);
        }
        if let Some(e) = self.closed() {
            return Err(e);
        }
        // The connection manager checks both again; here it saves the count and the log.
        // 连接管理进程还会再查；在这里先查，免得白白记账、写日志。
        names::clean(&o.name).ok_or(error::BAD_NAME)?;
        if o.size > MAX_UPLOAD {
            return Err(error::TOO_BIG);
        }
        let entry = self.books.begin(&self.who, Way::ToHost, &o.name, o.size)?;
        self.number += 1;
        self.stray = 0;
        let mut f = Moving::new(Way::ToHost, o.id, self.number, now);
        f.size = o.size;
        f.entry = Some(entry);
        self.file = Some(f);
        let mut o = o.clone();
        o.id = self.number;
        Ok(Act::ToManager(of(Union::Offer(o))))
    }

    fn data(&mut self, mut d: QrdWebFileData, now: Instant) -> Vec<Act> {
        let n = d.data.len() as u64;
        let Some(f) = self.file.as_mut().filter(|f| f.id == d.id) else {
            self.stray = self.stray.saturating_add(n + 64);
            if self.stray > 2 * WINDOW {
                return vec![Act::End("content without a file")];
            }
            return vec![];
        };
        self.active = now;
        if f.way != Way::ToHost || !f.take(d.offset, n, now) {
            return self.give_up(error::BAD_DATA, now);
        }
        d.id = f.number;
        vec![Act::ToManager(of(Union::Data(d)))]
    }

    pub fn from_manager(&mut self, m: QrdWebFile, now: Instant) -> Vec<Act> {
        let id = match &m.union {
            Some(Union::Answer(a)) => a.id,
            Some(Union::Credit(c)) => c.id,
            Some(Union::Done(d)) => d.id,
            Some(Union::Data(d)) => d.id,
            Some(Union::List(_)) => {
                return match self.listing.take() {
                    Some(_) => vec![Act::ToPage(m)],
                    None => vec![],
                }
            }
            _ => return vec![],
        };
        if let Some(at) = self.settling.iter().position(|s| s.file.number == id) {
            return self.settle(at, &m);
        }
        // Not of a file that was given up.
        let Some(f) = self.file.as_mut().filter(|f| f.number == id) else {
            return vec![];
        };
        self.active = now;
        let to_host = f.way == Way::ToHost;
        match m.union {
            Some(Union::Data(mut d)) if !to_host => {
                if !f.take(d.offset, d.data.len() as u64, now) {
                    return self.give_up(error::FAILED, now);
                }
                // Written down now: that the page has all of it does not depend on whether it says so.
                // 此时就记为成功：网页已拿到全部内容，不取决于它是否确认。
                if f.received == f.size {
                    f.finish("", "");
                }
                d.id = f.id;
                vec![Act::ToPage(of(Union::Data(d)))]
            }
            Some(Union::Answer(a)) if a.error.is_empty() && !to_host => self.opened(a),
            Some(Union::Answer(a)) if a.error.is_empty() => {
                f.accepted = true;
                f.credit = f.size.min(WINDOW).min(a.credit);
                if self.prompt.is_some() {
                    f.allowed = Some((0, f.credit));
                    f.credit = 0;
                }
                vec![Act::ToPage(answer(f.id, "", f.credit))]
            }
            Some(Union::Answer(a)) => {
                let id = f.id;
                self.finish(&a.error, "");
                vec![Act::ToPage(answer(id, &a.error, 0))]
            }
            Some(Union::Credit(c)) if to_host => {
                if c.received <= f.received {
                    let credit = c.credit.min(f.size).min(c.received + WINDOW);
                    f.allowed = Some((c.received, credit));
                }
                self.give()
            }
            Some(Union::Done(d)) => {
                let (id, whole) = (f.id, f.received == f.size);
                let error = match d.error.as_str() {
                    // It is the page that says when it has all of a file.
                    "" if !whole || !to_host => error::FAILED,
                    e => e,
                };
                self.finish(error, &d.saved_as);
                vec![Act::ToPage(done(id, error, &d.saved_as))]
            }
            _ => vec![],
        }
    }

    /// Lets the sending side have the credit there is, but not during a prompt.
    fn give(&mut self) -> Vec<Act> {
        let Some(f) = &mut self.file else {
            return vec![];
        };
        if self.prompt.is_some() || !f.accepted {
            return vec![];
        }
        match f.allowed.take() {
            Some((received, credit)) if credit > f.credit => {
                f.credit = credit;
                let credit = |id| {
                    of(Union::Credit(QrdWebFileCredit {
                        id,
                        received,
                        credit,
                        ..Default::default()
                    }))
                };
                vec![match f.way {
                    Way::ToHost => Act::ToPage(credit(f.id)),
                    Way::ToBrowser => Act::ToManager(credit(f.number)),
                }]
            }
            _ => vec![],
        }
    }

    /// Called about every second, and at once when the screen changes.
    ///
    /// 大约每秒调用一次；屏幕状态变化时立即调用。
    pub fn look(&mut self, screen: LockState, now: Instant) -> Vec<Act> {
        let mut acts = vec![];
        // The disk hangs, or the connection manager is gone.
        while let Some(at) = self
            .settling
            .iter()
            .position(|s| now.duration_since(s.since) > ANSWERS)
        {
            let mut s = self.settling.swap_remove(at);
            s.file.finish(error::UNSURE, "");
            acts.push(Act::ToPage(done(s.file.id, s.error, "")));
        }
        acts.extend(self.look_at_file(screen, now));
        acts
    }

    fn look_at_file(&mut self, screen: LockState, now: Instant) -> Vec<Act> {
        self.screen = screen;
        match screen {
            LockState::Unlocked => {
                self.prompt = None;
                let given = self.give();
                if !given.is_empty() {
                    return given;
                }
            }
            // In normal use as well, and only the user or an administrator can answer it. So it pauses
            // rather than starting all over: no more credit, but what is on its way is still taken.
            // 正常使用也会出现，而且只有本机用户或管理员能应答，所以是暂停而不是重来：不再给额度，已经
            // 在路上的照收。
            LockState::SecurePrompt => {
                let since = *self.prompt.get_or_insert(now);
                if now.duration_since(since) > PROMPT {
                    return self.give_up(error::PAUSED, now);
                }
            }
            LockState::Locked | LockState::LoginScreen | LockState::Unknown => {
                self.prompt = None;
                let mut all = self.give_up(error::LOCKED, now);
                if self.listing.take().is_some() {
                    all.push(no_list(error::LOCKED));
                }
                return all;
            }
        }
        if self
            .listing
            .map_or(false, |t| now.duration_since(t) > ANSWERS)
        {
            self.listing = None;
            return vec![no_list(error::NO_USER)];
        }
        if let Some(f) = &self.file {
            let waited = now.duration_since(f.since);
            if !f.accepted && waited > ANSWERS {
                return self.give_up(error::NO_USER, now);
            }
            if f.accepted && f.received == f.size && waited > FINISHES {
                return self.give_up(error::FAILED, now);
            }
        }
        if now.duration_since(self.active) > IDLE {
            let mut all = self.give_up(error::CANCELLED, now);
            all.push(Act::End("nothing to do for a while"));
            return all;
        }
        vec![]
    }

    /// The file goes no further. The connection manager comes first: what is on the disk goes away
    /// before anything waits for the network.
    ///
    /// 放弃当前文件。先通知连接管理进程：磁盘上的残件要先删，不等网络。
    pub fn give_up(&mut self, error: &'static str, now: Instant) -> Vec<Act> {
        let Some(mut file) = self.file.take() else {
            return vec![];
        };
        self.stray = 0;
        let cancel = Act::ToManager(of(Union::Cancel(file.number)));
        if file.may_be_saved() {
            self.settling.push(Settling {
                file,
                error,
                since: now,
            });
            return vec![cancel];
        }
        file.finish(error, "");
        vec![cancel, Act::ToPage(done(file.id, error, ""))]
    }

    /// The connection ends, and nobody will hear what the connection manager still says. A file that it may
    /// have saved is written down as such, not as a failure.
    ///
    /// 连接结束，之后听不到连接管理进程的答复。它可能已经存下的文件照实记为“不明”，不记成失败。
    pub fn stop(&mut self, now: Instant) -> Vec<Act> {
        let acts = self.give_up(error::LOST, now);
        for mut s in self.settling.drain(..) {
            s.file.finish(error::UNSURE, "");
        }
        acts
    }

    fn settle(&mut self, at: usize, m: &QrdWebFile) -> Vec<Act> {
        let (saved, name) = match &m.union {
            Some(Union::Done(d)) => (d.error.is_empty(), &d.saved_as[..]),
            Some(Union::Answer(a)) if !a.error.is_empty() => (false, ""),
            _ => return vec![],
        };
        let mut s = self.settling.swap_remove(at);
        let error = if saved { "" } else { s.error };
        s.file.finish(error, name);
        vec![Act::ToPage(done(s.file.id, error, name))]
    }

    fn finish(&mut self, error: &str, saved_as: &str) {
        if let Some(mut f) = self.file.take() {
            f.finish(error, saved_as);
        }
        self.stray = 0;
    }
}

fn no_list(error: &str) -> Act {
    Act::ToPage(of(Union::List(QrdWebFileList {
        error: error.to_owned(),
        ..Default::default()
    })))
}

#[cfg(test)]
mod tests {
    use super::super::qrd_file_audit::tests::Dir;
    use super::*;

    struct Test {
        gate: Gate,
        now: Instant,
        dir: Dir,
    }

    fn test() -> Test {
        let (dir, now) = (Dir::new(), Instant::now());
        let gate = Gate::new(Who::default(), dir.books(), LockState::Unlocked, true, now);
        Test { gate, now, dir }
    }

    fn offer(id: u32, name: &str, size: u64) -> QrdWebFile {
        of(Union::Offer(QrdWebFileOffer {
            id,
            name: name.to_owned(),
            size,
            ..Default::default()
        }))
    }

    fn data(id: u32, offset: u64, n: usize) -> QrdWebFile {
        of(Union::Data(QrdWebFileData {
            id,
            offset,
            data: vec![7; n].into(),
            ..Default::default()
        }))
    }

    fn credit(id: u32, received: u64, credit: u64) -> QrdWebFile {
        of(Union::Credit(QrdWebFileCredit {
            id,
            received,
            credit,
            ..Default::default()
        }))
    }

    impl Test {
        fn page(&mut self, m: QrdWebFile) -> Vec<Act> {
            self.gate.from_page(m, self.now)
        }

        fn manager(&mut self, m: QrdWebFile) -> Vec<Act> {
            self.gate.from_manager(m, self.now)
        }

        /// The screen looks like this `secs` later.
        fn look(&mut self, screen: LockState, secs: u64) -> Vec<Act> {
            self.now += Duration::from_secs(secs);
            self.gate.look(screen, self.now)
        }

        /// Offers a file, which is refused with this error.
        fn refused(&mut self, name: &str, size: u64) -> String {
            match self.page(offer(9, name, size)).pop() {
                Some(Act::ToPage(m)) => {
                    assert_eq!(m.answer().id, 9);
                    m.answer().error.clone()
                }
                a => panic!("{a:?}"),
            }
        }

        /// A file with the page's id 5 that was accepted. Returns our number.
        fn begin(&mut self, size: u64) -> u32 {
            let number = match self.page(offer(5, "a", size)).pop() {
                Some(Act::ToManager(m)) => m.offer().id,
                a => panic!("{a:?}"),
            };
            let got = self.manager(answer(number, "", size.min(WINDOW)));
            assert_eq!(got.len(), 1);
            number
        }
    }

    fn given_up(number: u32, error: &str) -> Vec<Act> {
        vec![
            Act::ToManager(of(Union::Cancel(number))),
            Act::ToPage(done(5, error, "")),
        ]
    }

    #[test]
    fn qrd_web_files_gate_one_file() {
        let mut t = test();
        let n = t.begin(100_000);
        let mut first = data(5, 0, MAX_BLOCK);
        let got = t.page(first.clone());
        first.mut_data().id = n;
        assert_eq!(got, [Act::ToManager(first)]);
        t.page(data(5, MAX_BLOCK as u64, 100_000 - MAX_BLOCK));
        let got = t.manager(done(n, "", "a (1)"));
        assert_eq!(got, [Act::ToPage(done(5, "", "a (1)"))]);
        assert!(t.dir.log().contains(" end ok moved=100000 "));
        // The next one may have the same id. What the manager still says about the old one is not
        // about it.
        let next = t.begin(10);
        assert_ne!(next, n);
        assert!(t.manager(done(n, "", "old")).is_empty());
        assert!(t.gate.file.is_some());
    }

    #[test]
    fn qrd_web_files_gate_offers() {
        let mut t = test();
        assert_eq!(t.refused("a/b", 1), error::BAD_NAME);
        assert_eq!(t.refused("a", MAX_UPLOAD + 1), error::TOO_BIG);
        assert_eq!(t.refused("a", 1 << 63), error::TOO_BIG);
        assert_eq!(t.dir.log(), "", "nothing was begun");
        t.begin(10);
        assert_eq!(t.refused("a", 1), error::BUSY);
        t.page(of(Union::Cancel(5)));
        for (screen, why) in [
            (LockState::Locked, error::LOCKED),
            (LockState::LoginScreen, error::LOCKED),
            (LockState::Unknown, error::LOCKED),
            (LockState::SecurePrompt, error::PAUSED),
        ] {
            t.look(screen, 1);
            assert_eq!(t.refused("a", 1), why, "{screen:?}");
            assert_eq!(t.page(list()), [no_list(why)]);
            assert_eq!(t.page(get(9)), [Act::ToPage(answer(9, why, 0))]);
        }
        // Those of the session with the screen, and our own.
        for u in [
            Union::Ask(true),
            Union::OpenFolder(Default::default()),
            Union::Allowed(true),
            Union::Grant(Default::default()),
            Union::Done(Default::default()),
            Union::Credit(Default::default()),
        ] {
            assert!(t.page(of(u)).is_empty());
        }
    }

    #[test]
    fn qrd_web_files_gate_an_offer_the_manager_refuses() {
        let mut t = test();
        t.page(offer(5, "a", 10));
        let got = t.manager(answer(1, error::NO_SPACE, 0));
        assert_eq!(got, [Act::ToPage(answer(5, error::NO_SPACE, 0))]);
        assert!(t.dir.log().contains(" end no_space moved=0 "));
        t.begin(10);
    }

    #[test]
    fn qrd_web_files_gate_data_that_does_not_fit() {
        for (why, size, all) in [
            ("a gap", 10, vec![(0, 3), (4, 1)]),
            ("again", 10, vec![(0, 3), (0, 3)]),
            ("more than said", 10, vec![(0, 11)]),
            ("nothing", 10, vec![(0, 0)]),
            ("too much at once", 1 << 20, vec![(0, MAX_BLOCK + 1)]),
            ("overflow", 10, vec![(u64::MAX, 2)]),
        ] {
            let mut t = test();
            let n = t.begin(size);
            let mut got = vec![];
            for (offset, len) in all {
                got = t.page(data(5, offset, len));
            }
            assert_eq!(got, given_up(n, error::BAD_DATA), "{why}");
            assert!(t.dir.log().contains(" end bad_data "));
        }
        // Before the answer.
        let mut t = test();
        t.page(offer(5, "a", 10));
        assert_eq!(t.page(data(5, 0, 1)), given_up(1, error::BAD_DATA));
    }

    /// The page cannot get further ahead of the disk than this.
    #[test]
    fn qrd_web_files_gate_credit() {
        let mut t = test();
        let n = t.begin(10 * WINDOW);
        let mut sent = 0;
        while sent + MAX_BLOCK as u64 <= WINDOW {
            assert_eq!(t.page(data(5, sent, MAX_BLOCK)).len(), 1);
            sent += MAX_BLOCK as u64;
        }
        // The manager can neither give more than the window nor claim more than there was.
        let got = t.manager(credit(n, 100, u64::MAX));
        assert_eq!(got, [Act::ToPage(credit(5, 100, 100 + WINDOW))]);
        assert!(t.manager(credit(n, sent + 1, 9 * WINDOW)).is_empty());
        assert!(t.manager(credit(n, 50, WINDOW)).is_empty(), "never back");
        let over = t.page(data(5, sent, (WINDOW + 101 - sent) as usize));
        assert_eq!(over, given_up(n, error::BAD_DATA));
    }

    #[test]
    fn qrd_web_files_gate_locking_ends_the_file() {
        for screen in [
            LockState::Locked,
            LockState::LoginScreen,
            LockState::Unknown,
        ] {
            let mut t = test();
            let n = t.begin(WINDOW);
            t.page(data(5, 0, 10));
            assert_eq!(t.look(screen, 1), given_up(n, error::LOCKED));
            assert!(t.look(screen, 1).is_empty());
            // The connection stays, for later.
            assert!(t.look(LockState::Unlocked, 1).is_empty());
            t.begin(10);
        }
    }

    #[test]
    fn qrd_web_files_gate_a_prompt_pauses() {
        let mut t = test();
        let n = t.begin(10 * WINDOW);
        assert!(t.look(LockState::SecurePrompt, 1).is_empty());
        // What was allowed is still taken; more is not allowed.
        assert_eq!(t.page(data(5, 0, MAX_BLOCK)).len(), 1);
        let written = MAX_BLOCK as u64;
        assert!(t.manager(credit(n, written, written + WINDOW)).is_empty());
        assert!(t.look(LockState::SecurePrompt, 59).is_empty());
        let got = t.look(LockState::Unlocked, 1);
        assert_eq!(got, [Act::ToPage(credit(5, written, written + WINDOW))]);
        // The next prompt has its own minute.
        assert!(t.look(LockState::SecurePrompt, 1).is_empty());
        assert!(t.look(LockState::SecurePrompt, 60).is_empty());
        assert_eq!(
            t.look(LockState::SecurePrompt, 1),
            given_up(n, error::PAUSED)
        );

        // It came up between the offer and the answer.
        t.look(LockState::Unlocked, 1);
        t.page(offer(5, "a", 10));
        t.look(LockState::SecurePrompt, 1);
        let got = t.manager(answer(2, "", 10));
        assert_eq!(got, [Act::ToPage(answer(5, "", 0))]);
        let got = t.look(LockState::Unlocked, 1);
        assert_eq!(got, [Act::ToPage(credit(5, 0, 10))]);
    }

    #[test]
    fn qrd_web_files_gate_no_answer_from_the_manager() {
        let mut t = test();
        t.page(offer(5, "a", 10));
        assert!(t.look(LockState::Unlocked, 10).is_empty());
        assert_eq!(t.look(LockState::Unlocked, 1), given_up(1, error::NO_USER));
        // A late yes comes to nothing.
        assert!(t.manager(answer(1, "", 10)).is_empty());

        let n = t.begin(10);
        t.page(data(5, 0, 10));
        assert!(t.look(LockState::Unlocked, 120).is_empty());
        let cancel = Act::ToManager(of(Union::Cancel(n)));
        assert_eq!(t.look(LockState::Unlocked, 1), [cancel]);
        assert!(t.look(LockState::Unlocked, 10).is_empty());
        let end = Act::ToPage(done(5, error::FAILED, ""));
        assert_eq!(t.look(LockState::Unlocked, 1), [end]);
        assert!(t.dir.log().contains(" end unsure moved=10 "));
        // Nor is it done before all of it was sent.
        let n = t.begin(10);
        let got = t.manager(done(n, "", "a"));
        assert_eq!(got, [Act::ToPage(done(5, error::FAILED, "a"))]);
    }

    #[test]
    fn qrd_web_files_gate_idle() {
        let mut t = test();
        assert!(t.look(LockState::Unlocked, 300).is_empty());
        let end = Act::End("nothing to do for a while");
        assert_eq!(t.look(LockState::Unlocked, 1), [end]);
        // Nor may a file hang there for ever.
        let mut t = test();
        t.begin(10);
        t.look(LockState::Unlocked, 200);
        t.page(data(5, 0, 1));
        assert!(t.look(LockState::Unlocked, 300).is_empty());
        let got = t.look(LockState::Unlocked, 1);
        assert_eq!(got.len(), 3);
        assert!(matches!(got[2], Act::End(_)));
    }

    #[test]
    fn qrd_web_files_gate_what_nobody_asked_for() {
        // What was on its way when a file ended is let go; much more is no accident.
        let mut t = test();
        t.begin(10 * WINDOW);
        t.page(of(Union::Cancel(5)));
        for i in 0..WINDOW / MAX_BLOCK as u64 + 1 {
            assert!(t.page(data(5, i, MAX_BLOCK)).is_empty());
        }
        let more = (0..40).flat_map(|_| t.gate.from_page(data(5, 0, MAX_BLOCK), t.now));
        assert!(more.into_iter().any(|a| matches!(a, Act::End(_))));

        let mut t = test();
        let ended = |t: &mut Test| {
            let got = t.page(of(Union::List(Default::default())));
            matches!(got[..], [Act::End(_)])
        };
        // Only the first one goes on, as long as there is no answer.
        for _ in 0..REQUESTS as u32 {
            assert!(!ended(&mut t));
        }
        assert!(ended(&mut t));
        t.now += Duration::from_secs(1);
        assert!(!ended(&mut t));
    }

    /// All of it was with the manager when it was given up. What the manager says is what is written down.
    #[test]
    fn qrd_web_files_gate_given_up_too_late() {
        for (saved, screen) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut t = test();
            let n = t.begin(10);
            t.page(data(5, 0, 10));
            let cancel = Act::ToManager(of(Union::Cancel(n)));
            let (got, why) = match screen {
                true => (t.look(LockState::Locked, 1), error::LOCKED),
                false => (t.page(of(Union::Cancel(5))), error::CANCELLED),
            };
            assert_eq!(got, [cancel]);
            assert!(!t.dir.log().contains(" end "), "not known yet");
            t.look(LockState::Unlocked, 1);
            // The next one need not wait for it.
            let next = t.begin(10);
            let (error, name) = if saved { ("", "a (1)") } else { (why, "") };
            let answer = match saved {
                true => done(n, "", name),
                false => done(n, error::CANCELLED, ""),
            };
            assert_eq!(t.manager(answer), [Act::ToPage(done(5, error, name))]);
            let word = if saved { "ok" } else { why };
            let line = format!(" end {word} moved=10 ");
            assert!(t.dir.log().contains(&line), "{}", t.dir.log());
            assert_eq!(t.gate.file.as_ref().unwrap().number, next);
        }
        // Before the answer about an empty file, too.
        let mut t = test();
        t.page(offer(5, "a", 0));
        assert_eq!(t.page(of(Union::Cancel(5))).len(), 1);
        assert!(t.manager(answer(1, "", 0)).is_empty());
        t.manager(done(1, "", "a"));
        assert!(t.dir.log().contains(" end ok "));
        // The connection ends, and nobody hears the answer.
        let mut t = test();
        t.begin(10);
        t.page(data(5, 0, 10));
        assert_eq!(t.gate.stop(t.now).len(), 1);
        assert!(t.dir.log().contains(" end unsure moved=10 "));
        let mut t = test();
        t.begin(10);
        t.page(data(5, 0, 9));
        t.gate.stop(t.now);
        assert!(t.dir.log().contains(" end lost moved=9 "));
    }

    /// The page has it, whatever it says or does not say.
    #[test]
    fn qrd_web_files_gate_fetched_and_then_cancelled() {
        let mut t = test();
        let n = t.fetch(10);
        t.page(credit(5, 0, 10));
        t.manager(data(n, 0, 10));
        assert!(t.dir.log().contains(" end ok moved=10 "));
        t.page(of(Union::Cancel(5)));
        t.fetch(0);
        t.gate.stop(t.now);
        let log = t.dir.log();
        assert_eq!(log.matches(" end ok ").count(), 2, "{log}");
        assert_eq!(log.matches(" end ").count(), 2, "{log}");
    }

    /// As in this version, see [`crate::qrd_web_files::FETCHING`].
    #[test]
    fn qrd_web_files_gate_nothing_is_fetched_while_that_is_off() {
        let mut t = test();
        t.gate.fetching = false;
        for screen in [LockState::Unlocked, LockState::Locked] {
            t.look(screen, 1);
            assert_eq!(t.page(list()), [no_list(error::OFF)]);
            let off = Act::ToPage(answer(5, error::OFF, 0));
            assert_eq!(t.page(get(5)), [off]);
        }
        t.look(LockState::Unlocked, 1);
        t.begin(10);
        assert_eq!(t.dir.log().lines().count(), 1);
    }

    fn list() -> QrdWebFile {
        of(Union::List(Default::default()))
    }

    fn get(id: u32) -> QrdWebFile {
        of(Union::Get(QrdWebFileGet {
            id,
            key: 77,
            ..Default::default()
        }))
    }

    fn opened(id: u32, name: &str, size: u64) -> QrdWebFile {
        of(Union::Answer(QrdWebFileAnswer {
            id,
            name: name.to_owned(),
            size,
            ..Default::default()
        }))
    }

    impl Test {
        /// A file for the page, with its id 5. Returns our number.
        fn fetch(&mut self, size: u64) -> u32 {
            let number = match self.page(get(5)).pop() {
                Some(Act::ToManager(m)) => {
                    assert_eq!(m.get().key, 77);
                    m.get().id
                }
                a => panic!("{a:?}"),
            };
            let got = self.manager(opened(number, "a", size));
            assert_eq!(got, [Act::ToPage(opened(5, "a", size))]);
            number
        }
    }

    #[test]
    fn qrd_web_files_gate_a_list() {
        let mut t = test();
        // Nobody asked.
        assert!(t.manager(list()).is_empty());
        assert_eq!(t.page(list()), [Act::ToManager(list())]);
        assert!(t.page(list()).is_empty());
        assert_eq!(t.manager(list()), [Act::ToPage(list())]);
        assert!(t.manager(list()).is_empty());
        t.page(list());
        assert!(t.look(LockState::Unlocked, 10).is_empty());
        assert_eq!(t.look(LockState::Unlocked, 1), [no_list(error::NO_USER)]);
        t.page(list());
        assert_eq!(t.look(LockState::Locked, 1), [no_list(error::LOCKED)]);
        assert!(t.manager(list()).is_empty(), "too late");
    }

    #[test]
    fn qrd_web_files_gate_a_file_for_the_page() {
        let mut t = test();
        let n = t.fetch(100_000);
        assert_eq!(t.refused("b", 1), error::BUSY);
        assert_eq!(t.page(get(6)), [Act::ToPage(answer(6, error::BUSY, 0))]);
        let got = t.page(credit(5, 0, 100_000));
        assert_eq!(got, [Act::ToManager(credit(n, 0, 100_000))]);
        let block = MAX_BLOCK as u64;
        assert_eq!(
            t.manager(data(n, 0, MAX_BLOCK)),
            [Act::ToPage(data(5, 0, MAX_BLOCK))]
        );
        t.manager(data(n, block, 100_000 - MAX_BLOCK));
        assert!(t.dir.log().contains(" end ok moved=100000 "));
        assert_eq!(
            t.page(credit(5, 100_000, 100_000)),
            [
                Act::ToManager(credit(n, 100_000, 100_000)),
                Act::ToPage(done(5, "", "")),
            ]
        );
        let log = t.dir.log();
        assert!(
            log.contains(" end ok moved=100000 ") && log.contains(" to-browser "),
            "{log}"
        );
        // Nothing in it.
        let n = t.fetch(0);
        let got = t.page(credit(5, 0, 0));
        assert_eq!(got[0], Act::ToManager(credit(n, 0, 0)));
        assert_eq!(got[1], Act::ToPage(done(5, "", "")));
    }

    #[test]
    fn qrd_web_files_gate_files_the_page_cannot_have() {
        let mut t = test();
        t.page(get(5));
        let got = t.manager(answer(1, error::CHANGED, 0));
        assert_eq!(got, [Act::ToPage(answer(5, error::CHANGED, 0))]);
        for (name, size, why) in [
            ("a", MAX_DOWNLOAD + 1, error::TOO_BIG),
            ("../a", 1, error::BAD_NAME),
            ("a\u{202e}b", 1, error::BAD_NAME),
        ] {
            t.page(get(5));
            let n = t.gate.number;
            let refused = [
                Act::ToManager(of(Union::Cancel(n))),
                Act::ToPage(answer(5, why, 0)),
            ];
            assert_eq!(t.manager(opened(n, name, size)), refused);
        }
        assert_eq!(t.dir.log(), "", "nothing was begun");
        // The hour's files are those of both directions.
        for _ in 0..100 {
            t.begin(1);
            t.page(of(Union::Cancel(5)));
            t.fetch(1);
            t.page(of(Union::Cancel(5)));
            t.now += Duration::from_secs(1);
        }
        t.page(get(5));
        let got = t.manager(opened(t.gate.number, "a", 1));
        assert_eq!(got[1], Act::ToPage(answer(5, error::TOO_MANY, 0)));
    }

    #[test]
    fn qrd_web_files_gate_credit_of_the_page() {
        let mut t = test();
        let n = t.fetch(10 * WINDOW);
        // However much the page allows.
        let got = t.page(credit(5, 0, u64::MAX));
        assert_eq!(got, [Act::ToManager(credit(n, 0, WINDOW))]);
        assert!(t.page(credit(5, 0, WINDOW)).is_empty(), "nothing new");
        t.manager(data(n, 0, 1000));
        let got = t.page(credit(5, 1000, 5 * WINDOW));
        assert_eq!(got, [Act::ToManager(credit(n, 1000, 1000 + WINDOW))]);
        // More than there was.
        let got = t.page(credit(5, 1001, 2 * WINDOW));
        assert_eq!(got, given_up(n, error::BAD_DATA));

        // Before the answer, and content in the wrong direction.
        t.page(get(5));
        let n = t.gate.number;
        assert_eq!(t.page(credit(5, 0, 1)), given_up(n, error::BAD_DATA));
        let n = t.fetch(10);
        assert_eq!(t.page(data(5, 0, 1)), given_up(n, error::BAD_DATA));
        let n = t.begin(10);
        assert_eq!(t.page(credit(5, 0, 1)), given_up(n, error::BAD_DATA));
        // The manager keeps to it as well.
        for bad in [(0, 11), (1, 1), (0, 0)] {
            let n = t.fetch(100);
            t.page(credit(5, 0, 10));
            let got = t.manager(data(n, bad.0, bad.1));
            assert_eq!(got, given_up(n, error::FAILED), "{bad:?}");
        }
    }

    #[test]
    fn qrd_web_files_gate_the_screen_and_a_file_for_the_page() {
        let mut t = test();
        let n = t.fetch(10 * WINDOW);
        t.page(credit(5, 0, 1000));
        // A prompt: what was allowed still comes, no more is asked for.
        t.look(LockState::SecurePrompt, 1);
        assert_eq!(t.manager(data(n, 0, 1000)).len(), 1);
        assert!(t.page(credit(5, 1000, 5000)).is_empty());
        let got = t.look(LockState::Unlocked, 1);
        assert_eq!(got, [Act::ToManager(credit(n, 1000, 5000))]);
        assert_eq!(t.look(LockState::Locked, 1), given_up(n, error::LOCKED));
        assert!(t.manager(data(n, 1000, 10)).is_empty());
        assert!(t.dir.log().contains(" end locked moved=1000 "));
        // A page that never says that it has it.
        let mut t = test();
        let n = t.fetch(10);
        t.page(credit(5, 0, 10));
        t.manager(data(n, 0, 10));
        assert!(t.look(LockState::Unlocked, 120).is_empty());
        assert_eq!(t.look(LockState::Unlocked, 1), given_up(n, error::FAILED));
    }

    /// A new connection finds the same count.
    #[test]
    fn qrd_web_files_gate_count_is_the_devices() {
        let mut t = test();
        for i in 0..200 {
            if i % 25 == 0 {
                let who = Who {
                    conn_id: i,
                    account: format!("a{i}"),
                    ..Default::default()
                };
                t.gate = Gate::new(who, t.gate.books, LockState::Unlocked, true, t.now);
            }
            t.begin(1);
            t.page(of(Union::Cancel(5)));
        }
        t.now += Duration::from_secs(60);
        assert_eq!(t.refused("a", 1), error::TOO_MANY);
    }
}
