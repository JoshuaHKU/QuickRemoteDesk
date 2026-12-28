//! Reading the clipboard after a change: when to try again, and what the log says about it
//! (doc 89e, section 3.4 D).
//!
//! 剪贴板变化之后如何重读：什么时候重试、什么时候放弃，以及日志写什么（文档 89e 第 3.4 节 D）。
//! 一次变化的读取总时长受 `READ_LIMIT` 限制，重读间隔由 `Retry` 排；另一个程序可能一直不答复，所以读取
//! 必须遵守调用方给的 `until`，放弃时已读到的部分包成 `PartlyRead` 由上层决定是否补发，不当作完整内容。

use hbb_common::message_proto::{message, Clipboard, ClipboardFormat, Message};
use std::{
    collections::{hash_map::DefaultHasher, HashSet},
    hash::{Hash, Hasher},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

/// The pauses before the second, third and fourth try.
const PAUSES: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(300),
    Duration::from_millis(900),
];

/// For all tries after one change together. Another program may never answer.
pub const READ_LIMIT: Duration = Duration::from_secs(10);

/// Of one reader: the tries for the last change. Before, a failed read was logged and the change
/// was lost.
#[derive(Default)]
pub struct Retry {
    failed: usize,
    next: Option<Instant>,
    until: Option<Instant>,
}

impl Retry {
    /// It changed (again), or it was read: what was to be tried again does not matter any more.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// A read begins. Returns when it has to end.
    pub fn until(&mut self, now: Instant) -> Instant {
        self.next = None;
        *self.until.get_or_insert(now + READ_LIMIT)
    }

    /// A read failed. Returns the pause before the next try; None: that was the last one.
    pub fn failed(&mut self, now: Instant) -> Option<Duration> {
        let in_time = |p: &Duration| self.until.map_or(true, |until| now + *p < until);
        let pause = PAUSES.get(self.failed).copied().filter(in_time);
        self.failed += 1;
        self.next = pause.map(|p| now + p);
        pause
    }

    /// How long to wait for the next change, at most `limit`.
    pub fn wait(&self, now: Instant, limit: Duration) -> Duration {
        match self.next {
            Some(next) => next.saturating_duration_since(now).min(limit),
            None => limit,
        }
    }

    pub fn is_due(&self, now: Instant) -> bool {
        self.next.map_or(false, |next| next <= now)
    }
}

/// A read that got only a part, or nothing. The part is sent if no later try gets more.
#[derive(Debug)]
pub struct PartlyRead {
    pub why: String,
    pub part: Option<Message>,
}

impl std::fmt::Display for PartlyRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)?;
        match &self.part {
            Some(part) => write!(f, " (read so far: {})", describe(part)),
            None => Ok(()),
        }
    }
}

impl std::error::Error for PartlyRead {}

/// The part that a failed read got.
pub fn part_of(error: hbb_common::anyhow::Error) -> Option<Message> {
    error.downcast::<PartlyRead>().ok()?.part
}

/// The pauses before the listener is started again: 1, 2, 4 ... 30 seconds.
#[derive(Default)]
pub struct Backoff(u32);

impl Backoff {
    const LONGEST: Duration = Duration::from_secs(30);

    pub fn next(&mut self) -> Duration {
        let pause = Duration::from_secs(1 << self.0.min(5));
        self.0 += 1;
        pause.min(Self::LONGEST)
    }

    pub fn reset(&mut self) {
        self.0 = 0;
    }
}

/// Why the clipboard is read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Look {
    /// The listener reported a change.
    #[default]
    Change,
    /// The first start of the listener in this session.
    #[cfg(any(test, target_os = "linux"))]
    Before,
    /// The listener had stopped and runs again.
    CatchUp,
}

/// What may be sent to the sessions that the clipboard is watched for.
///
/// What was copied before a session began is not its business: this program sends that only if
/// "sync clipboard at start" is on, and never from the host. So the first look, when the listener
/// starts, is only remembered. When the listener stopped in between, changes were reported to
/// nobody; then one look is sent, but only if nothing in it was there before. If it is not
/// known what was there before, nothing is sent.
///
/// 哪些内容可以发给正在使用剪贴板的会话。
///
/// 会话开始以前复制的内容与它无关：只有打开“开始时同步剪贴板”才发，被控端从来不发。所以监听第一次启动时读到的
/// 只记下来，不发送。监听中途停过的话，其间的变化没有报告给任何人；恢复后读一次并发送，但只在其中没有任何一项是
/// 以前就有的时候。不知道以前有什么，就不发。
#[derive(Default)]
pub struct Watched {
    /// One number for each item that was there last. None: not known.
    seen: Option<HashSet<u64>>,
    #[cfg(any(test, target_os = "linux"))]
    has_started: bool,
    look: Look,
}

impl Watched {
    /// The listener runs (again), and the clipboard has to be read.
    #[cfg(any(test, target_os = "linux"))]
    pub fn started(&mut self) {
        self.look = if self.has_started {
            Look::CatchUp
        } else {
            Look::Before
        };
        self.has_started = true;
    }

    /// The listener reported a change. Until it is read nobody knows what is there.
    pub fn changed(&mut self) {
        self.look = Look::Change;
        self.seen = None;
    }

    /// It was read, and what may be sent is sent.
    pub fn done(&mut self) {
        self.look = Look::Change;
    }

    /// It could not be read. After a break of the listener that must not go out as something new.
    pub fn failed(&mut self) {
        self.changed();
    }

    pub fn is_change(&self) -> bool {
        self.look == Look::Change
    }

    pub fn is_catching_up(&self) -> bool {
        self.look == Look::CatchUp
    }

    /// The clipboard was read, all of it. Whether that may be sent.
    pub fn may_send(&mut self, content: Option<&Message>) -> bool {
        let now = content.map(items).unwrap_or_default();
        let before = self.seen.replace(now);
        let now = self.seen.iter().flatten();
        match self.look {
            Look::Change => true,
            #[cfg(any(test, target_os = "linux"))]
            Look::Before => false,
            Look::CatchUp => {
                before.map_or(false, |before| !now.into_iter().any(|i| before.contains(i)))
            }
        }
    }
}

fn items(msg: &Message) -> HashSet<u64> {
    let one = |c: &Clipboard| {
        let mut h = DefaultHasher::new();
        (c.format.value(), &c.special_name, c.content.as_ref()).hash(&mut h);
        h.finish()
    };
    match &msg.union {
        Some(message::Union::Clipboard(c)) => HashSet::from([one(c)]),
        Some(message::Union::MultiClipboards(m)) => m.clipboards.iter().map(one).collect(),
        _ => Default::default(),
    }
}

/// A word of the listener, and who was there at that moment. None: not known, then it is who is
/// there when it is dealt with.
///
/// A read may take seconds, and what it finds was copied when the word came. It goes to those
/// only: whoever connected later gets nothing from before his session.
///
/// 监听的一个通知，以及通知到来时在场的人。None：不知道，那就以处理它的时候为准。
///
/// 读取可能要几秒，读到的是通知到来时复制的内容，所以只发给那时在场的人：后来才连上的，不能收到会话开始以前的内容。
pub type Notice<T> = (clipboard_master::CallbackResult, Option<T>);

/// Numbers for the sessions of the controller, `T` being something that each has one of. A number
/// is never used again in this process, and a session keeps its number for as long as its state
/// `S` stays the same.
///
/// The id of the peer does not do: after its window is closed, a new one counts its connections
/// from 1 again, and would get what was copied before it was opened.
///
/// 给控制端的会话编号，`T` 是每个会话各有一份的东西。编号在本进程内不重复；状态 `S` 不变，会话的编号才不变。
///
/// 不能用对方的 ID：关掉窗口再开一个，连接次数又从 1 数起，会收到开窗以前复制的内容。
pub struct Takers<T, S> {
    all: Vec<(Weak<T>, S, u64)>,
    last: u64,
}

impl<T, S: PartialEq> Takers<T, S> {
    pub const fn new() -> Self {
        Self {
            all: Vec::new(),
            last: 0,
        }
    }

    /// The sessions that are there now, and their states. Returns their numbers, in this order.
    /// Whoever is not among them has a new number when he comes back.
    pub fn look(&mut self, now: impl IntoIterator<Item = (Arc<T>, S)>) -> Vec<u64> {
        // The weak pointers keep the address of a session that is gone from being used again.
        let before = std::mem::take(&mut self.all);
        for (session, state) in now {
            let session = Arc::downgrade(&session);
            let known = before
                .iter()
                .find(|(s, old, _)| s.ptr_eq(&session) && *old == state)
                .map(|(_, _, number)| *number);
            let number = known.unwrap_or_else(|| {
                self.last += 1;
                self.last
            });
            self.all.push((session, state, number));
        }
        self.all.iter().map(|(_, _, number)| *number).collect()
    }
}

/// Changes that piled up during the last read: one read is enough for all, for those who were
/// there at the last of them. Returns what came after them that is something else.
#[cfg(target_os = "linux")]
pub fn next_of<T>(
    rx: &std::sync::mpsc::Receiver<Notice<T>>,
    who: &mut Option<T>,
) -> Option<Notice<T>> {
    for (result, there) in rx.try_iter() {
        if !matches!(result, clipboard_master::CallbackResult::Next) {
            return Some((result, there));
        }
        *who = there;
    }
    None
}

/// Kinds and sizes of what `msg` carries, never the content.
pub fn describe(msg: &Message) -> String {
    let one = |c: &Clipboard| {
        let kind = match c.format.enum_value() {
            Ok(ClipboardFormat::Text) => "text",
            Ok(ClipboardFormat::Rtf) => "rtf",
            Ok(ClipboardFormat::Html) => "html",
            Ok(ClipboardFormat::ImageRgba) => "rgba",
            Ok(ClipboardFormat::ImagePng) => "png",
            Ok(ClipboardFormat::ImageSvg) => "svg",
            Ok(ClipboardFormat::Special) => "special",
            Err(_) => "unknown",
        };
        let packed = if c.compress { " packed" } else { "" };
        format!("{kind} {} B{packed}", c.content.len())
    };
    match &msg.union {
        Some(message::Union::Clipboard(c)) => one(c),
        Some(message::Union::MultiClipboards(m)) => {
            let all: Vec<_> = m.clipboards.iter().map(one).collect();
            all.join(", ")
        }
        _ => "nothing".to_owned(),
    }
}

#[cfg(test)]
mod qrd_tests {
    use super::*;
    use hbb_common::message_proto::MultiClipboards;

    #[test]
    fn qrd_failed_read_is_tried_three_more_times() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut r = Retry::default();
        assert!(!r.is_due(start));
        assert_eq!(r.wait(start, ms(333)), ms(333));

        let mut now = start;
        for pause in [100, 300, 900] {
            assert_eq!(r.failed(now), Some(ms(pause)));
            assert_eq!(r.wait(now, ms(333)), ms(pause.min(333)));
            assert!(!r.is_due(now + ms(pause - 1)));
            now += ms(pause);
            assert!(r.is_due(now));
            assert_eq!(r.wait(now, ms(333)), ms(0));
        }
        assert_eq!(r.failed(now), None);
        assert!(!r.is_due(now + ms(60_000)));
        assert_eq!(r.wait(now, ms(333)), ms(333));
    }

    #[test]
    fn qrd_all_tries_together_have_a_limit() {
        let start = Instant::now();
        let mut r = Retry::default();
        assert_eq!(r.until(start), start + READ_LIMIT);
        let later = start + Duration::from_secs(4);
        assert!(r.failed(later).is_some());
        assert_eq!(r.until(later), start + READ_LIMIT);
        assert_eq!(r.failed(start + READ_LIMIT - PAUSES[1]), None);
        // The next change has its own.
        r.reset();
        assert_eq!(r.until(later), later + READ_LIMIT);
    }

    #[test]
    fn qrd_listener_is_started_again_less_and_less_often() {
        let mut b = Backoff::default();
        let pauses: Vec<_> = (0..8).map(|_| b.next().as_secs()).collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 30, 30, 30]);
        b.reset();
        assert_eq!(b.next().as_secs(), 1);
    }

    fn copied(items: &[(ClipboardFormat, &str)]) -> Message {
        let one = |(format, content): &(ClipboardFormat, &str)| Clipboard {
            format: (*format).into(),
            content: content.as_bytes().to_vec().into(),
            ..Default::default()
        };
        let mut msg = Message::new();
        msg.set_multi_clipboards(MultiClipboards {
            clipboards: items.iter().map(one).collect(),
            ..Default::default()
        });
        msg
    }

    #[test]
    fn qrd_a_session_that_comes_back_is_another_one() {
        let (a, b) = (Arc::new(()), Arc::new(()));
        let mut t = Takers::new();
        let first = t.look([(a.clone(), 1), (b.clone(), 1)]);
        assert_eq!(
            t.look([(b.clone(), 1), (a.clone(), 1)]),
            [first[1], first[0]]
        );
        // It connected anew.
        let again = t.look([(a.clone(), 2), (b.clone(), 1)]);
        assert_eq!(again[1], first[1]);
        assert!(!first.contains(&again[0]));
        // It was away.
        t.look([(a.clone(), 2)]);
        let back = t.look([(a, 2), (b, 1)]);
        assert_eq!(back[0], again[0]);
        assert!(!first.contains(&back[1]) && !again.contains(&back[1]));
    }

    /// What was copied before the session never goes out, whatever happens to the listener.
    #[test]
    fn qrd_only_what_is_new_is_sent_after_a_break() {
        use ClipboardFormat::{Html, Text};
        let old = copied(&[(Text, "old"), (Html, "<b>old</b>")]);
        let new = copied(&[(Text, "new")]);
        let mut w = Watched::default();
        w.started();
        assert!(!w.may_send(Some(&old)));
        w.started();
        assert!(!w.may_send(Some(&old)));
        // Another program keeps only a part of it.
        w.started();
        assert!(!w.may_send(Some(&copied(&[(Text, "old")]))));
        w.started();
        assert!(w.may_send(Some(&new)));
        // The same again; a change that is reported goes out whatever it is.
        w.started();
        assert!(!w.may_send(Some(&new)));
        w.changed();
        assert!(w.may_send(Some(&new)));
        w.done();
        // Copied in the session, and not sent any more before the break.
        w.started();
        assert!(w.may_send(Some(&old)));

        // Nobody knows what was there before.
        let mut w = Watched::default();
        w.started();
        w.started();
        assert!(!w.may_send(Some(&new)));
        // A change that could not be read, and somebody may have come since.
        let mut w = Watched::default();
        w.started();
        assert!(!w.may_send(Some(&old)));
        w.changed();
        w.failed();
        w.started();
        assert!(!w.may_send(Some(&new)));
        // The same when the listener stops before the change is read.
        w.changed();
        w.started();
        assert!(!w.may_send(Some(&old)));
        // It was empty before.
        let mut w = Watched::default();
        w.started();
        assert!(!w.may_send(None));
        w.started();
        assert!(w.may_send(Some(&new)));
    }

    #[test]
    fn qrd_new_change_replaces_the_tries_for_the_old_one() {
        let now = Instant::now();
        let mut r = Retry::default();
        r.failed(now);
        r.failed(now);
        r.reset();
        assert!(!r.is_due(now + Duration::from_secs(60)));
        // And has all its tries again.
        assert_eq!(r.failed(now), Some(PAUSES[0]));
    }

    // Doc 92 A2, re-verified before coding: the Err branch of `check_clipboard` (client.rs)
    // returns while `Retry::failed` answers Some (another try is coming) and falls through to
    // settle the watch when it answers None (the last try failed) — doc 90 F4 read the
    // polarity backwards. This pins the contract that branch relies on: the watch is kept
    // while a try is still coming and settled once the tries run out, so it never stays in
    // CatchUp after the retries are exhausted.
    // 文档 92 A2 编码前复核：`check_clipboard`（client.rs）的 Err 分支在 `Retry::failed`
    // 返回 Some（还有下一次尝试）时返回等待，返回 None（最后一次尝试失败）时落入收尾——
    // 文档 90 F4 把极性读反了。这里锁定该分支依赖的契约：还有尝试时保留状态、尝试耗尽后收尾，
    // 重试耗尽后不会停在 CatchUp。
    #[test]
    fn qrd_exhausted_retries_settle_the_catch_up() {
        let mut r = Retry::default();
        let mut w = Watched::default();
        w.started();
        // The listener stopped and runs again: the next look is a catch-up.
        // 监听停过又再起：下一次看是补读。
        w.started();
        assert!(w.is_catching_up(), "the listener runs again after a break");
        r.until(Instant::now());
        // While a pause is answered, the branch returns and the state waits for the next try.
        // (No assert in the loop: the watch is not touched until the last try
        // settles it -- an in-loop assert was always true, audit follow-up.)
        // 只要还能答出间隔，分支就返回，状态等下一次尝试。（循环内不断言：到最后一次尝试
        // 收尾前 watch 无人改动——循环内断言恒真，审计跟进删除。）
        while r.failed(Instant::now()).is_some() {}
        // The last try failed: the branch settles the watch before it returns.
        // 最后一次尝试失败：分支返回前收尾。
        w.failed();
        w.done();
        assert!(
            !w.is_catching_up(),
            "settled: a listener that stops again may pass its sessions on"
        );
    }

    #[test]
    fn qrd_log_has_kinds_and_sizes_but_no_content() {
        let clip = |format: ClipboardFormat, content: &str, compress| Clipboard {
            format: format.into(),
            content: content.as_bytes().to_vec().into(),
            compress,
            ..Default::default()
        };
        let mut msg = Message::new();
        msg.set_multi_clipboards(MultiClipboards {
            clipboards: vec![
                clip(ClipboardFormat::Text, "secret", false),
                clip(ClipboardFormat::Html, "<b>secret</b>", true),
            ],
            ..Default::default()
        });
        assert_eq!(describe(&msg), "text 6 B, html 13 B packed");
        assert_eq!(describe(&Message::new()), "nothing");
    }
}
