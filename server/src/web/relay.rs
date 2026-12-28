//! The relayed browser session (doc 63 §3.5): `POST /web/api/connect` and
//! `GET /web/ws`.
//!
//! 1. `connect` checks the account, the device and the rate, and answers with a
//!    `cid`: valid once, for 30 seconds, for the sign-in that asked.
//! 2. The page opens the WebSocket and sends the `cid` as its first message, not in
//!    the address, which ends up in logs.
//! 3. The server signs a one-time ticket, asks the device to come to a relay
//!    (`rendezvous_server::WebMatch`) and connects there itself -- only to a relay
//!    on this server's list, whatever the device answers.
//! 4. From then on it copies frames. They are encrypted between the page and the
//!    device; nothing here parses or logs them.
//!
//! Memory: a frame is passed on in pieces of at most [`CHUNK`] bytes as it
//! arrives (WebSocket fragments), and neither side is read while the other does
//! not take what was read before. So a slow reader holds its sender back, and
//! an announced length costs nothing until its bytes are there.
//!
//! A session lives as long as its sign-in: signing out, a new password, a
//! disabled account or a device that left the account end it ([`recheck`]).
//!
//! File connections (doc 71 §6): `connect` with `kind: "files"` opens a second connection to a
//! device whose screen the same sign-in has open, off unless `QRD_WEB_FILES=Y`. It ends with that
//! screen session, has places, a rate and a daily volume of its own, and takes nothing from the
//! screen sessions. The frames are as unreadable here as any others, so `kind` is only the page's
//! word: these limits manage traffic. What may be transferred is decided by the device alone.
//!
//! 经中继转接的浏览器会话（设计 63 §3.5）。
//!
//! 1. `connect` 核对账号、设备和频率，返回 `cid`：只能用一次、30 秒有效、只限申请它的那次登录。
//! 2. 网页建立 WebSocket，第一条消息带上 `cid`；不放在网址里，免得进日志。
//! 3. 服务器签发一次性票据，请被控端到某台中继，自己也连过去。无论被控端怎么回答，只连本服务器
//!    名单里的中继。
//! 4. 之后只搬运数据帧。内容是网页与被控端之间的密文，这里不解析、不记录。
//!
//! 内存：一帧数据边收边转，每次最多 [`CHUNK`] 字节（用 WebSocket 分片）；一边没收下，就不再读
//! 另一边。所以慢速读取只会让发送方变慢，对方声称的长度在数据真正到达前不占内存。
//!
//! 会话与登录同生死：退出、改密码、停用账号、设备移出账号，都会结束会话（见 [`recheck`]）。
//!
//! 文件连接（设计 71 §6）：`connect` 带 `kind: "files"`，为同一次登录正在控制的设备另开一条连接；
//! 没有 `QRD_WEB_FILES=Y` 就不提供。画面会话结束它就结束；名额、频率、每天的流量都单独计算，不占
//! 画面会话的。它的内容在这里同样看不懂，所以 `kind` 只是网页自己说的，这些限制只管流量；能传什么
//! 完全由被控端决定。

use super::{csrf_ok, signed_in, WebState};
use crate::api::{db_error, json_err, rate_limited, JSON_LIMIT};
use crate::database::{self, User};
use crate::listener::ClientIp;
use crate::qrd::{self, QrdState};
use crate::ratelimit::{ip_key, RateLimiter};
use crate::rendezvous_server::{WebMatch, WebMatchError};
use crate::switches::{self, WebLimits};
use axum::{
    body::Body,
    extract::{ContentLengthLimit, Extension},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{
    bytes::{Bytes, BytesMut},
    futures::{SinkExt, StreamExt},
    log,
    protobuf::Message as _,
    qrd_web_ticket::{sign_ticket, WebTicket, TTL_SECS},
    rendezvous_proto::{RendezvousMessage, RequestRelay},
    tokio::{
        self,
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::TcpStream,
        sync::{oneshot, watch, Notify},
    },
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::DerefMut;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio_tungstenite::WebSocketStream;
use tungstenite::protocol::frame::{
    coding::{CloseCode, Data as OpData, OpCode},
    CloseFrame, Frame,
};
use tungstenite::protocol::Role;
use tungstenite::Message;

/// A `cid` must be used within this time.
const CID_TTL: Duration = Duration::from_secs(30);
/// The page must send its `cid` this soon after the upgrade.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the device may take to answer.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// Name lookup and connection to the relay, each.
pub const RELAY_TIMEOUT: Duration = Duration::from_secs(8);
/// After the relay took this server's side, the device's first frame is waited for this long. Devices
/// send it as soon as they are at the relay, which takes them well under 3 s on a good line and several more on a bad one; the relay itself waits
/// for 30 s without a word when the other side cannot get to it or is not let in.
///
/// 中继接受本端之后，等被控端第一帧的最长时间。被控端一到中继就会发出这一帧，正常远不到 3 秒，线路很差时要多几秒；如果
/// 它到不了中继，或中继不让它进，中继自己会默默等满 30 秒。
pub const FIRST_FRAME: Duration = Duration::from_secs(12);
/// Longest message of a browser; a longer one ends the session.
pub const MAX_BROWSER_FRAME: usize = 256 * 1024;
/// Longest frame of a device, as at the relay.
pub const MAX_DEVICE_FRAME: usize = crate::conngate::RELAY_PAIRED_MAX_FRAME;
/// A device's frame goes to the browser in pieces of at most this.
pub const CHUNK: usize = 64 * 1024;
/// What one session can hold at most, both directions: a browser message with
/// its copy on the way out, a piece of a device frame, socket and TLS buffers.
pub const SESSION_MEM: usize = 1024 * 1024;
/// All sessions and file connections together (doc 63 §3.5); bounds `QRD_WEB_MAX_SESSIONS`.
const MEM_TOTAL: usize = 256 * 1024 * 1024;
/// File connections get at most this part of it, whatever `QRD_WEB_FILES_MAX_SESSIONS` says.
const MEM_FILES: usize = MEM_TOTAL / 4;
/// File connections of one account at a time.
const FILES_PER_ACCOUNT: usize = 1;
/// Keeps the HTTPS listener's idle limit (`listener::IDLE_TIMEOUT`) away.
const PING_EVERY: Duration = Duration::from_secs(30);
/// How often a running session looks whether its sign-in still holds, besides
/// at once on [`recheck`].
pub const CHECK_EVERY: Duration = Duration::from_secs(3);
/// A running session counts as use of the sign-in: its idle limit moves on.
const TOUCH_EVERY: Duration = Duration::from_secs(60);
/// A closing message is not waited for longer than this.
const GOODBYE: Duration = Duration::from_secs(2);
/// Devices send a heartbeat every 15 s. One that is online and still has not sent any since this
/// server started is waited for this long.
pub const HEARTBEAT_WAIT: Duration = Duration::from_secs(20);
/// For this long after a start a device that has not registered again is not called offline.
const START_GRACE: Duration = Duration::from_secs(60);
/// After the relay stopped taking the page's frames, what the device sent last is still passed
/// on, this long at most: it says why.
const LAST_FRAMES: Duration = Duration::from_secs(5);
/// A stopping server waits this long for its sessions to be written down as over.
pub const STOP_WAIT: Duration = Duration::from_secs(3);
/// How long the server remembers which sessions it opened, to mark a device's report.
const REMEMBER: Duration = Duration::from_secs(3600);

/// Why a session ended or never began: the `code` of the `error` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Offline,
    Refused,
    /// By this server, for a reason it does not give (a temporary limit, doc 66 §4).
    NotAllowed,
    OldVersion,
    /// Online, but no heartbeat yet, so nothing is known about it. Passes by itself.
    NotReady,
    Busy,
    Timeout,
    /// The device answered but never came to the relay, or the relay did not take one of the two
    /// sides. Which of them is not told: it would show who is blocked there.
    ///
    /// 被控端应答了，但没有到中继，或中继没有接受其中一端。不区分是哪种，否则等于告诉对方谁被封禁。
    NoLink,
    RelayNotListed,
    Expired,
    /// This server does not offer file transfer.
    FilesOff,
    /// A file connection without a running screen session of the same sign-in to the same device.
    NoSession,
    /// The same page opened a newer file connection.
    Replaced,
    /// The account's file transfer of today is used up.
    Quota,
}

/// What a connection is for, as the page says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Screen,
    Files,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Offline => "offline",
            Code::Refused => "refused",
            Code::NotAllowed => "not_allowed",
            Code::OldVersion => "old_version",
            Code::NotReady => "not_ready",
            Code::Busy => "busy",
            Code::Timeout => "timeout",
            Code::NoLink => "no_link",
            Code::RelayNotListed => "relay_not_listed",
            Code::Expired => "expired",
            Code::FilesOff => "files_off",
            Code::NoSession => "no_session",
            Code::Replaced => "replaced",
            Code::Quota => "quota",
        }
    }
}

// ------------------------------------------------------------------ state

/// A `cid` waiting for its WebSocket.
struct Cid {
    at: Instant,
    /// Hash of the session token that asked.
    session: String,
    target: String,
    page_pk: [u8; 32],
    kind: Kind,
}

/// One session or file connection, for the limits.
struct Live {
    account: Vec<u8>,
    ip: String,
    /// Hash of the sign-in's token.
    session: String,
    target: String,
    kind: Kind,
    /// The device is connected; only then does a screen session allow a file connection.
    open: bool,
    /// Ends it, with the reason.
    end: Option<oneshot::Sender<Code>>,
}

impl Live {
    fn is(&self, kind: Kind, session: &str, target: &str) -> bool {
        self.kind == kind && self.session == session && self.target == target
    }
}

/// Bytes the file connections of each account moved on a day.
#[derive(Default)]
struct Moved {
    day: chrono::NaiveDate,
    bytes: HashMap<Vec<u8>, u64>,
}

/// What the sessions of the entrance share.
pub struct Hub {
    matcher: WebMatch,
    limits: WebLimits,
    cids: Mutex<HashMap<String, Cid>>,
    live: Mutex<HashMap<String, Live>>,
    /// Session name -> (device, kind, since); see [`browser_session`].
    opened: Mutex<HashMap<String, (String, Kind, Instant)>>,
    rate: RateLimiter,
    /// Apart from `rate`: files must not use up the attempts of a screen that reconnects.
    files_rate: RateLimiter,
    moved: Mutex<Moved>,
    started: Instant,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A random name of 128 bits, in hex: it cannot be guessed.
///
/// 128 位的随机名，十六进制，猜不出来。
fn random_name() -> String {
    sodiumoxide::randombytes::randombytes(16)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Hub {
    pub(crate) fn new(matcher: WebMatch, mut limits: WebLimits) -> Arc<Self> {
        limits.files = limits.files.min(MEM_FILES / SESSION_MEM);
        limits.sessions = limits.sessions.min(MEM_TOTAL / SESSION_MEM - limits.files);
        Arc::new(Self {
            matcher,
            limits,
            cids: Default::default(),
            live: Default::default(),
            opened: Default::default(),
            rate: RateLimiter::new(limits.connect_per_min as u32, Duration::from_secs(60)),
            files_rate: RateLimiter::new(limits.connect_per_min as u32, Duration::from_secs(60)),
            moved: Default::default(),
            started: Instant::now(),
        })
    }

    /// Stores a request; the `cid` to redeem it with.
    ///
    /// 存下一个请求，返回用来领取它的 `cid`。
    fn put(&self, c: Cid) -> String {
        let cid = random_name();
        let mut m = lock(&self.cids);
        m.retain(|_, c| c.at.elapsed() < CID_TTL);
        m.insert(cid.clone(), c);
        cid
    }

    /// Takes a request out: once, in time, and only for the sign-in that made
    /// it. Somebody else's attempt does not use it up.
    ///
    /// 领取一个请求：只能领一次，要在有效期内，且只限发起它的那次登录。别人来领不会把它用掉。
    fn take(&self, cid: &str, session: &str) -> Option<Cid> {
        let mut m = lock(&self.cids);
        m.retain(|_, c| c.at.elapsed() < CID_TTL);
        if m.get(cid)?.session != session {
            return None;
        }
        m.remove(cid)
    }

    /// Whether this server offers file transfer (`QRD_WEB_FILES`).
    pub(super) fn files_on(&self) -> bool {
        self.limits.files > 0
    }

    /// A place for the connection `request` asks for, or why there is none; and what tells it to
    /// end. The checks and the entry are one step, so requests at the same time cannot exceed a
    /// limit together.
    ///
    /// 为 `request` 要的连接占一个名额，不行就说明原因；同时返回通知它结束的接收端。检查和登记一次
    /// 完成，同时到达的请求不会一起超限。
    fn admit(
        self: &Arc<Self>,
        name: &str,
        account: &[u8],
        ip: IpAddr,
        request: &Cid,
    ) -> Result<(Slot, oneshot::Receiver<Code>), Code> {
        let ip = ip_key(ip);
        let mut m = lock(&self.live);
        match request.kind {
            Kind::Screen => {
                let of = |f: &dyn Fn(&Live) -> bool| {
                    m.values()
                        .filter(|l| l.kind == Kind::Screen && f(l))
                        .count()
                };
                if of(&|_| true) >= self.limits.sessions
                    || of(&|l| l.account == account) >= self.limits.per_account
                    || of(&|l| l.ip == ip) >= self.limits.per_ip
                {
                    return Err(Code::Busy);
                }
            }
            Kind::Files => self.admit_files(&mut m, account, request)?,
        }
        let (end, ended) = oneshot::channel();
        m.insert(
            name.to_owned(),
            Live {
                account: account.to_vec(),
                ip,
                session: request.session.clone(),
                target: request.target.clone(),
                kind: request.kind,
                open: false,
                end: Some(end),
            },
        );
        let slot = Slot {
            hub: self.clone(),
            name: name.to_owned(),
        };
        Ok((slot, ended))
    }

    /// The conditions of a file connection. An older one of the same sign-in to the same device
    /// makes way: a phone that lost its network comes back long before the server notices that the
    /// old connection is dead. Anybody else's keeps its place.
    ///
    /// 文件连接的条件。同一次登录、同一设备的旧连接让位：手机断网后很快回来，而服务端要过很久才发现
    /// 旧连接已死。别的登录占着的不动。
    fn admit_files(
        &self,
        m: &mut HashMap<String, Live>,
        account: &[u8],
        request: &Cid,
    ) -> Result<(), Code> {
        if !self.files_on() {
            return Err(Code::FilesOff);
        }
        if !screen_open(m, &request.session, &request.target) {
            return Err(Code::NoSession);
        }
        if !self.may_move(account) {
            return Err(Code::Quota);
        }
        m.retain(|_, l| {
            if !l.is(Kind::Files, &request.session, &request.target) {
                return true;
            }
            if let Some(end) = l.end.take() {
                let _ = end.send(Code::Replaced);
            }
            false
        });
        let files = || m.values().filter(|l| l.kind == Kind::Files);
        if files().count() >= self.limits.files
            || files().filter(|l| l.account == account).count() >= FILES_PER_ACCOUNT
        {
            return Err(Code::Busy);
        }
        Ok(())
    }

    /// Whether `session` has the screen of `target` open.
    fn has_screen(&self, session: &str, target: &str) -> bool {
        screen_open(&lock(&self.live), session, target)
    }

    /// Adds `n` bytes to what `account` moved on `day`; the sum. Only the current day is kept.
    ///
    /// 把 `n` 字节记到 `account` 在 `day` 这天的总量里，返回总量。只保留当天的。
    fn moved_on(&self, day: chrono::NaiveDate, account: &[u8], n: u64) -> u64 {
        let mut m = lock(&self.moved);
        if m.day != day {
            *m = Moved {
                day,
                bytes: HashMap::new(),
            };
        }
        let sum = m.bytes.entry(account.to_vec()).or_default();
        *sum = sum.saturating_add(n);
        *sum
    }

    /// Counts `n` more bytes; whether the account may go on today, by this server's clock. Kept
    /// in memory only, so a restart begins anew: this manages traffic, the device has the limit
    /// that counts.
    ///
    /// 再计 `n` 字节，返回该账号今天（按本服务器的本地日期）能否继续。只存在内存里，重启就从头计：
    /// 这里只管流量，真正的上限在被控端。
    fn count_moved(&self, account: &[u8], n: usize) -> bool {
        let today = chrono::Local::now().date_naive();
        self.moved_on(today, account, n as u64) < self.limits.files_per_day
    }

    fn may_move(&self, account: &[u8]) -> bool {
        self.count_moved(account, 0)
    }

    /// Notes that this server opened `session` to `target`, so that what the device reports about
    /// it can be told from what it makes up. Forgotten after [`REMEMBER`].
    ///
    /// 记下本服务端为 `session` 打开过到 `target` 的连接，用来分辨设备的报告是真有其事还是自己编
    /// 的。超过 [`REMEMBER`] 就忘掉。
    fn remember(&self, session: &str, target: &str, kind: Kind) {
        let mut m = lock(&self.opened);
        m.retain(|_, (_, _, at)| at.elapsed() < REMEMBER);
        m.insert(
            session.to_owned(),
            (target.to_owned(), kind, Instant::now()),
        );
    }

    #[cfg(test)]
    pub(crate) fn age_cids(&self, by: Duration) {
        for c in lock(&self.cids).values_mut() {
            if let Some(t) = c.at.checked_sub(by) {
                c.at = t;
            }
        }
    }

    fn just_started(&self) -> bool {
        self.started.elapsed() < START_GRACE
    }

    fn count(&self, kind: Kind) -> usize {
        let m = lock(&self.live);
        m.values().filter(|l| l.kind == kind).count()
    }

    /// Screen sessions, without the file connections.
    pub(crate) fn sessions(&self) -> usize {
        self.count(Kind::Screen)
    }
}

/// Whether the sign-in `session` has a screen session with `target` that got through to it.
fn screen_open(m: &HashMap<String, Live>, session: &str, target: &str) -> bool {
    m.values()
        .any(|l| l.open && l.is(Kind::Screen, session, target))
}

/// A place taken by [`Hub::admit`], given back when dropped.
struct Slot {
    hub: Arc<Hub>,
    name: String,
}

impl Slot {
    /// The device is connected.
    fn opened(&self) {
        if let Some(l) = lock(&self.hub.live).get_mut(&self.name) {
            l.open = true;
        }
    }

    /// The connection is over, though its place is still taken while the page is told. With the
    /// last screen session of a sign-in to a device goes the file connection beside it, at once.
    ///
    /// 连接已结束，但在通知网页期间仍占着名额。同一次登录对同一设备的最后一个画面会话结束时，旁边的
    /// 文件连接立即跟着结束。
    fn over(&self) {
        let mut m = lock(&self.hub.live);
        let Some(l) = m.get_mut(&self.name) else {
            return;
        };
        l.open = false;
        if l.kind != Kind::Screen {
            return;
        }
        let (session, target) = (l.session.clone(), l.target.clone());
        if screen_open(&m, &session, &target) {
            return;
        }
        for l in m.values_mut() {
            if l.is(Kind::Files, &session, &target) {
                if let Some(end) = l.end.take() {
                    let _ = end.send(Code::NoSession);
                }
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.over();
        lock(&self.hub.live).remove(&self.name);
    }
}

/// Returns when the hub wants the connection to end.
async fn told_to_end(ended: oneshot::Receiver<Code>) -> Code {
    match ended.await {
        Ok(code) => code,
        // Its place is given back: nobody is left to tell.
        Err(_) => std::future::pending().await,
    }
}

/// Counts what a file connection moves, for the record and the account's day.
///
/// 统计文件连接搬运的字节数，用于记录和账号当天的总量。
#[derive(Default)]
struct Meter<'a> {
    /// `None` for screen sessions: nothing is counted.
    files: Option<(&'a Hub, &'a [u8])>,
    bytes: AtomicU64,
    /// Told once the account may move no more today.
    full: Notify,
}

impl Meter<'_> {
    fn add(&self, n: usize) {
        if let Some((hub, account)) = self.files {
            self.bytes.fetch_add(n as u64, Ordering::Relaxed);
            if !hub.count_moved(account, n) {
                self.full.notify_one();
            }
        }
    }

    fn bytes(&self) -> Option<u64> {
        self.files.map(|_| self.bytes.load(Ordering::Relaxed))
    }
}

lazy_static::lazy_static! {
    /// The entrance of this process, for the console and the audit.
    static ref HUB: RwLock<Option<Arc<Hub>>> = Default::default();
    /// What the devices' heartbeats said since this server started.
    static ref REPORTED: Mutex<HashMap<String, Capability>> = Default::default();
    static ref RECHECK: watch::Sender<()> = watch::channel(()).0;
    /// True once this server is stopping.
    static ref STOPPING: watch::Sender<bool> = watch::channel(false).0;
    /// This server's mark in its session records; see [`close_interrupted`].
    static ref TAG: Mutex<String> = Default::default();
}

/// Sets the hub that the console and the devices' reports are answered from; `None` when the
/// entrance is not served.
pub(crate) fn set_hub(hub: Option<Arc<Hub>>) {
    *HUB.write().unwrap_or_else(|e| e.into_inner()) = hub;
}

fn hub() -> Option<Arc<Hub>> {
    HUB.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Makes every running session look at its sign-in now. Called after a
/// sign-out and after account changes.
///
/// 让所有进行中的会话立即核对登录是否仍有效。退出登录和账号变更后调用。
pub(crate) fn recheck() {
    RECHECK.send_replace(());
}

/// Before the process ends: every running session gets its end written down, which takes a
/// moment. The pages are told nothing, so they see a lost connection and come back.
///
/// 进程退出前调用：给每个进行中的会话写下结束记录。不通知网页，它们看到的是断线，会自己重连。
pub(crate) async fn stop() {
    let Some(hub) = hub() else { return };
    STOPPING.send_replace(true);
    let end = Instant::now() + STOP_WAIT;
    while !lock(&hub.live).is_empty() && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// At start-up: sessions that were running when this server last went away without a word
/// (killed, power lost) get an end too. A pair of servers shares these records, so each only
/// looks at those that carry its own mark: the other one's may well be running.
///
/// 启动时调用：上次服务端突然消失（被杀、断电）时还在进行的会话，补一条结束记录。主备两台共用这些
/// 记录，所以每台只管带有自己标记的：另一台的会话可能正在进行。
pub(crate) async fn close_interrupted(db: &database::Database) {
    match close_interrupted_in(db).await {
        Ok((tag, n)) => {
            *lock(&TAG) = tag;
            if n > 0 {
                log::warn!("{n} browser session(s) were cut off when this server last stopped");
            }
        }
        Err(e) => log::error!("browser sessions of the last run were not looked at: {e}"),
    }
}

/// The work of [`close_interrupted`]; returns this server's mark and how many records it closed.
/// The nonce is made from the session, so a second run adds nothing.
///
/// [`close_interrupted`] 的实际步骤，返回本机标记和补记的条数。nonce 由会话名得出，重复执行不会多
/// 记。
async fn close_interrupted_in(db: &database::Database) -> hbb_common::ResultType<(String, usize)> {
    let fresh = random_name()[..16].to_owned();
    db.with_conn_detached(move |mut c| async move {
        // Rows with an @ stay on this server.
        sqlx::query("insert into qrd_config(key, value, by_user) values('@web_server', ?, 'server')
             on conflict(key) do nothing")
            .bind(&fresh)
            .execute(c.deref_mut())
            .await?;
        let tag: String =
            sqlx::query_scalar("select value from qrd_config where key = '@web_server'")
                .fetch_one(c.deref_mut())
                .await?;
        let rows: Vec<(String,)> = sqlx::query_as(
            "select info from audit_alarm where typ = ? and device_id = '' order by id",
        )
        .bind(qrd::ALARM_WEB_SESSION)
        .fetch_all(c.deref_mut())
        .await?;
        let mut open: HashMap<String, Value> = HashMap::new();
        for (info,) in rows {
            let Ok(v) = serde_json::from_str::<Value>(&info) else {
                continue;
            };
            let Some(name) = v["session"].as_str().map(str::to_owned) else {
                continue;
            };
            match v["event"].as_str() {
                Some("start") if v["srv"] == tag => {
                    open.insert(name, v);
                }
                Some("end") => {
                    open.remove(&name);
                }
                _ => {}
            }
        }
        for (name, v) in &mut open {
            v["event"] = json!("end");
            v["by"] = json!("server");
            v["reason"] = json!("server_interrupted");
            // Nobody knows how long it had lasted.
            v["secs"] = Value::Null;
            sqlx::query(
                "insert or ignore into audit_alarm(device_id, typ, info, nonce) values('', ?, ?, ?)",
            )
            .bind(qrd::ALARM_WEB_SESSION)
            .bind(v.to_string())
            .bind(format!("server:web-end:{name}"))
            .execute(c.deref_mut())
            .await?;
        }
        Ok((tag, open.len()))
    })
    .await
}

/// What the console shows: `None` while the entrance is not served.
pub(crate) fn usage() -> Option<Value> {
    let h = hub()?;
    let (n, files) = (h.sessions(), h.count(Kind::Files));
    Some(json!({
        "sessions": n,
        "sessions_max": h.limits.sessions,
        "conns": crate::listener::web_conns(),
        "conns_max": h.limits.conns,
        "files": files,
        // 0: switched off.
        "files_max": h.limits.files,
        "mem_max_mb": (n + files) * SESSION_MEM / (1024 * 1024),
    }))
}

/// What browser connection `peer_id` is, as device `device` reports a controller:
/// one this server opened to that very device within the last hour
/// (`REMEMBER`), else `None`. A device can neither make a session up nor use another
/// device's. It can give the name of a real session of its own for a native
/// connection made in that time, or leave the name out for a browser: the report
/// is the device's word. The server's own record of a session is alarm 2025.
///
/// 被控端上报的控制端编号，对应本服务器一小时内为这台设备开过的哪种浏览器连接；不是就返回 `None`。被控端编不出会话，
/// 也不能用别的设备的；但它可以把自己真有过的会话代号安到同一时段的原生连接上，或把浏览器连接的
/// 代号略去不报，因为上报内容本来就由被控端说了算。服务器自己的会话记录是 2025 类告警。
pub(crate) fn browser_session(device: &str, peer_id: &str) -> Option<Kind> {
    let (h, name) = (hub()?, peer_id.strip_prefix("web:")?);
    let m = lock(&h.opened);
    m.get(name)
        .filter(|(d, _, at)| d == device && at.elapsed() < REMEMBER)
        .map(|(_, kind, _)| *kind)
}

/// Whether a device takes browser sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Capability {
    /// No heartbeat since this server started, which says nothing about the device.
    Unknown,
    /// Its heartbeat does not mention them: too old.
    Old,
    /// Its own switch is off.
    Off,
    On,
}

impl Capability {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Capability::Unknown => "unknown",
            Capability::Old => "old",
            Capability::Off => "off",
            Capability::On => "on",
        }
    }
}

/// Takes `qrd_web` from a device's signed heartbeat: `{"v": 1, "on": bool}`. A
/// heartbeat without it (an older client, or one put back) withdraws it.
///
/// 从设备签名的心跳里取 `qrd_web`。心跳里没有这一项（旧版，或已退回旧版），就当作不支持。
pub(crate) fn note_capability(id: &str, v: &Value) {
    if !switches::web() {
        return;
    }
    let c = match (v["v"].as_u64(), v["on"].as_bool()) {
        (Some(1..), Some(true)) => Capability::On,
        (Some(1..), Some(false)) => Capability::Off,
        _ => Capability::Old,
    };
    lock(&REPORTED).insert(id.to_owned(), c);
}

pub(crate) fn capability(id: &str) -> Capability {
    let m = lock(&REPORTED);
    m.get(id).copied().unwrap_or(Capability::Unknown)
}

// ------------------------------------------------------------------ connect

/// `POST /web/api/connect` `{target, page_pk, auto}`: `{cid}`. `page_pk` is the page's
/// throw-away Ed25519 key, base64. Another account's device looks like one that
/// does not exist. `auto: true`: the page connects again by itself, with nobody there
/// perhaps, so the idle limit of the sign-in stays where it is.
///
/// `kind: "files"` asks for a file connection beside a running screen session. What is refused
/// here is refused again when the `cid` is redeemed.
///
/// `auto: true` 表示网页自动重连，电脑前可能没有人，所以只核对登录是否有效，不顺延空闲期限。
/// `kind: "files"` 要的是画面会话旁边的文件连接；这里会拒绝的情形，用 `cid` 时还会再查一次。
pub(super) async fn connect(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ContentLengthLimit(Json(body)): ContentLengthLimit<Json<Value>, JSON_LIMIT>,
) -> Response {
    let (user, token) = match signed_in(&st, &headers, ip, body["auto"] != true).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !csrf_ok(&headers, &token) {
        return json_err(StatusCode::FORBIDDEN, "csrf");
    }
    let Some(hub) = &st.hub else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    let target = body["target"].as_str().unwrap_or("");
    let page_pk = body["page_pk"]
        .as_str()
        .filter(|s| s.len() <= 64)
        .and_then(|s| base64::decode(s).ok())
        .and_then(|k| <[u8; 32]>::try_from(k).ok());
    let (Some(page_pk), false) = (page_pk, target.is_empty() || target.len() > 64) else {
        return json_err(StatusCode::BAD_REQUEST, "bad_request");
    };
    let kind = match &body["kind"] {
        Value::Null => Kind::Screen,
        k if k == "files" => Kind::Files,
        _ => return json_err(StatusCode::BAD_REQUEST, "bad_request"),
    };
    if kind == Kind::Files && !hub.files_on() {
        return json_err(StatusCode::FORBIDDEN, Code::FilesOff.as_str());
    }
    if crate::templimit::refuse_source(ip, "browser session") {
        return json_err(StatusCode::FORBIDDEN, Code::NotAllowed.as_str());
    }
    let rate = match kind {
        Kind::Screen => &hub.rate,
        Kind::Files => &hub.files_rate,
    };
    if !rate.allow(&base64::encode(&user.guid)) {
        return rate_limited();
    }
    let session = database::token_hash(&token);
    match st.qrd.db.webctl_may_reach(&session, target).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => return db_error(&e),
    }
    if kind == Kind::Files {
        if !hub.has_screen(&session, target) {
            return json_err(StatusCode::CONFLICT, Code::NoSession.as_str());
        }
        if !hub.may_move(&user.guid) {
            return json_err(StatusCode::FORBIDDEN, Code::Quota.as_str());
        }
    }
    let cid = hub.put(Cid {
        at: Instant::now(),
        session,
        target: target.to_owned(),
        page_pk,
        kind,
    });
    Json(json!({ "cid": cid })).into_response()
}

// ------------------------------------------------------------------ WebSocket

fn has_token(headers: &HeaderMap, name: header::HeaderName, want: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case(want))
}

/// `GET /web/ws`: checks origin and sign-in, then hands the connection to its
/// own task. The router's `gate` leaves GET requests alone, and browsers apply
/// no same-origin rule to WebSockets, so the origin is checked here.
///
/// 核对来源和登录后，把连接交给单独的任务。路由的 `gate` 不查 GET，浏览器对 WebSocket 也没有同源
/// 限制，所以来源必须在这里核对。
pub(super) async fn ws(
    Extension(st): Extension<WebState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    req: Request<Body>,
) -> Response {
    let origin = switches::web_origin();
    if !origin.is_some_and(|o| super::origin_ok(&headers, &o)) {
        return json_err(StatusCode::FORBIDDEN, "origin");
    }
    // `connect`, just before, has moved the idle limit if somebody asked for this.
    let (user, token) = match signed_in(&st, &headers, ip, false).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if crate::templimit::refuse_source(ip, "browser session") {
        return json_err(StatusCode::FORBIDDEN, Code::NotAllowed.as_str());
    }
    let Some(hub) = st.hub.clone() else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    let key = headers.get(header::SEC_WEBSOCKET_KEY);
    let version = headers.get(header::SEC_WEBSOCKET_VERSION);
    let (Some(key), true) = (
        key,
        has_token(&headers, header::CONNECTION, "upgrade")
            && has_token(&headers, header::UPGRADE, "websocket")
            && version.is_some_and(|v| v.as_bytes() == b"13"),
    ) else {
        return json_err(StatusCode::BAD_REQUEST, "not_websocket");
    };
    let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
    let Ok(accept) = HeaderValue::from_str(&accept) else {
        return json_err(StatusCode::BAD_REQUEST, "not_websocket");
    };
    let upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        let io = match upgrade.await {
            Ok(io) => io,
            Err(e) => {
                log::debug!("browser session: upgrade failed: {e}");
                return;
            }
        };
        let cfg = crate::conngate::ws_config(MAX_BROWSER_FRAME);
        let ws = WebSocketStream::from_raw_socket(io, Role::Server, Some(cfg)).await;
        Session {
            qrd: st.qrd,
            hub,
            user,
            token,
            ip: switches::canonical_ip(ip),
            name: random_name(),
        }
        .run(ws)
        .await;
    });
    let mut r = StatusCode::SWITCHING_PROTOCOLS.into_response();
    let h = r.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    h.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    r
}

/// One browser connection.
struct Session {
    qrd: QrdState,
    hub: Arc<Hub>,
    user: User,
    /// The sign-in's token.
    token: String,
    ip: IpAddr,
    /// The random name of this session: unique, in the ticket, and what the
    /// device reports as the controller (`web:<name>`). Not the sign-in's token.
    ///
    /// 本次会话的随机代号：不重复，写在票据里，被控端以 `web:<代号>` 上报控制端。它不是登录令牌。
    name: String,
}

/// Whose doing the end was, for the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Page,
    Device,
    Server,
}

/// How a session ended or why it never began; without a code when one side simply left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct End {
    by: By,
    code: Option<Code>,
}

/// The page is gone: nobody is left to tell.
const PAGE_LEFT: End = End {
    by: By::Page,
    code: None,
};

impl From<Code> for End {
    fn from(code: Code) -> Self {
        End {
            by: By::Server,
            code: Some(code),
        }
    }
}

impl Session {
    /// One browser session from its first message to the end: takes the request out by its `cid`,
    /// connects the device through a relay, then passes frames both ways until one side leaves, the
    /// sign-in ends or the server stops. The start and the end are recorded.
    ///
    /// 一次网页会话的全过程：按第一条消息里的 `cid` 领取请求，经中继接通设备，之后双向转发，直到一
    /// 方离开、登录失效或服务端停止。开始和结束都留记录。
    async fn run<S>(self, mut ws: WebSocketStream<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let cid = match tokio::time::timeout(OPEN_TIMEOUT, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<Value>(&t)
                .ok()
                .filter(|v| v["t"] == "open")
                .and_then(|v| v["cid"].as_str().map(str::to_owned)),
            _ => None,
        };
        let request = cid.and_then(|c| self.hub.take(&c, &database::token_hash(&self.token)));
        let Some(request) = request else {
            say_error(&mut ws, Code::Expired).await;
            return;
        };
        let target = request.target.clone();
        let admitted = self
            .hub
            .admit(&self.name, &self.user.guid, self.ip, &request);
        let (slot, ended) = match admitted {
            Ok(x) => x,
            Err(code) => return self.never_opened(&mut ws, &request, code.into()).await,
        };
        // Before anything else, so that no other await can outlive the sign-in.
        let mut guard = Box::pin(self.watch(&target));
        let mut stopping = Box::pin(server_stops());
        let mut told = Box::pin(told_to_end(ended));
        let opened = tokio::select! {
            r = self.open(&mut ws, &request) => r,
            c = &mut guard => Err(c.into()),
            c = &mut told => Err(c.into()),
            _ = &mut stopping => return,
        };
        let relay = match opened {
            Ok(x) => x,
            Err(end) => {
                drop(slot);
                return self.never_opened(&mut ws, &request, end).await;
            }
        };
        slot.opened();
        let t0 = Instant::now();
        self.audit(&request, "start", None, None, 0, None).await;
        let mid_frame = AtomicBool::new(false);
        let meter = Meter {
            files: (request.kind == Kind::Files).then_some((&*self.hub, &self.user.guid[..])),
            ..Default::default()
        };
        let end: Option<End> = {
            let copy = bridge(&mut ws, relay, &mid_frame, &meter, FIRST_FRAME);
            tokio::select! {
                r = copy => Some(r),
                c = guard => Some(c.into()),
                c = told => Some(c.into()),
                _ = meter.full.notified() => Some(Code::Quota.into()),
                _ = stopping => None,
            }
        };
        // Not only when the page has been told: a file connection goes with its screen session.
        slot.over();
        let secs = t0.elapsed().as_secs();
        let (by, reason) = match end {
            Some(e) => (e.by, e.code.map(Code::as_str)),
            None => (By::Server, Some("server_stop")),
        };
        self.audit(&request, "end", Some(by), reason, secs, meter.bytes())
            .await;
        if request.kind == Kind::Screen {
            crate::pathstat::count_browser(&self.qrd.db, secs).await;
        }
        let Some(end) = end else { return };
        match end.code {
            // A text message cannot go between the pieces of a frame; the reason of
            // the closing message still can.
            Some(code) if mid_frame.load(Ordering::Relaxed) => {
                goodbye(&mut ws, code.as_str()).await
            }
            Some(code) => say_error(&mut ws, code).await,
            None => goodbye(&mut ws, "").await,
        }
    }

    /// Writes down why there was no session and tells the page, if it is still there.
    async fn never_opened<S>(&self, ws: &mut WebSocketStream<S>, request: &Cid, end: End)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        log::info!(
            "browser session {} of {} to {}{}: {}",
            self.name,
            qrd::log_safe(&self.user.name, 64),
            request.target,
            match request.kind {
                Kind::Screen => "",
                Kind::Files => " (files)",
            },
            end.code.map_or("the page left", Code::as_str)
        );
        let event = end.code.map_or("left", |_| "refused");
        let reason = end.code.map(Code::as_str);
        self.audit(request, event, Some(end.by), reason, 0, None)
            .await;
        if let Some(code) = end.code {
            say_error(ws, code).await;
        }
    }

    /// Returns when the sign-in is over or the device is no longer in the account. Looks every
    /// [`CHECK_EVERY`], and at once on [`recheck`]. A few database errors in a row are put up with,
    /// five end the session: one that cannot be checked must not run on.
    ///
    /// 登录失效，或设备不再属于该账号时返回。每隔 [`CHECK_EVERY`] 查一次，收到 [`recheck`] 立即查。
    /// 数据库偶尔出错可以容忍，连续五次就结束会话：查不了的会话不能一直开着。
    async fn watch(&self, target: &str) -> Code {
        let mut bell = RECHECK.subscribe();
        let session = database::token_hash(&self.token);
        let mut touched = Instant::now();
        let mut errors = 0;
        loop {
            match self.qrd.db.webctl_may_reach(&session, target).await {
                Ok(true) => errors = 0,
                Ok(false) => return Code::Expired,
                // A busy database is no answer, but not for ever.
                Err(e) => {
                    errors += 1;
                    log::warn!("browser session {}: sign-in not checked: {e}", self.name);
                    if errors >= 5 {
                        return Code::Expired;
                    }
                }
            }
            if touched.elapsed() >= TOUCH_EVERY {
                touched = Instant::now();
                // Only moves the idle limit; the check above decides.
                let _ = self.qrd.db.webctl_session_user(&self.token, true).await;
            }
            tokio::select! {
                _ = tokio::time::sleep(CHECK_EVERY) => {}
                _ = bell.changed() => {}
            }
        }
    }

    /// From a place among the sessions to a relay connection that has presented itself. The page is
    /// listened to all the while, so its place is free again as soon as it leaves.
    ///
    /// 从占到名额到中继连接就绪。整个过程都在监听网页，网页一离开就让出名额。
    async fn open<S>(&self, ws: &mut WebSocketStream<S>, request: &Cid) -> Result<TcpStream, End>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let target = &request.target;
        say_state(ws, "waiting").await?;
        tokio::select! {
            r = self.takes_browsers(target) => r?,
            e = page_quiet(ws) => return Err(e),
        }
        // `watch` puts up with a database that does not answer; a ticket is given only after a
        // clear yes, as the sign-in may have ended since `connect`.
        // `watch` 能容忍数据库一时不应答；签票据则必须先得到明确的“可以”，因为 `connect` 之后登录
        // 可能已经失效。
        let session = database::token_hash(&self.token);
        match self.qrd.db.webctl_may_reach(&session, target).await {
            Ok(true) => {}
            Ok(false) => return Err(Code::Expired.into()),
            Err(e) => {
                log::warn!("browser session {}: sign-in not checked: {e}", self.name);
                return Err(Code::Busy.into());
            }
        }
        let (ticket, nonce) = self.ticket(request).ok_or(Code::Refused)?;
        let offered = pick_relay().ok_or(Code::RelayNotListed)?;
        self.hub.remember(&self.name, target, request.kind);
        let call = self
            .hub
            .matcher
            .call(target, &offered, self.ip, ticket, ANSWER_TIMEOUT);
        let answer = tokio::select! {
            r = call => r,
            e = page_quiet(ws) => return Err(e),
        }
        .map_err(|e| match e {
            WebMatchError::Offline => Code::Offline,
            WebMatchError::Timeout => Code::Timeout,
            WebMatchError::Refused => Code::NotAllowed,
        })?;
        if !answer.refuse_reason.is_empty() {
            log::warn!(
                "browser session {}: the device refused: {}",
                self.name,
                refusal_kind(&answer.refuse_reason)
            );
        }
        if !answer.refuse_reason.is_empty()
            || answer.pk.is_empty()
            || answer.uuid.is_empty()
            || answer.uuid.len() > 128
        {
            return Err(End {
                by: By::Device,
                code: Some(Code::Refused),
            });
        }
        say_state(ws, "relay").await?;
        let relay = tokio::select! {
            r = self.connect_relay(&answer.relay_server, answer.uuid) => r?,
            e = page_quiet(ws) => return Err(e),
        };
        say_state(ws, "open").await?;
        // The page signs its login over the ticket's nonce (doc 63 §3.6), and learns
        // it only here.
        // 页面登录时的签名包含票据的 nonce，网页只能从这里得到它。
        let peer = json!({
            "t": "peer", "pk": base64::encode(&answer.pk), "nonce": base64::encode(nonce),
        });
        say(ws, peer.to_string()).await?;
        Ok(relay)
    }

    /// Whether the device may be asked at all. After a restart of this server its heartbeat is
    /// waited for: only that tells an old device from one not heard of yet.
    ///
    /// 能否向这台设备发起请求。服务端重启后先等它的心跳：只有心跳能区分“版本太旧”和“还不知道”。
    async fn takes_browsers(&self, target: &str) -> Result<(), Code> {
        let end = Instant::now() + HEARTBEAT_WAIT;
        loop {
            let c = capability(target);
            if !qrd::online(&self.qrd, target).await {
                // Nothing heard of it since this server started a moment ago says nothing either.
                // 服务端刚启动，还没收到它的注册，不能说明它离线。
                if self.hub.just_started() && !self.registered_since_start(target).await {
                    if Instant::now() >= end {
                        return Err(Code::NotReady);
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
                // Being offline matters more than what it said before.
                return Err(Code::Offline);
            }
            match c {
                Capability::On => return Ok(()),
                Capability::Off => return Err(Code::Refused),
                Capability::Old => return Err(Code::OldVersion),
                Capability::Unknown if Instant::now() >= end => return Err(Code::NotReady),
                Capability::Unknown => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        }
    }

    /// Whether the device has registered with this run of the server. What an earlier run knew says
    /// nothing about now.
    ///
    /// 设备在本次启动后是否注册过；上次运行时的情况不能说明现在。
    async fn registered_since_start(&self, target: &str) -> bool {
        match self.qrd.pm.get_in_memory(target).await {
            Some(p) => p.read().await.last_reg_time >= self.hub.started,
            None => false,
        }
    }

    /// The one-time ticket for the device (doc 63 §3.6), and its nonce. It names the browser's
    /// real address: the address in the signalling message is made up.
    ///
    /// 给被控端的一次性票据。浏览器的真实 IP 写在这里；信令消息里的地址是假的。
    fn ticket(&self, request: &Cid) -> Option<(Vec<u8>, [u8; 16])> {
        let mut nonce = [0u8; 16];
        sodiumoxide::randombytes::randombytes_into(&mut nonce);
        let t = WebTicket {
            target: request.target.clone(),
            session: self.name.clone(),
            account: self.user.name.clone(),
            page_pk: request.page_pk,
            nonce,
            ip: self.ip,
            exp: qrd::now_secs() + TTL_SECS,
        };
        match sign_ticket(self.qrd.sk()?, &t) {
            Ok(b) => Some((b, nonce)),
            Err(e) => {
                log::error!("browser session {}: no ticket: {e:?}", self.name);
                None
            }
        }
    }

    /// Connects to the relay the device named, if it is one of ours.
    ///
    /// The name comes from the device, which may have a relay of its own set, so
    /// it must be on the list as it is now. It is resolved once, and the
    /// connection goes to an address that was looked at, not to the name again:
    /// nobody can use this server to reach something else on its network.
    ///
    /// 连到被控端所说的中继，前提是在名单里。名字由被控端给出，它可能自己设了中继，所以必须与当前
    /// 名单核对。只解析一次，然后连核对过的地址，不再按名字连，这样没人能借本服务器去连它所在
    /// 网络里的其他地方。
    async fn connect_relay(&self, named: &str, uuid: String) -> Result<TcpStream, Code> {
        let listed = crate::relays::snapshot().effective;
        if !self.hub.matcher.relay_listed(named, &listed) {
            log::warn!(
                "browser session {}: the device named a relay that is not on the list",
                self.name
            );
            return Err(Code::RelayNotListed);
        }
        let (host, port) = WebMatch::endpoint(named).ok_or(Code::RelayNotListed)?;
        let found = tokio::time::timeout(
            RELAY_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await;
        let addrs: Vec<SocketAddr> = match found {
            Ok(Ok(it)) => it.collect(),
            _ => Vec::new(),
        };
        let console = crate::common::runtime_console_enabled();
        for a in addrs.into_iter().filter(|a| may_dial(a.ip(), console)) {
            let Ok(Ok(mut s)) = tokio::time::timeout(RELAY_TIMEOUT, TcpStream::connect(a)).await
            else {
                continue;
            };
            let _ = s.set_nodelay(true);
            let mut hello = RendezvousMessage::new();
            hello.set_request_relay(RequestRelay {
                licence_key: self.hub.matcher.licence_key().to_owned(),
                uuid: uuid.clone(),
                ..Default::default()
            });
            let hello = hello.write_to_bytes().map_err(|_| Code::Timeout)?;
            if write_frame(&mut s, &hello).await.is_ok() {
                return Ok(s);
            }
        }
        log::warn!(
            "browser session {}: the relay cannot be reached from here",
            self.name
        );
        Err(Code::Timeout)
    }

    /// Alarm 2025, a record: `event` is start, end, refused, or left when the page went away
    /// before there was a session. `by` tells who ended it. A file connection says so, and how much
    /// went through; names are only in what the device reports.
    async fn audit(
        &self,
        request: &Cid,
        event: &str,
        by: Option<By>,
        reason: Option<&str>,
        secs: u64,
        bytes: Option<u64>,
    ) {
        let by = by.map(|by| match by {
            By::Page => "page",
            By::Device => "device",
            By::Server => "server",
        });
        let mut info = json!({
            "user": qrd::log_safe(&self.user.name, 64), "ip": self.ip.to_string(),
            "device": request.target, "session": self.name, "event": event,
            "reason": reason, "by": by, "secs": secs,
            "source": "browser", "srv": lock(&TAG).clone(),
        });
        if request.kind == Kind::Files {
            info["kind"] = json!("files");
        }
        if let Some(n) = bytes {
            info["bytes"] = json!(n);
        }
        qrd::insert_server_alarm(&self.qrd, qrd::ALARM_WEB_SESSION, &info).await;
    }
}

/// Returns when this server is asked to stop.
async fn server_stops() {
    let mut rx = STOPPING.subscribe();
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            // The sender is a static: this does not happen.
            std::future::pending::<()>().await;
        }
    }
}

/// What a device's refusal means, for the log: one of the kinds clients are known to send. Its
/// own words are not written down, as a changed client could put anything there.
///
/// 把被控端的拒绝理由归为已知的几种，写进日志。不写原文：改过的客户端可以在里面放任何内容。
fn refusal_kind(reason: &str) -> &'static str {
    const KINDS: [(&str, &str); 7] = [
        (
            "turned off on this device",
            "browser control is off on the device",
        ),
        ("no server key configured", "the device has no server key"),
        ("already used", "the ticket was used before"),
        ("expired", "the ticket is too old, or a clock is wrong"),
        ("too far in the future", "a clock is wrong"),
        ("bad signature", "the device has another server's key"),
        ("for another device", "the ticket is for another device"),
    ];
    let known = KINDS.iter().find(|(text, _)| reason.contains(text));
    match known {
        Some((_, kind)) => kind,
        None if reason.starts_with("web ticket:") => "the device cannot read the ticket",
        None => "unknown reason",
    }
}

/// The relay to propose: of those that answer, the nearest to this server, which
/// is the one on this host if there is one.
///
/// 推荐给对方的中继：在有应答的中继里取离本服务端最近的；本机上有中继时就是它。
fn pick_relay() -> Option<String> {
    let online = crate::relays::snapshot().online;
    let ms: HashMap<String, u32> = crate::relays::entries()
        .into_iter()
        .filter_map(|e| Some((e.addr?, e.health.tcp_ms?)))
        .collect();
    online
        .into_iter()
        .min_by_key(|a| ms.get(a).copied().unwrap_or(u32::MAX))
}

/// Addresses no relay can have, whatever a name resolves to; and loopback while
/// the relay's runtime console is on, because the relay takes connections from
/// there for commands (`relay_server::handle_connection`).
///
/// 无论名字解析成什么，中继都不可能在这些地址上。中继的运行时控制台打开时，回环地址也不能用：
/// 中继会把从那里来的连接当成命令。
fn may_dial(ip: IpAddr, console: bool) -> bool {
    let ip = switches::canonical_ip(ip);
    let never = match ip {
        IpAddr::V4(v) => {
            v.is_unspecified() || v.is_link_local() || v.is_multicast() || v.octets()[0] >= 240
        }
        IpAddr::V6(v) => {
            v.is_unspecified() || v.is_multicast() || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    };
    !never && !(console && ip.is_loopback())
}

// ------------------------------------------------------------------ messages to the page

/// Reads from a page that has nothing to send yet, until it leaves. Data before `peer` is a
/// breach of the protocol: there is no device to take it.
///
/// 在还不该收到数据的阶段读取网页，直到它离开。`peer` 之前就发数据属于违反协议：还没有设备来接收。
async fn page_quiet<S>(ws: &mut WebSocketStream<S>) -> End
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        match ws.next().await {
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                return End {
                    by: By::Page,
                    code: Some(Code::Refused),
                }
            }
            _ => return PAGE_LEFT,
        }
    }
}

async fn say<S>(ws: &mut WebSocketStream<S>, text: String) -> Result<(), End>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(OPEN_TIMEOUT, ws.send(Message::Text(text.into()))).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(PAGE_LEFT),
    }
}

async fn say_state<S>(ws: &mut WebSocketStream<S>, s: &str) -> Result<(), End>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    say(ws, json!({"t": "state", "s": s}).to_string()).await
}

async fn say_error<S>(ws: &mut WebSocketStream<S>, code: Code)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let text = json!({"t": "error", "code": code.as_str()}).to_string();
    let _ = tokio::time::timeout(GOODBYE, ws.send(Message::Text(text.into()))).await;
    goodbye(ws, code.as_str()).await;
}

/// Closes with `reason`; whoever does not read it is cut off all the same.
///
/// 带 `reason` 关闭；对方不读，到时也照样断开。
async fn goodbye<S>(ws: &mut WebSocketStream<S>, reason: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let code = if reason.is_empty() {
        CloseCode::Normal
    } else {
        CloseCode::Policy
    };
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    let _ = tokio::time::timeout(GOODBYE, ws.close(Some(frame))).await;
}

// ------------------------------------------------------------------ copying

/// The length prefix of `hbb_common::bytes_codec`: the two low bits of the first
/// byte say how many more follow, the rest is the length, little endian.
///
/// `hbb_common::bytes_codec` 的长度前缀：首字节最低两位表示后面还有几个字节，其余是长度，小端序。
fn frame_head(n: usize) -> ([u8; 4], usize) {
    let used = match n {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3f_ffff => 3,
        _ => 4,
    };
    (((n as u32) << 2 | (used as u32 - 1)).to_le_bytes(), used)
}

/// Writes one frame to the relay. One larger than [`MAX_BROWSER_FRAME`] is refused, not cut.
///
/// 向中继写一帧。超过 [`MAX_BROWSER_FRAME`] 的直接拒绝，不截断。
async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> std::io::Result<()> {
    if data.len() > MAX_BROWSER_FRAME {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let (head, used) = frame_head(data.len());
    // One write: a small frame is then one packet.
    let mut out = BytesMut::with_capacity(used + data.len());
    out.extend_from_slice(&head[..used]);
    out.extend_from_slice(data);
    w.write_all(&out).await
}

/// The length of the next frame; `None` at the end of the stream or when it is
/// over [`MAX_DEVICE_FRAME`]. Reserves nothing.
///
/// 读下一帧的长度；流结束或超过上限都返回 `None`。不预留内存。
async fn read_head<R: AsyncRead + Unpin>(r: &mut R) -> Option<usize> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b[..1]).await.ok()?;
    let more = (b[0] & 3) as usize;
    r.read_exact(&mut b[1..=more]).await.ok()?;
    let n = (u32::from_le_bytes(b) >> 2) as usize;
    if n > MAX_DEVICE_FRAME {
        log::warn!("browser session: the device announced a frame of {n} bytes");
        return None;
    }
    Some(n)
}

/// Copies frames both ways until one side ends or breaks a rule. Each direction
/// handles one piece at a time and waits until it is taken; nothing is queued
/// or dropped. `mid_frame` is set while the browser has part of a frame. `meter` is told of
/// everything passed on. Without anything from the device for `first`, it ends with
/// [`Code::NoLink`].
///
/// 双向搬运，直到任一方结束或违反规则。每个方向一次只处理一块，等对方收下再读下一块，
/// 不排队也不丢弃。浏览器只收到半帧时 `mid_frame` 为真。转过去的字节都告诉 `meter`。
/// 超过 `first` 仍没有收到被控端的任何数据，就以 [`Code::NoLink`] 结束。
async fn bridge<S>(
    ws: &mut WebSocketStream<S>,
    relay: TcpStream,
    mid_frame: &AtomicBool,
    meter: &Meter<'_>,
    first: Duration,
) -> End
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut to_page, mut from_page) = ws.split();
    let (mut from_dev, mut to_dev) = relay.into_split();
    let heard = AtomicBool::new(false);
    let up = async {
        while let Some(Ok(m)) = from_page.next().await {
            match m {
                Message::Binary(b) => {
                    if write_frame(&mut to_dev, &b).await.is_err() {
                        return By::Device;
                    }
                    meter.add(b.len());
                }
                Message::Ping(_) | Message::Pong(_) => {}
                // After `peer` the page sends frames only.
                _ => break,
            }
        }
        By::Page
    };
    let down = async {
        let mut ping = tokio::time::interval(PING_EVERY);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping.tick().await;
        loop {
            let n = {
                // `read_head` is not cancel-safe, so it is kept across pings.
                let head = read_head(&mut from_dev);
                tokio::pin!(head);
                loop {
                    tokio::select! {
                        n = &mut head => break n,
                        _ = ping.tick() => {
                            if to_page.send(Message::Ping(Bytes::new())).await.is_err() {
                                return By::Page;
                            }
                        }
                    }
                }
            };
            let Some(mut left) = n else {
                return By::Device;
            };
            heard.store(true, Ordering::Relaxed);
            let mut op = OpData::Binary;
            loop {
                let mut piece = BytesMut::zeroed(left.min(CHUNK));
                if from_dev.read_exact(&mut piece).await.is_err() {
                    return By::Device;
                }
                left -= piece.len();
                meter.add(piece.len());
                mid_frame.store(left > 0, Ordering::Relaxed);
                let f = Frame::message(piece.freeze(), OpCode::Data(op), left == 0);
                if to_page.send(Message::Frame(f)).await.is_err() {
                    return By::Page;
                }
                if left == 0 {
                    break;
                }
                op = OpData::Continue;
            }
        }
    };
    let unheard = async {
        tokio::time::sleep(first).await;
        if heard.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(up, down);
    let by = tokio::select! {
        // A device that ends a session says why and closes. While the page is slow to take that,
        // the page's own frames already fail: that must not cut the device's last words off.
        // 被控端结束会话时先说明原因再关闭。网页收得慢时，网页发往设备的数据会先失败，此时不能把
        // 设备最后说的话截掉。
        by = &mut up => match by {
            By::Device => tokio::time::timeout(LAST_FRAMES, &mut down)
                .await
                .unwrap_or(By::Device),
            by => by,
        },
        by = &mut down => by,
        _ = unheard => By::Server,
    };
    // The device never came, or the relay closed at once.
    let never = by != By::Page && !heard.load(Ordering::Relaxed);
    End {
        by,
        code: never.then_some(Code::NoLink),
    }
}

/// Warns at start-up about settings that make every browser session fail.
pub(crate) fn warn_at_start(has_key: bool) {
    if !has_key {
        log::error!(
            "browser entrance: this server has no key (id_ed25519); browser sessions need one"
        );
    }
    if crate::relays::snapshot().effective.is_empty() {
        log::error!(
            "browser entrance: no relay is listed (-r or the console's relay page); every browser \
             session will fail with relay_not_listed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{bytes_codec::BytesCodec, tokio_util::codec::Encoder};

    /// The prefix written here is the one the devices' codec writes and reads.
    #[tokio::test]
    async fn frame_heads_match_the_codec() {
        for n in [0usize, 1, 0x3f, 0x40, 0x3fff, 0x4000, 0x3f_ffff, 0x40_0000] {
            let mut theirs = BytesMut::new();
            BytesCodec::new()
                .encode(Bytes::from(vec![7u8; n]), &mut theirs)
                .unwrap();
            let (head, used) = frame_head(n);
            assert_eq!(&theirs[..theirs.len() - n], &head[..used], "{n}");
            assert_eq!(read_head(&mut &theirs[..]).await, Some(n));
        }
        // Over the limit: refused from the head alone.
        let (head, _) = frame_head(MAX_DEVICE_FRAME + 1);
        assert_eq!(read_head(&mut &head[..]).await, None);
        assert_eq!(read_head(&mut &[0xffu8; 4][..]).await, None);
    }

    async fn hub(limits: WebLimits) -> (tempfile::TempDir, Arc<Hub>) {
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = crate::database::Database::open(
            url.to_str().unwrap(),
            crate::database::OpenMode::Create,
        )
        .await
        .unwrap();
        (dir, Hub::new(WebMatch::for_test(db), limits))
    }

    fn limits() -> WebLimits {
        WebLimits {
            conns: 8,
            sessions: 3,
            per_account: 2,
            per_ip: 2,
            connect_per_min: 2,
            files: 0,
            files_per_day: 1000,
        }
    }

    fn ask(kind: Kind, session: &str, target: &str) -> Cid {
        Cid {
            at: Instant::now(),
            session: session.into(),
            target: target.into(),
            page_pk: [1; 32],
            kind,
        }
    }

    #[test]
    fn refusals_by_kind() {
        let k = refusal_kind;
        assert!(k("Browser control is turned off on this device").contains("off"));
        assert!(k("web ticket: already used").contains("used before"));
        assert!(k("web ticket: bad signature").contains("another server"));
        assert!(k("web ticket: truncated").contains("cannot read"));
        for theirs in ["", "my own words", "web ticket"] {
            assert_eq!(k(theirs), "unknown reason");
        }
    }

    /// One of the two sides is not let in at the relay: either the device never comes, or the
    /// relay closes this server's side at once. The page is told soon, and the same in both cases.
    #[tokio::test]
    async fn no_device_at_the_relay() {
        use hbb_common::tokio::net::TcpListener;
        for closed in [false, true] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (dev, _) = l.accept().await.unwrap();
            let dev = (!closed).then_some(dev);
            let (a, _page) = tokio::io::duplex(1024);
            let mut srv = WebSocketStream::from_raw_socket(a, Role::Server, None).await;
            let (mid, meter) = (AtomicBool::new(false), Meter::default());
            let first = Duration::from_millis(200);
            let copy = bridge(&mut srv, relay, &mid, &meter, first);
            let end = tokio::time::timeout(Duration::from_secs(5), copy).await;
            assert_eq!(end.expect("told in time").code, Some(Code::NoLink));
            drop(dev);
        }
        // Long before the page's own limit for a step (20 s) and the relay's (30 s).
        assert!(FIRST_FRAME <= Duration::from_secs(15));
    }

    /// Once something came, silence is the page's to judge.
    #[tokio::test]
    async fn a_device_that_was_heard_may_be_silent() {
        use hbb_common::tokio::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut dev, _) = l.accept().await.unwrap();
        let (a, _page) = tokio::io::duplex(1024);
        let mut srv = WebSocketStream::from_raw_socket(a, Role::Server, None).await;
        write_frame(&mut dev, b"hello").await.unwrap();
        let (mid, meter) = (AtomicBool::new(false), Meter::default());
        let copy = bridge(&mut srv, relay, &mid, &meter, Duration::from_millis(200));
        let end = tokio::time::timeout(Duration::from_millis(800), copy).await;
        assert!(end.is_err(), "{end:?}");
    }

    /// What the device does after its last words.
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        /// Closes its sending side and reads on until the other side closes, 5 seconds at most.
        /// Devices from b79 on read first and close their sending side only when time is up.
        Reads,
        /// The same, but gone after 100 ms: a device that has run out of time.
        ReadsBriefly,
        /// Closes at once, with the page's data unread.
        Closes,
        /// Cuts the connection off: a reset, and what is not sent yet is dropped, on any system.
        Resets,
    }

    /// The device sends a frame of `first` bytes and then its last words, while the page still
    /// sends and is slow to read. What the page gets of it.
    async fn last_words(first: usize, then: Then) -> (End, Vec<usize>) {
        use hbb_common::tokio::{io::AsyncReadExt, net::TcpListener};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut dev, _) = l.accept().await.unwrap();
        // The page's side takes little at a time.
        let (a, b) = tokio::io::duplex(1024);
        let mut srv = WebSocketStream::from_raw_socket(a, Role::Server, None).await;
        let page = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        let (mut out, mut inp) = page.split();
        let mid = AtomicBool::new(false);
        // The page's side is closed with the session, as in `session`. Without that a page that
        // did not get the last words would wait for ever.
        let copy = async {
            let end = bridge(&mut srv, relay, &mid, &Meter::default(), FIRST_FRAME).await;
            drop(srv);
            end
        };
        let device = async {
            write_frame(&mut dev, &vec![1u8; first]).await.unwrap();
            let hasty = matches!(then, Then::Closes | Then::Resets);
            if hasty {
                // Something of the page's is there, unread.
                dev.readable().await.unwrap();
            }
            write_frame(&mut dev, b"why").await.unwrap();
            if then == Then::Resets {
                dev.set_zero_linger().unwrap();
            }
            if !hasty {
                dev.shutdown().await.unwrap();
                let read_on = async {
                    let mut some = [0u8; 4096];
                    while matches!(dev.read(&mut some).await, Ok(n) if n > 0) {}
                };
                let ms = if then == Then::Reads { 5000 } else { 100 };
                let _ = tokio::time::timeout(Duration::from_millis(ms), read_on).await;
            }
            drop(dev);
        };
        let sender = async {
            // Until the server's side of it is gone.
            for _ in 0..200 {
                if out
                    .send(Message::Binary(vec![2u8; 4096].into()))
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            std::future::pending::<()>().await;
        };
        let reader = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut got = Vec::new();
            while let Some(Ok(m)) = inp.next().await {
                if let Message::Binary(b) = m {
                    let last = b.as_ref() == b"why";
                    got.push(b.len());
                    if last {
                        return got;
                    }
                }
            }
            got
        };
        let all = async {
            tokio::select! {
                (end, got, _) = async { tokio::join!(copy, reader, device) } => (end, got),
                _ = sender => unreachable!(),
            }
        };
        tokio::time::timeout(Duration::from_secs(20), all)
            .await
            .unwrap()
    }

    /// What the device said last arrives.
    #[tokio::test]
    async fn the_last_frame_gets_through() {
        let (end, got) = last_words(200_000, Then::Reads).await;
        assert_eq!(got, [200_000, 3]);
        assert_eq!((end.by, end.code), (By::Device, None));
    }

    /// The device is gone while the page still has to take what it said: the page's frames then
    /// fail first, and that must not end the session before the rest is passed on.
    ///
    /// 网页还没收完，设备就已关闭：这时网页发往设备的数据先失败，不能因此提前结束，剩下的要送完。
    #[tokio::test]
    async fn the_last_frame_gets_through_after_the_device_has_gone() {
        // Small enough to be with the server before the device goes.
        let (end, got) = last_words(32 * 1024, Then::ReadsBriefly).await;
        assert_eq!(got, [32 * 1024, 3]);
        assert_eq!((end.by, end.code), (By::Device, None));
    }

    /// A device that is cut off ends the session at once, whether or not its last words arrive.
    #[tokio::test]
    async fn a_reset_by_the_device_ends_the_session() {
        for _ in 0..5 {
            let t = Instant::now();
            let (end, _) = last_words(200_000, Then::Resets).await;
            assert_eq!(end.by, By::Device);
            assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        }
    }

    /// Why devices read on (doc 70 §10): Linux drops what is still to be sent when a socket is
    /// closed with unread data. Other systems do not, so this is run by hand, on Linux:
    /// `cargo test --lib last_words_said_in_haste -- --ignored`
    ///
    /// 被控端为什么要继续读（设计 70 §10）：套接字里还有未读数据时关闭，Linux 会丢掉尚未发出的内容。
    /// 其他系统不会，所以只在 Linux 上手工运行。
    #[tokio::test]
    #[ignore = "depends on the kernel; run by hand on Linux"]
    async fn last_words_said_in_haste_are_lost() {
        let mut lost = 0;
        let mut longest = Duration::ZERO;
        for _ in 0..20 {
            let t = Instant::now();
            let (end, got) = last_words(200_000, Then::Closes).await;
            assert_eq!(end.by, By::Device);
            longest = longest.max(t.elapsed());
            lost += usize::from(got.last() != Some(&3));
        }
        println!("lost {lost} of 20; the longest session took {longest:?}");
        assert!(lost > 0, "all 20 arrived");
    }

    #[tokio::test]
    async fn sessions_cut_off_get_an_end_once() {
        let (_d, db) = database::tests::temp_db().await;
        let (tag, n) = close_interrupted_in(&db).await.unwrap();
        assert_eq!(n, 0);
        let row = |name: &str, event: &str, srv: &str| {
            let info = json!({"session": name, "event": event, "srv": srv, "user": "u", "secs": 0});
            (info.to_string(), format!("{name}{event}"))
        };
        let rows = [
            row("a", "start", &tag),
            row("a", "end", &tag),
            row("b", "start", &tag),
            // Another server's, and one from before the mark.
            row("c", "start", "other"),
            (
                "{\"session\":\"d\",\"event\":\"start\"}".to_owned(),
                "d".to_owned(),
            ),
            ("not json".to_owned(), "e".to_owned()),
        ];
        db.with_conn(move |mut c| async move {
            for (info, nonce) in rows {
                sqlx::query(
                    "insert into audit_alarm(device_id, typ, info, nonce) values('', 2025, ?, ?)",
                )
                .bind(info)
                .bind(nonce)
                .execute(c.deref_mut())
                .await?;
            }
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(close_interrupted_in(&db).await.unwrap(), (tag.clone(), 1));
        let info: String = db
            .with_conn(|mut c| async move {
                Ok(
                    sqlx::query_scalar("select info from audit_alarm order by id desc limit 1")
                        .fetch_one(c.deref_mut())
                        .await?,
                )
            })
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&info).unwrap();
        assert_eq!(v["session"], "b");
        assert_eq!(
            (&v["event"], &v["reason"]),
            (&json!("end"), &json!("server_interrupted"))
        );
        assert!(v["secs"].is_null());
        assert_eq!(close_interrupted_in(&db).await.unwrap(), (tag, 0));
    }

    #[tokio::test]
    async fn a_cid_works_once_in_time_for_its_sign_in() {
        let (_d, h) = hub(limits()).await;
        let put = || h.put(ask(Kind::Screen, "s1", "123456789"));
        let c = put();
        assert!(h.take(&c, "s2").is_none(), "another sign-in");
        assert!(h.take(&c, "s1").is_some(), "which did not use it up");
        assert!(h.take(&c, "s1").is_none(), "used");
        let c = put();
        h.age_cids(CID_TTL - Duration::from_secs(2));
        assert!(h.take(&c, "s1").is_some(), "still in time");
        let c = put();
        h.age_cids(CID_TTL);
        assert!(h.take(&c, "s1").is_none(), "too late");
        assert!(lock(&h.cids).is_empty());
    }

    #[tokio::test]
    async fn places_are_limited_and_come_back() {
        let (_d, h) = hub(limits()).await;
        let admit = |h: &Arc<Hub>, name: &str, account: &[u8], ip| {
            let r = h.admit(name, account, ip, &ask(Kind::Screen, "s", "1"));
            r.ok()
        };
        let ip = |n: u8| IpAddr::from([203, 0, 113, n]);
        let a = admit(&h, "1", b"a", ip(1)).unwrap();
        let _b = admit(&h, "2", b"a", ip(2)).unwrap();
        assert!(admit(&h, "3", b"a", ip(3)).is_none(), "per account");
        let c = admit(&h, "4", b"b", ip(1)).unwrap();
        assert!(admit(&h, "5", b"c", ip(4)).is_none(), "in all");
        drop(a);
        let _d2 = admit(&h, "6", b"c", ip(1)).unwrap();
        drop(c);
        let _e = admit(&h, "7", b"d", ip(1)).unwrap();
        assert_eq!(h.sessions(), 3);
        // One address, whatever the account; IPv6 counts by network.
        let (_d, h) = hub(limits()).await;
        let v6 = |s: &str| s.parse().unwrap();
        let _a = admit(&h, "1", b"a", v6("2001:db8::1")).unwrap();
        let _b = admit(&h, "2", b"b", v6("2001:db8::2")).unwrap();
        assert!(admit(&h, "3", b"c", v6("2001:db8::3")).is_none());
        assert!(admit(&h, "3", b"c", v6("2001:db8:1::3")).is_some());
        // Memory bounds the number whatever is configured.
        let (_d, h) = hub(WebLimits {
            sessions: 1_000_000,
            ..limits()
        })
        .await;
        assert_eq!(h.limits.sessions * SESSION_MEM, MEM_TOTAL);
    }

    /// Doc 71 §6.7: file connections have limits of their own and need a screen session that got
    /// through, of the same sign-in to the same device.
    #[tokio::test]
    async fn file_connections_go_with_a_screen_session() {
        let ip = IpAddr::from([203, 0, 113, 1]);
        let of = |h: &Arc<Hub>, name: &str, account: &[u8], c: Cid| h.admit(name, account, ip, &c);
        let files = |s, t| ask(Kind::Files, s, t);
        let screen = |s, t| ask(Kind::Screen, s, t);
        let why = |r: Result<_, Code>| r.map(|_: (Slot, _)| ()).unwrap_err();

        let (_d, off) = hub(limits()).await;
        let (s, _r) = of(&off, "s", b"a", screen("s1", "1")).unwrap();
        s.opened();
        assert_eq!(why(of(&off, "f", b"a", files("s1", "1"))), Code::FilesOff);

        let (_d, h) = hub(WebLimits {
            files: 2,
            ..limits()
        })
        .await;
        assert_eq!(why(of(&h, "f", b"a", files("s1", "1"))), Code::NoSession);
        let (s1, _r) = of(&h, "s1", b"a", screen("s1", "1")).unwrap();
        let too_early = of(&h, "f", b"a", files("s1", "1"));
        assert_eq!(why(too_early), Code::NoSession, "not through yet");
        s1.opened();
        for (s, t) in [("s1", "2"), ("s2", "1")] {
            let r = of(&h, "f", b"a", files(s, t));
            assert_eq!(why(r), Code::NoSession, "{s} {t}");
        }
        let (f1, mut told1) = of(&h, "f1", b"a", files("s1", "1")).unwrap();
        assert!(told1.try_recv().is_err());
        // It takes no place from the screens: two of an account and of an address still fit.
        let (s2, _r) = of(&h, "s2", b"a", screen("s2", "1")).unwrap();
        assert_eq!((h.sessions(), h.count(Kind::Files)), (2, 1));
        // Another sign-in does not push it out.
        s2.opened();
        assert_eq!(why(of(&h, "f2", b"a", files("s2", "1"))), Code::Busy);
        assert!(told1.try_recv().is_err());
        // The same one does, and what the old one leaves behind does not touch the new one.
        let (_f3, mut told3) = of(&h, "f3", b"a", files("s1", "1")).unwrap();
        assert_eq!(told1.try_recv(), Ok(Code::Replaced));
        drop(f1);
        assert_eq!(h.count(Kind::Files), 1);
        // Gone with its screen session, not with anybody else's.
        s2.over();
        assert!(told3.try_recv().is_err());
        s1.over();
        assert_eq!(told3.try_recv(), Ok(Code::NoSession));
        let over = of(&h, "f4", b"a", files("s1", "1"));
        assert_eq!(
            why(over),
            Code::NoSession,
            "while the page is still being told"
        );
    }

    /// Two screens of one sign-in on one device: the file connection stays until the last one ends.
    #[tokio::test]
    async fn the_last_screen_takes_the_files_with_it() {
        let (_d, h) = hub(WebLimits {
            files: 1,
            ..limits()
        })
        .await;
        let ip = |n: u8| IpAddr::from([203, 0, 113, n]);
        let go = |name: &str, account: &[u8], kind, session: &str| {
            let r = h.admit(name, account, ip(account[0]), &ask(kind, session, "1"));
            r.map(|(slot, told)| {
                slot.opened();
                (slot, told)
            })
        };
        let (a, _r) = go("a", b"a", Kind::Screen, "s").unwrap();
        let (b, _r) = go("b", b"a", Kind::Screen, "s").unwrap();
        let (_f, mut told) = go("f", b"a", Kind::Files, "s").unwrap();
        // All places taken, whoever asks.
        let (_c, _r) = go("c", b"c", Kind::Screen, "t").unwrap();
        assert_eq!(go("g", b"c", Kind::Files, "t").err(), Some(Code::Busy));
        drop(a);
        assert!(told.try_recv().is_err());
        drop(b);
        assert_eq!(told.try_recv(), Ok(Code::NoSession));
    }

    #[tokio::test]
    async fn an_accounts_files_are_counted_by_the_day() {
        let (_d, h) = hub(WebLimits {
            files: 1,
            ..limits()
        })
        .await;
        let day = |d| chrono::NaiveDate::from_ymd_opt(2026, 12, d).unwrap();
        assert_eq!(h.moved_on(day(1), b"a", 600), 600);
        assert_eq!(h.moved_on(day(1), b"b", 1), 1);
        assert_eq!(h.moved_on(day(1), b"a", 600), 1200);
        assert_eq!(h.moved_on(day(2), b"a", 1), 1, "a new day");
        assert_eq!(h.moved_on(day(2), b"a", u64::MAX), u64::MAX);

        // Coming back does not start the count again; another account has its own.
        let ip = IpAddr::from([203, 0, 113, 1]);
        let (s, _r) = h
            .admit("s", b"c", ip, &ask(Kind::Screen, "s", "1"))
            .unwrap();
        s.opened();
        let meter = Meter {
            files: Some((&h, b"c")),
            ..Default::default()
        };
        meter.add(999);
        assert!(h.may_move(b"c"));
        meter.add(1);
        assert_eq!(meter.bytes(), Some(1000));
        meter.full.notified().await;
        let r = h.admit("f", b"c", ip, &ask(Kind::Files, "s", "1"));
        assert_eq!(r.err().unwrap(), Code::Quota);
        assert!(h.may_move(b"d"));
        // A screen session is not counted.
        let m = Meter::default();
        m.add(5000);
        assert_eq!(m.bytes(), None);
    }

    #[tokio::test]
    async fn files_and_screens_share_the_memory() {
        for (files, want) in [(0, 0), (4, 4), (1_000_000, 64)] {
            let (_d, h) = hub(WebLimits {
                sessions: 1_000_000,
                files,
                ..limits()
            })
            .await;
            assert_eq!(h.limits.files, want);
            assert_eq!((h.limits.sessions + want) * SESSION_MEM, MEM_TOTAL);
        }
    }

    #[test]
    fn addresses_never_dialled() {
        let d = |s: &str, console| may_dial(s.parse().unwrap(), console);
        for bad in [
            "0.0.0.0",
            "::",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!d(bad, false), "{bad}");
        }
        assert!(d("198.51.100.7", true));
        assert!(d("127.0.0.1", false));
        for lo in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(!d(lo, true), "{lo}");
        }
    }
}
