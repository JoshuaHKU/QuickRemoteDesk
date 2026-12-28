//! One session with one device, from the server-signed key to the end.
//!
//! A state machine without I/O or a clock: the page hands in frames, input and the time, and carries
//! out the [`Action`]s it gets back. The steps are `SignedId` (check the device's key), `Hash`
//! (encrypted; wait for the challenge), `Login`, `Asking` (the user is asked for something) and
//! `Active`; `Closed` is final.
//!
//! What must hold:
//! - Nothing goes out before the device has proved the key that the server vouched for, and after
//!   that only the answer to the handshake is in the clear.
//! - A frame that is too large for the step, does not open or does not parse ends the session. A
//!   message that has no place in the step is passed over.
//! - The device's words are data: cut, without control characters, and shown as plain text. Before
//!   it has let us in, the page only shows why it refused or closed.
//!
//! 与一台设备的一次会话，从服务器签名的公钥开始到结束。
//!
//! 不做 I/O、不读时钟的状态机：网页送入收到的帧、输入和时间，并执行返回的 [`Action`]。各步骤依次是
//! `SignedId`（核对设备公钥）、`Hash`（已加密，等对方的挑战）、`Login`、`Asking`（正在问用户）、
//! `Active`；`Closed` 是终点。
//!
//! 必须成立：
//! - 设备证明持有服务器担保的那把密钥之前，什么都不发；之后也只有握手应答是明文。
//! - 帧超过当前步骤允许的大小、解不开或无法解析，就结束会话；当前步骤用不到的消息直接略过。
//! - 对方的文字只当数据：截断、去掉控制字符、按纯文本显示。对方放行之前，网页只显示它拒绝或关闭的原因。

use crate::{
    files::{self, FileEvent, Files},
    gesture::{Act, Feedback, Gesture, Mode, Phase, Point},
    input::{Input, Key, Local, Rect},
    limits,
    pace::PING_MOVING,
    soft::{row_key, Do, Soft, Sticky},
    text,
    typing::{Piece, Typing},
    video::{Codecs, Out, Video, Wait},
    viewport::{Report, Viewport},
};
use qrd_e2e::{Error, PageKey};
use qrd_keymap::Platform;
use qrd_proto::{
    message::{option_message::BoolOption, permission_info::Permission, *},
    protobuf::{EnumOrUnknown, Message as _},
};
use rand_core::CryptoRngCore;
use std::{collections::VecDeque, rc::Rc};
use zeroize::Zeroizing;

/// Protocol version told to the device (`PROTOCOL_VERSION` in client/src/common.rs).
const PROTOCOL_VERSION: &str = "1.9.0";
/// `LoginRequest.qrd_caps`: this controller reports held keys and buttons.
const CAP_HELD: u32 = 2;
/// Each step of the handshake and the login has to come within this time.
const STEP_TIMEOUT: u64 = 20_000;
/// Nothing at all from the device for this long: the connection is dead.
const SILENCE_TIMEOUT: u64 = 30_000;
/// Nothing for so long is worth a word, two answers to `PING_EVERY` and a little more. Nothing else
/// changes: a large picture on a slow network looks the same, as only whole messages count.
/// 这么久没有收到数据就提示一句（两次探测加余量），别的都不变：只有收完整条消息才算收到，慢网络上的
/// 一幅大画面看起来也是这样。
const SLOW_AFTER: u64 = 7000;
/// From here on it is taken for a break: input stops, so that none of it is done all at once later.
/// 到这时就当作断了：停止发送操作，免得恢复后一股脑执行。
const STALLED_AFTER: u64 = 15_000;
/// Ticks this far apart: the page did not run in between, so it knows nothing about that time.
const TICK_GAP: u64 = 2000;
/// The relay drops a connection that is quiet for 30 s; this keeps it busy.
const PING_EVERY: u64 = 3000;
/// How long a connection may take to show that it is there after the page was hidden for at least
/// as long, when no picture is on its way; and while there may be a large one before the answer.
/// 页面在后台待够这么久再回来，已没有画面在途，回应应当很快；否则回应前面可能还排着一幅大画面，多等
/// 一会儿。
const CHECK_BACK: u64 = 5000;
pub const CHECK_BUSY: u64 = 10_000;
const CHECK_OLD: u64 = 500;
const HELD_EVERY: u64 = 1000;
/// "Lock and disconnect" (doc 71 §3.2): how long the device may take to look whether it is locked.
const LOCK_ANSWER: u64 = 6000;
/// It answers one request in five seconds; a little more, so that a second one is not refused.
const LOCK_APART: u64 = 5200;
/// A device that cannot tell is left this long after the key was sent.
const LOCK_OLD: u64 = 1000;
/// How long the device may take to answer a request for a file connection.
const GRANT_ANSWER: u64 = 8000;
/// A token is a few dozen bytes.
const TOKEN_MAX: usize = 256;
const MAX_DISPLAYS: usize = 32;
const CURSOR_SIDE: i32 = 512;
const CURSORS: usize = 256;
const CURSOR_BYTES: usize = 16 * 1024 * 1024;
/// A text just pasted there comes back as the device's own news for so long.
const ECHO_FOR: u64 = 3000;
/// Text of the other side shown to the user is cut here.
const SHOWN_TEXT: usize = 500;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Quality {
    Low,
    #[default]
    Balanced,
    Best,
}

impl Quality {
    fn to_message(self) -> ImageQuality {
        match self {
            Quality::Low => ImageQuality::Low,
            Quality::Balanced => ImageQuality::Balanced,
            Quality::Best => ImageQuality::Best,
        }
    }
}

/// Physical pixels of the canvas.
pub type Size = (u32, u32);

/// How a picture was looked at.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ViewState {
    /// Its number, width and height.
    pub display: (usize, i32, i32),
    pub view: [f64; 5],
}

pub struct Config {
    pub server_pk: [u8; 32],
    pub target: String,
    /// Both from the server's `peer` message.
    pub signed_device: Vec<u8>,
    pub nonce: [u8; 16],
    /// Shown on the device; the account comes from the ticket.
    pub name: String,
    pub local: Local,
    pub codecs: Codecs,
    pub quality: Quality,
    /// Frames per second at most.
    pub fps: u32,
    /// On a slow connection the picture keeps its size and gets slower instead.
    pub keep_resolution: bool,
    /// The user only wants to look. Part of the login, so that a reconnect does not begin with
    /// input allowed.
    /// 用户选了仅观看。随登录请求一起发，自动重连时不会先变成可操作。
    pub view_only: bool,
    /// How fingers are understood; `None`: this is used with a mouse.
    pub touch: Option<Mode>,
    pub view: Size,
    /// How the last connection was looking at its picture, see [`Session::view_state`].
    pub kept: Option<ViewState>,
    /// The display to start with; after a reconnect, the one last looked at.
    pub display: usize,
    pub swap: bool,
    /// Whether texts go between the clipboards.
    pub clipboard: bool,
    /// This is a connection for files only, with the token the device gave to the session with the
    /// screen. It never shows, asks or operates anything.
    ///
    /// 这是只传文件的连接，带着设备发给画面会话的令牌；它不显示画面、不询问、不发任何操作。
    pub files: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Display {
    pub name: String,
    pub width: i32,
    pub height: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub id: u64,
    /// Another one for every picture received: a device may use an `id` again.
    pub serial: u32,
    pub hot: (i32, i32),
    pub size: (i32, i32),
    pub rgba: Rc<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// `again`: the last one was wrong.
    Password {
        again: bool,
    },
    TwoFactor {
        again: bool,
    },
    /// Someone at the device has to accept; nothing to type here.
    Accept,
}

/// What the device may take away and give back during a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permit {
    Input,
    Clipboard,
}

/// What to tell about the picture just now, the most important alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Fine,
    /// Nothing received for so many seconds; input still goes out.
    Slow(u32),
    /// The same, and input is paused.
    Stalled(u32),
    /// A new picture is due: just now, or for a while.
    Picture,
    PictureLong,
    /// The decoder was stuck and is being replaced.
    Decoder,
}

/// What the page has to do, see [`Session::take`].
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// To the socket, one binary message each, in this order.
    Send(Vec<u8>),
    /// Logged in.
    Active {
        host: String,
        platform: String,
    },
    Displays {
        list: Vec<Display>,
        current: usize,
    },
    Configure(String),
    Decode {
        key: bool,
        data: Vec<u8>,
    },
    ResetDecoder,
    Cursor(Cursor),
    Clipboard(String),
    Ask(Ask),
    Permission(Permit, bool),
    Rtt(u32),
    /// A short message by its code; the page has the words.
    Notice(&'static str),
    /// Why input does nothing at the moment: `uac` or `elevated`; empty once it works again.
    Blocked(&'static str),
    /// Each time it changes, also in its seconds.
    Status(Status),
    /// How the picture is magnified, and how far its middle is from the middle of its area in
    /// CSS pixels.
    View {
        scale: f64,
        x: f64,
        y: f64,
    },
    /// Where to draw the pointer, in CSS pixels of the picture's area. Only with [`Config::touch`].
    Pointer {
        x: f64,
        y: f64,
    },
    Feedback(Feedback),
    /// "Hold to drag" or "right-click" has ended, whoever ended it.
    HoldOff,
    RightOff,
    /// What the hidden text field has to hold now, with the cursor at its end.
    Field(String),
    /// Ctrl, Meta, Alt, Shift of the row of keys.
    Modifiers([Sticky; 4]),
    /// Characters typed, of how many; `over`: there will be no more, finished or stopped.
    Typing {
        sent: usize,
        all: usize,
        over: bool,
    },
    /// "Lock and disconnect": `done`, `sent` (a device that cannot tell), `failed`, `unsure`,
    /// `denied`. The page leaves after the first two only.
    Lock(&'static str),
    /// Whether files can be moved to and from this device now.
    FilesAllowed(bool),
    /// The answer to [`Session::ask_files`]: a token for [`Config::files`], or a code.
    Grant {
        token: Vec<u8>,
        error: &'static str,
    },
    /// On a file connection.
    File(FileEvent),
    /// Words of the device itself. Plain text, never markup.
    Say(String),
    /// The session is over and the socket is to be closed. `code` as for [`retry_after`].
    Close {
        code: &'static str,
        text: String,
    },
}

/// Where the session is; see the top of this file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    SignedId,
    Hash,
    Login,
    Asking,
    Active,
    /// Logged in for files only. Whatever belongs to a screen is for `Active`.
    Files,
    Closed,
}

/// How long to wait before trying again by itself, in ms; `None`: leave it to the user.
///
/// Only for what may be over in a moment. A refusal, a wrong signature or a device that is too
/// old stays as it is, and `expired` needs a new sign-in.
///
/// `again`: a session was running before, so a device that is offline may just be on its way back.
///
/// 多久后自动重试（毫秒）；`None` 表示交给用户。只对可能很快恢复的情况重试；被拒绝、签名不符、对方
/// 版本太旧，重试也没用；`expired` 要重新登录。
/// `again` 表示之前已经连上过，这时“离线”可能只是还没回来。
pub fn retry_after(code: &str, attempt: u32, again: bool) -> Option<u32> {
    const WAITS: [u32; 6] = [1000, 2000, 4000, 8000, 15_000, 30_000];
    match code {
        "offline" if again => Some(*WAITS.get(attempt as usize)?),
        // `not_ready`: the server has just started and not heard of the device yet.
        "network" | "timeout" | "no_link" | "busy" | "switching" | "not_ready" => {
            let w = *WAITS.get(attempt as usize)?;
            Some(if code == "busy" { w.max(5000) } else { w })
        }
        _ => None,
    }
}

/// The page's code for what went wrong with the keys. None of them is retried.
fn why(e: Error) -> &'static str {
    match e {
        Error::Signature | Error::WrongId => "bad_identity",
        Error::OldVersion => "old_version",
        Error::Malformed => "protocol",
        Error::Decrypt => "tampered",
    }
}

/// The host's refusals of browser sessions (client/src/qrd_web_host.rs, `ERR_*`) and its word that
/// somebody there stopped sharing (client/src/common.rs, `QRD_CLOSE_STOPPED_LOCALLY`), for which
/// the page has words of its own. None of them passes by waiting, so none is retried.
///
/// 被控端拒绝浏览器会话、以及有人在那台电脑上停止共享时的固定原文，网页有对应的说明。等一等并不会
/// 变，所以都不自动重试。
fn refusal(text: &str) -> Option<&'static str> {
    Some(match text {
        "Browser login refused" => "web_refused",
        "Browser control is turned off on this device" => "web_off",
        "This device only accepts listed device IDs, and a browser has none" => "web_id_list",
        "A browser can only control the screen" => "web_kind",
        "Sharing was stopped manually on the remote device" => "stopped",
        _ => return None,
    })
}

/// QRDesk there is being replaced by another process of its own, after an update or a change of the
/// user, and takes connections again in a moment (client/src/common.rs, `QRD_CLOSE_HOST_RESTARTING`).
///
/// 那台电脑上的 QRDesk 正由自己的另一个进程接替（升级或切换用户之后），马上又能连接。
const HOST_RESTARTING: &str = "qrd-host-restarting";

/// Why the device ended a connection for files: a code of its own (client/src/qrd_web_files.rs), one
/// of its fixed sentences (client/src/server/qrd_web_link.rs, connection.rs), or a reason that ends
/// any session. The page has words for every one of these.
///
/// 被控端结束传文件连接的原因：它自己的代码、几句固定原文，或适用于所有会话的原因。网页对每一种都有说明。
fn files_end(text: &str) -> &'static str {
    match text {
        "the session with the screen has ended" => "no_session",
        "another file connection has taken over" => "busy",
        "Closed manually by web console" => "console",
        _ => match files::code(text) {
            "" | "failed" => refusal(text).unwrap_or("host_closed"),
            code => code,
        },
    }
}

/// Text of the device, made harmless to show: no control characters but line breaks, and not long.
pub(crate) fn cut(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        // Marks that turn the direction of writing, and with it the sense of a line.
        .filter(|c| !matches!(*c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(SHOWN_TEXT)
        .collect()
}

fn misc(m: misc::Union) -> Message {
    let mut msg = Message::new();
    msg.set_misc(Misc {
        union: Some(m),
        ..Default::default()
    });
    msg
}

fn option(o: OptionMessage) -> Message {
    misc(misc::Union::Option(o))
}

/// What a Windows device that is not installed says about windows it has no power over. It reports
/// changes only, and not the beginning of one while its helper runs with full rights.
#[derive(Default)]
struct Obstacles {
    uac: bool,
    elevated: bool,
    helped: bool,
    told: &'static str,
}

fn yes_no(yes: bool) -> EnumOrUnknown<BoolOption> {
    if yes { BoolOption::Yes } else { BoolOption::No }.into()
}

/// Said only where it differs from what the device does anyway.
fn only(yes: bool) -> EnumOrUnknown<BoolOption> {
    if yes {
        BoolOption::Yes.into()
    } else {
        EnumOrUnknown::default()
    }
}

/// `width << 16 | height`, as `OptionMessage.qrd_view_size` wants it.
fn view_size((w, h): Size) -> i32 {
    let side = |x: u32| x.clamp(1, 32_767) as i32;
    side(w) << 16 | side(h)
}

struct Cursors {
    list: VecDeque<Cursor>,
    bytes: usize,
}

impl Cursors {
    /// The device sends a cursor once and then names it, so they are kept, up to a limit.
    fn keep(&mut self, c: Cursor) {
        self.list.retain(|x| x.id != c.id);
        self.list.push_back(c);
        self.bytes = self.list.iter().map(|x| x.rgba.len()).sum();
        while self.list.len() > CURSORS || self.bytes > CURSOR_BYTES {
            self.bytes -= self.list.pop_front().map_or(0, |x| x.rgba.len());
        }
    }
}

/// What the device said it can do, in the answer to the login. Later ones do not count.
///
/// 被控端在登录应答里声明的能力；之后再收到的不算。
#[derive(Clone, Copy, Debug, Default)]
struct Abilities {
    /// Answers [`QrdWebLock`].
    lock: bool,
    /// Takes files, as far as its switches were on when we logged in.
    files: bool,
    /// Gives files as well. Said apart: b81 only takes them.
    fetch: bool,
}

impl Abilities {
    fn read(additions: &str) -> Self {
        let v: serde_json::Value = serde_json::from_str(additions).unwrap_or_default();
        let f = &v["qrd_web_files"];
        let files = f["v"] == 1 && f["on"] == true;
        Self {
            lock: v["qrd_web_lock"] == 1,
            files,
            fetch: files && f["fetch"] == true,
        }
    }
}

/// A request to lock that has not been answered.
struct Lock {
    at: u64,
    sent: bool,
}

/// For the details of the connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub codec: &'static str,
    /// Since the session began.
    pub pictures: u64,
    pub bytes: u64,
    pub queue: u32,
    pub restarts: u32,
    pub platform: String,
    pub version: String,
}

/// See the top of this file. `now` is in milliseconds throughout and should never go back.
pub struct Session<R> {
    cfg: Config,
    rng: R,
    page_key: PageKey,
    step: Step,
    step_at: u64,
    device_pk: Option<[u8; 32]>,
    crypto: Option<qrd_e2e::Session>,
    login: Option<LoginRequest>,
    hash: Hash,
    session_id: u64,
    heard_at: u64,
    /// As `heard_at`, but not before the page was last hidden or asleep.
    quiet_from: u64,
    /// Since when, and for how long, an answer to [`Session::check`] is waited for.
    checked: Option<(u64, u64)>,
    ticked_at: u64,
    /// Input is held back, see [`STALLED_AFTER`]. Only something received ends it.
    paused: bool,
    status: Status,
    pinged_at: u64,
    held_at: u64,
    report: Report,
    view: Viewport,
    gesture: Gesture,
    soft: Soft,
    typing: Option<Typing>,
    /// What the page was last told of them.
    told: (f64, (f64, f64), (f64, f64), [Sticky; 4]),
    can: Abilities,
    lock: Option<Lock>,
    /// When the device was last asked to lock.
    locked_at: Option<u64>,
    peer: (String, String),
    /// What the device said last about files; only counts with [`Abilities::files`].
    files_allowed: bool,
    /// Since when an answer to `ask_files` is due.
    grant_at: Option<u64>,
    /// Files are moving over their own connection.
    moving: bool,
    files: Files,
    bytes: u64,
    video: Video,
    input: Input,
    displays: Vec<DisplayInfo>,
    current: usize,
    linux: bool,
    hidden: bool,
    hidden_at: u64,
    may_input: bool,
    may_clipboard: bool,
    obstacles: Obstacles,
    /// The user wants the clipboards joined.
    sync_clipboard: bool,
    /// What was pasted last, and when.
    pasted: Option<(String, u64)>,
    cursors: Cursors,
    cursor_serial: u32,
    out: Vec<Action>,
}

impl<R: CryptoRngCore> Session<R> {
    pub fn new(now: u64, cfg: Config, page_key: PageKey, mut rng: R) -> Self {
        let mut s = Self {
            session_id: rng.next_u64(),
            rng,
            page_key,
            step: Step::SignedId,
            step_at: now,
            device_pk: None,
            crypto: None,
            login: None,
            hash: Hash::new(),
            heard_at: now,
            quiet_from: now,
            checked: None,
            ticked_at: now,
            paused: false,
            status: Status::Fine,
            pinged_at: now,
            held_at: now,
            report: Report::new(cfg.view),
            view: Viewport::new(),
            gesture: Gesture::new(),
            soft: Soft::new(),
            typing: None,
            told: (1., (0., 0.), (-1., -1.), [Sticky::Off; 4]),
            can: Abilities::default(),
            lock: None,
            locked_at: None,
            peer: Default::default(),
            files_allowed: false,
            grant_at: None,
            moving: false,
            files: Files::default(),
            bytes: 0,
            video: Video::new(cfg.codecs, cfg.fps.max(1)),
            input: Input::new(cfg.local),
            displays: Vec::new(),
            current: cfg.display,
            linux: false,
            hidden: false,
            hidden_at: 0,
            may_input: true,
            may_clipboard: true,
            obstacles: Obstacles::default(),
            sync_clipboard: cfg.clipboard,
            pasted: None,
            cursors: Cursors {
                list: VecDeque::new(),
                bytes: 0,
            },
            cursor_serial: 0,
            out: Vec::new(),
            cfg,
        };
        s.input.swap = s.cfg.swap;
        // The server vouches for the device's key with its own; nothing is sent before this holds.
        // 设备公钥必须由服务器签名担保，核对通过之前什么都不发。
        match qrd_e2e::device_key(&s.cfg.server_pk, &s.cfg.target, &s.cfg.signed_device) {
            Ok(k) => s.device_pk = Some(k),
            Err(e) => s.close(why(e), ""),
        }
        if s.step != Step::Closed && s.cfg.files.is_none() && !s.cfg.codecs.any() {
            s.close("no_decoder", "");
        }
        s
    }

    /// What is to be done, in this order. Call after every other method.
    pub fn take(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.out)
    }

    pub fn is_active(&self) -> bool {
        self.step == Step::Active
    }

    pub fn current_display(&self) -> usize {
        self.current
    }

    fn go(&mut self, now: u64, step: Step) {
        self.step = step;
        self.step_at = now;
    }

    fn close(&mut self, code: &'static str, text: &str) {
        if self.step != Step::Closed {
            self.step = Step::Closed;
            self.out.push(Action::Close {
                code,
                text: cut(text),
            });
        }
    }

    /// Encrypts and queues. Before the keys exist nothing gets out this way.
    ///
    /// 加密后排队发送。密钥建立之前，这里什么都发不出去。
    fn send(&mut self, m: Message) {
        if self.step == Step::Closed {
            return;
        }
        let (Some(c), Ok(b)) = (self.crypto.as_mut(), m.write_to_bytes()) else {
            return;
        };
        self.out.push(Action::Send(c.seal(&b)));
    }

    fn send_all(&mut self, all: Vec<Message>) {
        all.into_iter().for_each(|m| self.send(m));
    }

    /// One binary message from the socket. Its size is checked before it is opened, and its shape
    /// before it is parsed.
    ///
    /// 从套接字收到的一条二进制消息。解密之前先查大小，解析之前先查结构。
    pub fn on_frame(&mut self, now: u64, frame: &[u8]) {
        if self.step == Step::Closed {
            return;
        }
        self.heard_at = now;
        self.quiet_from = now;
        self.paused = false;
        // What arrives at once may have waited here while the page slept.
        // 立刻到的可能是页面休眠时积压的，不能说明连接还活着。
        if self.checked.is_some_and(|c| now > c.0 + CHECK_OLD) {
            self.checked = None;
        }
        self.bytes += frame.len() as u64;
        // Before anything is taken apart: how large it may be at this point.
        // 拆解任何内容之前，先看这个阶段允许多大。
        let most = match self.step {
            Step::SignedId => limits::HELLO_MAX,
            Step::Active => usize::MAX, // `may_parse`, once it is open
            _ => limits::SMALL_MAX,
        };
        if frame.len() > most {
            return self.close("protocol", "");
        }
        if self.step == Step::SignedId {
            // An empty message is keep-alive in the clear phase too.
            if !frame.is_empty() {
                if let Err(e) = self.handshake(now, frame) {
                    self.close(why(e), "");
                }
            }
            return;
        }
        let opened = match self.crypto.as_mut() {
            Some(c) => c.open(frame),
            None => Err(Error::Malformed),
        };
        let parse = |p: Vec<u8>| limits::may_parse(&p).then(|| Message::parse_from_bytes(&p).ok());
        match opened.map(|p| p.map(|p| parse(p).flatten())) {
            Ok(None) => {}
            // Whoever is on the way cannot get a changed frame past this.
            // 途中的任何人都无法让改过的帧通过这里。
            Err(e) => return self.close(why(e), ""),
            Ok(Some(None)) => return self.close("protocol", ""),
            Ok(Some(Some(m))) => {
                if let Some(u) = m.union {
                    self.on_message(now, u);
                }
            }
        }
        // A hidden page's timers hardly run, but its messages arrive.
        self.on_tick(now);
    }

    /// The device's first message is its session key, signed with the key the server vouched for.
    /// The answer is the only thing this page ever sends in the clear.
    ///
    /// 设备的第一条消息是它签名的临时公钥，用服务器担保的公钥核对。对它的应答是网页唯一明文发出的东西。
    fn handshake(&mut self, now: u64, frame: &[u8]) -> Result<(), Error> {
        let m = Message::parse_from_bytes(frame).map_err(|_| Error::Malformed)?;
        let (Some(message::Union::SignedId(id)), Some(pk)) = (m.union, self.device_pk) else {
            return Err(Error::Malformed);
        };
        let (key, session) = qrd_e2e::controller(&mut self.rng, &pk, &self.cfg.target, &id.id)?;
        let mut m = Message::new();
        m.set_public_key(key);
        let bytes = m.write_to_bytes().map_err(|_| Error::Malformed)?;
        self.out.push(Action::Send(bytes));
        self.crypto = Some(session);
        self.go(now, Step::Hash);
        Ok(())
    }

    fn on_message(&mut self, now: u64, m: message::Union) {
        use message::Union::*;
        match m {
            Hash(h) if self.step == Step::Hash => self.log_in(now, h),
            LoginResponse(r) if matches!(self.step, Step::Login | Step::Asking) => {
                self.on_login(now, r)
            }
            // Refused before it even asked who we are, such as with the switch off. Only a
            // refusal: nobody is let in, or asked for a password, without the signed login.
            // 对方还没发挑战就拒绝，例如开关没打开。这里只认拒绝：没有签名登录，既不会放行，也不会要密码。
            LoginResponse(r) if self.step == Step::Hash => match r.union {
                Some(login_response::Union::Error(e)) => self.refused(&e),
                _ => self.close("protocol", ""),
            },
            // Behind a block of a file: the device has got so far.
            TestDelay(t) if t.from_client && self.step == Step::Files => {
                self.with_files(|f, o| f.on_mark(now, t.time.max(0) as u64, o));
            }
            TestDelay(t) if t.from_client => {
                if self.checked.is_some_and(|c| t.time >= c.0 as i64) {
                    self.checked = None;
                }
                let ms = (now as i64).saturating_sub(t.time);
                if (0..=SILENCE_TIMEOUT as i64).contains(&ms) {
                    self.out.push(Action::Rtt(ms as u32));
                }
            }
            // The device's own measurement: back as it is.
            TestDelay(t) => {
                let mut m = Message::new();
                m.set_test_delay(t);
                self.send(m);
            }
            // Words of a device that has not let us in yet would only pass for the page's own.
            MessageBox(b) if self.step == Step::Active => {
                let text = [cut(&b.title), cut(&b.text)]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                self.out.push(Action::Say(text));
            }
            Misc(m) => {
                if let Some(u) = m.union {
                    self.on_misc(now, u);
                }
            }
            // An older device that does not know what a file connection is would show its screen.
            // 不认识文件连接的旧设备会当成普通会话而发来画面。
            VideoFrame(_) | PeerInfo(_) if self.step == Step::Files => self.close("protocol", ""),
            _ if self.step != Step::Active => {}
            VideoFrame(f) => self.on_video(now, f),
            PeerInfo(p) => self.on_displays(now, p, false),
            CursorData(c) => self.on_cursor(c),
            CursorId(id) => {
                if let Some(c) = self.cursors.list.iter().find(|c| c.id == id) {
                    self.out.push(Action::Cursor(c.clone()));
                }
            }
            CursorPosition(p) => self.on_pointer(p),
            Clipboard(c) => self.on_clipboard(now, &[c]),
            MultiClipboards(c) => self.on_clipboard(now, &c.clipboards),
            _ => {}
        }
    }

    /// Asks to be let in, with the page's signature over this device, its challenge, this
    /// handshake and the ticket's nonce (doc 63 §3.6). Answered once per session.
    ///
    /// 请求登录，附上网页的签名：涵盖这台设备、它的挑战、本次握手和票据的随机数。每个会话只应答一次。
    fn log_in(&mut self, now: u64, h: Hash) {
        let Some(t) = self.crypto.as_ref().map(|c| *c.transcript()) else {
            return;
        };
        let signed = self
            .page_key
            .sign_login(&self.cfg.target, &h.challenge, &t, &self.cfg.nonce);
        let sig = match signed {
            Ok(s) => s,
            Err(e) => return self.close(why(e), ""),
        };
        self.hash = h;
        if let Some(token) = &self.cfg.files {
            // Nothing else is said here: the device takes the rest from the session with the screen.
            let mut login = LoginRequest {
                username: self.cfg.target.clone(),
                my_id: "browser".to_owned(),
                my_name: self.cfg.name.clone(),
                my_platform: "Web".to_owned(),
                version: PROTOCOL_VERSION.to_owned(),
                session_id: self.session_id,
                qrd_web_sig: sig.to_vec().into(),
                ..Default::default()
            };
            login.set_qrd_web_files(QrdWebFiles {
                token: token.clone().into(),
                ..Default::default()
            });
            self.go(now, Step::Login);
            return self.send_login(login);
        }
        let login = LoginRequest {
            username: self.cfg.target.clone(),
            my_id: "browser".to_owned(),
            my_name: self.cfg.name.clone(),
            my_platform: "Web".to_owned(),
            version: PROTOCOL_VERSION.to_owned(),
            session_id: self.session_id,
            video_ack_required: true,
            option: Some(OptionMessage {
                image_quality: self.cfg.quality.to_message().into(),
                custom_fps: self.cfg.fps as i32,
                disable_audio: BoolOption::Yes.into(),
                disable_clipboard: yes_no(!self.sync_clipboard),
                disable_keyboard: only(self.cfg.view_only),
                show_remote_cursor: only(self.cfg.touch.is_some()),
                qrd_keep_resolution: only(self.cfg.keep_resolution),
                supported_decoding: Some(self.video.codecs().to_message()).into(),
                qrd_view_size: view_size(self.cfg.view),
                ..Default::default()
            })
            .into(),
            qrd_caps: CAP_HELD,
            qrd_web_sig: sig.to_vec().into(),
            ..Default::default()
        };
        self.login = Some(login.clone());
        self.go(now, Step::Login);
        self.send_login(login);
    }

    fn send_login(&mut self, l: LoginRequest) {
        let mut m = Message::new();
        m.set_login_request(l);
        self.send(m);
    }

    /// Only the proof leaves the page, and it is good for this challenge alone.
    ///
    /// 离开网页的只有密码证明，而且只对这一次挑战有效。
    pub fn password(&mut self, now: u64, password: &str) {
        if self.step != Step::Asking {
            return;
        }
        let Some(mut l) = self.login.clone() else {
            return;
        };
        let proof = Zeroizing::new(qrd_e2e::password_proof(
            password,
            &self.hash.salt,
            &self.hash.challenge,
        ));
        l.password = proof.to_vec().into();
        self.go(now, Step::Login);
        self.send_login(l);
    }

    /// The code from the user's authenticator. Only while asked: the device counts wrong ones.
    ///
    /// 用户的两步验证码。只有对方询问时才发：错误的次数会被累计。
    pub fn two_factor(&mut self, now: u64, code: &str) {
        if self.step != Step::Asking {
            return;
        }
        let mut m = Message::new();
        m.set_auth_2fa(Auth2FA {
            code: code.trim().to_owned(),
            ..Default::default()
        });
        self.go(now, Step::Login);
        self.send(m);
    }

    /// The device's answer to a login. The fixed texts are those of the native protocol; one that is
    /// not known here is a refusal, never a prompt.
    ///
    /// 设备对登录的应答。这些固定文字与原生协议一致；不认识的一律当作拒绝，不当作询问。
    fn on_login(&mut self, now: u64, r: LoginResponse) {
        if self.cfg.files.is_some() {
            return self.on_files_login(now, r);
        }
        let error = match r.union {
            Some(login_response::Union::PeerInfo(p)) => {
                self.go(now, Step::Active);
                self.input.platform = Platform::from_name(&p.platform);
                self.linux = p.platform == "Linux";
                self.can = Abilities::read(&p.platform_additions);
                self.peer = (cut(&p.platform), cut(&p.version));
                self.out.push(Action::Active {
                    host: cut(&p.hostname),
                    platform: cut(&p.platform),
                });
                self.files_allowed = self.can.files;
                self.out.push(Action::FilesAllowed(self.files_allowed));
                return self.on_displays(now, p, true);
            }
            Some(login_response::Union::Error(e)) => e,
            _ => return self.close("protocol", ""),
        };
        let ask = match error.as_str() {
            "Empty Password" => Ask::Password { again: false },
            "Wrong Password" => Ask::Password { again: true },
            "2FA Required" => Ask::TwoFactor { again: false },
            "Wrong 2FA Code" => Ask::TwoFactor { again: true },
            "No Password Access" => Ask::Accept,
            "Offline" => return self.close("offline", ""),
            e => return self.refused(e),
        };
        self.go(now, Step::Asking);
        self.out.push(Action::Ask(ask));
    }

    /// In, or not: a file connection never asks for anything. A device that shows its screens has
    /// taken this for an ordinary session.
    ///
    /// 要么放行，要么拒绝，文件连接从不询问用户。带有显示器列表的应答说明对方当成了普通会话，立即断开。
    fn on_files_login(&mut self, now: u64, r: LoginResponse) {
        match r.union {
            Some(login_response::Union::PeerInfo(p)) if p.displays.is_empty() => {
                self.go(now, Step::Files);
                self.out.push(Action::File(FileEvent::Ready));
            }
            Some(login_response::Union::Error(_)) => self.close("files_refused", ""),
            _ => self.close("protocol", ""),
        }
    }

    fn refused(&mut self, error: &str) {
        match refusal(error) {
            Some(code) => self.close(code, ""),
            None => self.close("login_failed", error),
        }
    }

    /// The list at login (`first`), or a new one after a display was plugged in or changed.
    fn on_displays(&mut self, now: u64, p: PeerInfo, first: bool) {
        let shown = self.displays.get(self.current).map(rect_of);
        self.displays = p.displays;
        self.displays.truncate(MAX_DISPLAYS);
        self.displays.shrink_to_fit();
        if first && self.current >= self.displays.len() {
            self.current = 0;
        }
        let theirs = usize::try_from(p.current_display).unwrap_or(0);
        if self.displays.is_empty() {
            self.tell_displays();
            return self.out.push(Action::Notice("no_display"));
        }
        if first {
            if theirs != self.current {
                self.choose(self.current);
            }
            self.with_video(|v, o| v.restart(now, false, o));
        } else if self.current >= self.displays.len() {
            // The one being shown was unplugged.
            self.current = theirs.min(self.displays.len() - 1);
            self.choose(self.current);
            self.with_video(|v, o| v.restart(now, true, o));
        } else if shown != self.displays.get(self.current).map(rect_of) {
            self.with_video(|v, o| v.restart(now, true, o));
        }
        self.input.forget_position();
        self.tell_displays();
    }

    /// Someone there moved the mouse, or the device tells what became of a move of ours. A finger
    /// that is moving the pointer knows better.
    fn on_pointer(&mut self, p: CursorPosition) {
        self.input.forget_position();
        let Some(r) = self.rect().filter(|r| r.w > 0 && r.h > 0) else {
            return;
        };
        let x = f64::from(p.x.saturating_sub(r.x)) / f64::from(r.w);
        let y = f64::from(p.y.saturating_sub(r.y)) / f64::from(r.h);
        let here = (0. ..=1.).contains(&x) && (0. ..=1.).contains(&y);
        if here && !self.gesture.is_moving() {
            self.view.set_pointer(x, y);
            self.tell_view();
        }
    }

    fn tell_displays(&mut self) {
        let (w, h) = self
            .displays
            .get(self.current)
            .map_or((0, 0), |d| (d.width, d.height));
        self.view.set_picture(w, h);
        // Only for the first list, and only if it is the same display with the same size.
        if let Some(k) = self.cfg.kept.take() {
            if k.display == (self.current, w, h) {
                self.view.restore(k.view);
                self.report.set_level(self.ticked_at, self.view.level());
            }
        }
        self.tell_view();
        let list = self.displays.iter().map(|d| Display {
            name: cut(&d.name),
            width: d.width,
            height: d.height,
        });
        self.out.push(Action::Displays {
            list: list.collect(),
            current: self.current,
        });
    }

    fn choose(&mut self, i: usize) {
        self.send(misc(misc::Union::SwitchDisplay(SwitchDisplay {
            display: i as i32,
            ..Default::default()
        })));
        self.capture((!self.hidden).then_some(i));
    }

    /// The displays whose picture is wanted; `None`: none.
    fn capture(&mut self, i: Option<usize>) {
        self.send(misc(misc::Union::CaptureDisplays(CaptureDisplays {
            set: i.map(|i| i as i32).into_iter().collect(),
            ..Default::default()
        })));
    }

    pub fn switch_display(&mut self, now: u64, i: usize) {
        if !self.is_active() || i >= self.displays.len() || i == self.current {
            return;
        }
        self.release();
        self.stop_typing();
        self.current = i;
        self.choose(i);
        self.with_video(|v, o| v.restart(now, true, o));
        self.input.forget_position();
        self.tell_displays();
    }

    fn on_misc(&mut self, now: u64, u: misc::Union) {
        use misc::Union::{CloseReason, QrdWebFile};
        if self.cfg.files.is_some() && !matches!(u, CloseReason(_) | QrdWebFile(_)) {
            return;
        }
        match u {
            QrdWebFile(f) if self.step == Step::Files => {
                self.with_files(|s, o| s.on_message(now, f, o));
            }
            QrdWebFile(f) if self.is_active() => self.on_files_word(f),
            misc::Union::CloseReason(r) if self.cfg.files.is_some() => {
                self.close(files_end(&r), "");
            }
            misc::Union::CloseReason(r) if r == HOST_RESTARTING => self.close("switching", ""),
            misc::Union::CloseReason(r) => match refusal(&r) {
                // Browser control was switched off, or sharing stopped, during the session.
                Some(code) => self.close(code, ""),
                None => self.close("host_closed", &r),
            },
            // The device hands the session to another desktop. The page has no hand-over ticket;
            // it comes back with a new one from the server.
            misc::Union::QrdSessionSwitch(_) => self.close("switching", ""),
            misc::Union::PermissionInfo(p) => match p.permission.enum_value() {
                Ok(Permission::Keyboard) => {
                    if !p.enabled {
                        self.release();
                        self.stop_typing();
                    }
                    self.may_input = p.enabled;
                    self.tell_obstacle();
                    self.out.push(Action::Permission(Permit::Input, p.enabled));
                }
                Ok(Permission::Clipboard) => {
                    self.may_clipboard = p.enabled;
                    self.out
                        .push(Action::Permission(Permit::Clipboard, p.enabled));
                }
                _ => {}
            },
            misc::Union::Uac(on) => {
                self.obstacles.uac = on;
                self.tell_obstacle();
            }
            misc::Union::ForegroundWindowElevated(on) => {
                self.obstacles.elevated = on;
                self.tell_obstacle();
            }
            misc::Union::PortableServiceRunning(on) => {
                self.obstacles.helped = on;
                self.tell_obstacle();
            }
            misc::Union::QrdWebLock(l) if self.is_active() => self.on_lock(l),
            misc::Union::SwitchDisplay(s) if self.is_active() => {
                let Ok(i) = usize::try_from(s.display) else {
                    return;
                };
                let Some(d) = self.displays.get_mut(i) else {
                    return;
                };
                let was = rect_of(d);
                (d.x, d.y, d.width, d.height) = (s.x, s.y, s.width, s.height);
                if i == self.current && was != rect_of(d) {
                    self.with_video(|v, o| v.restart(now, true, o));
                    self.input.forget_position();
                    self.tell_displays();
                }
            }
            _ => {}
        }
    }

    fn tell_obstacle(&mut self) {
        let o = &self.obstacles;
        // The device reports only while input is allowed, and without that nobody would try.
        let now = match () {
            _ if o.helped || !self.may_input => "",
            _ if o.uac => "uac",
            _ if o.elevated => "elevated",
            _ => "",
        };
        if now != o.told {
            self.obstacles.told = now;
            self.out.push(Action::Blocked(now));
        }
    }

    fn on_video(&mut self, now: u64, f: VideoFrame) {
        let shown = !self.hidden && usize::try_from(f.display) == Ok(self.current);
        let pixels = self.displays.get(self.current).map_or(0, |d| {
            u64::from(d.width.max(0) as u32) * u64::from(d.height.max(0) as u32)
        });
        match f.union {
            Some(u) if shown => self.with_video(|v, o| v.on_frames(now, u, pixels, o)),
            // Left over from the display before. The device waits for its answer all the same.
            _ => self.send(misc(misc::Union::VideoReceived(true))),
        }
    }

    fn with_video(&mut self, f: impl FnOnce(&mut Video, &mut Vec<Out>)) {
        let mut out = Vec::new();
        f(&mut self.video, &mut out);
        for o in out {
            match o {
                Out::Configure(c) => self.out.push(Action::Configure(c)),
                Out::Decode { key, data } => self.out.push(Action::Decode { key, data }),
                Out::Reset => self.out.push(Action::ResetDecoder),
                Out::Ack => self.send(misc(misc::Union::VideoReceived(true))),
                Out::AskKey => {
                    if !self.hidden && !self.displays.is_empty() {
                        self.send(misc(misc::Union::RefreshVideoDisplay(self.current as i32)));
                    }
                }
                Out::Fps(n) => self.send(option(OptionMessage {
                    custom_fps: n as i32,
                    ..Default::default()
                })),
                Out::Offer(c) => self.send(option(OptionMessage {
                    supported_decoding: Some(c.to_message()).into(),
                    ..Default::default()
                })),
                Out::Hopeless => self.close("no_decoder", ""),
            }
        }
    }

    /// `queue`: `decodeQueueSize` of the decoder. `decoded`: a picture came out.
    pub fn on_decoder(&mut self, now: u64, queue: u32, decoded: bool) {
        if self.is_active() {
            self.notice_gap(now);
            self.with_video(|v, o| v.on_decoder(now, queue, decoded, o));
            self.tell_status(now);
        }
    }

    pub fn on_decoder_error(&mut self, now: u64) {
        if self.is_active() {
            self.with_video(|v, o| v.on_error(now, o));
        }
    }

    fn on_cursor(&mut self, c: CursorData) {
        let sides = 1..=CURSOR_SIDE;
        if !sides.contains(&c.width) || !sides.contains(&c.height) {
            return;
        }
        let len = (c.width * c.height * 4) as usize;
        let Some(rgba) = text::unpack(&c.colors, len).filter(|b| b.len() == len) else {
            return;
        };
        self.cursor_serial = self.cursor_serial.wrapping_add(1);
        let c = Cursor {
            id: c.id,
            serial: self.cursor_serial,
            hot: (c.hotx.clamp(0, c.width - 1), c.hoty.clamp(0, c.height - 1)),
            size: (c.width, c.height),
            rgba: Rc::new(rgba),
        };
        self.cursors.keep(c.clone());
        self.out.push(Action::Cursor(c));
    }

    /// Only while the user has the clipboards joined; what was just pasted there is not news.
    fn on_clipboard(&mut self, now: u64, all: &[Clipboard]) {
        if !self.sync_clipboard || self.cfg.view_only {
            return;
        }
        let Some(t) = all.iter().find_map(text::read) else {
            return;
        };
        let echo = |(p, at): &(String, u64)| *p == t && now < at + ECHO_FOR;
        if !t.is_empty() && !self.pasted.as_ref().is_some_and(echo) {
            self.out.push(Action::Clipboard(t));
        }
    }

    /// Off: no text goes either way, and a paste is of what the device has itself.
    pub fn set_clipboard(&mut self, on: bool) {
        if on != self.sync_clipboard {
            self.sync_clipboard = on;
            if self.is_active() {
                self.send(option(OptionMessage {
                    disable_clipboard: yes_no(!on),
                    ..Default::default()
                }));
            }
        }
    }

    /// The text of this computer's clipboard, then the key that pastes it: `code` with the
    /// modifiers that are down already. The device puts the text away before it takes the key.
    /// The text goes every time: what the device holds by now is not known here -- it may have
    /// copied a picture, a file or something too long since, or failed to take the last one.
    pub fn paste(&mut self, now: u64, text: &str, code: &str) {
        if !self.can_input() || !self.put_text(now, text) {
            return;
        }
        for down in [true, false] {
            let k = Key {
                code,
                down,
                ..Default::default()
            };
            self.with_input(|i, o| i.key(now, k, o));
        }
    }

    /// The same without a shortcut of this computer: from the browser's menu, or from the box for
    /// it. The shortcut is the one of the other system, whatever is swapped here.
    ///
    /// 不经本机快捷键的粘贴（浏览器菜单或粘贴框）：按对方系统的粘贴组合键，不受互换影响。
    pub fn paste_text(&mut self, now: u64, text: &str) {
        if text.is_empty() || !self.can_input() || !self.put_text(now, text) {
            return;
        }
        let with = if self.input.platform == Platform::Mac {
            "MetaLeft"
        } else {
            "ControlLeft"
        };
        self.chord(now, &[with, "KeyV"]);
    }

    /// Into the device's clipboard, if the clipboards are joined. `false`: do not paste now, it
    /// would paste something else.
    fn put_text(&mut self, now: u64, text: &str) -> bool {
        if text.is_empty() || !self.sync_clipboard {
            return true;
        }
        if !self.may_clipboard {
            self.out.push(Action::Notice("clipboard_not_allowed"));
            return true;
        }
        let Some(m) = text::write(text) else {
            self.out.push(Action::Notice("clipboard_too_big"));
            return false;
        };
        self.pasted = Some((text.to_owned(), now));
        self.send(m);
        true
    }

    /// Types a text there, see [`crate::plan`]. Goes on with [`Session::on_quick_tick`].
    pub fn type_text(&mut self, now: u64, text: &str) {
        self.stop_typing();
        if self.can_input() {
            self.typing = Typing::new(now, text);
            self.on_typing(now);
        }
    }

    /// What was not sent yet is forgotten.
    pub fn stop_typing(&mut self) {
        if let Some(t) = self.typing.take() {
            let (sent, all) = t.progress();
            self.out.push(Action::Typing {
                sent,
                all,
                over: true,
            });
        }
    }

    fn on_typing(&mut self, now: u64) {
        if !self.can_input() {
            return self.stop_typing();
        }
        let Some(t) = self.typing.as_mut() else {
            return;
        };
        let pieces = t.next(now);
        if pieces.is_empty() {
            return;
        }
        let (sent, all) = t.progress();
        let over = sent == all;
        for p in pieces {
            match p {
                Piece::Text(t) => self.text(&t),
                Piece::Enter => self.chord(now, &["Enter"]),
                Piece::Tab => self.chord(now, &["Tab"]),
            }
        }
        if over {
            self.typing = None;
        }
        self.out.push(Action::Typing { sent, all, over });
    }

    fn can_input(&self) -> bool {
        self.is_active()
            && self.may_input
            && !self.paused
            && !self.cfg.view_only
            && self.lock.is_none()
    }

    fn with_input(&mut self, f: impl FnOnce(&mut Input, &mut Vec<Message>)) {
        if self.can_input() {
            let mut out = Vec::new();
            f(&mut self.input, &mut out);
            self.send_all(out);
        }
    }

    pub fn key(&mut self, now: u64, k: Key) {
        self.with_input(|i, o| i.key(now, k, o));
    }

    pub fn chord(&mut self, now: u64, codes: &[&str]) {
        // It lets go of the mouse as well; whatever shows "hold to drag" has to know.
        if self.gesture.is_pressing() {
            self.release();
        }
        self.with_input(|i, o| i.chord(now, codes, o));
    }

    pub fn text(&mut self, t: &str) {
        self.with_input(|i, o| i.text(t, o));
    }

    /// Ctrl+Alt+Del. Only Windows has a call for it; elsewhere it is an ordinary combination.
    pub fn ctrl_alt_del(&mut self, now: u64) {
        self.with_input(|i, o| {
            if i.platform == Platform::Windows {
                i.special(ControlKey::CtrlAltDel, o);
            } else {
                i.chord(now, &["ControlLeft", "AltLeft", "Delete"], o);
            }
        });
    }

    pub fn lock_screen(&mut self) {
        self.with_input(|i, o| i.special(ControlKey::LockScreen, o));
    }

    /// Locks the device before leaving it, and finds out whether it is locked: [`Action::Lock`]
    /// says so. Again after an answer: another try. Input stays off until then.
    ///
    /// 离开前锁屏并确认真的锁上，结果由 [`Action::Lock`] 给出；有了结果后再调用就是重试。这期间不发送
    /// 其他操作。
    pub fn lock_and_leave(&mut self, now: u64) {
        if !self.is_active() || self.lock.is_some() {
            return;
        }
        if !self.may_input {
            return self.out.push(Action::Lock("denied"));
        }
        self.release();
        self.stop_typing();
        let wait = self.locked_at.map_or(now, |t| t + LOCK_APART);
        self.lock = Some(Lock {
            at: if self.can.lock { wait.max(now) } else { now },
            sent: false,
        });
        self.on_lock_tick(now);
    }

    fn on_lock_tick(&mut self, now: u64) {
        let Some(l) = self.lock.as_mut() else {
            return;
        };
        if !l.sent && now >= l.at {
            (l.at, l.sent) = (now, true);
            self.locked_at = Some(now);
            if self.cfg.view_only {
                // The device would not take the request otherwise. Nothing else gets out: input
                // is held back here as long as `lock` is there.
                // 否则对方不接受锁屏请求。只要 `lock` 还在，这一端不会放行别的操作。
                self.tell_view_only(false);
            }
            if self.can.lock {
                self.send(misc(misc::Union::QrdWebLock(QrdWebLock::new())));
            } else {
                let mut out = vec![];
                self.input.special(ControlKey::LockScreen, &mut out);
                self.send_all(out);
            }
        } else if l.sent && !self.can.lock && now >= l.at + LOCK_OLD {
            self.lock = None;
            self.out.push(Action::Lock("sent"));
        } else if l.sent && now >= l.at + LOCK_ANSWER {
            self.lock_failed("unsure");
        }
    }

    /// Only a clear "locked" counts as locked.
    fn on_lock(&mut self, l: QrdWebLock) {
        use qrd_web_lock::State;
        if !self.lock.as_ref().is_some_and(|l| l.sent) {
            return;
        }
        match l.state.enum_value() {
            Ok(State::LOCKED) => {
                self.lock = None;
                self.out.push(Action::Lock("done"));
            }
            Ok(State::NOT_LOCKED) => self.lock_failed("failed"),
            Ok(State::DENIED) if !self.may_input => self.lock_failed("denied"),
            _ => self.lock_failed("unsure"),
        }
    }

    fn lock_failed(&mut self, why: &'static str) {
        self.lock = None;
        if self.cfg.view_only {
            self.tell_view_only(true);
        }
        self.out.push(Action::Lock(why));
    }

    // -------------------------------------------------------------- files

    /// Whether files can be moved: the device can and allows it, and this session may operate it.
    pub fn may_files(&self) -> bool {
        self.is_active()
            && self.can.files
            && self.files_allowed
            && self.may_input
            && !self.cfg.view_only
    }

    /// Whether the device gives files, too; nothing about it is shown otherwise.
    pub fn may_fetch(&self) -> bool {
        self.may_files() && self.can.fetch
    }

    /// Asks for a token for a file connection. [`Action::Grant`] follows in any case.
    pub fn ask_files(&mut self, now: u64) {
        if !self.may_files() {
            let error = if self.cfg.view_only || !self.may_input {
                "view_only"
            } else {
                "off"
            };
            return self.grant(vec![], error);
        }
        self.grant_at = Some(now);
        self.send_file(qrd_web_file::Union::Ask(true));
    }

    /// Opens a folder on the device's own screen: what came in, or what waits to be fetched.
    pub fn open_folder(&mut self, to_browser: bool) {
        if self.may_files() && (self.can.fetch || !to_browser) {
            let which = if to_browser {
                qrd_web_folder::Which::TO_BROWSER
            } else {
                qrd_web_folder::Which::RECEIVED
            };
            self.send_file(qrd_web_file::Union::OpenFolder(QrdWebFolder {
                which: which.into(),
                ..Default::default()
            }));
        }
    }

    fn send_file(&mut self, u: qrd_web_file::Union) {
        self.send(misc(misc::Union::QrdWebFile(QrdWebFile {
            union: Some(u),
            ..Default::default()
        })));
    }

    fn grant(&mut self, token: Vec<u8>, error: &'static str) {
        self.grant_at = None;
        self.out.push(Action::Grant { token, error });
    }

    /// What a device says about files to the session with the screen. Nothing if it did not say at
    /// the login that it can.
    fn on_files_word(&mut self, f: QrdWebFile) {
        match f.union {
            _ if !self.can.files => {}
            Some(qrd_web_file::Union::Grant(g)) if self.grant_at.is_some() => {
                if g.error.is_empty() && (1..=TOKEN_MAX).contains(&g.token.len()) {
                    self.grant(g.token.to_vec(), "");
                } else {
                    self.grant(
                        vec![],
                        files::code(if g.error.is_empty() { "?" } else { &g.error }),
                    );
                }
            }
            Some(qrd_web_file::Union::Allowed(on)) => {
                self.files_allowed = on;
                self.out.push(Action::FilesAllowed(on));
            }
            _ => {}
        }
    }

    /// While files move, the delay is measured more often, see [`crate::Pace`].
    pub fn set_moving(&mut self, on: bool) {
        self.moving = on;
    }

    fn with_files(&mut self, f: impl FnOnce(&mut Files, &mut Vec<files::Out>)) {
        if self.step != Step::Files {
            return;
        }
        let mut out = vec![];
        f(&mut self.files, &mut out);
        for o in out {
            match o {
                files::Out::Send(m) => self.send(misc(misc::Union::QrdWebFile(m))),
                files::Out::Mark(n) => self.echo(n),
                files::Out::Event(e) => self.out.push(Action::File(e)),
            }
        }
    }

    /// Something the device sends back as it is.
    fn echo(&mut self, n: u64) {
        let mut m = Message::new();
        m.set_test_delay(TestDelay {
            time: n as i64,
            from_client: true,
            ..Default::default()
        });
        self.send(m);
    }

    /// Offers a file. [`FileEvent::Read`] asks for its content, [`FileEvent::Over`] ends it.
    pub fn upload(&mut self, now: u64, name: &str, size: u64) {
        self.with_files(|f, o| {
            f.upload(now, name, size, o);
        });
    }

    /// Fetches a file of the last list.
    pub fn fetch(&mut self, now: u64, key: u32) {
        self.with_files(|f, o| {
            f.fetch(now, key, o);
        });
    }

    pub fn list_files(&mut self, now: u64) {
        self.with_files(|f, o| f.list(now, o));
    }

    pub fn cancel_file(&mut self, now: u64) {
        self.with_files(|f, o| f.cancel(now, o));
    }

    /// What [`FileEvent::Read`] asked for; anything else than so many bytes gives the file up.
    pub fn file_data(&mut self, now: u64, data: Vec<u8>) {
        self.with_files(|f, o| f.data(now, data, o));
    }

    /// Every 50 ms or so while files move. `buffered`: what the socket has not sent yet; `window`:
    /// [`crate::Pace::window`].
    pub fn on_files_tick(&mut self, now: u64, buffered: u64, window: u64) {
        self.with_files(|f, o| f.on_tick(now, buffered, window, o));
    }

    /// Whether a request to lock is under way: if the session ends now, nobody knows.
    pub fn is_locking(&self) -> bool {
        self.lock.is_some()
    }

    /// Cmd+Tab or Alt+Tab, which the local system keeps for itself.
    pub fn switch_window(&mut self, now: u64) {
        self.with_input(|i, o| {
            let with = if i.platform == Platform::Mac {
                "MetaLeft"
            } else {
                "AltLeft"
            };
            i.chord(now, &[with, "Tab"], o);
        });
    }

    fn rect(&self) -> Option<Rect> {
        let d = self.displays.get(self.current)?;
        let mut r = rect_of(d);
        // Wayland counts in points where the others count in pixels.
        if self.linux && d.scale > 1.0 {
            r.w = (f64::from(r.w) / d.scale) as i32;
            r.h = (f64::from(r.h) / d.scale) as i32;
        }
        Some(r)
    }

    /// Where on the picture, 0 to 1 each way.
    pub fn mouse_move(&mut self, x: f64, y: f64) {
        self.view.set_pointer(x, y);
        self.tell_view();
        self.aim();
    }

    /// The device's pointer goes where ours is. It presses and scrolls where its own is.
    fn aim(&mut self) {
        let (x, y) = self.view.pointer();
        if let Some(r) = self.rect() {
            self.with_input(|i, o| i.mouse_move(r, x, y, o));
        }
    }

    pub fn button(&mut self, now: u64, button: u32, down: bool) {
        if down {
            // What is being composed belongs where the cursor is now.
            // 正在组字的内容属于光标现在的位置，要先发出。
            self.soft_finish(now);
        }
        self.with_input(|i, o| i.button(button, down, o));
    }

    pub fn wheel(&mut self, now: u64, dx: f64, dy: f64) {
        self.with_input(|i, o| i.wheel(now, dx, dy, o));
    }

    /// Lets go of all keys and buttons: the page lost the focus.
    pub fn release(&mut self) {
        let mut acts = vec![];
        self.gesture.cancel(&mut acts);
        self.perform(0, acts);
        self.with_input(|i, o| i.release_all(o));
    }

    // -------------------------------------------------------------- fingers

    /// `points`: every finger on the picture's area, in its CSS pixels.
    pub fn touch(&mut self, now: u64, phase: Phase, points: &[Point]) {
        let mut acts = vec![];
        let mode = match self.cfg.touch {
            Some(m) if self.can_input() => m,
            _ => Mode::Look,
        };
        self.gesture.set_mode(mode, &mut acts);
        let zoomed = self.view.scale() > 1.;
        self.gesture.touch(now, phase, points, zoomed, &mut acts);
        self.perform(now, acts);
        self.report.set_level(now, self.view.level());
    }

    /// Call every 50 ms or so while a finger is down or a text is being typed.
    pub fn on_quick_tick(&mut self, now: u64) {
        let mut acts = vec![];
        self.gesture.tick(now, &mut acts);
        self.perform(now, acts);
        self.on_typing(now);
    }

    fn perform(&mut self, now: u64, acts: Vec<Act>) {
        for a in acts {
            match a {
                Act::Push(dx, dy) => {
                    self.view.push_pointer(dx, dy);
                    self.aim();
                }
                Act::To(x, y) => {
                    self.view.point_at(x, y);
                    self.aim();
                }
                Act::Click(b) => {
                    self.aim();
                    // Those of the click, before the text takes them.
                    let with = self.soft.take_modifiers();
                    self.soft_finish(now);
                    self.with_input(|i, o| i.click(now, b, &with, o));
                    self.with_soft(|s, o| s.moved(o), now);
                }
                Act::Down => {
                    self.aim();
                    self.button(now, 0, true);
                }
                Act::Up => self.button(now, 0, false),
                Act::Scroll(dx, dy) => {
                    self.aim();
                    self.wheel(now, dx, dy);
                }
                Act::Pan(dx, dy) => self.view.pan(dx, dy),
                Act::Zoom(x, y, by) => self.view.zoom(x, y, by),
                Act::Feedback(f) => self.out.push(Action::Feedback(f)),
                Act::HoldOff => self.out.push(Action::HoldOff),
                Act::RightOff => self.out.push(Action::RightOff),
            }
        }
        self.tell_view();
    }

    fn tell_view(&mut self) {
        let (scale, shift) = (self.view.scale(), self.view.shift());
        if (scale, shift) != (self.told.0, self.told.1) {
            (self.told.0, self.told.1) = (scale, shift);
            self.out.push(Action::View {
                scale,
                x: shift.0,
                y: shift.1,
            });
        }
        let at = self.view.pointer_at();
        if self.cfg.touch.is_some() && at != self.told.2 {
            self.told.2 = at;
            self.out.push(Action::Pointer { x: at.0, y: at.1 });
        }
    }

    /// Fingers are used here, or no longer. With them the device tells where its pointer is.
    pub fn set_touch(&mut self, mode: Option<Mode>) {
        self.release();
        let differs = mode.is_some() != self.cfg.touch.is_some();
        self.cfg.touch = mode;
        if differs {
            self.told.2 = (-1., -1.);
            if self.is_active() {
                self.send(option(OptionMessage {
                    show_remote_cursor: yes_no(mode.is_some()),
                    ..Default::default()
                }));
            }
        }
        if mode.is_none() {
            self.view.fit();
        }
        self.tell_view();
    }

    pub fn set_hold(&mut self, on: bool) {
        self.with_gesture(|g, o| g.set_hold(on, o));
    }

    /// The next tap is a right click.
    pub fn set_right(&mut self, on: bool) {
        self.with_gesture(|g, o| g.set_right(on, o));
    }

    fn with_gesture(&mut self, f: impl FnOnce(&mut Gesture, &mut Vec<Act>)) {
        let mut acts = vec![];
        if let (Some(m), true) = (self.cfg.touch, self.can_input()) {
            self.gesture.set_mode(m, &mut acts);
        }
        f(&mut self.gesture, &mut acts);
        self.perform(0, acts);
    }

    /// The area the picture is shown in, in CSS pixels, and how much of it is `covered` from below.
    pub fn set_area(&mut self, width: f64, height: f64, covered: f64) {
        self.view.set_area(width, height);
        self.view.set_covered(covered);
        self.tell_view();
    }

    /// The whole picture again.
    pub fn fit(&mut self, now: u64) {
        self.view.fit();
        self.report.set_level(now, self.view.level());
        self.tell_view();
    }

    // -------------------------------------------------------------- the soft keyboard

    fn with_soft(&mut self, f: impl FnOnce(&mut Soft, &mut Vec<Do>), now: u64) {
        let mut out = vec![];
        f(&mut self.soft, &mut out);
        for d in out {
            match d {
                Do::Chord(c) => self.chord(now, &c),
                Do::Text(t) => self.text(&t),
                Do::Field(f) => self.out.push(Action::Field(f)),
                Do::Choose => self.out.push(Action::Notice("choose_first")),
                Do::Dropped => self.out.push(Action::Notice("word_dropped")),
            }
        }
        let mods = self.soft.mods();
        if mods != self.told.3 {
            self.told.3 = mods;
            self.out.push(Action::Modifiers(mods));
        }
    }

    /// The soft keyboard comes up or goes away.
    pub fn soft_open(&mut self, now: u64, open: bool) {
        self.with_soft(
            |s, o| {
                s.finish(now, o);
                s.clear_modifiers();
                if open {
                    s.open(o);
                }
            },
            now,
        );
    }

    /// The hidden text field changed. `composing`: the input method is still at it.
    pub fn soft_input(&mut self, now: u64, value: &str, composing: bool) {
        self.with_soft(|s, o| s.input(now, value, composing, o), now);
    }

    /// An input method of the browser begins.
    pub fn soft_compose(&mut self) {
        self.soft.compose();
    }

    /// It has ended, and the text field holds `value`.
    pub fn soft_composed(&mut self, now: u64, value: &str) {
        self.with_soft(|s, o| s.composed(now, value, o), now);
    }

    /// See [`Soft::set_converts`].
    pub fn soft_converts(&mut self) {
        self.soft.set_converts();
    }

    /// Whether the input method was seen to turn letters into other words; and that it was, from
    /// the connection before.
    pub fn soft_learned(&self) -> bool {
        self.soft.converts()
    }

    pub fn soft_learn(&mut self, converts: bool) {
        self.soft.learned(converts);
    }

    /// The keyboard goes, or something is clicked: what is being composed is sent or dropped, once.
    pub fn soft_finish(&mut self, now: u64) {
        self.with_soft(|s, o| s.finish(now, o), now);
    }

    /// Before anything of the row: `false` if a word has to be chosen first.
    pub fn soft_ready(&mut self, now: u64) -> bool {
        let mut ok = true;
        self.with_soft(|s, o| ok = s.may_press(now, o), now);
        ok
    }

    /// A key of the row above the keyboard, or one that [`crate::route`] sends directly.
    pub fn soft_key(&mut self, now: u64, code: &str, shift: bool) {
        if let Some(c) = row_key(code).filter(|_| self.soft_ready(now)) {
            self.with_soft(|s, o| s.key(c, shift, o), now);
        }
    }

    /// Ctrl, Meta, Alt or Shift of the row, by its place in this order.
    pub fn soft_modifier(&mut self, now: u64, i: usize) {
        if self.soft_ready(now) {
            self.with_soft(|s, _| s.tap_modifier(now, i), now);
        }
    }

    // -------------------------------------------------------------- settings

    pub fn set_swap(&mut self, swap: bool) {
        self.release();
        self.input.swap = swap;
    }

    pub fn set_quality(&mut self, q: Quality) {
        self.cfg.quality = q;
        if self.is_active() {
            self.send(option(OptionMessage {
                image_quality: q.to_message().into(),
                ..Default::default()
            }));
        }
    }

    pub fn set_fps(&mut self, now: u64, fps: u32) {
        self.cfg.fps = fps.max(1);
        if self.is_active() {
            let n = self.cfg.fps;
            self.with_video(|v, o| v.set_full(now, n, o));
        }
    }

    pub fn set_keep_resolution(&mut self, on: bool) {
        self.cfg.keep_resolution = on;
        if self.is_active() {
            self.send(option(OptionMessage {
                qrd_keep_resolution: yes_no(on),
                ..Default::default()
            }));
        }
    }

    /// Only look: everything is let go of and nothing more goes out from here. The device is told
    /// as well and holds input back a second time; it then keeps its clipboard to itself.
    ///
    /// 仅观看：先松开所有键，这一端不再发送任何操作；同时告诉对方，由对方再挡一层（对方因此也不再
    /// 发来剪贴板）。
    pub fn set_view_only(&mut self, on: bool) {
        if on == self.cfg.view_only {
            return;
        }
        self.soft_finish(self.ticked_at);
        self.release();
        self.stop_typing();
        self.cfg.view_only = on;
        self.input.forget_position();
        if self.is_active() {
            self.tell_view_only(on);
        }
    }

    fn tell_view_only(&mut self, on: bool) {
        self.send(option(OptionMessage {
            disable_keyboard: yes_no(on),
            ..Default::default()
        }));
    }

    pub fn stats(&self) -> Stats {
        let (codec, pictures, queue, restarts) = self.video.counts();
        Stats {
            codec,
            pictures,
            bytes: self.bytes,
            queue,
            restarts,
            platform: self.peer.0.clone(),
            version: self.peer.1.clone(),
        }
    }

    /// For [`Config::kept`], so that a lost connection does not lose the place.
    pub fn view_state(&self) -> Option<ViewState> {
        let d = self.displays.get(self.current)?;
        Some(ViewState {
            display: (self.current, d.width, d.height),
            view: self.view.state(),
        })
    }

    pub fn set_view(&mut self, now: u64, view: Size) {
        self.report.set_base(now, view);
    }

    /// A hidden page wants no picture, but the session stays.
    pub fn set_hidden(&mut self, now: u64, hidden: bool) {
        if hidden == self.hidden {
            return;
        }
        if hidden {
            self.hidden_at = now;
            self.checked = None;
            self.soft_finish(now);
            self.release();
            self.stop_typing();
        } else {
            // Before the picture is asked for, so that the answer does not wait behind it.
            // After a moment only, what was on its way before may still be.
            // 只离开一小会儿，之前在途的画面可能还没收完。
            let short = now.saturating_sub(self.hidden_at) < CHECK_BACK;
            self.check(now, if short { CHECK_BUSY } else { CHECK_BACK });
        }
        self.hidden = hidden;
        self.count_anew(now);
        if self.is_active() {
            if hidden {
                self.with_video(|v, o| v.hide(o));
            }
            if !self.displays.is_empty() {
                self.capture((!hidden).then_some(self.current));
                if !hidden {
                    self.with_video(|v, o| v.restart(now, true, o));
                }
            }
            self.tell_status(now);
        }
    }

    /// The page is back, or the network is: is the connection still there? Without an answer it is
    /// given up long before [`SILENCE_TIMEOUT`]. Whatever arrives later than at once will do for one.
    ///
    /// 页面或网络回来了：连接还在不在？几秒内没有回应就放弃，不等 [`SILENCE_TIMEOUT`]。稍后收到的任何数据
    /// 都算回应。
    pub fn check(&mut self, now: u64, wait: u64) {
        if self.is_active() {
            self.checked = Some((now, wait));
            self.echo(now);
        }
    }

    /// The time before now says nothing about the connection. But a pause stays until something is
    /// received: neither a look at another tab nor a sleep shows that the connection works.
    ///
    /// 之前的时间不能说明连接好坏，重新计时。但已经暂停的不解除，要等真的收到数据：切换标签页或睡眠
    /// 醒来，都不说明连接已经恢复。
    fn count_anew(&mut self, now: u64) {
        if !self.paused {
            self.quiet_from = now;
        }
    }

    /// Whatever comes first after a sleep, the time before it counts for nothing.
    ///
    /// 睡眠醒来后，不论先来的是定时器、数据还是解码器的消息，之前的时间都不算。
    fn notice_gap(&mut self, now: u64) {
        if now.saturating_sub(self.ticked_at) > TICK_GAP {
            self.count_anew(now);
            self.video.wake(now);
            if let Some((_, wait)) = self.checked {
                self.check(now, wait);
            }
        }
        self.ticked_at = now;
    }

    /// How the connection and the picture are doing, and with it whether input goes out. Nothing is
    /// said to a hidden page: browsers let its timers rest, and nobody looks.
    ///
    /// 连接和画面现在怎样，并据此决定是否发送操作。页面在后台时不判断：浏览器会放慢它的定时器，也没有
    /// 人在看。
    fn tell_status(&mut self, now: u64) {
        if !self.is_active() {
            return;
        }
        let quiet = if self.hidden {
            0
        } else {
            now.saturating_sub(self.quiet_from)
        };
        let secs = (quiet / 1000) as u32;
        let status = match self.video.wait(now) {
            _ if quiet >= STALLED_AFTER => Status::Stalled(secs),
            _ if quiet >= SLOW_AFTER => Status::Slow(secs),
            _ if self.hidden || self.displays.is_empty() => Status::Fine,
            Wait::No => Status::Fine,
            Wait::Picture => Status::Picture,
            Wait::PictureLong => Status::PictureLong,
            Wait::Decoder => Status::Decoder,
        };
        if quiet >= STALLED_AFTER && !self.paused {
            // Before the pause, or it would hold these back too.
            // 要在暂停之前松开，否则松开的消息也发不出去。
            self.release();
            self.paused = true;
        }
        if status != self.status {
            self.status = status;
            self.out.push(Action::Status(status));
        }
    }

    /// Call every 250 ms or so.
    pub fn on_tick(&mut self, now: u64) {
        if self.step == Step::Closed {
            return;
        }
        self.notice_gap(now);
        let since = |t: u64| now.saturating_sub(t);
        let waiting = !matches!(self.step, Step::Asking | Step::Active | Step::Files);
        if since(self.heard_at) >= SILENCE_TIMEOUT
            || (waiting && since(self.step_at) >= STEP_TIMEOUT)
        {
            return self.close("timeout", "");
        }
        if self.checked.is_some_and(|(at, wait)| since(at) >= wait) {
            return self.close("timeout", "");
        }
        let every = if self.moving { PING_MOVING } else { PING_EVERY };
        if self.login.is_some() && since(self.pinged_at) >= every {
            self.pinged_at = now;
            self.echo(now);
        }
        if self.step == Step::Files && since(self.pinged_at) >= PING_EVERY {
            self.pinged_at = now;
            self.echo(self.files.mark());
        }
        if !self.is_active() {
            return;
        }
        if since(self.held_at) >= HELD_EVERY {
            self.held_at = now;
            if let Some(m) = self.input.report() {
                self.send(m);
            }
        }
        let display = self
            .displays
            .get(self.current)
            .map_or((0, 0), |d| (d.width, d.height));
        if let Some(size) = self.report.due(now, display) {
            self.send(option(OptionMessage {
                qrd_view_size: view_size(size),
                ..Default::default()
            }));
        }
        self.with_soft(|s, o| s.tick(now, o), now);
        self.on_typing(now);
        self.on_lock_tick(now);
        if self.grant_at.is_some_and(|t| since(t) >= GRANT_ANSWER) {
            self.grant(vec![], "lost");
        }
        if !self.hidden && !self.displays.is_empty() {
            let heard_at = self.heard_at;
            self.with_video(|v, o| v.on_tick(now, heard_at, o));
        }
        self.tell_status(now);
    }

    /// The user ends the session: lets go of the keys and tells the device.
    pub fn leave(&mut self) {
        self.release();
        self.send(misc(misc::Union::CloseReason(String::new())));
        self.close("left", "");
    }
}

fn rect_of(d: &DisplayInfo) -> Rect {
    Rect {
        x: d.x,
        y: d.y,
        w: d.width,
        h: d.height,
    }
}
