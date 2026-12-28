//! QRDesk (doc 63 §3.6): the host side of a session from a browser.
//!
//! The ID server signs a one-time ticket and sends it with the connection request
//! (`PunchHole.qrd_web_ticket`); the page signs the login with the throw-away key the ticket
//! names. This file holds the decisions, as functions that can be tested without a connection:
//! whether a request is let near this device at all ([`admit`], [`begin`]), whether a login is
//! good ([`use_ticket`]), and what a browser may send before ([`early`]) and after it is logged in
//! ([`accepts`], [`option_for`], [`may_have`]). `rendezvous_mediator.rs` and
//! `server/connection.rs` act on them.
//!
//! What must hold, whatever the page or the network sends:
//! - Off unless the user switched it on ([`allowed`]). The server cannot switch it on: the
//!   option is not in `qrd_api::ALLOWED_REMOTE_OPTIONS`.
//! - Every ticket logs in at most once, and every error ends the connection. There is no way
//!   from here to the same-account, recent-session, hand-over, switch-sides or broker logins.
//! - A browser session never gets more than [`may_have`] and the local settings both allow.
//!   Messages are let in by name; a new kind is refused until it is added here.
//! - The peer's address is the one in the ticket. The one in the request (240.0.0.0/4) is only
//!   a label to send back.
//!
//! 浏览器会话的被控端（文档 63 §3.6）。
//!
//! ID 服务器签一张一次性票据，随连接请求送来（`PunchHole.qrd_web_ticket`）；网页用票据里写明的临
//! 时密钥给登录签名。本文件只放判断，写成不用连接就能测试的函数：请求能不能接近本机
//! （[`admit`]、[`begin`]）、登录是否有效（[`use_ticket`]）、浏览器在登录前（[`early`]）和
//! 登录后（[`accepts`]、[`option_for`]、[`may_have`]）能发什么。由 `rendezvous_mediator.rs` 和
//! `server/connection.rs` 执行。
//!
//! 不论网页或网络送来什么，都必须成立：
//! - 用户没打开开关就不接受（[`allowed`]）。服务器无法替用户打开：该选项不在
//!   `qrd_api::ALLOWED_REMOTE_OPTIONS` 里。
//! - 每张票据最多登录一次，任何一步出错都断开。从这里走不到同账号、近期会话、交接票据、切换控制
//!   方向和会话代理这几条登录途径。
//! - 浏览器会话的权限不超过 [`may_have`] 与本机设置的交集。消息按名单放行，新增的种类在加进来之
//!   前一律拒绝。
//! - 对方地址以票据里的为准。请求里的地址（240.0.0.0/4）只是原样带回的标签。

use hbb_common::{
    compress::decompress_with_limit,
    config::{keys, option2bool, Config},
    message_proto::{
        message, misc, option_message::BoolOption, qrd_web_file, Clipboard, ClipboardFormat,
        LoginRequest, Message, MultiClipboards, OptionMessage, PeerInfo, SwitchDisplay,
    },
    password_security::ApproveMode,
    protobuf::{EnumOrUnknown, MessageField},
    qrd_web_ticket::{self, WebTicket, NONCE_LEN},
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};

/// Lets browsers signed in to this device's account control it. Starts with `allow-`, so an
/// unset option is off (`option2bool`).
///
/// 允许已登录本设备所属账号的浏览器控制本机。以 `allow-` 开头，未设置就是关（`option2bool`）。
pub const OPT_ALLOW: &str = "allow-qrd-browser";
/// A browser must give the device password as well; off when unset.
pub const OPT_ASK_PASSWORD: &str = "allow-qrd-browser-ask-password";

/// Browser sessions may also move files to and from two fixed folders (doc 71 §6.3); off when unset. The
/// server cannot switch it on either.
///
/// 浏览器会话还可以与两个固定文件夹互传文件（文档 71 §6.3），未设置就是关。服务器同样不能替用户打开。
pub const OPT_FILES: &str = "allow-qrd-browser-files";

/// The server cannot tell which way a refusal went; these are for the log and the page.
pub const ERR_OFF: &str = "Browser control is turned off on this device";
pub const ERR_ID_LIST: &str = "This device only accepts listed device IDs, and a browser has none";
pub const ERR_LOGIN: &str = "Browser login refused";
pub const ERR_KIND: &str = "A browser can only control the screen";

/// What starts the controller ID of a browser session.
pub const ID_PREFIX: &str = "web:";

/// Whether the user of this device has switched browser control on. Asked for every request, again
/// after the handshake, and all through a session, so that switching it off ends that too.
///
/// 本机用户是否打开了浏览器控制。每个请求都问，握手后再问，会话期间也一直在问，所以关掉时正在进行的
/// 会话也会结束。
pub fn allowed() -> bool {
    #[cfg(test)]
    if tests::SWITCHED_ON.load(std::sync::atomic::Ordering::SeqCst) {
        return true;
    }
    option2bool(OPT_ALLOW, &Config::get_option(OPT_ALLOW))
}

/// See [`OPT_ASK_PASSWORD`].
pub fn ask_password() -> bool {
    option2bool(OPT_ASK_PASSWORD, &Config::get_option(OPT_ASK_PASSWORD))
}

/// All three switches that files need: browser control, files from browsers, and files at all. The last
/// is asked locally, as what the server says about permissions does not count for browsers.
///
/// 传文件要的三个开关：浏览器控制、浏览器传文件、允许传输文件。最后一项只看本机设置，服务器给的权限对浏览器不算
/// 数。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn files_on() -> bool {
    all_three(
        allowed(),
        option2bool(OPT_FILES, &Config::get_option(OPT_FILES)),
        crate::Connection::is_permission_enabled_locally(keys::OPTION_ENABLE_FILE_TRANSFER),
    )
}

fn all_three(browsers: bool, their_files: bool, files: bool) -> bool {
    browsers && their_files && files
}

/// `qrd_web` in the heartbeat: this version can take browser sessions, and whether it will.
pub fn heartbeat_field(on: bool) -> serde_json::Value {
    serde_json::json!({ "v": 1, "on": on })
}

/// Whether a request's address is one the server made up for a browser. No device has one, so
/// it must never be taken for the peer's.
///
/// 请求里的地址是否是服务器为浏览器编的。没有设备会有这种地址，绝不能当成对方的地址。
pub fn is_label(addr: &SocketAddr) -> bool {
    matches!(addr.ip().to_canonical(), IpAddr::V4(ip) if ip.octets()[0] >= 240)
}

/// Where a connection comes from, when that is a browser. Made only from a ticket that
/// [`admit`] accepted, and passed on inside `ConnectionMeta`.
///
/// 连接来自浏览器时的来历。只由 [`admit`] 核对过的票据生成，随 `ConnectionMeta` 传递。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebOrigin {
    #[serde(with = "TicketWire")]
    pub ticket: WebTicket,
    /// T, the fingerprint of this connection's v2 handshake (`tcp::Encrypt::fingerprint`),
    /// as this side computed it. `None` until then; no login without it.
    ///
    /// T：本机算出的、这条连接的 v2 握手指纹。握手前为 `None`，没有它就不能登录。
    pub transcript: Option<[u8; 32]>,
}

/// [`WebTicket`] for the session broker's local socket. That file is shared with the server
/// and has no serde.
#[derive(Serialize, Deserialize)]
#[serde(remote = "WebTicket")]
struct TicketWire {
    target: String,
    session: String,
    account: String,
    page_pk: [u8; 32],
    nonce: [u8; NONCE_LEN],
    ip: IpAddr,
    exp: i64,
}

impl WebOrigin {
    pub fn new(ticket: WebTicket) -> Self {
        Self {
            ticket,
            transcript: None,
        }
    }

    /// The browser's address, as the server saw it. The port is not known.
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.ticket.ip, 0)
    }

    /// What this device calls the browser. From the ticket, never from the page: it would otherwise
    /// choose under whose name it appears in the window and the audit log.
    ///
    /// 本机对这个浏览器的称呼。取自票据，不采信网页：否则它可以自选在窗口和审计记录里显示成谁。
    pub fn controller_id(&self) -> String {
        format!("{ID_PREFIX}{}", self.ticket.session)
    }

    /// The page's login with everything replaced that is not its to say: who it is, and what
    /// native controllers use to get in without a password or to unlock more. Written as a list
    /// of what is kept, so that a new field is dropped until somebody looks at it.
    ///
    /// 网页的登录请求，去掉它无权声明的内容：自己是谁，以及原生控制端用来免密或取得更多能力的字
    /// 段。写成“保留哪些”，新增字段在有人看过之前自动丢弃。
    pub fn login(&self, lr: &LoginRequest) -> LoginRequest {
        LoginRequest {
            username: self.ticket.target.clone(),
            password: lr.password.clone(),
            my_id: self.controller_id(),
            my_name: self.ticket.account.clone(),
            my_platform: "Web".to_owned(),
            option: MessageField::from_option(lr.option.as_ref().and_then(|o| option_for(o).0)),
            video_ack_required: lr.video_ack_required,
            session_id: lr.session_id,
            version: lr.version.clone(),
            qrd_caps: lr.qrd_caps & crate::client::QRD_CAP_HELD,
            // Shown in the connection window where native controllers have their device name.
            qrd_device_name: self.ticket.ip.to_string(),
            ..Default::default()
        }
    }
}

// ------------------------------------------------------------------ the request

/// First look at a request with a ticket, before anything is connected. `on` is [`allowed`];
/// `server_key` is the configured key in base64, and without one nothing is accepted.
///
/// 带票据的请求在建立任何连接之前的第一次核对。`on` 即 [`allowed`]；`server_key` 是配置的
/// base64 公钥，没有配置就一律拒绝。
pub fn admit(
    on: bool,
    server_key: &str,
    wire: &[u8],
    own_id: &str,
    now: i64,
) -> Result<WebTicket, &'static str> {
    if !on {
        return Err(ERR_OFF);
    }
    let Some(pk) = crate::common::get_rs_pk(server_key) else {
        return Err("no server key configured");
    };
    let ticket = qrd_web_ticket::verify_ticket(&pk.0, wire, own_id, now)?;
    if is_used(&USED, &ticket.nonce) {
        return Err("web ticket: already used");
    }
    Ok(ticket)
}

type Nonce = [u8; NONCE_LEN];

lazy_static::lazy_static! {
    static ref IN_PROGRESS: Mutex<HashSet<Nonce>> = Default::default();
    static ref USED: Mutex<HashMap<Nonce, i64>> = Default::default();
}

/// Held while a request is being served, up to the end of its session.
pub struct InProgress(Nonce);

impl Drop for InProgress {
    fn drop(&mut self) {
        IN_PROGRESS.lock().unwrap().remove(&self.0);
    }
}

/// The server repeats a request every 4 s until it is answered. `None`: this ticket is being
/// served already, so the repeat is to be ignored; it is not an attack. This says nothing about
/// whether the ticket has been used: that is only known once the page has signed.
///
/// 服务器在收到应答前每 4 秒重发一次请求。返回 `None` 表示这张票据正在处理，忽略这次重发即可，不是
/// 攻击。它不表示票据已用过：要等网页签过名才算用过。
pub fn begin(ticket: &WebTicket) -> Option<InProgress> {
    IN_PROGRESS
        .lock()
        .unwrap()
        .insert(ticket.nonce)
        .then(|| InProgress(ticket.nonce))
}

// ------------------------------------------------------------------ the login

/// More than this many browser logins within a ticket's life is not normal use.
const MAX_USED: usize = 4096;

/// An early look, to refuse a used ticket before connecting. It decides nothing: only
/// [`use_ticket_in`] uses a ticket up, with its check and its note under one lock.
///
/// 提前看一眼，在连接之前就拒绝用过的票据。不作最终判断：只有 [`use_ticket_in`] 会用掉票据，检查和登记
/// 在同一把锁内。
fn is_used(used: &Mutex<HashMap<Nonce, i64>>, nonce: &Nonce) -> bool {
    used.lock().unwrap().contains_key(nonce)
}

/// Uses up the ticket of this connection. `Ok` exactly once per ticket: only then is the page
/// who the ticket says. `challenge` must be the one this connection sent.
///
/// 用掉这条连接的票据。每张票据只有一次 `Ok`，此时才能确认网页就是票据所写的一方。`challenge` 必
/// 须是本连接发出的那个。
pub fn use_ticket(origin: &WebOrigin, challenge: &str, sig: &[u8]) -> Result<(), &'static str> {
    use_ticket_in(&USED, origin, challenge, sig, || {
        hbb_common::get_time() / 1000
    })
}

/// [`use_ticket`] with its table and clock. The steps and their order are laid down in
/// `qrd_web_ticket.rs`, all under one lock:
/// 1. not expired, by a clock read under the lock: with an earlier reading, another login could
///    drop this nonce as expired in between, and the ticket would work twice;
/// 2. the page's signature, before anything is noted: a copied ticket must not use it up;
/// 3. the nonce, once. Only expired ones are dropped; a full table refuses the login.
///
/// 带上表和时钟的 [`use_ticket`]。步骤和顺序由 `qrd_web_ticket.rs` 规定，全程不放锁：
/// 1. 未过期，时钟在锁内读取：若用更早读到的时间，别的登录可能在中间把这个 nonce 当作过期清掉，票
///    据就能用两次；
/// 2. 网页的签名，先于任何登记：抄到票据的人不能抢先把它用掉；
/// 3. 登记 nonce，只能一次。只清理已过期的；表满了就拒绝登录。
fn use_ticket_in(
    used: &Mutex<HashMap<Nonce, i64>>,
    origin: &WebOrigin,
    challenge: &str,
    sig: &[u8],
    clock: impl FnOnce() -> i64,
) -> Result<(), &'static str> {
    let ticket = &origin.ticket;
    let Some(transcript) = origin.transcript.as_ref() else {
        return Err("web login: no handshake fingerprint");
    };
    let mut used = used.lock().unwrap();
    let now = clock();
    if now > ticket.remember_until() {
        return Err("web login: ticket expired");
    }
    qrd_web_ticket::verify_login(ticket, challenge, transcript, sig)?;
    used.retain(|_, until| *until >= now);
    if used.contains_key(&ticket.nonce) {
        return Err("web login: ticket already used");
    }
    if used.len() >= MAX_USED {
        return Err("web login: too many logins");
    }
    used.insert(ticket.nonce, ticket.remember_until());
    Ok(())
}

/// What is still missing after a good ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Nothing,
    /// Somebody at this device has to accept.
    Click,
    Password,
}

/// "Accept by click only" always asks, like it does for a device of the same account.
///
/// 设为“只能点击同意”时总要询问，与同账号设备一样。
pub fn need(mode: ApproveMode, ask_password: bool, has_password: bool) -> Need {
    match mode {
        ApproveMode::Click => Need::Click,
        _ if !ask_password => Need::Nothing,
        ApproveMode::Both if !has_password => Need::Click,
        _ => Need::Password,
    }
}

// ------------------------------------------------------------------ the session

/// Permissions a browser session can have, if the local settings agree. The connection window
/// can take them away and give them back, nothing else. No sound: what is turned off on the page
/// must not depend on the page (doc 63 §3.1).
///
/// 浏览器会话最多能有的权限，还要本机设置同意。连接窗口可以收回和还回这几项，别的都给不了。没有
/// 声音：不提供的功能不能只靠网页自觉（文档 63 §3.1）。
pub fn may_have(permission: &str) -> bool {
    matches!(
        permission,
        keys::OPTION_ENABLE_KEYBOARD | keys::OPTION_ENABLE_CLIPBOARD
    )
}

/// The option behind a permission's name in the connection window (`Data::SwitchPermission`).
pub fn option_of(name: &str) -> Option<&'static str> {
    match name {
        "keyboard" => Some(keys::OPTION_ENABLE_KEYBOARD),
        "clipboard" => Some(keys::OPTION_ENABLE_CLIPBOARD),
        _ => None,
    }
}

/// Whether a message of a browser that has not logged in yet is looked at. A 2FA code only
/// after the page has `signed`: without a ticket nobody may try codes.
///
/// 浏览器登录前的消息是否处理。两步验证码要等网页签名（`signed`）之后：没有票据就不能试码。
pub fn early(msg: &Message, signed: bool) -> bool {
    match msg.union.as_ref() {
        Some(message::Union::Auth2fa(_)) => signed,
        Some(message::Union::LoginRequest(_)) | Some(message::Union::TestDelay(_)) => true,
        Some(message::Union::Misc(m)) => matches!(m.union, Some(misc::Union::CloseReason(_))),
        _ => false,
    }
}

/// The messages a browser session may send once it is logged in: keyboard and mouse, text
/// clipboard, picture acknowledgements, quality, which display, locking the screen (doc 71
/// §3.2), and asking for a file connection. Everything else is refused,
/// such as files themselves, terminal, screenshots, voice calls, switching sides, changing the resolution
/// or restarting. (Closing, delay tests and the like are allowed for every session elsewhere.)
///
/// 浏览器会话登录后可以发的消息：键鼠、文字剪贴板、画面确认、画质、看哪个显示器、锁屏和申请传文件的连
/// 接。其余一律拒绝，例如文件本身、终端、截屏、语音、切换控制方向、改分辨率、重启。（关闭、测延迟等对所有会话都放行，不
/// 在这里。）
pub fn accepts(msg: &Message) -> bool {
    match msg.union.as_ref() {
        Some(message::Union::MouseEvent(_)) | Some(message::Union::KeyEvent(_)) => true,
        Some(message::Union::Clipboard(c)) => is_text(c),
        Some(message::Union::MultiClipboards(m)) => m.clipboards.iter().all(is_text),
        Some(message::Union::Misc(m)) => match m.union.as_ref() {
            Some(misc::Union::Option(o)) => option_for(o).1,
            // A size would change the display's resolution.
            // 带尺寸就会改显示器分辨率。
            Some(misc::Union::SwitchDisplay(s)) => sizeless(s),
            Some(misc::Union::CaptureDisplays(_))
            | Some(misc::Union::MessageQuery(_))
            | Some(misc::Union::RefreshVideo(_))
            | Some(misc::Union::RefreshVideoDisplay(_))
            | Some(misc::Union::VideoReceived(_))
            | Some(misc::Union::AutoAdjustFps(_))
            | Some(misc::Union::QrdHeld(_))
            // Only the request; the answers are ours.
            | Some(misc::Union::QrdWebLock(_)) => true,
            Some(misc::Union::QrdWebFile(f)) => matches!(
                f.union,
                Some(qrd_web_file::Union::Ask(_)) | Some(qrd_web_file::Union::OpenFolder(_))
            ),
            _ => false,
        },
        _ => false,
    }
}

/// The same for a file connection of a browser: what a page says about its files, and nothing else. No
/// input, no picture, no options, none of the files messages of native controllers.
///
/// 浏览器文件连接可以发的消息：只有网页一方关于文件的几种。键鼠、画面、选项以及原生控制端的文件消息一律不收。
pub fn accepts_on_files(msg: &Message) -> bool {
    use qrd_web_file::Union::*;
    let Some(message::Union::Misc(m)) = msg.union.as_ref() else {
        return false;
    };
    let Some(misc::Union::QrdWebFile(f)) = &m.union else {
        return false;
    };
    matches!(
        f.union,
        Some(Offer(_))
            | Some(Data(_))
            | Some(Credit(_))
            | Some(Cancel(_))
            | Some(List(_))
            | Some(Get(_))
    )
}

fn sizeless(s: &SwitchDisplay) -> bool {
    s.width == 0 && s.height == 0
}

fn is_text(c: &Clipboard) -> bool {
    c.format.enum_value() == Ok(ClipboardFormat::Text)
}

/// The settings a browser session may change: picture quality, and turning things off for
/// itself. Returns them, and whether that was all the message asked for.
///
/// 浏览器会话可以改的设置：画质，以及为自己关掉某些功能。返回这些设置，以及消息是否只要求了这些。
pub fn option_for(o: &OptionMessage) -> (Option<OptionMessage>, bool) {
    let mut kept = OptionMessage::new();
    // A wrong enum number is not kept, so it counts as something else asked for.
    if o.image_quality.enum_value().is_ok() {
        kept.image_quality = o.image_quality;
    }
    kept.custom_image_quality = o.custom_image_quality.max(0);
    kept.custom_fps = o.custom_fps.max(0);
    kept.supported_decoding = o.supported_decoding.clone();
    kept.qrd_view_size = o.qrd_view_size;
    let known = |b: EnumOrUnknown<BoolOption>| match b.enum_value() {
        Ok(_) => b,
        Err(_) => BoolOption::NotSet.into(),
    };
    kept.disable_audio = known(o.disable_audio);
    kept.disable_clipboard = known(o.disable_clipboard);
    kept.disable_keyboard = known(o.disable_keyboard);
    kept.show_remote_cursor = known(o.show_remote_cursor);
    kept.qrd_keep_resolution = known(o.qrd_keep_resolution);
    let all = kept == *o;
    let any = kept != OptionMessage::new();
    (any.then_some(kept), all)
}

/// What may be put on this side's clipboard goes both ways: only the text is sent to a browser.
/// `None`: nothing to send.
///
/// 剪贴板两个方向都只有文字：发给浏览器时只留文字。`None` 表示没有可发的。
pub fn text_only(all: &MultiClipboards) -> Option<Message> {
    let text = all.clipboards.iter().find(|c| is_text(c))?;
    let mut msg = Message::new();
    msg.set_clipboard(text.clone());
    Some(msg)
}

/// What a browser is told about this device beyond the ordinary `PeerInfo`. Left out are, among
/// others, the LAN addresses, the SSH host keys and the virtual displays.
///
/// 除普通 `PeerInfo` 外告诉浏览器的本机情况。内网地址、SSH 主机公钥、虚拟显示器等都不给。
pub fn trim_additions(all: &mut serde_json::Map<String, serde_json::Value>) {
    all.retain(|k, _| matches!(k.as_str(), "is_wayland" | "headless"));
}

/// What only a browser is told, in the answer to its login. A `PeerInfo` later in the session does not
/// have it; the page goes by the first one (doc 71 §6.5).
///
/// 只告诉浏览器的内容，放在登录应答里。会话中途的 `PeerInfo` 不带，网页以第一次的为准。
///
/// `files`: this session can move files, at this moment as well.
pub fn add_own(all: &mut serde_json::Map<String, serde_json::Value>, files: bool) {
    all.insert("qrd_web_lock".to_owned(), serde_json::json!(1));
    if files {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let fetching = crate::qrd_web_files::FETCHING;
        // A phone does not hand files to browsers.
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let fetching = false;
        let v = files_offered(fetching);
        all.insert("qrd_web_files".to_owned(), v);
    }
}

/// Without `fetch` the page can send files, but not take any. The page reads these names.
///
/// 没有 `fetch` 时，网页只能发来文件，不能取走。网页按这些名字读取。
fn files_offered(fetching: bool) -> serde_json::Value {
    let mut v = serde_json::json!({ "v": 1, "on": true });
    if fetching {
        v["fetch"] = true.into();
    }
    v
}

/// [`trim_additions`] for a `PeerInfo` that is sent during the session, after a display was
/// plugged in, say.
///
/// 会话中途（例如插拔显示器后）发送的 `PeerInfo` 也要经过 [`trim_additions`]。
pub fn trim_peer_info(pi: &mut PeerInfo) {
    let mut all = serde_json::from_str(&pi.platform_additions).unwrap_or_default();
    trim_additions(&mut all);
    pi.platform_additions = if all.is_empty() {
        String::new()
    } else {
        serde_json::Value::Object(all).to_string()
    };
}

/// How long a browser may take to sign. Its page does so at once. Whoever copied a ticket cannot
/// sign at all, but would keep the real page out as long as the connection lasted.
///
/// 浏览器最多多久必须签名。网页是立刻签的；抄到票据的人签不了，却能在连接存续期间把真正的网页挡
/// 在外面。
pub const SIGN_WITHIN: Duration = Duration::from_secs(60);

/// Refused messages of one connection before its login, after which it ends.
///
/// 一条连接登录前最多容忍这么多条不允许的消息，超过就断开。
pub const MAX_EARLY_REFUSED: u32 = 20;

/// Logins on one connection: the first, and one for every try at the password. The wrong ones
/// are also counted for the whole device.
///
/// 一条连接最多登录这么多次：第一次，加上每次试密码。错误的密码另外还按整台设备计数。
pub const MAX_LOGINS: u32 = 20;

const MAX_CLIPS: usize = 8;
const MAX_CLIP_TEXT: usize = 1024 * 1024;

/// The clipboard of a browser, unpacked, if it is no more than 1 MiB of text in all. A small
/// message may unpack to far more, so unpacking stops at the limit.
///
/// 浏览器发来的剪贴板，解压后总共不超过 1 MiB 文字才接受。很小的消息可以解压出很多内容，所以到了
/// 上限就停止解压。
pub fn unpack_text(clips: Vec<Clipboard>) -> Option<Vec<Clipboard>> {
    if clips.len() > MAX_CLIPS {
        return None;
    }
    let mut left = MAX_CLIP_TEXT;
    clips
        .into_iter()
        .map(|mut c| {
            if c.compress {
                c.content = decompress_with_limit(&c.content, left).ok()?.into();
                c.compress = false;
            }
            left = left.checked_sub(c.content.len())?;
            Some(c)
        })
        .collect()
}

/// What a test gets for a login that passed the ticket.
#[cfg(test)]
pub const TEST_SIGNED_IN: &str = "test: signed in";

#[cfg(test)]
pub mod tests {
    use super::*;
    use hbb_common::{
        message_proto::{login_response, AudioFormat, FileTransfer, Misc},
        protobuf::Message as _,
        sodiumoxide::crypto::sign,
        tcp, tokio, Stream,
    };
    use std::sync::{atomic::AtomicBool, Arc, Barrier};

    /// The option itself is never set in a test: that would write to a real config.
    pub static SWITCHED_ON: AtomicBool = AtomicBool::new(false);

    const NOW: i64 = 1_800_000_000;
    const T: [u8; 32] = [7; 32];

    fn key(n: u8) -> (sign::PublicKey, sign::SecretKey) {
        sign::keypair_from_seed(&sign::Seed([n; 32]))
    }

    /// The page key is `key(2)`, the server's `key(1)`.
    fn ticket(target: &str, nonce: u8, exp: i64) -> WebTicket {
        WebTicket {
            target: target.to_owned(),
            session: "s-1".to_owned(),
            account: "alice".to_owned(),
            page_pk: key(2).0 .0,
            nonce: [nonce; NONCE_LEN],
            ip: "203.0.113.5".parse().unwrap(),
            exp,
        }
    }

    fn origin(t: &WebTicket, transcript: [u8; 32]) -> WebOrigin {
        WebOrigin {
            ticket: t.clone(),
            transcript: Some(transcript),
        }
    }

    pub fn signed(t: &WebTicket, challenge: &str, transcript: &[u8; 32]) -> Vec<u8> {
        qrd_web_ticket::sign_login(&key(2).1, &t.target, challenge, transcript, &t.nonce)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn qrd_web_is_off_until_switched_on() {
        assert!(!option2bool(OPT_ALLOW, ""));
        assert!(!option2bool(OPT_ALLOW, "N"));
        assert!(option2bool(OPT_ALLOW, "Y"));
        assert!(!option2bool(OPT_ASK_PASSWORD, ""));
        // Nor can the server switch it on.
        assert!(!option2bool(OPT_FILES, "") && !option2bool(OPT_FILES, "N"));
        assert!(option2bool(OPT_FILES, "Y"));
        let mut o: HashMap<String, String> = [OPT_ALLOW, OPT_ASK_PASSWORD, OPT_FILES]
            .map(|k| (k.to_owned(), "Y".to_owned()))
            .into();
        crate::hbbs_http::qrd_api::filter_remote_options(&mut o);
        assert!(o.is_empty());
        assert_eq!(heartbeat_field(false).to_string(), r#"{"on":false,"v":1}"#);
    }

    #[test]
    fn qrd_web_files_need_all_three_switches() {
        for n in 0..8 {
            let on = |bit: u8| n & bit != 0;
            assert_eq!(all_three(on(1), on(2), on(4)), n == 7);
        }
        // Not set in a test's configuration, so off.
        assert!(!files_on());
        let mut all = Default::default();
        add_own(&mut all, false);
        assert!(!all.contains_key("qrd_web_files"));
        add_own(&mut all, true);
        assert_eq!(all["qrd_web_files"].to_string(), r#"{"on":true,"v":1}"#);
        let fetching = serde_json::json!({ "v": 1, "on": true, "fetch": true });
        assert_eq!(files_offered(true), fetching);
        trim_additions(&mut all);
        assert!(all.is_empty());
    }

    #[test]
    fn qrd_web_request_needs_switch_key_and_ticket() {
        let server = crate::encode64(key(1).0 .0);
        let wire = qrd_web_ticket::sign_ticket(&key(1).1, &ticket("111", 1, NOW + 120)).unwrap();
        let ok = |on, k: &str, w: &[u8], id, now| admit(on, k, w, id, now);
        assert!(ok(true, &server, &wire, "111", NOW).is_ok());
        assert_eq!(ok(false, &server, &wire, "111", NOW), Err(ERR_OFF));
        for no_key in ["", "not base64!", "AAAA"] {
            assert!(ok(true, no_key, &wire, "111", NOW).is_err(), "{no_key}");
        }
        let other = crate::encode64(key(3).0 .0);
        assert!(ok(true, &other, &wire, "111", NOW).is_err());
        assert!(ok(true, &server, &wire, "222", NOW).is_err());
        assert!(ok(true, &server, &wire[1..], "111", NOW).is_err());
        // To the second.
        assert!(ok(true, &server, &wire, "111", NOW + 420).is_ok());
        assert!(ok(true, &server, &wire, "111", NOW + 421).is_err());
    }

    #[test]
    fn qrd_web_repeats_are_ignored_while_served() {
        let t = ticket("111", 90, NOW);
        let first = begin(&t).expect("first");
        assert!(begin(&t).is_none());
        assert!(begin(&ticket("111", 91, NOW)).is_some());
        drop(first);
        // The relay could not be reached, say: the next repeat is a new try.
        assert!(begin(&t).is_some());
    }

    #[test]
    fn qrd_web_ticket_logs_in_once() {
        let used = Mutex::new(HashMap::new());
        let t = ticket("111", 1, NOW + 120);
        let go = |o: &WebOrigin, c: &str, s: &[u8]| use_ticket_in(&used, o, c, s, || NOW);
        let good = origin(&t, T);
        let sig = signed(&t, "abc", &T);
        // None of these uses it up: whoever copied the ticket cannot spoil it.
        assert!(go(&good, "abd", &sig).is_err());
        assert!(go(&origin(&t, [8; 32]), "abc", &sig).is_err());
        assert!(go(&good, "abc", &[]).is_err());
        assert!(go(&good, "abc", &[0; 64]).is_err());
        assert!(go(&WebOrigin::new(t.clone()), "abc", &sig).is_err());
        assert!(used.lock().unwrap().is_empty());
        assert_eq!(go(&good, "abc", &sig), Ok(()));
        assert!(go(&good, "abc", &sig).is_err());
        // Nor on another connection, properly signed for that one.
        assert!(go(&origin(&t, [8; 32]), "xyz", &signed(&t, "xyz", &[8; 32])).is_err());
        assert!(is_used(&used, &t.nonce));
    }

    /// The very second of expiry: still good, and still remembered. One second later: refused,
    /// and only then forgotten.
    #[test]
    fn qrd_web_ticket_at_the_second_of_expiry() {
        let used = Mutex::new(HashMap::new());
        let t = ticket("111", 1, NOW);
        let end = t.remember_until();
        let sig = signed(&t, "abc", &T);
        let at = |t: &WebTicket, sig: &[u8], now| {
            use_ticket_in(&used, &origin(t, T), "abc", sig, || now)
        };
        assert_eq!(at(&t, &sig, end), Ok(()));
        assert!(at(&t, &sig, end).is_err());
        // Another login in the same second does not make it forgotten.
        let other = ticket("111", 2, NOW + 60);
        let other_sig = signed(&other, "abc", &T);
        assert_eq!(at(&other, &other_sig, end), Ok(()));
        assert!(is_used(&used, &t.nonce));
        assert!(at(&t, &sig, end).is_err());
        assert!(at(&t, &sig, end + 1).is_err());
        let third = ticket("111", 3, NOW + 60);
        assert_eq!(at(&third, &signed(&third, "abc", &T), end + 1), Ok(()));
        assert!(!is_used(&used, &t.nonce));
        assert!(at(&t, &sig, end + 1).is_err());
        assert!(is_used(&used, &other.nonce));
    }

    #[test]
    fn qrd_web_full_table_refuses_rather_than_forgets() {
        let t = ticket("111", 1, NOW);
        let full: HashMap<Nonce, i64> = (0..MAX_USED as u128)
            .map(|i| ((i + (1 << 100)).to_be_bytes(), NOW))
            .collect();
        let used = Mutex::new(full);
        let sig = signed(&t, "abc", &T);
        assert!(use_ticket_in(&used, &origin(&t, T), "abc", &sig, || NOW).is_err());
        assert_eq!(used.lock().unwrap().len(), MAX_USED);
        assert!(use_ticket_in(&used, &origin(&t, T), "abc", &sig, || NOW + 1).is_ok());
    }

    /// Many connections, each properly signed by the page, one ticket.
    #[test]
    fn qrd_web_ticket_once_among_threads() {
        for round in 0..50 {
            let used = Arc::new(Mutex::new(HashMap::new()));
            let start = Arc::new(Barrier::new(8));
            let t = ticket("111", round, NOW);
            let all: Vec<_> = (0..8u8)
                .map(|n| {
                    let (used, start, t) = (used.clone(), start.clone(), t.clone());
                    std::thread::spawn(move || {
                        let (tr, c) = ([n; 32], format!("c{n}"));
                        let (o, sig) = (origin(&t, tr), signed(&t, &c, &tr));
                        start.wait();
                        // Clocks around the end of its life.
                        let now = t.remember_until() + i64::from(n % 2);
                        use_ticket_in(&used, &o, &c, &sig, || now).is_ok()
                    })
                })
                .collect();
            let good = all.into_iter().map(|h| h.join().unwrap());
            assert_eq!(good.filter(|ok| *ok).count(), 1);
        }
    }

    #[test]
    fn qrd_web_what_else_is_needed() {
        use ApproveMode::*;
        for (mode, ask, has, want) in [
            (Both, false, true, Need::Nothing),
            (Both, false, false, Need::Nothing),
            (Password, false, false, Need::Nothing),
            (Both, true, true, Need::Password),
            (Both, true, false, Need::Click),
            (Password, true, true, Need::Password),
            (Password, true, false, Need::Password),
            (Click, false, true, Need::Click),
            (Click, true, true, Need::Click),
        ] {
            assert_eq!(need(mode, ask, has), want, "{ask} {has}");
        }
    }

    #[test]
    fn qrd_web_login_is_what_the_ticket_says() {
        let page = LoginRequest {
            username: "999".to_owned(),
            password: vec![1, 2].into(),
            my_id: "123456789".to_owned(),
            my_name: "boss".to_owned(),
            my_platform: "Windows".to_owned(),
            hwid: vec![1].into(),
            avatar: "http://192.0.2.1/x".to_owned(),
            qrd_same_sig: vec![1].into(),
            qrd_handover: vec![1].into(),
            qrd_path_v: 2,
            qrd_caps: u32::MAX,
            qrd_device_name: "x".to_owned(),
            option: Some(OptionMessage {
                custom_fps: 30,
                privacy_mode: BoolOption::Yes.into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        let lr = origin(&ticket("111", 1, NOW), T).login(&page);
        let want = LoginRequest {
            username: "111".to_owned(),
            password: vec![1, 2].into(),
            my_id: "web:s-1".to_owned(),
            my_name: "alice".to_owned(),
            my_platform: "Web".to_owned(),
            qrd_caps: crate::client::QRD_CAP_HELD,
            qrd_device_name: "203.0.113.5".to_owned(),
            option: Some(OptionMessage {
                custom_fps: 30,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        assert_eq!(lr, want);
    }

    #[test]
    fn qrd_web_permissions_and_additions() {
        for o in [
            keys::OPTION_ENABLE_FILE_TRANSFER,
            keys::OPTION_ENABLE_REMOTE_RESTART,
            keys::OPTION_ENABLE_PRIVACY_MODE,
            keys::OPTION_ENABLE_TERMINAL,
            keys::OPTION_ENABLE_AUDIO,
        ] {
            assert!(!may_have(o), "{o}");
        }
        for name in ["keyboard", "clipboard"] {
            assert!(may_have(option_of(name).unwrap()));
        }
        for name in [
            "audio",
            "file",
            "restart",
            "recording",
            "block_input",
            "privacy_mode",
        ] {
            assert_eq!(option_of(name), None);
        }
        let mut a: serde_json::Map<_, _> = ["headless", "qrd_lan_addrs", "qrd_fvssh_keys"]
            .map(|k| (k.to_owned(), serde_json::json!(true)))
            .into_iter()
            .collect();
        trim_additions(&mut a);
        assert_eq!(a.keys().collect::<Vec<_>>(), ["headless"]);
        let clip = |f: ClipboardFormat| Clipboard {
            format: f.into(),
            ..Default::default()
        };
        let mut all = MultiClipboards::new();
        all.clipboards = vec![clip(ClipboardFormat::ImagePng)];
        assert!(text_only(&all).is_none());
        all.clipboards.push(clip(ClipboardFormat::Text));
        assert_eq!(
            text_only(&all).unwrap().clipboard(),
            &clip(ClipboardFormat::Text)
        );
    }

    #[test]
    fn qrd_web_display_change_tells_no_more_than_the_login() {
        let mut pi = PeerInfo {
            platform_additions: r#"{"headless":true,"virtual_displays":[{"name":"x"}]}"#.to_owned(),
            username: "u".to_owned(),
            ..Default::default()
        };
        trim_peer_info(&mut pi);
        assert_eq!(pi.platform_additions, r#"{"headless":true}"#);
        for nothing in ["", "{}", "not json", r#"{"virtual_displays":[]}"#] {
            pi.platform_additions = nothing.to_owned();
            trim_peer_info(&mut pi);
            assert_eq!(pi.platform_additions, "", "{nothing}");
        }
        assert_eq!(pi.username, "u");
    }

    #[test]
    fn qrd_web_clipboard_is_limited_once_unpacked() {
        let clip = |n: usize, compress: bool| {
            let text = vec![b'a'; n];
            Clipboard {
                compress,
                content: if compress {
                    hbb_common::compress::compress(&text)
                } else {
                    text
                }
                .into(),
                ..Default::default()
            }
        };
        const M: usize = MAX_CLIP_TEXT;
        for packed in [false, true] {
            let all = unpack_text(vec![clip(M, packed)]).unwrap();
            assert!(!all[0].compress && all[0].content.len() == M);
            assert!(unpack_text(vec![clip(M + 1, packed)]).is_none());
            assert!(unpack_text(vec![clip(M / 2, packed), clip(M / 2 + 1, packed)]).is_none());
        }
        assert!(unpack_text(vec![clip(1, false); MAX_CLIPS + 1]).is_none());
        let broken = Clipboard {
            compress: true,
            content: vec![1, 2, 3].into(),
            ..Default::default()
        };
        assert!(unpack_text(vec![broken]).is_none());
    }

    #[test]
    fn qrd_web_before_the_login() {
        let mut code = Message::new();
        code.set_auth_2fa(Default::default());
        assert!(!early(&code, false) && early(&code, true));
        let mut m = Message::new();
        m.set_login_request(Default::default());
        assert!(early(&m, false));
        for signed in [false, true] {
            m.set_switch_sides_response(Default::default());
            assert!(!early(&m, signed));
            m.set_mouse_event(Default::default());
            assert!(!early(&m, signed));
        }
    }

    #[test]
    fn qrd_web_label_address() {
        for (a, label) in [
            ("240.0.0.1:1", true),
            ("255.1.2.3:9", true),
            ("[::ffff:240.0.0.1]:1", true),
            ("203.0.113.5:1", false),
            ("10.0.0.1:1", false),
            ("[2001:db8::1]:1", false),
        ] {
            assert_eq!(is_label(&a.parse().unwrap()), label, "{a}");
        }
    }

    // ---- a page against the real handshake and session loop ----

    pub enum Seal {
        V2,
        V1,
        /// An empty key: go on without encryption.
        Plain,
        /// Not an answer to the handshake at all.
        Other,
    }

    /// "Stop sharing" ends every session of this process: held for writing by the test of that, for
    /// reading by those that need their sessions.
    pub static SESSIONS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    /// Connects a page to a new session of this process. Returns its stream and the T it
    /// computed.
    pub async fn page(t: &WebTicket, how: Seal) -> (Stream, Option<[u8; 32]>) {
        SWITCHED_ON.store(true, std::sync::atomic::Ordering::SeqCst);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (out, back) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (host, from) = back.unwrap();
        let meta = crate::server::ConnectionMeta {
            same_account: true,
            qrd_broker_resume: true,
            qrd_web: Some(WebOrigin::new(t.clone())),
            ..Default::default()
        };
        tokio::spawn(async move {
            let server = crate::server::new_empty();
            crate::server::create_tcp_connection(
                server,
                Stream::from(host, addr),
                from,
                true,
                meta,
            )
            .await
            .ok();
        });
        let mut s = Stream::from(out.unwrap(), addr);
        let id = read(&mut s).await.expect("signed id");
        let signed = id.signed_id().id.clone();
        let device = sign::PublicKey::from_slice(&Config::get_key_pair().1).unwrap();
        let (_, pk, offered) = crate::common::decode_id_pk_enc(&signed, &device).unwrap();
        let offered = if matches!(how, Seal::V2) { offered } else { 0 };
        let (mut answer, enc) = crate::common::qrd_session_key(&signed, pk, offered).unwrap();
        let mut msg = Message::new();
        match how {
            Seal::Plain => {
                answer = Default::default();
                msg.set_public_key(answer);
            }
            Seal::Other => msg.set_misc(Misc::new()),
            _ => msg.set_public_key(answer),
        }
        s.send(&msg).await.unwrap();
        let fingerprint = enc.fingerprint();
        if matches!(how, Seal::V1 | Seal::V2) {
            s.set_encrypt(enc);
        }
        (s, fingerprint)
    }

    pub async fn read(s: &mut Stream) -> Option<Message> {
        let b = hbb_common::timeout(5_000, s.next())
            .await
            .expect("no answer");
        Message::parse_from_bytes(&b?.ok()?).ok()
    }

    pub async fn challenge(s: &mut Stream) -> String {
        match read(s).await.and_then(|m| m.union) {
            Some(message::Union::Hash(h)) => h.challenge,
            m => panic!("{m:?}"),
        }
    }

    /// The error in the next login answer; `None` once the connection has ended.
    pub async fn answer(s: &mut Stream) -> Option<String> {
        loop {
            if let Some(message::Union::LoginResponse(r)) = read(s).await?.union {
                return match r.union {
                    Some(login_response::Union::Error(e)) => Some(e),
                    r => panic!("let in: {r:?}"),
                };
            }
        }
    }

    pub async fn login(s: &mut Stream, lr: LoginRequest) {
        let mut m = Message::new();
        m.set_login_request(lr);
        s.send(&m).await.unwrap();
    }

    pub fn own_ticket(nonce: u8) -> WebTicket {
        ticket(
            &Config::get_id(),
            nonce,
            hbb_common::get_time() / 1000 + 120,
        )
    }

    #[tokio::test]
    async fn qrd_web_page_logs_in_and_an_old_handshake_does_not() {
        let _sessions = SESSIONS.read().await;
        let t = own_ticket(101);
        for how in [Seal::V1, Seal::Plain, Seal::Other] {
            let (mut s, fp) = page(&t, how).await;
            assert!(fp.is_none());
            assert!(read(&mut s).await.is_none(), "must end at the handshake");
        }
        let (mut s, fp) = page(&t, Seal::V2).await;
        let c = challenge(&mut s).await;
        // Not a login: ignored, not acted on.
        let mut m = Message::new();
        m.set_switch_sides_response(Default::default());
        s.send(&m).await.unwrap();
        let mut misc = Misc::new();
        misc.set_audio_format(AudioFormat::new());
        m.set_misc(misc);
        s.send(&m).await.unwrap();
        let lr = LoginRequest {
            qrd_web_sig: signed(&t, &c, &fp.unwrap()).into(),
            ..Default::default()
        };
        login(&mut s, lr.clone()).await;
        assert_eq!(answer(&mut s).await.as_deref(), Some(TEST_SIGNED_IN));
        // The page again, with the password: same connection, no second ticket. (`lr` does not
        // turn the sound off, and the answer would say if there was any.)
        for _ in 1..MAX_LOGINS {
            login(&mut s, lr.clone()).await;
            assert_eq!(answer(&mut s).await.as_deref(), Some(TEST_SIGNED_IN));
        }
        assert!(admit_used(&t));
        // Enough. (There is no pause here as after a wrong password.)
        login(&mut s, lr).await;
        assert_eq!(answer(&mut s).await.as_deref(), Some(ERR_LOGIN));
        assert_eq!(answer(&mut s).await, None);
    }

    #[tokio::test]
    async fn qrd_web_messages_before_the_login_end_the_connection() {
        let _sessions = SESSIONS.read().await;
        let (mut s, _) = page(&own_ticket(104), Seal::V2).await;
        challenge(&mut s).await;
        let mut m = Message::new();
        m.set_mouse_event(Default::default());
        for _ in 0..=MAX_EARLY_REFUSED {
            if s.send(&m).await.is_err() {
                break;
            }
        }
        let ended = async { while read(&mut s).await.is_some() {} };
        assert!(hbb_common::timeout(5_000, ended).await.is_ok());
    }

    /// "Stop service" at this computer. Every controller learns that somebody here ended it, not
    /// that the host restarts, and only then does the answer come: the process may be ended now.
    ///
    /// 本机“停止服务”：控制端得知的是本机有人结束了会话，而不是即将重启；都得知之后才有应答。
    #[tokio::test]
    async fn qrd_web_stopping_the_service_is_not_a_restart() {
        use crate::ipc::{self, Data};
        const POSTFIX: &str = "_qrd_test_stop";
        let _sessions = SESSIONS.write().await;
        let mut pages = vec![];
        for nonce in [108, 109] {
            let (mut s, _) = page(&own_ticket(nonce), Seal::V2).await;
            challenge(&mut s).await;
            pages.push(s);
        }
        std::thread::spawn(|| ipc::start(POSTFIX));
        let mut c = loop {
            match ipc::connect(1000, POSTFIX).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        c.send(&Data::QrdStopSharing(None)).await.unwrap();
        // Nobody has read the reason yet.
        assert!(hbb_common::timeout(500, c.next()).await.is_err());
        for mut s in pages {
            let mut why = None;
            while why.is_none() {
                let m = read(&mut s).await.expect("a reason");
                if let Some(message::Union::Misc(m)) = m.union {
                    if let Some(misc::Union::CloseReason(r)) = m.union {
                        why = Some(r);
                    }
                }
            }
            assert_eq!(
                why.as_deref(),
                Some(crate::common::QRD_CLOSE_STOPPED_LOCALLY)
            );
        }
        let answer = hbb_common::timeout(2000, c.next()).await.unwrap();
        assert!(matches!(answer, Ok(Some(Data::QrdStopSharing(Some(n)))) if n >= 2));
    }

    #[tokio::test]
    async fn qrd_web_stop_sharing_at_the_host_ends_every_session() {
        let _sessions = SESSIONS.write().await;
        let mut pages = vec![];
        for nonce in [105, 106] {
            let (mut s, _) = page(&own_ticket(nonce), Seal::V2).await;
            challenge(&mut s).await;
            pages.push(s);
        }
        assert!(crate::server::qrd_close_stopped_locally() >= 2);
        for s in &mut pages {
            let mut why = None;
            while let Some(m) = read(s).await {
                if let Some(message::Union::Misc(m)) = m.union {
                    if let Some(misc::Union::CloseReason(r)) = m.union {
                        why = Some(r);
                    }
                }
            }
            assert_eq!(
                why.as_deref(),
                Some(crate::common::QRD_CLOSE_STOPPED_LOCALLY)
            );
        }
        // It is over with that: the next one stays.
        let (mut s, _) = page(&own_ticket(107), Seal::V2).await;
        challenge(&mut s).await;
        let more = async { while read(&mut s).await.is_some() {} };
        assert!(hbb_common::timeout(500, more).await.is_err());
    }

    fn admit_used(t: &WebTicket) -> bool {
        is_used(&USED, &t.nonce)
    }

    #[tokio::test]
    async fn qrd_web_bad_login_ends_the_connection() {
        let _sessions = SESSIONS.read().await;
        let t = own_ticket(102);
        let good = |c: &str, fp: &[u8; 32]| LoginRequest {
            qrd_web_sig: signed(&t, c, fp).into(),
            ..Default::default()
        };
        // Without a signature, for another connection, and for something else than the screen.
        for case in 0..3 {
            let (mut s, fp) = page(&t, Seal::V2).await;
            let c = challenge(&mut s).await;
            let mut lr = good(&c, &fp.unwrap());
            let want = match case {
                0 => {
                    lr.qrd_web_sig.clear();
                    lr.password = vec![1; 32].into();
                    ERR_LOGIN
                }
                1 => {
                    lr = good(&c, &T);
                    ERR_LOGIN
                }
                _ => {
                    lr.set_file_transfer(FileTransfer::new());
                    ERR_KIND
                }
            };
            login(&mut s, lr).await;
            assert_eq!(answer(&mut s).await.as_deref(), Some(want));
            assert_eq!(answer(&mut s).await, None, "must have ended");
        }
        assert!(!admit_used(&t), "none of them may use up the ticket");
    }

    /// Two connections of the real page with one ticket, both properly signed, logging in at the
    /// same moment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn qrd_web_two_connections_one_ticket() {
        let _sessions = SESSIONS.read().await;
        let t = own_ticket(103);
        let one = |t: WebTicket, gate: Arc<tokio::sync::Barrier>| async move {
            let (mut s, fp) = page(&t, Seal::V2).await;
            let c = challenge(&mut s).await;
            let sig = signed(&t, &c, &fp.unwrap()).into();
            gate.wait().await;
            login(
                &mut s,
                LoginRequest {
                    qrd_web_sig: sig,
                    ..Default::default()
                },
            )
            .await;
            answer(&mut s).await.unwrap()
        };
        let gate = Arc::new(tokio::sync::Barrier::new(2));
        let a = tokio::spawn(one(t.clone(), gate.clone()));
        let b = tokio::spawn(one(t.clone(), gate));
        let mut got = [a.await.unwrap(), b.await.unwrap()];
        got.sort();
        assert_eq!(got, [ERR_LOGIN, TEST_SIGNED_IN]);
    }

    #[test]
    fn qrd_web_fingerprint_is_the_same_at_both_ends() {
        let key = hbb_common::sodiumoxide::crypto::secretbox::gen_key();
        let parts: [&[u8]; 3] = [b"id", b"a", b"b"];
        let a = tcp::Encrypt::new_v2(key.clone(), &parts, true).unwrap();
        let b = tcp::Encrypt::new_v2(key.clone(), &parts, false).unwrap();
        assert!(a.fingerprint().is_some() && a.fingerprint() == b.fingerprint());
        let c = tcp::Encrypt::new_v2(key.clone(), &[b"id", b"a", b"c"], false).unwrap();
        assert_ne!(a.fingerprint(), c.fingerprint());
        assert_eq!(tcp::Encrypt::new(key).fingerprint(), None);
    }
}
