//! The controlling side (doc 72 §7.4, §7.7): asks the device, has the user confirm, sends the
//! request, and then watches. One task per device in the main window's process; the pages only
//! read [`states`], so changing the view or searching changes nothing here.
//!
//! What it never does:
//! - send anything, a login included, unless the connection has the new encryption, the device
//!   has the key known for it, and its `Hash` says that it knows these requests: an older
//!   version would take the request for an ordinary login and open a session;
//! - send the login data of the FileVault unlock before the device has proven itself with a
//!   signed `Info` on this very connection;
//! - repeat a restart or shutdown by itself;
//! - send a restart or shutdown after the user took it back. What he wants is a state of its own
//!   ([`Intent`]), looked at in the same step that marks the order as sent. If it was out already
//!   the device is told to cancel, over new connections if need be, until it answers or the
//!   countdown must be over, and "cancelled" is only said when the device has said so.
//!
//! 控制端一侧（文档 72 §7.4、§7.7）：先询问设备，用户确认后发出请求，再观察。主窗口进程里每台设备一个任务；
//! 页面只读 [`states`]，因此切换视图或搜索对这里没有影响。
//!
//! 绝不会做的事：
//! - 除非连接使用新加密、设备公钥与记录相同、并且它的 `Hash` 表明认识这种请求，否则什么都不发，包括登录：
//!   旧版本会把请求当成普通登录，开出一个会话；
//! - 在设备于本连接上用签名的 `Info` 证明自己之前，发送解锁 FileVault 的登录信息；
//! - 自动重发重启或关机；
//! - 在用户取消之后发出重启或关机。用户的意图是一个单独的状态（[`Intent`]），与“标记为已发出”在同一步里
//!   核对。如果已经发出，就向设备发送取消，必要时换新连接，直到它答复或倒计时必定已过；只有设备确认之后才
//!   显示“已取消”。

use super::{
    online::{Look, Stage, Watch, EVERY},
    CAP_POWER,
};
use crate::client::{qrd_identity, Client, Data, Interface, LoginConfigHandler};
use async_trait::async_trait;
use hbb_common::{
    config::{Config, LocalConfig},
    log,
    message_proto::{
        misc, option_message::BoolOption, qrd_power::Action, qrd_power_result::Status, *,
    },
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    tokio::{
        self,
        sync::{
            mpsc::{self, UnboundedReceiver, UnboundedSender},
            watch,
        },
        time::{timeout_at, Instant},
    },
    Stream,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

/// For the device to say something it was asked for.
const ANSWER: Duration = Duration::from_secs(20);

/// The waits of a task; shorter in tests, which really wait.
#[derive(Clone, Copy)]
struct Times {
    /// Between two looks at the server.
    every: Duration,
    /// A question goes stale at the device (`VALID_FOR`). An order on an older connection would be
    /// refused, so it gets a new one, and is asked again first.
    ///
    /// 设备只在一段时间内接受同一连接上的请求（`VALID_FOR`）。连接太旧时先换新连接重新询问，再发出。
    fresh: Duration,
    /// The longest countdown, for an order that got no answer, and how long such an order may
    /// have been on its way.
    ///
    /// 没有得到答复的请求：最长的倒计时，以及它在路上最多可能花的时间。
    countdown: Duration,
    on_its_way: Duration,
    /// After the end of a countdown, before it counts as over at the device too.
    slack: Duration,
    /// For the answer to a cancel: on the connection of the order, and on a new one.
    old_link: Duration,
    new_link: Duration,
    /// Between two tries to cancel.
    retry: Duration,
}

const TIMES: Times = Times {
    every: EVERY,
    fresh: Duration::from_secs(150),
    countdown: Duration::from_secs(super::MAX_COUNTDOWN as u64),
    on_its_way: ANSWER,
    slack: Duration::from_secs(5),
    old_link: Duration::from_secs(3),
    new_link: Duration::from_secs(10),
    retry: Duration::from_secs(1),
};

/// Why there was no answer. The rest are the codes of the device itself (`super::error`).
pub mod error {
    /// Older than these requests, or a connection without the new encryption.
    pub const TOO_OLD: &str = "too_old";
    /// Its key is not the one known for it.
    pub const KEY_CHANGED: &str = "key_changed";
    /// Whose key it is cannot be told this time, though it could before.
    pub const KEY_UNVERIFIED: &str = "key_unverified";
    /// It did not prove itself, or it answered with something else.
    pub const BAD_ANSWER: &str = "bad_answer";
    pub const NOT_CONNECTED: &str = "not_connected";
    /// The user took it back in time; nothing was sent.
    pub const TAKEN_BACK: &str = "taken_back";
    /// It was restarted since the user was asked.
    pub const STALE_BOOT: &str = super::super::error::STALE_BOOT;
}

/// Why it came to nothing, and who says so: this device never asked, or could not, and the page must
/// not call that a "no" of the other one. Some codes come from either, so the code does not tell.
///
/// 没有做成的原因，以及由谁判断。本机没有问过对方、或没能问成时，页面不能说成“对方不允许”。有些代码两边都会
/// 给出，所以不能凭代码区分。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Why {
    /// Of the device or of `error`; other text is as the device sent it.
    code: String,
    here: bool,
}

impl Why {
    fn here(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            here: true,
        }
    }

    fn theirs(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            here: false,
        }
    }

    /// Found out here, and this.
    fn is(&self, code: &str) -> bool {
        self.here && self.code == code
    }
}

// ---- one connection ----

/// Signs for this device. The key that counts is the one `--server` has registered, and this
/// process may hold an older copy of it, so `--server` is asked first.
///
/// 为本设备签名。有效的是 `--server` 登记过的密钥，本进程的副本可能过期，所以先请 `--server` 签。
#[derive(Clone)]
pub enum Signer {
    ThisDevice,
    /// Of a test: the secret key and the id.
    #[cfg(test)]
    Key(Vec<u8>, String),
}

impl Signer {
    fn id(&self) -> String {
        match self {
            Self::ThisDevice => Config::get_id(),
            #[cfg(test)]
            Self::Key(_, id) => id.clone(),
        }
    }

    async fn same_account(&self, target: &str, challenge: &str) -> Vec<u8> {
        use crate::hbbs_http::qrd_auth;
        match self {
            Self::ThisDevice => match crate::ipc::qrd_same_sig(target, challenge).await {
                Some(sig) => sig,
                None => qrd_auth::same_login_sig_here(target, challenge).unwrap_or_default(),
            },
            #[cfg(test)]
            Self::Key(sk, id) => {
                qrd_auth::same_login_sig(sk, id, target, challenge).unwrap_or_default()
            }
        }
    }

    async fn power(&self, target: &str, challenge: &str, p: &QrdPower) -> Vec<u8> {
        match self {
            Self::ThisDevice => {
                let plain = without_secrets(p).write_to_bytes().unwrap_or_default();
                match crate::ipc::qrd_power_sig(target, challenge, &plain).await {
                    Some(sig) => sig,
                    None => sign_here(target, challenge, &plain).unwrap_or_default(),
                }
            }
            #[cfg(test)]
            Self::Key(sk, id) => super::request_text(id, target, challenge, p)
                .and_then(|t| super::sign_text(sk, &t))
                .unwrap_or_default(),
        }
    }
}

/// What is signed says only whether there is login data, so that is all the signer gets.
fn without_secrets(p: &QrdPower) -> QrdPower {
    QrdPower {
        action: p.action,
        request_id: p.request_id.clone(),
        time: p.time,
        force: p.force,
        expect_boot_id: p.expect_boot_id.clone(),
        auth_restart: p
            .auth_restart
            .as_ref()
            .map(|_| QrdAuthRestart::new())
            .into(),
        ..Default::default()
    }
}

/// In `--server`, on `Data::QrdPowerSig`: signs a request of this device to `target`.
///
/// 在 `--server` 里处理 `Data::QrdPowerSig`：给本设备发往 `target` 的请求签名。
pub fn sign_here(target: &str, challenge: &str, request: &[u8]) -> Option<Vec<u8>> {
    if challenge.is_empty() {
        return None;
    }
    let p = QrdPower::parse_from_bytes(request).ok()?;
    let text = super::request_text(&Config::get_id(), target, challenge, &p)?;
    super::sign_text(&Config::get_key_pair().0, &text)
}

/// An open connection to a device that knows these requests. Dropping it closes it.
pub struct Link {
    stream: Stream,
    /// Holds the KCP session below the stream, when there is one.
    _kcp: Option<crate::kcp_stream::KcpStream>,
    signer: Signer,
    target: String,
    pk: Vec<u8>,
    challenge: String,
    /// It has proven itself with a signed `Info`.
    proven: bool,
    opened: Instant,
}

impl Link {
    /// Waits for the device's challenge and sends nothing. `pk` is the key the ID server vouches
    /// for, already compared with the one known.
    ///
    /// 等待设备给出挑战，不发送任何内容。`pk` 是 ID 服务器担保的公钥，调用前已与记录核对。
    pub async fn new(
        mut stream: Stream,
        signer: Signer,
        target: &str,
        pk: Vec<u8>,
    ) -> Result<Self, Why> {
        if stream.enc_version() < hbb_common::tcp::QRD_ENC_VERSION {
            return Err(Why::here(error::TOO_OLD));
        }
        let until = Instant::now() + ANSWER;
        let hash = loop {
            match read(&mut stream, until).await?.union {
                Some(message::Union::Hash(h)) => break h,
                // Refused before it started, by a list for example.
                Some(message::Union::LoginResponse(r)) if r.has_error() => {
                    return Err(Why::theirs(r.error()));
                }
                _ => {}
            }
        };
        if hash.qrd_caps & CAP_POWER == 0 || hash.challenge.is_empty() {
            return Err(Why::here(error::TOO_OLD));
        }
        Ok(Self {
            stream,
            _kcp: None,
            signer,
            target: target.to_owned(),
            pk,
            challenge: hash.challenge,
            proven: false,
            opened: Instant::now(),
        })
    }

    /// `may` is asked when nothing is left to do but to send.
    ///
    /// `may` 在只剩发送这一步时才调用。
    async fn send(&mut self, mut p: QrdPower, may: impl FnOnce() -> bool) -> Result<(), Why> {
        p.time = hbb_common::get_time() / 1000;
        if p.auth_restart.is_some() && !self.proven {
            super::wipe(&mut p);
            return Err(Why::here(error::BAD_ANSWER));
        }
        p.sig = self
            .signer
            .power(&self.target, &self.challenge, &p)
            .await
            .into();
        let mut name = crate::common::qrd_device_name();
        if name.is_empty() {
            name = crate::common::hostname();
        }
        let mut lr = LoginRequest {
            username: self.target.clone(),
            my_id: self.signer.id(),
            my_name: name,
            version: crate::common::PROTOCOL_VERSION.to_string(),
            qrd_same_sig: self
                .signer
                .same_account(&self.target, &self.challenge)
                .await
                .into(),
            ..Default::default()
        };
        lr.set_qrd_power(p);
        let mut msg = Message::new();
        msg.set_login_request(lr);
        // `send` encrypts, `send_bytes` would not.
        let sent = match may() {
            true => self.stream.send(&msg).await.map_err(|e| {
                log::info!("power: {e}");
                Why::here(error::NOT_CONNECTED)
            }),
            false => Err(Why::here(error::TAKEN_BACK)),
        };
        if let Some(message::Union::LoginRequest(lr)) = msg.union.as_mut() {
            if let Some(login_request::Union::QrdPower(p)) = lr.union.as_mut() {
                super::wipe(p);
            }
        }
        sent
    }

    /// The next result, whatever request it is for. Anything that belongs to a session ends the
    /// connection: then the device took the request for a login.
    ///
    /// 下一个结果，不论对应哪个请求。收到任何属于会话的内容都结束连接：那说明设备把请求当成了登录。
    pub async fn next(&mut self, until: Instant) -> Result<QrdPowerResult, Why> {
        loop {
            let msg = read(&mut self.stream, until).await?;
            match msg.union {
                Some(message::Union::TestDelay(t)) => {
                    crate::client::handle_test_delay(t, &mut self.stream).await;
                }
                Some(message::Union::LoginResponse(r)) if r.has_error() => {
                    return Err(Why::theirs(r.error()));
                }
                Some(message::Union::Misc(m)) => match m.union {
                    Some(misc::Union::QrdPowerResult(r)) => {
                        let text = super::result_text(&self.target, &self.challenge, &r);
                        if !super::text_ok(&self.pk, &r.sig, text) {
                            log::error!("power: an answer without a valid signature");
                            return Err(Why::here(error::BAD_ANSWER));
                        }
                        if r.status.enum_value() == Ok(Status::Info) {
                            self.proven = true;
                        }
                        return Ok(r);
                    }
                    Some(misc::Union::CloseReason(_)) => {
                        return Err(Why::here(error::NOT_CONNECTED));
                    }
                    // What this device allows, which every connection is told.
                    _ => {}
                },
                Some(message::Union::Hash(_)) | None => {}
                _ => {
                    log::error!("power: the device opened a session; disconnecting");
                    return Err(Why::here(error::BAD_ANSWER));
                }
            }
        }
    }

    /// The next result for this request.
    async fn answer(&mut self, id: &[u8], until: Instant) -> Result<QrdPowerResult, Why> {
        loop {
            let r = self.next(until).await?;
            if r.request_id[..] == *id {
                return Ok(r);
            }
        }
    }

    pub async fn query(&mut self) -> Result<QrdPowerResult, Why> {
        let p = request(Action::Query);
        let id = p.request_id.clone();
        self.send(p, || true).await?;
        self.answer(&id, Instant::now() + ANSWER).await
    }
}

/// The next result, as long as there is a connection.
async fn next_of(link: &mut Option<Link>) -> Result<QrdPowerResult, Why> {
    match link {
        Some(l) => l.next(Instant::now() + Duration::from_secs(3600)).await,
        None => std::future::pending().await,
    }
}

async fn read(stream: &mut Stream, until: Instant) -> Result<Message, Why> {
    let bytes = match timeout_at(until, stream.next()).await {
        Ok(Some(Ok(b))) => b,
        r => {
            log::info!(
                "power: no more from the device: {:?}",
                r.map(|r| r.is_some())
            );
            return Err(Why::here(error::NOT_CONNECTED));
        }
    };
    Message::parse_from_bytes(&bytes).map_err(|_| Why::here(error::BAD_ANSWER))
}

fn request(action: Action) -> QrdPower {
    QrdPower {
        action: action.into(),
        request_id: uuid::Uuid::new_v4().as_bytes().to_vec().into(),
        ..Default::default()
    }
}

/// For `Client::start`, which wants somebody to show things to. Here there is nobody.
#[derive(Clone)]
struct Silent(Arc<RwLock<LoginConfigHandler>>);

#[async_trait]
impl Interface for Silent {
    fn send(&self, _: Data) {}
    fn msgbox(&self, _: &str, _: &str, _: &str, _: &str) {}
    fn handle_login_error(&self, _: &str) -> bool {
        false
    }
    fn handle_peer_info(&self, _: PeerInfo) {}
    fn set_multiple_windows_session(&self, _: Vec<WindowsSession>) {}
    async fn handle_hash(&self, _: &str, _: Hash, _: &mut Stream) {}
    async fn handle_login_from_ui(&self, _: String, _: String, _: String, _: bool, _: &mut Stream) {
    }
    async fn handle_test_delay(&self, _: TestDelay, _: &mut Stream) {}
    fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
        self.0.clone()
    }
}

/// The key a request may be sent to, or why none is sent: the user can do something about a changed
/// key, so that is not called anything else.
///
/// 可以向其发送请求的公钥，或者不发送的原因。公钥变了是用户可以处理的事，所以不能说成别的原因。
fn trusted_key(state: qrd_identity::State, pk: Option<Vec<u8>>) -> Result<Vec<u8>, Why> {
    use qrd_identity::State;
    match (state, pk) {
        (State::Expected, Some(pk)) => Ok(pk),
        (State::Expected, None) => Err(Why::here(error::TOO_OLD)),
        (State::Changed, _) => Err(Why::here(error::KEY_CHANGED)),
        (State::Unverified, _) => Err(Why::here(error::KEY_UNVERIFIED)),
    }
}

async fn connect(target: &str) -> Result<Link, Why> {
    let ui = Silent(Default::default());
    ui.0.write().unwrap().initialize(
        target.to_owned(),
        ConnType::DEFAULT_CONN,
        None,
        false,
        None,
        None,
        None,
    );
    // By address there is no server that vouches for the device, nor for this one.
    if crate::common::is_direct_ip_access(target) || ui.get_id() != target {
        return Err(Why::here(super::error::NOT_SAME_ACCOUNT));
    }
    let key = crate::get_key(false).await;
    let token = LocalConfig::get_option("access_token");
    let started = Client::start(target, &key, &token, ConnType::DEFAULT_CONN, ui.clone()).await;
    let ((stream, _, pk, kcp, _, _), _) = started.map_err(|e| {
        log::info!("power: no connection to {target}: {e}");
        Why::here(error::NOT_CONNECTED)
    })?;
    let state = qrd_identity::compare(&ui, &key, pk.as_deref(), stream.is_secured());
    let pk = trusted_key(state, pk)?;
    let mut link = Link::new(stream, Signer::ThisDevice, target, pk).await?;
    link._kcp = kcp;
    Ok(link)
}

// ---- what the user wants ----

/// What the user wants of one restart or shutdown, and how far that got. Only [`Will`] changes
/// it, one step at a time and never back from `Cancelled` to one that sends.
///
/// 用户对一次重启或关机的意图，以及进行到哪一步。只能通过 [`Will`] 逐步改变，`Cancelled` 之后绝不会回到能够
/// 发送的状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Nothing was sent. An order may be, once the user confirms.
    Asking,
    /// The order is out, and the device may still be counting down.
    Ordered,
    /// The user took it back. `ordered`: it was out already, so the device has to be told.
    Cancelled { ordered: bool },
    /// Over: refused, confirmed as cancelled, or past the countdown. Nothing can be sent.
    Done,
}

/// Shared by the page, which cancels, and the task, which sends: each step is taken under one
/// lock, so an order is either marked as sent before the user cancels, or never sent.
///
/// 由取消的页面和负责发送的任务共用：每一步都在同一把锁里完成，所以命令要么在用户取消之前就已标记为发出，
/// 要么永远不会发出。
#[derive(Clone)]
struct Will(Arc<watch::Sender<Intent>>);

impl Will {
    fn new() -> Self {
        Self(Arc::new(watch::channel(Intent::Asking).0))
    }

    fn get(&self) -> Intent {
        *self.0.borrow()
    }

    /// `step`: the next state, None: it stays.
    fn step(&self, step: impl FnOnce(Intent) -> Option<Intent>) -> bool {
        self.0.send_if_modified(|i| match step(*i) {
            Some(next) => {
                *i = next;
                true
            }
            None => false,
        })
    }

    /// The user cancels, closes the dialog, or begins something else.
    fn take_back(&self) -> Intent {
        self.step(|i| match i {
            Intent::Asking => Some(Intent::Cancelled { ordered: false }),
            Intent::Ordered => Some(Intent::Cancelled { ordered: true }),
            _ => None,
        });
        self.get()
    }

    /// In the moment of sending: false when it must not be sent.
    fn order(&self) -> bool {
        self.step(|i| (i == Intent::Asking).then_some(Intent::Ordered))
    }

    /// The device said no and the user may insist. False: he has taken it back meanwhile.
    fn ask_again(&self) -> bool {
        self.step(|i| (i == Intent::Ordered).then_some(Intent::Asking))
    }

    fn settle(&self) {
        self.step(|i| (i != Intent::Done).then_some(Intent::Done));
    }

    /// Runs `f` unless the user takes it back, before or meanwhile: then None at once.
    ///
    /// 执行 `f`；用户已经取消或中途取消时立即返回 None。
    async fn unless_taken_back<T>(&self, f: impl std::future::Future<Output = T>) -> Option<T> {
        let mut rx = self.0.subscribe();
        let taken_back = async {
            while !matches!(*rx.borrow_and_update(), Intent::Cancelled { .. }) {
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            biased;
            _ = taken_back => None,
            r = f => Some(r),
        }
    }
}

// ---- one device ----

/// From the page. Login name and password are overwritten when dropped.
///
/// 来自页面。登录名和密码在释放时覆写。
pub enum Cmd {
    /// The user has confirmed it.
    Order {
        force: bool,
        user: String,
        password: String,
    },
    /// The user takes it back, whatever it has come to.
    Cancel,
    /// After it gave up.
    Again,
    /// "Stop watching", or the closing of what is shown. While the device could still be told to
    /// cancel, this is `Cancel`.
    ///
    /// “不再观察”，或关闭显示的内容。在还来得及取消时，等同于 `Cancel`。
    Dismiss,
}

impl Drop for Cmd {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Cmd::Order { user, password, .. } = self {
            user.zeroize();
            password.zeroize();
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Connecting,
    /// The user is being asked. `error` says why the last request was refused, if it was.
    Asking,
    Sending,
    Counting,
    Running,
    Offline,
    // The ends.
    Back,
    BackUnsure,
    Off,
    GaveUp,
    Cancelled,
    /// `error`: a code of the device, or of `error` here.
    Refused,
    Failed,
}

impl Phase {
    fn is_end(self) -> bool {
        self > Phase::Offline
    }
}

impl PartialOrd for Phase {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        (*self as u8).partial_cmp(&(*other as u8))
    }
}

/// How far a cancel got that the device was sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Cancelling {
    #[default]
    No,
    /// Sent, over and over; no answer yet.
    Asked,
    /// No answer until the countdown was over: it may restart or shut down.
    ///
    /// 直到倒计时结束都没有答复：对方可能会重启或关机。
    Unconfirmed,
    /// The device had begun already.
    TooLate,
}

/// What a page shows about one device. Times are Unix ms, 0: not reached.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct View {
    pub id: String,
    pub restart: bool,
    pub phase: Phase,
    pub error: String,
    /// `error` was found out here, see [`Why`].
    pub error_here: bool,
    /// The connection broke before the outcome was told: accepted or not, nobody knows.
    ///
    /// 得知结果之前连接就断了：是否执行并不清楚。
    pub unknown: bool,
    /// The last look at the server said nothing.
    pub blind: bool,
    /// The order is out and can still be taken back.
    pub can_cancel: bool,
    pub cancel: Cancelling,
    pub accepted_at: i64,
    pub until: i64,
    pub offline_at: i64,
    pub ended_at: i64,
    pub info: Option<Info>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Info {
    pub sessions: u32,
    /// None: the device cannot tell.
    pub idle_secs: Option<u32>,
    pub logged_in: Option<bool>,
    pub disk_encrypted: Option<bool>,
    pub safe_restart: bool,
    pub can_wake: Option<bool>,
    pub uptime_secs: u64,
    #[serde(skip)]
    pub boot_id: String,
}

impl Info {
    fn of(r: &QrdPowerResult) -> Self {
        let b = |v: hbb_common::protobuf::EnumOrUnknown<BoolOption>| match v.enum_value() {
            Ok(BoolOption::Yes) => Some(true),
            Ok(BoolOption::No) => Some(false),
            _ => None,
        };
        Self {
            sessions: r.sessions,
            idle_secs: idle(r.local_idle_secs),
            logged_in: b(r.logged_in),
            disk_encrypted: b(r.disk_encrypted),
            safe_restart: r.safe_restart,
            can_wake: b(r.can_wake),
            uptime_secs: r.uptime_secs,
            boot_id: r.boot_id.clone(),
        }
    }
}

fn idle(secs: u32) -> Option<u32> {
    (secs != super::IDLE_UNKNOWN).then_some(secs)
}

struct Entry {
    view: View,
    tx: UnboundedSender<Cmd>,
    will: Will,
    /// Which task it belongs to: one that was replaced must not write here any more.
    serial: u64,
}

lazy_static::lazy_static! {
    static ref DEVICES: Mutex<HashMap<String, Entry>> = Default::default();
}

/// Everything going on, as a JSON list for the main window.
pub fn states() -> String {
    let devices = DEVICES.lock().unwrap();
    let mut all: Vec<&View> = devices.values().map(|e| &e.view).collect();
    all.sort_by(|a, b| a.id.cmp(&b.id));
    serde_json::to_string(&all).unwrap_or_default()
}

/// `{"id": "...", "cmd": "..."}` from the main window.
pub fn command(json: &str) {
    // Read in one go and not by way of an enum: that would leave copies of the password behind.
    // 一次读完，不经过枚举：那样会留下密码的副本。
    #[derive(Deserialize)]
    struct Wire {
        id: String,
        cmd: String,
        #[serde(default)]
        restart: bool,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        user: String,
        #[serde(default)]
        password: String,
    }
    let Ok(w) = serde_json::from_str::<Wire>(json) else {
        // Not the error: it may quote the password.
        // 不记录错误内容：其中可能带有密码。
        log::error!("power: a command that cannot be read");
        return;
    };
    let cmd = match w.cmd.as_str() {
        "query" => return begin(w.id, w.restart),
        "order" => Cmd::Order {
            force: w.force,
            user: w.user,
            password: w.password,
        },
        "cancel" => Cmd::Cancel,
        "again" => Cmd::Again,
        "dismiss" => Cmd::Dismiss,
        _ => return log::error!("power: a command that is not known"),
    };
    let mut devices = DEVICES.lock().unwrap();
    let Some(e) = devices.get(&w.id) else {
        return;
    };
    match cmd {
        Cmd::Cancel | Cmd::Dismiss => {
            let left = match e.will.take_back() {
                // Stays until the device has answered.
                Intent::Cancelled { ordered: true } => false,
                Intent::Cancelled { ordered: false } => true,
                // What was accepted goes on at the device.
                // 设备那边已受理的照常进行。
                _ => matches!(cmd, Cmd::Dismiss),
            };
            if left {
                // The task ends with its channel.
                devices.remove(&w.id);
            }
        }
        cmd => {
            e.tx.send(cmd).ok();
        }
    }
}

fn begin(id: String, restart: bool) {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (tx, rx) = mpsc::unbounded_channel();
    let will = Will::new();
    let view = View {
        id: id.clone(),
        restart,
        ..Default::default()
    };
    {
        let mut devices = DEVICES.lock().unwrap();
        if let Some(e) = devices.get(&id) {
            // Something is on its way there already, or was not taken back for certain.
            // 已有请求发往那台设备，或者取消还没有得到确认。
            if e.view.accepted_at != 0 && !e.view.phase.is_end() {
                return;
            }
            if e.will.take_back() == (Intent::Cancelled { ordered: true }) {
                return;
            }
        }
        let view = view.clone();
        let will = will.clone();
        devices.insert(
            id,
            Entry {
                view,
                tx,
                will,
                serial,
            },
        );
    }
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        match rt {
            Ok(rt) => rt.block_on(
                Task {
                    view,
                    rx,
                    will,
                    serial,
                    net: Net::Real,
                }
                .run(),
            ),
            Err(e) => log::error!("power: {e}"),
        }
    });
}

/// Where the task gets its connections and looks from.
enum Net {
    Real,
    #[cfg(test)]
    Test(tests::Fake),
}

impl Net {
    async fn connect(&mut self, target: &str) -> Result<Link, Why> {
        match self {
            Self::Real => connect(target).await,
            #[cfg(test)]
            Self::Test(f) => f.connect(target).await,
        }
    }

    async fn look(&mut self, target: &str) -> Look {
        let ids = [Config::get_id(), target.to_owned()];
        match self {
            Self::Real => match crate::client::peer_online::qrd_query_online(&ids).await {
                Ok(v) => Look::Seen {
                    this_computer: v[0],
                    device: v[1],
                },
                Err(e) => {
                    log::info!("power: the ID server was not asked: {e}");
                    Look::Failed
                }
            },
            #[cfg(test)]
            Self::Test(f) => f.look(),
        }
    }

    fn times(&self) -> Times {
        match self {
            Self::Real => TIMES,
            #[cfg(test)]
            Self::Test(f) => f.times,
        }
    }
}

struct Task {
    view: View,
    rx: UnboundedReceiver<Cmd>,
    will: Will,
    serial: u64,
    net: Net,
}

/// An order that is out.
struct Placed {
    /// None: the connection broke.
    link: Option<Link>,
    request_id: Vec<u8>,
    sent: Instant,
    /// The end of the countdown, None: no answer came.
    until: Option<Instant>,
}

/// How a cancel ended.
enum TakenBack {
    Cancelled,
    /// It was not carried out anyway.
    Failed(String),
    TooLate,
    Unconfirmed,
}

/// What `Task::follow` waits for.
enum Step {
    Said(Result<QrdPowerResult, Why>),
    Told(Option<Cmd>),
    Look,
}

impl Task {
    fn show(&mut self, change: impl FnOnce(&mut View)) {
        change(&mut self.view);
        self.view.can_cancel = self.will.get() == Intent::Ordered;
        if self.view.phase.is_end() && self.view.ended_at == 0 {
            self.view.ended_at = hbb_common::get_time();
        }
        let mut devices = DEVICES.lock().unwrap();
        if let Some(e) = devices.get_mut(&self.view.id) {
            if e.serial == self.serial {
                e.view = self.view.clone();
            }
        }
    }

    fn end(&mut self, phase: Phase, why: Why) {
        log::info!("power: {} {phase:?} {why:?}", self.view.id);
        self.will.settle();
        self.show(|v| {
            v.phase = phase;
            v.error = why.code;
            v.error_here = why.here;
            v.unknown = false;
            v.cancel = Cancelling::No;
        });
    }

    /// Taken back before anything was sent, or refused at the same time: there is nothing to show.
    fn forget(&mut self) {
        self.will.settle();
        let mut devices = DEVICES.lock().unwrap();
        if devices
            .get(&self.view.id)
            .is_some_and(|e| e.serial == self.serial)
        {
            devices.remove(&self.view.id);
        }
    }

    async fn run(&mut self) {
        if let Some(placed) = self.ask().await {
            self.follow(placed).await;
        }
    }

    /// Connects, asks for `Info`, waits for the user and sends the order; again after a refusal he
    /// can overrule. None: it is over, and nothing is to be carried out.
    ///
    /// 连接、取得 `Info`、等待用户确认并发出；若被拒绝而用户可以坚持，就再问一次。返回 None 表示已经结束，
    /// 不会执行。
    async fn ask(&mut self) -> Option<Placed> {
        let will = self.will.clone();
        let mut link = match will.unless_taken_back(self.open()).await {
            Some(Ok(l)) => Some(l),
            Some(Err(e)) => {
                self.end(Phase::Refused, e);
                return None;
            }
            None => {
                self.forget();
                return None;
            }
        };
        self.show(|v| v.phase = Phase::Asking);
        loop {
            // Reading goes on, or the device ends the connection after half a minute.
            // 期间要继续读取并应答，否则半分钟后对方会断开。
            let next = async {
                tokio::select! {
                    c = self.rx.recv() => Some(c),
                    r = next_of(&mut link) => {
                        if r.is_err() {
                            link = None;
                        }
                        None
                    }
                }
            };
            let cmd = match will.unless_taken_back(next).await {
                Some(Some(Some(c))) => c,
                Some(None) => continue,
                None | Some(Some(None)) => {
                    self.forget();
                    return None;
                }
            };
            let Cmd::Order {
                force,
                user,
                password,
            } = &cmd
            else {
                continue;
            };
            self.show(|v| {
                v.phase = Phase::Sending;
                v.error.clear();
                v.error_here = false;
            });
            let boot = self.view.info.as_ref().map(|i| i.boot_id.clone());
            let fresh = self.net.times().fresh;
            let mut l = match link.take().filter(|l| l.opened.elapsed() < fresh) {
                Some(l) => l,
                // The dialog was open for too long. Asked again, and the computer must be the
                // one the user was told about. This may take a while, and he may cancel meanwhile.
                // 确认框停留太久。重新询问，而且必须仍是用户看到的那次开机。这可能要一会儿，用户可以在此期间
                // 取消。
                None => match will.unless_taken_back(self.open()).await {
                    Some(Ok(l)) => l,
                    Some(Err(e)) => {
                        self.end(Phase::Refused, e);
                        return None;
                    }
                    None => {
                        self.forget();
                        return None;
                    }
                },
            };
            let now = self.view.info.as_ref().map(|i| i.boot_id.clone());
            if now != boot {
                self.end(Phase::Refused, Why::here(error::STALE_BOOT));
                return None;
            }
            let mut p = request(if self.view.restart {
                Action::Restart
            } else {
                Action::Shutdown
            });
            p.force = *force;
            p.expect_boot_id = boot.unwrap_or_default();
            if !password.is_empty() && self.view.restart {
                p.auth_restart = Some(QrdAuthRestart {
                    username: user.clone(),
                    password: password.clone(),
                    ..Default::default()
                })
                .into();
            }
            drop(cmd);
            let request_id = p.request_id.to_vec();
            let done = l.send(p, || will.order()).await;
            let placed = |link, until| {
                Some(Placed {
                    link,
                    request_id: request_id.clone(),
                    sent: Instant::now(),
                    until,
                })
            };
            let answer = match done {
                // Read on while the user may take it back.
                Ok(()) => {
                    let answer = l.answer(&request_id, Instant::now() + ANSWER);
                    match will.unless_taken_back(answer).await {
                        Some(r) => r,
                        None => return placed(Some(l), None),
                    }
                }
                Err(e) if e.is(error::TAKEN_BACK) => {
                    self.forget();
                    return None;
                }
                Err(e) if will.get() == Intent::Asking => {
                    self.end(Phase::Refused, e);
                    return None;
                }
                Err(e) => Err(e),
            };
            let r = match answer {
                Ok(r) => r,
                // It went out, or part of it did: accepted or not is not known. It is not sent
                // again, only watched.
                // 请求可能已送达：是否受理并不清楚。不重发，只观察。
                Err(e) if e.is(error::NOT_CONNECTED) || e.is(error::BAD_ANSWER) => {
                    self.show(|v| {
                        v.unknown = true;
                        v.phase = Phase::Running;
                        v.accepted_at = hbb_common::get_time();
                    });
                    return placed(None, None);
                }
                Err(e) => {
                    self.end(Phase::Refused, e);
                    return None;
                }
            };
            match r.status.enum_value_or_default() {
                Status::Accepted => {
                    let secs = r.countdown_secs.min(120);
                    self.show(|v| {
                        v.phase = Phase::Counting;
                        v.accepted_at = hbb_common::get_time();
                        v.until = v.accepted_at + secs as i64 * 1000;
                    });
                    let until = Instant::now() + Duration::from_secs(secs as u64);
                    return placed(Some(l), Some(until));
                }
                Status::Refused
                    if [super::error::BUSY_SESSION, super::error::BUSY_USER]
                        .contains(&r.error.as_str()) =>
                {
                    if !will.ask_again() {
                        self.forget();
                        return None;
                    }
                    self.show(|v| {
                        v.phase = Phase::Asking;
                        v.error = r.error.clone();
                        if let Some(i) = v.info.as_mut() {
                            i.sessions = r.sessions;
                            i.idle_secs = idle(r.local_idle_secs);
                        }
                    });
                    link = Some(l);
                }
                status => {
                    let phase = match status {
                        Status::Failed => Phase::Failed,
                        Status::Cancelled => Phase::Cancelled,
                        _ => Phase::Refused,
                    };
                    if matches!(will.get(), Intent::Cancelled { .. }) {
                        self.forget();
                    } else {
                        self.end(phase, Why::theirs(&r.error));
                    }
                    return None;
                }
            }
        }
    }

    async fn open(&mut self) -> Result<Link, Why> {
        let id = self.view.id.clone();
        let mut link = self.net.connect(&id).await?;
        let r = link.query().await?;
        match r.status.enum_value() {
            Ok(Status::Info) => {
                self.show(|v| v.info = Some(Info::of(&r)));
                Ok(link)
            }
            Ok(Status::Refused) => Err(Why::theirs(&r.error)),
            _ => Err(Why::here(error::BAD_ANSWER)),
        }
    }

    /// From the order to the end. The connection is read for as long as it lasts, for the device's
    /// word that it was cancelled there or could not be done: that may come late and corrects what
    /// was shown. The user can take the order back until the countdown is over for certain.
    ///
    /// 从发出到结束。连接一直读到断开为止：设备可能很晚才说已在那边取消或没能执行，这会更正已显示的内容。
    /// 在倒计时必定结束之前，用户都可以取消。
    async fn follow(&mut self, mut p: Placed) {
        let times = self.net.times();
        let id = self.view.id.clone();
        let will = self.will.clone();
        let boot = self.view.info.as_ref().map(|i| i.boot_id.clone());
        let mut w = Watch::new(self.view.restart, &boot.unwrap_or_default());
        let longest = p.sent + times.on_its_way + times.countdown;
        let safe = p.until.unwrap_or(longest) + times.slack;
        let mut counting = p.until;
        let mut next = p.until.unwrap_or(p.sent);
        self.show(|_| {});
        loop {
            if will.get() == (Intent::Cancelled { ordered: true }) {
                let cancel = match self.cancel(&mut p, safe).await {
                    TakenBack::Cancelled => return self.end(Phase::Cancelled, Why::theirs("")),
                    TakenBack::Failed(e) => return self.end(Phase::Failed, Why::theirs(&e)),
                    TakenBack::TooLate => Cancelling::TooLate,
                    TakenBack::Unconfirmed => Cancelling::Unconfirmed,
                };
                log::warn!("power: {id} was not cancelled for certain: {cancel:?}");
                will.settle();
                self.show(|v| v.cancel = cancel);
                next = Instant::now();
                counting = counting.map(|_| next);
            }
            let now = Instant::now();
            if now >= safe && will.get() == Intent::Ordered {
                will.settle();
                self.show(|_| {});
            }
            if counting.is_some_and(|until| now >= until) {
                counting = None;
                self.show(|v| v.phase = Phase::Running);
            }
            let step = async {
                tokio::select! {
                    biased;
                    r = next_of(&mut p.link) => Step::Said(r),
                    c = self.rx.recv() => Step::Told(c),
                    _ = tokio::time::sleep_until(next) => Step::Look,
                }
            };
            match will.unless_taken_back(step).await {
                None => {}
                Some(Step::Said(Ok(r))) if r.request_id[..] == p.request_id[..] => {
                    match r.status.enum_value_or_default() {
                        Status::Cancelled => return self.end(Phase::Cancelled, Why::theirs("")),
                        Status::Failed => return self.end(Phase::Failed, Why::theirs(&r.error)),
                        _ => {}
                    }
                }
                Some(Step::Said(Ok(_))) => {}
                Some(Step::Said(Err(_))) => {
                    p.link = None;
                    // Since then it may have been cancelled at the device.
                    // 此后对方可能已在本机取消。
                    if counting.is_some() {
                        self.show(|v| v.unknown = true);
                    }
                }
                Some(Step::Told(None)) => return,
                Some(Step::Told(Some(Cmd::Again))) => {
                    w.go_on(p.sent.elapsed());
                    next = Instant::now();
                }
                Some(Step::Told(_)) => {}
                // The countdown is over: seen above.
                Some(Step::Look) if counting.is_some() => {}
                Some(Step::Look) => {
                    let Some(look) = will.unless_taken_back(self.net.look(&id)).await else {
                        continue;
                    };
                    if w.look(look, p.sent.elapsed()) {
                        // Only to learn its boot; nothing is asked for.
                        let answer = async {
                            let mut link = self.net.connect(&id).await.ok()?;
                            let r = link.query().await.ok()?;
                            (r.status.enum_value() == Ok(Status::Info)).then_some(r.boot_id)
                        };
                        if let Some(Some(boot)) = will.unless_taken_back(answer).await {
                            w.answer(&boot);
                        }
                    }
                    // First, for the page shows by it whether it can still be cancelled.
                    if w.is_over() {
                        will.settle();
                    }
                    self.show_watch(&w);
                    if w.is_over() {
                        return;
                    }
                    // Nothing more to see, until the user wants to look again.
                    let wait = match w.stage {
                        Stage::GaveUp => Duration::from_secs(24 * 3600),
                        _ => times.every,
                    };
                    next = Instant::now() + wait;
                }
            }
        }
    }

    /// Tells the device to stop, on new connections if need be, until it has said what became of
    /// it or its countdown must be over. Only its own word makes this `Cancelled`.
    ///
    /// 要求设备停止，必要时换新连接，直到它说明结果，或倒计时必定已结束。只有它亲口确认才算 `Cancelled`。
    async fn cancel(&mut self, p: &mut Placed, safe: Instant) -> TakenBack {
        let times = self.net.times();
        let id = self.view.id.clone();
        let boot = self.view.info.as_ref().map(|i| i.boot_id.clone());
        let boot = boot.unwrap_or_default();
        self.show(|v| {
            v.cancel = Cancelling::Asked;
            if v.accepted_at == 0 {
                v.accepted_at = hbb_common::get_time();
                v.phase = Phase::Running;
                v.unknown = true;
            }
        });
        // At the last moment there is still time for one full try.
        let end = safe.max(Instant::now() + times.new_link);
        let mut old = p.link.take();
        loop {
            let (link, within) = match old.take() {
                Some(l) => (Some(l), times.old_link),
                None => {
                    let link = timeout_at(end, self.net.connect(&id)).await;
                    (link.ok().and_then(|l| l.ok()), times.new_link)
                }
            };
            if let Some(mut l) = link {
                let cancel = QrdPower {
                    action: Action::Cancel.into(),
                    request_id: p.request_id.clone().into(),
                    // Another boot has nothing to cancel, but it was restarted.
                    // 如果已是另一次开机，就没有可取消的了，说明已经重启过。
                    expect_boot_id: boot.clone(),
                    ..Default::default()
                };
                let until = end.min(Instant::now() + within);
                let sent = timeout_at(until, l.send(cancel, || true)).await;
                if let Ok(Ok(())) = sent {
                    while let Ok(r) = l.answer(&p.request_id, until).await {
                        match (r.status.enum_value_or_default(), r.error.as_str()) {
                            (Status::Cancelled, _) => return TakenBack::Cancelled,
                            (Status::Failed, e) => return TakenBack::Failed(e.to_owned()),
                            (Status::Refused, super::error::TOO_LATE | error::STALE_BOOT) => {
                                p.link = Some(l);
                                return TakenBack::TooLate;
                            }
                            // The answer to the order itself, or one that settles nothing.
                            _ => {}
                        }
                    }
                }
            }
            if Instant::now() >= end {
                return TakenBack::Unconfirmed;
            }
            tokio::time::sleep_until(end.min(Instant::now() + times.retry)).await;
        }
    }

    fn show_watch(&mut self, w: &Watch) {
        let phase = match w.stage {
            Stage::Running => Phase::Running,
            Stage::Offline => Phase::Offline,
            Stage::Back => Phase::Back,
            Stage::BackUnsure => Phase::BackUnsure,
            Stage::Off => Phase::Off,
            Stage::GaveUp => Phase::GaveUp,
        };
        let blind = w.blind;
        self.show(|v| {
            if v.phase != phase {
                match phase {
                    Phase::Offline | Phase::Off if v.offline_at == 0 => {
                        v.offline_at = hbb_common::get_time()
                    }
                    Phase::Running => v.offline_at = 0,
                    _ => {}
                }
                v.ended_at = 0;
            }
            // Seen to be off, or back with another boot: then it was carried out.
            if !matches!(phase, Phase::Running | Phase::GaveUp) {
                v.unknown = false;
                v.cancel = Cancelling::No;
            }
            v.phase = phase;
            v.blind = blind;
        });
    }
}

#[cfg(test)]
#[path = "controller_tests.rs"]
mod tests;
