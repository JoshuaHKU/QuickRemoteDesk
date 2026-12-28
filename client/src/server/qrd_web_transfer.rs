//! Files between a browser and this computer (doc 71 §6.5): what a [`Connection`] has to do with them.
//!
//! Two connections take part. The session with the screen hands out a token on request, and says all the
//! time in its [`Owner`] what it may do. The file connection gets in with that token and nothing else, and
//! ends as soon as the session is over or may no longer operate this computer. The decisions are in
//! `qrd_web_link` (rights, tokens) and `qrd_web_gate` (messages, limits); here they are carried out.
//!
//! 浏览器与本机互传文件（文档 71 §6.5）中 [`Connection`] 要做的部分。
//!
//! 有两条连接：画面会话应请求发令牌，并随时在 [`Owner`] 里写明自己有哪些权限；文件连接只能凭令牌进来，画面会话一
//! 结束或不能再操作本机，它就结束。判断在 `qrd_web_link`（权限、令牌）和 `qrd_web_gate`（消息、上限）里，这里负
//! 责执行。

use super::{
    super::{
        qrd_file_audit::{self, Books, Who},
        qrd_lock_state::{self, LockState},
        qrd_web_gate::{Act, Gate},
        qrd_web_link::{self as link, Link, Owner, Rights, Watch},
        qrd_web_requests::Said,
    },
    *,
};
use crate::qrd_web_files::{error, of, to_ipc};
use hbb_common::{message_proto::qrd_web_file::Union, tokio::sync::watch};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
};

pub(super) use super::super::qrd_web_link::PERMISSION;

/// How often a file connection looks at the screen.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// What a session with the screen has, if it was offered files when it logged in.
///
/// 登录时允许传文件的画面会话才有。
pub(super) struct Screen {
    owner: Owner,
    /// What the page was told last.
    told: bool,
    /// What the connection window shows.
    shown: bool,
    /// A request for a token or to open the folder is being looked at.
    busy: Arc<AtomicBool>,
}

/// What a file connection has, from the moment that its token was good.
///
/// 文件连接的状态，从令牌核对通过时起。
pub(super) struct Files {
    link: Arc<Link>,
    watch: Watch,
    gate: Gate,
    /// Looked at about every second.
    screen: watch::Receiver<LockState>,
}

pub(super) enum Event {
    /// The session with the screen has said something new.
    Link,
    /// The screen was looked at.
    Looked(LockState),
}

impl Files {
    fn is_locked(&self) -> bool {
        !matches!(
            *self.screen.borrow(),
            LockState::Unlocked | LockState::SecurePrompt
        )
    }

    /// Until sending to the page must not hold this connection up any longer: at once when the
    /// connection has to end, and after a second when the screen is locked.
    ///
    /// 等到“不能再为发给网页的内容停在这里”为止：连接该结束时立即返回，锁屏则多等一秒。
    async fn must_go_on(&mut self, id: i32) {
        loop {
            if self.link.over(id).is_some() {
                return;
            }
            if self.is_locked() {
                sleep(1.).await;
                return;
            }
            tokio::select! {
                _ = self.watch.changed() => {}
                r = self.screen.changed() => if r.is_err() { std::future::pending::<()>().await },
            }
        }
    }
}

/// What the loop of a connection waits for. Never comes for one without files.
///
/// 连接主循环要等的事件；不传文件的连接永远等不到。
pub(super) async fn event(files: &mut Option<Files>) -> Event {
    let Some(f) = files else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = f.watch.changed() => Event::Link,
        r = f.screen.changed() => {
            if r.is_err() {
                // Nobody looks any more, so nobody knows.
                sleep(1.).await;
                return Event::Looked(LockState::Unknown);
            }
            Event::Looked(*f.screen.borrow_and_update())
        }
    }
}

fn message(m: QrdWebFile) -> Message {
    let mut misc = Misc::new();
    misc.set_qrd_web_file(m);
    let mut msg = Message::new();
    msg.set_misc(misc);
    msg
}

fn grant(result: Result<Vec<u8>, &str>) -> QrdWebFile {
    let mut g = QrdWebFileGrant::new();
    match result {
        Ok(token) => g.token = token.into(),
        Err(e) => g.error = e.to_owned(),
    }
    of(Union::Grant(g))
}

/// Why nothing may be done with files while the screen looks like this.
fn closed(screen: LockState) -> Option<&'static str> {
    match screen {
        LockState::Unlocked => None,
        LockState::SecurePrompt => Some(error::PAUSED),
        LockState::Locked | LockState::LoginScreen | LockState::Unknown => Some(error::LOCKED),
    }
}

/// The two switches of this device. `_session` is for the tests.
fn switched_on(_session: &str) -> bool {
    #[cfg(test)]
    if let Some(h) = tests::hook(_session) {
        return h.lock().unwrap().switched_on;
    }
    crate::qrd_web_host::files_on()
}

async fn look(_session: String) -> LockState {
    #[cfg(test)]
    if let Some(h) = tests::hook(&_session) {
        return h.lock().unwrap().look();
    }
    qrd_lock_state::look().await
}

/// See [`crate::qrd_web_files::FETCHING`].
fn fetching(_session: &str) -> bool {
    #[cfg(test)]
    if let Some(h) = tests::hook(_session) {
        return h.lock().unwrap().fetching;
    }
    crate::qrd_web_files::FETCHING
}

fn books(_session: &str) -> &'static Books {
    #[cfg(test)]
    if let Some(h) = tests::hook(_session) {
        return h.lock().unwrap().books;
    }
    qrd_file_audit::books()
}

// ---- the session with the screen ----

impl Connection {
    fn qrd_web_session(&self) -> String {
        self.qrd_web
            .as_ref()
            .map_or_else(String::new, |w| w.ticket.session.clone())
    }

    /// Whether this login is one that includes files. Whoever is asked to accept it is told, so it is
    /// settled here: switched on later, it takes a new connection (doc 71 §6.3).
    ///
    /// 本次登录是否包含传文件。请人点“接受”时会写明，所以在这里就定下：之后才打开开关的，要重新连接
    /// （文档 71 §6.3）。
    pub(super) fn qrd_files_offer(&mut self) {
        self.qrd_files_offered =
            self.qrd_web.is_some() && self.keyboard && switched_on(&self.qrd_web_session());
    }

    /// The browser was let in. Returns whether the page is told that it can send files.
    pub(super) fn qrd_files_begin(&mut self) -> bool {
        if !self.qrd_files_offered || self.qrd_screen.is_some() {
            return false;
        }
        let Some(origin) = &self.qrd_web else {
            return false;
        };
        let rights = Rights {
            switched_on: switched_on(&origin.ticket.session),
            permitted: true,
            keyboard: self.peer_keyboard_enabled(),
        };
        let can = rights.refusal().is_none();
        self.qrd_screen = Some(Screen {
            owner: Owner::new(self.inner.id(), &origin.ticket.account, rights),
            told: can,
            shown: true,
            busy: Default::default(),
        });
        can
    }

    /// Passes on what this session may do now: to its file connection, which ends if that is not enough,
    /// to the page and to the connection window. After every change, and each second for the switches.
    ///
    /// 把本会话此刻的权限告知文件连接（不够就结束）、网页和连接窗口。每次变化后调用；开关则每秒看一次。
    pub(super) fn qrd_files_sync(&mut self) {
        if self.qrd_screen.is_none() {
            return;
        }
        let on = switched_on(&self.qrd_web_session());
        let keyboard = self.peer_keyboard_enabled();
        let Some(s) = &mut self.qrd_screen else {
            return;
        };
        s.owner.set(on, keyboard);
        let rights = s.owner.rights();
        // Taken away because somebody ended the file connection.
        // 有人断开了文件连接，权限随之收回。
        let revoked = s.shown && !rights.permitted;
        s.shown = rights.permitted;
        let can = s.owner.refusal().is_none();
        let tell = s.told != can;
        s.told = can;
        if revoked {
            self.send_to_cm(ipc::Data::SwitchPermission {
                name: PERMISSION.to_owned(),
                enabled: false,
            });
            self.qrd_post_perm_change(PERMISSION, false);
        }
        if tell {
            self.inner.send(Arc::new(message(of(Union::Allowed(can)))));
        }
    }

    /// Whether the connection window may give this back.
    pub(super) fn qrd_files_may_give(&self) -> bool {
        self.qrd_screen.is_some() && switched_on(&self.qrd_web_session())
    }

    /// Taken away or given back in the connection window.
    pub(super) fn qrd_files_permit(&mut self, on: bool) {
        if let Some(s) = &mut self.qrd_screen {
            s.owner.permit(on);
            s.shown = on;
        }
        self.qrd_files_sync();
    }

    /// The window took the keyboard away, and `self.keyboard` says so now.
    pub(super) fn qrd_files_keyboard_taken(&mut self) {
        if let Some(s) = &self.qrd_screen {
            s.owner.keyboard_taken();
        }
    }

    /// Looks at the rights and the screen, then goes on in a task of its own. Nothing waits for it, and
    /// there is only one at a time; more than two a second are not answered, whatever the rights.
    fn qrd_files_when_unlocked(
        &mut self,
        then: impl FnOnce(&std::sync::Weak<Link>, Result<(), &'static str>, Said) + Send + 'static,
    ) {
        let Some(said) = self.qrd_files_requests.take(Instant::now()) else {
            return;
        };
        self.qrd_files_sync();
        let session = self.qrd_web_session();
        let Some(s) = &mut self.qrd_screen else {
            return then(&Default::default(), Err(error::OFF), said);
        };
        if let Some(why) = s.owner.refusal() {
            return then(&Default::default(), Err(why), said);
        }
        // The one that is under way will answer.
        let Some(busy) = Busy::take(&s.busy) else {
            return;
        };
        let link = s.owner.weak();
        tokio::spawn(async move {
            let _busy = busy;
            let why = closed(look(session).await);
            then(&link, why.map_or(Ok(()), Err), said);
        });
    }

    fn qrd_files_ask(&mut self) {
        let (id, mut inner) = (self.inner.id(), self.inner.clone());
        self.qrd_files_when_unlocked(move |link, ok, said| {
            // The rights are looked at once more in there.
            let token = ok.and_then(|_| link::token_for(link).ok_or(error::OFF));
            let ok = token.as_ref().map(|_| ());
            said.log(|more| log::info!("#{id} asks to send files: {ok:?}{more}"));
            inner.send(Arc::new(message(grant(token))));
        });
    }

    fn qrd_files_open_folder(&mut self, folder: QrdWebFolder) {
        let (id, tx) = (self.inner.id(), self.tx_to_cm.clone());
        self.qrd_files_when_unlocked(move |link, ok, said| {
            let ok = ok.and_then(|_| match link.upgrade() {
                Some(l) if l.refusal().is_none() => Ok(()),
                _ => Err(error::OFF),
            });
            said.log(|more| {
                log::info!("#{id} asks to open the folder for files here: {ok:?}{more}")
            });
            if ok.is_ok() {
                tx.send(to_ipc(of(Union::OpenFolder(folder)))).ok();
            }
        });
    }

    /// Everything about files that a controller sends. A native session may send any `Misc`, so the kind
    /// of session is checked here once more. `false` ends the connection.
    ///
    /// 控制端发来的、与网页传文件有关的消息都到这里。原生会话可以发任何 `Misc`，所以在这里再核对一次会话类型。
    /// 返回 `false` 即断开。
    pub(super) async fn qrd_on_web_file(&mut self, m: QrdWebFile) -> bool {
        let id = self.inner.id();
        match self.authed_conn_type() {
            Some(AuthConnType::WebFiles) => {
                let acts = match &mut self.qrd_files {
                    Some(f) => match f.link.over(id) {
                        Some(why) => vec![Act::End(why)],
                        None => f.gate.from_page(m, Instant::now()),
                    },
                    None => vec![Act::End("no files here")],
                };
                self.qrd_files_do(acts).await
            }
            Some(AuthConnType::Web) if self.qrd_web.is_some() => {
                match m.union {
                    Some(Union::Ask(_)) => self.qrd_files_ask(),
                    Some(Union::OpenFolder(f)) => self.qrd_files_open_folder(f),
                    _ => {}
                }
                true
            }
            _ => {
                if self.scope_violation_messages.insert("misc.qrd_web_file") {
                    log::warn!("#{id} sends a browser's file message, but is no browser; ignored");
                }
                true
            }
        }
    }
}

/// Held while a request of the page is being looked at.
struct Busy(Arc<AtomicBool>);

impl Busy {
    fn take(busy: &Arc<AtomicBool>) -> Option<Self> {
        (!busy.swap(true, Ordering::SeqCst)).then(|| Self(busy.clone()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

// ---- the file connection ----

impl Connection {
    /// The login of a file connection (doc 71 §6.5). The token stands for what the session with the
    /// screen went through already: the click, the device password, the second factor. In this order,
    /// each step before anything that depends on it: the switch; the page's signature, which uses up the
    /// ticket; the token, used up whatever follows; the switches, the rights and the screen as they are
    /// now. Any failure ends the connection, and the page does not learn which one it was. Only then does
    /// it go the same way as every other login, through `send_logon_response_and_keep_alive`.
    ///
    /// 文件连接的登录（文档 71 §6.5）。令牌代表画面会话已经通过的那些：点击同意、设备密码、两步验证。依次核
    /// 对：开关；网页签名（同时用掉票据）；令牌（不论后面如何都作废）；此刻的开关、权限和屏幕。任何一步不过就断
    /// 开，也不告诉网页是哪一步。全部通过后，才与其他登录走同一条路：`send_logon_response_and_keep_alive`。
    pub(super) async fn qrd_web_files_login(&mut self, lr: LoginRequest) -> bool {
        let first = self.qrd_web_logins == 0 && !self.qrd_web_ok && !self.awaiting_2fa;
        self.qrd_web_logins += 1;
        let Some(origin) = self.qrd_web.clone() else {
            return false;
        };
        let session = origin.ticket.session.clone();
        #[cfg(test)]
        self.qrd_test_second_factor(&session);
        let admitted = if first {
            self.qrd_web_files_admit(&origin, &lr).await
        } else {
            // It began as another kind of login.
            Err("not the first login of this connection")
        };
        let (link, screen) = match admitted {
            Ok(ok) => ok,
            Err(why) => {
                log::warn!("#{} browser files refused: {}", self.inner.id(), why);
                self.send_login_error(crate::qrd_web_host::ERR_LOGIN).await;
                sleep(1.).await;
                return false;
            }
        };
        // The session with the screen has passed it, or it would have got no token. Nothing else that a
        // browser can do gets rid of this.
        // 画面会话已经通过两步验证，否则拿不到令牌。浏览器没有别的办法能免掉它。
        self.require_2fa = None;
        // Nothing of what the page says about itself, nor any option.
        let lr = origin.login(&LoginRequest {
            version: lr.version,
            ..Default::default()
        });
        self.handle_login_request_without_validation(&lr).await;
        self.reset_session_scope_for_login();
        if !self.check_qrd_blacklist_id().await || !self.check_privacy_mode_on().await {
            return false;
        }
        let who = Who {
            conn_id: self.inner.id(),
            peer_id: lr.my_id.clone(),
            account: origin.ticket.account.clone(),
            ip: origin.ticket.ip.to_string(),
        };
        // From here on the one before this ends.
        link.attach(self.inner.id());
        let (looks, looked) = watch::channel(screen);
        self.qrd_files = Some(Files {
            watch: link.watch(),
            link: link.clone(),
            gate: Gate::new(
                who,
                books(&session),
                screen,
                fetching(&session),
                Instant::now(),
            ),
            screen: looked,
        });
        #[cfg(test)]
        self.qrd_test_manager(&session);
        #[cfg(not(test))]
        self.try_start_cm_ipc();
        if !self.send_logon_response_and_keep_alive().await || !self.authorized {
            return false;
        }
        tokio::spawn(async move {
            while looks.send(look(session.clone()).await).is_ok() {
                time::sleep(LOOK_EVERY).await;
            }
        });
        self.try_start_cm(lr.my_id, lr.my_name, true);
        true
    }

    async fn qrd_web_files_admit(
        &mut self,
        origin: &crate::qrd_web_host::WebOrigin,
        lr: &LoginRequest,
    ) -> Result<(Arc<Link>, LockState), &'static str> {
        use crate::qrd_web_host as web;
        if !web::allowed() {
            return Err("turned off");
        }
        web::use_ticket(origin, &self.hash.challenge, &lr.qrd_web_sig)?;
        self.qrd_web_ok = true;
        let link = link::redeem(&lr.qrd_web_files().token, &origin.ticket.account)?;
        if !switched_on(&origin.ticket.session) {
            return Err(error::OFF);
        }
        let screen = look(origin.ticket.session.clone()).await;
        if let Some(why) = closed(screen) {
            return Err(why);
        }
        // That took a moment.
        match link.refusal() {
            Some(why) => Err(why),
            None => Ok((link, screen)),
        }
    }

    /// `false` ends the connection.
    pub(super) async fn qrd_files_event(&mut self, event: Event) -> bool {
        let id = self.inner.id();
        let session = self.qrd_web_session();
        let Some(f) = &mut self.qrd_files else {
            return true;
        };
        let acts = match (f.link.over(id), event) {
            (Some(why), _) => vec![Act::End(why)],
            // The session does look at the switches every second, but may be stuck on its network.
            // 画面会话每秒也会看开关，但它可能正卡在网络上，所以这里自己再看。
            _ if !switched_on(&session) => vec![Act::End(error::OFF)],
            (None, Event::Link) => vec![],
            (None, Event::Looked(screen)) => f.gate.look(screen, Instant::now()),
        };
        self.qrd_files_do(acts).await
    }

    /// From the connection manager, about the file that is on its way.
    pub(super) async fn qrd_files_from_manager(&mut self, m: Option<QrdWebFile>) -> bool {
        let id = self.inner.id();
        let acts = match (&mut self.qrd_files, m) {
            (Some(f), Some(m)) => {
                let screen = *f.screen.borrow();
                match f.link.over(id) {
                    // Blocks that are already here must not go out before this is noticed. But that a file
                    // was saved is written down.
                    // 已经收到的数据块，不能赶在发现这件事之前发出去；但文件已存下的消息要照记。
                    Some(why) => {
                        if m.has_done() {
                            f.gate.from_manager(m, Instant::now());
                        }
                        vec![Act::End(why)]
                    }
                    None if f.is_locked() && m.has_data() => f.gate.look(screen, Instant::now()),
                    None => f.gate.from_manager(m, Instant::now()),
                }
            }
            _ => vec![],
        };
        self.qrd_files_do(acts).await
    }

    async fn qrd_files_do(&mut self, acts: Vec<Act>) -> bool {
        let mut acts = VecDeque::from(acts);
        while let Some(act) = acts.pop_front() {
            match act {
                Act::ToPage(m) => self.send(message(m)).await,
                Act::ToManager(m) => {
                    if self.tx_to_cm.send(to_ipc(m)).is_err() {
                        if let Some(f) = &mut self.qrd_files {
                            acts.extend(f.gate.give_up(error::NO_USER, Instant::now()));
                        }
                    }
                }
                Act::End(why) => {
                    log::info!("#{} files from a browser: {why}", self.inner.id());
                    self.qrd_files_stop();
                    self.send_close_reason_no_retry(why).await;
                    self.on_close(why, false).await;
                    return false;
                }
            }
        }
        true
    }

    /// What is on the disk of an unfinished file goes away first, before anybody is told or waited for.
    /// Called on every way out.
    ///
    /// 未完成的文件先从磁盘上删掉，然后才通知对方或等待。每条结束的路径都会调用。
    pub(super) fn qrd_files_stop(&mut self) {
        if let Some(s) = &self.qrd_screen {
            s.owner.end();
        }
        let Some(f) = &mut self.qrd_files else {
            return;
        };
        for act in f.gate.stop(Instant::now()) {
            if let Act::ToManager(m) = act {
                self.tx_to_cm.send(to_ipc(m)).ok();
            }
        }
    }

    /// Somebody ended the file connection, here or in the console. The page must not just open the next
    /// one, so the session loses the permission; the connection window can give it back.
    ///
    /// 有人在本机或管理台断开了文件连接。网页不能马上再开一条，所以会话失去这项权限；连接窗口可以还回。
    pub(super) fn qrd_files_revoke(&mut self) {
        if let Some(f) = &self.qrd_files {
            f.link.revoke();
        }
    }

    /// The console ended these connections. If the session with the screen is among them, that may be stuck
    /// and not have heard of it.
    ///
    /// 管理台断开了这些连接。画面会话若在其中，它可能正卡住，还没收到。
    pub(super) fn qrd_files_console(&mut self, ended: &[i32]) {
        if let Some(f) = &self.qrd_files {
            if ended.contains(&f.link.session()) {
                f.link.end();
            }
        }
    }

    /// Sends to the page of a file connection, but gives up when the connection has to end: a page that
    /// does not read must not keep it alive.
    ///
    /// 发给文件连接的网页；连接该结束时就放弃，网页不读数据不能拖住它。
    pub(super) async fn qrd_files_send(&mut self, msg: Outgoing<'_>) -> ResultType<()> {
        let id = self.inner.id();
        let Some(f) = &mut self.qrd_files else {
            return Ok(());
        };
        tokio::select! {
            r = msg.send(&mut self.stream) => r,
            _ = f.must_go_on(id) => bail!("a browser does not take what it asked for"),
        }
    }
}

#[cfg(test)]
#[path = "qrd_web_transfer_tests.rs"]
mod tests;
