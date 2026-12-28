//! The refusals of doc 71 §6.14, against the real handshake, login and session loop. Only the screen, the
//! switches, the clock of the counters and the other process are made up: a [`Hook`] for each browser
//! login, found by the session in its ticket.
//!
//! 文档 71 §6.14 的拒绝情形，走真实的握手、登录和会话循环。只有屏幕状态、开关、计数和另一个进程是假的：每个浏览
//! 器登录各有一个 [`Hook`]，按票据里的会话代号查找。

use super::super::super::qrd_file_audit::tests::Dir;
use super::*;
use crate::{
    qrd_web_files::{Keeper, MAX_BLOCK},
    qrd_web_host::{
        tests::{challenge, login, own_ticket, page, signed, Seal, SESSIONS},
        ERR_LOGIN,
    },
};
use hbb_common::{message_proto::login_response, qrd_web_ticket::WebTicket, Stream};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
enum Manager {
    Works,
    /// It belongs to another user of this computer (Windows).
    AnotherUsers,
    Privileged,
    Silent,
    Gone,
}

pub(super) struct Hook {
    pub switched_on: bool,
    pub screen: LockState,
    pub books: &'static Books,
    pub fetching: bool,
    /// What the host sends, for a page that does not read.
    inner: Option<ConnInner>,
    /// The session with the screen passed the click, the password and the second factor.
    let_in: bool,
    keyboard: bool,
    kind: AuthConnType,
    second_factor: bool,
    manager: Manager,
    home: PathBuf,
    /// What the connection managers were told, and how to reach their connections.
    told: Vec<String>,
    /// How often the screen was looked at.
    looks: usize,
    windows: Vec<(&'static str, mpsc::UnboundedSender<ipc::Data>)>,
}

static HOOKS: std::sync::Mutex<Vec<(String, Arc<std::sync::Mutex<Hook>>)>> =
    std::sync::Mutex::new(Vec::new());

pub(super) fn hook(session: &str) -> Option<Arc<std::sync::Mutex<Hook>>> {
    let all = HOOKS.lock().unwrap();
    all.iter().find(|h| h.0 == session).map(|h| h.1.clone())
}

impl Connection {
    /// What a browser's login does after the signature, without a window and without the picture.
    pub(in super::super) async fn qrd_test_login(
        &mut self,
        origin: &crate::qrd_web_host::WebOrigin,
    ) -> Option<bool> {
        let session = origin.ticket.session.clone();
        let h = hook(&session)?;
        let (let_in, keyboard, kind) = {
            let mut h = h.lock().unwrap();
            h.inner = Some(self.inner.clone());
            (h.let_in, h.keyboard, h.kind)
        };
        self.keyboard = keyboard;
        self.qrd_files_offer();
        let id = origin.controller_id();
        self.qrd_test_manager(&session);
        if !let_in {
            self.try_start_cm(id, "alice".to_owned(), false);
            self.send_login_error(crate::client::LOGIN_MSG_PASSWORD_EMPTY)
                .await;
            return Some(true);
        }
        self.authorized = true;
        self.authed_conn_id = Some(raii::AuthedConnID::new(
            self.inner.id(),
            kind,
            self.session_key(),
            self.tx_from_authed.clone(),
            self.lr.clone(),
            None,
        ));
        let mut more = serde_json::Map::new();
        let files = self.qrd_files_begin();
        crate::qrd_web_host::add_own(&mut more, files);
        let mut res = LoginResponse::new();
        res.set_peer_info(PeerInfo {
            platform_additions: serde_json::Value::Object(more).to_string(),
            ..Default::default()
        });
        let mut msg = Message::new();
        msg.set_login_response(res);
        self.send(msg).await;
        self.try_start_cm(id, "alice".to_owned(), true);
        Some(true)
    }

    pub(super) fn qrd_test_second_factor(&mut self, session: &str) {
        if hook(session).map_or(false, |h| h.lock().unwrap().second_factor) {
            let info = r#"{"name":"x","secret":[],"digits":6,"created_at":0}"#;
            let mut info: crate::auth_2fa::TOTPInfo = serde_json::from_str(info).unwrap();
            info.secret = vec![1; 32];
            self.require_2fa = crate::auth_2fa::get_2fa(Some(info.into_string().unwrap()));
            assert!(self.require_2fa.is_some());
        }
    }

    /// The connection manager, in this process and with a folder of its own.
    pub(super) fn qrd_test_manager(&mut self, session: &str) {
        let (Some(h), Some(p)) = (hook(session), self.start_cm_ipc_para.take()) else {
            return;
        };
        let what = if self.qrd_files.is_some() {
            "files"
        } else {
            "screen"
        };
        // What the manager sends, in order: its own and what is clicked in the window.
        let (tx, mut to_send) = mpsc::unbounded_channel();
        let (id, kind, home, fetching) = {
            let mut h = h.lock().unwrap();
            h.windows.push((what, tx.clone()));
            (self.inner.id(), h.manager, h.home.clone(), h.fetching)
        };
        if kind == Manager::Gone {
            return;
        }
        // The real bridge between the two processes.
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let (mut rx_to_cm, tx_from_cm) = (p.rx_to_cm, p.tx_from_cm);
        tokio::spawn(async move {
            let mut ours = ipc::ConnectionTmpl::new(ours);
            let own = kind != Manager::AnotherUsers;
            super::super::bridge_manager(id, &mut ours, &mut rx_to_cm, tx_from_cm, own)
                .await
                .ok();
        });
        tokio::spawn(async move {
            let mut stream = ipc::ConnectionTmpl::new(theirs);
            let mut keeper = None;
            let tell = |s: String| h.lock().unwrap().told.push(format!("{what}: {s}"));
            loop {
                let data = tokio::select! {
                    Some(data) = to_send.recv() => {
                        if crate::qrd_web_files::send_ipc(&mut stream, data).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    r = stream.next() => match r {
                        Ok(Some(data)) => data,
                        Ok(None) => continue,
                        Err(_) => break,
                    },
                };
                match data {
                    ipc::Data::QrdWebFs { head, raw, .. } => {
                        let data = match raw {
                            true => stream.next_raw().await.unwrap().into(),
                            false => Default::default(),
                        };
                        if kind == Manager::AnotherUsers {
                            tell("something about files".to_owned());
                            continue;
                        }
                        let m = crate::qrd_web_files::from_ipc(&head, data).unwrap();
                        if let Some(Union::OpenFolder(f)) = &m.union {
                            tell(format!("open {:?}", f.which.enum_value()));
                        } else if kind != Manager::Silent {
                            let home = (kind == Manager::Works).then(|| home.clone());
                            let k = keeper.get_or_insert_with(|| {
                                Keeper::for_test(id, home, tx.clone(), fetching)
                            });
                            assert!(k.take(m));
                        }
                    }
                    ipc::Data::Login {
                        is_file_transfer,
                        source,
                        web_files,
                        authorized,
                        ..
                    } => tell(format!(
                        "login files={is_file_transfer} web_files={web_files} \
                         source={source} in={authorized}"
                    )),
                    ipc::Data::SwitchPermission { name, enabled } => {
                        tell(format!("{name}={enabled}"))
                    }
                    ipc::Data::Close | ipc::Data::Disconnected => break,
                    _ => {}
                }
            }
            if let Some(k) = keeper {
                k.stop().await;
            }
            tell("closed".to_owned());
        });
    }
}

/// One signed-in browser and the computer it controls.
struct Host {
    hook: Arc<std::sync::Mutex<Hook>>,
    session: String,
    account: &'static str,
    dir: Dir,
}

struct Page(Stream);

/// Everything that is to happen within some time gets this much of it on a busy computer. What would be
/// wrong never happens, or much later.
const BUSY: u32 = 10;

impl Hook {
    pub fn look(&mut self) -> LockState {
        self.looks += 1;
        self.screen
    }
}

impl Host {
    fn new() -> Self {
        let (dir, session) = (Dir::new(), uuid::Uuid::new_v4().to_string());
        let hook = Arc::new(std::sync::Mutex::new(Hook {
            switched_on: true,
            screen: LockState::Unlocked,
            books: dir.books(),
            fetching: true,
            inner: None,
            let_in: true,
            keyboard: true,
            kind: AuthConnType::Web,
            second_factor: false,
            manager: Manager::Works,
            home: dir.0.clone(),
            told: vec![],
            looks: 0,
            windows: vec![],
        }));
        HOOKS.lock().unwrap().push((session.clone(), hook.clone()));
        Self {
            hook,
            session,
            account: "alice",
            dir,
        }
    }

    fn set(&self, f: impl FnOnce(&mut Hook)) {
        f(&mut self.hook.lock().unwrap());
    }

    fn told(&self, what: &str) -> bool {
        self.hook.lock().unwrap().told.iter().any(|t| t == what)
    }

    /// Somebody clicks in the connection window: on the last `what`.
    fn window(&self, what: &str, data: ipc::Data) {
        let h = self.hook.lock().unwrap();
        let w = h.windows.iter().rev().find(|w| w.0 == what).unwrap();
        w.1.send(data).unwrap();
    }

    fn permission(&self, name: &str, enabled: bool) {
        let name = name.to_owned();
        self.window("screen", ipc::Data::SwitchPermission { name, enabled });
    }

    fn ticket(&self) -> WebTicket {
        let mut t = own_ticket(1);
        t.nonce = *uuid::Uuid::new_v4().as_bytes();
        t.session = self.session.clone();
        t.account = self.account.to_owned();
        t
    }

    /// Connects and logs in with what `lr` says besides the signature.
    async fn connect(&self, mut lr: LoginRequest, sign: bool) -> (Page, Result<PeerInfo, String>) {
        let t = self.ticket();
        let (mut s, fp) = page(&t, Seal::V2).await;
        let c = challenge(&mut s).await;
        if sign {
            lr.qrd_web_sig = signed(&t, &c, &fp.unwrap()).into();
        }
        login(&mut s, lr).await;
        let mut p = Page(s);
        let got = p.logged_in().await;
        (p, got)
    }

    async fn screen(&self) -> (Page, PeerInfo) {
        let (p, got) = self.connect(Default::default(), true).await;
        (p, got.unwrap())
    }

    async fn files(&self, token: &[u8]) -> Result<Page, String> {
        let (mut p, got) = self.connect(with_token(token), true).await;
        match got {
            Ok(pi) => {
                let nothing_else = PeerInfo {
                    version: crate::common::PROTOCOL_VERSION.to_owned(),
                    ..Default::default()
                };
                assert_eq!(pi, nothing_else);
                Ok(p)
            }
            Err(e) => {
                assert_eq!(p.ended(3000).await, None, "no reason is given");
                Err(e)
            }
        }
    }

    async fn both(&self) -> (Page, Page) {
        let (mut screen, _) = self.screen().await;
        let token = screen.ask().await.unwrap();
        let files = self.files(&token).await.unwrap();
        (screen, files)
    }

    fn folder(&self, name: &str) -> Vec<String> {
        let dir = self.dir.0.join("QRDesk-Web/Received").join(name);
        let mut all: Vec<_> = std::fs::read_dir(dir)
            .map(|d| {
                d.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .filter(|n| n != ".partial")
                    .collect()
            })
            .unwrap_or_default();
        all.sort();
        all
    }

    /// The screen is unlocked, and the file connection knows it: it has seen one look before the next.
    async fn unlock(&self) {
        let looks = || self.hook.lock().unwrap().looks;
        self.set(|h| h.screen = LockState::Unlocked);
        let before = looks();
        until("two looks at the screen", || looks() >= before + 2).await;
    }

    async fn nothing_left(&self) {
        until("no unfinished file", || self.folder(".partial").is_empty()).await;
        assert!(self.folder("").is_empty());
    }
}

/// Doc 71 §6.5 asks for a second.
async fn until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(3) * BUSY, "{what}");
        time::sleep(Duration::from_millis(10)).await;
    }
}

fn with_token(token: &[u8]) -> LoginRequest {
    let mut lr = LoginRequest::new();
    lr.set_qrd_web_files(QrdWebFiles {
        token: token.to_vec().into(),
        ..Default::default()
    });
    lr
}

impl Page {
    /// The next message of the host, which has to come within `ms` or [`BUSY`] times that; `None` once it
    /// has ended the connection.
    async fn read(&mut self, ms: u64) -> Option<message::Union> {
        let b = hbb_common::timeout(ms * BUSY as u64, self.0.next())
            .await
            .expect("no answer")?
            .ok()?;
        Message::parse_from_bytes(&b).ok()?.union
    }

    async fn logged_in(&mut self) -> Result<PeerInfo, String> {
        loop {
            match self.read(5000).await {
                Some(message::Union::LoginResponse(r)) => {
                    return match r.union {
                        Some(login_response::Union::PeerInfo(p)) => Ok(p),
                        Some(login_response::Union::Error(e)) => Err(e),
                        r => panic!("{r:?}"),
                    }
                }
                Some(_) => {}
                None => return Err("ended".to_owned()),
            }
        }
    }

    /// Reads to the end, which has to come within `ms`, as in `read`; the reason, if one was given. After a reason the
    /// session is over: the host only waits for the page to close, as a page does.
    async fn ended(&mut self, ms: u64) -> Option<String> {
        let all = async {
            while let Some(m) = self.read(ms + 1000).await {
                if let message::Union::Misc(m) = m {
                    if let Some(misc::Union::CloseReason(r)) = m.union {
                        return Some(r);
                    }
                }
            }
            None
        };
        let all = hbb_common::timeout(ms * BUSY as u64, all);
        all.await.expect("must have ended")
    }

    async fn send(&mut self, union: Union) {
        self.0.send(&message(of(union))).await.unwrap();
    }

    async fn file(&mut self) -> Union {
        self.file_in(3000).await.expect("ended")
    }

    async fn file_in(&mut self, ms: u64) -> Option<Union> {
        loop {
            if let message::Union::Misc(m) = self.read(ms).await? {
                if let Some(misc::Union::QrdWebFile(m)) = m.union {
                    return m.union;
                }
            }
        }
    }

    /// Nothing about files comes, and the connection stays.
    async fn silent(&mut self, ms: u64) {
        let any = async {
            loop {
                match self.read(ms + 1000).await {
                    Some(message::Union::Misc(m)) => {
                        if let Some(misc::Union::QrdWebFile(m)) = m.union {
                            return format!("{m:?}");
                        }
                    }
                    Some(_) => {}
                    None => return "ended".to_owned(),
                }
            }
        };
        if let Ok(got) = hbb_common::timeout(ms, any).await {
            panic!("{got}");
        }
    }

    async fn ask(&mut self) -> Result<Vec<u8>, String> {
        // Not more than two a second are answered.
        time::sleep(Duration::from_millis(500)).await;
        self.send(Union::Ask(true)).await;
        loop {
            match self.file().await {
                Union::Grant(g) if g.error.is_empty() => {
                    assert_eq!(g.token.len(), 32);
                    return Ok(g.token.to_vec());
                }
                Union::Grant(g) => return Err(g.error),
                Union::Allowed(_) => {}
                m => panic!("{m:?}"),
            }
        }
    }

    async fn allowed(&mut self, on: bool) {
        assert_eq!(self.file().await, Union::Allowed(on));
    }

    async fn offer(&mut self, id: u32, name: &str, size: u64) -> Result<u64, String> {
        self.send(Union::Offer(QrdWebFileOffer {
            id,
            name: name.to_owned(),
            size,
            ..Default::default()
        }))
        .await;
        match self.file_in(15_000).await {
            Some(Union::Answer(a)) if a.id == id && a.error.is_empty() => Ok(a.credit),
            Some(Union::Answer(a)) if a.id == id => Err(a.error),
            // Given up before the manager answered.
            Some(Union::Done(d)) if d.id == id => Err(d.error),
            m => panic!("{m:?}"),
        }
    }

    async fn data(&mut self, id: u32, offset: u64, data: &[u8]) {
        self.send(Union::Data(QrdWebFileData {
            id,
            offset,
            data: data.to_vec().into(),
            ..Default::default()
        }))
        .await;
    }

    /// The end of file `id`: its name, or the error.
    async fn done(&mut self, id: u32) -> Result<String, String> {
        loop {
            match self.file().await {
                Union::Done(d) if d.id == id && d.error.is_empty() => return Ok(d.saved_as),
                Union::Done(d) if d.id == id => return Err(d.error),
                Union::Credit(_) => {}
                m => panic!("{m:?}"),
            }
        }
    }

    /// Sends a whole file, never more than was allowed.
    async fn upload(&mut self, id: u32, name: &str, content: &[u8]) -> Result<String, String> {
        let mut credit = self.offer(id, name, content.len() as u64).await?;
        let mut at = 0;
        while at < content.len() {
            let n = (credit as usize).min(at + MAX_BLOCK).min(content.len());
            if n > at {
                self.data(id, at as u64, &content[at..n]).await;
                at = n;
                continue;
            }
            match self.file().await {
                Union::Credit(c) if c.id == id => credit = c.credit,
                Union::Done(d) => return Err(d.error),
                m => panic!("{m:?}"),
            }
        }
        self.done(id).await
    }

    async fn list(&mut self) -> Result<Vec<QrdWebFileEntry>, String> {
        self.send(Union::List(Default::default())).await;
        match self.file().await {
            Union::List(l) if l.error.is_empty() => Ok(l.entries),
            Union::List(l) => Err(l.error),
            m => panic!("{m:?}"),
        }
    }

    /// Asks for a file: its size.
    async fn get(&mut self, id: u32, key: u32) -> Result<u64, String> {
        self.send(Union::Get(QrdWebFileGet {
            id,
            key,
            ..Default::default()
        }))
        .await;
        match self.file().await {
            Union::Answer(a) if a.id == id && a.error.is_empty() => Ok(a.size),
            Union::Answer(a) if a.id == id => Err(a.error),
            m => panic!("{m:?}"),
        }
    }

    async fn credit(&mut self, id: u32, received: u64, credit: u64) {
        self.send(Union::Credit(QrdWebFileCredit {
            id,
            received,
            credit,
            ..Default::default()
        }))
        .await;
    }

    /// A file of which half has arrived.
    async fn half(&mut self, host: &Host) {
        assert_eq!(self.offer(1, "half", 1000).await, Ok(1000));
        self.data(1, 0, &[7; 500]).await;
        until("a file on the disk", || !host.folder(".partial").is_empty()).await;
    }
}

#[tokio::test]
async fn qrd_web_files_from_a_page_to_the_disk() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, pi) = h.screen().await;
    let more: serde_json::Value = serde_json::from_str(&pi.platform_additions).unwrap();
    assert_eq!(more["qrd_web_files"], json!({"v": 1, "on": true}));
    let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    // Three times what may be on its way.
    let content: Vec<u8> = (0..3_200_000u32).map(|n| (n % 251) as u8).collect();
    for (id, want) in [(1, "photo.jpg"), (1, "photo (1).jpg"), (7, "photo (2).jpg")] {
        let got = files.upload(id, "photo.jpg", &content).await;
        assert_eq!(got.as_deref(), Ok(want));
        let path = h.dir.0.join("QRDesk-Web/Received").join(want);
        assert!(std::fs::read(path).unwrap() == content);
    }
    assert_eq!(files.upload(2, "empty", &[]).await.as_deref(), Ok("empty"));
    assert_eq!(files.offer(3, "../x", 1).await, Err(error::BAD_NAME.into()));
    assert!(h.told("screen: login files=false web_files=true source=1 in=true"));
    assert!(h.told("files: login files=true web_files=false source=1 in=true"));
    let log = h.dir.log();
    assert_eq!(log.matches(" end ok ").count(), 4, "{log}");
    drop(screen);
    files.ended(1000).await;
}

#[tokio::test]
async fn qrd_web_files_only_with_a_token_that_is_good() {
    let _sessions = SESSIONS.read().await;
    let mut h = Host::new();
    let refused = Some(ERR_LOGIN.to_owned());
    let (mut screen, _) = h.screen().await;
    for bad in [vec![], vec![7; 32], vec![7; 31]] {
        assert_eq!(h.files(&bad).await.err(), refused);
    }
    // Once, and only the last one.
    let first = screen.ask().await.unwrap();
    let second = screen.ask().await.unwrap();
    assert!(h.files(&first).await.is_err());
    let files = h.files(&second).await.unwrap();
    assert!(h.files(&second).await.is_err());
    drop(files);
    // Without the page's signature the token does not help, and is not used up.
    let token = screen.ask().await.unwrap();
    let (_, got) = h.connect(with_token(&token), false).await;
    assert_eq!(got.err(), refused);
    h.files(&token).await.unwrap();
    // Of another account it helps nobody.
    let token = screen.ask().await.unwrap();
    h.account = "bob";
    assert!(h.files(&token).await.is_err());
    h.account = "alice";
    assert!(h.files(&token).await.is_err());
    // The two at once.
    let token = screen.ask().await.unwrap();
    let (a, b) = tokio::join!(h.files(&token), h.files(&token));
    assert!(a.is_ok() != b.is_ok());
    // The switch, the rights, the screen and the session at the time of the login.
    let token = screen.ask().await.unwrap();
    h.set(|h| h.switched_on = false);
    assert!(h.files(&token).await.is_err());
    h.set(|h| h.switched_on = true);
    for state in [
        LockState::Locked,
        LockState::LoginScreen,
        LockState::Unknown,
        LockState::SecurePrompt,
    ] {
        let token = screen.ask().await.unwrap();
        h.set(|h| h.screen = state);
        assert!(h.files(&token).await.is_err());
        h.set(|h| h.screen = LockState::Unlocked);
        assert!(h.files(&token).await.is_err(), "used up");
    }
    let token = screen.ask().await.unwrap();
    drop(screen);
    until("the end of the session", || h.told("screen: closed")).await;
    assert!(h.files(&token).await.is_err());
}

/// Before the click, the password or the second factor there is nothing to be had, and what somebody is
/// asked to accept stays what it was.
#[tokio::test]
async fn qrd_web_files_not_before_the_session_is_let_in() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    h.set(|h| h.let_in = false);
    let (mut screen, got) = h.connect(Default::default(), true).await;
    assert!(got.is_err());
    assert!(h.told("screen: login files=false web_files=true source=1 in=false"));
    screen.send(Union::Ask(true)).await;
    screen.send(Union::OpenFolder(Default::default())).await;
    screen.silent(500).await;
    h.set(|h| h.switched_on = false);
    login(&mut screen.0, Default::default()).await;
    assert_eq!(screen.logged_in().await, Err(ERR_LOGIN.to_owned()));
    screen.ended(3000).await;
    // Nor can an ordinary login of the same connection become one for files.
    h.set(|h| h.switched_on = true);
    let (mut screen, _) = h.connect(Default::default(), true).await;
    login(&mut screen.0, with_token(&[7; 32])).await;
    assert_eq!(screen.logged_in().await, Err(ERR_LOGIN.to_owned()));
    screen.ended(3000).await;
}

#[tokio::test]
async fn qrd_web_files_switched_on_later_take_a_new_connection() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    h.set(|h| h.switched_on = false);
    let (mut screen, pi) = h.screen().await;
    assert!(!pi.platform_additions.contains("qrd_web_files"));
    assert_eq!(screen.ask().await, Err(error::OFF.to_owned()));
    h.set(|h| h.switched_on = true);
    assert_eq!(screen.ask().await, Err(error::OFF.to_owned()));
    // Nor by the window, which was not asked for it.
    h.permission("web_files", true);
    until("a refusal", || h.told("screen: web_files=false")).await;
    assert_eq!(screen.ask().await, Err(error::OFF.to_owned()));
    let (mut screen, _) = h.screen().await;
    screen.ask().await.unwrap();
}

/// Doc 71 §6.14 (5). The next look comes within a second.
#[tokio::test]
async fn qrd_web_files_stop_when_the_screen_locks() {
    // The limit below goes by it, so it is looked at itself.
    assert!(LOOK_EVERY <= Duration::from_secs(1), "{LOOK_EVERY:?}");
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    for state in [
        LockState::Locked,
        LockState::LoginScreen,
        LockState::Unknown,
    ] {
        files.half(&h).await;
        let start = Instant::now();
        h.set(|h| h.screen = state);
        assert_eq!(files.done(1).await, Err(error::LOCKED.to_owned()));
        assert!(start.elapsed() < LOOK_EVERY * 2 * BUSY);
        h.nothing_left().await;
        assert_eq!(files.offer(2, "x", 1).await, Err(error::LOCKED.to_owned()));
        assert_eq!(screen.ask().await, Err(error::LOCKED.to_owned()));
        h.unlock().await;
    }
    h.set(|h| h.screen = LockState::SecurePrompt);
    assert_eq!(screen.ask().await, Err(error::PAUSED.to_owned()));
    h.unlock().await;
    assert_eq!(files.upload(3, "x", b"x").await.as_deref(), Ok("x"));
}

/// Doc 71 §6.14 (6).
#[tokio::test]
async fn qrd_web_files_need_the_process_of_the_user() {
    let _sessions = SESSIONS.read().await;
    for (manager, at_least) in [
        (Manager::Privileged, 0),
        (Manager::Gone, 0),
        (Manager::AnotherUsers, 0),
        (Manager::Silent, 9),
    ] {
        let h = Host::new();
        let (_screen, mut files) = {
            h.set(|h| h.manager = manager);
            h.both().await
        };
        let start = Instant::now();
        let got = files.offer(1, "x", 1).await;
        assert_eq!(got, Err(error::NO_USER.to_owned()));
        assert!(start.elapsed() >= Duration::from_secs(at_least));
        if manager == Manager::AnotherUsers {
            assert_eq!(files.list().await, Err(error::NO_USER.to_owned()));
        }
        assert!(!h.told("files: something about files"));
        assert!(!h.dir.0.join("QRDesk-Web").exists());
    }
}

/// Doc 71 §6.14 (7).
#[tokio::test]
async fn qrd_web_files_messages_on_the_wrong_connection() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    let mut m = Message::new();
    m.set_file_action(FileAction::new());
    files.0.send(&m).await.unwrap();
    m.set_key_event(KeyEvent::new());
    files.0.send(&m).await.unwrap();
    files.send(Union::Ask(true)).await;
    files.send(Union::OpenFolder(Default::default())).await;
    files.silent(700).await;
    screen
        .send(Union::Offer(QrdWebFileOffer {
            id: 1,
            name: "x".to_owned(),
            ..Default::default()
        }))
        .await;
    screen.data(1, 0, b"x").await;
    screen.send(Union::List(Default::default())).await;
    screen.send(Union::Get(Default::default())).await;
    screen.silent(500).await;
    assert_eq!(h.dir.log(), "");
    // Files go on as if nothing had been.
    files.upload(1, "x", b"x").await.unwrap();
    // A native controller, which may send any `Misc`.
    let h = Host::new();
    h.set(|h| h.kind = AuthConnType::Remote);
    let (mut native, _) = h.screen().await;
    native.send(Union::Ask(true)).await;
    native.send(Union::OpenFolder(Default::default())).await;
    native.send(Union::Offer(Default::default())).await;
    native.silent(500).await;
}

/// Doc 71 §6.14 (13), (16): whatever takes the rights away ends the file connection within a second, and
/// leaves nothing behind.
#[tokio::test]
async fn qrd_web_files_end_with_the_rights() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, _) = h.screen().await;

    // Taken away in the connection window, and given back.
    for name in ["web_files", "keyboard"] {
        let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
        files.half(&h).await;
        h.permission(name, false);
        let why = match name {
            "keyboard" => error::VIEW_ONLY,
            _ => error::OFF,
        };
        assert_eq!(files.ended(1000).await.as_deref(), Some(why));
        h.nothing_left().await;
        screen.allowed(false).await;
        assert_eq!(screen.ask().await, Err(why.to_owned()));
        screen.send(Union::OpenFolder(folder())).await;
        time::sleep(Duration::from_millis(300)).await;
        h.permission(name, true);
        screen.allowed(true).await;
    }
    assert!(!h.told("screen: open Ok(RECEIVED)"));

    // The page itself chose to watch only.
    let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    files.half(&h).await;
    screen.watch_only(true).await;
    assert_eq!(files.ended(1000).await.as_deref(), Some(error::VIEW_ONLY));
    h.nothing_left().await;
    screen.allowed(false).await;
    assert_eq!(screen.ask().await, Err(error::VIEW_ONLY.to_owned()));
    screen.watch_only(false).await;
    screen.allowed(true).await;

    // Disconnected in the window: the session loses the permission, and the window shows that.
    let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    files.half(&h).await;
    h.window("files", ipc::Data::Close);
    files.ended(1000).await;
    h.nothing_left().await;
    screen.allowed(false).await;
    until("the window to know", || h.told("screen: web_files=false")).await;
    assert_eq!(screen.ask().await, Err(error::OFF.to_owned()));
    h.permission("web_files", true);
    screen.allowed(true).await;

    // The session goes, politely or not.
    let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    files.half(&h).await;
    drop(screen);
    files.ended(1000).await;
    h.nothing_left().await;
    assert!(h.dir.log().contains(" end lost "));
}

/// A switch is looked at every second.
#[tokio::test]
async fn qrd_web_files_end_when_switched_off() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    files.half(&h).await;
    h.set(|h| h.switched_on = false);
    let why = files.ended(1500).await;
    assert_eq!(why.as_deref(), Some(error::OFF));
    h.nothing_left().await;
    screen.allowed(false).await;
    assert_eq!(screen.ask().await, Err(error::OFF.to_owned()));
}

#[tokio::test]
async fn qrd_web_files_end_when_sharing_is_stopped() {
    let _sessions = SESSIONS.write().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    files.half(&h).await;
    crate::server::qrd_close_stopped_locally();
    let stopped = Some(crate::common::QRD_CLOSE_STOPPED_LOCALLY.to_owned());
    // Either because of that, or because the session has ended.
    assert!(files.ended(1000).await.is_some());
    assert_eq!(screen.ended(1000).await, stopped);
    h.nothing_left().await;
}

/// The process is replaced: both connections of the page hear of it, and nothing is left of the file.
#[tokio::test]
async fn qrd_web_files_and_screen_hear_of_a_restart() {
    let _sessions = SESSIONS.write().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    files.half(&h).await;
    let _over = crate::server::QrdRestartOver;
    let limit = Duration::from_millis(300);
    crate::server::qrd_end_sessions_for_restart(limit).await;
    let restarting = Some(crate::common::QRD_CLOSE_HOST_RESTARTING.to_owned());
    assert_eq!(screen.ended(1000).await, restarting);
    // Either because of that, or because the session has ended.
    assert!(files.ended(1000).await.is_some());
    h.nothing_left().await;
}

/// The page goes away in the middle of a file.
#[tokio::test]
async fn qrd_web_files_nothing_is_left_of_a_lost_connection() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    files.half(&h).await;
    drop(files);
    h.nothing_left().await;
    until("the log", || h.dir.log().contains(" end lost ")).await;
    // Cancelled by the page.
    let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    files.half(&h).await;
    files.send(Union::Cancel(1)).await;
    assert_eq!(files.done(1).await, Err(error::CANCELLED.to_owned()));
    h.nothing_left().await;
    // The next connection takes the place of the one before.
    files.half(&h).await;
    let mut next = h.files(&screen.ask().await.unwrap()).await.unwrap();
    files.ended(1000).await;
    h.nothing_left().await;
    next.upload(1, "x", b"x").await.unwrap();
}

/// Doc 71 §6.14 (16): no keyboard from the start.
#[tokio::test]
async fn qrd_web_files_not_for_those_who_may_only_watch() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    h.set(|h| h.keyboard = false);
    let (mut screen, pi) = h.screen().await;
    assert!(!pi.platform_additions.contains("qrd_web_files"));
    assert_eq!(screen.ask().await, Err(error::OFF.to_owned()));
    screen.send(Union::OpenFolder(folder())).await;
    time::sleep(Duration::from_millis(300)).await;
    assert!(!h.told("screen: open Ok(RECEIVED)"));
}

fn folder() -> QrdWebFolder {
    QrdWebFolder {
        which: qrd_web_folder::Which::RECEIVED.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn qrd_web_files_folder_is_opened_only_while_unlocked() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, _) = h.screen().await;
    h.set(|h| h.screen = LockState::Locked);
    screen.send(Union::OpenFolder(folder())).await;
    time::sleep(Duration::from_millis(500)).await;
    assert!(!h.told("screen: open Ok(RECEIVED)"));
    h.set(|h| h.screen = LockState::Unlocked);
    screen.send(Union::OpenFolder(folder())).await;
    until("the folder", || h.told("screen: open Ok(RECEIVED)")).await;
}

/// Doc 71 §6.14 (17).
#[tokio::test]
async fn qrd_web_files_second_factor_only_with_the_token() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, _) = h.screen().await;
    h.set(|h| h.second_factor = true);
    let token = screen.ask().await.unwrap();
    let (mut bad, got) = h.connect(with_token(&[7; 32]), true).await;
    assert_eq!(got, Err(ERR_LOGIN.to_owned()));
    // No way on from there, neither with a code nor as an ordinary login.
    login(&mut bad.0, Default::default()).await;
    assert_eq!(bad.ended(3000).await, None);
    let mut files = h.files(&token).await.unwrap();
    files.upload(1, "x", b"x").await.unwrap();
}

/// Doc 71 §6.14 (12): the counters are those of the device.
#[tokio::test]
async fn qrd_web_files_200_an_hour_over_connections() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (mut screen, mut files) = h.both().await;
    for n in 0..200u32 {
        if n % 90 == 89 {
            files = h.files(&screen.ask().await.unwrap()).await.unwrap();
        }
        let got = files.upload(n, "x", b"x").await;
        got.unwrap_or_else(|e| panic!("{n}: {e}"));
    }
    files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    assert_eq!(files.offer(1, "x", 1).await, Err(error::TOO_MANY.into()));
    assert_eq!(h.folder("").len(), 200);
}

#[tokio::test]
async fn qrd_web_files_from_the_disk_to_a_page() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let content: Vec<u8> = (0..2_500_000u32).map(|n| (n % 251) as u8).collect();
    let (mut screen, mut files) = h.both().await;
    assert_eq!(files.list().await, Ok(vec![]));
    let dir = h.dir.0.join("QRDesk-Web/To browser");
    std::fs::write(dir.join("a.pdf"), &content).unwrap();
    let list = files.list().await.unwrap();
    assert_eq!((&list[0].name[..], list[0].size), ("a.pdf", 2_500_000));
    let changed = Err(error::CHANGED.to_owned());
    assert_eq!(files.get(1, list[0].key ^ 1).await, changed);
    for id in [1, 2] {
        let size = files.get(id, list[0].key).await.unwrap();
        let mut got = vec![];
        while (got.len() as u64) < size {
            let at = got.len() as u64;
            let credit = size.min(at + 300_000);
            files.credit(id, at, credit).await;
            while (got.len() as u64) < credit {
                match files.file().await {
                    Union::Data(d) => {
                        assert_eq!((d.id, d.offset), (id, got.len() as u64));
                        got.extend_from_slice(&d.data);
                    }
                    m => panic!("{m:?}"),
                }
            }
        }
        files.credit(id, size, size).await;
        assert_eq!(files.done(id).await.as_deref(), Ok(""));
        assert!(got == content);
    }
    assert_eq!(h.dir.log().matches(" to-browser \"a.pdf\" ").count(), 4);

    // The lock ends it, and there is no list then either.
    files.get(3, list[0].key).await.unwrap();
    h.set(|h| h.screen = LockState::Locked);
    assert_eq!(files.done(3).await, Err(error::LOCKED.to_owned()));
    assert_eq!(files.list().await, Err(error::LOCKED.to_owned()));
    h.unlock().await;

    // So does losing the rights.
    files.get(4, list[0].key).await.unwrap();
    h.permission("keyboard", false);
    let why = files.ended(1000).await;
    assert_eq!(why.as_deref(), Some(error::VIEW_ONLY));
    screen.allowed(false).await;
    h.permission("keyboard", true);
    screen.allowed(true).await;
    // A list belongs to its connection.
    let mut files = h.files(&screen.ask().await.unwrap()).await.unwrap();
    assert_eq!(files.get(1, list[0].key).await, changed);
}

/// A page that asks for more and more and reads nothing cannot keep its connection.
#[tokio::test]
async fn qrd_web_files_a_page_that_does_not_read() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (_screen, mut files) = h.both().await;
    files.list().await.unwrap();
    let big = h.dir.0.join("QRDesk-Web/To browser/big");
    let f = std::fs::File::create(big).unwrap();
    f.set_len(100 << 20).unwrap();
    let list = files.list().await.unwrap();
    files.get(1, list[0].key).await.unwrap();
    // It claims to have got what was sent, as far as it can know.
    for n in 0..100u64 {
        files.credit(1, n * 1000, n * 1000 + (1 << 20)).await;
    }
    time::sleep(Duration::from_millis(500)).await;
    let closed = |h: &Host| h.told("files: closed");
    assert!(!closed(&h));
    h.permission("web_files", false);
    until("the end", || closed(&h)).await;
}

fn switch(name: &str, enabled: bool) -> ipc::Data {
    let name = name.to_owned();
    ipc::Data::SwitchPermission { name, enabled }
}

/// The session with the screen hangs in sending, as its page does not read. Whatever is clicked in the
/// connection window ends the file connection all the same.
#[tokio::test]
async fn qrd_web_files_end_although_the_screen_session_is_stuck() {
    let _sessions = SESSIONS.read().await;
    for data in [
        switch("web_files", false),
        switch("keyboard", false),
        ipc::Data::Close,
    ] {
        let h = Host::new();
        let (_screen, mut files) = h.both().await;
        files.half(&h).await;
        // The session answers this one at once, if it can.
        h.window("screen", switch("no such thing", true));
        until("an answer", || h.told("screen: no such thing=false")).await;
        h.set(|h| {
            h.told.clear();
            let mut misc = Misc::new();
            misc.set_chat_message(ChatMessage {
                text: "x".repeat(1 << 20),
                ..Default::default()
            });
            let mut big = Message::new();
            big.set_misc(misc);
            let big = Arc::new(big);
            for _ in 0..64 {
                h.inner.as_mut().unwrap().send(big.clone());
            }
        });
        time::sleep(Duration::from_millis(500)).await;
        h.window("screen", switch("no such thing", true));
        time::sleep(Duration::from_millis(300)).await;
        assert!(!h.told("screen: no such thing=false"), "it is not stuck");

        h.window("screen", data);
        files.ended(1000).await;
        h.nothing_left().await;
        assert!(!h.told("screen: no such thing=false"), "it was stuck");
    }
}

/// Whether a file is there and what is written down about it agree, however late the page cancels or goes.
#[tokio::test]
async fn qrd_web_files_the_log_says_what_became_of_a_file() {
    let _sessions = SESSIONS.read().await;
    for (n, wait) in [0u64, 1, 2, 3, 5, 8, 12, 20].into_iter().enumerate() {
        for cancel in [true, false] {
            let h = Host::new();
            let (_screen, mut files) = h.both().await;
            assert_eq!(files.offer(1, "x", 60_000).await, Ok(60_000));
            files.data(1, 0, &[7; 60_000]).await;
            time::sleep(Duration::from_millis(wait)).await;
            if cancel {
                files.send(Union::Cancel(1)).await;
                let there = files.done(1).await.is_ok();
                assert_eq!(h.folder("").len(), there as usize, "{n}");
                let word = if there { " end ok " } else { " end cancelled " };
                assert!(h.dir.log().contains(word), "{there} {}", h.dir.log());
            } else {
                drop(files);
                until("a last line", || h.dir.log().contains(" end ")).await;
                let log = h.dir.log();
                let known = log.contains(" end ok ") || log.contains(" end unsure ");
                assert!(known, "{log}");
            }
            until("no rest", || h.folder(".partial").is_empty()).await;
        }
    }
    // Taken from here: once all of it is with the page, that is what counts.
    let h = Host::new();
    let (_screen, mut files) = h.both().await;
    files.list().await.unwrap();
    std::fs::write(h.dir.0.join("QRDesk-Web/To browser/a"), [7; 50_000]).unwrap();
    let list = files.list().await.unwrap();
    files.get(1, list[0].key).await.unwrap();
    files.credit(1, 0, 50_000).await;
    assert!(matches!(files.file().await, Union::Data(d) if d.data.len() == 50_000));
    files.send(Union::Cancel(1)).await;
    drop(files);
    until("the end", || h.told("files: closed")).await;
    let log = h.dir.log();
    assert!(log.contains(" end ok moved=50000 "), "{log}");
    assert_eq!(log.matches(" end ").count(), 1, "{log}");
}

/// As in this version, see [`crate::qrd_web_files::FETCHING`].
#[tokio::test]
async fn qrd_web_files_nothing_is_fetched_while_that_is_off() {
    let _sessions = SESSIONS.read().await;
    assert!(!crate::qrd_web_files::FETCHING);
    let h = Host::new();
    h.set(|h| h.fetching = false);
    let (_screen, mut files) = h.both().await;
    let off = error::OFF.to_owned();
    assert_eq!(files.list().await, Err(off.clone()));
    assert_eq!(files.get(1, 1).await, Err(off));
    files.upload(2, "x", b"x").await.unwrap();
    assert!(!h.dir.0.join("QRDesk-Web/To browser").exists());
}

/// Refusals too are not to be had without end: neither the answers nor the lines in the log.
#[tokio::test]
async fn qrd_web_files_requests_without_end() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    h.set(|h| {
        h.switched_on = false;
        h.keyboard = false;
    });
    let (mut screen, _) = h.screen().await;
    let mut lock = Misc::new();
    lock.set_qrd_web_lock(QrdWebLock::new());
    let mut m = Message::new();
    m.set_misc(lock);
    for _ in 0..500 {
        screen.send(Union::Ask(true)).await;
        screen.0.send(&m).await.unwrap();
    }
    let (mut grants, mut locks) = (0, 0);
    let count = async {
        while let Some(m) = screen.read(5000).await {
            if let message::Union::Misc(m) = m {
                match m.union {
                    Some(misc::Union::QrdWebFile(_)) => grants += 1,
                    Some(misc::Union::QrdWebLock(_)) => locks += 1,
                    _ => {}
                }
            }
        }
    };
    hbb_common::timeout(1000, count).await.ok();
    assert!(
        (1..=4).contains(&grants) && (1..=4).contains(&locks),
        "{grants} {locks}"
    );
}

/// The page measures how far its blocks have got.
#[tokio::test]
async fn qrd_web_files_echo() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (_screen, mut files) = h.both().await;
    let mut m = Message::new();
    m.set_test_delay(TestDelay {
        time: 77,
        from_client: true,
        ..Default::default()
    });
    files.0.send(&m).await.unwrap();
    loop {
        match files.read(2000).await {
            Some(message::Union::TestDelay(t)) if t.from_client => {
                assert_eq!(t.time, 77);
                break;
            }
            Some(_) => {}
            None => panic!("ended"),
        }
    }
}

/// Doc 71 §6.14 (18).
#[tokio::test]
async fn qrd_web_files_connection_is_no_remote_session() {
    let _sessions = SESSIONS.read().await;
    let h = Host::new();
    let (_screen, _files) = h.both().await;
    let id = format!("{}{}", crate::qrd_web_host::ID_PREFIX, h.session);
    let types: Vec<_> = AUTHED_CONNS
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.session_key.peer_id == id || c.conn_type == AuthConnType::WebFiles)
        .map(|c| c.conn_type)
        .collect();
    assert!(types.contains(&AuthConnType::WebFiles));
    assert!(!AuthConnType::WebFiles.controls_screen());
}

impl Page {
    async fn watch_only(&mut self, on: bool) {
        let mut misc = Misc::new();
        misc.set_option(OptionMessage {
            disable_keyboard: if on { BoolOption::Yes } else { BoolOption::No }.into(),
            ..Default::default()
        });
        let mut m = Message::new();
        m.set_misc(misc);
        self.0.send(&m).await.unwrap();
    }
}
