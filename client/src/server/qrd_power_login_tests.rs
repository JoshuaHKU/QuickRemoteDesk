//! Doc 72 §7.10: a real `Connection` on a local stream, and what it must refuse. Nothing here can
//! restart the computer: a test build has no such call (`qrd_power::exec`).
//!
//! 文档 72 §7.10：用本地流连接真实的 `Connection`，逐条检查必须拒绝的情形。这里不可能重启电脑：测试编译里没有
//! 那个调用（`qrd_power::exec`）。

use super::*;
use crate::{
    hbbs_http::qrd_auth::same_login_sig,
    qrd_power::{
        exec::DONE,
        facts::{IN_TEST, TAKES},
        switch,
        switch::tests::Store,
        testing::streams,
    },
    qrd_web_host::{self, tests::SESSIONS},
    server::ConnectionMeta,
};
use hbb_common::{
    qrd_web_ticket, sodiumoxide::crypto::sign, tokio::sync::RwLockWriteGuard, Stream,
};
use serde_json::Value;
use std::cell::Cell;

pub static ALARMED: Mutex<Vec<Value>> = Mutex::new(Vec::new());
/// What the access records would have got, by connection.
static AUDITED: Mutex<Vec<(i32, String)>> = Mutex::new(Vec::new());

pub fn audited(conn: i32, v: &Value) {
    let what = v["action"].as_str().unwrap_or("auth").to_owned();
    AUDITED.lock().unwrap().push((conn, what));
}

thread_local! {
    pub static VALID_FOR: Cell<Duration> = const { Cell::new(Duration::from_secs(180)) };
    pub static SETTINGS: Cell<fn(&mut gate::Settings)> = const { Cell::new(|_| {}) };
}

/// A device of the account, its switch and its computer, as this test wants them.
struct Setup {
    _one: RwLockWriteGuard<'static, ()>,
    store: Store,
    id: String,
    sk: Vec<u8>,
    pk: Vec<u8>,
}

impl Setup {
    async fn new(on: bool) -> Self {
        // There is one countdown per computer. The sessions of other tests would count as well,
        // and one of those tests ends every connection.
        let one = SESSIONS.write().await;
        jobs::JOBS.clear();
        *ALARMS.lock().unwrap() = Default::default();
        ALARMED.lock().unwrap().clear();
        // Off by default, and other tests turn it on for good.
        qrd_web_host::tests::SWITCHED_ON.store(true, std::sync::atomic::Ordering::SeqCst);
        jobs::tests::UPDATING.with(|u| u.set(false));
        VALID_FOR.with(|v| v.set(power::VALID_FOR));
        SETTINGS.with(|s| s.set(|_| {}));
        TAKES.with(|t| t.set(Duration::ZERO));
        IN_TEST.with(|f| {
            *f.borrow_mut() = Facts {
                logged_in: Some(true),
                idle_secs: Some(3600),
                disk_encrypted: Some(true),
                safe_restart: true,
                can_wake: None,
            }
        });
        let (pk, sk) = sign::gen_keypair();
        Self {
            _one: one,
            store: Store::new(on),
            id: "100200300".to_owned(),
            sk: sk[..].to_vec(),
            pk: pk[..].to_vec(),
        }
    }

    fn meta(&self) -> ConnectionMeta {
        ConnectionMeta {
            same_account: true,
            qrd_requester: Some((self.id.clone(), self.pk.clone())),
            ..Default::default()
        }
    }

    async fn dial(&self) -> Peer {
        self.dial_as(self.meta(), 2).await
    }

    async fn dial_as(&self, meta: ConnectionMeta, encryption: u32) -> Peer {
        static ID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
        let conn = i32::MAX - 1000 - ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.dial_with(conn, meta, encryption).await
    }

    async fn dial_with(&self, conn: i32, meta: ConnectionMeta, encryption: u32) -> Peer {
        let (host, stream) = streams(encryption).await;
        let addr = "192.0.2.7:1000".parse().unwrap();
        let host = tokio::spawn(async move {
            Connection::start(addr, host, conn, Default::default(), meta).await;
        });
        let mut peer = Peer {
            conn,
            host,
            stream,
            challenge: String::new(),
            id: self.id.clone(),
            sk: self.sk.clone(),
        };
        while peer.challenge.is_empty() {
            let msg = peer.read().await.expect("the host's challenge");
            if msg.has_hash() {
                assert_eq!(msg.hash().qrd_caps & power::CAP_POWER, power::CAP_POWER);
                peer.challenge = msg.hash().challenge.clone();
            }
        }
        peer
    }

    fn events(&self) -> Vec<String> {
        let alarmed = ALARMED.lock().unwrap();
        let text = |v: &Value| v["event"].as_str().unwrap_or_default().to_owned();
        alarmed.iter().map(text).collect()
    }

    fn last_detail(&self) -> String {
        let alarmed = ALARMED.lock().unwrap();
        let last = alarmed.last().expect("no alarm");
        last["error"].as_str().unwrap_or_default().to_owned()
    }
}

struct Peer {
    conn: i32,
    /// The connection as the host has it.
    host: tokio::task::JoinHandle<()>,
    stream: Stream,
    challenge: String,
    id: String,
    sk: Vec<u8>,
}

fn order(action: Action) -> QrdPower {
    let ask = matches!(action, Action::Query | Action::Cancel);
    QrdPower {
        action: action.into(),
        request_id: uuid::Uuid::new_v4().as_bytes().to_vec().into(),
        time: 1,
        expect_boot_id: if ask {
            String::new()
        } else {
            power::boot_id_here()
        },
        ..Default::default()
    }
}

fn was_carried_out(p: &QrdPower) -> bool {
    let done = DONE.lock().unwrap();
    done.iter().any(|(id, _)| id[..] == p.request_id[..])
}

impl Peer {
    /// None: the host ended it.
    async fn read(&mut self) -> Option<Message> {
        let next = time::timeout(Duration::from_secs(10), self.stream.next());
        let bytes = next.await.expect("the host says nothing")?.ok()?;
        let msg = Message::parse_from_bytes(&bytes).unwrap();
        // Whatever is asked for here, a session never comes of it.
        if let Some(message::Union::LoginResponse(r)) = &msg.union {
            assert!(!r.has_peer_info(), "a session was opened");
        }
        assert!(!msg.has_video_frame() && !msg.has_audio_frame());
        Some(msg)
    }

    /// The next answer, which must be signed; None: refused as a login, or ended.
    async fn answer(&mut self) -> Option<QrdPowerResult> {
        loop {
            let msg = self.read().await?;
            if msg.has_login_response() {
                return None;
            }
            if let Some(misc::Union::QrdPowerResult(r)) = msg.misc().union.clone() {
                let text = power::result_text(&Config::get_id(), &self.challenge, &r);
                assert!(power::text_ok(&Config::get_key_pair().1, &r.sig, text));
                return Some(r);
            }
        }
    }

    fn login(&self, mut p: QrdPower) -> LoginRequest {
        let me = Config::get_id();
        let text = power::request_text(&self.id, &me, &self.challenge, &p);
        p.sig = power::sign_text(&self.sk, &text.unwrap()).unwrap().into();
        let mut lr = LoginRequest {
            username: me.clone(),
            my_id: self.id.clone(),
            my_name: "Example".to_owned(),
            version: crate::common::PROTOCOL_VERSION.to_string(),
            qrd_same_sig: same_login_sig(&self.sk, &self.id, &me, &self.challenge)
                .unwrap()
                .into(),
            ..Default::default()
        };
        lr.set_qrd_power(p);
        lr
    }

    async fn send(&mut self, lr: LoginRequest) {
        let mut msg = Message::new();
        msg.set_login_request(lr);
        self.stream.send(&msg).await.unwrap();
    }

    async fn ask(&mut self, p: &QrdPower) -> Option<QrdPowerResult> {
        let lr = self.login(p.clone());
        self.send(lr).await;
        self.answer().await
    }

    /// Ends the connection; what was recorded of it.
    async fn records(self) -> Vec<String> {
        let Self {
            conn, host, stream, ..
        } = self;
        drop(stream);
        // It writes nothing after that.
        let over = time::timeout(Duration::from_secs(60), host).await;
        over.expect("the host does not end it").unwrap();
        let all = AUDITED.lock().unwrap();
        let own = all.iter().filter(|(c, _)| *c == conn);
        own.map(|(_, what)| what.clone()).collect()
    }

    async fn ended(&mut self) -> bool {
        while let Some(msg) = self.read().await {
            assert!(!msg.misc().has_qrd_power_result());
        }
        true
    }
}

/// The error of an answer that says no.
fn refused(r: Option<QrdPowerResult>) -> String {
    let r = r.expect("an answer");
    assert_eq!(r.status.enum_value(), Ok(Status::Refused), "{r:?}");
    r.error
}

fn status(r: Option<QrdPowerResult>) -> Status {
    r.expect("an answer").status.enum_value().unwrap()
}

#[tokio::test]
async fn qrd_power_asks_restarts_and_tells() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let info = c.ask(&order(Action::Query)).await.unwrap();
    assert_eq!(info.status.enum_value(), Ok(Status::Info));
    assert_eq!(info.boot_id, power::boot_id_here());
    assert_eq!(info.disk_encrypted.enum_value(), Ok(BoolOption::Yes));
    assert_eq!(info.can_wake.enum_value(), Ok(BoolOption::NotSet));
    assert!(info.safe_restart);
    let p = order(Action::Restart);
    let r = c.ask(&p).await.unwrap();
    assert_eq!(r.status.enum_value(), Ok(Status::Accepted));
    assert_eq!(r.countdown_secs, WAIT_SOMEBODY);
    assert!(!was_carried_out(&p));
    let r = c.answer().await.unwrap();
    assert_eq!(
        (status(Some(r.clone())), r.countdown_secs),
        (Status::Accepted, 0)
    );
    time::sleep(Duration::from_millis(100)).await;
    assert!(was_carried_out(&p));
    assert_eq!(s.events(), ["accepted"]);
    // It counts as authorized at no time.
    assert_eq!(qrd_open_sessions(), 0);
}

/// The connection breaks: the countdown goes on. Nobody at the computer: a short one.
#[tokio::test]
async fn qrd_power_goes_on_without_the_connection() {
    let s = Setup::new(true).await;
    IN_TEST.with(|f| f.borrow_mut().logged_in = Some(false));
    let mut c = s.dial().await;
    let p = order(Action::Shutdown);
    let r = c.ask(&p).await.unwrap();
    assert_eq!(r.countdown_secs, WAIT_NOBODY);
    drop(c);
    time::sleep(SECOND * WAIT_NOBODY + Duration::from_millis(300)).await;
    assert!(was_carried_out(&p));
}

#[tokio::test]
async fn qrd_power_failure_is_told() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    p.auth_restart = Some(QrdAuthRestart {
        username: "user".to_owned(),
        password: "wrong".to_owned(),
        ..Default::default()
    })
    .into();
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    loop {
        let r = c.answer().await.unwrap();
        if r.status.enum_value() != Ok(Status::Accepted) {
            assert_eq!(r.status.enum_value(), Ok(Status::Failed));
            assert_eq!(r.error, error::SYSTEM);
            break;
        }
    }
    time::sleep(Duration::from_millis(50)).await;
    assert_eq!(s.events(), ["accepted", "failed"]);
    // Login data has no place in a shutdown.
    p.action = Action::Shutdown.into();
    p.request_id = order(Action::Query).request_id;
    assert_eq!(refused(c.ask(&p).await), error::UNSUPPORTED);
}

#[tokio::test]
async fn qrd_power_switch_off_refuses_everything() {
    let s = Setup::new(false).await;
    let mut c = s.dial().await;
    for a in [Action::Query, Action::Restart, Action::Shutdown] {
        let p = order(a);
        assert_eq!(refused(c.ask(&p).await), error::OFF);
        assert!(!was_carried_out(&p));
    }
    // It is read anew each time.
    switch::write(true).unwrap();
    assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    switch::write(false).unwrap();
    assert_eq!(refused(c.ask(&order(Action::Restart)).await), error::OFF);
}

/// §7.10: not of the account, by a password, with a wrong signature, target or connection, or
/// without the new encryption. All get the same answer, whatever the switch says.
#[tokio::test]
async fn qrd_power_only_a_proven_device_of_the_account() {
    for on in [true, false] {
        let s = Setup::new(on).await;
        let none = ConnectionMeta::default();
        let unnamed = ConnectionMeta {
            same_account: true,
            ..Default::default()
        };
        let not = ConnectionMeta {
            same_account: false,
            ..s.meta()
        };
        let lan = ConnectionMeta {
            qrd_lan_bind: Some([1; 32]),
            ..s.meta()
        };
        let resumed = ConnectionMeta {
            qrd_broker_resume: true,
            ..s.meta()
        };
        let mut cases = vec![(s.meta(), 1), (s.meta(), 0)];
        cases.extend([none, unnamed, not, lan, resumed].map(|m| (m, 2)));
        for (i, (meta, encryption)) in cases.into_iter().enumerate() {
            let mut c = s.dial_as(meta, encryption).await;
            let p = order(Action::Restart);
            assert_eq!(refused(c.ask(&p).await), error::NOT_SAME_ACCOUNT, "{i}");
            assert!(c.ended().await);
            assert!(!was_carried_out(&p));
        }

        let changes: [fn(&mut Peer, &mut LoginRequest); 6] = [
            // With a password instead of the proof.
            |_, lr| {
                lr.qrd_same_sig.clear();
                lr.password = b"password".to_vec().into();
            },
            |_, lr| lr.mut_qrd_power().sig = vec![0; 64].into(),
            // Changed after it was signed.
            |_, lr| lr.mut_qrd_power().force = true,
            |_, lr| lr.mut_qrd_power().action = Action::Shutdown.into(),
            |c, lr| {
                // For another device.
                let p = lr.qrd_power().clone();
                let text = power::request_text(&c.id, "999888777", &c.challenge, &p).unwrap();
                lr.mut_qrd_power().sig = power::sign_text(&c.sk, &text).unwrap().into();
            },
            |c, lr| {
                // On another connection.
                let p = lr.qrd_power().clone();
                let text = power::request_text(&c.id, &Config::get_id(), "abcdef", &p).unwrap();
                lr.mut_qrd_power().sig = power::sign_text(&c.sk, &text).unwrap().into();
            },
        ];
        for (i, change) in changes.into_iter().enumerate() {
            let mut c = s.dial().await;
            let mut lr = c.login(order(Action::Restart));
            change(&mut c, &mut lr);
            c.send(lr).await;
            assert_eq!(refused(c.answer().await), error::NOT_SAME_ACCOUNT, "{i}");
            assert!(c.ended().await);
        }
        // The server hears of some of them, not of a flood.
        assert_eq!(s.events(), vec!["refused"; MAX_ALARMS]);
    }
}

/// §7.10: neither the LAN port, a session handed over by the broker, nor a browser can ask, with
/// everything else in order.
#[tokio::test]
async fn qrd_power_no_other_way_in() {
    let s = Setup::new(true).await;
    let changes: [fn(&mut ConnectionMeta); 2] = [
        |m| m.qrd_lan_bind = Some([7; 32]),
        |m| m.qrd_broker_resume = true,
    ];
    for change in changes {
        let mut meta = s.meta();
        change(&mut meta);
        let mut c = s.dial_as(meta, 2).await;
        let p = order(Action::Restart);
        assert_eq!(refused(c.ask(&p).await), error::NOT_SAME_ACCOUNT);
        assert!(!was_carried_out(&p));
    }
    let mut meta = s.meta();
    meta.qrd_web = Some(crate::qrd_web_host::WebOrigin::new(
        qrd_web_ticket::WebTicket {
            target: Config::get_id(),
            session: "s".to_owned(),
            account: "a".to_owned(),
            page_pk: [1; 32],
            nonce: [2; qrd_web_ticket::NONCE_LEN],
            ip: "192.0.2.7".parse().unwrap(),
            exp: i64::MAX,
        },
    ));
    let mut c = s.dial_as(meta, 2).await;
    let p = order(Action::Restart);
    assert!(c.ask(&p).await.is_none());
    assert!(!was_carried_out(&p));
}

/// Set in memory only. The id is nobody else's, since other tests read the same list.
#[tokio::test]
async fn qrd_power_a_blacklisted_device() {
    use crate::hbbs_http::qrd_api::OPT_BLACKLIST_IDS;
    use hbb_common::config::OVERWRITE_SETTINGS;
    let mut s = Setup::new(true).await;
    s.id = "100200399".to_owned();
    let list = |v: Option<&str>| {
        let mut o = OVERWRITE_SETTINGS.write().unwrap();
        match v {
            Some(v) => o.insert(OPT_BLACKLIST_IDS.to_owned(), v.to_owned()),
            None => o.remove(OPT_BLACKLIST_IDS),
        };
    };
    list(Some(&s.id));
    let mut c = s.dial().await;
    let p = order(Action::Restart);
    let r = c.ask(&p).await;
    list(None);
    assert!(r.is_none());
    assert!(!was_carried_out(&p));
}

#[tokio::test]
async fn qrd_power_the_servers_word_gets_old() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    VALID_FOR.with(|v| v.set(Duration::ZERO));
    let p = order(Action::Restart);
    assert_eq!(refused(c.ask(&p).await), error::NOT_SAME_ACCOUNT);
    assert!(c.ended().await);
    assert!(!was_carried_out(&p));
}

#[tokio::test]
async fn qrd_power_devices_that_ask_a_person_or_a_code() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let cases: [(fn(&mut gate::Settings), &str); 3] = [
        (|s| s.two_factor = true, error::TWO_FACTOR),
        (|s| s.click_only = true, error::CLICK_ONLY),
        (|s| s.supported = false, error::UNSUPPORTED),
    ];
    for (change, why) in cases {
        SETTINGS.with(|s| s.set(change));
        assert_eq!(refused(c.ask(&order(Action::Query)).await), why);
        assert_eq!(refused(c.ask(&order(Action::Restart)).await), why);
    }
}

#[tokio::test]
async fn qrd_power_the_same_request_is_one_restart() {
    let s = Setup::new(true).await;
    let (mut c, mut other) = (s.dial().await, s.dial().await);
    let p = order(Action::Restart);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    // On another connection too, as after a break.
    assert_eq!(status(other.ask(&p).await), Status::Accepted);
    // Another one has to wait.
    let second = order(Action::Restart);
    assert_eq!(refused(other.ask(&second).await), error::IN_PROGRESS);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(300)).await;
    let done = DONE.lock().unwrap();
    let times = |p: &QrdPower| done.iter().filter(|d| d.0[..] == p.request_id[..]).count();
    assert_eq!((times(&p), times(&second)), (1, 0));
}

#[tokio::test]
async fn qrd_power_an_order_from_before_the_last_boot() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    p.expect_boot_id = "earlier".to_owned();
    p.force = true;
    assert_eq!(refused(c.ask(&p).await), error::STALE_BOOT);
}

#[tokio::test]
async fn qrd_power_somebody_at_the_computer() {
    let s = Setup::new(true).await;
    IN_TEST.with(|f| f.borrow_mut().idle_secs = Some(20));
    let mut c = s.dial().await;
    let r = c.ask(&order(Action::Shutdown)).await.unwrap();
    assert_eq!(r.local_idle_secs, 20);
    assert_eq!(refused(Some(r)), error::BUSY_USER);
    let mut p = order(Action::Shutdown);
    p.force = true;
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    // Stopped at the computer: the controller is told.
    assert_eq!(jobs::JOBS.cancel(&p.request_id, None), jobs::Stopped::Yes);
    assert_eq!(status(c.answer().await), Status::Cancelled);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p));
    assert_eq!(s.events(), ["refused", "accepted", "cancelled"]);
}

#[tokio::test]
async fn qrd_power_only_the_device_that_asked_cancels() {
    let mut s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    p.action = Action::Cancel.into();
    // Another device of the same account.
    let mine = std::mem::replace(&mut s.id, "400500600".to_owned());
    let mut other = s.dial().await;
    assert_eq!(refused(other.ask(&p).await), error::IN_PROGRESS);
    s.id = mine;
    // The switch does not matter: it only makes less happen.
    switch::write(false).unwrap();
    let mut again = s.dial().await;
    assert_eq!(status(again.ask(&p).await), Status::Cancelled);
    assert_eq!(status(c.answer().await), Status::Cancelled);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p));
    // S3: asked again, the answer is the same.
    assert_eq!(status(again.ask(&p).await), Status::Cancelled);
}

/// S1: the countdown may outlast what the server's word is good for.
#[tokio::test]
async fn qrd_power_cancel_on_an_old_connection() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    VALID_FOR.with(|v| v.set(Duration::ZERO));
    p.action = Action::Cancel.into();
    // Not for a device that cannot sign for itself.
    let mut forged = s.dial().await;
    forged.sk = sign::gen_keypair().1[..].to_vec();
    assert_eq!(refused(forged.ask(&p).await), error::NOT_SAME_ACCOUNT);
    let alarm = ALARMED.lock().unwrap().last().unwrap().clone();
    assert_eq!(alarm["action"], "cancel");
    assert_eq!(alarm["verified"], false);
    assert_eq!(status(c.ask(&p).await), Status::Cancelled);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p));
    // As often as anything else, and no more.
    for _ in 2..power::MAX_REQUESTS {
        assert_eq!(status(c.ask(&p).await), Status::Cancelled);
    }
    assert!(c.ask(&p).await.is_none());
}

/// The cancel overtakes its order, which came by a slower connection.
#[tokio::test]
async fn qrd_power_cancel_before_the_order() {
    let s = Setup::new(true).await;
    let (mut slow, mut quick) = (s.dial().await, s.dial().await);
    let p = order(Action::Restart);
    let mut cancel = p.clone();
    cancel.action = Action::Cancel.into();
    assert_eq!(status(quick.ask(&cancel).await), Status::Cancelled);
    assert_eq!(status(slow.ask(&p).await), Status::Cancelled);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p));
    // It was restarted since: that must not be called cancelled.
    cancel.expect_boot_id = "earlier".to_owned();
    assert_eq!(refused(quick.ask(&cancel).await), error::STALE_BOOT);
}

#[tokio::test]
async fn qrd_power_cancel_too_late() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    assert_eq!(c.answer().await.unwrap().countdown_secs, 0);
    p.action = Action::Cancel.into();
    assert_eq!(refused(c.ask(&p).await), error::TOO_LATE);
    assert!(was_carried_out(&p));
}

/// An update that begins during the countdown is not interrupted.
#[tokio::test]
async fn qrd_power_an_update_begins_in_the_countdown() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let p = order(Action::Restart);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    jobs::tests::UPDATING.with(|u| u.set(true));
    let r = loop {
        let r = c.answer().await.unwrap();
        if r.status.enum_value() != Ok(Status::Accepted) {
            break r;
        }
    };
    assert_eq!(
        (status(Some(r.clone())), &r.error[..]),
        (Status::Failed, error::UPDATING)
    );
    assert!(!was_carried_out(&p));
}

/// What became of an accepted order that `change` falls into the countdown of. The connection and
/// the notice of the order itself are there each time, and count for nothing.
async fn after(c: &mut Peer, p: &QrdPower, change: impl FnOnce()) -> QrdPowerResult {
    assert_eq!(status(c.ask(p).await), Status::Accepted);
    change();
    loop {
        let r = c.answer().await.unwrap();
        if r.status.enum_value() != Ok(Status::Accepted) || r.countdown_secs == 0 {
            time::sleep(Duration::from_millis(100)).await;
            return r;
        }
    }
}

fn failed(r: QrdPowerResult) -> String {
    assert_eq!(r.status.enum_value(), Ok(Status::Failed), "{r:?}");
    r.error
}

/// A session that is let in while the countdown runs, until it is dropped.
struct Session(i32);

impl Session {
    fn open() -> Self {
        Self::with(-72_005, 1)
    }

    fn with(conn_id: i32, session_id: u64) -> Self {
        AUTHED_CONNS.lock().unwrap().push(AuthedConn {
            conn_id,
            conn_type: AuthConnType::Remote,
            session_key: SessionKey {
                peer_id: "400500600".to_owned(),
                name: String::new(),
                session_id,
            },
            sender: mpsc::unbounded_channel().0,
            printer: false,
            qrd_device: None,
        });
        Self(conn_id)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        AUTHED_CONNS.lock().unwrap().retain(|c| c.conn_id != self.0);
    }
}

/// Somebody comes during the countdown: looked at again before the system gets the order.
#[tokio::test]
async fn qrd_power_somebody_comes_in_the_countdown() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;

    let p = order(Action::Restart);
    let mut session = None;
    let r = after(&mut c, &p, || session = Some(Session::open())).await;
    assert_eq!(failed(r), error::BUSY_SESSION);
    assert!(!was_carried_out(&p));
    drop(session);

    // The place is free again. Input at the computer, and somebody who logs in.
    let p = order(Action::Shutdown);
    let input = || IN_TEST.with(|f| f.borrow_mut().idle_secs = Some(0));
    assert_eq!(failed(after(&mut c, &p, input).await), error::BUSY_USER);
    assert!(!was_carried_out(&p));
    IN_TEST.with(|f| f.borrow_mut().logged_in = Some(false));
    let p = order(Action::Restart);
    let login = || IN_TEST.with(|f| f.borrow_mut().logged_in = Some(true));
    assert_eq!(failed(after(&mut c, &p, login).await), error::BUSY_USER);
    assert!(!was_carried_out(&p));
    let failed = ["accepted", "failed"];
    assert_eq!(s.events(), [failed, failed, failed].concat());

    // `force`: whoever asked knew that.
    let mut p = order(Action::Restart);
    p.force = true;
    let _session = Session::open();
    let r = after(&mut c, &p, || {}).await;
    assert_eq!(status(Some(r)), Status::Accepted);
    assert!(was_carried_out(&p));
}

/// `force` is for what was there when it was asked for. A session that comes later is not part of
/// that, also when another one has gone; one that only came back is.
#[tokio::test]
async fn qrd_power_force_is_not_for_a_new_session() {
    let s = Setup::new(true).await;
    IN_TEST.with(|f| f.borrow_mut().idle_secs = Some(0));
    let mut c = s.dial().await;
    let ask = || {
        let mut p = order(Action::Restart);
        p.force = true;
        p
    };
    let p = ask();
    let mut first = Some(Session::with(-72_005, 1));
    let mut second = None;
    let comes = || second = Some(Session::with(-72_006, 2));
    assert_eq!(failed(after(&mut c, &p, comes).await), error::BUSY_SESSION);
    assert!(!was_carried_out(&p));
    drop(second);

    let p = ask();
    let mut second = None;
    let instead = || {
        first = None;
        second = Some(Session::with(-72_006, 2));
    };
    assert_eq!(
        failed(after(&mut c, &p, instead).await),
        error::BUSY_SESSION
    );
    assert!(!was_carried_out(&p));

    let p = ask();
    let back = || {
        second = None;
        second = Some(Session::with(-72_007, 2));
    };
    let r = after(&mut c, &p, back).await;
    assert_eq!(status(Some(r)), Status::Accepted);
    assert!(was_carried_out(&p));
}

/// The settings are looked at again as well, with `force` or without.
#[tokio::test]
async fn qrd_power_turned_off_in_the_countdown() {
    let s = Setup::new(true).await;
    let changes: [(fn(), &str); 3] = [
        (|| drop(switch::write(false)), error::OFF),
        (
            || SETTINGS.with(|s| s.set(|s| s.two_factor = true)),
            error::TWO_FACTOR,
        ),
        (
            || SETTINGS.with(|s| s.set(|s| s.click_only = true)),
            error::CLICK_ONLY,
        ),
    ];
    for force in [false, true] {
        let mut c = s.dial().await;
        for (change, why) in changes {
            let mut p = order(Action::Restart);
            p.force = force;
            assert_eq!(failed(after(&mut c, &p, change).await), why);
            assert!(!was_carried_out(&p));
            switch::write(true).unwrap();
            SETTINGS.with(|s| s.set(|_| {}));
        }
    }
}

/// "Stop sharing" ends the countdown, and the controller hears that before its connection ends.
#[tokio::test]
async fn qrd_power_stop_sharing_cancels() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    p.force = true;
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    crate::server::qrd_close_stopped_locally();
    assert_eq!(status(c.answer().await), Status::Cancelled);
    assert!(c.ended().await);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p));
    assert_eq!(s.events(), ["accepted", "cancelled"]);
    assert_eq!(s.last_detail(), "sharing was stopped");
}

/// The process that counts down is replaced, and the countdown is gone with it: the controller hears
/// that first, and nothing is carried out.
#[tokio::test]
async fn qrd_power_a_restarted_process_cancels() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    p.force = true;
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    let _over = crate::server::QrdRestartOver;
    let limit = Duration::from_millis(300);
    let told = async {
        let cancelled = status(c.answer().await);
        let mut why = String::new();
        while let Some(msg) = c.read().await {
            if msg.misc().has_close_reason() {
                why = msg.misc().close_reason().to_owned();
            }
        }
        (cancelled, why)
    };
    let (_, (cancelled, why)) =
        tokio::join!(crate::server::qrd_end_sessions_for_restart(limit), told);
    assert_eq!(cancelled, Status::Cancelled);
    assert_eq!(why, crate::common::QRD_CLOSE_HOST_RESTARTING);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p));
    assert_eq!(s.last_detail(), "QRDesk was restarting");
}

/// Doc 89a T19: the same with the session broker, where nothing else is said: the device would only see
/// the connection break.
///
/// 文档 89a T19：经会话代理时也一样。那时不发别的消息，对方原来只会看到连接断开。
#[cfg(target_os = "macos")]
#[tokio::test]
async fn qrd_power_an_agent_that_leaves_cancels() {
    let s = Setup::new(true).await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let _over = crate::server::QrdRestartOver;
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    p.force = true;
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    let limit = Duration::from_secs(5);
    let (_, cancelled) = tokio::join!(
        crate::server::qrd_end_sessions_for_restart(limit),
        c.answer()
    );
    assert_eq!(status(cancelled), Status::Cancelled);
    assert_eq!(jobs::JOBS.untold(), 0);
    // T21: a request that comes now is not begun, and neither is that one again.
    let mut later = order(Action::Restart);
    later.force = true;
    for p in [&later, &p] {
        assert_eq!(status(c.ask(p).await), Status::Cancelled);
        assert_eq!(jobs::JOBS.untold(), 0);
    }
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(200)).await;
    assert!(!was_carried_out(&p) && !was_carried_out(&later));
    assert_eq!(s.last_detail(), "QRDesk was restarting");
}

/// Doc 89a T20: the exit waits for a countdown only, and not for ever.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn qrd_power_an_agent_does_not_wait_for_long() {
    let _s = Setup::new(true).await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let _over = crate::server::QrdRestartOver;
    let leaves = |limit| crate::server::qrd_end_sessions_for_restart(limit);
    let done = time::timeout(Duration::from_secs(20), leaves(Duration::from_secs(3600))).await;
    assert!(done.is_ok(), "waits for nothing");

    jobs::JOBS.clear();
    let wanted = jobs::Order {
        request_id: vec![7; 16],
        restart: true,
        from: "100200300".to_owned(),
        name: String::new(),
        ip: String::new(),
    };
    // Its connection is stuck, so nobody is told.
    let Ok(jobs::Begin::New(stuck)) = jobs::JOBS.begin(wanted, Duration::from_secs(60)) else {
        panic!("not begun");
    };
    leaves(Duration::from_millis(50)).await;
    assert_eq!(jobs::JOBS.untold(), 1);
    drop(stuck);
    assert_eq!(jobs::JOBS.untold(), 0);
}

/// "Stop sharing" while the order is still looked at: there is no countdown yet to cancel, and
/// none begins.
#[tokio::test]
async fn qrd_power_stop_sharing_before_the_countdown() {
    let s = Setup::new(true).await;
    // A number that was given out, for a stop ends those only; the others here are above them.
    let conn = crate::server::qrd_next_conn_id(0);
    let mut c = s.dial_with(conn, s.meta(), 2).await;
    TAKES.with(|t| t.set(Duration::from_millis(200)));
    let p = order(Action::Restart);
    let lr = c.login(p.clone());
    c.send(lr).await;
    time::sleep(Duration::from_millis(100)).await;
    crate::server::qrd_close_stopped_locally();
    assert_eq!(status(c.answer().await), Status::Cancelled);
    assert!(c.ended().await);
    time::sleep(SECOND * WAIT_SOMEBODY + Duration::from_millis(400)).await;
    assert!(!was_carried_out(&p));
    assert!(s.events().is_empty());
}

/// The connection was recorded before the first request came: then its end is too.
#[tokio::test]
async fn qrd_power_asked_after_the_record() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    time::sleep(Duration::from_millis(6500)).await;
    assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    assert_eq!(c.records().await, ["new", "close"]);
}

/// S6: a device of the account that asks is no visitor who was turned away. Everybody else is.
#[tokio::test]
async fn qrd_power_in_the_access_records() {
    let s = Setup::new(true).await;
    let nothing: [&str; 0] = [];
    let mut c = s.dial().await;
    assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    assert_eq!(c.records().await, nothing);
    // An order has the alarm for its record, when it is refused too.
    let mut c = s.dial().await;
    let mut p = order(Action::Restart);
    assert_eq!(status(c.ask(&p).await), Status::Accepted);
    p.action = Action::Cancel.into();
    assert_eq!(status(c.ask(&p).await), Status::Cancelled);
    assert_eq!(c.records().await, nothing);
    switch::write(false).unwrap();
    let mut c = s.dial().await;
    assert_eq!(refused(c.ask(&order(Action::Shutdown)).await), error::OFF);
    assert_eq!(s.events(), ["accepted", "cancelled", "refused"]);
    // Not proven, not asked anything, or an ordinary login.
    let mut c = s.dial().await;
    c.sk = sign::gen_keypair().1[..].to_vec();
    assert_eq!(
        refused(c.ask(&order(Action::Query)).await),
        error::NOT_SAME_ACCOUNT
    );
    assert_eq!(c.records().await, ["new", "close"]);
    assert_eq!(s.dial().await.records().await, ["new", "close"]);
    let mut c = s.dial().await;
    let mut lr = c.login(order(Action::Query));
    lr.union = None;
    lr.qrd_same_sig.clear();
    lr.password = b"wrong".to_vec().into();
    c.send(lr).await;
    assert!(c.answer().await.is_none());
    assert_eq!(c.records().await, ["new", "close"]);
}

#[tokio::test]
async fn qrd_power_six_requests_on_a_connection() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    for _ in 0..power::MAX_REQUESTS {
        assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    }
    let p = order(Action::Restart);
    assert!(c.ask(&p).await.is_none());
    assert!(c.ended().await);
    assert!(!was_carried_out(&p));
}

/// Neither before nor after a power request may the connection ask for a session, and what
/// belongs to one is not listened to.
///
/// 电源请求前后都不能在这条连接上要求会话；属于会话的消息一律不理会。
#[tokio::test]
async fn qrd_power_a_connection_for_nothing_else() {
    let s = Setup::new(true).await;
    let mut c = s.dial().await;
    assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    let with = |set: fn(&mut Message)| {
        let mut msg = Message::new();
        set(&mut msg);
        msg
    };
    for msg in [
        with(|m| m.set_mouse_event(MouseEvent::new())),
        with(|m| m.set_key_event(KeyEvent::new())),
        with(|m| m.set_clipboard(Clipboard::new())),
        with(|m| m.set_file_action(FileAction::new())),
        with(|m| m.set_screenshot_request(ScreenshotRequest::new())),
        with(|m| {
            let mut misc = Misc::new();
            misc.set_refresh_video(true);
            m.set_misc(misc)
        }),
        with(|m| {
            let mut misc = Misc::new();
            misc.set_restart_remote_device(true);
            m.set_misc(misc)
        }),
    ] {
        c.stream.send(&msg).await.unwrap();
    }
    assert_eq!(status(c.ask(&order(Action::Query)).await), Status::Info);
    assert_eq!(qrd_open_sessions(), 0);
    // The proof of the account is good for an ordinary login, but not here any more.
    let mut lr = c.login(order(Action::Query));
    lr.union = None;
    c.send(lr).await;
    assert!(c.answer().await.is_none());
    assert!(c.ended().await);

    let mut c = s.dial().await;
    let mut lr = c.login(order(Action::Query));
    lr.union = None;
    lr.qrd_same_sig.clear();
    lr.password = b"wrong".to_vec().into();
    c.send(lr).await;
    assert!(c.answer().await.is_none());
    let p = order(Action::Restart);
    c.ask(&p).await;
    assert!(!was_carried_out(&p));
}

/// Data written under the same name elsewhere does not change the switch.
#[test]
fn qrd_power_the_configuration_is_not_the_switch() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let s = rt.block_on(Setup::new(false));
    assert!(s.store.0.exists());
    // The name is in nobody's list of settings, so the server's push skips it, and nothing
    // reads it from there: `is_on` knows only its own store.
    let keys = hbb_common::config::keys::KEYS_SETTINGS;
    assert!(!keys.contains(&switch::NAME));
    for (file, source) in [
        ("switch", include_str!("../qrd_power/switch.rs")),
        ("gate", include_str!("../qrd_power/gate.rs")),
    ] {
        assert!(!source.contains("Config::"), "{file}");
    }
    assert!(!switch::is_on());
}
