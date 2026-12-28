//! Against hosts that follow a script: what goes out, and what is made of what comes back.
//!
//! 对方是按脚本应答的假被控端：检查发出了什么，以及怎样看待收到的内容。

use super::*;
use crate::qrd_power::{result_text, sign_text, testing::streams};
use hbb_common::sodiumoxide::crypto::sign;
use std::collections::VecDeque;

const TARGET: &str = "900800700";
const ME: &str = "100200300";

/// What a host does with a request.
#[derive(Clone, Copy, PartialEq)]
enum Do {
    Follow,
    /// Accepts and says nothing any more; the connection breaks.
    AcceptAndBreak,
    BreakOnOrder,
    Fail,
    Busy,
    StopAtTheComputer,
    /// Its `Info` is signed by somebody else.
    BadSignature,
    /// An older version: opens a session.
    OpenSession,
    /// Takes a moment to accept.
    SlowAccept,
    /// Counts down until it is told to stop.
    StopNever,
    /// Answers the question and is gone.
    InfoThenBreak,
    /// Refuses the order, or the cancel, as if the server's word was too old.
    StaleOrder,
    StaleCancel,
    /// Cancels, and says so when nobody waits any more.
    LateCancel,
    /// Has begun when the cancel comes.
    TooLate,
    /// Finds out that it cannot be done a while after the countdown.
    LateFail,
}

#[derive(Clone)]
struct Host {
    what: Do,
    boot: String,
    caps: u32,
    encryption: u32,
    sk: Vec<u8>,
    pk: Vec<u8>,
    /// Every login it was sent.
    got: Arc<Mutex<Vec<LoginRequest>>>,
}

impl Host {
    fn new(what: Do) -> Self {
        let (pk, sk) = sign::gen_keypair();
        Self {
            what,
            boot: "a".to_owned(),
            caps: CAP_POWER,
            encryption: 2,
            sk: sk[..].to_vec(),
            pk: pk[..].to_vec(),
            got: Default::default(),
        }
    }

    fn requests(&self) -> Vec<QrdPower> {
        let got = self.got.lock().unwrap();
        got.iter().map(|lr| lr.qrd_power().clone()).collect()
    }

    fn actions(&self) -> Vec<Action> {
        let all = self.requests();
        all.iter().map(|p| p.action.enum_value().unwrap()).collect()
    }

    async fn connect(&self) -> Result<Link, Why> {
        let (host, stream) = streams(self.encryption).await;
        tokio::spawn(self.clone().serve(host));
        let (_, sk) = sign::gen_keypair();
        let signer = Signer::Key(sk[..].to_vec(), ME.to_owned());
        Link::new(stream, signer, TARGET, self.pk.clone()).await
    }

    async fn say(&self, s: &mut Stream, id: &[u8], status: Status, error: &str, secs: u32) {
        let mut r = QrdPowerResult {
            request_id: id.to_vec().into(),
            status: status.into(),
            error: error.to_owned(),
            countdown_secs: secs,
            boot_id: self.boot.clone(),
            ..Default::default()
        };
        let text = result_text(TARGET, "abcdef", &r).unwrap();
        let other = sign::gen_keypair().1;
        let sk = if self.what == Do::BadSignature {
            &other[..]
        } else {
            &self.sk[..]
        };
        r.sig = sign_text(sk, &text).unwrap().into();
        let mut misc = Misc::new();
        misc.set_qrd_power_result(r);
        let mut msg = Message::new();
        msg.set_misc(misc);
        s.send(&msg).await.ok();
    }

    async fn refuse(&self, s: &mut Stream, id: &[u8], why: &str) {
        self.say(s, id, Status::Refused, why, 0).await;
    }

    async fn serve(self, mut s: Stream) {
        let mut msg = Message::new();
        msg.set_hash(Hash {
            challenge: "abcdef".to_owned(),
            qrd_caps: self.caps,
            ..Default::default()
        });
        s.send(&msg).await.ok();
        while let Some(Ok(b)) = s.next().await {
            let msg = Message::parse_from_bytes(&b).unwrap();
            let Some(message::Union::LoginRequest(lr)) = msg.union else {
                continue;
            };
            let p = lr.qrd_power().clone();
            self.got.lock().unwrap().push(lr);
            let id = p.request_id.clone();
            match p.action.enum_value().unwrap() {
                Action::Query if self.what == Do::OpenSession => {
                    let mut res = LoginResponse::new();
                    res.set_peer_info(PeerInfo::new());
                    let mut msg = Message::new();
                    msg.set_login_response(res);
                    s.send(&msg).await.ok();
                }
                Action::Query => {
                    self.say(&mut s, &id, Status::Info, "", 0).await;
                    if self.what == Do::InfoThenBreak {
                        return;
                    }
                }
                Action::Cancel if self.what == Do::StaleCancel => {
                    return self.refuse(&mut s, &id, "not_same_account").await;
                }
                Action::Cancel if self.what == Do::TooLate => {
                    self.refuse(&mut s, &id, "too_late").await;
                }
                Action::Cancel if self.what == Do::LateCancel => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    self.say(&mut s, &id, Status::Cancelled, "", 0).await;
                }
                Action::Cancel => self.say(&mut s, &id, Status::Cancelled, "", 0).await,
                _ => match self.what {
                    Do::BreakOnOrder => return,
                    Do::StaleOrder => {
                        return self.refuse(&mut s, &id, "not_same_account").await;
                    }
                    Do::StopNever | Do::StaleCancel | Do::LateCancel | Do::TooLate => {
                        self.say(&mut s, &id, Status::Accepted, "", 2).await;
                    }
                    Do::SlowAccept => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        self.say(&mut s, &id, Status::Accepted, "", 1).await;
                    }
                    Do::LateFail => {
                        self.say(&mut s, &id, Status::Accepted, "", 0).await;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        self.say(&mut s, &id, Status::Failed, "system", 0).await;
                    }
                    Do::Busy if !p.force => {
                        let why = crate::qrd_power::error::BUSY_USER;
                        self.refuse(&mut s, &id, why).await;
                    }
                    Do::AcceptAndBreak => {
                        return self.say(&mut s, &id, Status::Accepted, "", 2).await;
                    }
                    Do::Fail => {
                        self.say(&mut s, &id, Status::Accepted, "", 1).await;
                        self.say(&mut s, &id, Status::Failed, "system", 0).await;
                    }
                    Do::StopAtTheComputer => {
                        self.say(&mut s, &id, Status::Accepted, "", 1).await;
                        self.say(&mut s, &id, Status::Cancelled, "", 0).await;
                    }
                    _ => self.say(&mut s, &id, Status::Accepted, "", 0).await,
                },
            }
        }
    }
}

/// One host after the other, the last one for ever; none: it cannot be reached.
pub struct Fake {
    hosts: VecDeque<Option<Host>>,
    looks: VecDeque<Look>,
    pub times: Times,
    /// For each new connection but the first.
    slow: Duration,
    dials: usize,
    /// Told of every look: the order is out, and what became of it is shown.
    looked: Arc<hbb_common::tokio::sync::Notify>,
}

impl Fake {
    pub async fn connect(&mut self, target: &str) -> Result<Link, Why> {
        assert_eq!(target, TARGET);
        self.dials += 1;
        if self.dials > 1 {
            tokio::time::sleep(self.slow).await;
        }
        let host = if self.hosts.len() > 1 {
            self.hosts.pop_front().unwrap()
        } else {
            self.hosts[0].clone()
        };
        match host {
            Some(h) => h.connect().await,
            None => Err(Why::here(error::NOT_CONNECTED)),
        }
    }

    pub fn look(&mut self) -> Look {
        self.looked.notify_one();
        self.looks.pop_front().unwrap_or(Look::Failed)
    }
}

const ON: Look = Look::Seen {
    this_computer: true,
    device: true,
};
const OFF: Look = Look::Seen {
    this_computer: true,
    device: false,
};

const SOON: Times = Times {
    every: Duration::from_millis(5),
    fresh: Duration::from_secs(150),
    countdown: Duration::from_millis(1000),
    on_its_way: Duration::ZERO,
    slack: Duration::from_millis(300),
    old_link: Duration::from_millis(600),
    new_link: Duration::from_millis(1500),
    retry: Duration::from_millis(20),
};

/// The page's side of a task.
struct Page {
    tx: UnboundedSender<Cmd>,
    will: Will,
}

impl Task {
    fn fake(&mut self) -> &mut Fake {
        match &mut self.net {
            Net::Test(f) => f,
            Net::Real => unreachable!(),
        }
    }
}

fn task(restart: bool, hosts: Vec<Option<Host>>, looks: &[Look], cmds: Vec<Cmd>) -> (Task, Page) {
    let (tx, rx) = mpsc::unbounded_channel();
    for c in cmds {
        tx.send(c).unwrap();
    }
    let will = Will::new();
    let task = Task {
        view: View {
            id: TARGET.to_owned(),
            restart,
            ..Default::default()
        },
        rx,
        will: will.clone(),
        serial: u64::MAX,
        net: Net::Test(Fake {
            hosts: hosts.into(),
            looks: looks.to_vec().into(),
            times: SOON,
            slow: Duration::ZERO,
            dials: 0,
            looked: Default::default(),
        }),
    };
    (task, Page { tx, will })
}

/// Runs a task to its end, or for four seconds: then the looks are used up and nothing changes
/// any more.
async fn run(restart: bool, hosts: Vec<Option<Host>>, looks: &[Look], cmds: Vec<Cmd>) -> View {
    let (mut task, _page) = task(restart, hosts, looks, cmds);
    tokio::time::timeout(Duration::from_secs(4), task.run())
        .await
        .ok();
    task.view
}

/// The user confirms, and takes it back after `ms`.
async fn run_and_cancel(task: &mut Task, page: &Page, ms: u64) -> View {
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        page.will.take_back();
    };
    let run = tokio::time::timeout(Duration::from_secs(6), task.run());
    tokio::join!(run, cancel).0.ok();
    task.view.clone()
}

fn confirm(force: bool, password: &str) -> Cmd {
    Cmd::Order {
        force,
        user: "user".to_owned(),
        password: password.to_owned(),
    }
}

#[tokio::test]
async fn qrd_power_restart_and_back() {
    let before = Host::new(Do::Follow);
    let after = Host {
        boot: "b".to_owned(),
        ..before.clone()
    };
    let looks = [ON, OFF, OFF, OFF, OFF, ON, ON, ON];
    let hosts = vec![Some(before.clone()), Some(after)];
    let v = run(true, hosts, &looks, vec![confirm(false, "secret")]).await;
    assert_eq!(v.phase, Phase::Back, "{v:?}");
    assert!(v.accepted_at > 0 && v.offline_at >= v.accepted_at && v.ended_at >= v.offline_at);
    let sent = before.requests();
    assert_eq!(
        before.actions(),
        [Action::Query, Action::Restart, Action::Query]
    );
    // The login data goes with the restart only, after `Info`, and the boot it was shown.
    assert!(sent[0].auth_restart.is_none() && sent[2].auth_restart.is_none());
    assert_eq!(sent[1].auth_restart.password, "secret");
    assert_eq!(sent[1].expect_boot_id, "a");
    let got = before.got.lock().unwrap();
    assert!(got
        .iter()
        .all(|lr| lr.qrd_caps == 0 && lr.password.is_empty()));
}

/// §7.10: an older version, or a connection it could be on, is sent nothing at all.
///
/// §7.10：对旧版本，或加密不够新的连接，什么都不发送。
#[tokio::test]
async fn qrd_power_nothing_goes_to_an_older_version() {
    for (caps, encryption) in [(0, 2), (!CAP_POWER, 2), (CAP_POWER, 1), (CAP_POWER, 0)] {
        let host = Host {
            caps,
            encryption,
            ..Host::new(Do::OpenSession)
        };
        let v = run(true, vec![Some(host.clone())], &[], vec![]).await;
        assert_eq!((v.phase, &v.error[..]), (Phase::Refused, error::TOO_OLD));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(host.got.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn qrd_power_a_session_is_never_accepted() {
    let host = Host::new(Do::OpenSession);
    let v = run(
        true,
        vec![Some(host.clone())],
        &[],
        vec![confirm(true, "x")],
    )
    .await;
    assert_eq!((v.phase, &v.error[..]), (Phase::Refused, error::BAD_ANSWER));
    assert_eq!(host.actions(), [Action::Query]);
}

/// §7.10: no login data to a device that has not proven itself.
#[tokio::test]
async fn qrd_power_no_password_without_a_signed_info() {
    let host = Host::new(Do::BadSignature);
    let v = run(
        true,
        vec![Some(host.clone())],
        &[],
        vec![confirm(true, "x")],
    )
    .await;
    assert_eq!((v.phase, &v.error[..]), (Phase::Refused, error::BAD_ANSWER));
    assert_eq!(host.actions(), [Action::Query]);
    // And not when somebody forgets to ask first.
    let mut link = host.connect().await.unwrap();
    let mut p = request(Action::Restart);
    p.auth_restart = Some(QrdAuthRestart::new()).into();
    assert_eq!(
        link.send(p, || true).await,
        Err(Why::here(error::BAD_ANSWER))
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(host.actions(), [Action::Query]);
}

#[tokio::test]
async fn qrd_power_cancelled_refused_failed() {
    let one = |h: Do| vec![Some(Host::new(h))];
    let v = run(true, one(Do::Fail), &[], vec![confirm(false, "")]).await;
    assert_eq!((v.phase, &v.error[..]), (Phase::Failed, "system"));
    let v = run(
        false,
        one(Do::StopAtTheComputer),
        &[],
        vec![confirm(false, "")],
    )
    .await;
    assert_eq!(v.phase, Phase::Cancelled);
    let v = run(true, vec![None], &[], vec![]).await;
    assert_eq!((v.phase, &v.error[..]), (Phase::Refused, "not_connected"));
    assert!(v.error_here);
    // "Cancel" during the countdown, with the id of the restart.
    let host = Host::new(Do::StopNever);
    let (mut t, page) = task(
        true,
        vec![Some(host.clone())],
        &[],
        vec![confirm(false, "")],
    );
    let v = run_and_cancel(&mut t, &page, 300).await;
    assert_eq!((v.phase, v.cancel), (Phase::Cancelled, Cancelling::No));
    let sent = host.requests();
    assert_eq!(sent[1].request_id, sent[2].request_id);
    assert_eq!(sent[2].expect_boot_id, "a");
}

/// In use: asked again, on the same connection, and only then forced.
#[tokio::test]
async fn qrd_power_asks_again_when_it_is_in_use() {
    let host = Host::new(Do::Busy);
    let cmds = vec![confirm(false, ""), confirm(true, "")];
    let v = run(false, vec![Some(host.clone())], &[ON, OFF, OFF, OFF], cmds).await;
    assert_eq!(v.phase, Phase::Off);
    let sent = host.requests();
    assert_eq!(sent.len(), 3);
    assert!(!sent[1].force && sent[2].force);
    assert_ne!(sent[1].request_id, sent[2].request_id);
}

/// A break before the answer: not known, watched, and never sent again.
#[tokio::test]
async fn qrd_power_a_break_is_watched_and_nothing_repeated() {
    let host = Host::new(Do::BreakOnOrder);
    let looks = [ON, ON, ON];
    let v = run(
        true,
        vec![Some(host.clone())],
        &looks,
        vec![confirm(false, "")],
    )
    .await;
    assert_eq!((v.phase, v.unknown), (Phase::Running, true));
    assert_eq!(host.actions(), [Action::Query, Action::Restart]);
    // The looks said that it is there; when they fail nothing else is claimed.
    assert!(v.blind);
    let v = run(
        false,
        vec![Some(host)],
        &[ON, OFF, OFF, OFF],
        vec![confirm(false, "")],
    )
    .await;
    assert_eq!((v.phase, v.unknown), (Phase::Off, false));
}

/// A break during the countdown: it may have been cancelled there since. "Cancel" connects anew.
#[tokio::test]
async fn qrd_power_a_break_in_the_countdown() {
    let host = Host::new(Do::AcceptAndBreak);
    let v = run(
        true,
        vec![Some(host.clone())],
        &[ON],
        vec![confirm(false, "")],
    )
    .await;
    assert_eq!((v.phase, v.unknown), (Phase::Running, true));
    assert_eq!(host.actions(), [Action::Query, Action::Restart]);
    let (mut t, page) = task(
        true,
        vec![Some(host.clone())],
        &[],
        vec![confirm(false, "")],
    );
    let v = run_and_cancel(&mut t, &page, 300).await;
    assert_eq!(v.phase, Phase::Cancelled);
}

// ---- what the user takes back (M1) ----

#[test]
fn qrd_power_the_will_of_the_user() {
    // Taken back first: nothing can be sent any more, whatever comes.
    let w = Will::new();
    assert_eq!(w.take_back(), Intent::Cancelled { ordered: false });
    assert!(!w.order() && !w.ask_again());
    w.settle();
    assert!(!w.order() && !w.ask_again());
    // Sent first: the device has to be told, and a "no" of the device opens nothing again.
    let w = Will::new();
    assert!(w.order());
    assert!(!w.order());
    assert_eq!(w.take_back(), Intent::Cancelled { ordered: true });
    assert_eq!(w.take_back(), Intent::Cancelled { ordered: true });
    assert!(!w.order() && !w.ask_again());
    // Refused, and the user insists.
    let w = Will::new();
    assert!(w.order() && w.ask_again() && w.order());
    // Over: there is nothing to take back.
    w.settle();
    assert_eq!(w.take_back(), Intent::Done);
}

/// Whichever is first, exactly one of the two holds: not sent, or the cancel knows it was sent.
#[test]
fn qrd_power_sending_and_taking_back_at_once() {
    for _ in 0..2000 {
        let (a, b) = (Will::new(), Will::new());
        let a2 = Will(a.0.clone());
        drop(b);
        let sender = std::thread::spawn(move || a2.order());
        let ordered = a.take_back() == Intent::Cancelled { ordered: true };
        assert_eq!(sender.join().unwrap(), ordered);
    }
}

/// While the order is on its way: the device is told, and only its word makes it "cancelled".
#[tokio::test]
async fn qrd_power_taken_back_while_sending() {
    let host = Host::new(Do::SlowAccept);
    let (mut t, page) = task(
        true,
        vec![Some(host.clone())],
        &[],
        vec![confirm(false, "")],
    );
    let v = run_and_cancel(&mut t, &page, 150).await;
    let all = [Action::Query, Action::Restart, Action::Cancel];
    assert_eq!(host.actions(), all);
    assert_eq!(v.phase, Phase::Cancelled);
    // It is on the page although no answer had come when the dialog was closed.
    assert!(v.accepted_at > 0);
}

/// The old connection is gone and the new one takes a while: taken back in between, nothing is
/// sent, then or later.
#[tokio::test]
async fn qrd_power_taken_back_before_sending() {
    let host = Host::new(Do::InfoThenBreak);
    let (mut t, page) = task(true, vec![Some(host.clone())], &[], vec![]);
    t.fake().slow = Duration::from_millis(400);
    let user = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        page.tx.send(confirm(false, "")).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        page.will.take_back();
    };
    tokio::join!(t.run(), user);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(host.actions(), [Action::Query]);
    // In the last moment, when all is signed.
    let mut link = host.connect().await.unwrap();
    let sent = link.send(request(Action::Restart), || page.will.order());
    assert_eq!(sent.await, Err(Why::here(error::TAKEN_BACK)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.actions(), [Action::Query]);
    // And before he had confirmed anything, or while the first question is under way.
    for ms in [0, 200] {
        let host = Host::new(Do::Follow);
        let (mut t, page) = task(true, vec![Some(host.clone())], &[], vec![]);
        run_and_cancel(&mut t, &page, ms).await;
        page.tx.send(confirm(false, "")).ok();
        t.run().await;
        assert!(!host.actions().contains(&Action::Restart));
    }
}

/// It can never be reached: said so, not "cancelled", and tried until the countdown is over.
#[tokio::test]
async fn qrd_power_a_cancel_that_does_not_arrive() {
    let host = Host::new(Do::AcceptAndBreak);
    let hosts = vec![Some(host.clone()), None];
    let (mut t, page) = task(true, hosts, &[ON], vec![confirm(false, "")]);
    let v = run_and_cancel(&mut t, &page, 200).await;
    assert_eq!(
        (v.phase, v.cancel),
        (Phase::Running, Cancelling::Unconfirmed)
    );
    assert!(!v.can_cancel);
    assert!(t.fake().dials > 10);
    assert_eq!(host.actions(), [Action::Query, Action::Restart]);
}

#[tokio::test]
async fn qrd_power_a_cancel_that_is_too_late() {
    let host = Host::new(Do::TooLate);
    let (mut t, page) = task(
        true,
        vec![Some(host.clone())],
        &[ON],
        vec![confirm(false, "")],
    );
    let v = run_and_cancel(&mut t, &page, 200).await;
    assert_eq!((v.phase, v.cancel), (Phase::Running, Cancelling::TooLate));
    // Known at once: not asked again and again.
    let cancels = host
        .actions()
        .iter()
        .filter(|a| **a == Action::Cancel)
        .count();
    assert_eq!(cancels, 1);
}

/// S1, S3: refused for another reason than being too late, or answered late: once more on a new
/// connection.
#[tokio::test]
async fn qrd_power_a_cancel_on_a_new_connection() {
    for what in [Do::StaleCancel, Do::LateCancel] {
        let first = Host::new(what);
        let second = Host {
            what: Do::Follow,
            ..first.clone()
        };
        let hosts = vec![Some(first.clone()), Some(second)];
        let (mut t, page) = task(true, hosts, &[ON], vec![confirm(false, "")]);
        let v = run_and_cancel(&mut t, &page, 200).await;
        assert_eq!(v.phase, Phase::Cancelled);
        assert_eq!(first.actions()[2..], [Action::Cancel, Action::Cancel]);
    }
}

/// S4: no answer to the order came. The device may be counting down all the same.
#[tokio::test]
async fn qrd_power_cancel_when_nothing_is_known() {
    let host = Host::new(Do::BreakOnOrder);
    const LONG: Duration = Duration::from_secs(60);
    let start = |countdown| {
        let hosts = vec![Some(host.clone())];
        let (mut t, page) = task(true, hosts, &[ON; 400], vec![confirm(false, "")]);
        t.fake().times.countdown = countdown;
        let looked = t.fake().looked.clone();
        (t, page, looked)
    };
    // It is looked at, so the order is out. The countdown lasts for longer than this test.
    let (mut t, _page, looked) = start(LONG * 2);
    let seen = async {
        tokio::select! {
            _ = t.run() => {}
            _ = looked.notified() => {}
        }
    };
    tokio::time::timeout(LONG, seen).await.expect("no look");
    assert!(t.view.unknown && t.view.can_cancel);
    let (mut t, page, looked) = start(LONG * 2);
    let cancel = async {
        looked.notified().await;
        page.will.take_back();
    };
    let both = async { tokio::join!(t.run(), cancel) };
    tokio::time::timeout(LONG, both).await.expect("no answer");
    assert_eq!(t.view.phase, Phase::Cancelled);
    assert_eq!(host.actions().last(), Some(&Action::Cancel));
    // Not for ever: when the longest countdown is over there is nothing to take back.
    let (mut t, page, _) = start(SOON.countdown);
    let settled = async {
        while page.will.get() != Intent::Done {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let seen = async {
        tokio::select! {
            _ = t.run() => {}
            _ = settled => {}
        }
    };
    tokio::time::timeout(LONG, seen).await.expect("for ever");
    assert!(t.view.unknown && !t.view.can_cancel);
}

/// S2: checking the login data may take longer than the countdown did.
#[tokio::test]
async fn qrd_power_a_late_word_corrects_the_page() {
    let host = Host::new(Do::LateFail);
    let v = run(
        true,
        vec![Some(host)],
        &[ON; 400],
        vec![confirm(false, "x")],
    )
    .await;
    assert_eq!((v.phase, &v.error[..]), (Phase::Failed, "system"));
}

/// S7: the dialog was open for so long that the device would not take the order any more.
#[tokio::test]
async fn qrd_power_the_dialog_open_for_long() {
    let first = Host::new(Do::StaleOrder);
    let second = Host {
        what: Do::Follow,
        ..first.clone()
    };
    let hosts = vec![Some(first.clone()), Some(second)];
    let (mut t, _page) = task(true, hosts, &[ON], vec![confirm(false, "x")]);
    t.fake().times.fresh = Duration::ZERO;
    tokio::time::timeout(Duration::from_secs(2), t.run())
        .await
        .ok();
    assert_eq!(t.view.phase, Phase::Running);
    let all = [Action::Query, Action::Query, Action::Restart];
    assert_eq!(first.actions(), all);
}

/// It is back before the longest countdown is over: there is nothing left to cancel.
#[tokio::test]
async fn qrd_power_back_before_the_longest_countdown() {
    for (boot, phase) in [("b", Phase::Back), ("", Phase::BackUnsure)] {
        let first = Host::new(Do::BreakOnOrder);
        let second = Host {
            boot: boot.to_owned(),
            ..first.clone()
        };
        let hosts = vec![Some(first), Some(second)];
        let looks = [ON, OFF, OFF, OFF, ON, ON, ON];
        let v = run(true, hosts, &looks, vec![confirm(false, "")]).await;
        assert_eq!(v.phase, phase);
        assert!(!v.can_cancel);
    }
}

/// S5: taken back when the device is seen online again.
#[tokio::test]
async fn qrd_power_not_shut_down_after_all() {
    let looks = [ON, OFF, OFF, OFF, OFF, ON, ON, ON, ON];
    let host = Host::new(Do::Follow);
    let v = run(
        false,
        vec![Some(host.clone())],
        &looks[..5],
        vec![confirm(false, "")],
    )
    .await;
    assert_eq!(v.phase, Phase::Off);
    let v = run(false, vec![Some(host)], &looks, vec![confirm(false, "")]).await;
    assert_eq!(v.phase, Phase::Running);
    assert_eq!((v.offline_at, v.ended_at), (0, 0));
}

/// Closing what is shown, or beginning anew, while an order is out: it is taken back, and stays
/// on the page until that is certain.
#[test]
fn qrd_power_closing_is_taking_back() {
    let enter = |id: &str, ordered: bool| {
        let (tx, _rx) = mpsc::unbounded_channel();
        let will = Will::new();
        if ordered {
            assert!(will.order());
        }
        let view = View {
            id: id.to_owned(),
            phase: Phase::Sending,
            ..Default::default()
        };
        let e = Entry {
            view,
            tx,
            will: will.clone(),
            serial: u64::MAX,
        };
        DEVICES.lock().unwrap().insert(id.to_owned(), e);
        will
    };
    let there = |id: &str| DEVICES.lock().unwrap().contains_key(id);
    for cmd in ["dismiss", "cancel"] {
        let json = format!(r#"{{"id":"closing","cmd":"{cmd}"}}"#);
        let will = enter("closing", true);
        command(&json);
        assert_eq!(will.get(), Intent::Cancelled { ordered: true });
        assert!(there("closing"));
        let will = enter("closing", false);
        command(&json);
        assert_eq!(will.get(), Intent::Cancelled { ordered: false });
        assert!(!there("closing"));
    }
    // A new question does not take its place.
    let will = enter("closing", true);
    command(r#"{"id":"closing","cmd":"query","restart":true}"#);
    assert_eq!(will.get(), Intent::Cancelled { ordered: true });
    assert_eq!(DEVICES.lock().unwrap()["closing"].serial, u64::MAX);
    DEVICES.lock().unwrap().remove("closing");
}

/// The dialog was open while the computer was restarted by somebody else.
#[tokio::test]
async fn qrd_power_another_boot_than_the_one_shown() {
    let first = Host::new(Do::Follow);
    let second = Host {
        boot: "b".to_owned(),
        ..first.clone()
    };
    let (mut task, _page) = task(true, vec![Some(first), Some(second)], &[], vec![]);
    task.open().await.unwrap();
    assert_eq!(task.view.info.as_ref().unwrap().boot_id, "a");
    task.open().await.unwrap();
    assert_eq!(task.view.info.as_ref().unwrap().boot_id, "b");
}

#[test]
fn qrd_power_commands_from_the_page() {
    // Unreadable, or for a device nothing is known of: nothing happens.
    command("{");
    command(r#"{"id":"x","cmd":"order","password":"p"}"#);
    command(r#"{"id":"x","cmd":"dismiss"}"#);
    assert!(!states().contains("\"x\""));
    let v = View {
        phase: Phase::BackUnsure,
        info: Some(Info {
            boot_id: "a".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["phase"], "back_unsure");
    assert!(json["info"].get("boot_id").is_none());
    assert!(Phase::Back.is_end() && !Phase::Offline.is_end());
}

/// What the signer of `--server` is given has no login data in it, and it signs the same text.
#[test]
fn qrd_power_the_signer_sees_no_password() {
    let mut p = request(Action::Restart);
    p.auth_restart = Some(QrdAuthRestart {
        username: "user".to_owned(),
        password: "secret".to_owned(),
        ..Default::default()
    })
    .into();
    let plain = without_secrets(&p);
    assert!(plain.auth_restart.is_some() && plain.auth_restart.password.is_empty());
    assert!(plain.auth_restart.username.is_empty());
    let text = |p: &QrdPower| crate::qrd_power::request_text(ME, TARGET, "abcdef", p).unwrap();
    assert_eq!(text(&p), text(&plain));
    let sig = sign_here(TARGET, "abcdef", &plain.write_to_bytes().unwrap()).unwrap();
    let own = crate::qrd_power::request_text(&Config::get_id(), TARGET, "abcdef", &p);
    assert!(crate::qrd_power::text_ok(
        &Config::get_key_pair().1,
        &sig,
        own
    ));
    assert!(sign_here(TARGET, "", &[]).is_none());
}

/// Only the known key is sent to, and the reason says which of the others it is.
#[test]
fn qrd_power_the_reason_when_the_key_is_not_the_known_one() {
    use qrd_identity::State;
    let pk = || Some(vec![1; 32]);
    let e = |e: &str| Err(Why::here(e));
    assert_eq!(trusted_key(State::Expected, pk()), Ok(vec![1; 32]));
    assert_eq!(trusted_key(State::Expected, None), e(error::TOO_OLD));
    assert_eq!(trusted_key(State::Changed, pk()), e(error::KEY_CHANGED));
    for pk in [pk(), None] {
        assert_eq!(trusted_key(State::Unverified, pk), e(error::KEY_UNVERIFIED));
    }
}

/// The same code from the device and from here: the page is told which.
#[tokio::test]
async fn qrd_power_who_said_no() {
    // By address nobody is asked at all.
    let e = super::connect("192.0.2.1").await.err().unwrap();
    assert!(e.is(crate::qrd_power::error::NOT_SAME_ACCOUNT));
    let host = Host::new(Do::StaleOrder);
    let v = run(true, vec![Some(host)], &[], vec![confirm(false, "")]).await;
    assert_eq!(
        (v.phase, &v.error[..]),
        (Phase::Refused, "not_same_account")
    );
    assert!(!v.error_here);
    // It was restarted while the dialog was open.
    let first = Host::new(Do::InfoThenBreak);
    let second = Host {
        boot: "b".to_owned(),
        ..first.clone()
    };
    let (mut t, page) = task(true, vec![Some(first.clone()), Some(second)], &[], vec![]);
    let confirm = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        page.tx.send(confirm(false, "")).ok();
    };
    let run = tokio::time::timeout(Duration::from_secs(4), t.run());
    tokio::join!(run, confirm).0.unwrap();
    let v = &t.view;
    assert_eq!((v.phase, &v.error[..]), (Phase::Refused, error::STALE_BOOT));
    assert_eq!(first.actions(), [Action::Query, Action::Query]);
    // As the page reads it.
    assert_eq!(serde_json::to_value(v).unwrap()["error_here"], true);
}
