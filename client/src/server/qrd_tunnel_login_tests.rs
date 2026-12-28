//! Tunnels and file transfers through a real `Connection` on a local stream, from the login to the
//! end.
//!
//! 用本地流连接真实的 `Connection`，从登录到结束检查隧道和传文件。

use super::*;
use crate::{
    hbbs_http::qrd_auth::same_login_sig,
    kcp_stream::KcpStream,
    qrd_tunnel_pump::{Pump, Step},
    qrd_web_host::tests::SESSIONS,
    server::ConnectionMeta,
};
use hbb_common::{
    futures::future::join_all,
    sodiumoxide::crypto::{secretbox, sign},
    tcp::Encrypt,
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpSocket},
    },
    Stream,
};

const ID: &str = "100200300";

/// The two ends of a connection. `small`: the device cannot send much that is not read. It is the end
/// that connects, as the size set for a listener does not last on every system.
async fn streams(small: bool) -> (Stream, Stream) {
    let (l, host) = (TcpSocket::new_v4().unwrap(), TcpSocket::new_v4().unwrap());
    if small {
        l.set_recv_buffer_size(4096).unwrap();
        host.set_send_buffer_size(4096).unwrap();
    }
    l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let l = l.listen(1).unwrap();
    let addr = l.local_addr().unwrap();
    let (host, controller) = tokio::join!(host.connect(addr), l.accept());
    let mut host = Stream::from(host.unwrap(), addr);
    let mut controller = Stream::from(controller.unwrap().0, addr);
    let key = secretbox::gen_key();
    for (stream, side) in [(&mut host, false), (&mut controller, true)] {
        stream.set_encrypt(Encrypt::new_v2(key.clone(), &[b"test"], side).unwrap());
    }
    (host, controller)
}

/// A controller of the same account, which needs no password.
struct Peer {
    stream: Stream,
    hash: Hash,
    sk: Vec<u8>,
    conn: i32,
    /// The device's side, until it is done with everything.
    device: tokio::task::JoinHandle<()>,
    /// The answers to the device's questions, if they are to be kept back.
    late: Option<Vec<hbb_common::bytes::Bytes>>,
    /// Over KCP, the controller's endpoint.
    kc: Option<KcpStream>,
}

impl Peer {
    async fn new(small: bool) -> Self {
        let (host, stream) = streams(small).await;
        Self::over(host, stream, None).await
    }

    async fn new_over(over: Over) -> Self {
        let (host, controller, ks, kc) = carrier(over).await;
        let mut peer = Self::over(host, controller, ks).await;
        peer.kc = kc;
        peer
    }

    /// Closes as a controller does. The device's side, which goes on until it is done.
    async fn close(self) -> tokio::task::JoinHandle<()> {
        drop(self.stream);
        if let Some(kc) = self.kc {
            kc.finish().await;
        }
        self.device
    }

    async fn over(host: Stream, stream: Stream, kcp: Option<KcpStream>) -> Self {
        Self::run_by(stream, |conn, addr, meta| async move {
            // As in `server`.
            let _waiting = kcp.as_ref().map(|_| Waiting::new());
            Connection::start(addr, host, conn, Default::default(), meta).await;
            if let Some(kcp) = kcp {
                kcp.finish().await;
            }
        })
        .await
    }

    async fn run_by<F>(
        stream: Stream,
        device: impl FnOnce(i32, SocketAddr, ConnectionMeta) -> F,
    ) -> Self
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        static NEXT: std::sync::atomic::AtomicI32 =
            std::sync::atomic::AtomicI32::new(i32::MAX - 100_000);
        let (pk, sk) = sign::gen_keypair();
        let meta = ConnectionMeta {
            same_account: true,
            qrd_requester: Some((ID.to_owned(), pk[..].to_vec())),
            ..Default::default()
        };
        let conn = NEXT.fetch_add(1, Ordering::SeqCst);
        let addr = "192.0.2.7:1000".parse().unwrap();
        let device = tokio::spawn(device(conn, addr, meta));
        let mut peer = Self {
            stream,
            hash: Hash::new(),
            sk: sk[..].to_vec(),
            conn,
            device,
            late: None,
            kc: None,
        };
        while peer.hash.challenge.is_empty() {
            let msg = peer.read().await.expect("the challenge");
            if msg.has_hash() {
                peer.hash = msg.hash().clone();
            }
        }
        peer
    }

    async fn read(&mut self) -> Option<Message> {
        // Goes on writing meanwhile: the device may not read before it has written.
        let next = std::future::poll_fn(|cx| {
            let _ = self.stream.poll_flush(cx);
            self.stream.poll_next(cx)
        });
        let next = time::timeout(Duration::from_secs(20), next);
        let bytes = next.await.expect("the device says nothing")?.ok()?;
        let msg = Message::parse_from_bytes(&bytes).unwrap();
        // The device waits for this before it starts a tunnel.
        if msg.has_test_delay() && !msg.test_delay().from_client {
            match self.late.as_mut() {
                Some(late) => late.push(bytes.into()),
                None => self.stream.queue_tunnel(bytes.into()).unwrap(),
            }
        }
        Some(msg)
    }

    async fn log_in(&mut self, kind: login_request::Union, qrd_caps: u32) {
        let answer = self.try_log_in(kind, qrd_caps).await;
        answer.expect("the login is refused");
    }

    /// A session that some devices only open while a user is logged in at their desktop. None, and a
    /// line in the output, if this computer is at the login screen, say; any other refusal is an error.
    ///
    /// 有的设备只有在桌面上有用户登录时才接受这种会话。如果本机此刻不满足（例如停在登录界面），返回 None 并在输出
    /// 里写明；因其他原因被拒绝则算出错。
    async fn with_desktop(what: &str, kind: login_request::Union, over: Over) -> Option<Self> {
        const NO_DESKTOP: [&str; 3] = [
            "No active console user logged on, please connect and logon first.",
            "Failed to get current session id.",
            "Failed to get user token.",
        ];
        let mut peer = Self::new_over(over).await;
        match peer.try_log_in(kind, 0).await {
            Ok(()) => Some(peer),
            Err(why) if NO_DESKTOP.contains(&&*why) => {
                // The device keeps a refused connection for a second. It counts as one until then.
                // 设备会把被拒绝的连接再留一秒，在那之前它仍算一条连接。
                let start = Instant::now();
                peer.close().await.await.unwrap();
                let took = start.elapsed();
                println!(
                    "SKIPPED: a session for {what}, {over:?}: {why} It was gone after {took:?}"
                );
                None
            }
            Err(why) => panic!("{what}, {over:?}: {why}"),
        }
    }

    /// The refusal also says why the target of a tunnel was not reached, which only the device knows.
    async fn try_log_in(
        &mut self,
        kind: login_request::Union,
        qrd_caps: u32,
    ) -> Result<(), String> {
        let answer = self.answer_to_login(kind, qrd_caps).await;
        answer.map_err(|e| match why_not_reached(self.conn) {
            Some(why) => format!("{e} [the device: {why}]"),
            None => e,
        })
    }

    async fn answer_to_login(
        &mut self,
        kind: login_request::Union,
        qrd_caps: u32,
    ) -> Result<(), String> {
        let me = Config::get_id();
        let sig = same_login_sig(&self.sk, ID, &me, &self.hash.challenge);
        let mut msg = Message::new();
        msg.set_login_request(LoginRequest {
            username: me,
            my_id: ID.to_owned(),
            my_name: "Example".to_owned(),
            version: crate::common::PROTOCOL_VERSION.to_string(),
            qrd_same_sig: sig.unwrap().into(),
            qrd_caps,
            union: Some(kind),
            ..Default::default()
        });
        self.stream.send(&msg).await.unwrap();
        loop {
            let msg = self.read().await.expect("an answer to the login");
            if msg.has_login_response() {
                let r = msg.login_response();
                return if r.has_peer_info() {
                    Ok(())
                } else {
                    Err(r.error().to_owned())
                };
            }
        }
    }
}

/// A target of a tunnel that a connection here did not reach.
struct Unreached {
    conn: i32,
    addr: String,
    why: String,
    later: Option<tokio::task::JoinHandle<String>>,
}

static UNREACHED: Mutex<Vec<Unreached>> = Mutex::new(Vec::new());

pub(super) fn note_dial(conn: i32, addr: &str, failed: DialFailed) {
    UNREACHED.lock().unwrap().push(Unreached {
        conn,
        addr: addr.to_owned(),
        why: failed.to_string(),
        later: failed.later,
    });
}

fn why_not_reached(conn: i32) -> Option<String> {
    let all = UNREACHED.lock().unwrap();
    all.iter().find(|u| u.conn == conn).map(|u| u.why.clone())
}

/// For a test that has failed: what became of the attempts that were given up, and whether the service
/// can be reached now. The test stays a failed one whatever comes out.
async fn why_unreachable(service: &Service) -> String {
    let addr = format!("127.0.0.1:{}", service.port);
    let mut out = vec![];
    let ours: Vec<_> = {
        let mut all = UNREACHED.lock().unwrap();
        let (ours, others) = all.drain(..).partition(|u| u.addr == addr);
        *all = others;
        ours
    };
    for u in ours {
        out.push(format!("connection {}: {}", u.conn, u.why));
        if let Some(later) = u.later {
            let later = later.await.unwrap_or_else(|e| e.to_string());
            out.push(format!("  the same attempt {later}"));
        }
    }
    {
        let seen = service.seen.lock().unwrap();
        out.push(format!(
            "the listener took {} connections, had {} errors, the last {:?}, and has {}",
            seen.taken.len(),
            seen.errors,
            seen.last_error,
            if seen.over {
                "given up"
            } else {
                "not given up"
            }
        ));
        out.push(format!("ports used again: {:?}", seen.used_again()));
    }
    let start = Instant::now();
    let now = time::timeout(Duration::from_secs(10), TcpStream::connect(&addr)).await;
    let now = now.map(|r| r.map(|s| s.local_addr()));
    out.push(format!(
        "one more attempt: {now:?} after {:?}",
        start.elapsed()
    ));
    #[cfg(windows)]
    {
        let all = std::process::Command::new("netstat")
            .args(["-ano", "-p", "tcp"])
            .output();
        let all = all.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        let port = format!(":{} ", service.port);
        match all {
            Ok(all) => out.extend(all.lines().filter(|l| l.contains(&port)).map(str::to_owned)),
            Err(e) => out.push(format!("netstat: {e}")),
        }
    }
    out.join("\n")
}

fn echo(n: i64) -> Message {
    let mut msg = Message::new();
    msg.set_test_delay(TestDelay {
        time: n,
        from_client: true,
        ..Default::default()
    });
    msg
}

const ALL: i64 = 20_000;

impl Peer {
    /// A file transfer in which the device has more to send than the line holds, and the controller
    /// takes nothing for so long.
    async fn stands_still(still: Duration) -> Self {
        Peer::new(true).await.stand_still(still, 0).await
    }

    async fn stand_still(self, still: Duration, caps: u32) -> Self {
        let mut peer = self;
        peer.log_in(login_request::Union::FileTransfer(Default::default()), caps)
            .await;
        for n in 1..=ALL {
            let bytes = echo(n).write_to_bytes().unwrap();
            peer.stream.queue_tunnel(bytes.into()).unwrap();
        }
        let start = Instant::now();
        let write = std::future::poll_fn(|cx| peer.stream.poll_flush(cx));
        time::timeout(still, write).await.ok();
        time::sleep(still.saturating_sub(start.elapsed())).await;
        peer
    }

    /// Reads up to the end; the last number, and why the device ended it.
    async fn rest(&mut self) -> (i64, String) {
        let mut last = 0;
        while last < ALL {
            let Some(msg) = self.read().await else { break };
            if msg.test_delay().from_client {
                last = msg.test_delay().time;
            }
            if msg.misc().has_close_reason() {
                return (last, msg.misc().close_reason().to_owned());
            }
        }
        (last, String::new())
    }

    fn is_alive(&self) -> bool {
        Connection::alive_conns().contains(&self.conn)
    }
}

/// A controller that reads nothing for a while is no reason to end a file transfer. The limit used
/// to be set before the login, when nobody knew yet what it would be for. And after more than 30 s
/// the device often took its own standing still for the controller's silence.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_a_file_transfer_may_stand_still() {
    let _one = SESSIONS.write().await;
    let still = [22, 45, 45, 45, 45, 45, 45, 45, 45, 45, 45, 45, 45, 80];
    let one = |s| async move {
        let mut peer = Peer::stands_still(Duration::from_secs(s)).await;
        (s, peer.rest().await.0)
    };
    let ends = join_all(still.map(one)).await;
    assert!(ends.iter().all(|e| e.1 == ALL), "{ends:?}");
}

/// But a controller that is gone is noticed as before, whether it had logged in or not.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_a_silent_controller_is_given_up() {
    let _one = SESSIONS.write().await;
    let one = |logs_in| async move {
        let mut peer = Peer::new(false).await;
        if logs_in {
            peer.log_in(login_request::Union::FileTransfer(Default::default()), 0)
                .await;
        }
        let start = Instant::now();
        while peer.is_alive() {
            time::sleep(Duration::from_millis(100)).await;
        }
        start.elapsed().as_secs()
    };
    let took = join_all([true, false].map(one)).await;
    assert!(took.iter().all(|s| (28..45).contains(s)), "{took:?}");
}

/// Ended here while the device is stuck in sending: it is over within seconds, and a controller that
/// reads again gets the reason. Up to b82 it took until the send timeout.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_an_end_from_here_does_not_wait_for_a_stuck_send() {
    let _one = SESSIONS.write().await;
    for (end, reason) in [
        (QrdEnd::Here, crate::common::QRD_CLOSE_STOPPED_LOCALLY),
        (QrdEnd::Console, "Closed manually by web console"),
        (QrdEnd::Window, "Closed manually by the peer"),
        (QrdEnd::Service, "Closed manually by the peer"),
        (QrdEnd::Restarting, crate::common::QRD_CLOSE_HOST_RESTARTING),
    ] {
        let mut peer = Peer::stands_still(Duration::from_secs(15)).await;
        assert!(peer.is_alive());
        let start = Instant::now();
        match end {
            QrdEnd::Here => {
                qrd_close_stopped_locally();
            }
            QrdEnd::Console => crate::hbbs_http::sync::disconnect(vec![peer.conn]),
            // As before the message to the connection.
            _ => qrd_ends(end, |id| id == peer.conn),
        }
        while peer.is_alive() {
            assert!(start.elapsed().as_secs() < 10, "{end:?}: still there");
            time::sleep(Duration::from_millis(50)).await;
        }
        assert!(start.elapsed().as_secs() >= 2, "{end:?}: it was not stuck");
        assert_eq!(peer.rest().await.1, reason, "{end:?}");
    }
}

/// A short question with a long answer: 20 of them are more than the line and the link to the broker hold.
/// Also returns the folder it is about, to be removed.
fn long_question(name: &str) -> (Message, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("qrd-stuck-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..400 {
        std::fs::write(dir.join(format!("{i:0>200}")), "").unwrap();
    }
    let mut action = FileAction::new();
    action.set_all_files(ReadAllFiles {
        path: dir.to_string_lossy().into_owned(),
        ..Default::default()
    });
    let mut ask = Message::new();
    ask.set_file_action(action);
    (ask, dir)
}

/// How many messages of the controller each connection has begun to carry out.
static MESSAGES: Mutex<Vec<(i32, usize)>> = Mutex::new(Vec::new());

pub(super) fn note_message(conn: i32) {
    let mut m = MESSAGES.lock().unwrap();
    match m.iter_mut().find(|m| m.0 == conn) {
        Some(m) => m.1 += 1,
        None => m.push((conn, 1)),
    }
}

fn messages(conn: i32) -> usize {
    let m = MESSAGES.lock().unwrap();
    m.iter().find(|m| m.0 == conn).map_or(0, |m| m.1)
}

/// Ended here while the device is stuck in sending, and then the controller reads again: the device finds
/// the end and more messages at once. None of them is carried out any more. It is a matter of chance
/// which one it would take, so there are many.
///
/// 设备卡在发送时被本端结束，随后控制端恢复接收：设备同时遇到“已结束”和更多消息，此后一条也不能再执行。先取哪个是随机的，
/// 所以用很多连接来试。
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_nothing_is_carried_out_after_an_end_from_here() {
    const ASKED: usize = 20;
    let _one = SESSIONS.write().await;
    let (ask, dir) = long_question("messages");
    for (end, reason) in [
        (QrdEnd::Here, crate::common::QRD_CLOSE_STOPPED_LOCALLY),
        (QrdEnd::Console, "Closed manually by web console"),
        (QrdEnd::Window, "Closed manually by the peer"),
    ] {
        let one = || async {
            let mut peer = Peer::new(true).await;
            let files = login_request::Union::FileTransfer(Default::default());
            peer.log_in(files, 0).await;
            for _ in 0..ASKED {
                peer.stream.send(&ask).await.unwrap();
            }
            peer
        };
        let mut peers = join_all((0..16).map(|_| one())).await;
        time::sleep(Duration::from_secs(2)).await;
        // One that has not logged in, and tries to now.
        let mut early = Peer::new(false).await;
        let conns: Vec<_> = peers.iter().chain([&early]).map(|p| p.conn).collect();
        match end {
            QrdEnd::Here => {
                qrd_close_stopped_locally();
            }
            QrdEnd::Console => crate::hbbs_http::sync::disconnect(conns.clone()),
            _ => qrd_ends(end, |id| conns.contains(&id)),
        }
        let count = |peers: &[Peer]| -> Vec<_> { peers.iter().map(|p| messages(p.conn)).collect() };
        let before = count(&peers);
        assert!(before.iter().all(|n| *n < ASKED), "not stuck: {before:?}");
        let rests = join_all(peers.iter_mut().map(|p| p.rest())).await;
        assert!(rests.iter().all(|r| r.1 == reason), "{end:?}: {rests:?}");
        assert_eq!(count(&peers), before, "{end:?}");

        // The device may have ended it already.
        early.stream.send(&echo(1)).await.ok();
        assert_eq!(early.rest().await, (0, reason.to_owned()), "{end:?}");
        assert_eq!(messages(early.conn), 0, "{end:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// The service is turned off while the program goes on: files and tunnels end too, and not only
/// sessions with a picture. An installation leaves them alone.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_every_session_ends_with_the_service() {
    let _one = SESSIONS.write().await;
    let server = crate::server::new_empty();
    let port = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = to_port(port.local_addr().unwrap().port());
    let mut files = Peer::new(false).await;
    let transfer = login_request::Union::FileTransfer(Default::default());
    files.log_in(transfer, 0).await;
    let mut tunnel = Peer::new(false).await;
    tunnel
        .log_in(login_request::Union::PortForward(to), 0)
        .await;
    crate::server::qrd_service_is_off(&server, false);
    time::sleep(Duration::from_secs(1)).await;
    assert!(files.is_alive() && tunnel.is_alive());
    let start = Instant::now();
    crate::server::qrd_service_is_off(&server, true);
    while files.is_alive() || tunnel.is_alive() {
        assert!(start.elapsed().as_secs() < 10, "still there");
        time::sleep(Duration::from_millis(50)).await;
    }
    let why = crate::common::QRD_CLOSE_STOPPED_LOCALLY;
    assert_eq!(files.rest().await.1, why);
}

/// A controller up to b82 over KCP whose program goes on sending: the device is done with the tunnel
/// soon after the service has ended. It used to wait for more than a minute.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_a_tunnel_over_kcp_is_soon_over() {
    let _one = SESSIONS.write().await;
    let data = Arc::new(vec![3; 700_000]);
    let port = service_that_ends(data.clone()).await.port;
    let one = || async {
        let (kc, ks, mut controller, mut host) = crate::kcp_stream::probe_tests::slow_pair().await;
        let key = secretbox::gen_key();
        for (stream, side) in [(&mut host, false), (&mut controller, true)] {
            stream.set_encrypt(Encrypt::new_v2(key.clone(), &[b"test"], side).unwrap());
        }
        let mut peer = Peer::over(host, controller, Some(ks)).await;
        peer.log_in(login_request::Union::PortForward(to_port(port)), 0)
            .await;
        let mut stream = peer.stream;
        assert!(stream.start_tunnel());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let program = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (local, _) = l.accept().await.unwrap();
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
        let (mut r, mut w) = program.into_split();
        tokio::spawn(async move { while w.write_all(&[7; 100_000]).await.is_ok() {} });
        let reader =
            tokio::spawn(async move { tokio::io::copy(&mut r, &mut tokio::io::sink()).await });
        while !matches!(pump.step(&mut stream).await, Step::End(_)) {}
        let start = Instant::now();
        drop((pump, stream));
        kc.finish().await;
        let done = time::timeout(Duration::from_secs(150), peer.device).await;
        done.expect("the device still waits").unwrap();
        reader.await.unwrap().ok();
        start.elapsed().as_secs()
    };
    let took = join_all((0..20).map(|_| one())).await;
    assert!(took.iter().all(|s| *s < 15), "{took:?}");
}

/// Doc 89a T4: whoever ends the session here, the service sees an error. The controller uploads, so what
/// the service has may not be all.
///
/// 文档 89a T4：无论本端由谁结束会话，本地服务都看到出错。控制端正在上传，服务收到的可能不是全部。
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_the_service_sees_every_end_from_here() {
    let _one = SESSIONS.write().await;
    let mut proper = vec![];
    for end in [QrdEnd::Here, QrdEnd::Window, QrdEnd::Console] {
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let mut peer = Peer::new(false).await;
        let caps = crate::client::QRD_CAP_TUNNEL_END;
        peer.log_in(login_request::Union::PortForward(to_port(port)), caps)
            .await;
        let mut program = program_over(peer.stream, None, true).await;
        let (mut service, _) = service.accept().await.unwrap();
        program.write_all(b"hello").await.unwrap();
        let mut got = [0; 5];
        service.read_exact(&mut got).await.unwrap();
        end_from_here(end, peer.conn);
        if !to_the_end(&mut service).await.1 {
            proper.push(end);
        }
        drop(program);
        peer.device.await.unwrap();
    }
    assert!(
        proper.is_empty(),
        "a proper end for the service: {proper:?}"
    );
}

/// What the connection window of each connection would send to it. Gone with the connection.
static WINDOWS: Mutex<Vec<(i32, mpsc::WeakUnboundedSender<ipc::Data>)>> = Mutex::new(Vec::new());

pub(super) fn note_window(conn: i32, to: &mpsc::UnboundedSender<ipc::Data>) {
    WINDOWS.lock().unwrap().push((conn, to.downgrade()));
}

fn end_from_here(end: QrdEnd, conn: i32) {
    match end {
        QrdEnd::Window => {
            // As `bridge_manager` does.
            qrd_ends(end, |id| id == conn);
            let windows = WINDOWS.lock().unwrap();
            let window = windows.iter().find(|w| w.0 == conn).unwrap();
            window.1.upgrade().unwrap().send(ipc::Data::Close).unwrap();
        }
        QrdEnd::Here => {
            qrd_close_stopped_locally();
        }
        QrdEnd::Console => crate::hbbs_http::sync::disconnect(vec![conn]),
        _ => qrd_ends(end, |id| id == conn),
    }
}

/// Doc 89a T5: the device has reached the service and let the controller in, but waits for an answer
/// before the tunnel begins. Whatever ends the session then, also a controller that just leaves: nothing
/// says that this was all, so the service sees an error.
///
/// 文档 89a T5：设备已连上本地服务、也接受了登录，但还在等一个回应，隧道没有开始。此时无论怎样结束，包括控制端自己
/// 离开，都没有人说过“这就是全部”，所以服务看到出错。
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_the_service_sees_an_end_before_the_tunnel_begins() {
    #[derive(Debug)]
    enum Ends {
        StopSharing,
        Restart,
        ControllerLeaves,
    }
    let _one = SESSIONS.write().await;
    let mut proper = vec![];
    for how in [Ends::StopSharing, Ends::Restart, Ends::ControllerLeaves] {
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let mut peer = Peer::new(false).await;
        // The question comes within the first second, and is not answered.
        peer.late = Some(vec![]);
        let ask = async {
            while peer.late.as_ref().is_some_and(|l| l.is_empty()) {
                peer.read().await.unwrap();
            }
        };
        time::timeout(Duration::from_secs(5), ask).await.unwrap();
        let caps = crate::client::QRD_CAP_TUNNEL_END;
        peer.log_in(login_request::Union::PortForward(to_port(port)), caps)
            .await;
        let (mut service, _) = service.accept().await.unwrap();
        match how {
            Ends::StopSharing => {
                qrd_close_stopped_locally();
                let why = peer.why().await.0;
                assert_eq!(why, crate::common::QRD_CLOSE_STOPPED_LOCALLY);
            }
            Ends::Restart => {
                let (_over, why) = tokio::join!(restart(LONG), peer.why());
                assert_eq!(why.0, crate::common::QRD_CLOSE_HOST_RESTARTING);
            }
            Ends::ControllerLeaves => {
                peer.close().await.await.unwrap();
            }
        }
        let (got, error) = to_the_end(&mut service).await;
        assert!(got.is_empty(), "{how:?}");
        if !error {
            proper.push(how);
        }
    }
    assert!(
        proper.is_empty(),
        "a proper end for the service: {proper:?}"
    );
}

/// Who has not logged in is not waited for, whatever it asks for.
#[test]
fn qrd_login_a_long_send_limit_needs_a_login() {
    assert_eq!(qrd_send_timeout(false, false), 12_000);
    assert_eq!(qrd_send_timeout(false, true), 12_000);
    assert_eq!(qrd_send_timeout(true, false), 12_000);
    assert_eq!(qrd_send_timeout(true, true), 120_000);
}

struct Service {
    port: u16,
    seen: Arc<Mutex<crate::qrd_test_accept::Seen>>,
}

/// A service that sends `data` and closes, and takes what comes.
async fn service_that_ends(data: Arc<Vec<u8>>) -> Service {
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let seen: Arc<Mutex<_>> = Default::default();
    let noted = seen.clone();
    tokio::spawn(async move {
        while let Some((s, _)) = crate::qrd_test_accept::next(|| service.accept(), &noted).await {
            let d = data.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = s.into_split();
                tokio::spawn(async move { tokio::io::copy(&mut r, &mut tokio::io::sink()).await });
                w.write_all(&d).await.ok();
                w.shutdown().await.ok();
            });
        }
    });
    Service { port, seen }
}

fn to_port(port: u16) -> PortForward {
    PortForward {
        host: "127.0.0.1".to_owned(),
        port: port as _,
        ..Default::default()
    }
}

/// It sends `data` and closes, while the program goes on sending: all of it arrives, and the end is
/// a proper one.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_login_a_tunnel_brings_the_last_part_while_the_program_sends() {
    let _one = SESSIONS.write().await;
    let data: Arc<Vec<u8>> = Arc::new((0..700_000u32).map(|i| (i % 253) as u8).collect());
    let one = |known: bool| {
        let data = data.clone();
        async move {
            // Each connection has its own target port. On Windows, reusing a 4-tuple while its
            // TIME_WAIT is still open leaves the new SYN unanswered for seconds (doc 89c C1).
            // 每个连接用自己的目标端口。Windows 上四元组还在 TIME_WAIT 时重用，会让新的 SYN 长时间无应答。
            let service = service_that_ends(data.clone()).await;
            let port = service.port;
            let mut peer = Peer::new(false).await;
            if let Err(why) = peer
                .try_log_in(
                    login_request::Union::PortForward(to_port(port)),
                    match known {
                        true => crate::client::QRD_CAP_TUNNEL_END,
                        false => 0,
                    },
                )
                .await
            {
                return Err(format!("{why}\n{}", why_unreachable(&service).await));
            }
            assert!(peer.hash.qrd_caps & crate::qrd_tunnel_pump::CAP_TUNNEL_END != 0);
            let mut stream = peer.stream;
            assert!(stream.start_tunnel());
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let program = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (local, _) = l.accept().await.unwrap();
            let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, known);
            pump.set_direct(true);
            tokio::spawn(async move {
                while !matches!(pump.step(&mut stream).await, Step::End(_)) {}
                if let Some(last) = pump.close(&mut stream) {
                    last.finish(stream).await;
                }
            });
            let (mut r, mut w) = program.into_split();
            let sends = tokio::spawn(async move {
                let block = vec![7; 100_000];
                while w.write_all(&block).await.is_ok() {}
            });
            let mut got = Vec::new();
            let end = time::timeout(Duration::from_secs(60), r.read_to_end(&mut got)).await;
            sends.abort();
            let end = end.expect("no end");
            assert!(!end.is_ok() || got == *data, "{known}: {}", got.len());
            Ok::<bool, String>(end.is_ok())
        }
    };
    for known in [true, false] {
        let mut whole = 0;
        for batch in 1..=4 {
            let all = join_all((0..10).map(|_| one(known))).await;
            let refused: Vec<_> = (1..)
                .zip(&all)
                .filter_map(|(n, one)| {
                    Some(format!("connection {n} of 10: {}", one.as_ref().err()?))
                })
                .collect();
            if !refused.is_empty() {
                panic!("{known}, batch {batch} of 4: {refused:#?}");
            }
            whole += all.into_iter().filter(|w| *w == Ok(true)).count();
        }
        // Also with one up to b82: a direct connection that closes properly has brought everything.
        assert_eq!(whole, 40, "{known}");
    }
}

/// The line for the log names the kind, the number and the time.
#[tokio::test]
async fn qrd_dial_a_refusal_is_told_with_its_number_and_time() {
    let number = if cfg!(windows) {
        10061
    } else {
        hbb_common::libc::ECONNREFUSED
    };
    let refused = async move { Err(std::io::Error::from_raw_os_error(number)) };
    let failed = dial_forward(refused, PORT_FORWARD_DIAL).await.unwrap_err();
    assert!(failed.later.is_none());
    let (told, ms) = (failed.to_string(), failed.took.as_millis());
    assert_eq!(told, format!("refused, os error {number}, after {ms} ms"));

    let unknown = async {
        Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "no such name",
        ))
    };
    let told = dial_forward(unknown, PORT_FORWARD_DIAL).await.unwrap_err();
    assert!(told.to_string().contains("no such name"), "{told}");
}

/// Given up after 3 s; a test still learns that the same attempt came through after 3.1 s.
#[tokio::test(start_paused = true)]
async fn qrd_dial_no_answer_is_told_and_the_attempt_is_followed() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sock = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let late = async move {
        time::sleep(Duration::from_millis(3100)).await;
        Ok(sock)
    };
    let failed = dial_forward(late, PORT_FORWARD_DIAL).await.unwrap_err();
    assert_eq!(failed.to_string(), "no answer within 3000 ms");
    let later = failed.later.unwrap().await.unwrap();
    assert_eq!(
        later,
        format!("connected 3100 ms after it began, from port {port}")
    );

    let never = dial_forward(std::future::pending(), PORT_FORWARD_DIAL).await;
    let later = never.unwrap_err().later.unwrap().await.unwrap();
    assert_eq!(later, "still no answer 13000 ms after it began");
}

/// The controller hears that the target was not reached, and not why.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_dial_the_controller_is_not_told_the_reason() {
    let _one = SESSIONS.read().await;
    // No system gives this one to a program that asks for any.
    let port = 1;
    let mut peer = Peer::new(false).await;
    let to = login_request::Union::PortForward(to_port(port));
    let answer = peer.answer_to_login(to, 0).await.unwrap_err();
    assert_eq!(
        answer,
        format!("Failed to access remote 127.0.0.1:{port}. Please make sure it is reachable/open.")
    );
    let why = why_not_reached(peer.conn).unwrap();
    println!("{answer} [the device: {why}]");
    // Windows takes two of the three seconds to say so, and more when it is busy.
    let known = ["refused, os error ", "no answer within "];
    assert!(known.iter().any(|k| why.starts_with(k)), "{why}");

    // What a test that failed this way would add.
    let service = Service {
        port,
        seen: Default::default(),
    };
    let more = why_unreachable(&service).await;
    println!("{more}");
    assert!(more.contains(&format!("connection {}: {why}", peer.conn)));
    assert!(more.contains("one more attempt: "), "{more}");
    assert!(!more.contains("one more attempt: Ok(Ok("), "{more}");
}

/// Whether a restart waited is told by the time it took: it gets much more than it needs, and `SOON` is
/// far from both.
const LONG: Duration = Duration::from_secs(10);
const SOON: Duration = Duration::from_secs(5);
/// Where it has to wait all of it.
const SHORT: Duration = Duration::from_millis(300);

/// Restarts this process as far as its sessions can tell, which get `limit`; how long that took.
async fn restart(limit: Duration) -> (crate::server::QrdRestartOver, Duration) {
    let start = Instant::now();
    crate::server::qrd_end_sessions_for_restart(limit).await;
    (crate::server::QrdRestartOver, start.elapsed())
}

impl Peer {
    /// From here on the controller sends nothing. The device looks for the end whenever a message comes,
    /// so with one every second it would find it soon even if nobody told the connection.
    async fn be_quiet(&mut self) {
        self.late = Some(vec![]);
        let sent = std::future::poll_fn(|cx| self.stream.poll_flush(cx));
        sent.await.unwrap();
    }

    /// Reads until the device ends the connection, and closes then, as a controller does.
    async fn why(self) -> (String, Duration) {
        self.why_and(|| ()).await
    }

    /// `read`: called when the reason has been read.
    async fn why_and(mut self, read: impl FnOnce()) -> (String, Duration) {
        let start = Instant::now();
        let mut why = String::new();
        while let Some(msg) = self.read().await {
            if msg.misc().has_close_reason() {
                why = msg.misc().close_reason().to_owned();
                break;
            }
        }
        let after = start.elapsed();
        read();
        self.close().await;
        (why, after)
    }

    /// A file transfer in which the device is stuck in sending, over whatever it runs: the controller
    /// reads nothing, and the answers to its questions are far more than any line here holds.
    async fn is_stuck(over: Over) -> Self {
        const ASKED: usize = 1000;
        let mut peer = Self::new_over(over).await;
        let files = login_request::Union::FileTransfer(Default::default());
        peer.log_in(files, 0).await;
        let before = messages(peer.conn);
        let (ask, dir) = long_question(&format!("restart-{over:?}"));
        for _ in 0..ASKED {
            peer.stream.send(&ask).await.unwrap();
        }
        // Until it takes no more of them.
        let start = Instant::now();
        let (mut taken, mut since) = (0, Instant::now());
        while taken == 0 || since.elapsed() < Duration::from_secs(1) {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "{over:?}: {taken}"
            );
            time::sleep(Duration::from_millis(20)).await;
            let now = messages(peer.conn) - before;
            if now != taken {
                (taken, since) = (now, Instant::now());
            }
        }
        println!("{over:?}: stuck after {taken} of {ASKED} questions");
        assert!(taken < ASKED, "{over:?}: it is not stuck");
        std::fs::remove_dir_all(&dir).ok();
        peer
    }
}

/// What a session with a screen, for files or for a terminal can run over.
const CARRIERS: [Over; 3] = [Over::Tcp, Over::Kcp, Over::WebSocket];

fn key() -> SessionKey {
    SessionKey {
        peer_id: ID.to_owned(),
        name: "Example".to_owned(),
        session_id: 0,
    }
}

/// A session for files, one for a terminal if there is a desktop, and one that has not logged in; also
/// a session that may come back without the password. The controllers are quiet.
async fn every_kind(over: Over) -> Vec<Peer> {
    let transfer = login_request::Union::FileTransfer(Default::default());
    let shell = login_request::Union::Terminal(Default::default());
    let files = Peer::with_desktop("files", transfer, over).await;
    let terminal = Peer::with_desktop("a terminal", shell, over).await;
    raii::AuthedConnID::update_or_insert_session(key(), Some("x".to_owned()), None);
    let not_logged_in = Some(Peer::new_over(over).await);
    let peers = [files, terminal, not_logged_in];
    let mut peers: Vec<_> = peers.into_iter().flatten().collect();
    for peer in &mut peers {
        peer.be_quiet().await;
    }
    peers
}

/// In the time that the product has, after which the process is gone: whoever reads the notice only
/// when the restart has stopped waiting would never get it. A busy computer may be late, so one good
/// attempt is enough; a device that tells them later has none.
///
/// 用产品自己的时限：重启不再等待之后才读到通知，等于没有通知，因为进程已经退出。机器忙时可能偶尔赶不上，所以多次里有
/// 一次做到就算；通知发得晚的程序一次也做不到。
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_is_told_before_the_process_is_gone() {
    use std::sync::atomic::AtomicUsize;
    const TRIES: usize = 10;
    let _one = SESSIONS.write().await;
    for over in CARRIERS {
        let mut in_time = vec![];
        for _ in 0..TRIES {
            let told = Arc::new(AtomicUsize::new(0));
            let peers = every_kind(over).await;
            let all = peers.len();
            let ends = peers.into_iter().map(|p| {
                let told = told.clone();
                tokio::spawn(async move {
                    let why = p
                        .why_and(|| _ = told.fetch_add(1, Ordering::SeqCst))
                        .await
                        .0;
                    assert_eq!(why, crate::common::QRD_CLOSE_HOST_RESTARTING);
                })
            });
            let ends: Vec<_> = ends.collect();
            let (restarting, took) = restart(crate::server::QRD_RESTART_LIMIT).await;
            let n = told.load(Ordering::SeqCst);
            for end in ends {
                end.await.unwrap();
            }
            drop(restarting);
            in_time.push((n, all, took));
            if n == all {
                break;
            }
        }
        println!("{over:?}: told in time, of how many, waited: {in_time:?}");
        let (n, all, _) = in_time[in_time.len() - 1];
        assert_eq!(n, all, "{over:?}: {in_time:?}");
    }
}

/// The process is replaced: sessions for files, terminals and one that has not logged in hear of it at
/// once, not only those with a picture, and one that begins just then as well. The controller may come
/// back without the password; after "stop sharing" it may not.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_is_told_to_every_kind_of_session() {
    let _one = SESSIONS.write().await;
    let recent = || super::SESSIONS.lock().unwrap().contains_key(&key());
    for over in CARRIERS {
        let peers = every_kind(over).await;
        let ends = join_all(peers.into_iter().map(|p| tokio::spawn(p.why())));
        let ((restarting, took), ends) = tokio::join!(restart(LONG), ends);
        for end in ends {
            let (why, after) = end.unwrap();
            assert_eq!(why, crate::common::QRD_CLOSE_HOST_RESTARTING, "{over:?}");
            assert!(after < SOON, "{over:?}: {after:?}");
        }
        println!("{over:?}: everybody was told, and gone, after {took:?}");
        // Nobody is waited for who has gone already.
        assert!(took < SOON, "{over:?}: {took:?}");
        assert!(recent());
        let late = Peer::new_over(over).await.why().await;
        assert_eq!(late.0, crate::common::QRD_CLOSE_HOST_RESTARTING, "{over:?}");
        drop(restarting);

        let peers = every_kind(over).await;
        qrd_close_stopped_locally();
        for peer in peers {
            let why = peer.why().await.0;
            assert_eq!(why, crate::common::QRD_CLOSE_STOPPED_LOCALLY, "{over:?}");
        }
        assert!(!recent());
    }
}

/// A file transfer through the session broker (doc 53): when this process is replaced it is not ended,
/// so that the broker moves it to the next desktop. Without the broker it is.
///
/// 经会话代理的传文件（文档 53）：进程被替换时不结束它，由代理转给下一个桌面。不经代理的则结束。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_leaves_a_session_of_the_broker_to_it() {
    use crate::qrd_broker::AsAgent;
    let _one = SESSIONS.write().await;
    let files = || login_request::Union::FileTransfer(Default::default());
    let caps = crate::client::QRD_CAP_SESSION_RESUME;

    let mut direct = Peer::new(false).await;
    direct.log_in(files(), caps).await;
    direct.be_quiet().await;
    let ((over, took), why) = tokio::join!(restart(LONG), direct.why());
    assert_eq!(why.0, crate::common::QRD_CLOSE_HOST_RESTARTING);
    assert!(took < SOON, "{took:?}");
    drop(over);

    let _agent = AsAgent::new();
    let (net, controller) = streams(false).await;
    let (mut peer, session, _stop) = Peer::by_broker(net, controller, None).await;
    peer.log_in(files(), caps).await;
    let (_over, took) = restart(LONG).await;
    assert!(took < SOON, "{took:?}");
    time::sleep(SHORT).await;
    assert!(peer.is_alive());
    // The process is gone.
    peer.device.abort();
    let phase = loop {
        let msg = peer.read().await.expect("the broker keeps the connection");
        assert!(!msg.misc().has_close_reason());
        if msg.misc().has_qrd_session_switch() {
            break msg.misc().qrd_session_switch().phase;
        }
    };
    assert_eq!(phase, 1, "it is being moved");
    drop(peer);
    session.await.unwrap();
}

#[cfg(target_os = "macos")]
impl Peer {
    /// The same through the session broker. Also its side of the session, and what stops the service.
    async fn by_broker(
        net: Stream,
        controller: Stream,
        ks: Option<KcpStream>,
    ) -> (
        Self,
        tokio::task::JoinHandle<()>,
        tokio::sync::watch::Sender<crate::qrd_broker::Leaves>,
    ) {
        use crate::qrd_broker::{agent_closed, hold, tests::carried};
        let addr = "192.0.2.7:1000".parse().unwrap();
        let enc_version = net.enc_version();
        let (stop, stopped) = tokio::sync::watch::channel(crate::qrd_broker::Leaves::No);
        let (mut link, session, token) = carried("_qrd_test_restart", stopped, addr, net).await;
        let session = tokio::spawn(async move {
            session.await.unwrap();
            if let Some(ks) = ks {
                ks.finish().await;
            }
        });
        link.send_raw(Default::default()).await.unwrap();
        let (io, buffered) = link.into_parts();
        let host = Stream::local_with_buffered(io, addr, enc_version, buffered);
        let (closed_tx, mut closed) = mpsc::unbounded_channel::<(String, _, _)>();
        tokio::spawn(async move {
            while let Some((token, reason, _served)) = closed.recv().await {
                // The broker hears of it a little later.
                time::sleep(Duration::from_millis(30)).await;
                agent_closed(&token, reason);
            }
        });
        let peer = Self::run_by(controller, |conn, addr, meta| async move {
            let session = Connection::run(addr, host, conn, Default::default(), meta);
            hold(conn, session, token, &closed_tx).await;
        })
        .await;
        (peer, session, stop)
    }
}

/// How a tunnel through the session broker ends.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ends {
    /// The agent is gone without a word, as one up to b83 is when it is replaced.
    Vanishes,
    /// The agent is replaced.
    Replaced,
    StopService,
    StopSharing,
    /// The broker is replaced, by an update.
    BrokerReplaced,
    /// The service has sent everything and closes.
    Properly,
    /// The program at the controller has, and does.
    ProgramCloses,
}

/// The broker does not move a tunnel in use: the program at the controller sees an error, and gets
/// nothing but the forwarded bytes, even if they look like a message. A proper end stays one.
///
/// 代理不转移正在使用的隧道：控制端的程序看到出错，而且只收到转发的数据，即使它们看上去像一条消息。正常结束仍是
/// 正常结束。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_a_tunnel_of_the_broker_is_broken_off() {
    use Ends::*;
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let mut looks_like_one = Message::new();
    looks_like_one.set_login_response(LoginResponse {
        union: Some(login_response::Union::PeerInfo(Default::default())),
        ..Default::default()
    });
    let looks_like_one = looks_like_one.write_to_bytes().unwrap();
    let mut wrong = vec![];
    for over in [Over::Tcp, Over::Kcp, Over::WebSocket, Over::Plain] {
        for how in [
            Vanishes,
            Replaced,
            StopService,
            StopSharing,
            BrokerReplaced,
            Properly,
            ProgramCloses,
        ] {
            let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = service.local_addr().unwrap().port();
            let (host, controller, ks, kc) = carrier(over).await;
            let (mut peer, session, stop) = Peer::by_broker(host, controller, ks).await;
            let caps = crate::client::QRD_CAP_SESSION_RESUME | crate::client::QRD_CAP_TUNNEL_END;
            peer.log_in(login_request::Union::PortForward(to_port(port)), caps)
                .await;
            let says_end = peer.hash.qrd_caps & crate::qrd_tunnel_pump::CAP_TUNNEL_END != 0;
            let mut program = program_over(peer.stream, kc, says_end).await;
            let (mut service, _) = service.accept().await.unwrap();
            program.write_all(&looks_like_one).await.unwrap();
            let mut got = vec![0; looks_like_one.len()];
            service.read_exact(&mut got).await.unwrap();
            assert_eq!(got, looks_like_one, "{over:?} {how:?}");
            service.write_all(&looks_like_one).await.unwrap();
            program.read_exact(&mut got).await.unwrap();

            let start = Instant::now();
            let mut over_again = None;
            match how {
                Vanishes => peer.device.abort(),
                Replaced => {
                    let (again, took) = restart(LONG).await;
                    assert!(took < SOON, "{over:?} {how:?}: {took:?}");
                    peer.device.abort();
                    over_again = Some(again);
                }
                StopService => {
                    stop.send_replace(crate::qrd_broker::Leaves::Stopped);
                }
                StopSharing => {
                    qrd_close_stopped_locally();
                }
                BrokerReplaced => {
                    stop.send_replace(crate::qrd_broker::Leaves::Replaced);
                }
                Properly => service.shutdown().await.unwrap(),
                ProgramCloses => program.shutdown().await.unwrap(),
            }
            let end = time::timeout(Duration::from_secs(20), program.read_to_end(&mut got)).await;
            let ended = start.elapsed();
            let error = end.expect("no end").is_err();
            // Doc 89a T6: what the service sees.
            let (more, seen) = to_the_end(&mut service).await;
            println!("{over:?} {how:?}: error {error} after {ended:?}, for the service {seen}");
            assert_eq!(got, looks_like_one, "{over:?} {how:?}");
            assert!(more.is_empty(), "{over:?} {how:?}");
            let proper = matches!(how, Properly | ProgramCloses);
            // Without encryption there is no way to tell the controller. The service is told in any case.
            // 不加密时没有办法告诉控制端；本地服务无论如何都能得知。
            if error != (!proper && over != Over::Plain) || seen == proper || ended >= SOON {
                wrong.push((over, how, error, seen, ended));
            }
            drop((program, over_again));
            session.await.unwrap();
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The broker is replaced by an update: a session that is no tunnel ends without a reason, which a
/// controller takes for a lost connection, and comes back.
///
/// 代理因升级退出：不是隧道的会话不带原因地结束，控制端当成断线，会自动重连。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_a_session_of_a_replaced_broker_may_come_back() {
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    for over in CARRIERS {
        let (host, controller, ks, kc) = carrier(over).await;
        let (mut peer, session, leaves) = Peer::by_broker(host, controller, ks).await;
        let files = login_request::Union::FileTransfer(Default::default());
        peer.log_in(files, crate::client::QRD_CAP_SESSION_RESUME)
            .await;
        leaves.send_replace(crate::qrd_broker::Leaves::Replaced);
        while let Some(msg) = peer.read().await {
            assert!(!msg.misc().has_close_reason(), "{over:?}: {msg:?}");
        }
        drop(peer.stream);
        if let Some(kc) = kc {
            kc.finish().await;
        }
        session.await.unwrap();
    }
    // What the controller says then.
    let lost = "Reset by the peer";
    assert!(crate::client::check_if_retry(
        "error",
        "Connection Error",
        lost,
        false
    ));
}

/// "Stop service" while the service takes nothing and the program goes on sending: the process does not
/// wait for longer than it may, and the service sees an error once it reads again.
///
/// 本地服务不收数据、控制端还在发送时停止服务：进程不会等得更久；服务恢复读取后看到出错。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_a_service_that_takes_nothing_does_not_hold_the_broker() {
    use crate::qrd_broker::{leave, Leaves};
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (host, controller, _, _) = carrier(Over::Tcp).await;
    let (mut peer, _session, leaves) = Peer::by_broker(host, controller, None).await;
    peer.log_in(login_request::Union::PortForward(to_port(port)), 0)
        .await;
    let program = program_over(peer.stream, None, false).await;
    let (mut service, _) = l.accept().await.unwrap();
    let (_r, mut w) = program.into_split();
    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = sent.clone();
    tokio::spawn(async move {
        while let Ok(more) = w.write(&[7; 100_000]).await {
            n.fetch_add(more, Ordering::SeqCst);
        }
    });
    // Until nothing more goes in.
    let mut last = 0;
    loop {
        time::sleep(Duration::from_secs(1)).await;
        let now = sent.load(Ordering::SeqCst);
        if now == last && now > 0 {
            break;
        }
        last = now;
    }
    let start = Instant::now();
    leave(&leaves, Leaves::Stopped).await;
    let took = start.elapsed();
    assert!(took < crate::qrd_stop_service::WAIT + SOON, "{took:?}");
    let (got, error) = to_the_end(&mut service).await;
    println!(
        "{} of {last} bytes after {took:?}, error {error}",
        got.len()
    );
    assert!(error && got.len() < last, "{} of {last}", got.len());
}

/// Ended a moment before the agent goes away: the broker hears of that first, and ends the session
/// instead of moving it.
///
/// 会话刚被结束，agent 就退出：先让代理知道，会话因此结束，而不是被转移。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_does_not_move_a_session_of_the_broker_that_was_ended() {
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let stopped = crate::common::QRD_CLOSE_STOPPED_LOCALLY;
    for expected in [stopped, "Closed manually by web console"] {
        let (net, controller) = streams(false).await;
        let (mut peer, session, _stop) = Peer::by_broker(net, controller, None).await;
        let caps = crate::client::QRD_CAP_SESSION_RESUME;
        let files = login_request::Union::FileTransfer(Default::default());
        peer.log_in(files, caps).await;
        match expected == stopped {
            true => {
                qrd_close_stopped_locally();
            }
            false => crate::hbbs_http::sync::disconnect(vec![peer.conn]),
        }
        let device = peer.device.abort_handle();
        let leaves = async {
            let (over, took) = restart(LONG).await;
            device.abort();
            (over, took)
        };
        let reads = async {
            let mut why = String::new();
            while let Some(msg) = peer.read().await {
                assert!(!msg.misc().has_qrd_session_switch(), "{expected}: moved");
                if msg.misc().has_close_reason() {
                    why = msg.misc().close_reason().to_owned();
                    break;
                }
            }
            drop(peer);
            why
        };
        let ((_over, took), why) = tokio::join!(leaves, reads);
        println!("{expected}: {took:?}");
        assert!(took < SOON, "{expected}: {took:?}");
        assert_eq!(why, expected);
        session.await.unwrap();
    }
}

/// Ended while the session is stuck in sending to a controller that takes nothing: it is not over when the
/// agent goes away. It is still not moved, and the controller is told why, or it would come back.
///
/// 会话正卡在向不接收数据的控制端发送时被结束：agent 退出时它还没有收尾。它仍不会被转移，而且控制端知道原因，否则
/// 会自动重连。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_a_stuck_session_of_the_broker_that_was_ended_says_why() {
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let (ask, dir) = long_question("ended");
    for (end, reason, stays) in [
        (
            QrdEnd::Here,
            crate::common::QRD_CLOSE_STOPPED_LOCALLY,
            false,
        ),
        (QrdEnd::Console, "Closed manually by web console", false),
        (QrdEnd::Window, "Closed manually by the peer", false),
        // The agent stays, and gives up sending by itself.
        (QrdEnd::Here, crate::common::QRD_CLOSE_STOPPED_LOCALLY, true),
    ] {
        let (net, controller) = streams(true).await;
        let (mut peer, session, _stop) = Peer::by_broker(net, controller, None).await;
        let caps = crate::client::QRD_CAP_SESSION_RESUME;
        let files = login_request::Union::FileTransfer(Default::default());
        peer.log_in(files, caps).await;
        for _ in 0..20 {
            peer.stream.send(&ask).await.unwrap();
        }
        time::sleep(Duration::from_secs(2)).await;
        match end {
            QrdEnd::Here => {
                qrd_close_stopped_locally();
            }
            QrdEnd::Console => crate::hbbs_http::sync::disconnect(vec![peer.conn]),
            _ => qrd_ends(end, |id| id == peer.conn),
        }
        if stays {
            time::sleep(Duration::from_secs(5)).await;
        } else {
            let (_over, took) = restart(SHORT).await;
            assert!(took >= SHORT && took < LONG, "{end:?}: {took:?}");
            assert!(peer.is_alive(), "{end:?}: it was not stuck");
            // As long as the process needs to exit.
            time::sleep(Duration::from_millis(100)).await;
            peer.device.abort();
        }
        let why = loop {
            let msg = peer
                .read()
                .await
                .unwrap_or_else(|| panic!("{end:?}: no reason"));
            assert!(!msg.misc().has_qrd_session_switch(), "{end:?}: moved");
            if msg.misc().has_close_reason() {
                break msg.misc().close_reason().to_owned();
            }
        };
        assert_eq!(why, reason, "{end:?}");
        for relay in [true, false] {
            let retries = crate::client::check_if_retry("error", "Connection Error", &why, relay);
            assert!(!retries, "{end:?}: it comes back");
        }
        drop(peer);
        session.await.unwrap();
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(target_os = "macos")]
impl Peer {
    /// A tunnel through the broker to a service here. Also the service's end of the connection.
    async fn tunnel_by_broker(over: Over) -> (Self, TcpStream, Option<KcpStream>) {
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let (host, controller, ks, kc) = carrier(over).await;
        let (mut peer, _, _) = Peer::by_broker(host, controller, ks).await;
        let caps = crate::client::QRD_CAP_SESSION_RESUME | crate::client::QRD_CAP_TUNNEL_END;
        peer.log_in(login_request::Union::PortForward(to_port(port)), caps)
            .await;
        let service = service.accept().await.unwrap().0;
        (peer, service, kc)
    }
}

/// Much going both ways through the broker at once: it does not stand still.
///
/// 经过代理，两个方向同时有大量数据：不会停住。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_a_tunnel_of_the_broker_goes_both_ways_at_once() {
    const SIZE: usize = 24 << 20;
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    for over in [Over::Tcp, Over::Kcp, Over::WebSocket, Over::Plain] {
        let (peer, service, kc) = Peer::tunnel_by_broker(over).await;
        let program = program_over(peer.stream, kc, false).await;
        // The service gives back what it gets.
        tokio::spawn(async move {
            let (mut r, mut w) = service.into_split();
            tokio::io::copy(&mut r, &mut w).await.ok();
        });
        let (mut r, mut w) = program.into_split();
        let data: Arc<Vec<u8>> = Arc::new((0..SIZE).map(|i| (i % 251) as u8).collect());
        let sent = data.clone();
        let sends = tokio::spawn(async move {
            w.write_all(&sent).await.unwrap();
            w
        });
        let start = Instant::now();
        let mut got = vec![0; SIZE];
        let mut n = 0;
        while n < SIZE {
            let more = time::timeout(Duration::from_secs(15), r.read(&mut got[n..])).await;
            let more = more.unwrap_or_else(|_| panic!("{over:?}: stands still after {n}"));
            n += match more.unwrap() {
                0 => panic!("{over:?}: over after {n}"),
                more => more,
            };
        }
        println!("{over:?}: {SIZE} each way in {:?}", start.elapsed());
        assert!(got == *data, "{over:?}");
        sends.await.unwrap();
    }
}

/// How a controller ends a tunnel.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Leaves {
    MidFrame,
    Reset,
    Properly,
}

/// The controller breaks off while its program sends: the service sees an error through the broker, too.
/// A proper end stays one, with all of the data.
///
/// 控制端的程序正在发送时，控制端中断：经过代理，服务同样看到出错。正常结束仍是正常结束，数据完整。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_the_service_sees_a_controller_of_the_broker_break_off() {
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    let data = vec![7; 1 << 20];
    let mut wrong = vec![];
    for (over, how) in [
        (Over::Tcp, Leaves::MidFrame),
        (Over::Tcp, Leaves::Reset),
        (Over::Tcp, Leaves::Properly),
        (Over::Kcp, Leaves::MidFrame),
        (Over::Kcp, Leaves::Properly),
        (Over::WebSocket, Leaves::Properly),
        (Over::Plain, Leaves::Reset),
        (Over::Plain, Leaves::Properly),
    ] {
        let (peer, mut service, kc) = Peer::tunnel_by_broker(over).await;
        let mut stream = peer.stream;
        stream.start_tunnel();
        let sent = data.clone();
        let sends = async {
            stream.send_tunnel(sent.into()).await.unwrap();
            stream
        };
        let mut got = vec![0; data.len()];
        let (stream, read) = tokio::join!(sends, service.read_exact(&mut got));
        read.unwrap();
        let mut stream = stream;
        match how {
            Leaves::MidFrame => assert!(stream.break_off()),
            Leaves::Reset => {
                let Stream::Tcp(s) = &stream else { panic!() };
                let s: &TcpStream = s.get_ref().0.as_any().downcast_ref().unwrap();
                s.set_linger(Some(Duration::ZERO)).unwrap();
            }
            Leaves::Properly => {}
        }
        if how == Leaves::Reset {
            drop(stream);
        } else {
            tokio::spawn(async move {
                let last = crate::qrd_tunnel_pump::LastPart::Close;
                last.finish(stream).await;
                if let Some(kc) = kc {
                    kc.finish().await;
                }
            });
        }
        let end = time::timeout(Duration::from_secs(10), service.read_to_end(&mut got)).await;
        let error = end.expect("no end").is_err();
        println!("{over:?} {how:?}: error {error}");
        assert!(got == data, "{over:?} {how:?}");
        if error != (how != Leaves::Properly) {
            wrong.push((over, how, error));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The answer to the device's question comes only after the login was accepted, with the first bytes of
/// the tunnel right behind it. Without encryption those have no frames any more.
///
/// 登录被接受之后，对设备询问的回应才到，后面紧跟隧道最初的数据。不加密时，这些数据不再分帧。
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_a_tunnel_of_the_broker_waits_for_a_late_answer() {
    let _one = SESSIONS.write().await;
    let _agent = crate::qrd_broker::AsAgent::new();
    for over in [Over::Tcp, Over::Plain] {
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let (host, controller, _, _) = carrier(over).await;
        let (mut peer, _, _) = Peer::by_broker(host, controller, None).await;
        peer.late = Some(vec![]);
        // The question comes within the first second.
        let ask = async {
            while peer.late.as_ref().is_some_and(|l| l.is_empty()) {
                peer.read().await.unwrap();
            }
        };
        time::timeout(Duration::from_secs(5), ask).await.unwrap();
        let caps = crate::client::QRD_CAP_TUNNEL_END;
        peer.log_in(login_request::Union::PortForward(to_port(port)), caps)
            .await;
        time::sleep(Duration::from_millis(300)).await;
        for answer in peer.late.take().unwrap() {
            peer.stream.queue_tunnel(answer).unwrap();
        }
        peer.stream.start_tunnel();
        peer.stream
            .send_tunnel(b"hello".to_vec().into())
            .await
            .unwrap();
        let (mut service, _) = service.accept().await.unwrap();
        let mut got = [0; 5];
        let came = time::timeout(Duration::from_secs(5), service.read_exact(&mut got)).await;
        came.unwrap_or_else(|_| panic!("{over:?}: nothing comes"))
            .unwrap();
        assert_eq!(&got, b"hello", "{over:?}");
        service.write_all(b"world").await.unwrap();
        let came = time::timeout(Duration::from_secs(5), peer.stream.next()).await;
        assert_eq!(
            came.unwrap().unwrap().unwrap()[..],
            b"world"[..],
            "{over:?}"
        );
    }
}

/// Disconnected in the connection window a moment before the process is replaced: the controller is
/// not told to come back.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_does_not_bring_back_who_was_disconnected() {
    let _one = SESSIONS.write().await;
    for over in CARRIERS {
        let mut files = Peer::new_over(over).await;
        let transfer = login_request::Union::FileTransfer(Default::default());
        files.log_in(transfer, 0).await;
        // Its message to the connection has not been read yet.
        qrd_ends(QrdEnd::Window, |id| id == files.conn);
        let (_restarting, why) = tokio::join!(restart(LONG), files.why());
        assert_eq!(why.0, "Closed manually by the peer", "{over:?}");
    }
}

/// A controller that does not read, and one that does not close: this process does not wait for longer
/// than the service lets it.
#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_waits_only_so_long() {
    let _one = SESSIONS.write().await;
    for over in CARRIERS {
        for stuck in [true, false] {
            let peer = if stuck {
                Peer::is_stuck(over).await
            } else {
                let mut slow = Peer::new_over(over).await;
                let transfer = login_request::Union::FileTransfer(Default::default());
                slow.log_in(transfer, 0).await;
                slow
            };
            let (_restarting, took) = restart(SHORT).await;
            // By itself the session is over after some seconds, too.
            let still_there = QRD_END_ALL.receiver_count() > 0 || Waiting::count() > 0;
            println!("{over:?}, stuck {stuck}: {took:?}");
            assert!(took >= SHORT, "{over:?} {stuck}: {took:?}");
            assert!(still_there, "{over:?} {stuck}: waited for, {took:?}");
            // It is gone before the next one begins.
            let Peer {
                stream, kc, device, ..
            } = peer;
            drop((stream, kc));
            let gone = time::timeout(Duration::from_secs(60), device).await;
            gone.unwrap_or_else(|_| panic!("{over:?} {stuck}: still there"))
                .unwrap();
        }
    }
}

/// What a session runs over.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Over {
    Tcp,
    /// A relay that passes on whatever comes.
    Relay,
    Kcp,
    WebSocket,
    Plain,
}

/// Passes on the messages of one end of a relay over WebSocket: what a client sends is masked, what it
/// gets is not. An end that closes ends the other.
async fn pass_on(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
) {
    let one = async {
        loop {
            let mut head = [0; 2];
            from.read_exact(&mut head).await?;
            let mut long = vec![0; [0, 2, 8][(head[1] as usize & 127).saturating_sub(125)]];
            from.read_exact(&mut long).await?;
            let long_len = long.iter().fold(0, |n, b| n << 8 | *b as usize);
            let short_len = head[1] as usize & 127;
            let len = if long.is_empty() { short_len } else { long_len };
            let mut mask = [0; 4];
            from.read_exact(&mut mask).await?;
            let mut data = vec![0; len];
            from.read_exact(&mut data).await?;
            data.iter_mut()
                .zip(mask.iter().cycle())
                .for_each(|(b, m)| *b ^= m);
            let all = [&[head[0], head[1] & 127][..], &long, &data].concat();
            to.write_all(&all).await?;
        }
        #[allow(unreachable_code)]
        std::io::Result::Ok(())
    };
    let _ = one.await;
    to.shutdown().await.ok();
}

async fn over_websocket() -> (Stream, Stream) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let dial = || async {
        let (a, b) = tokio::join!(TcpStream::connect(addr), l.accept());
        let ws = hbb_common::websocket::WsFramedStream::from_tcp_stream(a.unwrap(), addr);
        (
            Stream::WebSocket(ws.await.unwrap()),
            b.unwrap().0.into_split(),
        )
    };
    let (host, (from_host, to_host)) = dial().await;
    let (controller, (from_controller, to_controller)) = dial().await;
    tokio::spawn(pass_on(from_host, to_controller));
    tokio::spawn(pass_on(from_controller, to_host));
    (host, controller)
}

async fn plain() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
    (a.unwrap(), b.unwrap().0)
}

/// Reads to the end. What came, and whether the end was an error: that, and no proper end, must tell a
/// program that something may be missing.
async fn to_the_end(s: &mut TcpStream) -> (Vec<u8>, bool) {
    let mut got = vec![];
    let end = time::timeout(Duration::from_secs(20), s.read_to_end(&mut got)).await;
    let error = end.expect("no end").is_err();
    (got, error)
}

/// The device's end and the controller's, and over KCP the endpoints they live on, in the same order.
async fn carrier(over: Over) -> (Stream, Stream, Option<KcpStream>, Option<KcpStream>) {
    let (mut host, mut controller, ks, kc) = match over {
        Over::Tcp => {
            let (host, controller) = streams(false).await;
            (host, controller, None, None)
        }
        Over::Relay => {
            let (host, mut near) = plain().await;
            let (controller, mut far) = plain().await;
            tokio::spawn(async move {
                tokio::io::copy_bidirectional(&mut near, &mut far)
                    .await
                    .ok();
            });
            let addr = "192.0.2.7:1000".parse().unwrap();
            let (host, controller) = (Stream::from(host, addr), Stream::from(controller, addr));
            (host, controller, None, None)
        }
        Over::Plain => {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let (a, b) = tokio::join!(TcpStream::connect(addr), l.accept());
            let (a, b) = (
                Stream::from(a.unwrap(), addr),
                Stream::from(b.unwrap().0, addr),
            );
            (a, b, None, None)
        }
        Over::Kcp => {
            let (kc, ks, controller, host) = crate::kcp_stream::probe_tests::pair(0.0, 4).await;
            (host, controller, Some(ks), Some(kc))
        }
        Over::WebSocket => {
            let (host, controller) = over_websocket().await;
            (host, controller, None, None)
        }
    };
    if matches!(over, Over::Relay | Over::Kcp | Over::WebSocket) {
        let key = secretbox::gen_key();
        for (stream, side) in [(&mut host, false), (&mut controller, true)] {
            stream.set_encrypt(Encrypt::new_v2(key.clone(), &[b"test"], side).unwrap());
        }
    }
    (host, controller, ks, kc)
}

/// A program at the controller that uses the tunnel, as `port_forward` lets it.
async fn program_over(mut stream: Stream, kc: Option<KcpStream>, says_end: bool) -> TcpStream {
    stream.start_tunnel();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let program = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (local, _) = l.accept().await.unwrap();
    let says_end = says_end && stream.can_say_end();
    let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, says_end);
    tokio::spawn(async move {
        while !matches!(pump.step(&mut stream).await, Step::End(_)) {}
        match pump.close(&mut stream) {
            Some(last) => last.finish(stream).await,
            None => drop(stream),
        }
        if let Some(kc) = kc {
            kc.finish().await;
        }
    });
    program
}

/// A tunnel in use when the process is replaced: the program at the controller sees an error soon, and
/// nothing but the forwarded bytes, although this process ends as soon as it may. Whether it saw an
/// error, whether the service did, after how long, and how long this process went on.
async fn tunnel_in_a_restart(over: Over, says_end: bool) -> (bool, bool, Duration, Duration) {
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let (host, controller, ks, kc) = carrier(over).await;
    let mut peer = Peer::over(host, controller, ks).await;
    let caps = if says_end {
        crate::client::QRD_CAP_TUNNEL_END
    } else {
        0
    };
    peer.log_in(login_request::Union::PortForward(to_port(port)), caps)
        .await;
    let mut program = program_over(peer.stream, kc, says_end).await;
    let (mut service, _) = service.accept().await.unwrap();
    service.write_all(b"hello").await.unwrap();
    let mut got = vec![0; 5];
    program.read_exact(&mut got).await.unwrap();
    let start = Instant::now();
    let (_over, took) = restart(LONG).await;
    // The process is gone: what has not left it by now never will.
    peer.device.abort();
    let end = time::timeout(Duration::from_secs(20), program.read_to_end(&mut got)).await;
    let ended = start.elapsed();
    assert_eq!(got, b"hello", "{over:?}");
    let seen = to_the_end(&mut service).await.1;
    (end.expect("no end").is_err(), seen, ended, took)
}

#[tokio::test(flavor = "multi_thread")]
async fn qrd_restart_breaks_a_tunnel_off() {
    let _one = SESSIONS.write().await;
    let mut all = vec![];
    for over in [
        Over::Tcp,
        Over::Relay,
        Over::Kcp,
        Over::WebSocket,
        Over::Plain,
    ] {
        for says_end in [true, false] {
            let (error, seen, ended, took) = tunnel_in_a_restart(over, says_end).await;
            println!(
                "{over:?} says_end {says_end}: error {error}, for the service {seen}, \
                 {ended:?} of {took:?}"
            );
            all.push((over, says_end, error, seen, ended, took));
        }
    }
    for (over, says_end, error, seen, ended, took) in all {
        // Doc 89a T4: that needs no word from anybody.
        assert!(seen, "{over:?} {says_end}: a proper end for the service");
        // Without encryption no controller can be told; otherwise also one up to b82.
        let can_tell = !matches!(over, Over::Plain);
        assert_eq!(error, can_tell, "{over:?} {says_end}");
        assert!(
            took < SOON && ended < SOON,
            "{over:?} {says_end}: {ended:?} of {took:?}"
        );
    }
}
